// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/sink.go
package eventlog

import (
	"errors"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// sink is a destination for formatted event lines. breakable says whether a
// destination with a length limit may split the line.
//
// write waits on its destination no longer than until deadline, because a
// reconfiguration waits for the writes in flight. It returns whatever did not go
// as intended instead of logging it, so that nothing is logged while the lock a
// reconfiguration needs is held.
type sink interface {
	write(priority int, submitUser, line string, when time.Time, breakable bool, deadline time.Time) error
	close() error
}

// sinkWriteTimeout is how long one event may take to reach its destination. A
// local syslog daemon or file answers in microseconds; this is only reached when
// the destination has stopped taking data.
const sinkWriteTimeout = 10 * time.Second

// LogTypes and formats accepted by Configure, matching C's case-sensitive
// literals (logsrvd/logsrvd_conf.c:919-934, 936-954).
const (
	TypeNone    = "none"
	TypeSyslog  = "syslog"
	TypeLogfile = "logfile"

	FormatSudo = "sudo"
	FormatJSON = "json"
)

// DefaultSyslogMaxLen is C's MAXSYSLOGLEN.
const DefaultSyslogMaxLen = 960

// defaultLogfileTimeFormat is C's default [logfile] time_format "%h %e %T",
// rendered in Go's reference layout. %e is space-padded, which "_2" gives.
const defaultLogfileTimeFormat = "Jan _2 15:04:05"

// facilities is C's table (lib/util/logfac.c:41-72), matched case-sensitively.
var facilities = map[string]syslog.Priority{
	"authpriv": syslog.LOG_AUTHPRIV,
	"auth":     syslog.LOG_AUTH,
	"daemon":   syslog.LOG_DAEMON,
	"user":     syslog.LOG_USER,
	"local0":   syslog.LOG_LOCAL0,
	"local1":   syslog.LOG_LOCAL1,
	"local2":   syslog.LOG_LOCAL2,
	"local3":   syslog.LOG_LOCAL3,
	"local4":   syslog.LOG_LOCAL4,
	"local5":   syslog.LOG_LOCAL5,
	"local6":   syslog.LOG_LOCAL6,
	"local7":   syslog.LOG_LOCAL7,
}

// priorities is C's table (lib/util/logpri.c:41-67). "none" maps to -1, the
// sentinel that disables logging for that event class.
var priorities = map[string]int{
	"alert":   int(syslog.LOG_ALERT),
	"crit":    int(syslog.LOG_CRIT),
	"debug":   int(syslog.LOG_DEBUG),
	"emerg":   int(syslog.LOG_EMERG),
	"err":     int(syslog.LOG_ERR),
	"info":    int(syslog.LOG_INFO),
	"notice":  int(syslog.LOG_NOTICE),
	"warning": int(syslog.LOG_WARNING),
	"none":    -1,
}

// ParseFacility resolves a syslog facility name.
func ParseFacility(name string) (syslog.Priority, error) {
	f, ok := facilities[name]
	if !ok {
		return 0, fmt.Errorf("unknown syslog facility %s", name)
	}
	return f, nil
}

// ParsePriority resolves a syslog priority name, or -1 for "none".
func ParsePriority(name string) (int, error) {
	p, ok := priorities[name]
	if !ok {
		return 0, fmt.Errorf("unknown syslog priority %s", name)
	}
	return p, nil
}

// syslogAddr is one place the local syslog daemon may be listening.
type syslogAddr struct{ network, path string }

// localSyslog lists them in the order log/syslog tries them.
func localSyslog() []syslogAddr {
	var addrs []syslogAddr
	for _, network := range []string{"unixgram", "unix"} {
		for _, path := range []string{"/dev/log", "/var/run/syslog", "/var/run/log"} {
			addrs = append(addrs, syslogAddr{network: network, path: path})
		}
	}
	return addrs
}

// syslogSink writes to the local syslog daemon.
//
// It speaks the protocol itself rather than through log/syslog, whose Writer
// takes no deadline: a daemon that stops reading would hold its writers, and
// with them every reconfiguration, for ever.
type syslogSink struct {
	facility syslog.Priority
	maxLen   int
	addrs    []syslogAddr

	mu   sync.Mutex
	conn net.Conn // nil until the first message, and after a failed one
}

func newSyslogSink(facility syslog.Priority, maxLen int) *syslogSink {
	if maxLen <= 0 {
		maxLen = DefaultSyslogMaxLen
	}
	return &syslogSink{facility: facility, maxLen: maxLen, addrs: localSyslog()}
}

// dial connects to the first address that answers.
func (s *syslogSink) dial(deadline time.Time) error {
	dialer := net.Dialer{Deadline: deadline}
	var errs []error
	for _, addr := range s.addrs {
		conn, err := dialer.Dial(addr.network, addr.path)
		if err == nil {
			s.conn = conn
			return nil
		}
		errs = append(errs, err)
	}
	return fmt.Errorf("cannot reach syslog: %w", errors.Join(errs...))
}

// transmit writes one message on the open connection, framed as log/syslog
// frames a local one.
func (s *syslogSink) transmit(pri int, message string, deadline time.Time) error {
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("setting the write deadline: %w", err)
	}
	if !strings.HasSuffix(message, "\n") {
		message += "\n"
	}
	// "sudo" is the tag C uses (openlog("sudo", 0, facility)), and SIEM rules
	// written for sudo_logsrvd match on it. Do not change it to "sudosrv".
	// One Write per message: on a datagram socket that is one datagram.
	_, err := fmt.Fprintf(s.conn, "<%d>%s sudo[%d]: %s",
		int(s.facility)|pri, time.Now().Format(time.Stamp), os.Getpid(), message)
	return err
}

// send delivers one message, dialling on first use and again when the
// connection has gone stale, as it does when the daemon restarts.
func (s *syslogSink) send(pri int, message string, deadline time.Time) error {
	if s.conn != nil {
		err := s.transmit(pri, message, deadline)
		// A message too large for a datagram says nothing about the connection.
		if err == nil || errors.Is(err, syscall.EMSGSIZE) {
			return err
		}
		// A stream may hold part of the message: never write to it again.
		s.drop()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
	}
	if err := s.dial(deadline); err != nil {
		return err
	}
	err := s.transmit(pri, message, deadline)
	if err != nil && !errors.Is(err, syscall.EMSGSIZE) {
		s.drop()
	}
	return err
}

// drop abandons the current connection, so that the next message dials again.
func (s *syslogSink) drop() {
	// The error that led here is the one worth reporting.
	_ = s.conn.Close()
	s.conn = nil
}

// write emits one event, splitting over-long sudo-format lines the way C does.
// A line that must not be broken is sent whole; if syslog will not take it that
// large, it is split after all rather than lost.
func (s *syslogSink) write(pri int, submitUser, line string, _ time.Time, breakable bool, deadline time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var notWhole error
	if !breakable {
		err := s.send(pri, syslogPrefix(submitUser)+line, deadline)
		if err == nil {
			return nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("syslog: event not delivered: %w", err)
		}
		notWhole = err
	}
	parts := splitSyslogLine(submitUser, line, s.maxLen)
	for i, part := range parts {
		if err := s.send(pri, part, deadline); err != nil {
			return fmt.Errorf("syslog: event not delivered, %d of %d messages sent: %w", i, len(parts), err)
		}
	}
	if notWhole != nil {
		return fmt.Errorf("syslog: a record of %d bytes was sent split, not whole: %w", len(line), notWhole)
	}
	return nil
}

func (s *syslogSink) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// continuationMarker is how C marks every message after a record's first
// (do_syslog_sudo). Without it the tail of a long argument or directory name
// reads as a record of its own.
const continuationMarker = "(command continued) "

// syslogPrefix is the "%8s : " that opens every message of a record.
func syslogPrefix(submitUser string) string {
	return fmt.Sprintf("%8s : ", submitUser)
}

// splitSyslogLine breaks a record as do_syslog_sudo does: it is emitted as
// "%8s : %s" of submituser and the line, and anything longer than maxlen is
// broken at the last space that fits, with the remainder emitted as further
// messages marked "(command continued)".
//
// Unlike C, no character and no escape sequence is divided, and the space at a
// break stays at the end of its message instead of being dropped, so that the
// messages without their prefixes join up to exactly the line.
//
// The budget subtracts the prefix, marker included, from maxlen, which is what
// keeps the assembled message within the limit rather than just its tail. A
// maxlen too small to hold the prefix and the next character cannot be
// honoured: the rest of the record is then sent as one message.
func splitSyslogLine(submitUser, line string, maxLen int) []string {
	prefix := syslogPrefix(submitUser)
	var out []string
	for len(line) > 0 {
		cut := len(line)
		if budget := maxLen - len(prefix); len(line) > budget {
			if fits := cutPoint(line, budget); fits > 0 {
				cut = fits
			}
		}
		out = append(out, prefix+line[:cut])
		line = line[cut:]
		if len(out) == 1 {
			prefix += continuationMarker
		}
	}
	return out
}

// cutPoint returns how many bytes of line the next message takes when it has
// room for budget of them. It ends after a space where one fits, and otherwise
// after the last whole unit that does. Zero means not even the first fits.
func cutPoint(line string, budget int) int {
	end, afterSpace := 0, 0
	for end < len(line) {
		size := unitLen(line[end:])
		if end+size > budget {
			break
		}
		if line[end] == ' ' {
			afterSpace = end + size
		}
		end += size
	}
	// A leading space alone is not worth a message.
	if afterSpace > 1 {
		return afterSpace
	}
	return end
}

// unitLen is the length of what starts s and must stay in one message: a
// character, an escaped byte ("#033") or an escaped backslash or quote.
func unitLen(s string) int {
	isOctal := func(c byte) bool { return c >= '0' && c <= '7' }
	switch {
	case len(s) >= 4 && s[0] == '#' && isOctal(s[1]) && isOctal(s[2]) && isOctal(s[3]):
		return 4
	// Only these two: a backslash before anything else is a literal one, and
	// taking the next byte with it could divide the escape that byte begins.
	case len(s) >= 2 && s[0] == '\\' && (s[1] == '\\' || s[1] == '\''):
		return 2
	}
	_, size := utf8.DecodeRuneInString(s)
	return size
}

// fileSink appends to a plain log file.
type fileSink struct {
	path       string
	timeFormat string

	mu sync.Mutex
	f  *os.File
}

func newFileSink(path, timeFormat string, mode os.FileMode) (*fileSink, error) {
	if timeFormat == "" {
		timeFormat = defaultLogfileTimeFormat
	}
	// O_NOFOLLOW matches C (do_logfile_sudo's open flags): the event log path is
	// operator-configured and a symlink planted there would redirect audit
	// records into a file of an attacker's choosing.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return nil, err
	}
	return &fileSink{path: path, timeFormat: timeFormat, f: f}, nil
}

// flockRetryInterval is how often a lock held by another process is retried.
const flockRetryInterval = 10 * time.Millisecond

// lockBy takes the exclusive flock on fd, giving up at deadline. It always tries
// at least once.
func lockBy(fd int, deadline time.Time) error {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		if !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(flockRetryInterval)
	}
}

func (s *fileSink) write(_ int, submitUser, line string, when time.Time, _ bool, deadline time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return fmt.Errorf("logfile %s: event not written: %w", s.path, os.ErrClosed)
	}

	record := fmt.Sprintf("%s : %s : %s\n", when.Format(s.timeFormat), submitUser, line)
	// flock, as C does (sudo_lock_file in do_logfile_sudo): O_APPEND alone keeps
	// writes from interleaving only up to PIPE_BUF, and an event line with a long
	// command can exceed that. A lock that cannot be had by the deadline does not
	// cost the record: it is appended without one.
	lockErr := lockBy(int(s.f.Fd()), deadline)
	if lockErr == nil {
		// Closing the file releases the lock should this fail.
		defer func() { _ = syscall.Flock(int(s.f.Fd()), syscall.LOCK_UN) }()
	}

	if _, err := s.f.WriteString(record); err != nil {
		return fmt.Errorf("logfile %s: event not written: %w", s.path, err)
	}
	if lockErr != nil {
		return fmt.Errorf("logfile %s: event written without the file lock: %w", s.path, lockErr)
	}
	return nil
}

func (s *fileSink) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
