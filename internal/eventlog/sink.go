// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/sink.go
package eventlog

import (
	"context"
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
// timeout bounds how long write goes on while its destination takes nothing. It
// is not a limit on the whole write: a destination that is slow, but takes one
// piece after another, is waited for, however long the record and however many
// events are ahead of this one. The limit on the whole comes with abandon, which
// a reconfiguration calls when its time to drain the sink has run out: the
// writes under way and waiting are then to return as soon as they can.
//
// write returns whatever did not go as intended instead of logging it, for the
// Logger to report. An error means the event was not delivered, unless it is a
// *deliveredError. close is called once no write is under way.
type sink interface {
	write(priority int, submitUser, line string, when time.Time, breakable bool, timeout time.Duration) error
	abandon()
	close() error
}

// sinkWriteTimeout is how long a destination may take nothing before the events
// waiting for it are given up. A local syslog daemon or file answers in
// microseconds; this is only reached when the destination has stopped taking
// data.
const sinkWriteTimeout = 10 * time.Second

// deliveredError is what went wrong with an event that did reach its
// destination.
type deliveredError struct{ err error }

func (e *deliveredError) Error() string { return e.err.Error() }
func (e *deliveredError) Unwrap() error { return e.err }

// stalled reports whether err says that the destination took nothing for as long
// as it was given. A dial that runs out of time does not match
// os.ErrDeadlineExceeded, only context.DeadlineExceeded.
func stalled(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
}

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

	abandonment

	// turn is held, by sending to it, while one event is written, so that the
	// parts of a split record stay together. conn is used only by its holder.
	turn chan struct{}
	conn net.Conn // nil until the first message, and after a failed one

	mu sync.Mutex
	// gaveUp is closed, and replaced, when the holder of the turn finds that
	// the daemon has stopped taking messages.
	gaveUp chan struct{}
}

func newSyslogSink(facility syslog.Priority, maxLen int) *syslogSink {
	if maxLen <= 0 {
		maxLen = DefaultSyslogMaxLen
	}
	return &syslogSink{facility: facility, maxLen: maxLen, addrs: localSyslog(),
		abandonment: newAbandonment(), turn: make(chan struct{}, 1), gaveUp: make(chan struct{})}
}

// errStoppedTaking is what an event gets that was waiting its turn when the
// daemon was found to have stopped.
var errStoppedTaking = fmt.Errorf("syslog: event not delivered: the daemon stopped taking messages "+
	"while it waited its turn: %w", os.ErrDeadlineExceeded)

// takeTurn waits for the events ahead, however long they take while the daemon
// is taking them. It returns errStoppedTaking if the daemon stops meanwhile, so
// that a stopped daemon holds all the waiting events once, not one after the
// other. An event that arrives later tries the daemon again.
func (s *syslogSink) takeTurn() error {
	s.mu.Lock()
	gaveUp := s.gaveUp
	s.mu.Unlock()

	select {
	case s.turn <- struct{}{}:
	case <-gaveUp:
		return errStoppedTaking
	case <-s.abandoned:
		return fmt.Errorf("syslog: %w", errAbandoned)
	}
	if s.isAbandoned() {
		<-s.turn
		return fmt.Errorf("syslog: %w", errAbandoned)
	}
	select {
	case <-gaveUp: // both were ready
		<-s.turn
		return errStoppedTaking
	default:
		return nil
	}
}

// giveUpWaiting releases the events waiting their turn. The holder of the turn
// calls it before passing the turn on, so none of them can take it instead.
func (s *syslogSink) giveUpWaiting() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.gaveUp)
	s.gaveUp = make(chan struct{})
}

// dial connects to the first address that answers.
func (s *syslogSink) dial(timeout time.Duration) error {
	dialer := net.Dialer{Deadline: time.Now().Add(timeout)}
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
func (s *syslogSink) transmit(pri int, message string, timeout time.Duration) error {
	if !strings.HasSuffix(message, "\n") {
		message += "\n"
	}
	// "sudo" is the tag C uses (openlog("sudo", 0, facility)), and SIEM rules
	// written for sudo_logsrvd match on it. Do not change it to "sudosrv".
	return writeWhileTaken(s.conn, fmt.Appendf(nil, "<%d>%s sudo[%d]: %s",
		int(s.facility)|pri, time.Now().Format(time.Stamp), os.Getpid(), message), timeout, s.abandoned)
}

// writeCheckInterval is the longest a write stays uninterrupted, and so how
// soon one is seen to have been abandoned.
const writeCheckInterval = 100 * time.Millisecond

// writeWhileTaken writes all of message, going on for as long as the peer takes
// some of it within every timeout. On a datagram socket the message goes whole,
// as one datagram, or not at all. A stream takes it in pieces, and a large one
// may need longer than the timeout. Nothing more is written once abandoned is
// closed.
func writeWhileTaken(conn net.Conn, message []byte, timeout time.Duration, abandoned <-chan struct{}) error {
	// Write does not say when it got bytes across, so it is interrupted often
	// enough to see. A peer that stops is given up to a fifth longer.
	step := min(timeout/10, writeCheckInterval)
	taken := time.Now()
	for {
		select {
		case <-abandoned:
			return errAbandoned
		default:
		}
		if err := conn.SetWriteDeadline(time.Now().Add(step)); err != nil {
			return fmt.Errorf("setting the write deadline: %w", err)
		}
		n, err := conn.Write(message)
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
		message = message[n:]
		if n > 0 {
			taken = time.Now()
		}
		if time.Since(taken) >= timeout {
			return err
		}
	}
}

// send delivers one message, dialling on first use and again when the
// connection has gone stale, as it does when the daemon restarts.
func (s *syslogSink) send(pri int, message string, timeout time.Duration) error {
	if s.conn != nil {
		err := s.transmit(pri, message, timeout)
		// A message too large for a datagram says nothing about the connection.
		if err == nil || errors.Is(err, syscall.EMSGSIZE) {
			return err
		}
		// A stream may hold part of the message: never write to it again.
		s.drop()
		if stalled(err) {
			return err
		}
	}
	if err := s.dial(timeout); err != nil {
		return err
	}
	err := s.transmit(pri, message, timeout)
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

// write emits one event, after those already waiting their turn.
func (s *syslogSink) write(pri int, submitUser, line string, _ time.Time, breakable bool, timeout time.Duration) error {
	if err := s.takeTurn(); err != nil {
		return err
	}
	defer func() { <-s.turn }()

	err := s.deliver(pri, submitUser, line, breakable, timeout)
	if stalled(err) {
		s.giveUpWaiting()
	}
	return err
}

// deliver sends one event, splitting over-long sudo-format lines the way C does.
// A line that must not be broken is sent whole; if syslog will not take it that
// large, it is split after all rather than lost.
func (s *syslogSink) deliver(pri int, submitUser, line string, breakable bool, timeout time.Duration) error {
	var notWhole error
	if !breakable {
		err := s.send(pri, syslogPrefix(submitUser)+line, timeout)
		if err == nil {
			return nil
		}
		// Only its size is a reason to break it up.
		if !errors.Is(err, syscall.EMSGSIZE) {
			return fmt.Errorf("syslog: event not delivered: %w", err)
		}
		notWhole = fmt.Errorf("a record of %d bytes was sent split, not whole: %w", len(line), err)
	}
	prefix, limit := syslogPrefix(submitUser), s.maxLen
	rest := line
	for sent := 0; rest != ""; {
		part, taken := nextSyslogPart(prefix, rest, limit)
		err := s.send(pri, part, timeout)
		// A datagram socket takes no message beyond its size, whatever maxlen
		// says: try the rest in smaller ones, while there is room for any of
		// the record beside its prefix.
		if errors.Is(err, syscall.EMSGSIZE) {
			if smaller := min(limit, len(part)) / 2; smaller > len(prefix) {
				limit = smaller
				notWhole = fmt.Errorf("syslog.maxlen %d is more than the syslog socket takes, "+
					"and messages of at most %d bytes were sent: %w", s.maxLen, limit, err)
				continue
			}
		}
		if err != nil {
			return fmt.Errorf("syslog: event not delivered, %d messages sent, %d of %d bytes left: %w",
				sent, len(rest), len(line), err)
		}
		rest = rest[taken:]
		if sent == 0 {
			prefix += continuationMarker
		}
		sent++
	}
	if notWhole != nil {
		return &deliveredError{fmt.Errorf("syslog: %w", notWhole)}
	}
	return nil
}

func (s *syslogSink) close() error {
	s.turn <- struct{}{}
	defer func() { <-s.turn }()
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
	for line != "" {
		part, taken := nextSyslogPart(prefix, line, maxLen)
		out = append(out, part)
		line = line[taken:]
		if len(out) == 1 {
			prefix += continuationMarker
		}
	}
	return out
}

// nextSyslogPart returns the next message of a record of which line is left,
// and how many bytes of line it takes.
func nextSyslogPart(prefix, line string, maxLen int) (part string, taken int) {
	taken = len(line)
	if budget := maxLen - len(prefix); len(line) > budget {
		if fits := cutPoint(line, budget); fits > 0 {
			taken = fits
		}
	}
	return prefix + line[:taken], taken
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

	abandonment

	// turn is held, by sending to it, while one event is written, and guards
	// the fields below.
	turn   chan struct{}
	f      *os.File
	locked time.Time // when the file lock was last had
	// readable says that f can be read to see how the file ends, and torn
	// that the last write here left a line unfinished.
	readable bool
	torn     bool
}

// errNotRegularFile refuses an event logfile that writes to which could block
// for ever, as on a FIFO, or go nowhere. A file has no write deadline.
var errNotRegularFile = errors.New("not a regular file")

func newFileSink(path, timeFormat string, mode os.FileMode) (*fileSink, error) {
	if timeFormat == "" {
		timeFormat = defaultLogfileTimeFormat
	}
	// O_NOFOLLOW matches C (do_logfile_sudo's open flags): the event log path is
	// operator-configured and a symlink planted there would redirect audit
	// records into a file of an attacker's choosing.
	// O_NONBLOCK: opening a FIFO nobody reads would otherwise block, before it
	// could be seen to be one. It changes nothing for a regular file.
	const flags = os.O_APPEND | os.O_CREATE | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	// Read access, which C does not ask for, is for seeing whether the file
	// ends part way through a line. A file that may only be written is used
	// all the same.
	readable := true
	f, err := os.OpenFile(path, os.O_RDWR|flags, mode)
	if errors.Is(err, os.ErrPermission) {
		readable = false
		f, err = os.OpenFile(path, os.O_WRONLY|flags, mode)
	}
	if errors.Is(err, syscall.ENXIO) { // the FIFO nobody reads, or a socket
		return nil, fmt.Errorf("%w: %w", errNotRegularFile, err)
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%w (%s)", errNotRegularFile, info.Mode().Type())
	}
	if err != nil {
		// Nothing was written, and the error that led here is the one to report.
		_ = f.Close()
		return nil, err
	}
	return &fileSink{path: path, timeFormat: timeFormat, f: f, readable: readable,
		abandonment: newAbandonment(), turn: make(chan struct{}, 1)}, nil
}

// midLine reports whether the file ends part way through a line: a write that
// did not finish, by this process or an earlier one, or by another writer.
func (s *fileSink) midLine() bool {
	if !s.readable {
		return s.torn
	}
	info, err := s.f.Stat()
	if err != nil {
		return s.torn
	}
	if info.Size() == 0 {
		return false
	}
	var last [1]byte
	if _, err := s.f.ReadAt(last[:], info.Size()-1); err != nil {
		return s.torn
	}
	return last[0] != '\n'
}

// flockRetryInterval is how often a lock held by another process is retried.
const flockRetryInterval = 10 * time.Millisecond

// lockBy takes the exclusive flock on fd, giving up at deadline or once
// abandoned is closed. It always tries at least once.
func lockBy(fd int, deadline time.Time, abandoned <-chan struct{}) error {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		if !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-abandoned:
			return err
		case <-time.After(flockRetryInterval):
		}
	}
}

func (s *fileSink) write(_ int, submitUser, line string, when time.Time, _ bool, timeout time.Duration) error {
	arrived := time.Now()
	select {
	case s.turn <- struct{}{}:
	case <-s.abandoned:
		return fmt.Errorf("logfile %s: %w", s.path, errAbandoned)
	}
	defer func() { <-s.turn }()
	if s.isAbandoned() {
		return fmt.Errorf("logfile %s: %w", s.path, errAbandoned)
	}
	if s.f == nil {
		return fmt.Errorf("logfile %s: event not written: %w", s.path, os.ErrClosed)
	}

	record := fmt.Sprintf("%s : %s : %s\n", when.Format(s.timeFormat), submitUser, line)
	// flock, as C does (sudo_lock_file in do_logfile_sudo): O_APPEND alone keeps
	// writes from interleaving only up to PIPE_BUF, and an event line with a long
	// command can exceed that. A lock that cannot be had does not cost the
	// record: it is appended without one.
	//
	// The wait is counted from this event's arrival, so that those queued behind
	// a lock another process keeps do not each wait in turn, and again from the
	// last time the lock was had.
	since := arrived
	if s.locked.After(since) {
		since = s.locked
	}
	lockErr := lockBy(int(s.f.Fd()), since.Add(timeout), s.abandoned)
	if lockErr == nil {
		s.locked = time.Now()
		// Closing the file releases the lock should this fail.
		defer func() { _ = syscall.Flock(int(s.f.Fd()), syscall.LOCK_UN) }()
	}

	// What is left of a record that was only partly written stays as it is;
	// this one must not be read as its end.
	if s.midLine() {
		record = "\n" + record
	}
	n, err := s.f.WriteString(record)
	if n > 0 {
		s.torn = record[n-1] != '\n'
	}
	if err != nil {
		if n > 0 {
			return fmt.Errorf("logfile %s: event only partly written, %d of %d bytes: %w", s.path, n, len(record), err)
		}
		return fmt.Errorf("logfile %s: event not written: %w", s.path, err)
	}
	if lockErr != nil {
		return &deliveredError{fmt.Errorf("logfile %s: event written without the file lock: %w", s.path, lockErr)}
	}
	return nil
}

func (s *fileSink) close() error {
	s.turn <- struct{}{}
	defer func() { <-s.turn }()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
