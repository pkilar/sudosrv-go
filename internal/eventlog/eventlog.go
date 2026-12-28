// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/eventlog.go

// Package eventlog emits sudo's EVENT log -- the one-line-per-command audit
// record saying who ran what, as distinct from this daemon's own operational
// log (slog) and from the I/O session transcripts under local_storage.
//
// sudo_logsrvd writes this stream by default, to syslog, at the authpriv
// facility (logsrvd/logsrvd_conf.c:919-934, 1706, 1834-1850). Sites migrating
// from it arrive with SIEM forwarders and syslog rules already written against
// that stream; without it the only central record of an accepted command is the
// on-disk session tree, which nothing is watching in real time.
//
// Conformance: docs/logsrvd-reference/ CONF-058 through CONF-064.
package eventlog

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// EventType selects the syslog priority and appears in JSON output.
type EventType string

const (
	Accept EventType = "accept"
	Reject EventType = "reject"
	Alert  EventType = "alert"
	Exit   EventType = "exit"
)

// Event is one audit record. Fields map onto C's struct eventlog; an empty
// string means "absent" and is omitted from the formatted line, matching C,
// which skips every NULL member of the record.
type Event struct {
	Type       EventType
	Time       time.Time
	SubmitUser string
	SubmitHost string
	TTYName    string
	RunChroot  string
	RunCwd     string
	RunUser    string
	RunGroup   string
	Command    string
	// RunArgv is the command's argument vector, argv[0] included. Nil means
	// the client sent none.
	RunArgv []string
	// RunEnv and SubmitEnv appear in JSON output only, as in C. An empty,
	// non-nil list is written as such; nil is omitted.
	RunEnv    []string
	SubmitEnv []string
	TSID      string // the server's log ID for the session, C's iolog_file
	// Offset is a sub-command's time since its session's I/O log began, C's
	// iolog_offset. Zero or negative means none.
	Offset    time.Duration
	Reason    string // reject/alert text
	ExitValue string
	Signal    string
}

// FromInfoMap builds an Event from the string-valued entries of a message's
// info_msgs. The caller sets the list-valued fields.
func FromInfoMap(t EventType, info map[string]string) *Event {
	return &Event{
		Type:       t,
		SubmitUser: info["submituser"],
		SubmitHost: info["submithost"],
		TTYName:    info["ttyname"],
		RunChroot:  info["runchroot"],
		RunCwd:     info["runcwd"],
		RunUser:    info["runuser"],
		RunGroup:   info["rungroup"],
		Command:    info["command"],
	}
}

// shortTTY drops a leading /dev/, as C does for sudo-format lines
// (lib/eventlog/eventlog.c, "Sudo-format logs use the short form of the
// ttyname").
func shortTTY(tty string) string {
	return strings.TrimPrefix(tty, "/dev/")
}

// escapeControl renders control characters as C does, in octal #0nn form
// (LBUF_ESC_CNTRL). Without this a command name containing a newline could
// forge additional log lines, which is the whole reason C escapes here. A byte
// that is not part of valid UTF-8 is written the same way, so that the record is
// text and still says which byte it was.
// EscapeControl is exported because logsh writes its own command-log records to
// syslog and must escape them identically. Duplicating this would risk the two
// drifting, and the consequence of getting it wrong is not cosmetic: an
// unescaped newline in a command lets a caller forge what reads as a second,
// entirely fabricated audit record.
func EscapeControl(s string) string { return escapeControl(s) }

func escapeControl(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			// A byte that is not part of valid UTF-8, shown the same way.
			fmt.Fprintf(&b, "#%03o", s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "#%03o", r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// offsetSuffix renders Offset after the TSID as new_logline does: "@seconds",
// with two decimals when the fraction exceeds a hundredth of a second.
func (e *Event) offsetSuffix() string {
	if e.TSID == "" || e.Offset <= 0 {
		return ""
	}
	seconds, nanos := e.Offset/time.Second, e.Offset%time.Second
	switch {
	case nanos > 10*time.Millisecond:
		return fmt.Sprintf("@%d.%02d", seconds, nanos/(10*time.Millisecond))
	case seconds != 0:
		return fmt.Sprintf("@%d", seconds)
	}
	return ""
}

// quoteEscaper is C's LBUF_ESC_QUOTE.
var quoteEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// escapeBlank is escapeControl plus C's LBUF_ESC_BLANK: a tab is already a
// control character, which leaves the space.
func escapeBlank(s string) string {
	return strings.ReplaceAll(escapeControl(s), " ", "#040")
}

// commandField renders the COMMAND value as new_logline does: the command path
// followed by argv[1:]. argv[0] is the invoked name, which the path stands for.
// Spaces in the path and in unquoted arguments are escaped, and an argument
// containing a space is single-quoted with its own quotes escaped, so the
// word boundaries survive and no argument can pass for another field.
func (e *Event) commandField() string {
	if e.Command == "" {
		return ""
	}
	if e.RunArgv == nil {
		return escapeControl(e.Command)
	}
	var b strings.Builder
	b.WriteString(escapeBlank(e.Command))
	for i := 1; i < len(e.RunArgv); i++ {
		arg := escapeControl(quoteEscaper.Replace(e.RunArgv[i]))
		b.WriteByte(' ')
		if strings.Contains(arg, " ") {
			b.WriteString("'" + arg + "'")
		} else {
			b.WriteString(arg)
		}
	}
	return b.String()
}

// SudoLine renders the event in sudo's traditional format: the semicolon-
// separated KEY=value sequence built by new_logline (lib/eventlog/eventlog.c).
// The submituser prefix is NOT included -- both sinks add it themselves, which
// is how C splits the work between new_logline and do_syslog_sudo /
// do_logfile_sudo.
func (e *Event) SudoLine() string {
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+"="+escapeControl(v))
		}
	}
	if e.Reason != "" {
		parts = append(parts, escapeControl(e.Reason))
	}
	add("HOST", e.SubmitHost)
	add("TTY", shortTTY(e.TTYName))
	add("CHROOT", e.RunChroot)
	add("PWD", e.RunCwd)
	add("USER", e.RunUser)
	add("GROUP", e.RunGroup)
	add("TSID", e.TSID+e.offsetSuffix())
	if e.ExitValue != "" {
		add("EXIT", e.ExitValue)
	}
	add("SIGNAL", e.Signal)
	// Last, and escaped by its own rules: whatever an argument contains stays
	// to the right of COMMAND=.
	if command := e.commandField(); command != "" {
		parts = append(parts, "COMMAND="+command)
	}
	return strings.Join(parts, " ; ")
}

// JSONLine renders the event as one compact JSON object.
//
// This is a deliberate divergence from C, whose log_format: json is currently an
// alias for json_pretty and rewrites the entire file as a single JSON object on
// every event (logsrvd/logsrvd_conf.c:936-954). That shape cannot be tailed,
// cannot be appended to by two processes, and cannot be shipped line-by-line --
// all three of which are what an event stream is for. One object per line is the
// format every log shipper already understands.
// Conformance: docs/logsrvd-reference/ CONF-059.
func (e *Event) JSONLine() string {
	rec := map[string]any{
		"event":     string(e.Type),
		"timestamp": e.Time.UTC().Format(time.RFC3339Nano),
	}
	for k, v := range map[string]string{
		"submituser": e.SubmitUser,
		"submithost": e.SubmitHost,
		"ttyname":    e.TTYName,
		"runchroot":  e.RunChroot,
		"runcwd":     e.RunCwd,
		"runuser":    e.RunUser,
		"rungroup":   e.RunGroup,
		"command":    e.Command,
		"tsid":       e.TSID,
		"reason":     e.Reason,
		"exit_value": e.ExitValue,
		"signal":     e.Signal,
	} {
		if v != "" {
			rec[k] = v
		}
	}
	for k, v := range map[string][]string{
		"runargv":   e.RunArgv,
		"runenv":    e.RunEnv,
		"submitenv": e.SubmitEnv,
	} {
		if v != nil {
			rec[k] = v
		}
	}
	if e.Offset > 0 {
		rec["iolog_offset"] = map[string]int64{
			"seconds":     int64(e.Offset / time.Second),
			"nanoseconds": int64(e.Offset % time.Second),
		}
	}
	// Only strings, string slices and integers, so marshalling cannot fail.
	b, _ := json.Marshal(EscapeInvalidUTF8Map(rec))
	return string(b)
}

// Logger is the process-wide event log. A nil sink discards everything, which
// is what log_type: none selects and also the state before Configure runs, so
// no call site has to nil-check.
type Logger struct {
	// mu orders Log against reconfiguration. Log holds it shared while it
	// writes; Commit and Close hold it exclusively to replace active, which they
	// get to do only once every write in flight has returned. The sink taken out
	// can therefore be closed without losing an event.
	mu     sync.RWMutex
	active *activeSink

	writeTimeout time.Duration // zero means sinkWriteTimeout
}

// replace installs next and returns what it replaces, which no Log is using by
// the time it is returned.
func (l *Logger) replace(next *activeSink) (previous *activeSink) {
	l.mu.Lock()
	defer l.mu.Unlock()
	previous, l.active = l.active, next
	return previous
}

// activeSink pairs the destination with the settings that shape what reaches it.
type activeSink struct {
	sink     sink
	format   string // "sudo" or "json"
	logExit  bool
	priority map[EventType]int // -1 disables that class, matching C's "none"
}

// Global is the process-wide event logger, in the same shape as metrics.Global.
// Configure installs a sink; until it does, Log discards.
var Global = &Logger{}

// Log emits one event. It goes on for as long as the destination takes data,
// and gives up once it has taken nothing for sinkWriteTimeout. It never returns
// an error: an audit stream that fails must not take down the session it is
// describing, which is also C's posture (a failed event log write warns and the
// command still runs). An event that was not delivered is written to the
// operational log, record and all, so that the audit line is not lost.
func (l *Logger) Log(e *Event) {
	record, err := l.write(e)
	if err == nil {
		return
	}
	if _, ok := errors.AsType[*deliveredError](err); ok {
		slog.Warn("Event log: an event was not written as intended",
			"error", err, "event", e.Type, "submituser", e.SubmitUser, "tsid", e.TSID)
		return
	}
	slog.Error("Event log: an event could not be delivered",
		"error", err, "event", e.Type, "submituser", EscapeInvalidUTF8(e.SubmitUser), "tsid", e.TSID,
		"event_time", e.Time.Format(time.RFC3339), "record", record)
}

// write hands e to the installed sink, holding off reconfiguration until the
// sink is done with it. record is the line handed over, empty if e is not one
// that is recorded.
func (l *Logger) write(e *Event) (record string, err error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	active := l.active
	if active == nil || active.sink == nil {
		return "", nil
	}
	if e.Type == Exit && !active.logExit {
		return "", nil
	}
	pri, ok := active.priority[e.Type]
	if !ok || pri < 0 {
		return "", nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	line := e.SudoLine()
	if active.format == "json" {
		line = e.JSONLine()
	}
	// The submituser comes straight from the client's AcceptMessage and reaches
	// both sinks as a bare prefix, so it has to be escaped here the way
	// SudoLine escapes every other field. Without this a submituser containing
	// a newline forges a complete second audit record. C escapes it in
	// do_syslog_sudo and do_logfile_sudo with the same LBUF_ESC_CNTRL used by
	// new_logline (lib/eventlog/eventlog.c, e6f482a8d).
	//
	// Escaping before the sink also makes splitSyslogLine budget against the
	// ESCAPED length, which is what C does (its maxlen subtracts
	// strlen(submituser) after escaping).
	// Only a sudo-format line may be broken up: the pieces of a JSON object
	// are not JSON, and C sends it in one message (do_syslog_json).
	// The sink counts the timeout from when it gets to this event, so one that
	// waited for a reconfiguration still has all of it for the new sink.
	timeout := cmp.Or(l.writeTimeout, sinkWriteTimeout)
	return line, active.sink.write(pri, escapeControl(e.SubmitUser), line, e.Time,
		active.format != FormatJSON, timeout)
}

// Close releases the current sink, after the writes in flight have returned.
// Safe to call when none is installed.
func (l *Logger) Close() error {
	active := l.replace(nil)
	if active == nil || active.sink == nil {
		return nil
	}
	return active.sink.close()
}
