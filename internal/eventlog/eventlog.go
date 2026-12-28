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
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	// NumberLists are the integer lists of an accept or reject, rungids and
	// submitgids among them, by the key the client sent. Only the JSON format
	// shows them.
	NumberLists map[string][]int64
	TSID        string // the server's log ID for the session, C's iolog_file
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
//
// Unlike C, which tests bytes with iscntrl, it also escapes the C1 controls
// (U+0080 to U+009F), byte by byte: a UTF-8 terminal obeys them as it does ESC
// sequences.
func EscapeControl(s string) string { return escapeControl(s) }

func escapeControl(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			// A byte that is not part of valid UTF-8, shown the same way.
			fmt.Fprintf(&b, "#%03o", s[i])
		case r < 0x20 || r >= 0x7f && r <= 0x9f:
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, "#%03o", c)
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// escapeField is escapeControl for a value that other fields follow or
// precede: it also keeps the value from holding the " ; " that divides them.
// A semicolon is written "#073" where it could be read as that separator, that
// is with a space or an end of the value on both sides of it. Others, and the
// command, which is last and runs to the end of the line, stay as C writes
// them. C escapes no semicolon at all.
func escapeField(s string) string {
	s = escapeControl(s)
	if !strings.Contains(s, ";") {
		return s
	}
	var b strings.Builder
	for i := range len(s) {
		if s[i] == ';' && (i == 0 || s[i-1] == ' ') && (i+1 == len(s) || s[i+1] == ' ') {
			b.WriteString("#073")
			continue
		}
		b.WriteByte(s[i])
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
			parts = append(parts, k+"="+escapeField(v))
		}
	}
	if e.Reason != "" {
		parts = append(parts, escapeField(e.Reason))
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
//
// The keys come in a fixed order, what the server wrote and what identifies the
// command first and the client's lists last, the longest at the end: a syslog
// daemon with a limit on message size cuts a record from its end.
// Conformance: docs/logsrvd-reference/ CONF-059.
func (e *Event) JSONLine() string {
	var rec jsonObject
	rec.add("event", string(e.Type))
	rec.add("timestamp", e.Time.UTC().Format(time.RFC3339Nano))
	rec.addString("tsid", e.TSID)
	if e.Offset > 0 {
		rec.add("iolog_offset", struct {
			Seconds     int64 `json:"seconds"`
			Nanoseconds int64 `json:"nanoseconds"`
		}{int64(e.Offset / time.Second), int64(e.Offset % time.Second)})
	}
	rec.addString("exit_value", e.ExitValue)
	rec.addString("signal", e.Signal)
	rec.addString("reason", e.Reason)
	rec.addString("submituser", e.SubmitUser)
	rec.addString("submithost", e.SubmitHost)
	rec.addString("runuser", e.RunUser)
	rec.addString("rungroup", e.RunGroup)
	rec.addString("command", e.Command)
	rec.addString("runchroot", e.RunChroot)
	rec.addString("runcwd", e.RunCwd)
	rec.addString("ttyname", e.TTYName)
	rec.addNumberLists(e.NumberLists)
	rec.addList("runargv", e.RunArgv)
	rec.addList("runenv", e.RunEnv)
	rec.addList("submitenv", e.SubmitEnv)
	rec.WriteByte('}')
	return string(EscapeJSONControls(rec.Bytes()))
}

// jsonKeys are the keys JSONLine writes itself. No list a client names can take
// one, whether or not this record has it.
var jsonKeys = []string{
	"event", "timestamp", "tsid", "iolog_offset", "exit_value", "signal", "reason",
	"submituser", "submithost", "runuser", "rungroup", "command", "runchroot",
	"runcwd", "ttyname", "runargv", "runenv", "submitenv",
}

// jsonObject builds a JSON object in the order its members are added.
type jsonObject struct{ bytes.Buffer }

// add writes one member. v is made of strings and integers only, so marshalling
// it cannot fail.
func (o *jsonObject) add(key string, v any) {
	separator := byte(',')
	if o.Len() == 0 {
		separator = '{'
	}
	o.WriteByte(separator)
	name, _ := json.Marshal(key)
	value, _ := json.Marshal(escapeValue(v))
	o.Write(name)
	o.WriteByte(':')
	o.Write(value)
}

func (o *jsonObject) addString(key, v string) {
	if v != "" {
		o.add(key, v)
	}
}

func (o *jsonObject) addList(key string, v []string) {
	if v != nil {
		o.add(key, v)
	}
}

// addNumberLists writes the client's integer lists, in order of their keys. A
// key that cannot be written as sent, being taken or not UTF-8, gets a number
// added to it rather than losing its list.
func (o *jsonObject) addNumberLists(lists map[string][]int64) {
	if len(lists) == 0 {
		return
	}
	named := make(map[string]any, len(lists))
	for key, list := range lists {
		named[key] = list
	}
	named = EscapeInvalidUTF8Map(named)
	taken := make(map[string]bool, len(jsonKeys)+len(named))
	for _, key := range jsonKeys {
		taken[key] = true
	}
	for key := range named {
		taken[key] = true
	}
	for _, key := range slices.Sorted(maps.Keys(named)) {
		name := key
		if slices.Contains(jsonKeys, key) {
			for n := 2; taken[name]; n++ {
				name = fmt.Sprintf("%s#%d", key, n)
			}
			taken[name] = true
		}
		o.add(name, named[key])
	}
}

// Logger is the process-wide event log. A nil sink discards everything, which
// is what log_type: none selects and also the state before Configure runs, so
// no call site has to nil-check.
type Logger struct {
	// mu guards active. It is never held while an event is written, so that no
	// event waits for a destination that is on its way out.
	mu     sync.RWMutex
	active *activeSink

	// reconfiguring is held by Commit, Close and Shutdown from replacing the
	// sink until the one replaced is done with, so that none of them returns
	// while another still has events to see to.
	reconfiguring sync.Mutex

	writeTimeout  time.Duration // zero means sinkWriteTimeout, and DrainTimeout
	reportTimeout time.Duration // zero means DrainReportTimeout

	failures atomic.Uint64 // events that did not reach their destination
	degraded LogLimiter    // warnings about events that did, imperfectly
}

// WriteFailures is the number of events that could not be delivered to their
// destination since the process started.
func (l *Logger) WriteFailures() uint64 {
	return l.failures.Load()
}

// replace installs next and returns what it replaces. Events may still be on
// their way to that one: see retire.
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

	writers sync.WaitGroup // the events on their way to sink
	mu      sync.Mutex
	pending map[*delivery]struct{} // the same events

	// The reporting of the events that did not reach sink, see report. The
	// channels are made with pending; the rest is guarded by mu.
	turn          chan struct{} // held while one is reported
	expired       chan struct{} // closed when a drain's time to report is up
	progress      chan struct{} // told when a stuck write has been reported
	draining      bool          // sink is being retired
	reportedBytes int           // of records reported in full while draining
}

// swap installs next and retires the sink it replaces. The caller holds
// reconfiguring.
func (l *Logger) swap(next *activeSink) error {
	return l.retire(l.replace(next), cmp.Or(l.writeTimeout, DrainTimeout))
}

// Global is the process-wide event logger, in the same shape as metrics.Global.
// Configure installs a sink; until it does, Log discards.
var Global = &Logger{}

// Log emits one event. It goes on for as long as the destination takes data,
// and gives up once it has taken nothing for sinkWriteTimeout, or once the
// destination is being replaced or closed and DrainTimeout has passed. It never
// returns an error: an audit stream that fails must not take down the session it
// is describing, which is also C's posture (a failed event log write warns and
// the command still runs). An event that was not delivered is written to the
// operational log, record and all, so that the audit line is not lost; while a
// destination is being replaced or closed that report is bounded, see
// DrainReportTimeout.
//
// Log returns once the event has been delivered or reported, or counted as not
// reported when a drain's time to report is up, so events logged
// one after another by one goroutine, as those of a session are, keep their
// order, across a reconfiguration too. Between goroutines there is none: while a
// replaced destination drains, new events already go to the new one.
func (l *Logger) Log(e *Event) {
	active, d := l.begin()
	if active == nil {
		return
	}
	// After the report, so that a shutdown does not end the process first.
	defer active.end(d)

	err := l.write(active, d, e)
	if err == nil {
		return
	}
	if _, ok := errors.AsType[*deliveredError](err); ok {
		// One condition, such as a lock held elsewhere, repeats this for
		// every event, and nothing is lost with a warning not written.
		if suppressed, ok := l.degraded.Allow(); ok {
			slog.Warn("Event log: an event was not written as intended",
				"error", err, "event", e.Type, "submituser", reported(EscapeInvalidUTF8(e.SubmitUser)), "tsid", e.TSID,
				"suppressed", suppressed)
		}
		return
	}
	l.report(active, d, err)
}

// write hands e to the sink of active, and leaves in d what a report of it
// would need. An event that is not one to record is not an error, and neither
// is one that was reported already, its write having been given up for stuck.
func (l *Logger) write(active *activeSink, d *delivery, e *Event) error {
	pri, ok := active.priority[e.Type]
	if e.Type == Exit && !active.logExit || !ok || pri < 0 {
		active.mu.Lock()
		defer active.mu.Unlock()
		d.delivered = true
		return nil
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
	user := escapeField(e.SubmitUser)
	if active.format == FormatJSON {
		// The name stands ahead of the object, on the same line.
		user = separatorEscaper.Replace(user)
	}
	timeout := cmp.Or(l.writeTimeout, sinkWriteTimeout)

	active.mu.Lock()
	d.eventType, d.submitUser, d.tsid, d.when, d.record = e.Type, e.SubmitUser, e.TSID, e.Time, line
	d.submitHost, d.command, d.argv = e.SubmitHost, e.Command, e.RunArgv
	d.writing = true
	active.mu.Unlock()

	err := active.sink.write(pri, user, line, e.Time,
		active.format != FormatJSON, timeout)

	active.mu.Lock()
	defer active.mu.Unlock()
	d.writing = false
	_, delivered := errors.AsType[*deliveredError](err)
	d.delivered = err == nil || delivered
	if d.reported {
		return nil
	}
	return err
}

// Close releases the current sink, once the events on their way to it have been
// delivered or given up, which takes DrainTimeout, DrainGrace and
// DrainReportTimeout at most. Safe to call when none is installed.
func (l *Logger) Close() error {
	l.reconfiguring.Lock()
	defer l.reconfiguring.Unlock()
	return l.swap(nil)
}
