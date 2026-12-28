// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/validate.go
package protocol

import (
	"errors"
	"fmt"
	"math"
	"path"
	"slices"
	"strings"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// This file is the one place that decides whether a ClientMessage may be
// stored. The connection handler, the local store and the relay all ask it
// before they record or acknowledge anything, so a relay applies to a message
// every rule this server applies to the same message itself. That matters
// because a record the upstream refuses parks the whole journal as
// *.rejected, and everything after the record never reaches the central
// server.
//
// It is not a promise that the upstream will accept what the relay accepted.
// Another version or implementation of the server may have other rules, and
// nothing here can know the upstream's iolog_dir and iolog_file templates or
// the state of its disk.

// ErrNoMessage refuses a ClientMessage of no known type.
var ErrNoMessage = errors.New("ClientMessage carries no message of a known type")

// SessionKind says what a connection has open, which decides what a message
// may be.
type SessionKind int

const (
	// NoSession is a connection that has not accepted a command: an
	// AcceptMessage opens one, a RejectMessage or AlertMessage is a record by
	// itself.
	NoSession SessionKind = iota
	// IOSession records terminal or pipe I/O (expect_iobufs).
	IOSession
	// EventSession is an accepted command whose I/O is not recorded.
	EventSession
)

// Upper bounds on the info values a client may send, from C's evlog_new
// (logsrvd/iolog_writer.c, upstream 5e3b8b04a). The limits are inclusive: 255
// bytes of user name is accepted, 256 is refused. They are documented in
// sudo_logsrv.proto(5), so a conforming client already respects them; refusing
// the rest keeps an oversized value out of the path expander, the event line
// and log.json rather than letting it through to produce an ENAMETOOLONG or a
// multi-kilobyte audit record.
const (
	LoginNameMax = 255  // user and group names
	HostNameMax  = 1023 // host names
	PathMax      = 4095 // paths and other long strings
)

// infoStringLimits maps an info key to its maximum length in bytes. Keys that
// are absent are unbounded, which is what C does too -- it bounds only the
// values that reach a log line or a path.
var infoStringLimits = map[string]int{
	"command":     PathMax,
	"runchroot":   PathMax,
	"runcwd":      PathMax,
	"source":      PathMax,
	"submitcwd":   PathMax,
	"ttyname":     PathMax,
	"submithost":  HostNameMax,
	"runuser":     LoginNameMax,
	"rungroup":    LoginNameMax,
	"submituser":  LoginNameMax,
	"submitgroup": LoginNameMax,
}

// Upper bounds on the shape of an info list, which C leaves to the message size
// limit. sudo sends about twenty entries and logsh under forty, whatever the
// size of the environment, which travels as one list under one key; the
// longest key either sends is under 30 bytes.
const (
	// InfoEntriesMax is the most entries an info list may hold. It counts what
	// the client sent: whatever adds to a list has to stop there.
	InfoEntriesMax = 1024
	infoKeyMax     = 255
)

// infoType is the value type a known info key must carry.
type infoType int

const (
	anyInfo infoType = iota // a key nothing reads by name
	stringInfo
	numberInfo
	stringListInfo
)

func (t infoType) String() string {
	switch t {
	case stringInfo:
		return "a string"
	case numberInfo:
		return "a number"
	case stringListInfo:
		return "a list of strings"
	default:
		return "any value"
	}
}

// infoTypes are the info keys that are read by name, as evlog_new reads them
// (logsrvd/iolog_writer.c) and as sudoreplay reads them back from log.json
// (lib/eventlog/parse_json.c, evlog_json_keys). Every key is copied into
// log.json as it was sent, and sudoreplay gives up on the whole file, and
// leaves the session out of its list, over one of these with another type.
var infoTypes = map[string]infoType{
	"columns":         numberInfo,
	"command":         stringInfo,
	"lines":           numberInfo,
	"runargv":         stringListInfo,
	"runchroot":       stringInfo,
	"runcwd":          stringInfo,
	"runenv":          stringListInfo,
	"runenv_override": stringListInfo,
	"rungid":          numberInfo,
	"rungroup":        stringInfo,
	"runuid":          numberInfo,
	"runuser":         stringInfo,
	"source":          stringInfo,
	"submitcwd":       stringInfo,
	"submitenv":       stringListInfo,
	"submitgroup":     stringInfo,
	"submithost":      stringInfo,
	"submituser":      stringInfo,
	"ttyname":         stringInfo,
}

// serverInfoKeys are the members this server, or sudo_logsrvd (logsrvd_local.c,
// reserved_json_keys), writes into a stored record itself. A client that could
// send one would be writing the server's part of the record: an exit status
// for a command that has not ended, a log_id, an address.
var serverInfoKeys = map[string]bool{
	// log.json
	"dumped_core": true, "event_type": true, "exit_value": true,
	"expect_iobufs": true, "iolog_file": true, "iolog_offset": true,
	"iolog_path": true, "peeraddr": true, "reason": true, "run_time": true,
	"server_compressed": true, "server_log_id": true, "server_peer": true, "server_time": true, "signal": true,
	"submit_time": true, "timestamp": true, "uuid": true,
	// events.jsonl
	"alert_time": true, "received_at": true, "type": true,
}

// idMax is the exclusive upper bound on runuid/rungid, matching C's
// "numval < 0 || numval >= UINT_MAX". The bound is exclusive so (uid_t)-1,
// the "no such ID" sentinel, is refused.
const idMax int64 = 4294967295

// requiredInfoKeys are the values without which C cannot build an eventlog
// record (evlog_new, "Check for required settings").
var requiredInfoKeys = []string{"submituser", "submithost", "runuser", "command"}

// pathInfoKeys are the values an iolog_dir or iolog_file escape can put into a
// path.
var pathInfoKeys = map[string]bool{
	"command": true, "submithost": true,
	"submituser": true, "submituid": true, "submitgroup": true, "submitgid": true,
	"runuser": true, "runuid": true, "rungroup": true, "rungid": true,
}

// suspendSignals are the signal names a CommandSuspend may carry, without the
// SIG prefix, matching C sudo_logsrvd.
var suspendSignals = map[string]bool{
	"STOP": true, "TSTP": true, "CONT": true, "TTIN": true, "TTOU": true,
}

// An ExitMessage's signal is a short name from the client's system, which C
// restricts by length and alphabet (logsrvd/logsrvd.c, handle_exit).
// windowSizeMax bounds the rows and columns of a ChangeWindowSize. C refuses
// only negative ones; a terminal's size is a pair of 16-bit numbers.
const windowSizeMax = 65535

const (
	exitSignalMax      = 10
	exitSignalAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ+-0123456789"
)

// InfoStringLimit returns the longest string accepted for an info key, and
// whether the key is bounded at all.
func InfoStringLimit(key string) (int, bool) {
	maxLen, bounded := infoStringLimits[key]
	return maxLen, bounded
}

// ValidateClientMessage reports why msg must be refused on a connection with
// open, or nil if it may be stored. It does not check that the message is
// allowed in the connection's state; that is the caller's state machine.
func ValidateClientMessage(msg *pb.ClientMessage, open SessionKind) error {
	switch event := msg.GetType().(type) {
	case *pb.ClientMessage_AcceptMsg:
		return validateAccept(event.AcceptMsg, open)
	case *pb.ClientMessage_RejectMsg:
		return validateReject(event.RejectMsg)
	case *pb.ClientMessage_AlertMsg:
		return validateAlert(event.AlertMsg)
	case *pb.ClientMessage_RestartMsg:
		return validateRestart(event.RestartMsg)
	case *pb.ClientMessage_ExitMsg:
		return validateExit(event.ExitMsg)
	case *pb.ClientMessage_HelloMsg:
		if event.HelloMsg.GetClientId() == "" {
			return errors.New("ClientHello missing required client_id")
		}
		return nil
	case *pb.ClientMessage_TtyinBuf:
		return validateIoBuffer(event.TtyinBuf, open)
	case *pb.ClientMessage_TtyoutBuf:
		return validateIoBuffer(event.TtyoutBuf, open)
	case *pb.ClientMessage_StdinBuf:
		return validateIoBuffer(event.StdinBuf, open)
	case *pb.ClientMessage_StdoutBuf:
		return validateIoBuffer(event.StdoutBuf, open)
	case *pb.ClientMessage_StderrBuf:
		return validateIoBuffer(event.StderrBuf, open)
	case *pb.ClientMessage_WinsizeEvent:
		return validateWinsize(event.WinsizeEvent, open)
	case *pb.ClientMessage_SuspendEvent:
		return validateSuspend(event.SuspendEvent, open)
	default:
		return ErrNoMessage
	}
}

// ValidateInfoBounds reports why the info list of an Accept, Reject or Alert
// message -- the message types that build an eventlog record -- cannot be
// stored: too many entries, a key that is too long, repeated, cut short by a
// NUL or owned by the server, or a string over its length limit.
//
// An entry that only cannot be recorded -- no value, a value of another type
// than its key has, a number outside its range -- is not refused. As C's
// evlog_new does, it is left out of the record (see RecordedInfo), which then
// says what it would have said had the client not sent it. It still counts
// here: a key repeated with no value is as much a repeat as any other.
func ValidateInfoBounds(msgType string, infoMsgs []*pb.InfoMessage) error {
	if n := len(infoMsgs); n > InfoEntriesMax {
		return fmt.Errorf("%s: %d info entries, limit is %d", msgType, n, InfoEntriesMax)
	}
	seen := make(map[string]bool, len(infoMsgs))
	for _, info := range infoMsgs {
		key := info.GetKey()
		switch {
		case len(key) > infoKeyMax:
			return fmt.Errorf("%s: info key is %d bytes, limit is %d", msgType, len(key), infoKeyMax)
		// sudoreplay's parser ends a name at a NUL, so "columns\x00x" would
		// be read as columns and escape the rules for it.
		case strings.ContainsRune(key, 0):
			return fmt.Errorf("%s: info key %q contains a NUL byte", msgType, key)
		// Readers differ on which of two values wins, so the event line and
		// log.json could say different things.
		case seen[key]:
			return fmt.Errorf("%s: info key %q is sent twice", msgType, key)
		case serverInfoKeys[key]:
			return fmt.Errorf("%s: info key %q is set by the server", msgType, key)
		}
		seen[key] = true
		if err := checkInfoValue(key, info); err != nil {
			return fmt.Errorf("%s: %w", msgType, err)
		}
	}
	return nil
}

// checkInfoValue refuses a string over the limit of its key, as C does.
func checkInfoValue(key string, info *pb.InfoMessage) error {
	value, isString := info.GetValue().(*pb.InfoMessage_Strval)
	if !isString {
		return nil
	}
	if maxLen, bounded := infoStringLimits[key]; bounded && len(value.Strval) > maxLen {
		return fmt.Errorf("%s is %d bytes, limit is %d", key, len(value.Strval), maxLen)
	}
	return nil
}

// recordable reports whether an info entry goes into a record. One without a
// value does not, and a key that is read by name takes only a value of its own
// type and range: log.json holding another makes sudoreplay give up on the
// whole file.
func recordable(info *pb.InfoMessage) bool {
	key := info.GetKey()
	want := infoTypes[key]
	switch value := info.GetValue().(type) {
	case nil:
		return false
	case *pb.InfoMessage_Strval:
		return want == anyInfo || want == stringInfo
	case *pb.InfoMessage_Numval:
		return want == anyInfo || want == numberInfo && numberInRange(key, value.Numval)
	case *pb.InfoMessage_Strlistval:
		return want == anyInfo || want == stringListInfo
	default:
		return want == anyInfo
	}
}

func numberInRange(key string, v int64) bool {
	switch key {
	// sudoreplay refuses a terminal size outside this range.
	case "lines", "columns":
		return v >= 1 && v <= math.MaxInt32
	// Only the run-as IDs, matching C. submituid/submitgid are unknown to it
	// and left alone here too.
	case "runuid", "rungid":
		return v >= 0 && v < idMax
	}
	return true
}

// RecordedInfo returns the entries of an info list that go into a record.
// Everything that stores or reports what a client sent reads the list through
// this. The message itself is left as it was, so that a relay journals and
// forwards exactly what the client sent.
func RecordedInfo(infos []*pb.InfoMessage) []*pb.InfoMessage {
	return slices.DeleteFunc(slices.Clone(infos), func(info *pb.InfoMessage) bool { return !recordable(info) })
}

// IgnoredInfoKeys returns the keys of the entries of msg that RecordedInfo
// leaves out, for the caller to report.
func IgnoredInfoKeys(msg *pb.ClientMessage) []string {
	var infos []*pb.InfoMessage
	switch event := msg.GetType().(type) {
	case *pb.ClientMessage_AcceptMsg:
		infos = event.AcceptMsg.GetInfoMsgs()
	case *pb.ClientMessage_RejectMsg:
		infos = event.RejectMsg.GetInfoMsgs()
	case *pb.ClientMessage_AlertMsg:
		infos = event.AlertMsg.GetInfoMsgs()
	}
	var keys []string
	for _, info := range infos {
		if !recordable(info) {
			keys = append(keys, info.GetKey())
		}
	}
	return keys
}

// checkEventTime requires the time of an event to be present and normalised,
// like every other TimeSpec.
func checkEventTime(msgType, field string, ts *pb.TimeSpec) error {
	if ts == nil {
		return fmt.Errorf("%s missing required %s", msgType, field)
	}
	if !validTimeSpec(ts) {
		return fmt.Errorf("%s: invalid %s [%d, %d]", msgType, field, ts.GetTvSec(), ts.GetTvNsec())
	}
	return nil
}

func requireInfo(msgType string, infoMsgs []*pb.InfoMessage) error {
	for _, key := range requiredInfoKeys {
		found := false
		for _, info := range infoMsgs {
			if info.GetKey() == key && info.GetStrval() != "" {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s missing required field: %s", msgType, key)
		}
	}
	return nil
}

// checkPathValues refuses a value that is by itself a ".." path component. The
// escapes replace "/", so nothing else a client sends can become one.
func checkPathValues(infoMsgs []*pb.InfoMessage) error {
	for _, info := range infoMsgs {
		key, value := info.GetKey(), info.GetStrval()
		if !pathInfoKeys[key] {
			continue
		}
		// %{command} expands to the base name of the command.
		if value == ".." || (key == "command" && path.Base(value) == "..") {
			return fmt.Errorf("AcceptMessage: %s cannot be part of a path: %q", key, value)
		}
	}
	return nil
}

func validateAccept(m *pb.AcceptMessage, open SessionKind) error {
	const msgType = "AcceptMessage"
	if err := ValidateInfoBounds(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if err := requireInfo(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if err := checkEventTime(msgType, "submit_time", m.GetSubmitTime()); err != nil {
		return err
	}
	// A sub-command's accept opens no directory and needs no argv.
	if open != NoSession {
		return nil
	}
	// sudo_logsrvd 1.9.17p2 crashes on an I/O session without runargv, which
	// sudo always sends. A relay that journalled one would take its upstream
	// down, and then send it again for ever.
	// An empty list is no better: 1.9.17 reads the second element of the
	// vector without looking for the first (lib/iolog/iolog_loginfo.c).
	if m.GetExpectIobufs() && !hasArgv(m.GetInfoMsgs()) {
		return errors.New("AcceptMessage missing required field: runargv")
	}
	return checkPathValues(RecordedInfo(m.GetInfoMsgs()))
}

// hasArgv reports whether runargv is a list of at least one string.
func hasArgv(infoMsgs []*pb.InfoMessage) bool {
	return slices.ContainsFunc(infoMsgs, func(info *pb.InfoMessage) bool {
		return info.GetKey() == "runargv" && len(info.GetStrlistval().GetStrings()) > 0
	})
}

func validateReject(m *pb.RejectMessage) error {
	const msgType = "RejectMessage"
	if err := ValidateInfoBounds(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if err := requireInfo(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if err := checkEventTime(msgType, "submit_time", m.GetSubmitTime()); err != nil {
		return err
	}
	if m.GetReason() == "" {
		return errors.New("RejectMessage missing required reason")
	}
	return nil
}

// validateAlert requires the info values only of an alert that carries any,
// as C does (logsrvd/logsrvd_local.c, store_alert_local).
func validateAlert(m *pb.AlertMessage) error {
	const msgType = "AlertMessage"
	if err := ValidateInfoBounds(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if len(m.GetInfoMsgs()) > 0 {
		if err := requireInfo(msgType, m.GetInfoMsgs()); err != nil {
			return err
		}
	}
	if err := checkEventTime(msgType, "alert_time", m.GetAlertTime()); err != nil {
		return err
	}
	if m.GetReason() == "" {
		return errors.New("AlertMessage missing required reason")
	}
	return nil
}

func validateRestart(m *pb.RestartMessage) error {
	if m.GetLogId() == "" {
		return errors.New("RestartMessage missing required log_id")
	}
	// The same rule as validTimeSpec, saying which part broke it.
	rp := m.GetResumePoint()
	switch {
	case rp == nil:
		return errors.New("resume_point is missing")
	case rp.GetTvSec() < 0:
		return fmt.Errorf("resume_point has negative seconds %d", rp.GetTvSec())
	case rp.GetTvNsec() < 0 || rp.GetTvNsec() >= int32(time.Second):
		return fmt.Errorf("resume_point has nanoseconds %d out of range", rp.GetTvNsec())
	}
	return nil
}

func validateExit(m *pb.ExitMessage) error {
	if v := m.GetExitValue(); v < 0 {
		return fmt.Errorf("invalid ExitMessage: exit_value %d is negative", v)
	}
	signal := m.GetSignal()
	if len(signal) > exitSignalMax || strings.Trim(signal, exitSignalAlphabet) != "" {
		return fmt.Errorf("invalid ExitMessage: signal %q", signal)
	}
	// run_time is optional: sudo_sendlog omits it for logs that predate it.
	if rt := m.GetRunTime(); rt != nil && !validTimeSpec(rt) {
		return fmt.Errorf("invalid ExitMessage: run_time [%d, %d]", rt.GetTvSec(), rt.GetTvNsec())
	}
	return nil
}

// validTimeSpec reports whether ts is a delay the protocol permits: present,
// non-negative and with nanoseconds normalised into [0, 1e9). Mirrors C's
// valid_timespec() macro (logsrvd/logsrvd.h).
func validTimeSpec(ts *pb.TimeSpec) bool {
	return ts != nil && ts.GetTvSec() >= 0 && ts.GetTvNsec() >= 0 && ts.GetTvNsec() < int32(time.Second)
}

// validateIoBuffer refuses a buffer without data or with a delay that is not a
// normalised non-negative timespec, as C's handle_iobuf does. The delay reaches
// the timing file verbatim, and sudoreplay stops at a line it cannot parse, so
// every record after it would be unreplayable. Conformance: PROTO-027.
func validateIoBuffer(buf *pb.IoBuffer, open SessionKind) error {
	if open == EventSession {
		return errors.New("invalid IoBuffer: the session records no I/O")
	}
	if len(buf.GetData()) == 0 || !validTimeSpec(buf.GetDelay()) {
		return errors.New("invalid IoBuffer")
	}
	return nil
}

func validateWinsize(m *pb.ChangeWindowSize, open SessionKind) error {
	if open == EventSession {
		return errors.New("invalid ChangeWindowSize: the session records no I/O")
	}
	if m.GetDelay() == nil {
		return errors.New("missing delay in ChangeWindowSize event")
	}
	// Both reach the timing file as they are; sudoreplay reads no negative
	// number there and stops replaying at the line.
	rows, cols := m.GetRows(), m.GetCols()
	if !validTimeSpec(m.GetDelay()) || rows < 0 || rows > windowSizeMax || cols < 0 || cols > windowSizeMax {
		return errors.New("invalid ChangeWindowSize")
	}
	return nil
}

func validateSuspend(m *pb.CommandSuspend, open SessionKind) error {
	if open == EventSession {
		return errors.New("invalid CommandSuspend: the session records no I/O")
	}
	if m.GetDelay() == nil {
		return errors.New("missing delay in CommandSuspend event")
	}
	if !validTimeSpec(m.GetDelay()) {
		return errors.New("invalid CommandSuspend")
	}
	if !suspendSignals[m.GetSignal()] {
		return fmt.Errorf("invalid CommandSuspend signal: %q", m.GetSignal())
	}
	return nil
}
