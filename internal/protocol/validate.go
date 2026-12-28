// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/validate.go
package protocol

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// This file is the one place that decides whether a ClientMessage may be
// stored. The connection handler, the local store and the relay all ask it
// before they record or acknowledge anything, so a relay accepts nothing that
// the server it delivers to would refuse. A relay that acknowledged such a
// record would have the whole journal parked as *.rejected upstream, and
// everything after the record would never reach the central server.
//
// What it cannot know is how the other server is configured: an iolog_dir or
// iolog_file template that makes a path too long, a full disk.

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

// idMax is the exclusive upper bound on runuid/rungid, matching C's
// "numval < 0 || numval >= UINT_MAX". The bound is exclusive so (uid_t)-1,
// the "no such ID" sentinel, is refused.
const idMax = 4294967295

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

// ValidateInfoBounds applies the evlog_new bounds to the info list of an
// Accept, Reject or Alert message -- the message types C validates, since all
// of them build an eventlog record.
func ValidateInfoBounds(msgType string, infoMsgs []*pb.InfoMessage) error {
	for _, info := range infoMsgs {
		key := info.GetKey()
		if maxLen, bounded := infoStringLimits[key]; bounded {
			if n := len(info.GetStrval()); n > maxLen {
				return fmt.Errorf("%s: %s is %d bytes, limit is %d", msgType, key, n, maxLen)
			}
		}
		if key == "runuid" || key == "rungid" {
			// Only the run-as IDs, matching C. submituid/submitgid are stored
			// unchecked there, so they are left alone here too.
			if v := info.GetNumval(); v < 0 || v >= idMax {
				return fmt.Errorf("%s: %s is %d, must be 0 <= id < %d", msgType, key, v, idMax)
			}
		}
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
	if m.GetSubmitTime() == nil {
		return errors.New("AcceptMessage missing required submit_time")
	}
	// Only the accept that opens a session names its directory.
	if open == NoSession {
		return checkPathValues(m.GetInfoMsgs())
	}
	return nil
}

func validateReject(m *pb.RejectMessage) error {
	const msgType = "RejectMessage"
	if err := ValidateInfoBounds(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if err := requireInfo(msgType, m.GetInfoMsgs()); err != nil {
		return err
	}
	if m.GetSubmitTime() == nil {
		return errors.New("RejectMessage missing required submit_time")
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
	if m.GetAlertTime() == nil {
		return errors.New("AlertMessage missing required alert_time")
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
