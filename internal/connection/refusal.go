// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/refusal.go

package connection

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"
)

// refusalReasonPrefix starts the reason of every alert that stands for a
// command this server would not record, so that operators can search for it.
const refusalReasonPrefix = "session refused by log server: "

const (
	// incompleteRecordPrefix starts the reason of the alert that says a
	// session's transcript stops short of what its command did.
	incompleteRecordPrefix = "session record incomplete: "

	// unsealedRecordPrefix starts the reason of the alert that says a session
	// is stored in full but could not be marked as complete.
	unsealedRecordPrefix = "session record not sealed: "

	// undurableRecordPrefix starts the reason of the alert that says a record
	// is held but may not survive a crash.
	undurableRecordPrefix = "session record may not be durable: "
)

// recordRefusal writes the event-log record of an AcceptMessage that is being
// answered with an error. Nothing else names the command then, and it may run
// all the same: sudo sends an event-only accept without waiting for an answer
// and by default ignores log errors.
//
// The record is an alert. It is not an accept, because the command was not
// stored, and not a reject, because sudo's policy allowed it. inSession says
// that the message arrived in a stored session, whose log ID the record then
// carries; otherwise there is no session to name, and the identity drawn for it
// is dropped so that nothing later can be logged against it.
func (h *Handler) recordRefusal(acceptMsg *pb.AcceptMessage, inSession bool, cause string) {
	if !inSession {
		h.logID, h.acceptInfo = "", nil
	}
	h.emitEvent(eventlog.Alert, refusedInfo(acceptMsg), refusalReasonPrefix+cause)
}

// recordUnstored writes the event-log record of a reject, alert or exit inside
// a session that could not be stored. Like a refused command it is an alert,
// carrying the session's log ID and the cause. What the message said goes into
// the reason, since it may now be recorded nowhere else. A sub-command's accept
// is left to recordRefusal. I/O has no event-log record of its own, so it is
// recordIncomplete that says the transcript lost some.
func (h *Handler) recordUnstored(clientMsg *pb.ClientMessage, cause string) {
	var (
		info *eventInfo
		what string
	)
	switch m := clientMsg.Type.(type) {
	case *pb.ClientMessage_RejectMsg:
		info = newEventInfo(m.RejectMsg.GetInfoMsgs())
		what = fmt.Sprintf("sub-command reject (%s)", m.RejectMsg.GetReason())
	case *pb.ClientMessage_AlertMsg:
		info = newEventInfo(m.AlertMsg.GetInfoMsgs())
		what = fmt.Sprintf("alert (%s)", m.AlertMsg.GetReason())
	case *pb.ClientMessage_ExitMsg:
		what = fmt.Sprintf("exit status %d", m.ExitMsg.GetExitValue())
		if signal := m.ExitMsg.GetSignal(); signal != "" {
			what = "exit by signal " + signal
		}
	case *pb.ClientMessage_TtyinBuf, *pb.ClientMessage_TtyoutBuf, *pb.ClientMessage_StdinBuf,
		*pb.ClientMessage_StdoutBuf, *pb.ClientMessage_StderrBuf,
		*pb.ClientMessage_WinsizeEvent, *pb.ClientMessage_SuspendEvent:
		h.recordIncomplete(cause)
		return
	default:
		return
	}
	// A relay journal that could not be sealed holds the record all the same.
	// The sentinel's text is matched at the start of the cause only, which no
	// client can choose.
	switch {
	case strings.HasPrefix(cause, relay.ErrNotSealed.Error()):
		h.alertSession(info, unsealedRecordPrefix+what+" is stored and will be forwarded: "+cause)
	case strings.HasPrefix(cause, relay.ErrNotDurable.Error()):
		h.alertSession(info, undurableRecordPrefix+what+" will be forwarded: "+cause)
	default:
		h.alertSession(info, refusalReasonPrefix+what+" not stored: "+cause)
	}
}

// recordIncomplete writes the one alert that says a session stopped being
// recorded: the first I/O, window size or suspend that could not be stored.
// Without it the event log would hold the accept and nothing else, as it does
// for a session still running.
func (h *Handler) recordIncomplete(cause string) {
	if h.reportedIncomplete {
		return
	}
	h.reportedIncomplete = true
	h.alertSession(nil, incompleteRecordPrefix+"I/O not stored: "+cause)
}

// recordUnsealed writes the alert that accompanies the exit of a session which
// is stored but could not be marked as complete.
func (h *Handler) recordUnsealed(cause string) {
	h.alertSession(nil, unsealedRecordPrefix+"the session is stored, but a restart of it would be refused "+
		"and its timing file is still writable: "+cause)
}

// alertSession writes an alert of the running session, naming its command where
// info, what the message itself carried, names nothing.
func (h *Handler) alertSession(info *eventInfo, reason string) {
	incomplete := false
	if info == nil || len(info.strings) == 0 {
		info = newEventInfo(nil)
		if h.acceptInfo != nil {
			info, incomplete = h.acceptInfo, h.acceptInfo.incomplete
		}
	}
	if incomplete {
		reason += "; " + incompleteEventReason
	}
	h.emitEvent(eventlog.Alert, info, reason)
}

// refusedInfo returns what the event log takes from a refused AcceptMessage.
// The message may have been refused for the size of one of its fields, so each
// string is cut to the bound an accepted one is held to.
func refusedInfo(acceptMsg *pb.AcceptMessage) *eventInfo {
	info := newEventInfo(acceptMsg.GetInfoMsgs())
	for key, value := range info.strings {
		if maxLen, bounded := protocol.InfoStringLimit(key); bounded {
			info.strings[key] = cutToBound(value, maxLen)
		}
	}
	return info
}

// cutToBound shortens s to at most maxLen bytes without splitting a character.
// Every byte it keeps is as it was, valid UTF-8 or not.
func cutToBound(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	// A character starts at most UTFMax-1 bytes before any byte of it.
	cut := maxLen
	for cut > maxLen-(utf8.UTFMax-1) && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
