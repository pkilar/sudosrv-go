// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/refusal.go

package connection

import (
	"errors"
	"fmt"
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
	switch clientMsg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf, *pb.ClientMessage_TtyoutBuf, *pb.ClientMessage_StdinBuf,
		*pb.ClientMessage_StdoutBuf, *pb.ClientMessage_StderrBuf,
		*pb.ClientMessage_WinsizeEvent, *pb.ClientMessage_SuspendEvent:
		h.recordIncomplete(cause)
		return
	}
	if info, what := h.describeRecord(clientMsg); what != "" {
		h.alertSession(info, refusalReasonPrefix+what+" not stored: "+cause)
	}
}

// journalledUnsealed reports whether err is that of a record which is in the
// relay journal, and so will be forwarded, although the journal could not be
// closed properly.
func journalledUnsealed(err error) bool {
	return errors.Is(err, relay.ErrNotSealed) || errors.Is(err, relay.ErrNotDurable)
}

// recordUnsealedJournal writes the alert that accompanies such a record, whose
// event-log record is written as usual. cause satisfies journalledUnsealed.
func (h *Handler) recordUnsealedJournal(clientMsg *pb.ClientMessage, cause error) {
	info, what := h.describeRecord(clientMsg)
	reason := unsealedRecordPrefix + what + " is stored and will be forwarded: "
	if errors.Is(cause, relay.ErrNotDurable) {
		reason = undurableRecordPrefix + what + " will be forwarded: "
	}
	h.alertSession(info, reason+cause.Error())
}

// describeRecord names what a reject, alert or exit said, for an alert about
// its storage, with the info the message carried. what is empty for any other
// message.
func (h *Handler) describeRecord(clientMsg *pb.ClientMessage) (info *eventInfo, what string) {
	switch m := clientMsg.Type.(type) {
	case *pb.ClientMessage_RejectMsg:
		info = newEventInfo(m.RejectMsg.GetInfoMsgs())
		what = fmt.Sprintf("reject (%s)", m.RejectMsg.GetReason())
		if h.session != nil {
			what = "sub-command " + what
		}
	case *pb.ClientMessage_AlertMsg:
		info = newEventInfo(m.AlertMsg.GetInfoMsgs())
		what = fmt.Sprintf("alert (%s)", m.AlertMsg.GetReason())
	case *pb.ClientMessage_ExitMsg:
		what = fmt.Sprintf("exit status %d", m.ExitMsg.GetExitValue())
		if signal := m.ExitMsg.GetSignal(); signal != "" {
			what = "exit by signal " + signal
		}
	}
	return info, what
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
