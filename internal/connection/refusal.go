// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/refusal.go

package connection

import (
	"unicode/utf8"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// refusalReasonPrefix starts the reason of every alert that stands for a
// command this server would not record, so that operators can search for it.
const refusalReasonPrefix = "session refused by log server: "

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
