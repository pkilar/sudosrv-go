// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func alertFor(reason string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 1700000000},
		Reason:    reason,
	}}}
}

// frames encodes messages as they appear on the wire, back to back.
func frames(t *testing.T, msgs ...*pb.ClientMessage) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := protocol.NewProcessor(nil, &buf)
	for _, msg := range msgs {
		if err := w.WriteClientMessage(msg); err != nil {
			t.Fatalf("encode %T: %v", msg.Type, err)
		}
	}
	return buf.Bytes()
}

// refusal is one way a session creation or restart can be turned down.
type refusal struct {
	name    string
	cfg     func(t *testing.T) *config.Config
	msg     *pb.ClientMessage
	prepare func(*Handler)
}

// assertRefusalRecorded checks an event log in sudo's format after the refusal
// of msg: a refused command leaves one line saying so, a refused restart, which
// names no command, leaves none.
func assertRefusalRecorded(t *testing.T, got string, msg *pb.ClientMessage) {
	t.Helper()
	if msg.GetAcceptMsg() == nil {
		if got != "" {
			t.Errorf("event log after a refused restart = %q, want nothing", got)
		}
		return
	}
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, refusalReasonPrefix) {
		t.Errorf("event log after a refused command = %q, want one line with %q", got, refusalReasonPrefix)
	}
}

// errorReplySession accepts the session and then answers it with an error
// reply without returning a Go error.
type errorReplySession struct{}

func (errorReplySession) HandleClientMessage(*pb.ClientMessage) (*pb.ServerMessage, error) {
	return &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "no more"}}, nil
}

func (errorReplySession) Close() error { return nil }

func refusals() []refusal {
	upstreamRequired := func(t *testing.T) *config.Config { return relayConfig(t.TempDir(), true) }
	return []refusal{
		{name: "relay I/O accept, upstream required", cfg: upstreamRequired, msg: acceptFrom("alice", true)},
		{name: "relay event-only accept, upstream required", cfg: upstreamRequired, msg: acceptFrom("alice", false)},
		{
			name: "relay I/O accept, factory refuses",
			cfg:  func(t *testing.T) *config.Config { return relayConfig(t.TempDir(), false) },
			msg:  acceptFrom("alice", true),
			prepare: func(h *Handler) {
				h.sessionFactories.newRelaySession = func(uuid.UUID, *pb.AcceptMessage, *config.RelayConfig) (SessionHandler, error) {
					return nil, relay.ErrUpstreamUnreachable
				}
			},
		},
		{name: "local I/O accept, store unusable", cfg: brokenLocalConfig, msg: acceptFrom("alice", true)},
		{name: "local event-only accept, store unusable", cfg: brokenLocalConfig, msg: acceptFrom("alice", false)},
		{name: "local restart, unknown session", cfg: templatedLocalConfig, msg: restartOf(missingLogID("no/such/session"))},
		{
			name: "relay restart, unknown session",
			cfg:  func(t *testing.T) *config.Config { return relayConfig(t.TempDir(), false) },
			msg:  restartOf(missingLogID("")),
		},
		{
			name: "session answers with an error reply",
			cfg:  templatedLocalConfig,
			msg:  acceptFrom("alice", true),
			prepare: func(h *Handler) {
				h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
					return errorReplySession{}, nil
				}
			},
		},
	}
}

// TestRefusedSessionEndsTheExchange pins that an error reply is the last thing
// a connection does: it is closed, a following message is not processed, and
// nothing of the refused session stays behind. Sending the follow-up in the
// same write as the refused message covers a client that does not wait.
func TestRefusedSessionEndsTheExchange(t *testing.T) {
	followUps := []struct {
		name string
		msg  *pb.ClientMessage
	}{
		{"reject", rejectFor("after the refusal")},
		{"alert", alertFor("after the refusal")},
		{"second accept", acceptFrom("mallory", false)},
		{"restart", restartOf(missingLogID(""))},
	}
	for _, tc := range refusals() {
		for _, followUp := range followUps {
			for _, pipelined := range []bool{false, true} {
				name := tc.name + " then " + followUp.name
				if pipelined {
					name += " in one write"
				}
				passed := t.Run(name, func(t *testing.T) {
					events := eventLogToFile(t, true)
					cfg := tc.cfg(t)
					lh := startHandler(t, cfg, tc.prepare)
					failPromptly(t, lh)

					written := make(chan error, 1)
					if pipelined {
						wire := frames(t, tc.msg, followUp.msg)
						go func() {
							_, err := lh.conn.Write(wire)
							written <- err
						}()
					} else {
						lh.send(t, tc.msg)
					}
					if got := lh.reply(t).GetError(); got == "" {
						t.Fatal("no error reply to the refused message")
					}
					lh.expectClosed(t)
					lh.expectReturned(t)
					if pipelined {
						// The pipe reports the unread remainder, if any.
						if err := <-written; err != nil && !errors.Is(err, io.ErrClosedPipe) {
							t.Fatalf("Write: %v", err)
						}
					} else if err := lh.client.WriteClientMessage(followUp.msg); !errors.Is(err, io.ErrClosedPipe) {
						t.Fatalf("writing after the refusal: err = %v, want %v", err, io.ErrClosedPipe)
					}

					got := events()
					assertRefusalRecorded(t, got, tc.msg)
					if strings.Contains(got, "after the refusal") || strings.Contains(got, "mallory") {
						t.Errorf("event log records the message sent after the refusal: %q", got)
					}
					if n := lh.registry.Len(); n != 0 {
						t.Errorf("registry holds %d sessions, want 0", n)
					}
					if cfg.Server.Mode == "local" {
						if got := recordReasons(t, cfg.LocalStorage.LogDirectory); len(got) != 0 {
							t.Errorf("records after a refused session: %v", got)
						}
					}
				})
				if !passed {
					// The others would each wait out the same deadline.
					t.FailNow()
				}
			}
		}
	}
}

// TestUndeliverableRefusalStillEndsTheExchange covers a client that is gone
// before the error reply can be written.
func TestUndeliverableRefusalStillEndsTheExchange(t *testing.T) {
	events := eventLogToFile(t, true)
	lh := startHandler(t, relayConfig(t.TempDir(), true), nil)

	msg := acceptFrom("alice", false)
	lh.send(t, msg)
	if err := lh.conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lh.expectReturned(t)

	assertRefusalRecorded(t, events(), msg)
}

// TestUpstreamRefusalKeepsNoSessionIdentity pins that the ID drawn for a
// refused command does not survive the refusal, so nothing can be logged
// against a session that never existed.
func TestUpstreamRefusalKeepsNoSessionIdentity(t *testing.T) {
	for _, expectIobufs := range []bool{true, false} {
		conn, peer := net.Pipe()
		t.Cleanup(func() { _, _ = conn.Close(), peer.Close() })
		h := NewHandler(conn, relayConfig(t.TempDir(), true))
		resp, err := h.processMessage(acceptFrom("alice", expectIobufs))
		if err != nil || resp.GetError() == "" {
			t.Fatalf("expectIobufs=%t: got reply %v, err %v; want an error reply", expectIobufs, resp, err)
		}
		if h.logID != "" || h.acceptInfo != nil || h.session != nil {
			t.Errorf("expectIobufs=%t: kept logID=%q acceptInfo=%v session=%v",
				expectIobufs, h.logID, h.acceptInfo, h.session)
		}
	}
}

// TestAcceptedSessionStaysOpenAfterItsReply is the legitimate neighbour of the
// refusal: a log_id reply does not end the exchange.
func TestAcceptedSessionStaysOpenAfterItsReply(t *testing.T) {
	events := eventLogToFile(t, false)
	lh := startHandler(t, templatedLocalConfig(t), nil)

	lh.send(t, acceptFrom("alice", true))
	if lh.reply(t).GetLogId() == "" {
		t.Fatal("no log_id reply")
	}
	lh.send(t, alertFor("still connected"))
	lh.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}})
	lh.reply(t) // final commit_point
	lh.expectClosed(t)
	lh.expectReturned(t)
	if events() == "" {
		t.Error("accepted command left no event")
	}
}
