// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"errors"
	"io"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// The errors sudo_logsrvd sends for a message its state does not allow, spelled
// out from logsrvd/logsrvd.c rather than taken from the server.
const (
	wireStateError   = "state machine error"
	wireProtocol     = "protocol error"
	wireUnrecognized = "unrecognized ClientMessage type"
)

// matrixMessages is one well-formed message of every type.
func matrixMessages() map[string]*pb.ClientMessage {
	delay := &pb.TimeSpec{TvSec: 1}
	messages := map[string]*pb.ClientMessage{
		"hello":             {Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "sudo"}}},
		"I/O accept":        acceptOf(at, true, validInfo()),
		"event-only accept": acceptOf(at, false, validInfo()),
		"reject":            rejectOf(at, "no", validInfo()),
		"alert":             alertOf(at, "why", validInfo()),
		"exit":              exitOf(0, ""),
		"restart":           restartOf(missingLogID("")),
		"winsize":           winsizeOf(delay, 24, 80),
		"suspend":           suspendOf(delay, "TSTP"),
		"no type":           {},
	}
	for _, stream := range secIoBuffers {
		messages[stream.name] = stream.wrap(secValidBuffer())
	}
	return messages
}

// matrixReplies says what answers each message of matrixMessages in one state:
// the error named for it, the error others if it is not named, and no error at
// all if that is "".
type matrixReplies struct {
	named  map[string]string
	others string
}

func (m matrixReplies) want(message string) string {
	if reply, ok := m.named[message]; ok {
		return reply
	}
	return m.others
}

func ioMessages(reply string, named map[string]string) map[string]string {
	named["winsize"], named["suspend"] = reply, reply
	for _, stream := range secIoBuffers {
		named[stream.name] = reply
	}
	return named
}

// Every message type against every state a connection can be read in, with the
// reply logsrvd.c gives: handle_client_message and the guard at the top of each
// handler. A refusal closes the connection.
func TestStateMachineMatrix(t *testing.T) {
	// INITIAL takes hello, accept, reject, alert and restart. The restart names
	// no log, so it is refused further on, for that.
	initial := matrixReplies{named: ioMessages(wireStateError, map[string]string{
		"exit":    wireStateError,
		"restart": "Internal Server Error",
		"no type": wireUnrecognized,
	})}
	running := matrixReplies{named: map[string]string{
		"hello":   wireStateError,
		"restart": wireStateError,
		"no type": wireUnrecognized,
	}}
	// A session without an I/O log stays one whatever its sub-commands ask for.
	withoutIOLog := matrixReplies{named: ioMessages(wireProtocol, map[string]string{
		"hello":   wireStateError,
		"restart": wireStateError,
		"no type": wireUnrecognized,
	})}
	finished := matrixReplies{others: wireStateError, named: map[string]string{"no type": wireUnrecognized}}

	states := []struct {
		name string
		// reach are the messages that lead to the state, and answered how many
		// replies the first of them draws. The rest draw none.
		reach    []*pb.ClientMessage
		answered int
		replies  matrixReplies
	}{
		{"initial", nil, 0, initial},
		{"initial after hello", []*pb.ClientMessage{matrixMessages()["hello"]}, 1, initial},
		{"running", []*pb.ClientMessage{acceptOf(at, true, validInfo())}, 1, running},
		{"running after an event-only sub-command",
			[]*pb.ClientMessage{acceptOf(at, true, validInfo()), acceptOf(at, false, validInfo())}, 1, running},
		{"running without I/O log", []*pb.ClientMessage{acceptOf(at, false, validInfo())}, 0, withoutIOLog},
		{"running without I/O log after an I/O sub-command",
			[]*pb.ClientMessage{acceptOf(at, false, validInfo()), acceptOf(at, true, validInfo())}, 0, withoutIOLog},
		{"finished by a reject", []*pb.ClientMessage{rejectOf(at, "no", validInfo())}, 0, finished},
		{"finished by an alert", []*pb.ClientMessage{alertOf(at, "why", validInfo())}, 0, finished},
	}

	for _, mode := range []string{"local", "relay"} {
		for _, state := range states {
			for name, message := range matrixMessages() {
				want := state.replies.want(name)
				t.Run(mode+"/"+state.name+"/"+name, func(t *testing.T) {
					dir := t.TempDir()
					lh := startHandler(t, validationConfig(t, mode, dir), lingerLong)
					failPromptly(t, lh)
					for i, m := range state.reach {
						lh.send(t, m)
						if i > 0 {
							continue
						}
						for range state.answered {
							if reply := lh.reply(t); reply.GetError() != "" {
								t.Fatalf("reaching the state: %q", reply.GetError())
							}
						}
					}
					if got := refusalOf(t, lh, message, name == "exit"); got != want {
						t.Errorf("error reply = %q, want %q", got, want)
					}
					// A message refused before any session leaves nothing behind.
					if state.answered == 0 && len(state.reach) == 0 && want != "" {
						if stored := storedFiles(t, dir); len(stored) != 0 {
							t.Errorf("stored %v for a refused message", stored)
						}
					}
				})
			}
		}
	}
}

// refusalOf sends message and returns the error that refuses it, "" if it is
// taken, after which the connection must be closed. Most messages taken draw no
// reply, so a message with no type follows each: it is refused in every state,
// and its refusal coming first shows that nothing else was. ends says the
// message ends the exchange if taken, so that nothing after it is read.
func refusalOf(t *testing.T, lh *liveHandler, message *pb.ClientMessage, ends bool) string {
	t.Helper()
	written := make(chan struct{})
	t.Cleanup(func() { <-written })
	go func() {
		defer close(written)
		// The writes fail if the server closes before taking them.
		if lh.client.WriteClientMessage(message) == nil {
			_ = lh.client.WriteClientMessage(&pb.ClientMessage{})
		}
	}()

	for {
		reply, err := lh.client.ReadServerMessage()
		if errors.Is(err, io.EOF) && ends {
			return ""
		}
		if err != nil {
			t.Fatalf("waiting for a reply: %v", err)
		}
		refusal := reply.GetError()
		if refusal == "" {
			continue
		}
		lh.expectClosed(t)
		lh.expectReturned(t)
		// The refusal of the probe says that the message itself was taken,
		// unless the message is the one with no type.
		if refusal == wireUnrecognized && message.Type != nil {
			if ends {
				t.Errorf("a message was read after the exchange ended")
			}
			return ""
		}
		return refusal
	}
}

// Once the ExitMessage is taken nothing more is read, as when logsrvd deletes
// its read event in handle_exit, so no message gets a reply.
func TestNothingIsReadAfterAnExit(t *testing.T) {
	for _, mode := range []string{"local", "relay"} {
		for _, expectIO := range []bool{true, false} {
			for name, message := range matrixMessages() {
				kind := "without I/O log"
				if expectIO {
					kind = "with I/O log"
				}
				t.Run(mode+"/"+kind+"/"+name, func(t *testing.T) {
					lh := startHandler(t, validationConfig(t, mode, t.TempDir()), nil)
					if err := lh.conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
						t.Fatalf("SetDeadline: %v", err)
					}
					lh.send(t, acceptOf(at, expectIO, validInfo()))
					if expectIO && lh.reply(t).GetLogId() == "" {
						t.Fatal("no log_id for the accept")
					}
					lh.send(t, exitOf(0, ""))
					if expectIO && lh.reply(t).GetCommitPoint() == nil {
						t.Fatal("no commit point for the exit")
					}
					written := make(chan struct{})
					t.Cleanup(func() { <-written })
					go func() {
						defer close(written)
						// The write fails once the server has closed.
						_ = lh.client.WriteClientMessage(message)
					}()
					for {
						reply, err := lh.client.ReadServerMessage()
						if errors.Is(err, io.EOF) {
							break
						}
						if err != nil {
							t.Fatalf("after the exit: %v", err)
						}
						// A relay also answers the exit of a session without an
						// I/O log, with an empty commit point.
						if expectIO || reply.GetCommitPoint() == nil {
							t.Fatalf("a reply after the exchange ended: %v", reply)
						}
					}
					lh.expectReturned(t)
				})
			}
		}
	}
}
