// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// unsealed is the two ways a journal can hold a record without having been
// closed properly, and what the alert says for each.
var unsealed = map[string]struct {
	err    error
	prefix string
}{
	"not sealed":  {fmt.Errorf("%w: %w", relay.ErrNotSealed, syscall.EIO), unsealedRecordPrefix},
	"not durable": {fmt.Errorf("%w: %w", relay.ErrNotDurable, syscall.EIO), undurableRecordPrefix},
}

// recordedInfo is what a client says of the command in a record.
func recordedInfo() []*pb.InfoMessage {
	return acceptAt(100, 0, "/bin/bash", false).GetAcceptMsg().GetInfoMsgs()
}

// requireStoredAlert checks that last of the events is the one alert about the
// journal, and that it does not report the record as lost.
func requireStoredAlert(t *testing.T, events []jsonEvent, want []string, prefix, what string) {
	t.Helper()
	if got := eventNames(events); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v: %+v", got, want, events)
	}
	reason := events[len(events)-1].Reason
	if !strings.HasPrefix(reason, prefix+what) || !strings.Contains(reason, "will be forwarded") {
		t.Errorf("reason = %q, want it to start %q and say the record will be forwarded", reason, prefix+what)
	}
	if strings.Contains(reason, "not stored") {
		t.Errorf("reason = %q says the record was not stored", reason)
	}
}

// A message in a session that reached the journal gets its usual event record,
// an exit included, and one alert.
func TestRelayRecordThatIsJournalledButNotSealed(t *testing.T) {
	messages := map[string]struct {
		msg   *pb.ClientMessage
		event string
		what  string
	}{
		"exit":   {exitWith(3), "exit", "exit status 3"},
		"reject": {rejectOf(&pb.TimeSpec{TvSec: 101}, "no", recordedInfo()), "reject", "sub-command reject (no)"},
		"alert":  {alertOf(&pb.TimeSpec{TvSec: 101}, "look", recordedInfo()), "alert", "alert (look)"},
	}
	for failure, fail := range unsealed {
		for name, tc := range messages {
			t.Run(failure+"/"+name, func(t *testing.T) {
				read := eventLogAs(t, eventlog.FormatJSON)
				h, done := newEventTestHandler(t)
				t.Cleanup(done)
				h.config.Server.Mode = "relay"
				opened := false
				h.sessionFactories.newRelaySession = func(uuid.UUID, *pb.AcceptMessage, *config.RelayConfig) (SessionHandler, error) {
					return &mockSessionHandler{HandleClientFn: func(*pb.ClientMessage) (*pb.ServerMessage, error) {
						if !opened {
							opened = true
							return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "test-id"}}, nil
						}
						return nil, fail.err
					}}, nil
				}
				if _, err := h.handleAccept(acceptAt(100, 0, "/bin/bash", true).GetAcceptMsg()); err != nil {
					t.Fatalf("handleAccept: %v", err)
				}
				resp, err := h.processMessage(tc.msg)
				if resp != nil || err == nil {
					t.Fatalf("answered %v, %v; want the error, which ends the connection", resp, err)
				}

				events := decodeEvents(t, read())
				requireStoredAlert(t, events, []string{"accept", tc.event, "alert"}, fail.prefix, tc.what)
				for _, e := range events {
					if e.TSID != events[0].TSID {
						t.Errorf("event %+v is not of session %s", e, events[0].TSID)
					}
				}
			})
		}
	}
}

// A reject or alert outside a session is a journal of its own. The sender is
// answered as before.
func TestRelayStandaloneRecordThatIsJournalledButNotSealed(t *testing.T) {
	messages := map[string]struct {
		msg   *pb.ClientMessage
		event string
		what  string
		reply error
	}{
		"reject": {rejectOf(&pb.TimeSpec{TvSec: 101}, "no", recordedInfo()), "reject", "reject (no)", errRejectNotStored},
		"alert":  {alertOf(&pb.TimeSpec{TvSec: 101}, "look", recordedInfo()), "alert", "alert (look)", errAlertNotStored},
	}
	for failure, fail := range unsealed {
		for name, tc := range messages {
			t.Run(failure+"/"+name, func(t *testing.T) {
				read := eventLogAs(t, eventlog.FormatJSON)
				h, done := newEventTestHandler(t)
				t.Cleanup(done)
				h.config.Server.Mode = "relay"
				h.journalRecord = func(context.Context, uuid.UUID, *pb.ClientMessage, *config.RelayConfig) (*relay.Session, error) {
					return nil, fail.err
				}
				var err error
				if reject := tc.msg.GetRejectMsg(); reject != nil {
					_, err = h.handleReject(reject)
				} else {
					_, err = h.processMessage(tc.msg)
				}
				// The reply the client gets is chosen by this error.
				if !errors.Is(err, tc.reply) {
					t.Errorf("error = %v, want %v", err, tc.reply)
				}

				events := decodeEvents(t, read())
				requireStoredAlert(t, events, []string{tc.event, "alert"}, fail.prefix, tc.what)
				if events[1].Command != "/bin/bash" {
					t.Errorf("alert = %+v, want it to name the command", events[1])
				}
			})
		}
	}
}
