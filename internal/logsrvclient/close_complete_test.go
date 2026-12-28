// SPDX-License-Identifier: Apache-2.0
package logsrvclient

import (
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"
)

// A server ends the TLS session of a session without an exit only in answer to
// the client ending it, so the client must know that its exchange is not
// complete. A reject completes one only when no session is open.
func TestWhichRecordsCompleteAnExchange(t *testing.T) {
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{}}}
	restart := &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{}}}
	reject := &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{}}}
	exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{}}}
	alert := &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{}}}
	for name, c := range map[string]struct {
		msgs     []*pb.ClientMessage
		complete bool
	}{
		"reject alone":                    {[]*pb.ClientMessage{reject}, true},
		"sub-command reject":              {[]*pb.ClientMessage{accept, reject}, false},
		"sub-command reject after resume": {[]*pb.ClientMessage{restart, reject}, false},
		"alert alone":                     {[]*pb.ClientMessage{alert}, false},
		"exit":                            {[]*pb.ClientMessage{accept, exit}, true},
		"exit after resume":               {[]*pb.ClientMessage{restart, reject, exit}, true},
	} {
		t.Run(name, func(t *testing.T) {
			u := &upstreamConn{}
			for _, m := range c.msgs {
				u.note(m)
			}
			if got := u.complete.Load(); got != c.complete {
				t.Errorf("complete = %v, want %v", got, c.complete)
			}
		})
	}
}
