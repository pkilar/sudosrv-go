package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"
)

// ErrNotSealed is what keeps a stored exit from being reported as lost, so a
// failure that did lose it must not carry it.
func TestOnlyTheSealingFailureIsReportedAsNotSealed(t *testing.T) {
	tests := map[string]struct {
		spoil     func(dir string) error
		notSealed bool
	}{
		"timing cannot be made read-only": {
			spoil:     func(dir string) error { return os.Remove(filepath.Join(dir, fileTiming)) },
			notSealed: true,
		},
		"log.json cannot be replaced": {spoil: func(dir string) error {
			return os.MkdirAll(filepath.Join(dir, fileLogJSON+".tmp", "keep"), 0o700)
		}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s := startSession(t, eventTestConfig(t), createTestAcceptMessage())
			t.Cleanup(func() { _ = s.Close() })
			if err := tc.spoil(s.sessionDir); err != nil {
				t.Fatal(err)
			}
			_, err := s.HandleClientMessage(exitClientMsg())
			if err == nil || errors.Is(err, ErrNotSealed) != tc.notSealed {
				t.Errorf("exit: %v, want ErrNotSealed %v", err, tc.notSealed)
			}
			// Either way nothing more is taken.
			if _, err := s.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{
				TtyoutBuf: &pb.IoBuffer{Delay: &pb.TimeSpec{TvNsec: 1}, Data: []byte("x")},
			}}); err == nil {
				t.Error("output was accepted after the exit failed")
			}
		})
	}
}
