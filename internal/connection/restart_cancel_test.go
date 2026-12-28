package connection

import (
	"context"
	"errors"
	"testing"

	"sudosrv/internal/config"
)

// Reading a stored session for a restart can be long enough for a shutdown to
// arrive, so the restart has to run under the handler's context.
func TestRestartStopsWhenTheServerShutsDown(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Mode: "local"},
		LocalStorage: config.LocalStorageConfig{
			LogDirectory: t.TempDir(), IologMode: 0o600, PasswordFilter: true,
		},
	}
	logID := interrupt(t, cfg, identifiedAccept())
	restart := restartFrom(logID, 1).GetRestartMsg()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h := NewHandlerWithContext(ctx, &mockConnForRuncwd{}, cfg, nil)
	if _, err := h.handleRestart(restart); !errors.Is(err, context.Canceled) {
		t.Fatalf("handleRestart during a shutdown: %v, want context.Canceled", err)
	}

	// Nothing was claimed or changed: the client can try again.
	finish(t, resume(t, cfg, logID), exitWith(0))
}
