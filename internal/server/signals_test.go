// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/signals_test.go
package server

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/config"
)

// caughtSignals returns Signals that catch this process's own signals, so that
// raising one here does not end the test binary.
func caughtSignals(t *testing.T) *Signals {
	t.Helper()
	signals := NewSignals()
	signals.CatchReload()
	signals.CatchStop()
	t.Cleanup(signals.Release)
	return signals
}

// raise sends sig to this process and waits until it has been handed out.
func raise(t *testing.T, sig syscall.Signal) {
	t.Helper()
	seen := make(chan os.Signal, 1)
	signal.Notify(seen, sig)
	defer signal.Stop(seen)
	if err := syscall.Kill(os.Getpid(), sig); err != nil {
		t.Fatalf("Kill(%v): %v", sig, err)
	}
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Fatalf("%v was not delivered", sig)
	}
}

// Any number of SIGHUPs leaves one reload pending and cannot displace a
// termination signal that comes after them.
func TestTerminationIsNotDroppedBehindReloads(t *testing.T) {
	for _, stop := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(stop.String(), func(t *testing.T) {
			signals := caughtSignals(t)
			for range 5 {
				raise(t, syscall.SIGHUP)
			}
			raise(t, stop)
			raise(t, syscall.SIGHUP)

			select {
			case got := <-signals.stop:
				if got != stop {
					t.Errorf("stop signal = %v, want %v", got, stop)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%v was lost behind the SIGHUPs", stop)
			}
			if got := len(signals.reload); got != 1 {
				t.Errorf("pending reloads = %d, want 1", got)
			}
		})
	}
}

// A termination that is pending together with a reload is served first: a
// reload can take long, and nothing it does would outlive the process.
func TestWaitPrefersTerminationToPendingReload(t *testing.T) {
	cfg := &config.Config{}
	srv, err := NewServer(cfg, "/nonexistent/config.yaml", new(slog.LevelVar))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// Repeated, because a select between two ready channels picks either one.
	for range 50 {
		capture := captureAllLogs(t)
		signals := NewSignals()
		signals.reload <- syscall.SIGHUP
		signals.stop <- syscall.SIGTERM
		if got := srv.serveReloads(signals); got != syscall.SIGTERM {
			t.Fatalf("serveReloads() = %v, want SIGTERM", got)
		}
		if log := capture.String(); log != "" {
			t.Fatalf("a reload ran ahead of the pending termination:\n%s", log)
		}
	}
}
