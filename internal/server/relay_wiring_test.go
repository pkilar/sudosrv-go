// SPDX-License-Identifier: Apache-2.0

package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/relay"
)

func relayTestConfig(mode, dir string) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{
			Mode: mode, ServerID: "test", ListenAddress: "127.0.0.1:0", ServerTimeout: time.Minute,
		},
		LocalStorage: config.LocalStorageConfig{LogDirectory: dir, IologMode: 0o600},
		// Port 1 on loopback refuses the connection.
		Relay: config.RelayConfig{UpstreamHost: "127.0.0.1:1", ConnectTimeout: time.Second, RelayCacheDirectory: dir},
	}
}

// Shutdown returns only once the relay deliveries that were running have
// stopped, and a server that relays nothing does not wait for any.
func TestShutdownWaitsForRelayDeliveries(t *testing.T) {
	for mode, waits := range map[string]bool{"relay": true, "local": false} {
		t.Run(mode, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			previous := waitRelayDeliveries
			waitRelayDeliveries = func() {
				close(entered)
				<-release
				previous()
			}
			t.Cleanup(func() { waitRelayDeliveries = previous })

			srv := newTestServer(t, relayTestConfig(mode, t.TempDir()))
			if err := srv.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.gracefulShutdown(shutdownBudget)
			}()

			if !waits {
				select {
				case <-done:
				case <-entered:
					t.Error("a server that relays nothing waited for relay deliveries")
					close(release)
					<-done
				case <-time.After(shutdownBudget):
					t.Fatal("shutdown did not return")
				}
				return
			}
			select {
			case <-entered:
			case <-done:
				t.Fatal("shutdown returned without waiting for relay deliveries")
			case <-time.After(shutdownBudget):
				t.Fatal("shutdown neither waited for relay deliveries nor returned")
			}
			select {
			case <-done:
				t.Fatal("shutdown returned while a relay delivery was still running")
			case <-time.After(200 * time.Millisecond):
			}
			close(release)
			select {
			case <-done:
			case <-time.After(shutdownBudget):
				t.Fatal("shutdown did not return once the deliveries had stopped")
			}
		})
	}
}

// The periodic metrics line of a relay says how many journals are parked, by
// kind; a server that stores locally has no such counts to report.
func TestMetricsLineCountsRelayJournals(t *testing.T) {
	attrsOf := func(t *testing.T, mode, dir string) map[string]any {
		t.Helper()
		srv := newTestServer(t, relayTestConfig(mode, dir))
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() { srv.gracefulShutdown(shutdownBudget) })
		attrs := srv.metricsAttrs()
		if len(attrs)%2 != 0 {
			t.Fatalf("metrics attributes are not key and value pairs: %v", attrs)
		}
		got := map[string]any{}
		for i := 0; i < len(attrs); i += 2 {
			key, ok := attrs[i].(string)
			if !ok {
				t.Fatalf("metrics attribute %d is %T, want a key", i, attrs[i])
			}
			got[key] = attrs[i+1]
		}
		return got
	}

	t.Run("relay", func(t *testing.T) {
		dir := t.TempDir()
		parked := map[string]string{
			"11111111-1111-4111-8111-111111111111.log" + relay.RejectedSuffix:   "relay_journals_rejected",
			"22222222-2222-4222-8222-222222222222.log" + relay.RejectedSuffix:   "relay_journals_rejected",
			"33333333-3333-4333-8333-333333333333.log" + relay.IncompleteSuffix: "relay_journals_incomplete",
			"44444444-4444-4444-8444-444444444444.log" + relay.FailedSuffix:     "relay_journals_failed",
			"55555555-5555-4555-8555-555555555555.log.cut1":                     "relay_journals_cut",
		}
		want := map[string]int64{"relay_journals_waiting": 0}
		for name, key := range parked {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("parked"), 0o600); err != nil {
				t.Fatal(err)
			}
			want[key]++
		}
		got := attrsOf(t, "relay", dir)
		for key, n := range want {
			if got[key] != n {
				t.Errorf("%s = %v, want %d", key, got[key], n)
			}
		}
		if _, ok := got["active_sessions"]; !ok {
			t.Errorf("the line lost its other counts: %v", got)
		}
	})
	t.Run("local", func(t *testing.T) {
		for key := range attrsOf(t, "local", t.TempDir()) {
			if len(key) >= 6 && key[:6] == "relay_" && key != "relay_sessions" {
				t.Errorf("a server that stores locally reports %s", key)
			}
		}
	})
}
