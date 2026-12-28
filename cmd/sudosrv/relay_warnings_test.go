// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
)

// Startup warns of the relay settings that expose what is forwarded or keep it
// from being delivered.
func TestStartupWarnsOfRiskyRelaySettings(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Mode = "relay"
	cfg.Relay = config.RelayConfig{
		UpstreamHost:        "192.0.2.1:30343",
		RelayCacheDirectory: filepath.Join(t.TempDir(), "cache"),
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	if err := initializeRelayMode(cfg); err != nil {
		t.Fatalf("initializeRelayMode: %v", err)
	}
	for _, want := range []string{"relay.use_tls is off", "reconnect_attempts is 0"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no warning holds %q:\n%s", want, logs.String())
		}
	}
}
