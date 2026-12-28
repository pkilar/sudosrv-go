// SPDX-License-Identifier: Apache-2.0
package server

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/config"
)

// relayReloadSettings is the part of a relay's configuration file these tests
// change between reloads.
type relayReloadSettings struct {
	listen, upstream, cacheDir, extra string
}

func (s relayReloadSettings) write(t *testing.T, path string) {
	t.Helper()
	writeFile(t, path, fmt.Appendf(nil, "server:\n  mode: relay\n  listen_address: %q\n  server_id: relay\n"+
		"relay:\n  upstream_host: %q\n  relay_cache_directory: %q\n  connect_timeout: 1s\n%s",
		s.listen, s.upstream, s.cacheDir, s.extra))
}

func startRelayForReload(t *testing.T, settings relayReloadSettings) (srv *Server, configPath string) {
	t.Helper()
	configPath = filepath.Join(t.TempDir(), "config.yaml")
	settings.write(t, configPath)
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := os.MkdirAll(cfg.Relay.RelayCacheDirectory, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	srv, err = NewServer(cfg, configPath, new(slog.LevelVar))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		srv.cancel()
		for _, l := range srv.listeners {
			_ = l.ln.Close()
		}
		srv.waitGroup.Wait()
	})
	return srv, configPath
}

func initialRelaySettings(t *testing.T) relayReloadSettings {
	t.Helper()
	return relayReloadSettings{listen: freeAddr(t), upstream: freeAddr(t), cacheDir: filepath.Join(t.TempDir(), "cache")}
}

func journalsIn(t *testing.T, dir string) []string {
	t.Helper()
	journals, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	return journals
}

// The cache directory is scanned once, at startup, so a reload must not send
// new sessions' journals to another one.
func TestReload_KeepsTheRelayCacheDirectory(t *testing.T) {
	settings := initialRelaySettings(t)
	srv, configPath := startRelayForReload(t, settings)

	moved := settings
	moved.cacheDir = filepath.Join(t.TempDir(), "moved")
	moved.write(t, configPath)
	logs := captureAllLogs(t)
	// Twice: the second reload compares with what the first put in force.
	for range 2 {
		srv.reload()
		if got := srv.config.Load().Relay.RelayCacheDirectory; got != settings.cacheDir {
			t.Fatalf("cache directory in force = %q, want %q", got, settings.cacheDir)
		}
	}
	if got := strings.Count(logs.String(), "ignored_key=relay.relay_cache_directory"); got != 2 {
		t.Errorf("warned %d times of the ignored directory, want 2:\n%s", got, logs)
	}

	client := dialTestClient(t, settings.listen)
	client.exchange(t, helloMessage())
	if reply := client.exchange(t, ioAccept("/bin/ls")); reply.GetLogId() == "" {
		t.Fatalf("reply to AcceptMessage = %v, want a log_id", reply)
	}
	if got := journalsIn(t, settings.cacheDir); len(got) != 1 {
		t.Errorf("journals in the directory in force: %v, want one", got)
	}
	if _, err := os.Stat(moved.cacheDir); !os.IsNotExist(err) {
		t.Errorf("the ignored directory was used (stat error %v)", err)
	}
}

// Journals already waiting hold the settings they were given; the reload says
// which changes they will not see.
func TestReload_NamesTheRelaySettingsWaitingJournalsIgnore(t *testing.T) {
	cases := map[string]struct {
		change func(t *testing.T, s *relayReloadSettings)
		keys   []string
	}{
		"nothing": {change: func(*testing.T, *relayReloadSettings) {}},
		"upstream": {
			change: func(t *testing.T, s *relayReloadSettings) { s.upstream = freeAddr(t) },
			keys:   []string{"relay.upstream_host"},
		},
		"TLS and retries": {
			change: func(_ *testing.T, s *relayReloadSettings) {
				s.extra = "  use_tls: true\n  tls_min_version: \"1.2\"\n  reconnect_attempts: 3\n  max_reconnect_interval: 5s\n"
			},
			keys: []string{"relay.use_tls", "relay.tls_min_version", "relay.reconnect_attempts", "relay.max_reconnect_interval"},
		},
		"timeouts": {
			change: func(_ *testing.T, s *relayReloadSettings) { s.extra = "  response_timeout: 7s\n" },
			keys:   []string{"relay.response_timeout"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			settings := initialRelaySettings(t)
			srv, configPath := startRelayForReload(t, settings)
			tc.change(t, &settings)
			settings.write(t, configPath)

			logs := captureAllLogs(t)
			srv.reload()

			text := logs.String()
			if !strings.Contains(text, "Config reload complete") {
				t.Fatalf("reload rejected:\n%s", text)
			}
			const warning = "ignored_keys_for_waiting_journals"
			want := len(tc.keys) > 0
			if got := strings.Contains(text, warning); got != want {
				t.Errorf("warning present = %v, want %v:\n%s", got, want, text)
			}
			for _, key := range tc.keys {
				if !strings.Contains(text, key) {
					t.Errorf("%s not named:\n%s", key, text)
				}
			}
			// New sessions do take the new settings.
			if got := srv.config.Load().Relay.UpstreamHost; got != settings.upstream {
				t.Errorf("upstream for new sessions = %q, want %q", got, settings.upstream)
			}
		})
	}
}

// A reload that turns on a risky setting warns of it as startup does.
func TestReload_WarnsOfRiskyRelaySettings(t *testing.T) {
	cases := map[string]struct{ extra, upstream, want string }{
		"unverified upstream": {extra: "  use_tls: true\n  tls_skip_verify: true\n", want: "tls_skip_verify is enabled"},
		"remote plaintext":    {upstream: "192.0.2.1:30343", want: "relay.use_tls is off"},
		"never delivering":    {extra: "  reconnect_attempts: 0\n", want: "reconnect_attempts is 0"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			settings := initialRelaySettings(t)
			srv, configPath := startRelayForReload(t, settings)
			settings.extra = tc.extra
			if tc.upstream != "" {
				settings.upstream = tc.upstream
			}
			settings.write(t, configPath)

			logs := captureAllLogs(t)
			srv.reload()

			if text := logs.String(); !strings.Contains(text, tc.want) {
				t.Errorf("no warning holds %q:\n%s", tc.want, text)
			}
		})
	}
}
