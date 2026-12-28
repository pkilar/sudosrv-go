// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const relayBase = "server:\n  mode: relay\nrelay:\n  upstream_host: logs.example.net:30343\n"

// validateText loads a config and returns what Validate says about it.
func validateText(t *testing.T, text string) error {
	t.Helper()
	cfg, err := loadConfigText(t, text)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return Validate(cfg)
}

func TestValidateRefusesUnbindableListenAddresses(t *testing.T) {
	t.Parallel()
	setters := map[string]func(*Config, string){
		"server.listen_address": func(c *Config, a string) { c.Server.ListenAddress = a },
		"server.listen_address_tls": func(c *Config, a string) {
			c.Server.ListenAddressTLS = a
			c.Server.TLSCertFile, c.Server.TLSKeyFile = "/etc/sudosrv/server.crt", "/etc/sudosrv/server.key"
		},
		"api.listen_address": func(c *Config, a string) {
			c.API.ListenAddress, c.API.AuthToken = a, testToken
			c.API.AllowPlaintextNonLoopback = true
		},
	}
	bad := []string{
		" ", "\t", "127.0.0.1", "127.0.0.1:", ":", "[::1]", "::1:30343",
		"127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:no-such-service", "127.0.0.1: 30343", "127.0.0.1:30343 ",
		" 127.0.0.1:30343", "127.0.0.1 :30343", "local\nhost:30343", "host\x00:30343",
	}
	good := []string{
		"127.0.0.1:30343", "127.0.0.1:0", "127.0.0.1:65535", "0.0.0.0:30343", ":30343", "[::1]:30343",
		"[::]:30343", "localhost:30343", "[fe80::1%eth0]:30343",
	}
	for key, set := range setters {
		check := func(addr string) error {
			cfg := defaultConfig()
			set(cfg, addr)
			return Validate(cfg)
		}
		for _, addr := range bad {
			if err := check(addr); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s = %q: Validate() = %v, want a refusal naming the key", key, addr, err)
			}
		}
		for _, addr := range good {
			if err := check(addr); err != nil {
				t.Errorf("%s = %q: Validate() = %v, want nil", key, addr, err)
			}
		}
	}
}

// A blank plaintext address next to a TLS one is the case that used to reach the
// server: the TLS listener alone satisfied "some address is configured".
func TestValidateRefusesBlankPlaintextAddressBesideTLS(t *testing.T) {
	t.Parallel()
	err := validateText(t, "server:\n  listen_address: \" \"\n  listen_address_tls: \"127.0.0.1:30344\"\n"+
		"  tls_cert_file: /x.crt\n  tls_key_file: /x.key\n")
	if err == nil || !strings.Contains(err.Error(), "server.listen_address") {
		t.Errorf("Validate() = %v, want the blank address refused", err)
	}
}

func TestValidateRequiresAbsolutePaths(t *testing.T) {
	t.Parallel()
	const tlsListener = "server:\n  listen_address_tls: 127.0.0.1:30344\n  tls_cert_file: /c\n  tls_key_file: /k\n"
	tests := []struct{ key, text string }{
		{"server.tls_cert_file", "server:\n  tls_cert_file: server.crt\n  tls_key_file: /k\n"},
		{"server.tls_key_file", "server:\n  tls_cert_file: /c\n  tls_key_file: ./server.key\n"},
		{"server.tls_cacert_file", tlsListener + "  tls_cacert_file: ca.pem\n"},
		{"relay.tls_cert_file", relayBase + "  tls_cert_file: relay.crt\n  tls_key_file: /k\n"},
		{"relay.tls_key_file", relayBase + "  tls_cert_file: /c\n  tls_key_file: relay.key\n"},
		{"relay.tls_cacert_file", relayBase + "  tls_cacert_file: ../ca.pem\n"},
		{"relay.relay_cache_directory", relayBase + "  relay_cache_directory: cache\n"},
		{"relay.relay_cache_directory", "relay:\n  relay_cache_directory: cache\n"},
		{"local_storage.log_directory", "local_storage:\n  log_directory: logs\n"},
		{"local_storage.log_directory", relayBase + "local_storage:\n  log_directory: logs\n"},
		{"local_storage.iolog_dir", "local_storage:\n  iolog_dir: \"relative/%{user}\"\n"},
		{"local_storage.iolog_dir", "local_storage:\n  iolog_dir: \"%{user}\"\n"},
		{"local_storage.iolog_dir", "local_storage:\n  iolog_dir: \"%%{LIVEDIR}\"\n"},
		{"api.tls_cert_file", "api:\n  tls_cert_file: api.crt\n"},
		{"api.tls_key_file", "api:\n  tls_key_file: api.key\n"},
		{"api.auth_token_file", "api:\n  auth_token_file: api.token\n"},
		{"logfile.path", "logfile:\n  path: sudo.log\n"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()
			err := validateText(t, tt.text)
			if err == nil || !strings.Contains(err.Error(), tt.key) || !strings.Contains(err.Error(), "absolute path") {
				t.Errorf("Validate(%q) = %v, want %s refused as relative", tt.text, err, tt.key)
			}
		})
	}
}

func TestValidateAcceptsAbsoluteIologDirTemplates(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"/var/log/sudo-io/%{user}", "%{LIVEDIR}", "%{LIVEDIR}/%{year}/%{user}", ""} {
		if err := validateText(t, fmt.Sprintf("local_storage:\n  iolog_dir: %q\n", dir)); err != nil {
			t.Errorf("iolog_dir %q: Validate() = %v, want nil", dir, err)
		}
	}
}

func TestValidateChecksDurations(t *testing.T) {
	t.Parallel()
	tests := []struct{ text, wantKey string }{
		{"server:\n  server_timeout: -5s\n", "server.server_timeout"},
		{"server:\n  server_timeout: -1ns\n", "server.server_timeout"},
		{relayBase + "  connect_timeout: -5s\n", "relay.connect_timeout"},
		{relayBase + "  response_timeout: -1s\n", "relay.response_timeout"},
		{relayBase + "  max_reconnect_interval: -1m\n", "relay.max_reconnect_interval"},
		{relayBase + "  reconnect_attempts: -2\n", "relay.reconnect_attempts"},

		{"server:\n  server_timeout: 0s\n", ""},
		{"server:\n  idle_timeout: 0s\n", ""},
		{"server:\n  idle_timeout: -1s\n", ""},
		{relayBase + "  connect_timeout: 0s\n  response_timeout: 0s\n  max_reconnect_interval: 0s\n", ""},
		{relayBase + "  reconnect_attempts: -1\n", ""},
		{relayBase + "  reconnect_attempts: 0\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			t.Parallel()
			err := validateText(t, tt.text)
			switch {
			case tt.wantKey == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantKey != "" && (err == nil || !strings.Contains(err.Error(), tt.wantKey)):
				t.Errorf("Validate() = %v, want a refusal naming %s", err, tt.wantKey)
			}
		})
	}
}

// Not parallel: it captures the default logger.
func TestPlaintextListenerOffLoopbackWarns(t *testing.T) {
	logged := captureLog(t)
	const warning = "server.listen_address is not loopback"
	for addr, want := range map[string]bool{
		"0.0.0.0:30343":          true,
		"[::]:30343":             true,
		":30343":                 true,
		"10.1.2.3:30343":         true,
		"logs.example.com:30343": true,
		"127.0.0.1:30343":        false,
		"[::1]:30343":            false,
		"localhost:30343":        false,
	} {
		logged.Reset()
		cfg := defaultConfig()
		cfg.Server.ListenAddress = addr
		if err := Validate(cfg); err != nil {
			t.Fatalf("Validate(%q): %v", addr, err)
		}
		if got := strings.Contains(logged.String(), warning); got != want {
			t.Errorf("%q: warned = %v, want %v; logged: %q", addr, got, want, logged.String())
		}
	}
}

// Not parallel: it captures the default logger.
func TestAuditDirectoriesOpenToOthersWarn(t *testing.T) {
	logged := captureLog(t)
	root := t.TempDir()
	makeDir := func(name string, mode os.FileMode) string {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		// Chmod is not subject to the umask.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		return path
	}
	private := makeDir("private", 0o700)
	readable := makeDir("readable", 0o755)
	group := makeDir("group", 0o770)
	world := makeDir("world", 0o707)
	sticky := makeDir("sticky", 0o777|os.ModeSticky)
	link := filepath.Join(root, "link")
	if err := os.Symlink(world, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	const (
		writable = "writable by group or others"
		owner    = "not owned by the user running this process"
		notDir   = "is not a directory"
		unknown  = "Cannot check who may write"
	)
	tests := []struct {
		name, path string
		want       []string
	}{
		{"private", private, nil},
		{"readable", readable, nil},
		{"missing", filepath.Join(root, "missing"), nil},
		{"group writable", group, []string{writable}},
		{"world writable", world, []string{writable}},
		{"sticky world writable", sticky, []string{writable}},
		{"symlink to world writable", link, []string{writable}},
		{"not a directory", file, []string{notDir}},
		{"below a file", filepath.Join(file, "logs"), []string{unknown}},
	}
	// Owned by root on any unix system, and not writable by others.
	if os.Geteuid() != 0 {
		tests = append(tests, struct {
			name, path string
			want       []string
		}{"owned by another user", "/usr", []string{owner}})
	}
	for _, mode := range []string{"local", "relay"} {
		for _, tt := range tests {
			t.Run(mode+"/"+tt.name, func(t *testing.T) {
				cfg := defaultConfig()
				cfg.Server.Mode = mode
				key := "local_storage.log_directory"
				// The directory the mode does not use is world writable, and
				// must not be reported.
				cfg.LocalStorage.LogDirectory, cfg.Relay.RelayCacheDirectory = tt.path, world
				if mode == "relay" {
					key = "relay.relay_cache_directory"
					cfg.Relay.UpstreamHost = "logs.example.net:30343"
					cfg.LocalStorage.LogDirectory, cfg.Relay.RelayCacheDirectory = world, tt.path
				}
				logged.Reset()
				if err := Validate(cfg); err != nil {
					t.Fatalf("Validate() = %v, want nil: these only warn", err)
				}
				for _, warning := range []string{writable, owner, notDir, unknown} {
					want := len(tt.want) == 1 && tt.want[0] == warning
					if got := strings.Contains(logged.String(), warning); got != want {
						t.Errorf("warned %q = %v, want %v; logged: %q", warning, got, want, logged.String())
					}
				}
				if len(tt.want) > 0 && !strings.Contains(logged.String(), "key="+key) {
					t.Errorf("warning does not name %s: %q", key, logged.String())
				}
			})
		}
	}
}
