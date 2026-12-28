// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

// validateListenAddresses refuses an address that could not be bound. An empty
// one means the listener is off and is not checked.
func validateListenAddresses(cfg *Config) error {
	for _, a := range []struct{ key, addr string }{
		{"server.listen_address", cfg.Server.ListenAddress},
		{"server.listen_address_tls", cfg.Server.ListenAddressTLS},
		{"api.listen_address", cfg.API.ListenAddress},
	} {
		if a.addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(a.addr)
		if err != nil {
			return fmt.Errorf("%s %q is not a host:port address: %w", a.key, a.addr, err)
		}
		// sudo_logsrvd.conf's wildcard. Here it would be looked up as a host
		// name and fail when the listener is opened.
		if host == "*" {
			return fmt.Errorf("%s %q: \"*\" is not accepted as a wildcard host; leave the host empty (%q) "+
				"to listen on all interfaces", a.key, a.addr, ":"+port)
		}
		// The port is checked too: with cgo, " 80" looks up as 80.
		if strings.ContainsFunc(host+port, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return fmt.Errorf("%s %q has white space or a control character in it", a.key, a.addr)
		}
		// LookupPort reads an empty port as 0, which a listener takes to mean
		// any free port: not something a client can be pointed at.
		if port == "" {
			return fmt.Errorf("%s %q has no port", a.key, a.addr)
		}
		if _, err := net.LookupPort("tcp", port); err != nil {
			return fmt.Errorf("%s %q has an unusable port: %w", a.key, a.addr, err)
		}
	}
	return nil
}

// validatePaths refuses relative paths. One resolves against whatever directory
// the daemon was started from, so it can name a different file or tree after a
// restart. An empty path means unset and is not checked.
func validatePaths(cfg *Config) error {
	for _, p := range []struct{ key, path string }{
		{"server.tls_cert_file", cfg.Server.TLSCertFile},
		{"server.tls_key_file", cfg.Server.TLSKeyFile},
		{"server.tls_cacert_file", cfg.Server.TLSCACertFile},
		{"relay.tls_cert_file", cfg.Relay.TLSCertFile},
		{"relay.tls_key_file", cfg.Relay.TLSKeyFile},
		{"relay.tls_cacert_file", cfg.Relay.TLSCACertFile},
		{"relay.relay_cache_directory", cfg.Relay.RelayCacheDirectory},
		{"local_storage.log_directory", cfg.LocalStorage.LogDirectory},
		{"api.tls_cert_file", cfg.API.TLSCertFile},
		{"api.tls_key_file", cfg.API.TLSKeyFile},
		{"api.auth_token_file", cfg.API.AuthTokenFile},
		{"logfile.path", cfg.LogFile.Path},
	} {
		if p.path != "" && !filepath.IsAbs(p.path) {
			return fmt.Errorf("%s %q must be an absolute path", p.key, p.path)
		}
	}
	// iolog_dir is a template. %{LIVEDIR} is log_directory, checked above.
	if dir := cfg.LocalStorage.IologDir; dir != "" && !filepath.IsAbs(dir) && !strings.HasPrefix(dir, "%{LIVEDIR}") {
		return fmt.Errorf("local_storage.iolog_dir %q must be an absolute path or start with %%{LIVEDIR}", dir)
	}
	return nil
}

// validateDurations refuses negative values where no meaning is defined for
// them. Zero has already been replaced by the default for the relay settings,
// and disables server_timeout. idle_timeout is not checked: zero and the older
// "-1s" both turn it off.
func validateDurations(cfg *Config) error {
	if d := cfg.Server.ServerTimeout; d < 0 {
		return fmt.Errorf("server.server_timeout is %s; use 0 to disable it", d)
	}
	if d := cfg.Relay.ConnectTimeout; d < 0 {
		return fmt.Errorf("relay.connect_timeout is %s; it must be positive", d)
	}
	if d := cfg.Relay.ResponseTimeout; d < 0 {
		return fmt.Errorf("relay.response_timeout is %s; it must be positive", d)
	}
	if d := cfg.Relay.MaxReconnectInterval; d < 0 {
		return fmt.Errorf("relay.max_reconnect_interval is %s; it must be positive", d)
	}
	// Below -1 the relay would make no delivery attempt at all.
	if n := cfg.Relay.ReconnectAttempts; n < -1 {
		return fmt.Errorf("relay.reconnect_attempts is %d; use -1 to retry for ever", n)
	}
	return nil
}

// warnExposure reports settings that work but leave audit data open to others.
func warnExposure(cfg *Config) {
	if addr := cfg.Server.ListenAddress; addr != "" && !isLoopbackListenAddress(addr) {
		slog.Warn("INSECURE: server.listen_address is not loopback: the plaintext protocol is neither "+
			"authenticated nor encrypted, so anyone who can reach it can read sessions in transit and "+
			"submit forged ones. Use listen_address_tls, or bind to 127.0.0.1.",
			"listen_address", addr)
	}
	if cfg.Server.Mode == "relay" {
		warnSharedDirectory("relay.relay_cache_directory", cfg.Relay.RelayCacheDirectory)
		return
	}
	warnSharedDirectory("local_storage.log_directory", cfg.LocalStorage.LogDirectory)
	warnReusedSessionDirs(&cfg.LocalStorage)
}

// warnReusedSessionDirs reports templates under which sessions share a
// directory. That is accepted, as sudo_logsrvd accepts it (IOLOG-049), and it
// costs the earlier recording.
func warnReusedSessionDirs(c *LocalStorageConfig) {
	if c.UniqueSessionDirs() {
		return
	}
	slog.Warn("local_storage.iolog_file has no %{seq}, %{rand} or XXXXXX: sessions that resolve to "+
		"the same directory share it, and each later session replaces the files of the earlier ones",
		"iolog_dir", c.IologDir, "iolog_file", c.IologFile)
}

// warnSharedDirectory reports a directory for audit data that somebody else
// owns or may write to. It only warns, and says nothing about a directory that
// does not exist yet: the server creates it on first use.
func warnSharedDirectory(key, path string) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		slog.Warn("Cannot check who may write to an audit log directory", "key", key, "path", path, "error", err)
		return
	}
	if !info.IsDir() {
		slog.Warn("An audit log directory is not a directory", "key", key, "path", path)
		return
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		slog.Warn("INSECURE: an audit log directory is writable by group or others, who can remove or replace logs",
			"key", key, "path", path, "mode", fmt.Sprintf("0%o", perm))
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		slog.Warn("An audit log directory is not owned by the user running this process; "+
			"its owner can change the logs (run -validate as the service user)",
			"key", key, "path", path, "owner_uid", st.Uid, "process_uid", os.Geteuid())
	}
}
