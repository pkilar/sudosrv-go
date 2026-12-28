// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/relayreload.go
package server

import (
	"log/slog"

	"sudosrv/internal/config"
)

// applyRelayReload deals with the relay settings a reload cannot put into
// force, before next replaces running. It restores the cache directory in next
// and reports what is ignored.
//
// The cache directory is scanned once, at startup. Moving new sessions to
// another one at runtime would leave the journals of the old one unscanned
// after the next start. A journal waiting for delivery, and orphan recovery,
// hold the settings they were given.
func applyRelayReload(running, next *config.RelayConfig) {
	if next.RelayCacheDirectory != running.RelayCacheDirectory {
		slog.Warn("Config reload: relay.relay_cache_directory is ignored until a restart; journals in the directory in force are not moved",
			"ignored_key", "relay.relay_cache_directory",
			"configured", next.RelayCacheDirectory,
			"in_force", running.RelayCacheDirectory)
		next.RelayCacheDirectory = running.RelayCacheDirectory
	}

	var keys []string
	for _, setting := range []struct {
		key     string
		changed bool
	}{
		{"relay.upstream_host", next.UpstreamHost != running.UpstreamHost},
		{"relay.use_tls", next.UseTLS != running.UseTLS},
		{"relay.tls_skip_verify", next.TLSSkipVerify != running.TLSSkipVerify},
		{"relay.tls_min_version", next.TLSMinVersion != running.TLSMinVersion},
		{"relay.tls_cert_file", next.TLSCertFile != running.TLSCertFile},
		{"relay.tls_key_file", next.TLSKeyFile != running.TLSKeyFile},
		{"relay.tls_cacert_file", next.TLSCACertFile != running.TLSCACertFile},
		{"relay.connect_timeout", next.ConnectTimeout != running.ConnectTimeout},
		{"relay.response_timeout", next.ResponseTimeout != running.ResponseTimeout},
		{"relay.reconnect_attempts", next.ReconnectAttempts != running.ReconnectAttempts},
		{"relay.max_reconnect_interval", next.MaxReconnectInterval != running.MaxReconnectInterval},
	} {
		if setting.changed {
			keys = append(keys, setting.key)
		}
	}
	if len(keys) > 0 {
		slog.Warn("Config reload: journals already waiting for delivery ignore these changes until a restart; sessions that start from now on use them",
			"ignored_keys_for_waiting_journals", keys)
	}
}
