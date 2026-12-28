// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/settings.go
package relay

import (
	"log/slog"
	"net"
	"net/netip"
	"strings"

	"sudosrv/internal/config"
)

// LogSettingWarnings warns of relay settings that expose what is forwarded or
// keep it from being delivered. Startup and reload both call it.
func LogSettingWarnings(cfg *config.RelayConfig) {
	if cfg.UseTLS && cfg.TLSSkipVerify {
		slog.Warn("INSECURE: relay.tls_skip_verify is enabled — upstream TLS certificate validation is DISABLED. "+
			"This exposes sudo session transcripts to man-in-the-middle attacks and MUST only be used for testing.",
			"upstream_host", cfg.UpstreamHost)
	}
	if !cfg.UseTLS && !isLoopback(cfg.UpstreamHost) {
		slog.Warn("INSECURE: relay.use_tls is off and relay.upstream_host is not a loopback address — sudo session transcripts, "+
			"passwords included, cross the network unencrypted, and the upstream that acknowledges them is not authenticated.",
			"upstream_host", cfg.UpstreamHost)
	}
	if cfg.ReconnectAttempts == 0 {
		slog.Warn("relay.reconnect_attempts is 0: no session or record is sent upstream while the daemon runs. "+
			"Each stays in the cache until orphan recovery at the next start tries it once. Use -1 to deliver without limit.",
			"relay_cache_directory", cfg.RelayCacheDirectory)
	}
}

// isLoopback reports whether dialling address stays on this host, as far as
// that shows without resolving a name: localhost, a loopback or unspecified IP
// address, or no host at all.
func isLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if host == "" || strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && (ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified())
}
