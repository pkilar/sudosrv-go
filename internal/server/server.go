// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/server.go
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sudosrv/internal/api"
	"sudosrv/internal/config"
	"sudosrv/internal/connection"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/metrics"
	"sudosrv/internal/relay"
	"sudosrv/internal/sessions"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Server manages listeners and handles graceful shutdown.
type Server struct {
	config     atomic.Pointer[config.Config]
	configPath string
	logLevel   *slog.LevelVar
	waitGroup  sync.WaitGroup
	// listeners is owned by Start and by reload. Both run before or inside
	// Wait's signal loop, never concurrently, and accept loops hold their own
	// net.Listener rather than reading this slice.
	listeners []*boundListener
	// tlsProvider holds the TLS listener's configuration and lets reload swap
	// it without rebinding the socket. nil when no TLS listener is configured.
	tlsProvider *tlsConfigProvider
	ctx         context.Context
	cancel      context.CancelFunc
	// connSem is a counting semaphore that caps the number of concurrent client
	// connections. nil when unbounded (MaxConnections <= 0).
	connSem chan struct{}
	// registry tracks active sessions for the optional management API. Always
	// non-nil; reads from a disabled API simply never occur.
	registry *sessions.Registry
	// apiServer is the optional management HTTP server. nil when the API is
	// disabled in config.
	apiServer *api.Server
}

// NewServer creates a new server instance.
// configPath is the path to the config file (used for SIGHUP reload).
// logLevel is the dynamic log level that can be updated at runtime.
func NewServer(cfg *config.Config, configPath string, logLevel *slog.LevelVar) (*Server, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		configPath: configPath,
		logLevel:   logLevel,
		listeners:  make([]*boundListener, 0),
		ctx:        ctx,
		cancel:     cancel,
		registry:   sessions.NewRegistry(),
	}
	s.config.Store(cfg)
	if maxConns := cfg.Server.MaxConnections; maxConns > 0 {
		s.connSem = make(chan struct{}, maxConns)
	}
	return s, nil
}

// listenTCP binds a protocol listener whose accepted connections carry
// SO_KEEPALIVE with the *system's* keepalive timing and nothing else, matching
// sudo_logsrvd (logsrvd/logsrvd.c:1744-1750: the accepted socket gets only
// setsockopt(SO_KEEPALIVE), gated on the server tcp_keepalive setting whose
// default is true at logsrvd_conf.c:1654; no idle time, probe interval or probe
// count is ever configured).
//
// Do not drop this ListenConfig back to a plain net.Listen. Go's zero
// KeepAliveConfig does not mean "leave the socket alone": net.newTCPConn
// rewrites it to {Enable: true, Idle: 0} and SetKeepAliveConfig then substitutes
// defaultTCPKeepAliveIdle=15s, defaultTCPKeepAliveInterval=15s and
// defaultTCPKeepAliveCount=9 (net/dial.go, net/tcpsockopt_unix.go), declaring a
// peer dead after roughly 150s where Linux defaults would wait ~2h11m. Because
// sudoers leaves ignore_iolog_errors false, the client turns a lost log
// connection into loopbreak and SIGKILLs the running command
// (plugins/sudoers/log_client.c:1918-1922, plugins/sudoers/defaults.c:610), so
// an idle `sudo -s` that rides out a laptop suspend, a wifi roam or a VPN
// reconnect longer than ~2.5 minutes would have its root shell killed on resume.
// Negative values are the documented "do not touch this option" signal.
// Conformance: docs/logsrvd-reference/ ARCH-016.
func listenTCP(ctx context.Context, address string) (net.Listener, error) {
	lc := net.ListenConfig{
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     -1,
			Interval: -1,
			Count:    -1,
		},
	}
	return lc.Listen(ctx, "tcp", address)
}

// Start initializes listeners and begins accepting connections. It is
// transactional: every listener (protocol plaintext, protocol TLS, management
// API) is bound synchronously before any accept or serve goroutine is
// spawned. A late bind failure (e.g. management API port already in use)
// therefore cannot leak side effects from a protocol accept loop that had
// already begun handing connections to the session pipeline.
func (s *Server) Start() error {
	cfg := s.config.Load()

	// The event log is installed before any listener, so no session can be
	// accepted before its audit record has somewhere to go. A destination that
	// cannot be opened fails startup, matching C, where a failed event-log open
	// aborts the apply (logsrvd/logsrvd_conf.c:1834-1850).
	// Conformance: docs/logsrvd-reference/ CONF-058.
	if err := eventlog.Global.Configure(eventlog.SettingsFrom(cfg)); err != nil {
		return fmt.Errorf("event log: %w", err)
	}

	// Phase 1: bind every required listener.
	if cfg.Server.ListenAddressTLS != "" {
		if cfg.Server.TLSCertFile == "" || cfg.Server.TLSKeyFile == "" {
			return fmt.Errorf("tls_cert_file and tls_key_file must be configured for TLS listener")
		}
		provider, err := newTLSConfigProvider(cfg)
		if err != nil {
			return err
		}
		s.tlsProvider = provider
	}

	for _, w := range listenerSet(cfg) {
		bl, err := s.bindListener(w.addr, w.isTLS)
		if err != nil {
			s.closeListeners()
			return err
		}
		s.listeners = append(s.listeners, bl)
	}

	if len(s.listeners) == 0 {
		return fmt.Errorf("no listeners configured, server not started")
	}

	if cfg.API.ListenAddress != "" {
		apiSrv, err := api.NewServer(cfg.API, s.registry)
		if err != nil {
			s.closeListeners()
			return fmt.Errorf("failed to create management API: %w", err)
		}
		if err := apiSrv.Listen(); err != nil {
			s.closeListeners()
			return fmt.Errorf("failed to start management API: %w", err)
		}
		s.apiServer = apiSrv
	}

	// Phase 1.5: snapshot the relay cache BEFORE serving. Taking the list here
	// rather than from a goroutine started after the accept loops means a session
	// accepted moments later cannot have its own cache file globbed mid-write,
	// replayed upstream half-finished and unlinked. An unusable cache directory
	// fails startup instead of silently abandoning the backlog.
	// Conformance: docs/logsrvd-reference/ ARCH-043.
	var orphans []string
	if cfg.Server.Mode == "relay" {
		var scanErr error
		orphans, scanErr = relay.ScanOrphans(&cfg.Relay)
		if scanErr != nil {
			s.closeListeners()
			return fmt.Errorf("relay cache directory unusable: %w", scanErr)
		}
	}

	// Phase 2: every listener is bound — start serving.
	plaintextAddr := cfg.Server.ListenAddress
	tlsAddr := cfg.Server.ListenAddressTLS
	for _, l := range s.listeners {
		// waitGroup.Go (Go 1.25+) atomically pairs Add with the goroutine
		// launch, eliminating the rare Add/Wait race the old pattern had.
		s.waitGroup.Go(func() { s.acceptLoop(l.ln) })
	}
	if plaintextAddr != "" {
		slog.Info("Started plaintext listener", "address", plaintextAddr)
	}
	if tlsAddr != "" {
		slog.Info("Started TLS listener", "address", tlsAddr)
	}
	if s.apiServer != nil {
		s.waitGroup.Go(func() {
			if err := s.apiServer.Serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("Management API server exited with error", "error", err)
			}
		})
		slog.Info("Started management API",
			"address", s.apiServer.Addr(),
			"tls", cfg.API.TLSCertFile != "")
	}

	// Phase 3: ancillary goroutines under the server's lifecycle so shutdown
	// cancels them cleanly.
	s.waitGroup.Go(s.logMetricsPeriodically)

	if cfg.Server.Mode == "relay" {
		s.waitGroup.Go(func() {
			// Flush the Phase 1.5 snapshot. Files created after that scan belong
			// to live sessions and are deliberately not in this list.
			if err := relay.FlushOrphans(s.ctx, &cfg.Relay, orphans); err != nil {
				slog.Error("Orphan relay recovery reported errors", "error", err)
			}
		})
	}

	return nil
}

// closeListeners closes all currently open listeners. Used during Start()
// cleanup if a later listener bind fails.
func (s *Server) closeListeners() {
	for _, l := range s.listeners {
		if err := l.ln.Close(); err != nil {
			slog.Error("Failed to close listener during cleanup", "address", l.addr, "error", err)
		}
	}
	s.listeners = s.listeners[:0]
}

// acceptLoop continuously accepts new connections on a listener.
// Launched via waitGroup.Go, which owns the Done call.
func (s *Server) acceptLoop(listener net.Listener) {
	for {
		select {
		case <-s.ctx.Done():
			slog.Info("Stopping accept loop", "address", listener.Addr())
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			// Check if the error is due to the listener being closed.
			select {
			case <-s.ctx.Done():
				return // Context cancelled, listener was closed
			default:
				metrics.Global.IncrementFailedConnections()
				slog.Error("Failed to accept connection", "error", err, "failed_connections", metrics.Global.GetFailedConnections())
				// Brief backoff to avoid tight error loop on transient failures.
				// Honour ctx so shutdown is not held up for 100ms per accept loop.
				select {
				case <-s.ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
			continue
		}

		// Enforce the connection cap, if configured. We attempt a non-blocking
		// acquire first so an oversubscribed server rejects the connection
		// immediately rather than queueing and tying up the peer's socket.
		if s.connSem != nil {
			select {
			case s.connSem <- struct{}{}:
			default:
				metrics.Global.IncrementFailedConnections()
				slog.Warn("Connection limit reached, rejecting new connection",
					"remote_addr", conn.RemoteAddr(),
					"limit", cap(s.connSem),
					"failed_connections", metrics.Global.GetFailedConnections())
				// A TLS peer that hasn't completed the handshake can pin
				// Close() if we don't bound it: tls.Conn.Close will try to
				// flush the alert record. SetDeadline forces the close to
				// fail fast so the rejection path can't be used as a
				// slowloris against us.
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_ = conn.Close()
				continue
			}
		}
		metrics.Global.IncrementConnections()
		slog.Info("Accepted new connection", "remote_addr", conn.RemoteAddr(), "local_addr", conn.LocalAddr(),
			"total_connections", metrics.Global.GetTotalConnections(), "active_connections", metrics.Global.GetActiveConnections())

		s.waitGroup.Go(func() {
			defer func() {
				if s.connSem != nil {
					<-s.connSem
				}
				metrics.Global.DecrementActiveConnections()
			}()
			// Deferred after the accounting above so it runs first, once the
			// handler's own deferred cleanup has unwound.
			defer recoverConnection(conn)
			slog.Debug("Starting connection handler", "remote_addr", conn.RemoteAddr())
			handler := connection.NewHandlerWithContext(s.ctx, conn, s.config.Load(), s.registry)
			handler.Handle()
			slog.Debug("Connection handler finished", "remote_addr", conn.RemoteAddr())
		})
	}
}

// recoverConnection contains a panic raised while serving one connection, so
// that it cannot take down the daemon and every other in-flight session with
// it. It logs the panic with its stack, counts it and closes that connection.
// It must be deferred directly, or recover returns nil.
func recoverConnection(conn net.Conn) {
	r := recover()
	if r == nil {
		return
	}
	metrics.Global.IncrementConnectionPanics()
	slog.Error("Recovered from panic in connection handler; closing the connection",
		"panic", r,
		"remote_addr", conn.RemoteAddr(),
		"connection_panics", metrics.Global.GetConnectionPanics(),
		"background_panics", metrics.Global.GetBackgroundPanics(),
		"stack", string(debug.Stack()))
	// Bound the close: a TLS peer that stopped reading must not be able to hold
	// it on the closing alert.
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		slog.Debug("Failed to set close deadline after panic", "error", err, "remote_addr", conn.RemoteAddr())
	}
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		slog.Warn("Failed to close connection after panic", "error", err, "remote_addr", conn.RemoteAddr())
	}
}

// Wait blocks until the server is shut down.
// SIGHUP triggers a config reload; SIGINT/SIGTERM trigger graceful shutdown.
//
// shutdownTimeout caps the time spent waiting for goroutines after shutdown is
// signalled. A wedged handler (slow client, stuck syscall) cannot then block
// the process from exiting; the timeout fires and we return with a warning so
// the surrounding process supervisor can take over. Zero disables the cap and
// blocks indefinitely.
func (s *Server) Wait(shutdownTimeout time.Duration) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigChan)

	for sig := range sigChan {
		if sig == syscall.SIGHUP {
			slog.Info("SIGHUP received, reloading configuration...")
			s.reload()
			continue
		}

		// SIGINT or SIGTERM — initiate graceful shutdown
		slog.Info("Shutdown signal received, closing listeners...", "signal", sig)
		break
	}

	// Cancel context to signal all goroutines to stop
	s.cancel()

	// Stop the management API first so callers see a clean refusal rather than
	// a stale snapshot of sessions that are about to tear down. http.Server.Shutdown
	// drains in-flight requests but stops accepting new ones immediately.
	// Give it at most half of the overall shutdown budget so the protocol
	// listeners and their handlers still get their fair share.
	if s.apiServer != nil {
		apiTimeout := 5 * time.Second
		if shutdownTimeout > 0 && shutdownTimeout/2 < apiTimeout {
			apiTimeout = shutdownTimeout / 2
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), apiTimeout)
		if err := s.apiServer.Shutdown(shutCtx); err != nil {
			slog.Error("Management API shutdown error", "error", err)
		}
		cancel()
	}

	// Close all listeners to unblock acceptLoop
	for _, l := range s.listeners {
		if err := l.ln.Close(); err != nil {
			slog.Error("Failed to close listener", "address", l.addr, "error", err)
		}
	}

	// Release the event log after the listeners so a session still tearing down
	// can still record its exit.
	if err := eventlog.Global.Close(); err != nil {
		slog.Error("Event log close error", "error", err)
	}

	// Wait for all goroutines to finish, bounded by shutdownTimeout.
	done := make(chan struct{})
	go func() {
		s.waitGroup.Wait()
		close(done)
	}()
	if shutdownTimeout <= 0 {
		<-done
		return
	}
	select {
	case <-done:
	case <-time.After(shutdownTimeout):
		slog.Warn("Shutdown timeout exceeded; some goroutines did not exit cleanly",
			"timeout", shutdownTimeout,
			"active_connections", metrics.Global.GetActiveConnections(),
			"active_sessions", metrics.Global.GetActiveSessions())
	}
}

// reload re-reads the configuration file and applies changes that can be
// updated at runtime. New connections pick up the updated config; existing
// connections continue with the config they were created with.
func (s *Server) reload() {
	newCfg, err := config.LoadConfigRequired(s.configPath)
	if err != nil {
		slog.Error("Config reload failed: could not load config", "path", s.configPath, "error", err)
		return
	}
	if err := config.Validate(newCfg); err != nil {
		slog.Error("Config reload rejected: validation failed; keeping previous config", "path", s.configPath, "error", err)
		return
	}

	oldCfg := s.config.Load()
	if reason := restartRequiredReloadChange(oldCfg, newCfg); reason != "" {
		slog.Error("Config reload rejected: change requires restart; keeping previous config",
			"path", s.configPath,
			"reason", reason)
		return
	}

	// Update log level dynamically
	if s.logLevel != nil {
		newLevelStr := newCfg.Server.ServerOperationalLogLevel
		if newLevelStr == "" {
			newLevelStr = "info"
		}
		newLevel, err := config.ParseLogLevel(newLevelStr)
		if err != nil {
			slog.Error("Config reload: invalid log level, keeping current", "level", newLevelStr, "error", err)
		} else if s.logLevel.Level() != newLevel {
			oldLevel := s.logLevel.Level()
			s.logLevel.Set(newLevel)
			slog.Info("Config reload: log level changed", "old", oldLevel.String(), "new", newLevel.String())
		}
	}

	// Swap the TLS parameters BEFORE touching listeners, so a newly bound TLS
	// listener is created against the new configuration rather than the old one.
	// A failure here leaves the previous TLS configuration serving and abandons
	// the reload, matching C: a failed apply leaves the running configuration in
	// place (logsrvd/logsrvd.c:1879-1890).
	switch {
	case newCfg.Server.ListenAddressTLS == "":
		// No TLS listener is wanted, so there are no TLS files to read.
	case s.tlsProvider != nil:
		// Rebuilt on every reload, whether or not the settings changed: the
		// files behind unchanged paths may have been replaced.
		if err := s.tlsProvider.update(newCfg); err != nil {
			slog.Error("Config reload rejected: new TLS parameters could not be applied; keeping previous config",
				"path", s.configPath, "error", err)
			return
		}
		slog.Info("Config reload: TLS files re-read; the next handshake uses them",
			"min_version", newCfg.Server.TLSMinVersion,
			"check_peer", newCfg.Server.TLSCheckPeer)
	default:
		// A TLS listener is being turned on for the first time, so there is no
		// provider yet to update.
		provider, err := newTLSConfigProvider(newCfg)
		if err != nil {
			slog.Error("Config reload rejected: TLS listener could not be configured; keeping previous config",
				"path", s.configPath, "error", err)
			return
		}
		s.tlsProvider = provider
	}

	if err := eventlog.Global.Configure(eventlog.SettingsFrom(newCfg)); err != nil {
		slog.Error("Config reload rejected: event log could not be reconfigured; keeping previous config",
			"path", s.configPath, "error", err)
		return
	}

	// Rebuild the listener set. Established connections are untouched: closing a
	// listener stops accepts and nothing more.
	// Conformance: docs/logsrvd-reference/ ARCH-019, CONF-019.
	if err := s.reconcileListeners(newCfg); err != nil {
		slog.Error("Config reload rejected: listeners could not be rebuilt; keeping previous listeners",
			"path", s.configPath, "error", err)
		return
	}

	// Update config pointer — new connections will use the new config
	s.config.Store(newCfg)

	slog.Info("Config reload complete", "path", s.configPath)
}

// restartRequiredReloadChange names the first setting whose new value cannot be
// applied to a running server, or "" when the reload can proceed.
//
// The listen addresses and the TLS material used to be listed here. They are
// not any more: reconcileListeners rebinds the address set and tlsConfigProvider
// swaps the handshake parameters, both without disturbing established
// connections, which is what C does on SIGHUP (logsrvd/logsrvd.c:1809-1874).
// Conformance: docs/logsrvd-reference/ ARCH-019, CONF-019.
func restartRequiredReloadChange(oldCfg, newCfg *config.Config) string {
	switch {
	case oldCfg.Server.Mode != newCfg.Server.Mode:
		return fmt.Sprintf("server.mode changed from %q to %q", oldCfg.Server.Mode, newCfg.Server.Mode)
	case oldCfg.Server.MaxConnections != newCfg.Server.MaxConnections:
		return fmt.Sprintf("server.max_connections changed from %d to %d", oldCfg.Server.MaxConnections, newCfg.Server.MaxConnections)
	case oldCfg.API.ListenAddress != newCfg.API.ListenAddress:
		return fmt.Sprintf("api.listen_address changed from %q to %q", oldCfg.API.ListenAddress, newCfg.API.ListenAddress)
	case oldCfg.API.AuthToken != newCfg.API.AuthToken:
		return "api.auth_token changed"
	case oldCfg.API.AuthTokenFile != newCfg.API.AuthTokenFile:
		return "api.auth_token_file changed"
	case oldCfg.API.TLSCertFile != newCfg.API.TLSCertFile:
		return "api.tls_cert_file changed"
	case oldCfg.API.TLSKeyFile != newCfg.API.TLSKeyFile:
		return "api.tls_key_file changed"
	default:
		return ""
	}
}

// logMetricsPeriodically logs server metrics every 5 minutes for operational
// visibility. Launched via waitGroup.Go, which owns the Done call.
func (s *Server) logMetricsPeriodically() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			slog.Info("Stopping metrics logging")
			return
		case <-ticker.C:
			slog.Info("Server metrics",
				"uptime", metrics.Global.GetUptime().String(),
				"total_connections", metrics.Global.GetTotalConnections(),
				"active_connections", metrics.Global.GetActiveConnections(),
				"failed_connections", metrics.Global.GetFailedConnections(),
				"total_sessions", metrics.Global.GetTotalSessions(),
				"active_sessions", metrics.Global.GetActiveSessions(),
				"local_sessions", metrics.Global.GetLocalSessions(),
				"relay_sessions", metrics.Global.GetRelaySessions(),
				"messages_processed", metrics.Global.GetMessagesProcessed(),
				"message_errors", metrics.Global.GetMessageErrors(),
				"connection_panics", metrics.Global.GetConnectionPanics(),
				"background_panics", metrics.Global.GetBackgroundPanics(),
			)
		}
	}
}

// cmpOrSystem renders an empty CA path as the platform trust store, so the
// startup log says which trust anchor set is actually in force.
func cmpOrSystem(path string) string {
	if path == "" {
		return "system trust store"
	}
	return path
}
