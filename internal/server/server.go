// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/server.go
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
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
	"time"
)

// Server manages listeners and handles graceful shutdown.
type Server struct {
	config     atomic.Pointer[config.Config]
	configPath string
	logLevel   *slog.LevelVar
	// logLevelPinned keeps reload away from logLevel; see PinLogLevel.
	logLevelPinned bool
	waitGroup      sync.WaitGroup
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
	// apiCert is the management API's TLS key pair, nil when it has none. A
	// reload replaces it; see keyPairReloader for renewals in place.
	apiCert atomic.Pointer[keyPairReloader]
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

// PinLogLevel makes the current log level outlast reloads. It is for a level
// given on the command line, which overrides the configured one for as long as
// the process runs. Call it before Wait.
func (s *Server) PinLogLevel() {
	s.logLevelPinned = true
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
		logClientAuth(cfg)
	}

	for _, w := range listenerSet(cfg) {
		bl, err := s.bindListener(w.addr, w.isTLS, s.tlsProvider)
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
		if cfg.API.TLSCertFile != "" {
			cert, err := newKeyPairReloader(cfg.API.TLSCertFile, cfg.API.TLSKeyFile)
			if err != nil {
				s.closeListeners()
				return fmt.Errorf("management API: failed to load TLS key pair: %w", err)
			}
			s.apiCert.Store(cert)
			apiSrv.SetCertificateSource(func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return s.apiCert.Load().GetCertificate(h)
			})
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
		// Deliveries outlive the sessions that queued them. Cancelling the
		// context drops what is queued; shutdown then waits for the attempts
		// already running, so that none is still renaming or sending a journal
		// when the process exits. What was not delivered stays in the cache
		// directory for the next start.
		s.waitGroup.Go(func() {
			<-s.ctx.Done()
			waitRelayDeliveries()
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

// Bounds of the pause between retries of a failing Accept.
const (
	minAcceptRetryDelay = 5 * time.Millisecond
	maxAcceptRetryDelay = time.Second
)

// nextAcceptRetryDelay is the pause after another failed Accept, given the one
// before it; zero means the previous Accept succeeded. The delays double up to
// a cap, as in net/http.Server.Serve.
func nextAcceptRetryDelay(previous time.Duration) time.Duration {
	if previous == 0 {
		return minAcceptRetryDelay
	}
	return min(2*previous, maxAcceptRetryDelay)
}

// acceptLoop accepts new connections on a listener until that listener is
// closed or the server shuts down.
// Launched via waitGroup.Go, which owns the Done call.
func (s *Server) acceptLoop(listener net.Listener) {
	var retryDelay time.Duration
	for {
		select {
		case <-s.ctx.Done():
			slog.Info("Stopping accept loop", "address", listener.Addr())
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return // shutting down; the listener was closed under us
			}
			// A closed listener never accepts again. This is how the loop of a
			// listener dropped by a reload ends; it is not a failed connection.
			if errors.Is(err, net.ErrClosed) {
				slog.Debug("Stopping accept loop of closed listener", "address", listener.Addr())
				return
			}
			// Anything else, such as running out of file descriptors, may pass.
			retryDelay = nextAcceptRetryDelay(retryDelay)
			metrics.Global.IncrementFailedConnections()
			slog.Error("Failed to accept connection", "error", err, "address", listener.Addr(),
				"retry_in", retryDelay, "failed_connections", metrics.Global.GetFailedConnections())
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(retryDelay):
			}
			continue
		}
		retryDelay = 0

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

		// Bound how long the peer may take to say what it is here for.
		guard := preSessionConnOf(conn)
		if guard != nil {
			guard.arm(s.config.Load().Server.ServerTimeout)
		}

		s.waitGroup.Go(func() {
			if guard != nil {
				defer guard.disarm()
			}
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
	// Severed, not closed: a panic has answered nothing, and the end of the TLS
	// session would say otherwise.
	if err := connection.Sever(conn); err != nil && !errors.Is(err, net.ErrClosed) {
		slog.Warn("Failed to close connection after panic", "error", err, "remote_addr", conn.RemoteAddr())
	}
}

// APIShutdownTimeout is the longest a shutdown waits for the management API's
// requests to end.
const APIShutdownTimeout = 5 * time.Second

// gracefulShutdown stops the server. The order matters: nothing new is taken
// on, then what is running is told to stop and waited for, and only then is the
// event log closed, because a connection records events until it is finished.
func (s *Server) gracefulShutdown(shutdownTimeout time.Duration) {
	// Stop accepting. This unblocks the accept loops.
	for _, l := range s.listeners {
		if err := l.ln.Close(); err != nil {
			slog.Error("Failed to close listener", "address", l.addr, "error", err)
		}
	}

	// Stop the management API before the sessions, so callers see a clean
	// refusal rather than a stale snapshot of sessions that are about to tear
	// down. http.Server.Shutdown drains in-flight requests but stops accepting
	// new ones immediately.
	// Give it at most half of the overall shutdown budget so the protocol
	// listeners and their handlers still get their fair share.
	if s.apiServer != nil {
		apiTimeout := APIShutdownTimeout
		if shutdownTimeout > 0 && shutdownTimeout/2 < apiTimeout {
			apiTimeout = shutdownTimeout / 2
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), apiTimeout)
		if err := s.apiServer.Shutdown(shutCtx); err != nil {
			slog.Error("Management API shutdown error", "error", err)
		}
		cancel()
	}

	// Tell the connection handlers and the background work to stop, and wait
	// for them. An event logged while they unwind still reaches its destination.
	s.cancel()
	s.waitForGoroutines(shutdownTimeout)

	// Last. Whatever outlived the timeout has its later events reported in the
	// operational log instead, and what is still on its way has
	// eventlog.DrainTimeout to get there before it is reported too.
	if err := eventlog.Global.Shutdown(); err != nil {
		slog.Error("Event log close error", "error", err)
	}
}

// waitForGoroutines waits for everything under the server's WaitGroup (accept
// loops, connection handlers, the management API, orphan relay recovery), for
// shutdownTimeout at most. Zero or less means no limit.
func (s *Server) waitForGoroutines(shutdownTimeout time.Duration) {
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
//
// A reload is all or nothing, as in C, where a failed apply leaves the running
// configuration in place (logsrvd/logsrvd.c:1879-1890). Everything that can
// fail is done first, by prepareReload, without touching the running server;
// only when all of it has succeeded is it put in force.
//
// The one thing a rejected reload still does is reopen the event logfile in
// force: see rejectReload.
func (s *Server) reload() {
	newCfg, plan, err := s.buildReload()
	if err != nil {
		s.rejectReload(err)
		return
	}
	s.commitReload(newCfg, plan)

	slog.Info("Config reload complete", "path", s.configPath)
}

// buildReload reads the configuration file and builds what it asks for,
// without touching the running server.
func (s *Server) buildReload() (*config.Config, *reloadPlan, error) {
	cfg, err := config.LoadConfigRequired(s.configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("could not load config: %w", err)
	}
	if err := config.Validate(cfg); err != nil {
		return nil, nil, fmt.Errorf("validation failed: %w", err)
	}
	if err := CheckTLS12CipherNames(cfg); err != nil {
		return nil, nil, fmt.Errorf("validation failed: %w", err)
	}
	if reason := restartRequiredReloadChange(s.config.Load(), cfg); reason != "" {
		return nil, nil, fmt.Errorf("change requires restart: %s", reason)
	}
	plan, err := s.prepareReload(cfg)
	if err != nil {
		return nil, nil, err
	}
	return cfg, plan, nil
}

// rejectReload keeps the running configuration and says so. SIGHUP is also how
// logrotate asks for the event logfile to be reopened, and a mistake elsewhere
// in the configuration must not leave events going to the rotated file, to be
// lost when that is compressed or removed. So the logfile in force is reopened
// first.
func (s *Server) rejectReload(cause error) {
	cfg := s.config.Load()
	eventLog := eventlog.SettingsFrom(cfg)
	if eventLog.Type == eventlog.TypeLogfile {
		if err := eventlog.Global.Configure(eventLog); err != nil {
			slog.Error("Config reload: could not reopen the event logfile in force; events still go to the file opened before",
				"path", eventLog.FilePath, "error", err)
		}
	}

	level := cfg.Server.ServerOperationalLogLevel
	if s.logLevel != nil {
		level = s.logLevel.Level().String()
	}
	slog.Error("Config reload rejected; keeping previous config: its listeners, TLS settings, log level and event log stay in force",
		"path", s.configPath, "error", cause,
		"listen_address", cfg.Server.ListenAddress,
		"listen_address_tls", cfg.Server.ListenAddressTLS,
		"tls_cacert_file", cfg.Server.TLSCACertFile,
		"tls_check_peer", cfg.Server.TLSCheckPeer,
		"log_level", level,
		"eventlog_type", eventLog.Type,
		"eventlog_path", eventLog.FilePath)
}

// reloadPlan is everything a new configuration needs, built but not in force.
type reloadPlan struct {
	logLevel slog.Level
	// tlsProvider and tlsConfig are nil when no TLS listener is wanted. The
	// provider is the running one when there is one, because the listeners
	// already bound are served by it.
	tlsProvider *tlsConfigProvider
	tlsConfig   *tls.Config
	eventLog    *eventlog.Pending
	// apiCert is nil when the running API has no TLS.
	apiCert   *keyPairReloader
	listeners *listenerPlan
}

// prepareReload builds what cfg asks for. On error it has released whatever it
// built, and the running server is as it was.
func (s *Server) prepareReload(cfg *config.Config) (*reloadPlan, error) {
	plan := &reloadPlan{}

	levelName := cfg.Server.ServerOperationalLogLevel
	if levelName == "" {
		levelName = "info"
	}
	level, err := config.ParseLogLevel(levelName)
	if err != nil {
		return nil, fmt.Errorf("server.server_operational_log_level: %w", err)
	}
	plan.logLevel = level

	if cfg.Server.ListenAddressTLS != "" {
		// Built on every reload, whether or not the settings changed: the files
		// behind unchanged paths may have been replaced.
		tlsConfig, err := buildTLSConfig(cfg)
		if err != nil {
			return nil, fmt.Errorf("TLS parameters could not be applied: %w", err)
		}
		plan.tlsConfig = tlsConfig
		plan.tlsProvider = s.tlsProvider
		if plan.tlsProvider == nil {
			// TLS is being turned on by this reload.
			plan.tlsProvider = &tlsConfigProvider{}
			plan.tlsProvider.use(tlsConfig)
		}
	}

	// The API's paths cannot change at runtime, but the files behind them
	// are read again, as the protocol listener's are.
	if s.apiCert.Load() != nil {
		cert, err := newKeyPairReloader(cfg.API.TLSCertFile, cfg.API.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("management API TLS key pair could not be loaded: %w", err)
		}
		plan.apiCert = cert
	}

	// Conformance: docs/logsrvd-reference/ ARCH-019, CONF-019.
	listeners, err := s.planListeners(cfg, plan.tlsProvider)
	if err != nil {
		return nil, fmt.Errorf("listeners could not be rebuilt: %w", err)
	}
	plan.listeners = listeners

	// The event log last: preparing it can create the logfile, so nothing that
	// can still reject the reload may follow. Binding, above, leaves nothing
	// behind once released.
	eventLog, err := eventlog.Global.Prepare(eventlog.SettingsFrom(cfg))
	if err != nil {
		listeners.discard()
		return nil, fmt.Errorf("event log could not be reconfigured: %w", err)
	}
	plan.eventLog = eventLog

	return plan, nil
}

// commitReload puts a prepared configuration in force. Nothing here can fail.
func (s *Server) commitReload(cfg *config.Config, plan *reloadPlan) {
	plan.eventLog.Commit()

	if plan.tlsProvider != nil {
		plan.tlsProvider.use(plan.tlsConfig)
		slog.Info("Config reload: TLS files re-read; the next handshake uses them",
			"min_version", cfg.Server.TLSMinVersion,
			"check_peer", cfg.Server.TLSCheckPeer)
		logClientAuth(cfg)
	}
	s.tlsProvider = plan.tlsProvider
	if plan.apiCert != nil {
		s.apiCert.Store(plan.apiCert)
	}

	if cfg.Server.Mode == "relay" {
		applyRelayReload(&s.config.Load().Relay, &cfg.Relay)
		relay.LogSettingWarnings(&cfg.Relay)
	}

	// New connections use the new config from here on.
	s.config.Store(cfg)

	switch {
	case s.logLevel == nil || s.logLevel.Level() == plan.logLevel:
	case s.logLevelPinned:
		slog.Info("Config reload: the log level given on the command line stays in force",
			"log_level", s.logLevel.Level().String(), "configured", plan.logLevel.String())
	default:
		oldLevel := s.logLevel.Level()
		s.logLevel.Set(plan.logLevel)
		slog.Info("Config reload: log level changed", "old", oldLevel.String(), "new", plan.logLevel.String())
	}

	// Last, so that whatever a new listener accepts sees all of the above.
	s.commitListeners(plan.listeners)
}

// restartRequiredReloadChange names the first setting whose new value cannot be
// applied to a running server, or "" when the reload can proceed.
//
// The listen addresses and the TLS material used to be listed here. They are
// not any more: planListeners rebinds the address set and tlsConfigProvider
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

// waitRelayDeliveries blocks until no relay delivery is running. A variable so
// that a test can stand in for a delivery that is slow to stop.
var waitRelayDeliveries = relay.WaitDeliveries

// metricsAttrs is what the periodic metrics line reports. A relay adds the
// journals in its cache directory by state: all but the waiting ones are parked,
// and each of those is the only copy of a session its upstream does not hold in
// full.
func (s *Server) metricsAttrs() []any {
	attrs := []any{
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
		"eventlog_write_failures", eventlog.Global.WriteFailures(),
	}
	if s.config.Load().Server.Mode == "relay" {
		journals := relay.CurrentJournalCounts()
		attrs = append(attrs,
			"relay_journals_waiting", journals.Waiting,
			"relay_journals_rejected", journals.Rejected,
			"relay_journals_incomplete", journals.Incomplete,
			"relay_journals_failed", journals.Failed,
			"relay_journals_cut", journals.Cut,
		)
	}
	return attrs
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
			slog.Info("Server metrics", s.metricsAttrs()...)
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
