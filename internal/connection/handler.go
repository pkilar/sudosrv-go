// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/handler.go
package connection

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	"sudosrv/internal/relay"
	"sudosrv/internal/sessions"
	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"syscall"
	"time"

	"uuid"
)

// Handler manages a single client connection.
type Handler struct {
	ctx       context.Context
	conn      net.Conn
	config    *config.Config
	processor protocol.Processor
	logID     string
	sessionID string // registry key; matches sessionUUID.String() for new sessions
	session   SessionHandler
	// eventOnly says the session records no I/O (expect_iobufs=false), which
	// decides what may still be sent in it.
	eventOnly bool
	// acceptInfo is what the accepted command's info_msgs said, kept so the ExitMessage --
	// which carries only a run time and an exit value -- can be logged against
	// the command it belongs to. Written once at accept, read on exit, both from
	// this connection's single goroutine.
	acceptInfo *eventInfo
	// ioStart is the submit_time of the accept that opened this connection's
	// I/O log. A sub-command's event records its offset from it. Nil for an
	// event-only session, and after a restart.
	ioStart   *pb.TimeSpec
	registry  *sessions.Registry // optional; nil when the management API is disabled
	startedAt time.Time          // server-side connection start time
	isTLS     bool
	// clock is what the final commit_point of a shutdown is taken from.
	clock commitClock
	// sessionClosed and sessionCloseErr keep the outcome of closeSession.
	sessionClosed   bool
	sessionCloseErr error
	// finished is set once a reject or alert that opened no session has been
	// stored: C's FINISHED state, in which every further message is refused.
	finished bool
	// reportedIncomplete is set once the event log has been told that the
	// session's transcript could not be stored.
	reportedIncomplete bool
	// answered says that the client may take the end of the TLS session for the
	// end of its exchange, without which the connection is only severed. A
	// finished exchange needs no other mark. See close.go.
	answered bool
	// finishedLinger is how long a finished connection is still read, so that
	// such a message gets its error. Replaced in tests.
	finishedLinger time.Duration
	// commitInterval is commitPointInterval, unless replaced for a test.
	commitInterval time.Duration
	// Rate limiting: token bucket refilled at rateRefillPerSec up to rateBurst.
	rateTokens     float64
	rateLastRefill time.Time
	rateLimitMutex sync.Mutex
	// newRecordID names the directory of a record that belongs to no session.
	// Replaced in tests to force collisions.
	newRecordID func() uuid.UUID
	// createRecordDir and syncRecord are the file system steps of storing such
	// a record. Replaced in tests to inject faults.
	createRecordDir func(logDirectory string, id uuid.UUID, perm os.FileMode) (string, error)
	syncRecord      func(*os.File) error
	// journalRecord journals such a record for the upstream. Replaced in
	// tests to inject faults.
	journalRecord func(context.Context, uuid.UUID, *pb.ClientMessage, *config.RelayConfig) (*relay.Session, error)
	// sessionFactories allows for injecting mock session creators during tests.
	sessionFactories struct {
		newLocalStorageSession func(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.LocalStorageConfig) (SessionHandler, error)
		newLocalEventSession   func(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.LocalStorageConfig) (SessionHandler, error)
		newRelaySession        func(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.RelayConfig) (SessionHandler, error)
		newLocalRestartSession func(restartMsg *pb.RestartMessage, cfg *config.LocalStorageConfig) (SessionHandler, error)
		newRelayRestartSession func(restartMsg *pb.RestartMessage, cfg *config.RelayConfig) (SessionHandler, error)
	}
}

// logIDProvider exposes a session's stable base64 log_id for the management
// registry. storage.Session, storage.EventSession, and relay.Session all
// implement it; sessions that do not are registered with an empty ServerLogID.
type logIDProvider interface {
	LogID() string
}

// doneNotifier marks a session whose lifecycle outlives the client connection
// (currently relay sessions, which keep flushing upstream after the client
// disconnects). Implementers handle their own deregistration via an onDone
// callback fired from a background goroutine; the connection handler must
// therefore not deregister them on disconnect, and must guard against the
// race where IsDone() returns true before registerSession has added the
// session to the registry — in that case onDone's Deregister was a no-op
// and the handler must clean up.
type doneNotifier interface {
	IsDone() bool
}

// backgroundSession is a session with work of its own, which Wait waits for and
// which stops when the handler's context is cancelled.
type backgroundSession interface {
	doneNotifier
	Wait()
}

// Rate limiter parameters. A single client connection is allowed to sustain
// rateRefillPerSec messages per second with room for a short burst of rateBurst.
//
// These are a guard against pathological message spam, NOT a traffic shaper.
// They were 100/sec, which is below what an ordinary terminal session produces
// and corrupted every recording that exceeded it: a pty delivers output in
// small reads, so `seq 1 20000` -- 130KB, over in a fraction of a second --
// arrives as 1744 separate ttyout buffers. At 100/sec that session needed 17
// seconds to reach the server.
//
// The damage is worse than slowness, because the throttle is invisible to the
// person being recorded. logsh writes the user's terminal BEFORE handing the
// buffer to the recorder, so output still appears instantly while delivery
// falls behind; the stall is then charged to whatever event comes next and
// written into the timing file as elapsed session time. A replay shows a
// multi-second pause between a keystroke and its output that never happened,
// which makes the transcript actively misleading rather than merely late. The
// same backlog also delays logout, since the exit waits for the server to
// commit the session.
//
// The ceiling below is set an order of magnitude above any rate a real terminal
// produces. Note what does and does not bound resource use here: this limit
// bounds messages, while the 2MB cap in internal/protocol bounds each message
// and max_connections bounds concurrency. A message-rate limit alone never
// bounded bytes -- 100 x 2MB/sec was always permitted -- so raising it does not
// give up a byte-rate guarantee that existed.
const (
	rateRefillPerSec = 50000.0
	rateBurst        = 50000.0
)

// finishedLinger bounds how long a connection stays open after the reject or
// alert that completed it. C closes at once, having first refused anything that
// arrived with that message; reading briefly lets a message already on its way
// be answered the same way. sudo itself closes as soon as it has sent.
const finishedLinger = time.Second

// SessionHandler defines the interface for handling session data (either locally or by relay).
type SessionHandler interface {
	HandleClientMessage(*pb.ClientMessage) (*pb.ServerMessage, error)
	Close() error
}

// NewHandler creates a new handler for a connection. The session registry is
// nil; tests and callers that don't need management-API integration can use
// this form.
func NewHandler(conn net.Conn, cfg *config.Config) *Handler {
	return NewHandlerWithContext(context.Background(), conn, cfg, nil)
}

// NewHandlerWithContext creates a new handler for a connection with context
// support. Pass a non-nil registry to make the connection's session visible to
// the management API; pass nil to disable that integration.
//
// The supplied cfg is captured by value for the lifetime of the connection:
// SIGHUP-driven config changes (notably Server.IdleTimeout) only affect
// connections accepted *after* the reload. The server's reload path explicitly
// rejects listener/mode changes for that reason; numeric tuning knobs like
// IdleTimeout become effective per-connection at next accept.
func NewHandlerWithContext(ctx context.Context, conn net.Conn, cfg *config.Config, registry *sessions.Registry) *Handler {
	_, isTLS := conn.(*tls.Conn)
	h := &Handler{
		ctx:             ctx,
		conn:            conn,
		config:          cfg,
		processor:       protocol.NewProcessorWithCloser(conn, conn, conn),
		registry:        registry,
		startedAt:       time.Now(),
		isTLS:           isTLS,
		rateTokens:      rateBurst,
		rateLastRefill:  time.Now(),
		newRecordID:     uuid.NewV4,
		createRecordDir: storage.CreateUUIDRecordDir,
		syncRecord:      (*os.File).Sync,
		journalRecord:   relay.ForwardRecord,
		finishedLinger:  finishedLinger,
		commitInterval:  commitInterval(ctx),
	}

	// Initialize factories to point to the real session creation functions.
	// Each passes its result through asSessionHandler: a constructor's nil
	// pointer must never reach a SessionHandler.
	h.sessionFactories.newLocalStorageSession = func(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, localCfg *config.LocalStorageConfig) (SessionHandler, error) {
		return asSessionHandler(storage.NewSession(sessionUUID, acceptMsg, localCfg, storage.WithPeer(h.peer())))
	}
	h.sessionFactories.newLocalEventSession = func(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, localCfg *config.LocalStorageConfig) (SessionHandler, error) {
		return asSessionHandler(storage.NewEventSession(sessionUUID, acceptMsg, localCfg, storage.WithPeer(h.peer())))
	}
	h.sessionFactories.newRelaySession = func(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, relayCfg *config.RelayConfig) (SessionHandler, error) {
		// onDone is invoked from the relay's background runner goroutine
		// after it finishes (including any upstream-flush retries) — not
		// here at construction time. The connection-side defer skips
		// deregistering relay sessions for this reason; deregister via
		// onDone so "phase: flushing" stays visible in the management API
		// until the flush truly completes. The active-sessions metric is
		// decremented here for the same reason: until the flush finishes
		// the session is still consuming server resources (cache file +
		// flush goroutine), so it should count as active.
		sid := sessionUUID.String()
		onDone := func() {
			h.registry.Deregister(sid)
			metrics.Global.DecrementActiveSessions()
		}
		return asSessionHandler(relay.NewSession(h.ctx, sessionUUID, acceptMsg, relayCfg, onDone, relay.WithPeer(h.peer())))
	}
	h.sessionFactories.newLocalRestartSession = func(restartMsg *pb.RestartMessage, localCfg *config.LocalStorageConfig) (SessionHandler, error) {
		return asSessionHandler(storage.NewRestartSession(h.ctx, restartMsg, localCfg, storage.WithPeer(h.peer())))
	}
	h.sessionFactories.newRelayRestartSession = func(restartMsg *pb.RestartMessage, relayCfg *config.RelayConfig) (SessionHandler, error) {
		// Like newRelaySession, the relay restart session self-deregisters when
		// its background flusher exits. The registry key is the restart log_id,
		// matching registerRestartSession's h.sessionID.
		logID := restartMsg.GetLogId()
		onDone := func() {
			if h.registry != nil {
				h.registry.Deregister(logID)
			}
			metrics.Global.DecrementActiveSessions()
		}
		return asSessionHandler(relay.NewRestartSession(h.ctx, restartMsg, relayCfg, onDone, relay.WithPeer(h.peer())))
	}
	return h
}

// asSessionHandler converts a session constructor's result to the interface.
// Returning the constructor's values directly would box a nil *storage.Session
// or *relay.Session into a non-nil SessionHandler on failure, which passes every
// `h.session != nil` check and panics on first use.
func asSessionHandler[S SessionHandler](session S, err error) (SessionHandler, error) {
	if err != nil {
		return nil, err
	}
	return session, nil
}

// Handle runs the message processing loop for the connection.
func (h *Handler) Handle() {
	defer func() {
		if h.session != nil {
			// Local sessions are fully closed by Close(); deregister and
			// decrement the active count now. Self-deregistering sessions
			// (relay) own the registry entry's lifetime — and the
			// active-sessions metric — via their onDone callback, which
			// fires when their background flusher exits, possibly long
			// after the connection closes. Hiding "phase: flushing"
			// records or decrementing the metric on disconnect would
			// defeat the management API's purpose.
			if _, selfDeregistering := h.session.(doneNotifier); !selfDeregistering {
				if h.registry != nil {
					h.registry.Deregister(h.sessionID)
				}
				metrics.Global.DecrementActiveSessions()
			}
			// Failures are logged there. What could not be closed may not be
			// stored, so nothing but a message already sent says it is.
			if h.closeSession() != nil {
				h.answered, h.finished = false, false
			}
			// At shutdown the process exits once the handlers have returned, so
			// stay until the session's background work has stopped too. At any
			// other time it carries on without the connection.
			if background, ok := h.session.(backgroundSession); ok && h.ctx.Err() != nil {
				background.Wait()
			}
		}
		// A panic leaves neither mark set on anything it cut short.
		if err := h.closeConnection(h.answered || h.finished); err != nil {
			level := slog.LevelError
			if peerGone(err) {
				level = slog.LevelDebug
			}
			slog.Log(context.Background(), level, "Failed to close processor", "error", err, "remote_addr", h.conn.RemoteAddr())
		}
		slog.Info("Connection closed", "remote_addr", h.conn.RemoteAddr(),
			"active_connections", metrics.Global.GetActiveConnections(), "active_sessions", metrics.Global.GetActiveSessions())
	}()

	// Force the TLS handshake to complete under server_timeout. crypto/tls
	// otherwise performs it lazily inside the first Read, where no deadline
	// applies now that idle_timeout defaults to off — a peer could complete the
	// TCP connection, send nothing, and hold this goroutine and one of
	// max_connections slots forever. C bounds the handshake with the same
	// [server] timeout it uses for writes. Conformance: TLS-022, ARCH-032.
	if err := h.handshakeTLS(); err != nil {
		if h.ctx.Err() != nil && errors.Is(err, context.Canceled) {
			slog.Debug("TLS handshake cut off by the shutdown", "remote_addr", h.conn.RemoteAddr())
			return
		}
		slog.Warn("TLS handshake failed", "error", err, "remote_addr", h.conn.RemoteAddr())
		metrics.Global.IncrementFailedConnections()
		return
	}

	// Shutdown has to reach a handler waiting in a read as well, or its peer is
	// only ever told by the connection closing when the process exits. Writes
	// are not cancelled, since there is still something to say, but bounded.
	stopWake := context.AfterFunc(h.ctx, func() {
		if err := errors.Join(
			h.conn.SetReadDeadline(time.Now()),
			h.conn.SetWriteDeadline(time.Now().Add(shutdownWriteTimeout)),
		); err != nil {
			slog.Debug("Failed to set the deadlines for shutdown", "error", err, "remote_addr", h.conn.RemoteAddr())
		}
	})
	defer stopWake()

	// Main message loop
	for {
		// Check if context is cancelled
		select {
		case <-h.ctx.Done():
			slog.Info("Connection handler stopping due to context cancellation", "remote_addr", h.conn.RemoteAddr())
			h.announceShutdown(nil)
			return
		default:
		}

		// Arm a per-message idle read deadline ONLY if the operator asked for one.
		// IdleTimeout <= 0 (the default) means no deadline, matching the reference
		// C sudo_logsrvd, which adds its steady-state read event with a NULL
		// timeout: "No read timeout, client messages may happen at arbitrary
		// times" (logsrvd/logsrvd.c:1372).
		//
		// Do not "helpfully" arm a fallback deadline when IdleTimeout <= 0, and do
		// not reintroduce a finite default in internal/config. Disconnecting an
		// idle client does not merely truncate its log — sudo's
		// def_ignore_iolog_errors is false by default (plugins/sudoers/defaults.c:610),
		// so the client answers a dropped log connection by killing the command it
		// is running (plugins/sudoers/log_client.c:1919 → terminate_command). An
		// interactive `sudo -s` sitting at a prompt would be SIGKILLed out from
		// under the user.
		//
		// Dead (as opposed to idle) peers are reaped by TCP keepalive, and the
		// blast radius of a stalled peer is bounded by max_connections.
		//
		// Conformance: docs/logsrvd-reference/ ARCH-024, ARCH-045, CONF-025 (breaking).
		// Guarded by TestIdleReadDeadlineOptOut (this package) and
		// TestIdleTimeoutDefaultsToDisabled (internal/config).
		//
		// A finished exchange has no command left to protect, so it is always
		// bounded.
		idle := h.config.Server.IdleTimeout
		if h.finished {
			idle = h.finishedLinger
		}
		var idleDeadline time.Time
		if idle > 0 {
			idleDeadline = time.Now().Add(idle)
			if err := h.conn.SetReadDeadline(idleDeadline); err != nil {
				slog.Error("Failed to set read deadline", "error", err)
				return
			}
		}

		// The deadline just set would have replaced the one that shutdown sets.
		if h.ctx.Err() != nil {
			continue
		}

		clientMsg, err := h.readClientMessage(idleDeadline)
		if errors.Is(err, errExchangeOver) {
			return
		}
		if err != nil {
			// Check if the error is due to context cancellation
			select {
			case <-h.ctx.Done():
				slog.Info("Connection handler stopping due to context cancellation during read", "remote_addr", h.conn.RemoteAddr())
				// A client whose stream has ended is not told of the shutdown,
				// which would say nothing of what it sent. Only one that
				// ended the TLS session itself is answered by the close.
				if errors.Is(err, io.EOF) {
					h.answered = h.clientEndedSession(err)
				} else {
					h.announceShutdown(nil)
				}
				return
			default:
				slog.Debug("Failed to read client message", "error", err, "remote_addr", h.conn.RemoteAddr())
				h.answered = h.clientEndedSession(err)
				return
			}
		}

		// Apply rate limiting as back-pressure: this blocks until a token is
		// available rather than closing the connection, so a legitimate
		// high-throughput session is throttled, not severed. It returns early
		// only on context cancellation (shutdown), so a stalled client can't pin
		// the handler past shutdown — see Server.Wait's bounded grace period.
		if err := h.waitForRateToken(h.ctx); err != nil {
			slog.Debug("Connection handler stopping while rate-limited", "remote_addr", h.conn.RemoteAddr(), "error", err)
			h.announceShutdown(clientMsg)
			return
		}

		serverMsg, err := h.processMessage(clientMsg)
		if err != nil {
			// Attempt to send a fatal error to the client. A protocol
			// violation carries C's own wire text so the peer is told what it
			// did wrong instead of being blamed for a server fault; anything
			// else is an internal failure.
			errText := "Internal Server Error"
			if violation, ok := errors.AsType[*protocolViolation](err); ok {
				errText = violation.reply
			} else if errors.Is(err, errRejectNotStored) {
				errText = errRejectNotStored.Error()
			} else if errors.Is(err, errAlertNotStored) {
				errText = errAlertNotStored.Error()
			}
			// A failure caused by the shutdown itself says nothing against what
			// was sent, and must not be taken for a refusal.
			shuttingDown := h.ctx.Err() != nil && errText == "Internal Server Error"
			if shuttingDown {
				errText = logsrvclient.ShutdownReason
			}
			if shuttingDown && errors.Is(err, context.Canceled) {
				slog.Info("Message abandoned by the shutdown", "error", err, "remote_addr", h.conn.RemoteAddr())
			} else {
				metrics.Global.IncrementMessageErrors()
				slog.Error("Error processing message", "error", err, "remote_addr", h.conn.RemoteAddr(),
					"message_errors", metrics.Global.GetMessageErrors())
			}
			// A message given up because of the shutdown was not stored in
			// part, so what came before it still stands. After any other
			// failure nothing more is acknowledged.
			if shuttingDown && errors.Is(err, context.Canceled) && !h.sendFinalCommitPoint(clientMsg) {
				return
			}
			errMsg := &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: errText}}
			h.answered = h.writeServerMessage(errMsg) == nil
			return
		}

		metrics.Global.IncrementMessagesProcessed()

		if serverMsg != nil {
			if err := h.writeServerMessage(serverMsg); err != nil {
				if h.ctx.Err() != nil && errors.Is(err, os.ErrDeadlineExceeded) {
					slog.Info("Client did not take the reply before the shutdown", "error", err, "remote_addr", h.conn.RemoteAddr())
					return
				}
				slog.Error("Failed to write server message", "error", err, "remote_addr", h.conn.RemoteAddr())
				return
			}
			if point := serverMsg.GetCommitPoint(); point != nil {
				h.clock.acknowledged(point)
			}
			// An error reply ends the exchange, as in C, which closes the
			// connection once the error is written (logsrvd/logsrvd.c,
			// server_msg_cb). Nothing sent after a refusal may be processed.
			if _, refused := serverMsg.Type.(*pb.ServerMessage_Error); refused {
				h.answered = true
				return
			}
		}

		// The ExitMessage ends the session; stop reading, exactly as C does by
		// deleting the read event in handle_exit (sudo_ev_del(evbase, read_ev))
		// and moving to EXITED/FINISHED, where any further message is a state
		// machine error that closes the connection.
		//
		// Continuing to read appended post-Exit records to an already-terminated
		// session. In relay mode they land in a cache file whose ExitMessage has
		// already been written, so the flush replays a session that ends
		// mid-stream and then keeps going -- delivering a truncated duplicate
		// upstream, or looping on a replay the upstream will never acknowledge.
		// One crafted message from an unauthenticated peer was enough to trigger
		// it. The response above (the final commit_point) has already been sent,
		// so a well-behaved client loses nothing.
		//
		// Conformance: docs/logsrvd-reference/ ARCH-036.
		if _, isExit := clientMsg.Type.(*pb.ClientMessage_ExitMsg); isExit {
			slog.Debug("ExitMessage processed; closing connection",
				"remote_addr", h.conn.RemoteAddr())
			h.answered = true
			return
		}
	}
}

// shutdownWriteTimeout bounds the last message to a client at shutdown, so that
// one that has stopped reading cannot hold the shutdown up.
const shutdownWriteTimeout = time.Second

// announceShutdown tells a client whose exchange is not finished what of its
// session is stored, short of the last record, and that it is being cut off.
// Without the error the close looks like a server that took everything, which
// for a session it never acknowledges is all a client has to go on. C sends
// the final commit_point and closes without an error (logsrvd/logsrvd.c,
// server_shutdown).
//
// unstored is as for sendFinalCommitPoint.
func (h *Handler) announceShutdown(unstored *pb.ClientMessage) {
	if h.finished || !h.sendFinalCommitPoint(unstored) {
		return
	}
	msg := &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: logsrvclient.ShutdownReason}}
	if err := h.writeServerMessage(msg); err != nil {
		slog.Debug("Failed to tell the client of the shutdown", "error", err, "remote_addr", h.conn.RemoteAddr())
		return
	}
	h.answered = true
}

// serverTimeoutContext derives a context bounded by server_timeout. A
// non-positive server_timeout disables the bound, matching C's "A value of 0
// will disable the timeout". The returned cancel must always be called.
func (h *Handler) serverTimeoutContext() (context.Context, context.CancelFunc) {
	return h.boundByServerTimeout(h.ctx)
}

func (h *Handler) boundByServerTimeout(parent context.Context) (context.Context, context.CancelFunc) {
	if t := h.config.Server.ServerTimeout; t > 0 {
		return context.WithTimeout(parent, t)
	}
	return context.WithCancel(parent)
}

// writeServerMessage writes one ServerMessage, bounded by server_timeout.
//
// Without a bound a client that completes the handshake and then stops reading
// blocks this goroutine inside write(2) once the socket buffer fills, holding
// its session and one of max_connections slots until the process exits. C arms
// its write events with [server] timeout for exactly this reason
// (logsrvd/logsrvd.c, sudo_ev_add(..., logsrvd_conf_server_timeout(), ...)).
//
// Conformance: docs/logsrvd-reference/ ARCH-032, ARCH-045.
func (h *Handler) writeServerMessage(msg *pb.ServerMessage) error {
	// Not cancelled by shutdown, which bounds the write through its deadline:
	// the answer to a message already handled, or the news that the server is
	// going, still has to be sent.
	ctx, cancel := h.boundByServerTimeout(context.WithoutCancel(h.ctx))
	defer cancel()
	// The deadline set when the shutdown began may have run out while the
	// message being answered was stored, so each later write gets its own.
	if h.ctx.Err() != nil {
		if err := h.conn.SetWriteDeadline(time.Now().Add(shutdownWriteTimeout)); err != nil {
			slog.Debug("Failed to set the write deadline for shutdown", "error", err, "remote_addr", h.conn.RemoteAddr())
		}
	}
	return h.processor.WriteServerMessageContext(ctx, msg)
}

// peerGone reports whether an error from closing a connection only says that
// the peer had already abandoned it or stopped answering, or that it was closed
// already, as a cancelled TLS handshake leaves it. None of those is a fault of
// this server.
func peerGone(err error) bool {
	for _, target := range []error{
		net.ErrClosed, io.ErrClosedPipe, os.ErrDeadlineExceeded,
		syscall.EPIPE, syscall.ECONNRESET, syscall.ETIMEDOUT,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// handshakeTLS completes the TLS handshake under server_timeout, or returns nil
// immediately for a plaintext connection.
//
// crypto/tls would otherwise run the handshake lazily inside the first Read.
// With idle_timeout off by default that read has no deadline, so a peer that
// opens a TCP connection to the TLS port and then says nothing would pin a
// goroutine indefinitely. Doing it explicitly here also means handshake
// failures are reported as such instead of surfacing as a confusing protocol
// read error.
//
// Conformance: docs/logsrvd-reference/ TLS-022, ARCH-032.
func (h *Handler) handshakeTLS() error {
	tlsConn, ok := h.conn.(*tls.Conn)
	if !ok {
		return nil
	}
	ctx, cancel := h.serverTimeoutContext()
	defer cancel()
	return tlsConn.HandshakeContext(ctx)
}

// The error strings C sudo_logsrvd puts on the wire for a message that the
// connection's state does not allow (logsrvd/logsrvd.c): the guard at the top
// of each handler, handle_iobuf, handle_winsize and handle_suspend in a session
// without an I/O log, and the default of handle_client_message.
const (
	stateMachineErrorText   = "state machine error"
	protocolErrorText       = "protocol error"
	unrecognizedMessageText = "unrecognized ClientMessage type"
)

// protocolViolation marks a message that the state of the connection does not
// allow, and carries what the client is told. It is fatal: Handle sends exactly
// one error message and closes the connection, mirroring C, where the failing
// handler sets closure->errstr and client_msg_cb jumps to send_error, which
// stops reading and closes the connection once the error has been written
// (logsrvd/logsrvd.c:1274-1280, :473-508).
//
// Answering and reading on is not a harmless nicety. In relay mode the
// offending message is cached and replayed upstream, where a C sudo_logsrvd
// refuses it for exactly this reason; the flush then fails forever, so one
// bogus message from any peer that can reach the listener pins that session's
// cache file and re-delivers the Accept plus all preceding I/O to the upstream
// on every retry. It also breaks C's one-error-per-connection contract.
//
// Conformance: docs/logsrvd-reference/ PROTO-042, PROTO-043.
// Guarded by TestOutOfOrderMessageIsFatal.
type protocolViolation struct{ reply, detail string }

func (e *protocolViolation) Error() string { return e.detail }

// processMessage runs one client message through the state machine. An
// AcceptMessage that comes back with an error is put on record here, the one
// place every such path passes through.
func (h *Handler) processMessage(clientMsg *pb.ClientMessage) (*pb.ServerMessage, error) {
	inSession := h.session != nil
	resp, err := h.dispatchMessage(clientMsg)
	if accept, ok := clientMsg.Type.(*pb.ClientMessage_AcceptMsg); ok {
		switch {
		case err != nil:
			h.recordRefusal(accept.AcceptMsg, inSession, err.Error())
		case resp.GetError() != "":
			h.recordRefusal(accept.AcceptMsg, inSession, resp.GetError())
		}
	}
	return resp, err
}

// dispatchMessage contains the main state machine for the protocol.
func (h *Handler) dispatchMessage(clientMsg *pb.ClientMessage) (*pb.ServerMessage, error) {
	// A message of no known type is refused as such in every state, as by C's
	// handle_client_message.
	if clientMsg.Type == nil {
		return nil, &protocolViolation{reply: unrecognizedMessageText, detail: "ClientMessage with no type"}
	}

	// Nothing follows a reject or alert that opened no session, as in C
	// (logsrvd/logsrvd.c, FINISHED). Without this one connection could store
	// records without end. The state is checked before the message, as C does.
	if h.finished {
		return nil, &protocolViolation{
			reply:  stateMachineErrorText,
			detail: fmt.Sprintf("%T received after the exchange finished", clientMsg.Type),
		}
	}

	// If a session (relay or local) is active, pass the message to it.
	if h.session != nil {
		// ClientHello and RestartMessage are valid only in INITIAL, so with a
		// session already running they are state-machine errors, not payload
		// for the store (logsrvd/logsrvd.c:665-669, :873-877). Reject them here
		// so they never reach a session — in relay mode reaching the session
		// means being cached and replayed upstream forever.
		switch clientMsg.Type.(type) {
		case *pb.ClientMessage_HelloMsg, *pb.ClientMessage_RestartMsg:
			return nil, &protocolViolation{
				reply:  stateMachineErrorText,
				detail: fmt.Sprintf("%T received during an active session", clientMsg.Type),
			}
		case *pb.ClientMessage_TtyinBuf, *pb.ClientMessage_TtyoutBuf, *pb.ClientMessage_StdinBuf,
			*pb.ClientMessage_StdoutBuf, *pb.ClientMessage_StderrBuf,
			*pb.ClientMessage_WinsizeEvent, *pb.ClientMessage_SuspendEvent:
			// C refuses these by the session's kind before it looks at them.
			if h.eventOnly {
				return nil, &protocolViolation{
					reply:  protocolErrorText,
					detail: fmt.Sprintf("%T received in a session without an I/O log", clientMsg.Type),
				}
			}
		}
		// Before the event log or the store sees it. Accept, Reject and Alert
		// all arrive DURING a session as well as before one (logsrvd/logsrvd.c,
		// handle_accept).
		open := protocol.IOSession
		if h.eventOnly {
			open = protocol.EventSession
		}
		if err := protocol.ValidateClientMessage(clientMsg, open); err != nil {
			return nil, err
		}
		h.warnIgnoredInfo(clientMsg)
		if accept := clientMsg.GetAcceptMsg(); accept != nil {
			if err := h.checkSubmitHost(accept); err != nil {
				return h.refuseSubmitHost(err), nil
			}
		}
		return h.storeInSession(clientMsg)
	}

	// These are recorded or acted on, so they are checked before anything is
	// done with them. Every other type gets its answer from the state machine
	// below.
	switch clientMsg.Type.(type) {
	case *pb.ClientMessage_HelloMsg, *pb.ClientMessage_AcceptMsg, *pb.ClientMessage_AlertMsg,
		*pb.ClientMessage_RejectMsg, *pb.ClientMessage_RestartMsg:
		if err := protocol.ValidateClientMessage(clientMsg, protocol.NoSession); err != nil {
			return nil, err
		}
		h.warnIgnoredInfo(clientMsg)
	}

	// Handle pre-session messages
	switch event := clientMsg.Type.(type) {
	case *pb.ClientMessage_HelloMsg:
		slog.Info("Received ClientHello", "client_id", eventlog.EscapeInvalidUTF8(event.HelloMsg.ClientId), "remote_addr", h.conn.RemoteAddr())
		return h.handleHello()

	case *pb.ClientMessage_AcceptMsg:
		slog.Info("Received AcceptMessage", "expect_io", event.AcceptMsg.ExpectIobufs, "remote_addr", h.conn.RemoteAddr())
		if err := h.checkSubmitHost(event.AcceptMsg); err != nil {
			return h.refuseSubmitHost(err), nil
		}
		return h.handleAccept(event.AcceptMsg)

	case *pb.ClientMessage_AlertMsg:
		slog.Info("Received pre-session AlertMessage",
			"reason", eventlog.EscapeInvalidUTF8(event.AlertMsg.GetReason()),
			"remote_addr", h.conn.RemoteAddr())
		if alertTime := event.AlertMsg.GetAlertTime(); alertTime != nil {
			slog.Info("Alert details", "alert_time", time.Unix(alertTime.TvSec, int64(alertTime.TvNsec)).UTC())
		}
		for _, info := range protocol.RecordedInfo(event.AlertMsg.GetInfoMsgs()) {
			slog.Info("Alert info", "key", eventlog.EscapeInvalidUTF8(info.GetKey()),
				"value", eventlog.EscapeInvalidUTF8(info.GetStrval()))
		}
		h.emitEvent(eventlog.Alert, newEventInfo(event.AlertMsg.GetInfoMsgs()), event.AlertMsg.GetReason())
		// In local mode the event log is the whole record, as in C. A relay
		// has the upstream's event log to reach too.
		if h.config.Server.Mode == "relay" {
			resp, err := h.forwardRecord(clientMsg)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", errAlertNotStored, err)
			}
			// A refusal is not a stored record: only its message answers.
			h.finished = resp.GetError() == ""
			return resp, nil
		}
		h.finished = true
		return nil, nil // No response needed for alerts

	case *pb.ClientMessage_RejectMsg:
		slog.Info("Received RejectMessage", "reason", eventlog.EscapeInvalidUTF8(event.RejectMsg.Reason), "remote_addr", h.conn.RemoteAddr())
		resp, err := h.handleReject(event.RejectMsg)
		h.finished = err == nil && resp.GetError() == ""
		return resp, err

	case *pb.ClientMessage_RestartMsg:
		slog.Info("Received RestartMessage", "log_id", eventlog.EscapeInvalidUTF8(event.RestartMsg.GetLogId()), "remote_addr", h.conn.RemoteAddr())
		return h.handleRestart(event.RestartMsg)

	default:
		// ExitMessage, I/O buffers, window-size and suspend events are valid
		// only in RUNNING, so before any Accept they are state-machine errors.
		// A command run without I/O logging still has its Accept first. C
		// answers with one error and closes (handle_exit, handle_iobuf,
		// handle_winsize, handle_suspend); so must we, or an unauthenticated
		// peer keeps a connection slot and can keep provoking error replies.
		return nil, &protocolViolation{
			reply:  stateMachineErrorText,
			detail: fmt.Sprintf("%T received before session start", event),
		}
	}
}

// emitEvent writes one record to the process-wide event log. It is a no-op when
// no sink is configured, so call sites need no guard.
//
// This is sudo's EVENT log -- the audit line naming who ran what -- and not the
// daemon's operational slog output. Conformance: docs/logsrvd-reference/ CONF-058.
func (h *Handler) emitEvent(t eventlog.EventType, info *eventInfo, reason string) {
	e := info.event(t)
	e.Reason = reason
	e.TSID = h.logID
	eventlog.Global.Log(e)
}

// storeInSession hands a message to the running session and only then writes
// what it reports to the event log, which must not claim a record that is not
// on disk. A message that could not be stored leaves an alert instead, and one
// that was stored without the session being sealed leaves both.
func (h *Handler) storeInSession(clientMsg *pb.ClientMessage) (*pb.ServerMessage, error) {
	returned := false
	defer func() {
		if returned {
			return
		}
		// A panic is passing through, which processMessage does not see.
		const cause = "the server failed while storing it"
		if accept := clientMsg.GetAcceptMsg(); accept != nil {
			h.recordRefusal(accept, true, cause)
		}
		h.recordUnstored(clientMsg, cause)
	}()
	resp, err := h.session.HandleClientMessage(clientMsg)
	returned = true
	switch {
	case errors.Is(err, storage.ErrNotSealed):
		// The message is stored, so the event log gets it as usual.
		h.emitSessionEvent(clientMsg)
		h.recordUnsealed(err.Error())
	case journalledUnsealed(err):
		// Likewise: the message is in the journal and will be forwarded.
		h.emitSessionEvent(clientMsg)
		h.recordUnsealedJournal(clientMsg, err)
	case err != nil:
		h.recordUnstored(clientMsg, err.Error())
	case resp.GetError() != "":
		h.recordUnstored(clientMsg, resp.GetError())
	default:
		if h.clock.record(clientMsg) {
			h.clock.schedule(h.commitInterval)
		}
		h.emitSessionEvent(clientMsg)
	}
	return resp, err
}

// warnIgnoredInfo reports, once for the message, the info entries that no
// record of it will hold.
func (h *Handler) warnIgnoredInfo(clientMsg *pb.ClientMessage) {
	keys := protocol.IgnoredInfoKeys(clientMsg)
	if len(keys) == 0 {
		return
	}
	for i, key := range keys {
		keys[i] = eventlog.EscapeInvalidUTF8(key)
	}
	slog.Warn("InfoMessage entries not recorded: no value, or not one their key takes",
		"keys", keys, "remote_addr", h.conn.RemoteAddr())
}

// emitSessionEvent records what a message inside a running session reports: a
// sub-command's accept or reject, an alert, or the command's exit. C logs each
// of them (logsrvd/logsrvd_local.c).
func (h *Handler) emitSessionEvent(clientMsg *pb.ClientMessage) {
	switch m := clientMsg.Type.(type) {
	case *pb.ClientMessage_AcceptMsg:
		h.emitSubCommandEvent(eventlog.Accept, m.AcceptMsg.GetInfoMsgs(), m.AcceptMsg.GetSubmitTime(), "")
	case *pb.ClientMessage_RejectMsg:
		h.emitSubCommandEvent(eventlog.Reject, m.RejectMsg.GetInfoMsgs(), m.RejectMsg.GetSubmitTime(), m.RejectMsg.GetReason())
	case *pb.ClientMessage_AlertMsg:
		h.emitEvent(eventlog.Alert, newEventInfo(m.AlertMsg.GetInfoMsgs()), m.AlertMsg.GetReason())
	case *pb.ClientMessage_ExitMsg:
		h.emitExitEvent(m.ExitMsg)
	}
}

// emitSubCommandEvent is emitEvent for a command run within a session, which C
// places in the session's I/O log by its time since the session began.
func (h *Handler) emitSubCommandEvent(t eventlog.EventType, msgs []*pb.InfoMessage, submitted *pb.TimeSpec, reason string) {
	e := newEventInfo(msgs).event(t)
	e.Reason = reason
	e.TSID = h.logID
	if h.ioStart != nil && submitted != nil {
		e.Offset = time.Unix(submitted.TvSec, int64(submitted.TvNsec)).
			Sub(time.Unix(h.ioStart.TvSec, int64(h.ioStart.TvNsec)))
	}
	eventlog.Global.Log(e)
}

// resumedSession is a session that can say what the accept that opened it
// carried.
type resumedSession interface {
	OpeningAccept() (*pb.AcceptMessage, error)
}

// incompleteEventReason marks an event written without the identity of the
// command, so that it cannot pass for the record of an anonymous one.
const incompleteEventReason = "incomplete record: the session's accept could not be read"

// recallAccept restores, on the connection that resumes a session, what its
// events are identified and placed by.
func (h *Handler) recallAccept() {
	var accept *pb.AcceptMessage
	err := errors.New("session keeps no record of its accept")
	if s, ok := h.session.(resumedSession); ok {
		accept, err = s.OpeningAccept()
	}
	h.acceptInfo = newEventInfo(accept.GetInfoMsgs())
	h.ioStart = accept.GetSubmitTime()
	if err == nil && !h.acceptInfo.identifies() {
		err = errors.New("the stored accept does not name the user, host and command")
	}
	if err != nil {
		h.acceptInfo.incomplete = true
		slog.Warn("Events of this resumed session will be incomplete", "log_id", h.logID, "error", err)
	}
}

// emitExitEvent records a command's completion. The ExitMessage identifies
// nothing by itself, so the command is recovered from the accept that opened
// the session.
func (h *Handler) emitExitEvent(exitMsg *pb.ExitMessage) {
	info := h.acceptInfo
	if info == nil {
		info = newEventInfo(nil)
	}
	e := info.event(eventlog.Exit)
	e.TSID = h.logID
	if info.incomplete {
		e.Reason = incompleteEventReason
	}
	e.ExitValue = fmt.Sprintf("%d", exitMsg.GetExitValue())
	e.Signal = exitMsg.GetSignal()
	eventlog.Global.Log(e)
}

// registerSession adds the just-created session to the registry, if one is
// configured. Static fields are populated from the AcceptMessage; the live
// MetadataProvider hook is set when the session implements it. ServerLogID is
// pulled from the session at register time via the optional logIDProvider
// interface, so the registered record is complete before any concurrent API
// reader can observe it.
func (h *Handler) registerSession(sessionUUID uuid.UUID, mode string, acceptMsg *pb.AcceptMessage) {
	if h.registry == nil || h.session == nil {
		return
	}
	h.sessionID = sessionUUID.String()
	info := sessions.SessionInfo{
		SessionID:    h.sessionID,
		SessionUUID:  sessionUUID,
		Mode:         mode,
		RemoteAddr:   h.conn.RemoteAddr().String(),
		StartedAt:    h.startedAt,
		ExpectIobufs: acceptMsg.GetExpectIobufs(),
		Info:         protocol.InfoMsgsToMap(acceptMsg.GetInfoMsgs()),
	}
	if st := acceptMsg.GetSubmitTime(); st != nil {
		info.SubmitTime = time.Unix(st.TvSec, int64(st.TvNsec)).UTC()
	}
	if l, ok := h.session.(logIDProvider); ok {
		info.ServerLogID = l.LogID()
	}
	if p, ok := h.session.(sessions.MetadataProvider); ok {
		info.Provider = p
	}
	h.register(info)
	// Race protection: if a self-deregistering session's background runner
	// finished before we registered (e.g. relay cache write failed in
	// NewSession's goroutine), its onDone callback's Deregister was a no-op
	// because the registry entry did not yet exist. Detect that and
	// deregister our just-added entry now.
	if d, ok := h.session.(doneNotifier); ok && d.IsDone() {
		h.registry.Deregister(h.sessionID)
	}
}

// register lists the session in the registry. The log line is what ties the
// management API's name for it to the log_id, and so to the session on disk.
func (h *Handler) register(info sessions.SessionInfo) {
	apiID := h.registry.Register(info)
	slog.Info("Session registered", "api_session_id", apiID,
		"log_id", eventlog.EscapeInvalidUTF8(info.ServerLogID), "remote_addr", info.RemoteAddr)
}

// registerRestartSession is the restart-path equivalent of registerSession.
// Restart sessions resume an existing log, so the base64 log_id is provided
// up-front by the client and used as the registry key directly.
func (h *Handler) registerRestartSession(restartMsg *pb.RestartMessage, mode string) {
	if h.registry == nil || h.session == nil {
		return
	}
	h.sessionID = restartMsg.GetLogId()
	info := sessions.SessionInfo{
		SessionID:   h.sessionID,
		ServerLogID: restartMsg.GetLogId(),
		Mode:        mode,
		RemoteAddr:  h.conn.RemoteAddr().String(),
		StartedAt:   h.startedAt,
		Info:        map[string]any{"event_type": "restart"},
	}
	// The UUID is what the management API calls the session; the log_id that
	// keys the registry here is not shown to it.
	if id, _, err := storage.DecodeLogID(h.sessionID); err != nil {
		slog.Error("Resumed session has a log_id without a UUID", "error", err)
	} else {
		info.SessionUUID = id
	}
	if rt := restartMsg.GetResumePoint(); rt != nil {
		info.Info["resume_point"] = time.Unix(rt.TvSec, int64(rt.TvNsec)).UTC().Format(time.RFC3339Nano)
	}
	if p, ok := h.session.(sessions.MetadataProvider); ok {
		info.Provider = p
	}
	h.register(info)
	// Same race guard as registerSession: a self-deregistering (relay) session
	// whose runner finished before we registered would have had its onDone
	// Deregister no-op; detect that and remove our just-added entry.
	if d, ok := h.session.(doneNotifier); ok && d.IsDone() {
		h.registry.Deregister(h.sessionID)
	}
}

// refreshLogIDFromSession overwrites h.logID with the session's authoritative
// base64-encoded server log_id. Until the session is created, h.logID holds the
// raw UUID string for early diagnostic logging. Once the session exists, the
// log_id used by storage on disk, by the management API, and returned to the
// client is the base64 form — slog must use the same form so operators can
// correlate log entries with sessions.
func (h *Handler) refreshLogIDFromSession() {
	if lp, ok := h.session.(logIDProvider); ok {
		h.logID = lp.LogID()
	}
}

// handleHello responds to a ClientHello immediately, from local configuration,
// in BOTH server modes.
//
// This is deliberate, and it is the visible half of relay mode being
// unconditionally store-and-forward (see RelayConfig in internal/config and
// "A note on relay mode" in README.md). C's *streaming* relay defers the
// downstream ServerHello: connect_relay() runs first and start_protocol() —
// which formats the greeting — is reached only after the upstream's own
// ServerHello arrives (logsrvd/logsrvd.c:1550-1558,1650-1658 →
// logsrvd/logsrvd_relay.c:709-711). C's store_first relay does what we do here,
// greeting the client up front because no upstream connection exists yet
// (logsrvd/logsrvd.c:209-212 selects cms_journal and skips connect_relay).
//
// The consequence to accept: a client cannot infer an upstream outage from a
// delayed or absent greeting. Its command proceeds and the session is spooled.
// Sites that need the outage to block the command set require_upstream, which
// dials the upstream at Accept time instead.
//
// Conformance: docs/logsrvd-reference/ RELAY-003, CONF-043.
func (h *Handler) handleHello() (*pb.ServerMessage, error) {
	helloResponse := &pb.ServerHello{
		ServerId:    h.config.Server.ServerID,
		Subcommands: true,
	}
	return &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: helloResponse}}, nil
}

// waitForRateToken implements token-bucket rate limiting to bound the rate at
// which a single connection's messages are processed. Each connection is
// refilled at rateRefillPerSec tokens/sec up to rateBurst; each processed
// message consumes one token. The token-bucket smooths bursts that straddle
// second boundaries.
//
// When the bucket is empty this BLOCKS until the next token refills (returning
// only on context cancellation) rather than terminating the connection. This is
// deliberate: the reference C sudo_logsrvd imposes no application-level rate
// limit, and a legitimate high-throughput session (a verbose build, `yes`, a
// large `cat`) routinely emits hundreds of ttyout buffers in a sub-second burst.
// Closing the connection on excess would truncate such a session and make the
// stock client report a fatal log error. Blocking instead applies back-pressure:
// the handler stops reading, TCP flow control slows the client, and no audit
// data is lost. Memory stays bounded because at most one message is held in
// flight while we wait.
func (h *Handler) waitForRateToken(ctx context.Context) error {
	for {
		h.rateLimitMutex.Lock()
		now := time.Now()
		elapsed := now.Sub(h.rateLastRefill).Seconds()
		if elapsed > 0 {
			h.rateTokens += elapsed * rateRefillPerSec
			if h.rateTokens > rateBurst {
				h.rateTokens = rateBurst
			}
			h.rateLastRefill = now
		}
		if h.rateTokens >= 1 {
			h.rateTokens--
			h.rateLimitMutex.Unlock()
			return nil
		}
		// Bucket empty: compute how long until one token refills, then sleep
		// (without holding the mutex) before re-checking. The deficit is < 1
		// token, so the wait is at most 1/rateRefillPerSec seconds.
		wait := time.Duration((1 - h.rateTokens) / rateRefillPerSec * float64(time.Second))
		h.rateLimitMutex.Unlock()
		if wait <= 0 {
			wait = time.Millisecond // floor to avoid a busy spin on rounding
		}

		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

// applyRuncwdFallback implements the three-tier fallback logic for runcwd as per sudo logging.c:1008-1014.
// Tier 1: Use def_runcwd if configured (and not "*")
// Tier 2: Use runas user's home directory if login shell mode
// Tier 3: Use submitting user's current working directory
func (h *Handler) applyRuncwdFallback(acceptMsg *pb.AcceptMessage) {
	// Create a map for quick lookups of info messages
	infoMap := make(map[string]string)
	for _, info := range protocol.RecordedInfo(acceptMsg.InfoMsgs) {
		if strval := info.GetStrval(); strval != "" {
			infoMap[info.GetKey()] = strval
		}
	}

	// Check if runcwd is already set and valid (Tier 1)
	if runcwd, exists := infoMap["runcwd"]; exists && runcwd != "" && runcwd != "*" {
		// Tier 1: Explicit runcwd is configured and valid, use it as-is
		slog.Debug("Using explicit runcwd", "runcwd", runcwd)
		return
	}

	// Tier 2: Check for login shell mode
	loginShell := infoMap["login_shell"] == "true" || infoMap["login_shell"] == "1"
	if loginShell {
		if runhome := infoMap["runhome"]; runhome != "" {
			// Use runas user's home directory for login shells
			h.setOrUpdateInfoMessage(acceptMsg, "runcwd", runhome)
			slog.Debug("Applied runcwd fallback tier 2 (login shell)", "runcwd", runhome)
			return
		}
	}

	// Tier 3: Fall back to submitting user's current working directory
	if submitcwd := infoMap["submitcwd"]; submitcwd != "" {
		h.setOrUpdateInfoMessage(acceptMsg, "runcwd", submitcwd)
		slog.Debug("Applied runcwd fallback tier 3 (submit cwd)", "runcwd", submitcwd)
	} else if cwd := infoMap["cwd"]; cwd != "" {
		// Some clients might send "cwd" instead of "submitcwd"
		h.setOrUpdateInfoMessage(acceptMsg, "runcwd", cwd)
		slog.Debug("Applied runcwd fallback tier 3 (cwd)", "runcwd", cwd)
	}
}

// setOrUpdateInfoMessage adds or updates an InfoMessage in the AcceptMessage.
func (h *Handler) setOrUpdateInfoMessage(acceptMsg *pb.AcceptMessage, key, value string) {
	// First try to find existing message to update
	for _, info := range acceptMsg.InfoMsgs {
		if info.GetKey() == key {
			info.Value = &pb.InfoMessage_Strval{Strval: value}
			return
		}
	}

	// The message is validated again as it is stored or journalled, and by the
	// upstream of a relay, so a full list takes no more: the value is then not
	// recorded, and the message stays as the client sent it.
	if len(acceptMsg.InfoMsgs) >= protocol.InfoEntriesMax {
		slog.Warn("No room to record a derived value in a full info list", "key", key)
		return
	}

	// If not found, add new InfoMessage
	acceptMsg.InfoMsgs = append(acceptMsg.InfoMsgs, &pb.InfoMessage{
		Key:   key,
		Value: &pb.InfoMessage_Strval{Strval: value},
	})
}

// handleReject logs a rejected command event. In local mode, it persists a
// log.json event record to disk. In relay mode, it journals the message and
// forwards it upstream.
//
// A record that cannot be stored is an error: it is counted, the client is told
// "error logging reject event" and the connection ends, as with sudo_logsrvd.
func (h *Handler) handleReject(rejectMsg *pb.RejectMessage) (*pb.ServerMessage, error) {
	// Emitted before the mode check: a refused command is an audit event in
	// every mode, whether or not the record below can be stored.
	h.emitEvent(eventlog.Reject, newEventInfo(rejectMsg.GetInfoMsgs()), rejectMsg.GetReason())

	switch h.config.Server.Mode {
	case "local":
	case "relay":
		resp, err := h.forwardRecord(&pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: rejectMsg}})
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errRejectNotStored, err)
		}
		return resp, nil
	default:
		return nil, fmt.Errorf("unknown server mode: %s", h.config.Server.Mode)
	}

	// Build the event record
	eventRecord := map[string]any{
		"event_type":  "reject",
		"reason":      rejectMsg.GetReason(),
		"server_peer": h.peer(),
	}
	if st := rejectMsg.GetSubmitTime(); st != nil {
		eventRecord["submit_time"] = time.Unix(st.TvSec, int64(st.TvNsec)).UTC().Format(time.RFC3339Nano)
	}

	// Merge client-supplied info messages into the record, but never let them
	// overwrite the authoritative fields (event_type, reason, submit_time) we
	// already set above.
	for k, v := range protocol.InfoMsgsToMap(rejectMsg.GetInfoMsgs()) {
		if _, exists := eventRecord[k]; exists {
			continue
		}
		eventRecord[k] = v
	}

	data, err := storage.EncodeLogJSON(eventRecord)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRejectNotStored, err)
	}
	// A reject record shares the UUID hierarchy with sessions but deliberately
	// not storage's iolog_dir templating: a template can reference %{command}
	// and %{runuser}, and a rejected command has no run identity to expand them
	// from.
	logJSONPath, err := h.storeRejectRecord(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRejectNotStored, err)
	}

	slog.Info("Wrote reject event log", "path", logJSONPath, "reason", eventlog.EscapeInvalidUTF8(rejectMsg.GetReason()))
	return nil, nil
}

// forwardRecord journals a reject, or an alert outside a session, for the
// upstream. The record is durable when it returns without an error, and one
// that was journalled without being sealed is alerted. The response is nil
// unless require_upstream refuses the record, as it would an accept.
func (h *Handler) forwardRecord(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
	record, err := h.journalRecord(h.ctx, h.newRecordID(), msg, &h.config.Relay)
	if record != nil {
		// Journalled. The upstream will know it as coming from this relay.
		h.logPeer(record.LogID())
	}
	switch {
	case errors.Is(err, relay.ErrUpstreamUnreachable):
		return h.refuseUnauditable(), nil
	case journalledUnsealed(err):
		h.recordUnsealedJournal(msg, err)
	}
	return nil, err
}

// handleRestart resumes an existing session from a RestartMessage.
func (h *Handler) handleRestart(restartMsg *pb.RestartMessage) (*pb.ServerMessage, error) {
	switch h.config.Server.Mode {
	case "local":
		session, err := h.sessionFactories.newLocalRestartSession(restartMsg, &h.config.LocalStorage)
		if err != nil {
			h.reportRefusedResume(restartMsg, err)
			return nil, fmt.Errorf("failed to create restart session: %w", err)
		}
		h.session = session
		h.logID = restartMsg.GetLogId()
		h.clock.resume(restartMsg.GetResumePoint())
		h.recallAccept()
		h.registerRestartSession(restartMsg, "local")
		h.logPeer(h.logID)
		metrics.Global.IncrementSessions()
		metrics.Global.IncrementLocalSessions()
		slog.Info("Resumed local storage session via restart",
			"log_id", h.logID, "total_sessions", metrics.Global.GetTotalSessions())
		return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: restartMsg.GetLogId()}}, nil

	case "relay":
		// Resume locally by appending to the still-cached session (see
		// relay.NewRestartSession). Go's batch relay cannot forward the restart
		// upstream the way C does, because the upstream never saw the original
		// session and the client holds a relay-local log_id.
		session, err := h.sessionFactories.newRelayRestartSession(restartMsg, &h.config.Relay)
		if err != nil {
			h.reportRefusedResume(restartMsg, err)
			return nil, fmt.Errorf("failed to resume relay session: %w", err)
		}
		h.session = session
		h.logID = restartMsg.GetLogId()
		h.clock.resume(restartMsg.GetResumePoint())
		h.recallAccept()
		h.registerRestartSession(restartMsg, "relay")
		h.logPeer(h.logID)
		metrics.Global.IncrementSessions()
		metrics.Global.IncrementRelaySessions()
		slog.Info("Resumed relay session via restart",
			"log_id", h.logID, "upstream", h.config.Relay.UpstreamHost,
			"total_sessions", metrics.Global.GetTotalSessions())
		// The client transitions straight to SEND_IO after a RestartMessage and
		// does not await a reply, so we send none (avoiding an extra log_id msg).
		return nil, nil

	default:
		return nil, fmt.Errorf("restart not supported in %s mode", h.config.Server.Mode)
	}
}

// refuseUnauditable is the answer to a command that require_upstream forbids.
// Handle closes the connection after sending it.
func (h *Handler) refuseUnauditable() *pb.ServerMessage {
	slog.Warn("Refusing command: no auditable path to the upstream log server",
		"remote_addr", h.conn.RemoteAddr())
	return &pb.ServerMessage{Type: &pb.ServerMessage_Error{
		Error: "unable to reach upstream log server; command refused (require_upstream is set)",
	}}
}

// handleAccept sets up a session for an accepted command.
func (h *Handler) handleAccept(acceptMsg *pb.AcceptMessage) (*pb.ServerMessage, error) {
	// Apply the three-tier runcwd fallback logic before processing
	h.applyRuncwdFallback(acceptMsg)

	info := newEventInfo(acceptMsg.InfoMsgs)
	sessionUUID := uuid.NewV4()
	h.logID = sessionUUID.String() // Store UUID string for logging
	// Retained so the ExitMessage, which carries no identifying fields of its
	// own, can be logged against the command it belongs to.
	h.acceptInfo = info

	h.eventOnly = !acceptMsg.ExpectIobufs
	if h.eventOnly {
		resp, evErr := h.handleEventOnlyAccept(sessionUUID, acceptMsg)
		// A refused session was not stored, so it is not logged as accepted;
		// processMessage records it as an alert instead. The refusal does not
		// mean the command will not run: sudo sends an event-only accept
		// without waiting for an answer and by default ignores log errors
		// (def_ignore_logfile_errors).
		if evErr == nil && resp.GetError() == "" {
			h.emitEvent(eventlog.Accept, info, "")
		}
		return resp, evErr
	}

	// Initialize the correct session handler based on server mode
	switch h.config.Server.Mode {
	case "local":
		session, err := h.sessionFactories.newLocalStorageSession(sessionUUID, acceptMsg, &h.config.LocalStorage)
		if err != nil {
			return nil, fmt.Errorf("failed to create local storage session: %w", err)
		}
		h.session = session
		h.refreshLogIDFromSession()
		h.registerSession(sessionUUID, "local", acceptMsg)
		h.logPeer(h.logID)
		metrics.Global.IncrementSessions()
		metrics.Global.IncrementLocalSessions()
		slog.Info("Started local storage session", "log_id", h.logID,
			"total_sessions", metrics.Global.GetTotalSessions(), "local_sessions", metrics.Global.GetLocalSessions())

	case "relay":
		session, err := h.sessionFactories.newRelaySession(sessionUUID, acceptMsg, &h.config.Relay)
		if err != nil {
			// A fail-closed refusal is a policy outcome, not a server fault, so
			// tell the client specifically why its command is being denied
			// instead of collapsing it into "Internal Server Error". sudo relays
			// this text to the user. Conformance: RELAY-010.
			if errors.Is(err, relay.ErrUpstreamUnreachable) {
				return h.refuseUnauditable(), nil
			}
			return nil, fmt.Errorf("failed to create relay session: %w", err)
		}
		h.session = session
		h.refreshLogIDFromSession()
		h.registerSession(sessionUUID, "relay", acceptMsg)
		h.logPeer(h.logID)
		metrics.Global.IncrementSessions()
		metrics.Global.IncrementRelaySessions()
		slog.Info("Started relay session", "log_id", h.logID, "upstream", h.config.Relay.UpstreamHost,
			"total_sessions", metrics.Global.GetTotalSessions(), "relay_sessions", metrics.Global.GetRelaySessions())

	default:
		return nil, fmt.Errorf("unknown server mode: %s", h.config.Server.Mode)
	}
	h.ioStart = acceptMsg.GetSubmitTime()

	// The first message to the session handler is the AcceptMessage itself
	// to allow it to initialize and send back the initial log_id. The log_id
	// is also captured at registerSession time via the logIDProvider getter,
	// so we don't need to update the registry on the response.
	resp, err := h.session.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: acceptMsg}})
	// A local session creates its files on this call, so only now is it known
	// to be stored. The event is emitted after the session exists so that TSID
	// carries its log ID, which ties an audit line to its transcript.
	if err == nil && resp.GetError() == "" {
		h.emitEvent(eventlog.Accept, info, "")
	}
	return resp, err
}

func (h *Handler) handleEventOnlyAccept(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage) (*pb.ServerMessage, error) {
	slog.Info("Handling event-only log (no I/O buffers expected)", "remote_addr", h.conn.RemoteAddr())

	switch h.config.Server.Mode {
	case "local":
		session, err := h.sessionFactories.newLocalEventSession(sessionUUID, acceptMsg, &h.config.LocalStorage)
		if err != nil {
			return nil, fmt.Errorf("failed to create local event-only session: %w", err)
		}
		h.session = session
		h.refreshLogIDFromSession()
		h.registerSession(sessionUUID, "local", acceptMsg)
		h.logPeer(h.logID)
		metrics.Global.IncrementSessions()
		metrics.Global.IncrementLocalSessions()
		slog.Info("Started local event-only session", "log_id", h.logID,
			"total_sessions", metrics.Global.GetTotalSessions(), "local_sessions", metrics.Global.GetLocalSessions())
	case "relay":
		session, err := h.sessionFactories.newRelaySession(sessionUUID, acceptMsg, &h.config.Relay)
		if err != nil {
			// Same fail-closed refusal as the I/O path in handleAccept: an
			// event-only session is still a privileged command, so tell the
			// client why it is being denied rather than reporting a server
			// fault. Conformance: RELAY-010.
			if errors.Is(err, relay.ErrUpstreamUnreachable) {
				return h.refuseUnauditable(), nil
			}
			return nil, fmt.Errorf("failed to create relay event-only session: %w", err)
		}
		h.session = session
		h.refreshLogIDFromSession()
		h.registerSession(sessionUUID, "relay", acceptMsg)
		h.logPeer(h.logID)
		metrics.Global.IncrementSessions()
		metrics.Global.IncrementRelaySessions()
		slog.Info("Started relay event-only session", "log_id", h.logID, "upstream", h.config.Relay.UpstreamHost,
			"total_sessions", metrics.Global.GetTotalSessions(), "relay_sessions", metrics.Global.GetRelaySessions())
	default:
		return nil, fmt.Errorf("unknown server mode: %s", h.config.Server.Mode)
	}

	// sudo clients do not expect a log_id response for event-only accepts.
	return nil, nil
}
