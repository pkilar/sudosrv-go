// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/client.go

// Package logsrvclient is the client half of the sudo_logsrv protocol: dialling
// a log server, completing the ClientHello/ServerHello handshake, framing
// messages for a local journal, and interpreting a server's acknowledgement.
//
// It was extracted from internal/relay, which had accumulated a complete and
// well-tested client while nominally being a server component. Two callers now
// share it:
//
//   - internal/relay, forwarding journalled sessions to an upstream log server.
//   - cmd/logsh, the recording login shell, originating sessions of its own.
//
// The package deliberately owns no session state, no retry loop, and no disk
// layout. Those belong to the caller, because relay and logsh disagree about
// all three: relay always journals then flushes, while logsh streams when it
// can and journals only when it must.
package logsrvclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"time"
)

// DefaultResponseTimeout bounds a single message exchange when Config leaves
// ResponseTimeout unset. It matches C's [relay] timeout default
// (logsrvd/logsrvd_conf.c:827-841,1639).
const DefaultResponseTimeout = 30 * time.Second

// ErrUpstreamRejected reports that the server answered with an error or abort
// ServerMessage. It is distinguished from every other failure because it is the
// one that will never succeed on retry: the server parsed the session and said
// no, so the next attempt gets the same answer. Callers use it to terminate a
// retry loop and dead-letter the session rather than spinning on it.
//
// C has no such distinction and no dead-letter path at all. A rejected journal
// there is left in outgoing/ and retried on every subsequent daemon start,
// forever (logsrvd/logsrvd_relay.c:638-661 tears the connection down with the
// state still RUNNING, which is neither FINISHED nor CONNECTING, so the file is
// neither unlinked nor re-queued). Conformance: docs/logsrvd-reference/ RELAY-049.
var ErrUpstreamRejected = errors.New("upstream rejected the session")

// ShutdownReason is the text of the error message with which this project's
// server cuts off an unfinished exchange because it is shutting down. C sends
// nothing then (logsrvd/logsrvd.c, server_shutdown).
const ShutdownReason = "server shutting down"

// ErrServerShuttingDown reports an error message carrying ShutdownReason. It
// says nothing against the session, which must be sent again, so it is not an
// ErrUpstreamRejected.
var ErrServerShuttingDown = errors.New("server is shutting down")

// serverError is the error for an error message from a server.
func serverError(reason string) error {
	if reason == ShutdownReason {
		return ErrServerShuttingDown
	}
	return fmt.Errorf("%w: %s", ErrUpstreamRejected, reason)
}

// Config holds everything Connect needs to reach one log server. It is a plain
// value type rather than a pointer into internal/config so that callers with
// unrelated configuration shapes -- a relay section, a logsh YAML file -- can
// each build one without depending on the other's schema.
type Config struct {
	// ClientID is announced in the ClientHello. Servers log it, so it should
	// name the component and its version.
	ClientID string

	UpstreamHost string
	UseTLS       bool

	// TLSSkipVerify disables chain and hostname verification of the server
	// certificate. It defaults to FALSE, i.e. the server IS verified -- a
	// deliberate divergence from C, which does not verify by default:
	// tls_checkpeer is initialised to false (logsrvd/logsrvd_conf.c:1688) and
	// tls_client_setup only installs SSL_CTX_set_verify when check_peer is set
	// (logsrvd/tls_client.c:251-256). Stock sudo_logsrvd therefore relays
	// complete transcripts of privileged sessions to any peer that completes a
	// handshake. Conformance: docs/logsrvd-reference/ TLS-027.
	TLSSkipVerify bool
	TLSMinVersion string // "1.2" or "1.3" (empty means 1.3)

	TLSCertFile   string // client cert presented to the server
	TLSKeyFile    string // key for TLSCertFile
	TLSCACertFile string // CA bundle used to verify the server

	ConnectTimeout time.Duration

	// ResponseTimeout bounds each message exchange AFTER the connection is
	// established, mirroring C's [relay] timeout. It is deliberately a separate
	// knob from ConnectTimeout: the dial budget is a latency figure, while this
	// is how long a busy server may take to fsync a session and answer.
	//
	// Reusing a 5s ConnectTimeout here made a server that acknowledged a session
	// in more than 5s fail the flush, so the journal was kept and the entire
	// session replayed on the next attempt -- the same transcript stored twice
	// under two log IDs. Conformance: docs/logsrvd-reference/ CONF-039.
	ResponseTimeout time.Duration
}

// OperationTimeout is the post-connect exchange budget, falling back to
// DefaultResponseTimeout. Do not fold this back together with ConnectTimeout;
// see the ResponseTimeout field comment for the duplicate-audit-record bug that
// caused.
func (c Config) OperationTimeout() time.Duration {
	if c.ResponseTimeout > 0 {
		return c.ResponseTimeout
	}
	return DefaultResponseTimeout
}

// WithTimeout runs fn under a context bounded by OperationTimeout.
func (c Config) WithTimeout(parent context.Context, fn func(context.Context) error) error {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, c.OperationTimeout())
	defer cancel()
	return fn(ctx)
}

// checkHello requires the server's first message to be its ServerHello. An
// error here is about the connection: no session has been sent, so it is never
// ErrUpstreamRejected, which would retire one.
func checkHello(msg *pb.ServerMessage) error {
	switch m := msg.Type.(type) {
	case *pb.ServerMessage_Hello:
		return nil
	case *pb.ServerMessage_Error:
		if m.Error == ShutdownReason {
			return ErrServerShuttingDown
		}
		return fmt.Errorf("server answered ClientHello with an error: %q", m.Error)
	case *pb.ServerMessage_Abort:
		return fmt.Errorf("server answered ClientHello with an abort: %q", m.Abort)
	default:
		return fmt.Errorf("server answered ClientHello with %T, not a ServerHello", msg.Type)
	}
}

// Connect dials the log server, completes the ClientHello/ServerHello
// handshake, and returns a Processor positioned to send session messages.
// The caller owns the returned Processor and must Close it.
func Connect(ctx context.Context, cfg Config) (protocol.Processor, error) {
	dialer := &net.Dialer{Timeout: cfg.ConnectTimeout}
	// The dial budget also bounds the TLS handshake, so there is always one.
	if dialer.Timeout <= 0 {
		dialer.Timeout = cfg.OperationTimeout()
	}
	var conn net.Conn
	var raw *eofRecorder
	var err error

	slog.Debug("Dialing log server", "host", cfg.UpstreamHost, "use_tls", cfg.UseTLS, "tls_skip_verify", cfg.TLSSkipVerify)
	if cfg.UseTLS {
		tlsConfig, tlsErr := buildTLSConfig(cfg)
		if tlsErr != nil {
			return nil, tlsErr
		}
		conn, raw, err = dialTLS(ctx, dialer, cfg.UpstreamHost, tlsConfig)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", cfg.UpstreamHost)
	}

	if err != nil {
		return nil, fmt.Errorf("dial failed: %w", err)
	}

	proc := protocol.NewProcessorWithCloser(conn, conn, conn)
	slog.Debug("Starting handshake with log server")
	helloMsg := &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: cfg.ClientID}}}
	if err := cfg.WithTimeout(ctx, func(opCtx context.Context) error {
		return proc.WriteClientMessageContext(opCtx, helloMsg)
	}); err != nil {
		_ = proc.Close()
		return nil, fmt.Errorf("failed to send ClientHello: %w", err)
	}
	var greeting *pb.ServerMessage
	if err := cfg.WithTimeout(ctx, func(opCtx context.Context) error {
		greeting, err = proc.ReadServerMessageContext(opCtx)
		return err
	}); err != nil {
		_ = proc.Close()
		return nil, fmt.Errorf("failed to receive ServerHello: %w", err)
	}
	if err := checkHello(greeting); err != nil {
		_ = proc.Close()
		return nil, err
	}
	tcp := conn
	if raw != nil {
		tcp = raw.Conn
	}
	socket, ok := tcp.(*net.TCPConn)
	if !ok {
		_ = proc.Close()
		return nil, fmt.Errorf("dialled a %T, not a TCP connection", tcp)
	}
	return &upstreamConn{Processor: proc, conn: conn, raw: raw, tcp: socket}, nil
}

func buildTLSConfig(cfg Config) (*tls.Config, error) {
	minVer, err := config.TLSVersion(cfg.TLSMinVersion)
	if err != nil {
		return nil, fmt.Errorf("invalid tls_min_version: %w", err)
	}
	// The forward-secret AEAD suites the server side accepts. Without a list,
	// crypto/tls also offers CBC suites for TLS 1.2.
	suites, err := config.CipherSuites(nil)
	if err != nil {
		return nil, fmt.Errorf("TLS 1.2 cipher suites: %w", err)
	}
	tlsConfig := &tls.Config{InsecureSkipVerify: cfg.TLSSkipVerify, MinVersion: minVer, CipherSuites: suites}

	// Present a client certificate when one is configured, so a server running
	// with tls_checkpeer accepts us. Without this, such a server rejects every
	// flush at the handshake and the journal directory grows without bound --
	// and for a store-and-forward caller the failure is silent, because the
	// session was already acknowledged downstream.
	// Conformance: docs/logsrvd-reference/ TLS-025, CONF-045.
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		cert, certErr := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if certErr != nil {
			return nil, fmt.Errorf("load client certificate: %w", certErr)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	// A named CA bundle replaces the platform trust store for this server only,
	// which is how a private-CA server is trusted without installing its root
	// system-wide. An unreadable or empty bundle is fatal rather than a silent
	// fall back to the system store: a typo'd path would otherwise trust the
	// public web PKI instead of the one CA that was meant.
	// Conformance: docs/logsrvd-reference/ TLS-007.
	if cfg.TLSCACertFile != "" {
		pem, readErr := os.ReadFile(cfg.TLSCACertFile)
		if readErr != nil {
			return nil, fmt.Errorf("read CA bundle %s: %w", cfg.TLSCACertFile, readErr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA bundle %s contains no usable PEM certificates", cfg.TLSCACertFile)
		}
		tlsConfig.RootCAs = pool
	}
	return tlsConfig, nil
}

// ReadAck consumes server messages until the session is acknowledged.
//
// waitCommit selects WHICH acknowledgement counts, and getting it wrong loses
// audit data. An I/O session is only durable once the server sends its FINAL
// commit_point, so waitCommit must be true there: accepting the log_id (or an
// interim commit_point) as proof of delivery means a caller can retire the
// journal -- often the only remaining copy -- while the server is still writing,
// so the session ends up nowhere with no retry scheduled.
//
// Event-only sessions are never acknowledged at all, so callers must not call
// this function for them; blocking on a reply that is never coming hangs the
// caller forever.
//
// An error or abort from the server is always a failure, and always
// ErrUpstreamRejected.
// ReadCommitAtLeast consumes server messages until a commit point covering
// minElapsed arrives.
//
// Waiting for ANY commit point is not enough, and the difference is a real
// durability hole. The server sends them on a timer while a session runs
// (ACK_FREQUENCY), so by the time a client sends its ExitMessage there may well
// be an interim commit point already queued on the socket. A reader that returns on the first one it sees
// returns BEFORE the exit has been processed -- so the caller concludes the
// session is durable, exits, and lets sshd tear the connection down while the
// server has not yet written the exit record.
//
// A commit point carries the elapsed time the server has committed, so the
// final one is identified the way C's client identifies it: committed >=
// elapsed, where elapsed is the sum of the delays the client itself sent.
//
// The wait fails, with an error that is context.DeadlineExceeded, once
// OperationTimeout has passed without a commit point later than every one before
// it and, on Linux, without the server acknowledging more data. A server that
// repeats a commit point, or goes back to an earlier one, is getting nowhere.
//
// Progress does not extend the wait past closeWaitCeiling, or OperationTimeout
// if that is longer. A server that goes on sending later commit points, none of them covering minElapsed,
// would otherwise be waited for without end. An honest one has at most what the
// socket buffers hold still to store when the wait begins, and then a commit
// point to send, which one of this project does within two commit intervals.
func ReadCommitAtLeast(ctx context.Context, proc protocol.Processor, cfg Config, minElapsed time.Duration) error {
	ceiling := max(closeCeiling(ctx), cfg.OperationTimeout())
	bounded, cancel := context.WithTimeoutCause(ctx, ceiling,
		fmt.Errorf("no commit point covering the session after %v: %w", ceiling, context.DeadlineExceeded))
	defer cancel()
	wait := watchProgress(bounded, proc, cfg.OperationTimeout())
	defer wait.stop()

	latest := time.Duration(math.MinInt64)
	for {
		srvMsg, err := proc.ReadServerMessageContext(wait.ctx)
		if err != nil && ctx.Err() == nil && wait.ctx.Err() != nil {
			err = context.Cause(wait.ctx)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("server closed the connection before acknowledging the session: %w", err)
		}
		if err != nil {
			return err
		}

		switch m := srvMsg.Type.(type) {
		case *pb.ServerMessage_Error:
			return serverError(m.Error)
		case *pb.ServerMessage_Abort:
			return fmt.Errorf("%w (abort): %s", ErrUpstreamRejected, m.Abort)
		case *pb.ServerMessage_CommitPoint:
			committed := protocol.DelayDuration(m.CommitPoint)
			if committed >= minElapsed {
				return nil
			}
			// An interim commit point from earlier in the session. Keep reading.
			if committed > latest {
				latest = committed
				wait.advanced()
			}
		}
	}
}

func ReadAck(ctx context.Context, proc protocol.Processor, cfg Config, waitCommit bool) error {
	for {
		var srvMsg *pb.ServerMessage
		err := cfg.WithTimeout(ctx, func(opCtx context.Context) error {
			var readErr error
			srvMsg, readErr = proc.ReadServerMessageContext(opCtx)
			return readErr
		})
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("server closed the connection before acknowledging the session: %w", err)
		}
		if err != nil {
			return err
		}

		switch m := srvMsg.Type.(type) {
		case *pb.ServerMessage_Error:
			// A definitive refusal, not a failure to be reached: the server
			// parsed this session and said no, so every retry gets the same
			// answer. ErrUpstreamRejected routes it to the dead-letter path
			// instead of the retry loop. Conformance: RELAY-049.
			return serverError(m.Error)
		case *pb.ServerMessage_Abort:
			return fmt.Errorf("%w (abort): %s", ErrUpstreamRejected, m.Abort)
		case *pb.ServerMessage_CommitPoint:
			return nil
		}
		if !waitCommit {
			return nil
		}
	}
}
