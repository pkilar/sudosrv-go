// SPDX-License-Identifier: Apache-2.0

// Package api implements the optional management HTTP API for sudosrv. It
// exposes read-only endpoints for enumerating active sessions and querying
// per-session metadata. Authentication is a static bearer token loaded from
// configuration; transport security is provided by an optional TLS listener.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/relay"
	"sudosrv/internal/sessions"
	"time"

	"uuid"
)

// maxAPIRequestBody caps inbound request bodies. The API only serves GETs,
// so an honest client sends no body; any oversized payload is hostile.
const maxAPIRequestBody = 4096

// Server owns the management HTTP server. Construct with NewServer, then call
// Listen synchronously to bind the address (so port-in-use and TLS load
// errors surface at startup), and finally Serve to begin handling requests.
// Shutdown stops Serve cleanly.
type Server struct {
	cfg      config.APIConfig
	registry *sessions.Registry
	httpSrv  *http.Server
	listener net.Listener
	// tokenHash is sha256(token). Comparing fixed-length digests with
	// subtle.ConstantTimeCompare removes the length side-channel that the
	// raw-token compare leaks (ConstantTimeCompare returns 0 immediately on
	// length mismatch).
	tokenHash [sha256.Size]byte
	// getCertificate, when set, supplies the TLS certificate per handshake
	// in place of the files Listen would read once.
	getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	authFailures   eventlog.LogLimiter
	// Token holders turned away because all their places are taken.
	refusals eventlog.LogLimiter
	// What net/http reports, which a peer can provoke as often as it likes:
	// failed TLS handshakes, and everything else, counted apart so that the one
	// cannot crowd the other out.
	handshakeErrors eventlog.LogLimiter
	serverErrors    eventlog.LogLimiter
}

// NewServer validates the configuration, loads the bearer token, and prepares
// an *http.Server. The server is not yet listening when this returns; call
// Listen to bind synchronously, then Serve to begin handling requests.
func NewServer(cfg config.APIConfig, registry *sessions.Registry) (*Server, error) {
	if cfg.ListenAddress == "" {
		return nil, errors.New("api: ListenAddress is required")
	}
	if registry == nil {
		return nil, errors.New("api: registry is required")
	}
	token, err := config.LoadAPIToken(cfg)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	s := &Server{cfg: cfg, registry: registry, tokenHash: sha256.Sum256([]byte(token))}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sessions", s.handleList)
	mux.HandleFunc("GET /api/v1/sessions/{id}", s.handleGet)
	mux.HandleFunc("GET /api/v1/relay", s.handleRelay)

	s.httpSrv = &http.Server{
		Addr: cfg.ListenAddress,
		// Authentication comes before routing, so that a peer without the token
		// gets the same answer, and loses its connection, whatever it asks.
		Handler:                      limitBody(s.authMW(mux)),
		DisableGeneralOptionsHandler: true, // "OPTIONS *" is no exception
		ConnContext:                  withLimitConn,
		ErrorLog:                     log.New(serverErrorLog{s}, "", 0),
		// Header timeout protects against slow-header slowloris, and is how
		// long a connection has to send its first request; WriteTimeout covers
		// slow-receiver clients. MaxHeaderBytes caps a giant header
		// flood before we allocate per-request buffers.
		// ReadTimeout is the same: no request of this API has a body to wait
		// for, and it bounds the wait where net/http refuses a request by
		// itself and then reads for the body it announced.
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readHeaderTimeout,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    1 << 14, // 16 KiB; default 1 MiB is excessive for an admin API
	}
	return s, nil
}

// readHeaderTimeout bounds the TLS handshake, and then the request line and
// headers. A client of this API sends them at once.
const readHeaderTimeout = 5 * time.Second

// idleTimeout is how long a connection is kept open between requests. It is what
// gets the places of the token holders back from connections left idle.
const idleTimeout = 60 * time.Second

type limitConnKey struct{}

// withLimitConn lets the authentication of a request find its connection.
func withLimitConn(ctx context.Context, conn net.Conn) context.Context {
	if secured, ok := conn.(*tls.Conn); ok {
		conn = secured.NetConn()
	}
	if limited, ok := conn.(*limitConn); ok {
		ctx = context.WithValue(ctx, limitConnKey{}, limited)
	}
	return ctx
}

// serverErrorLog passes what net/http reports on to the daemon's log, at a
// bounded rate.
type serverErrorLog struct{ s *Server }

func (w serverErrorLog) Write(p []byte) (int, error) {
	message := strings.TrimSuffix(string(p), "\n")
	limiter := &w.s.serverErrors
	if strings.HasPrefix(message, "http: TLS handshake error") {
		limiter = &w.s.handshakeErrors
	}
	if suppressed, ok := limiter.Allow(); ok {
		slog.Warn("Management API server error",
			"error", eventlog.EscapeInvalidUTF8(message), "suppressed", suppressed)
	}
	return len(p), nil
}

// limitBody wraps every request body in a MaxBytesReader. The API is GET-only,
// so 4 KiB is plenty for any conceivable future POST/PUT body and rejects
// arbitrary-size hostile bodies before they can chew up memory.
func limitBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBody)
		}
		h.ServeHTTP(w, r)
	})
}

// SetCertificateSource makes the TLS listener ask getCertificate for the
// certificate on every handshake, so that the caller can replace it while the
// server runs. Without it the files are read once, by Listen. Call it before
// Listen; it has no effect on a plaintext listener.
func (s *Server) SetCertificateSource(getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	s.getCertificate = getCertificate
}

// Listen synchronously binds the configured address and, if TLS is configured,
// sets up the certificate. Bind failures (e.g. port already in use) and
// TLS-load failures are returned here so callers can detect them at startup
// rather than discover the API silently absent.
func (s *Server) Listen() error {
	if s.listener != nil {
		return errors.New("api: Listen called more than once")
	}
	var tlsCfg *tls.Config
	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		var err error
		if tlsCfg, err = buildTLSConfig(s.cfg, s.getCertificate); err != nil {
			return err
		}
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("api: listen on %s: %w", s.cfg.ListenAddress, err)
	}
	s.listener = newLimitListener(ln)
	if tlsCfg != nil {
		s.listener = tls.NewListener(s.listener, tlsCfg)
	}
	return nil
}

// buildTLSConfig centralizes TLS settings so future hardening (mTLS, OCSP
// stapling, custom curve preferences) lives in one place. TLS 1.3 is the
// floor — its cipher suites are not configurable and are all AEAD, so we
// don't enumerate CipherSuites (those entries would be silently ignored).
//
// Unlike the sudo protocol surfaces (server.tls_min_version / relay.tls_min_version,
// which may be lowered to 1.2 for legacy peers), the management API is pinned to
// TLS 1.3: it is a new admin-only endpoint with no legacy-client compatibility
// requirement, so there is no reason to weaken its floor.
func buildTLSConfig(cfg config.APIConfig, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*tls.Config, error) {
	if getCertificate != nil {
		return &tls.Config{GetCertificate: getCertificate, MinVersion: tls.VersionTLS13}, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("api: load tls keypair: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// Serve handles HTTP requests on the listener bound by Listen. It blocks
// until Shutdown is called and returns http.ErrServerClosed in that case.
func (s *Server) Serve() error {
	if s.listener == nil {
		return errors.New("api: Serve called before Listen")
	}
	return s.httpSrv.Serve(s.listener)
}

// Addr returns the bound listener's address. Useful in tests where the
// configured address may use port 0.
func (s *Server) Addr() net.Addr {
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Shutdown gracefully stops the HTTP server. In-flight requests are allowed
// to finish until ctx is cancelled, after which they are forcibly closed.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

// authMW enforces a constant-time bearer-token check on every request.
// Both the configured token and the supplied token are hashed once with
// SHA-256 before comparison so a) ConstantTimeCompare always operates on
// equal-length inputs (the raw compare leaks "your token is wrong length"
// via early return) and b) timing is independent of how long the attacker's
// guess happens to be.
func (s *Server) authMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, prefix) {
			s.refuse(w, r, "missing or malformed Authorization header")
			return
		}
		provided := sha256.Sum256([]byte(h[len(prefix):]))
		if subtle.ConstantTimeCompare(provided[:], s.tokenHash[:]) != 1 {
			s.refuse(w, r, "invalid token")
			return
		}
		if conn, ok := r.Context().Value(limitConnKey{}).(*limitConn); ok && !conn.authenticate() {
			s.turnAway(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refuse answers a request that failed authentication and records who sent it.
// Nothing the peer sent is logged: a near miss is close to the token.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, reason string) {
	if suppressed, ok := s.authFailures.Allow(); ok {
		slog.Warn("Management API authentication failed",
			"remote_addr", r.RemoteAddr, "reason", reason, "suppressed", suppressed)
	}
	// A peer without the token does not get to keep one of the connections.
	// Every request passes here before it is routed, so there is no path or
	// method that leaves it one.
	answerAndClose(w, http.StatusUnauthorized, reason)
}

// turnAway answers a request with the right token when every place for a
// connection that has presented it is taken.
func (s *Server) turnAway(w http.ResponseWriter, r *http.Request) {
	if suppressed, ok := s.refusals.Allow(); ok {
		slog.Warn("Management API connection limit reached, refusing connection",
			"remote_addr", r.RemoteAddr, "limit", maxAuthenticated, "suppressed", suppressed)
	}
	answerAndClose(w, http.StatusServiceUnavailable, "too many connections")
}

// answerAndClose answers with an error and ends the connection with the answer,
// whatever is left of the request.
func answerAndClose(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Connection", "close")
	writeError(w, status, msg)
	// Before it closes, net/http reads for the rest of a body the request
	// announced, for as long as the read deadline allows. A deadline already
	// past ends that at once; the answer, still to be flushed, is not affected.
	if err := http.NewResponseController(w).SetReadDeadline(time.Unix(1, 0)); err != nil {
		slog.Debug("Failed to end the read of a refused API request", "error", err)
	}
}

// handleList responds with a summary of every active session, sorted newest-first.
func (s *Server) handleList(w http.ResponseWriter, _ *http.Request) {
	sessionsSnap := s.registry.Snapshot()
	out := struct {
		Count    int              `json:"count"`
		Sessions []sessionSummary `json:"sessions"`
	}{
		Count:    len(sessionsSnap),
		Sessions: make([]sessionSummary, 0, len(sessionsSnap)),
	}
	for _, info := range sessionsSnap {
		out.Sessions = append(out.Sessions, summarize(info, s.cfg.ExposeSensitiveFields))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleGet responds with the metadata for a single session, looked up by the
// session_id the API gave it.
func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	info, ok := s.registry.ByAPIID(id)
	if !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, detail(info, s.cfg.ExposeSensitiveFields))
}

// relayStatus is the response of the relay endpoint: the journals in the relay
// cache that no session is writing, and the copies of what restarts cut from
// journals. A parked journal or a cut copy needs an operator.
type relayStatus struct {
	Waiting    int64 `json:"journals_waiting"`
	Rejected   int64 `json:"journals_rejected"`
	Incomplete int64 `json:"journals_incomplete"`
	Failed     int64 `json:"journals_failed"`
	Cut        int64 `json:"journals_cut"`
}

// handleRelay responds with the state of the relay cache. All counts are zero
// on a server that does not relay.
func (s *Server) handleRelay(w http.ResponseWriter, _ *http.Request) {
	c := relay.CurrentJournalCounts()
	writeJSON(w, http.StatusOK, relayStatus{
		Waiting:    c.Waiting,
		Rejected:   c.Rejected,
		Incomplete: c.Incomplete,
		Failed:     c.Failed,
		Cut:        c.Cut,
	})
}

// sessionSummary is the per-session record returned by the list endpoint. It
// pulls a small subset of fields out of the InfoMsgs map for at-a-glance
// triage; clients needing every field should call the per-session endpoint.
type sessionSummary struct {
	SessionID        string    `json:"session_id"`
	StorageUUID      string    `json:"storage_uuid,omitempty"`
	Mode             string    `json:"mode"`
	SubmitUser       string    `json:"submituser,omitempty"`
	SubmitHost       string    `json:"submithost,omitempty"`
	RunUser          string    `json:"runuser,omitempty"`
	Command          string    `json:"command,omitempty"`
	TTYName          string    `json:"ttyname,omitempty"`
	StartedAt        time.Time `json:"started_at"`
	SubmitTime       time.Time `json:"submit_time,omitzero"`
	RemoteAddr       string    `json:"remote_addr,omitempty"`
	MessagesReceived int64     `json:"messages_received"`
	LastActivity     time.Time `json:"last_activity,omitzero"`
}

// sessionDetail is the per-session record returned by the GET endpoint. No
// response carries the log_id, which is what resumes a session, and without
// expose_sensitive_fields none carries the storage UUID it is made from.
type sessionDetail struct {
	SessionID    string         `json:"session_id"`
	StorageUUID  string         `json:"storage_uuid,omitempty"`
	Mode         string         `json:"mode"`
	RemoteAddr   string         `json:"remote_addr,omitempty"`
	StartedAt    time.Time      `json:"started_at"`
	SubmitTime   time.Time      `json:"submit_time,omitzero"`
	ExpectIobufs bool           `json:"expect_iobufs"`
	Info         map[string]any `json:"info"`
	Live         liveStats      `json:"live"`
}

type liveStats struct {
	MessagesReceived int64     `json:"messages_received"`
	BytesReceived    int64     `json:"bytes_received"`
	LastActivity     time.Time `json:"last_activity,omitzero"`
	SessionDir       string    `json:"session_dir,omitempty"`
	CacheFile        string    `json:"cache_file,omitempty"`
	Phase            string    `json:"phase,omitempty"`
}

// storageUUID is the UUID the session is stored under, if it may be shown.
func storageUUID(info sessions.SessionInfo, sensitive bool) string {
	if !sensitive || info.SessionUUID == uuid.Nil() {
		return ""
	}
	return info.SessionUUID.String()
}

func summarize(info sessions.SessionInfo, sensitive bool) sessionSummary {
	// The string-typed assertion shorthand returns "" on miss, which is what
	// the omitempty tags on these fields expect anyway, so no explicit ok-check
	// is needed.
	// Every string that came from a client is escaped on its way into a
	// response; the registry keeps the bytes as they were sent.
	out := sessionSummary{
		SessionID:   info.APIID,
		StorageUUID: storageUUID(info, sensitive),
		Mode:        info.Mode,
		StartedAt:   info.StartedAt,
		SubmitTime:  info.SubmitTime,
		RemoteAddr:  info.RemoteAddr,
	}
	text := func(key string) string {
		s, _ := info.Info[key].(string)
		return eventlog.EscapeInvalidUTF8(s)
	}
	out.SubmitUser = text("submituser")
	out.SubmitHost = text("submithost")
	out.RunUser = text("runuser")
	out.Command = text("command")
	out.TTYName = text("ttyname")

	if info.Provider != nil {
		stats := info.Provider.LiveStats()
		out.MessagesReceived = stats.MessagesReceived
		out.LastActivity = stats.LastActivity
	}
	return out
}

// isEnvironment reports whether an info key holds environment variables:
// sudo's runenv, submitenv and runenv_override, and anything named like them.
func isEnvironment(key string) bool {
	return strings.Contains(strings.ToLower(key), "env")
}

// detail builds the GET response. Without sensitive the environment, the
// storage UUID and the server's own paths are left out.
func detail(info sessions.SessionInfo, sensitive bool) sessionDetail {
	// Info is a reference to the registry's own map. EscapeInvalidUTF8Map
	// returns a copy, so nothing done to a response can reach the registry.
	var infoCopy map[string]any
	if info.Info != nil {
		infoCopy = eventlog.EscapeInvalidUTF8Map(info.Info)
		if !sensitive {
			maps.DeleteFunc(infoCopy, func(key string, _ any) bool { return isEnvironment(key) })
		}
	}
	out := sessionDetail{
		SessionID:    info.APIID,
		StorageUUID:  storageUUID(info, sensitive),
		Mode:         info.Mode,
		RemoteAddr:   info.RemoteAddr,
		StartedAt:    info.StartedAt,
		SubmitTime:   info.SubmitTime,
		ExpectIobufs: info.ExpectIobufs,
		Info:         infoCopy,
	}
	if info.Provider != nil {
		s := info.Provider.LiveStats()
		out.Live = liveStats{
			MessagesReceived: s.MessagesReceived,
			BytesReceived:    s.BytesReceived,
			LastActivity:     s.LastActivity,
			Phase:            s.Phase,
		}
		if sensitive {
			out.Live.SessionDir = eventlog.EscapeInvalidUTF8(s.SessionDir)
			out.Live.CacheFile = s.CacheFile
		}
	}
	return out
}

// jsonInternalErrorBody is the canned response written when JSON encoding
// itself fails. Hoisted to package level to avoid a per-error allocation.
var jsonInternalErrorBody = []byte(`{"error":"internal server error"}` + "\n")

// writeJSON marshals body into a buffer first so an encoding failure can
// produce a 500 response instead of a 200 with truncated JSON. Once
// WriteHeader has fired, the status is locked and the client will see
// whatever we already wrote.
//
// Cache-Control: no-store keeps an authenticated session listing out of
// shared caches; X-Content-Type-Options: nosniff prevents content sniffing
// from reinterpreting the JSON payload.
func writeJSON(w http.ResponseWriter, status int, body any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(body); err != nil {
		slog.Error("api: failed to encode JSON response", "error", err)
		setSecurityHeaders(w)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(jsonInternalErrorBody)
		return
	}
	setSecurityHeaders(w)
	w.WriteHeader(status)
	// Session metadata is the client's text, and whoever reads a response may
	// do so in a terminal: encoding/json leaves DEL and the C1 controls raw.
	if _, err := w.Write(eventlog.EscapeJSONControls(buf.Bytes())); err != nil {
		slog.Error("api: failed to write JSON response", "error", err)
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
