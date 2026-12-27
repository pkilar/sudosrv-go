// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/session.go
package relay

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"google.golang.org/protobuf/proto"
)

const (
	// FlushingSuffix is appended to a cache file while it is being flushed upstream.
	// Exported so startup orphan recovery can identify mid-flush files.
	FlushingSuffix = ".flushing"
	// DeliveredSuffix is appended to a cache file whose contents have been
	// flushed upstream but which we could not Remove (e.g. permission or IO
	// error). Orphan recovery globs *.log and *.log.flushing, so files with
	// this suffix are invisible to it — preventing the duplicate-upstream
	// hazard that would arise from re-flushing already-delivered messages.
	DeliveredSuffix = ".delivered"
	// RejectedSuffix marks a journal the upstream DEFINITIVELY refused -- it
	// answered our replay with an error or abort ServerMessage rather than
	// failing to be reached. Retrying that is pointless: the upstream parsed the
	// session and said no, so the next attempt gets the same answer.
	//
	// C has no such distinction and no dead-letter path at all. A rejected
	// journal there is left in outgoing/ and retried on every subsequent daemon
	// start, forever (logsrvd/logsrvd_relay.c:638-661 tears the connection down
	// with the state still RUNNING, which is neither FINISHED nor CONNECTING, so
	// the file is neither unlinked nor re-queued). Conformance: RELAY-049.
	RejectedSuffix = ".rejected"
	// IncompleteSuffix marks a journal whose whole records were transmitted but
	// which must not be retired: it holds an I/O session with no ExitMessage, so
	// no commit point is coming for it however many times it is replayed (a
	// client that died mid-session), or it holds a damaged record, so it was
	// not read to its end.
	//
	// It is kept rather than removed so the bytes stay recoverable, and renamed
	// rather than retried so a session that cannot complete does not replay
	// itself upstream on every restart. Conformance: RELAY-042.
	IncompleteSuffix = ".incomplete"
	// FailedSuffix marks the journal of an unfinished session on which a write
	// or sync failed here. What it holds may not all be on disk, so it is
	// neither resumed nor delivered, only kept.
	FailedSuffix = ".failed"
	// commitPointInterval matches C sudo_logsrvd's ACK_FREQUENCY (10 seconds).
	commitPointInterval = 10 * time.Second
)

// ErrUpstreamRejected reports that the upstream answered a replay with an error
// or abort ServerMessage. It is distinguished from every other flush failure
// because it is the one that will never succeed on retry, so it terminates the
// retry loop and dead-letters the journal instead of spinning on it.
//
// Aliased from logsrvclient, which is where the sentinel is now raised, so that
// errors.Is keeps matching whichever package a caller reaches for.
var ErrUpstreamRejected = logsrvclient.ErrUpstreamRejected

// Phase strings exposed via Session.LiveStats. Stored as package-level vars
// because atomic.Pointer[string] requires a pointer; using `const` here would
// not let us take an address.
var (
	phaseWriting  = "writing"
	phaseFlushing = "flushing"
)

// Session handles the entire lifecycle of a relay session. It is a durable,
// background process independent of the client connection that created it.
//
// Relay mode is ALWAYS store-and-forward, by design: the session is journalled
// to {relay_cache_directory}/{uuid}.log as messages arrive (the write phase) and
// forwarded upstream only once the client's ExitMessage lands (the flush phase).
// There is no streaming path and no store_first knob to select one, because
// there is nothing to select between — this is C's store_first mode made
// unconditional (logsrvd/logsrvd.c:209-212, which swaps in cms_journal and skips
// connect_relay; the default cms_relay streams each message as it arrives).
//
// The two costs of that, accepted knowingly and documented for operators under
// "A note on relay mode" in README.md:
//
//   - The upstream never sees a session in progress, so it cannot offer a live
//     view of a running command. The management API on this server can.
//   - A client that dies without sending ExitMessage leaves its journal in the
//     cache until the daemon next starts and orphan recovery claims it
//     (see RecoverOrphans). The record arrives late, not never.
//
// A third follows in the connection layer: the downstream ServerHello is
// answered immediately rather than deferred behind an upstream connect. See
// connection.Handler.handleHello.
//
// The journal is written synchronously: when HandleClientMessage returns without
// an error the message is in the cache file, and a commit_point is returned only
// after everything it covers has been fsynced. A write or sync failure is
// permanent for the session, and every later message is refused.
//
// Conformance: docs/logsrvd-reference/ CONF-043, RELAY-002, RELAY-003.
type Session struct {
	logID  string
	config *config.RelayConfig
	// initialAcceptSeen distinguishes the session's own AcceptMessage — which
	// handleAccept replays through HandleClientMessage purely to obtain the
	// log_id response, and which NewSession has already journalled — from
	// later sub-command accepts, which must be cached
	// and relayed. Pre-set for resumed sessions: their accept belonged to the
	// original session, so the first accept a restart sees is already a
	// sub-command. Also pre-set for event-only sessions, which get no replay
	// at all. See NewSession and HandleClientMessage.
	initialAcceptSeen atomic.Bool
	// eventOnly is set for a session that records no I/O.
	eventOnly     bool
	wg            sync.WaitGroup
	cacheFileName string
	// mu serializes everything that touches the journal: appends, syncs and the
	// close. It protects the fields down to lastCommitTime.
	mu        sync.Mutex
	journal   *journal
	closed    bool // Close was called
	completed bool // the ExitMessage is in the journal
	// claim is the ownership of the journal, held until nothing in this session
	// will touch the file again. Its file lock is dropped between delivery
	// attempts; once the session completed only the runner uses it.
	claim *journalClaim
	// writeDone is closed, through endWrite, once no more messages will be
	// appended because the session completed or was closed.
	writeDone       chan struct{}
	writeDoneOnce   sync.Once
	cumulativeDelay time.Duration // Single elapsed clock summed across all I/O, winsize, and suspend delays (mirrors C closure->elapsed_time)
	lastCommitTime  time.Time     // When last commit point was sent to client
	ctx             context.Context
	cancel          context.CancelFunc
	// onDone is invoked exactly once after the background runner exits — i.e.
	// after both the cache-write phase and any upstream-flush phase finish.
	// Connection-side bookkeeping that needs to outlive the client connection
	// (such as session-registry deregistration) hooks into this.
	onDone func()
	// done is set to true before onDone fires so callers racing with the
	// runner can detect a "done before I got here" outcome and run any
	// cleanup that onDone could not (because the resource it would clean
	// up did not yet exist when onDone ran).
	done atomic.Bool
	// Live stats exposed to the management API.
	msgCount      atomic.Int64
	bytesReceived atomic.Int64
	lastActivity  atomic.Pointer[time.Time]
	phase         atomic.Pointer[string] // "writing" -> "flushing"
}

// Compile-time check that Session satisfies sessions.MetadataProvider.
var _ sessions.MetadataProvider = (*Session)(nil)

// IsDone reports whether the background runner has finished. Once true the
// session will never call its onDone callback again; any registry or other
// state that was added after onDone fired must be cleaned up by the caller.
func (s *Session) IsDone() bool { return s.done.Load() }

// NewSession creates a new relay session handler.
// The provided ctx is used as the parent context; cancelling it will stop the
// session's background goroutine after the current operation completes.
//
// onDone (if non-nil) is invoked exactly once after the background runner
// finishes, including any upstream-flush retries. This lets callers tie
// resources whose lifecycle exceeds the client connection (e.g. management
// API registry entries) to the actual end of the session rather than the end
// of the connection.
// ErrUpstreamUnreachable is returned by NewSession when require_upstream is set
// and the upstream cannot be reached. Callers should surface a specific error to
// the client rather than a generic failure, so the operator can tell a refused
// command from a server fault.
var ErrUpstreamUnreachable = errors.New("relay upstream is unreachable and require_upstream is set")

func NewSession(ctx context.Context, sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.RelayConfig, onDone func()) (*Session, error) {
	// The AcceptMessage opens the journal, before the session is admitted: a
	// journal that cannot take it refuses the command.
	first := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: acceptMsg}}
	s, err := openSession(ctx, sessionUUID, first, cfg, onDone)
	if err != nil {
		return nil, err
	}
	// Only an I/O session's accept is replayed through HandleClientMessage (by
	// handleAccept, to produce the log_id the client waits for). An event-only
	// accept — expect_iobufs=false — is dispatched to handleEventOnlyAccept
	// instead, which returns without that replay because sudo expects no log_id
	// when I/O logging is off (C: logsrvd/logsrvd_journal.c:571 calls
	// fmt_log_id_message only when msg->expect_iobufs). So consume the flag here:
	// otherwise the FIRST sub-command accept of an event-only session would be
	// mistaken for the session's own, answered with an unsolicited log_id, and
	// returned before reaching the cache writer — i.e. never journalled. C
	// journals every accept unconditionally (journal_accept), so a user running
	// sudo with intercept/log_subcmds and I/O logging disabled would see the
	// upstream audit trail silently lose the first intercepted command.
	// Conformance: PROTO-015.
	s.initialAcceptSeen.Store(!acceptMsg.GetExpectIobufs())
	s.eventOnly = !acceptMsg.GetExpectIobufs()
	s.phase.Store(&phaseWriting)

	s.wg.Go(s.run) // Start the single, durable goroutine for this session.

	return s, nil
}

// openSession creates the journal of a new exchange, with first as its opening
// record, and returns a session that owns it and has no goroutine yet. With
// require_upstream set it refuses, before anything is created, when the
// upstream cannot be reached.
func openSession(ctx context.Context, sessionUUID uuid.UUID, first *pb.ClientMessage, cfg *config.RelayConfig, onDone func()) (*Session, error) {
	// Refused before the upstream is tried or anything is written: the server
	// at the other end would refuse it after it had been acknowledged.
	if err := protocol.ValidateClientMessage(first, protocol.NoSession); err != nil {
		return nil, err
	}
	// Fail-closed check, before anything is created on disk: if the operator
	// requires an auditable path to exist, prove one does before letting the
	// command run.
	if cfg.RequireUpstream {
		if err := probeUpstream(ctx, cfg); err != nil {
			slog.Error("Refusing session: require_upstream is set and the upstream is unreachable",
				"upstream", cfg.UpstreamHost, "error", err)
			return nil, err
		}
	}
	return createSession(ctx, sessionUUID, first, cfg, onDone)
}

// probeUpstream reports, with an error matching ErrUpstreamUnreachable, that no
// exchange with the upstream can be opened now. It is a full connect (including
// TLS) rather than a bare TCP dial, so a broken certificate or a wrong port is
// caught too.
// Conformance: docs/logsrvd-reference/ RELAY-010.
func probeUpstream(ctx context.Context, cfg *config.RelayConfig) error {
	probe, err := connectToUpstream(ctx, cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUpstreamUnreachable, err)
	}
	_ = probe.Close()
	return nil
}

// createSession journals first, which the caller has validated.
func createSession(ctx context.Context, sessionUUID uuid.UUID, first *pb.ClientMessage, cfg *config.RelayConfig, onDone func()) (*Session, error) {
	// 0700: cache files and the directory carry raw sudo I/O (keystrokes,
	// command output, sometimes passwords — the storage password filter
	// does not apply to the relay cache writer). Group/other must not read.
	if err := os.MkdirAll(cfg.RelayCacheDirectory, 0700); err != nil {
		return nil, fmt.Errorf("could not create relay cache directory %s: %w", cfg.RelayCacheDirectory, err)
	}

	// Use UUID string for cache file naming (safe for filenames).
	cacheFileName := filepath.Join(cfg.RelayCacheDirectory, fmt.Sprintf("%s.log", sessionUUID.String()))

	// Generate log_id matching C sudo_logsrvd format: base64(UUID bytes).
	// Relay has no local path, matching journal mode behavior (empty path).
	logID := base64.StdEncoding.EncodeToString(sessionUUID[:])

	claim, err := claimJournal(cacheFileName, os.O_CREATE)
	if err != nil {
		return nil, err
	}
	j, err := startJournal(cacheFileName, first)
	if err != nil {
		claim.release()
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	s := &Session{
		logID:         logID,
		config:        cfg,
		journal:       j,
		claim:         claim,
		writeDone:     make(chan struct{}),
		cacheFileName: cacheFileName,
		ctx:           ctx,
		cancel:        cancel,
		onDone:        onDone,
	}
	return s, nil
}

// NewRestartSession resumes a relay session interrupted earlier on this server.
//
// Go's relay is store-and-forward: it caches a session to {uuid}.log and only
// flushes upstream after the client's ExitMessage, so the client was handed a
// LOCAL log_id (base64(uuid)) and the upstream never saw the original session.
// C's relay forwards the RestartMessage upstream, which cannot work here because
// the upstream has no log to resume. Instead we resume LOCALLY: decode the uuid
// from the client's log_id, reopen that still-cached file, and append the
// resumed I/O so the upstream eventually receives one continuous session
// (Accept + original I/O + resumed I/O + Exit). The RestartMessage itself is
// consumed here and not cached/forwarded.
//
// The restart is refused while anything owns the journal (the original session,
// a flush, orphan recovery, or another daemon), when there is no journal (it was
// delivered or parked, or the log_id is unknown; one is never created), when a
// write or sync of the journal has failed, when the journal is event-only or
// already holds the ExitMessage, and when resume_point is malformed or beyond
// the elapsed time the journal holds.
//
// A record torn by a crash at the end of the journal, or a run of zeros left
// there, is cut off before anything is appended, and the client's resume_point
// decides what it sends again.
//
// resume_point is otherwise advisory: any I/O cached past it (cached but not yet
// flushed, then re-sent by the client) is appended, so the overlap region can
// be duplicated — the same narrow window that exists whenever a client resends
// already-stored I/O.
func NewRestartSession(ctx context.Context, restartMsg *pb.RestartMessage, cfg *config.RelayConfig, onDone func()) (*Session, error) {
	decoded, err := base64.StdEncoding.DecodeString(restartMsg.GetLogId())
	if err != nil || len(decoded) < 16 {
		return nil, fmt.Errorf("relay restart: invalid log_id %q", restartMsg.GetLogId())
	}
	var sessionUUID uuid.UUID
	copy(sessionUUID[:], decoded[:16])

	if err := protocol.ValidateClientMessage(&pb.ClientMessage{
		Type: &pb.ClientMessage_RestartMsg{RestartMsg: restartMsg},
	}, protocol.NoSession); err != nil {
		return nil, fmt.Errorf("relay restart: %w", err)
	}
	resumePoint := restartMsg.GetResumePoint()

	cacheFileName := filepath.Join(cfg.RelayCacheDirectory, fmt.Sprintf("%s.log", sessionUUID.String()))
	claim, err := claimJournal(cacheFileName, 0)
	// Asked after the claim: an owner marks a journal before it gives it up.
	if journalHasFailed(cacheFileName) {
		if err == nil {
			claim.release()
		}
		return nil, fmt.Errorf("relay restart: log_id %s: %w", restartMsg.GetLogId(), errJournalFailed)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("relay restart: no cached session for log_id %s (cannot resume): %w", restartMsg.GetLogId(), err)
	}
	if err != nil {
		return nil, fmt.Errorf("relay restart: %w", err)
	}

	// The journal already opens with the original AcceptMessage, so the resumed
	// I/O is appended to it and the upstream receives one continuous session.
	// A torn record is dropped only once nothing else refuses the restart.
	var j *journal
	end, err := checkResumable(claim.file, resumePoint)
	if err == nil {
		err = dropTornTail(claim.file, end, restartMsg.GetLogId())
	}
	if err == nil {
		j, err = openJournal(cacheFileName, os.O_APPEND|os.O_WRONLY)
	}
	if err != nil {
		claim.release()
		return nil, fmt.Errorf("relay restart: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	s := &Session{
		logID:         restartMsg.GetLogId(),
		config:        cfg,
		journal:       j,
		claim:         claim,
		writeDone:     make(chan struct{}),
		cacheFileName: cacheFileName,
		ctx:           ctx,
		cancel:        cancel,
		onDone:        onDone,
	}
	// A resumed session's own accept was consumed by the ORIGINAL session, and
	// handleRestart does not replay one. Any accept this session sees is
	// therefore already a sub-command and must be cached.
	s.initialAcceptSeen.Store(true)
	// Restore the single elapsed clock from resume_point so the synthesized
	// commit points continue from where the interrupted session left off.
	s.cumulativeDelay = protocol.DelayDuration(resumePoint)
	s.phase.Store(&phaseWriting)

	s.wg.Go(s.run)

	return s, nil
}

// run is the core goroutine for a session. It first writes all messages from the
// client to a local cache file. Once the session is complete (ExitMessage),
// it proceeds to persistently try to flush that file to the upstream server.
func (s *Session) run() {
	// Done is owned by the wg.Go that launched this goroutine.
	defer s.cancel()
	defer func() {
		s.claim.release()
		// Set done=true before firing onDone so any caller that observes
		// IsDone() returning true after we have called onDone can rely on
		// onDone having already run (i.e. its Deregister either happened or
		// was a no-op because the registry entry did not yet exist).
		s.done.Store(true)
		if s.onDone != nil {
			defer recoverTask("relay session onDone", "log_id", s.logID)
			s.onDone()
		}
	}()
	// Registered last, so it stops the session before the cleanup above
	// gives up the journal.
	defer func() {
		if r := recover(); r != nil {
			reportPanic(r, "relay session", "log_id", s.logID, "file", s.cacheFileName)
			s.abandon()
		}
	}()
	slog.Debug("Relay session runner started", "log_id", s.logID)

	// Phase 1: HandleClientMessage journals the messages itself. Wait until no
	// more are coming, then make sure the journal is sealed.
	if !s.waitForWritePhase() {
		slog.Warn("Relay session ended without a final ExitMessage. The cached log will be flushed by the next server startup.", "log_id", s.logID)
		return
	}

	// Phase 2: The client session is complete. Now, persistently try to flush the file.
	// The journal is not held open while waiting for the upstream.
	s.claim.unlock()
	s.phase.Store(&phaseFlushing)
	slog.Info("Client session complete, beginning persistent flush attempts.", "log_id", s.logID, "file", s.cacheFileName)
	// Pre-connect splay (0–1s) so many concurrently-completing sessions don't
	// all hit the upstream in lockstep when it comes back online. Per-session
	// backoff already jitters; this addresses synchronized first attempts.
	if err := sleepWithContext(s.ctx, time.Duration(rand.Int64N(int64(time.Second)))); err != nil {
		return
	}
	for attempt := 0; s.config.ReconnectAttempts == -1 || attempt < s.config.ReconnectAttempts; attempt++ {
		select {
		case <-s.ctx.Done():
			slog.Info("Relay session cancelled, stopping flush attempts", "log_id", s.logID)
			return
		default:
		}

		proc, err := dialUpstream(s.ctx, s.config)
		if err != nil {
			slog.Warn("Upstream connection attempt failed", "log_id", s.logID, "error", err)
			if !s.waitBeforeRetry(attempt) {
				return
			}
			continue
		}

		// Connection successful, now flush the file. Protocol operations use
		// context-aware reads/writes, so shutdown can interrupt stalled upstream I/O.
		slog.Info("Upstream connection successful, flushing cache.", "log_id", s.logID, "file", s.cacheFileName)
		err = s.deliver(proc)
		if journalGone(s.cacheFileName, err) {
			slog.Warn("Relay journal is no longer there to deliver; another process moved or removed it",
				"log_id", s.logID, "file", s.cacheFileName, "error", err)
			return
		}
		if err != nil {
			// If ctx was cancelled, the error is expected (we closed the conn).
			if s.ctx.Err() != nil {
				slog.Info("Relay flush aborted due to session cancellation", "log_id", s.logID)
				return
			}
			// A definitive refusal ends the loop. With the default
			// reconnect_attempts of -1 there is no other exit, so without this
			// the daemon reconnects and replays a session the upstream has
			// already refused for as long as the process lives.
			// Conformance: docs/logsrvd-reference/ RELAY-049.
			if errors.Is(err, ErrUpstreamRejected) {
				return // parked by deliver
			}
			slog.Error("Failed during cache flush, will retry.", "log_id", s.logID, "error", err)
			// Back off here too, not only on the connect branch. A flush that
			// fails after the connect succeeded — upstream error or abort, a
			// mid-replay EOF, an operation timeout, or the cache file failing to
			// open — is just as permanent as a refused connect, and with the
			// default reconnect_attempts of -1 this loop never ends. Falling
			// straight through re-connected and re-sent the entire session as
			// fast as the round trip allowed: hundreds of upstream connections
			// and full replays per second, one slog.Error each, until the local
			// disk filled. C never does this. A post-connect failure there is
			// not even re-queued in the running process (logsrvd/logsrvd.c:
			// 108-111 re-queues only from CONNECTING), and anything that is
			// re-queued waits relay.retry_interval — 30s by default
			// (logsrvd/logsrvd_queue.c:194-196, logsrvd/logsrvd_conf.c:1642).
			// Conformance: docs/logsrvd-reference/ RELAY-044, RELAY-049.
			if !s.waitBeforeRetry(attempt) {
				return
			}
			continue
		}
		slog.Info("Cache flush successful. Relay session finished.", "log_id", s.logID)
		return
	}

	if s.config.ReconnectAttempts != -1 {
		slog.Error("Relay session has exhausted all reconnect attempts. The cached log remains on disk.", "log_id", s.logID, "attempts", s.config.ReconnectAttempts)
	}
}

// deliver makes one delivery attempt over proc, which it closes, holding the
// journal's lock for as long as the attempt lasts. A journal the upstream
// refuses is parked before the lock is given up.
func (s *Session) deliver(proc protocol.Processor) error {
	if err := s.claim.relock(s.cacheFileName); err != nil {
		_ = proc.Close() // nothing was sent over it
		return err
	}
	defer s.claim.unlock()
	err := flushAndClose(s.ctx, proc, s.cacheFileName, s.config)
	if errors.Is(err, ErrUpstreamRejected) && s.ctx.Err() == nil {
		deadLetter(s.cacheFileName, RejectedSuffix, err.Error())
	}
	return err
}

// waitForWritePhase blocks until the session stops taking messages, seals the
// journal and reports whether it holds the whole session, ExitMessage included.
func (s *Session) waitForWritePhase() (completed bool) {
	select {
	case <-s.writeDone:
	case <-s.ctx.Done():
		slog.Info("Relay session write phase cancelled by context", "log_id", s.logID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.journal.close(); err != nil {
		slog.Error("Failed to seal relay journal", "log_id", s.logID, "error", err)
	}
	return s.completed
}

// endWrite wakes the runner: nothing more will be appended.
func (s *Session) endWrite() {
	s.writeDoneOnce.Do(func() { close(s.writeDone) })
}

func (s *Session) calculateBackoff(attempts int) time.Duration {
	return logsrvclient.Backoff(attempts, s.config.MaxReconnectInterval)
}

// sleepWithContext sleeps for d or returns ctx.Err() if cancellation arrives
// first. Used for jitter splays that must respect server shutdown.
func sleepWithContext(ctx context.Context, d time.Duration) error {
	return logsrvclient.Sleep(ctx, d)
}

// waitBeforeRetry sleeps for the backoff belonging to the attempt that just
// failed, and reports whether the caller should try again. It returns false only
// when the session context was cancelled during the wait (server shutdown), in
// which case the caller must stop — the cache file stays on disk for startup
// orphan recovery.
//
// Every failed flush attempt goes through here, whatever it failed at, so no
// error path can re-loop without a delay. See the RELAY-044 note in run().
func (s *Session) waitBeforeRetry(attempt int) bool {
	backoff := s.calculateBackoff(attempt)
	slog.Info("Waiting before next upstream attempt", "log_id", s.logID, "duration", backoff)
	select {
	case <-s.ctx.Done():
		slog.Info("Relay session cancelled during backoff", "log_id", s.logID)
		return false
	case <-time.After(backoff):
		return true
	}
}

// extractIoDelay returns the stream name and delay for I/O buffer messages.
// Returns ("", nil) for non-I/O messages; the empty stream name is the "not
// applicable" signal — no separate ok bool is needed.
func extractIoDelay(msg *pb.ClientMessage) (string, *pb.TimeSpec) {
	switch event := msg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf:
		return "ttyin", event.TtyinBuf.GetDelay()
	case *pb.ClientMessage_TtyoutBuf:
		return "ttyout", event.TtyoutBuf.GetDelay()
	case *pb.ClientMessage_StdinBuf:
		return "stdin", event.StdinBuf.GetDelay()
	case *pb.ClientMessage_StdoutBuf:
		return "stdout", event.StdoutBuf.GetDelay()
	case *pb.ClientMessage_StderrBuf:
		return "stderr", event.StderrBuf.GetDelay()
	default:
		return "", nil
	}
}

// messageDelay returns the delay of any event that advances sudo's elapsed-time
// clock: the five I/O buffers plus winsize and suspend. Returns nil for messages
// that carry no delay (Accept/Reject/Restart/Alert/Exit). Mirrors the set of
// update_elapsed_time call sites in C sudo_logsrvd.
func messageDelay(msg *pb.ClientMessage) *pb.TimeSpec {
	switch event := msg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf:
		return event.TtyinBuf.GetDelay()
	case *pb.ClientMessage_TtyoutBuf:
		return event.TtyoutBuf.GetDelay()
	case *pb.ClientMessage_StdinBuf:
		return event.StdinBuf.GetDelay()
	case *pb.ClientMessage_StdoutBuf:
		return event.StdoutBuf.GetDelay()
	case *pb.ClientMessage_StderrBuf:
		return event.StderrBuf.GetDelay()
	case *pb.ClientMessage_WinsizeEvent:
		return event.WinsizeEvent.GetDelay()
	case *pb.ClientMessage_SuspendEvent:
		return event.SuspendEvent.GetDelay()
	default:
		return nil
	}
}

// isExitMessage reports whether msg is an ExitMessage.
func isExitMessage(msg *pb.ClientMessage) bool {
	_, ok := msg.Type.(*pb.ClientMessage_ExitMsg)
	return ok
}

// commitPointMsg builds a commit_point ServerMessage carrying the cumulative
// elapsed time d. Integer second/nanosecond split matches C's encoding and the
// value the client compares against its own global elapsed time.
func commitPointMsg(d time.Duration) *pb.ServerMessage {
	return &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
		CommitPoint: &pb.TimeSpec{
			TvSec:  int64(d / time.Second),
			TvNsec: int32(d % time.Second),
		},
	}}
}

// LogID returns the base64-encoded sudo log_id assigned when the relay session
// was created. It is stable for the lifetime of the session.
func (s *Session) LogID() string { return s.logID }

// LiveStats returns a snapshot of mutable counters for the management API.
func (s *Session) LiveStats() sessions.LiveStats {
	stats := sessions.LiveStats{
		MessagesReceived: s.msgCount.Load(),
		BytesReceived:    s.bytesReceived.Load(),
		CacheFile:        s.cacheFileName,
	}
	if t := s.lastActivity.Load(); t != nil {
		stats.LastActivity = *t
	}
	if p := s.phase.Load(); p != nil {
		stats.Phase = *p
	}
	return stats
}

// HandleClientMessage appends msg to the journal before returning. A returned
// commit_point covers only records that have been fsynced.
func (s *Session) HandleClientMessage(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return nil, fmt.Errorf("relay session closed")
	case s.completed:
		return nil, fmt.Errorf("relay session already received its ExitMessage")
	case s.ctx.Err() != nil:
		return nil, fmt.Errorf("relay session cancelled: %w", s.ctx.Err())
	}

	// Nothing is journalled or acknowledged that the upstream would refuse.
	open := protocol.IOSession
	if s.eventOnly {
		open = protocol.EventSession
	}
	if _, ok := msg.Type.(*pb.ClientMessage_AcceptMsg); ok && !s.initialAcceptSeen.Load() {
		open = protocol.NoSession // the session's own accept
	}
	if err := protocol.ValidateClientMessage(msg, open); err != nil {
		if errors.Is(err, protocol.ErrNoMessage) {
			err = fmt.Errorf("%w: %w", errNoMessage, err)
		}
		return nil, err
	}

	s.msgCount.Add(1)
	s.bytesReceived.Add(int64(proto.Size(msg)))
	now := time.Now()
	s.lastActivity.Store(&now)

	if _, ok := msg.Type.(*pb.ClientMessage_AcceptMsg); ok {
		if s.initialAcceptSeen.CompareAndSwap(false, true) {
			// The session's own accept, replayed here by handleAccept solely to
			// produce the log_id the client is waiting on. NewSession journalled it
			// already, so it must NOT be cached again.
			return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: s.logID}}, nil
		}
		// Every later accept is a SUB-COMMAND accept and falls through to be
		// cached and relayed like any other message. The server advertises
		// Subcommands: true, so a client using sudo's intercept/log_subcmds
		// support sends one per intercepted command; dropping them left the
		// upstream audit trail claiming a single command was run.
		//
		// It is answered with nothing, matching C: a log_id is returned only for
		// a NEW I/O session (logsrvd/logsrvd_local.c:209, gated on
		// new_session && log_io).
		//
		// Conformance: docs/logsrvd-reference/ RELAY-034.
	}

	if err := s.journal.append(msg); err != nil {
		if errors.Is(err, errNoMessage) {
			return nil, err // refused, and the journal is as it was
		}
		return nil, s.journalFailed(err)
	}

	// Generate local commit points for the downstream client so it can complete
	// its CLOSING handshake without waiting on the (asynchronously flushed)
	// upstream. The cumulative clock is advanced by EVERY delay-bearing event
	// (I/O, winsize, suspend) — one counter, mirroring C's closure->elapsed_time —
	// because the client compares the final commit_point against its own global
	// elapsed time.
	if delay := messageDelay(msg); delay != nil {
		s.cumulativeDelay = protocol.AddDelay(s.cumulativeDelay, protocol.DelayDuration(delay))
	}

	// Unconditional FINAL commit on Exit (matches C handle_exit). Exit carries no
	// delay; without this the stock client stalls in CLOSING until
	// log_server_timeout (default 30s).
	if isExitMessage(msg) {
		if err := s.seal(); err != nil {
			return nil, err
		}
		return commitPointMsg(s.cumulativeDelay), nil
	}

	// Throttled periodic commit on I/O events (matches C's ACK_FREQUENCY).
	// winsize/suspend advance the clock but do not themselves emit a commit.
	if streamName, _ := extractIoDelay(msg); streamName != "" && time.Since(s.lastCommitTime) >= commitPointInterval {
		if err := s.journal.sync(); err != nil {
			return nil, s.journalFailed(err)
		}
		s.lastCommitTime = time.Now()
		return commitPointMsg(s.cumulativeDelay), nil
	}

	return nil, nil
}

// journalFailed reports a journal failure, which ends the session: what was
// acknowledged stays on disk and nothing further is accepted.
func (s *Session) journalFailed(err error) error {
	slog.Error("CRITICAL: relay journal failed; refusing further messages for this session",
		"log_id", s.logID, "file", s.cacheFileName, "error", err)
	return fmt.Errorf("relay journal failed: %w", err)
}

// seal marks the exchange complete and makes its journal durable. The record is
// in the journal, so it gets forwarded even if this fails; an error only means
// that nothing may be acknowledged. The caller holds s.mu, or has the session to
// itself.
func (s *Session) seal() error {
	s.completed = true
	err := s.journal.close()
	s.endWrite()
	if err != nil {
		return s.journalFailed(err)
	}
	return nil
}

// Close is called by the connection handler when the client disconnects. It
// syncs and closes the journal, returning any error, then returns without
// waiting for the upstream flush, which continues in the background. Server
// shutdown propagates via the parent context. Safe to call multiple times;
// later calls return the same error.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		slog.Info("Client connection closed. Relay session writer will now complete.", "log_id", s.logID)
		s.closed = true
	}
	err := s.journal.close()
	// An incomplete journal is finished with as far as this session goes, so it
	// can be restarted as soon as Close returns. A complete one stays owned
	// until the runner has flushed it.
	if !s.completed {
		s.claim.release()
	}
	s.endWrite()
	if err != nil {
		return fmt.Errorf("close relay session %s: %w", s.logID, err)
	}
	return nil
}

// Wait blocks until the background cache writer/flusher exits. Production
// connection cleanup deliberately does not call this; tests and coordinated
// shutdown paths can use it when they own the session lifecycle.
func (s *Session) Wait() {
	s.wg.Wait()
}

// ---- Standalone Flusher for Orphaned Files ----

// RecoverOrphans scans the relay cache directory for files left behind by prior
// sessions (crash, shutdown mid-flush, or server restart with pending flush) and
// replays them upstream. It handles two classes of files:
//
//   - *.log.flushing: renamed back to *.log so the normal recovery path picks them up
//   - *.log: flushed upstream with bounded concurrency
//
// The supplied context governs goroutine lifetime; cancelling it aborts pending
// flushes (the underlying cache file stays on disk for a future recovery pass).
// ScanOrphans takes a point-in-time snapshot of the cache files left behind by
// a previous run, restoring any mid-flush files to *.log on the way.
//
// It is deliberately separate from flushing them. The scan must happen BEFORE
// the server starts accepting connections: a session accepted while a live glob
// is running would have its own {uuid}.log picked up mid-write, renamed to
// .flushing, replayed upstream in whatever partial state it was in, and
// unlinked, truncating and duplicating a live session's audit record. Working
// from a snapshot means any file created later is, by construction, someone
// else's and is never touched.
//
// A cache directory that cannot be read is an error rather than an empty
// result: filepath.Glob reports only ErrBadPattern and returns (nil, nil) for a
// missing or unreadable directory, which would let a wrong mount or a bad chown
// silently abandon the entire backlog while the daemon looked healthy.
//
// Conformance: docs/logsrvd-reference/ ARCH-043.
func ScanOrphans(cfg *config.RelayConfig) ([]string, error) {
	slog.Info("Scanning for orphaned relay cache files", "directory", cfg.RelayCacheDirectory)

	// Probe the directory explicitly; Glob will not tell us it is unusable.
	if _, err := os.ReadDir(cfg.RelayCacheDirectory); err != nil {
		return nil, fmt.Errorf("relay cache directory %s is not readable: %w",
			cfg.RelayCacheDirectory, err)
	}

	// Restore any mid-flush files from a prior crash by renaming them back to *.log.
	flushingPattern := filepath.Join(cfg.RelayCacheDirectory, "*.log"+FlushingSuffix)
	flushingFiles, err := filepath.Glob(flushingPattern)
	if err != nil {
		return nil, fmt.Errorf("failed to scan for in-flight relay files: %w", err)
	}
	for _, f := range flushingFiles {
		restored := f[:len(f)-len(FlushingSuffix)]
		if err := restoreFlushing(f, restored); err != nil {
			if errors.Is(err, errJournalInUse) {
				slog.Info("Leaving mid-flush cache file to its owner", "path", f)
				continue
			}
			if errors.Is(err, fs.ErrNotExist) {
				// Another concurrent recovery (HA failover, parallel orphan
				// scan) already claimed this file. Benign.
				slog.Debug("Mid-flush cache file already claimed by another worker", "path", f)
				continue
			}
			slog.Error("Failed to recover mid-flush cache file", "path", f, "error", err)
			continue
		}
		slog.Info("Recovered mid-flush cache file for retry", "from", f, "to", restored)
	}

	pattern := filepath.Join(cfg.RelayCacheDirectory, "*.log")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("failed to scan relay cache directory: %w", err)
	}
	return files, nil
}

// restoreFlushing renames an abandoned mid-flush journal back to its *.log name,
// unless it has an owner.
func restoreFlushing(flushing, restored string) error {
	claim, err := claimJournal(flushing, 0)
	if err != nil {
		return err
	}
	defer claim.release()
	return os.Rename(flushing, restored)
}

// RecoverOrphans scans and then flushes in one step. Callers that must not race
// live sessions should use ScanOrphans before opening listeners and pass the
// snapshot to FlushOrphans; internal/server does exactly that.
func RecoverOrphans(ctx context.Context, cfg *config.RelayConfig) error {
	files, err := ScanOrphans(cfg)
	if err != nil {
		return err
	}
	return FlushOrphans(ctx, cfg, files)
}

// FlushOrphans replays the given cache files upstream, at most
// maxConcurrentFlushes at a time.
func FlushOrphans(ctx context.Context, cfg *config.RelayConfig, files []string) error {
	if len(files) == 0 {
		slog.Info("No orphaned relay files found")
		return nil
	}
	slog.Info("Found orphaned relay files", "count", len(files))

	// Bounded worker pool: spawn at most maxConcurrentFlushes goroutines, not
	// one per file. With a stale cache from a multi-day outage `files` can run
	// into the thousands, and the old pattern allocated a goroutine stack for
	// every entry just to block on a 5-slot semaphore.
	const maxConcurrentFlushes = 5
	workers := min(maxConcurrentFlushes, len(files))
	jobs := make(chan string, len(files))
	errChan := make(chan error, len(files))

	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for filename := range jobs {
				// Bail between jobs on cancellation. FlushOrphanedFile is
				// itself ctx-aware so a mid-flush cancel propagates through
				// errChan via the returned error.
				if err := ctx.Err(); err != nil {
					errChan <- err
					return
				}
				slog.Debug("Flushing orphaned relay file", "file", filename)
				errChan <- flushOrphan(ctx, filename, cfg)
			}
		})
	}
	wg.Wait()
	close(errChan)

	var flushErrors []error
	for err := range errChan {
		if err != nil {
			flushErrors = append(flushErrors, err)
		}
	}
	if len(flushErrors) > 0 {
		slog.Warn("Some orphaned relay files could not be flushed", "error_count", len(flushErrors))
		return errors.Join(flushErrors...)
	}
	slog.Info("Successfully flushed all orphaned relay files", "count", len(files))
	return nil
}

// FlushOrphanedFile connects to upstream and sends the content of a single file.
func FlushOrphanedFile(ctx context.Context, filePath string, cfg *config.RelayConfig) error {
	slog.Info("Found orphaned relay file, attempting to flush", "path", filePath)

	// A journal with a live owner is not orphaned: a session restarted it, or
	// another worker or daemon is flushing it. A missing file means a sibling
	// already delivered it. Both are benign skips.
	claim, err := claimJournal(filePath, 0)
	switch {
	case errors.Is(err, errJournalInUse):
		slog.Info("Skipping relay journal that has a live owner", "path", filePath)
		return nil
	case errors.Is(err, fs.ErrNotExist):
		slog.Debug("Orphan file already claimed by another worker", "path", filePath)
		return nil
	case err != nil:
		slog.Error("Could not claim orphaned file for flushing", "path", filePath, "error", err)
		return fmt.Errorf("could not claim orphaned file %s: %w", filePath, err)
	}
	defer claim.release()

	// The .flushing name tells the next scan that a flush was interrupted.
	flushingFileName := filePath + FlushingSuffix
	if err := os.Rename(filePath, flushingFileName); err != nil {
		if os.IsNotExist(err) {
			slog.Debug("Orphan file already claimed by another worker", "path", filePath)
			return nil
		}
		slog.Error("Could not rename orphaned file for flushing", "path", filePath, "error", err)
		return fmt.Errorf("could not rename orphaned file %s: %w", filePath, err)
	}

	proc, err := dialUpstream(ctx, cfg)
	if err != nil {
		slog.Error("Failed to connect to upstream for orphaned file flush", "path", flushingFileName, "error", err)
		if renameErr := os.Rename(flushingFileName, filePath); renameErr != nil {
			slog.Error("Failed to rename orphaned file back after connection failure", "path", flushingFileName, "error", renameErr)
		}
		return fmt.Errorf("failed to connect to upstream for %s: %w", filePath, err)
	}

	err = flushAndClose(ctx, proc, flushingFileName, cfg)
	if err != nil {
		// A definitive rejection is not a retryable failure. Renaming it back
		// puts it in front of the next startup's orphan sweep, which gets the
		// same refusal, forever. Conformance: RELAY-049.
		if errors.Is(err, ErrUpstreamRejected) {
			deadLetter(flushingFileName, RejectedSuffix, err.Error())
			return fmt.Errorf("upstream refused orphaned file %s: %w", filePath, err)
		}
		slog.Error("Failed to flush orphaned file, renaming back", "path", flushingFileName, "error", err)
		if renameErr := os.Rename(flushingFileName, filePath); renameErr != nil {
			slog.Error("Failed to rename orphaned file back after flush failure", "path", flushingFileName, "error", renameErr)
		}
		return fmt.Errorf("failed to flush orphaned file %s: %w", filePath, err)
	}
	slog.Info("Successfully flushed orphaned relay file", "path", flushingFileName)
	return nil
}

// retireCacheFile is called after flushFile finishes sending a cache file's
// contents upstream. It removes the file. If Remove fails, the file is
// renamed to DeliveredSuffix so orphan recovery cannot re-flush it on next
// startup — re-flushing already-delivered messages would duplicate audit
// records upstream, which is worse than leaking a stale on-disk file.
func retireCacheFile(filePath string) {
	err := os.Remove(filePath)
	if err == nil {
		return
	}
	delivered := filePath + DeliveredSuffix
	if renameErr := os.Rename(filePath, delivered); renameErr != nil {
		slog.Error(
			"Failed to retire flushed cache file; orphan recovery may re-flush and duplicate upstream records",
			"path", filePath,
			"remove_error", err,
			"rename_error", renameErr,
		)
		return
	}
	slog.Warn(
		"Could not remove flushed cache file; renamed to sentinel to prevent re-flush",
		"path", delivered,
		"remove_error", err,
	)
}

// deadLetter parks a journal that must not be retried but must not be lost
// either, under the given suffix. Any FlushingSuffix is stripped first so the
// result matches neither of orphan recovery's globs (*.log, *.log.flushing) and
// the file is therefore never picked up again.
//
// Removing these files is deliberately left to the operator: each one is the
// only copy of a privileged session that never reached the upstream, so the
// daemon reporting the path and stopping is the honest outcome. Nothing prunes
// them automatically -- the shipped logrotate fragments are kept away from the
// relay spool on purpose (see packaging_logrotate_test.go), because rotating a
// spool of pending sessions would rename them out from under orphan recovery.
func deadLetter(filePath, suffix, reason string) {
	base := strings.TrimSuffix(filePath, FlushingSuffix)
	target := base + suffix
	if err := os.Rename(filePath, target); err != nil {
		slog.Error("Could not park undeliverable relay journal; it may be retried on the next start",
			"path", filePath, "reason", reason, "error", err)
		return
	}
	slog.Error("Relay journal parked and will NOT be retried; the session did not reach the upstream",
		"path", target, "reason", reason)
}

// flushFile replays a cache file upstream and retires it only once the upstream
// has taken responsibility for the session.
//
// The rule that matters: a successful write(2) is NOT delivery. Bytes accepted
// into the local send buffer are lost if the upstream dies before persisting
// them, and the cache file is the only other copy — so unlinking it on "we
// finished reading our own file" converts an upstream crash into silent audit
// loss. C unlinks the journal only once the closure reaches FINISHED, i.e. after
// the upstream's final commit point (logsrvd/logsrvd.c:296-305).
//
// What counts as acknowledgement depends on the session type, and the protocol
// is asymmetric here:
//
//   - I/O session (first Accept has expect_iobufs=true): the upstream returns a
//     log_id for the accept (logsrvd/logsrvd_local.c:209-223, gated on
//     new_session && log_io) and a final commit_point once the ExitMessage is
//     stored (logsrvd/logsrvd.c handle_exit → state EXITED → commit_ev). The
//     commit point is the durability signal, and we wait for it.
//   - Event-only session (expect_iobufs=false): the upstream acknowledges
//     nothing — handle_exit goes straight to FINISHED with the comment "No
//     commit point to send to client, we are finished." There is no reply to
//     wait for, but there may be a refusal, so the flush ends its side of the
//     connection, reads until the upstream closes it and checks that the
//     upstream's TCP stack took everything (AwaitClose).
//
// An error or abort from the upstream, wherever it is read, fails the flush with
// ErrUpstreamRejected and the caller parks the journal. A reset, a timeout or
// any other failure leaves it for another attempt.
//
// The event-only case cannot tell a close by an upstream that stored the session
// from one by an upstream killed after reading it: the protocol has no message
// that would.
func flushFile(ctx context.Context, proc protocol.Processor, filePath string, cfg *config.RelayConfig) error {
	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open cache file for flushing: %w", err)
	}
	defer f.Close()
	return flushRecords(ctx, proc, f, filePath, cfg)
}

// flushRecords is flushFile once the journal at filePath is open.
//
// The whole journal is read before any of it is sent. Damage is then known
// before an attempt puts anything upstream, so the records before it are sent
// once and the file is parked, and a failure to read the file costs the upstream
// nothing.
func flushRecords(ctx context.Context, proc protocol.Processor, journal io.ReadSeeker, filePath string, cfg *config.RelayConfig) (outcome error) {
	whole, damage, err := scanJournal(journal)
	if err != nil {
		return err
	}
	if damage != nil {
		slog.Warn("Relay journal is damaged; only the records before the damage are sent",
			"file", journalKey(filePath), "offset", whole, "error", damage)
		if whole == 0 {
			deadLetter(filePath, IncompleteSuffix, fmt.Sprintf("damaged at offset 0, so nothing of it was sent: %v", damage))
			return nil
		}
	}
	if _, err := journal.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind relay journal: %w", err)
	}
	records := bufio.NewReader(io.LimitReader(journal, whole))

	var (
		sawAccept bool // first AcceptMessage seen; later ones are sub-commands
		expectAck bool // this session is an I/O session, so it will be acknowledged
		sentExit  bool // an ExitMessage was replayed, so a final commit is due
		// elapsed is the running sum of the delays the journal carried, which is
		// exactly the clock the upstream accumulates and reports back in commit
		// points. It is what tells the final commit point apart from the interim
		// ones emitted during the replay.
		elapsed time.Duration
		sent    bool // at least one record was written to the upstream
	)
	defer func() {
		if sent {
			noteSend(filePath, outcome)
		}
	}()

	for {
		msg, readErr := readProtoMessage(records)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("error reading message from cache during flush: %w", readErr)
		}

		// Released sudo_logsrvd refuses an ExitMessage with no run_time, which
		// the C source now allows and sudo_sendlog sends for logs that predate
		// JSON. A zero run_time says the same and every server takes it. Only
		// what is sent is changed; the journal keeps the client's message.
		if exit := msg.GetExitMsg(); exit != nil && exit.RunTime == nil {
			exit.RunTime = &pb.TimeSpec{}
		}

		if err := withOperationTimeout(ctx, cfg, func(opCtx context.Context) error {
			return proc.WriteClientMessageContext(opCtx, msg)
		}); err != nil {
			return fmt.Errorf("failed to send flushed message to upstream: %w", err)
		}
		sent = true

		if accept := msg.GetAcceptMsg(); accept != nil {
			if !sawAccept {
				sawAccept = true
				expectAck = accept.GetExpectIobufs()
				if expectAck {
					// Only a new I/O session gets a log_id back. Reading
					// unconditionally here is what used to hang event-only and
					// sub-command accepts.
					if err := readUpstreamAck(ctx, proc, cfg, false); err != nil {
						return fmt.Errorf("did not get log_id response from upstream: %w", err)
					}
				}
			}
			continue
		}
		if msg.GetExitMsg() != nil {
			sentExit = true
		}
		elapsed = protocol.AddDelay(elapsed, protocol.DelayDuration(messageDelay(msg)))
	}

	switch {
	case expectAck && sentExit:
		// The durability barrier. Read past any periodic commit points the
		// upstream emitted during the replay until the session is acknowledged.
		if err := readUpstreamCommit(ctx, proc, cfg, elapsed); err != nil {
			return fmt.Errorf("upstream did not acknowledge the session; keeping cache file: %w", err)
		}

	case expectAck:
		// An I/O session whose journal holds no ExitMessage: the client died
		// mid-session, or damage hides the rest of it.
		// The upstream is still waiting for more of a session that has no more,
		// so no commit point is coming -- not on this attempt and not on any
		// future one.
		//
		// Both of the obvious moves are wrong. Unlinking discards the only copy
		// of a session the upstream may not have persisted, which is exactly the
		// silent audit loss RELAY-042 is about; C unlinks only at FINISHED
		// (logsrvd/logsrvd.c:296-305). Keeping it for retry replays the same
		// unfinishable session on every restart, forever. So park it: the bytes
		// stay on disk for an operator, and the loop ends.
		// Conformance: docs/logsrvd-reference/ RELAY-042.
		reason := "I/O session journal has no ExitMessage, so the upstream can never acknowledge it"
		if damage != nil {
			reason = fmt.Sprintf("cache file is damaged at offset %d, so the session has no ExitMessage and can never be acknowledged: %v", whole, damage)
		}
		deadLetter(filePath, IncompleteSuffix, reason)
		return nil

	default:
		// Never acknowledged, so the upstream closing the connection once it
		// has read everything is all the answer there is. Writing the records
		// is not one: a refusal, or a reset, can still be on its way.
		if err := logsrvclient.AwaitClose(ctx, proc, clientConfig(cfg)); err != nil {
			return fmt.Errorf("upstream did not take the session; keeping cache file: %w", err)
		}
	}

	// A journal is retired only if it parsed to its end. Behind the records
	// that were sent this one holds bytes nothing has read, so it is kept.
	if damage != nil {
		deadLetter(filePath, IncompleteSuffix, fmt.Sprintf("cache file is damaged at offset %d; the records before it were sent: %v", whole, damage))
		return nil
	}

	retireCacheFile(filePath)
	return nil
}

// readUpstreamAck reads ServerMessages until the upstream acknowledges.
//
// When waitCommit is false it consumes exactly one message (the log_id reply to
// an accept). When true it keeps reading until a commit_point arrives, skipping
// anything else — the upstream may have emitted periodic commit points during
// the replay that are still queued ahead of the final one.
//
// An EOF reached here is a FAILURE, never an acknowledgement. It is true that C
// closes the connection once the final commit point has been written
// (logsrvd/logsrvd.c:1110-1116), but that only makes a close meaningful when a
// commit point preceded it — and this function returns as soon as one arrives,
// so any EOF observed here arrived without one. C draws the same line: a
// zero-length read while the closure is not yet FINISHED is "premature EOF from
// <relay>" and becomes an error (logsrvd/logsrvd_relay.c:869-888, and the
// SSL_ERROR_ZERO_RETURN twin at 995-1010); the journal is unlinked only at
// FINISHED (logsrvd/logsrvd.c:296-305), which for an I/O session means after the
// final commit point (logsrvd/logsrvd.c:1315-1316).
//
// Do not reinstate EOF-as-acknowledgement. An upstream killed (SIGKILL, OOM,
// restart) after draining our replay into userspace but before persisting it
// sends FIN, not RST — a clean EOF, byte-identical to a polite close. Accepting
// it retires the cache file, which is the only remaining copy, so the session
// ends up in no log server anywhere with no retry scheduled: silent audit loss.
//
// Event-only sessions are unaffected: they are never acknowledged at all, so
// flushFile waits for the upstream to close instead of calling this.
//
// An error or abort from the upstream is always a failure.
// readUpstreamCommit waits for a commit point covering the WHOLE replayed
// session, rather than the first one to arrive.
//
// That distinction is the difference between retiring a delivered journal and
// deleting an undelivered one. An upstream emits a commit point on the FIRST I/O
// event of a session and every ACK_FREQUENCY after (internal/storage
// writeIoEntry), so by the end of a replay there are almost always interim
// commit points already queued on the socket. readUpstreamAck returns on the
// first of them -- so flushFile could treat a fraction of a session as
// acknowledged and then retireCacheFile the only copy of the rest.
//
// elapsed is the sum of the delays the journal itself carried, which is exactly
// the clock the upstream accumulates, so committed >= elapsed identifies the
// final commit point. It is the rule C's client uses.
func readUpstreamCommit(ctx context.Context, proc protocol.Processor, cfg *config.RelayConfig, elapsed time.Duration) error {
	return logsrvclient.ReadCommitAtLeast(ctx, proc, clientConfig(cfg), elapsed)
}

func readUpstreamAck(ctx context.Context, proc protocol.Processor, cfg *config.RelayConfig, waitCommit bool) error {
	return logsrvclient.ReadAck(ctx, proc, clientConfig(cfg), waitCommit)
}

// relayClientID is announced to the upstream in the ClientHello. It names this
// component specifically -- an upstream's logs must distinguish a relayed
// session from one originated by sudo or by the recording login shell.
const relayClientID = "GoSudoLogSrv-Relay/1.0"

// clientConfig projects the relay section onto the neutral logsrvclient.Config.
//
// The TLS fields are already resolved against the [server] section at config
// load (per key, matching C's TLS_RELAY_STR), so reading them directly here is
// correct. Conformance: docs/logsrvd-reference/ TLS-025, CONF-045.
func clientConfig(cfg *config.RelayConfig) logsrvclient.Config {
	return logsrvclient.Config{
		ClientID:        relayClientID,
		UpstreamHost:    cfg.UpstreamHost,
		UseTLS:          cfg.UseTLS,
		TLSSkipVerify:   cfg.TLSSkipVerify,
		TLSMinVersion:   cfg.TLSMinVersion,
		TLSCertFile:     cfg.TLSCertFile,
		TLSKeyFile:      cfg.TLSKeyFile,
		TLSCACertFile:   cfg.TLSCACertFile,
		ConnectTimeout:  cfg.ConnectTimeout,
		ResponseTimeout: cfg.ResponseTimeout,
	}
}

func connectToUpstream(ctx context.Context, cfg *config.RelayConfig) (protocol.Processor, error) {
	return logsrvclient.Connect(ctx, clientConfig(cfg))
}

// operationTimeout bounds a single message exchange with an upstream that is
// already connected. It is relay.response_timeout (C's [relay] timeout, default
// 30s, logsrvd/logsrvd_conf.c:827-841,1639), NOT relay.connect_timeout.
//
// Do not fold these two back together. connect_timeout defaults to 5s because it
// bounds a dial; using it here meant an upstream that took longer than 5s to
// fsync a session and send its final commit_point failed the flush. The cache
// file is deliberately kept on a failed flush, so the whole session was replayed
// on the next attempt and the upstream stored the same transcript twice under two
// different log IDs — duplicate audit records, growing with every retry, on
// exactly the loaded upstreams that are slowest to acknowledge.
// Conformance: docs/logsrvd-reference/ CONF-039.
func operationTimeout(cfg *config.RelayConfig) time.Duration {
	return clientConfig(cfg).OperationTimeout()
}

func withOperationTimeout(parent context.Context, cfg *config.RelayConfig, fn func(context.Context) error) error {
	return clientConfig(cfg).WithTimeout(parent, fn)
}

// writeProtoMessage journals a single message in wire framing. See
// logsrvclient.WriteMessage for why the prefix and payload are one Write.
func writeProtoMessage(w io.Writer, msg *pb.ClientMessage) error {
	return logsrvclient.WriteMessage(w, msg)
}

// errNoMessage marks an empty record, or a ClientMessage of no type. The
// journal never holds one (see journal.append), so reading one is damage: the
// zeros a crash can leave where blocks were allocated but not written read as
// empty records.
var errNoMessage = errors.New("relay journal record holds no message")

// readProtoMessage reads a single length-prefixed message back from a journal.
func readProtoMessage(r io.Reader) (*pb.ClientMessage, error) {
	msg, err := logsrvclient.ReadMessage(r)
	if err == nil && msg.GetType() == nil {
		return nil, errNoMessage
	}
	return msg, err
}
