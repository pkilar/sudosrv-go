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
//     cache for a grace period, in which it may resume the session, and it is
//     delivered after that (see awaitRestart). The record arrives late, not
//     never.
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
	eventOnly bool
	// finished is closed once nothing will deliver or give up the journal any
	// more: see finish.
	finished      chan struct{}
	cacheFileName string
	// mu serializes everything that touches the journal: appends, syncs and the
	// close. It protects the fields down to lastCommitTime.
	mu        sync.Mutex
	journal   *journal
	closed    bool // Close was called
	completed bool // the ExitMessage is in the journal
	// claim is the ownership of the journal, held until nothing in this session
	// will touch the file again. Its file lock is dropped between delivery
	// attempts; once the session completed only the delivery pool uses it.
	claim *journalClaim
	// writeDone is closed, through endWrite, once no more messages will be
	// appended because the session completed or was closed.
	writeDone       chan struct{}
	writeDoneOnce   sync.Once
	cumulativeDelay time.Duration // Single elapsed clock summed across all I/O, winsize, and suspend delays (mirrors C closure->elapsed_time)
	lastCommitTime  time.Time     // When last commit point was sent to client
	ctx             context.Context
	end             context.CancelFunc // releases ctx; see cancel
	// parent is the context the session was created with. It outlives the
	// runner, and bounds what is left to do with the journal after it.
	parent context.Context
	// onDone is invoked exactly once when the session finishes (see finish):
	// after both the cache-write phase and, for a complete session, the
	// delivery of its journal.
	// Connection-side bookkeeping that needs to outlive the client connection
	// (such as session-registry deregistration) hooks into this.
	onDone func()
	// done is set to true before onDone fires so callers racing with it
	// can detect a "done before I got here" outcome and run any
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

// IsDone reports whether the session has finished. Once true the
// session will never call its onDone callback again; any registry or other
// state that was added after onDone fired must be cleaned up by the caller.
func (s *Session) IsDone() bool { return s.done.Load() }

// NewSession creates a new relay session handler.
// The provided ctx is used as the parent context; cancelling it stops the
// session's goroutine and the delivery of its journal.
//
// onDone (if non-nil) is invoked exactly once when the session finishes,
// including any delivery retries. This lets callers tie
// resources whose lifecycle exceeds the client connection (e.g. management
// API registry entries) to the actual end of the session rather than the end
// of the connection.
// ErrUpstreamUnreachable is returned by NewSession when require_upstream is set
// and the upstream cannot be reached. Callers should surface a specific error to
// the client rather than a generic failure, so the operator can tell a refused
// command from a server fault.
var ErrUpstreamUnreachable = errors.New("relay upstream is unreachable and require_upstream is set")

func NewSession(ctx context.Context, sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.RelayConfig, onDone func(), opts ...Option) (*Session, error) {
	// The AcceptMessage opens the journal, before the session is admitted: a
	// journal that cannot take it refuses the command.
	first := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: acceptMsg}}
	s, err := openSession(ctx, sessionUUID, first, cfg, onDone, opts...)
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

	go s.run() // Start the single, durable goroutine for this session.

	return s, nil
}

// openSession creates the journal of a new exchange, with first as its opening
// record, and returns a session that owns it and has no goroutine yet. With
// require_upstream set it refuses, before anything is created, when the
// upstream cannot be reached.
func openSession(ctx context.Context, sessionUUID uuid.UUID, first *pb.ClientMessage, cfg *config.RelayConfig, onDone func(), opts ...Option) (*Session, error) {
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
	return createSession(ctx, sessionUUID, first, cfg, onDone, opts...)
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
func createSession(ctx context.Context, sessionUUID uuid.UUID, first *pb.ClientMessage, cfg *config.RelayConfig, onDone func(), opts ...Option) (*Session, error) {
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
	// A session that cannot say who sent it is not admitted. Nothing has been
	// acknowledged and no client holds its log_id, so the journal goes.
	if err := applyOptions(opts).recordPeer(cacheFileName, peerOpened); err != nil {
		err = errors.Join(err, os.Remove(cacheFileName), j.close())
		claim.release()
		return nil, err
	}

	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	s := &Session{
		parent:        parent,
		logID:         logID,
		config:        cfg,
		journal:       j,
		claim:         claim,
		writeDone:     make(chan struct{}),
		cacheFileName: cacheFileName,
		ctx:           ctx,
		end:           cancel,
		finished:      make(chan struct{}),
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
func NewRestartSession(ctx context.Context, restartMsg *pb.RestartMessage, cfg *config.RelayConfig, onDone func(), opts ...Option) (*Session, error) {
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
	o := applyOptions(opts)
	if err := o.mayResume(cacheFileName); err != nil {
		claim.release()
		return nil, fmt.Errorf("relay restart: log_id %s: %w", restartMsg.GetLogId(), err)
	}
	end, err := checkResumable(claim.file, resumePoint)
	if err == nil {
		err = dropTornTail(claim.file, end, restartMsg.GetLogId())
	}
	if err == nil {
		j, err = openJournal(cacheFileName, os.O_APPEND|os.O_WRONLY)
	}
	if err == nil {
		if err = o.recordPeer(cacheFileName, peerResumed); err != nil {
			err = errors.Join(err, j.close())
		}
	}
	if err != nil {
		claim.release()
		return nil, fmt.Errorf("relay restart: %w", err)
	}

	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	s := &Session{
		parent:        parent,
		logID:         restartMsg.GetLogId(),
		config:        cfg,
		journal:       j,
		claim:         claim,
		writeDone:     make(chan struct{}),
		cacheFileName: cacheFileName,
		ctx:           ctx,
		end:           cancel,
		finished:      make(chan struct{}),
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
	// The journal is being written again: no delivery is due.
	cancelGrace(cacheFileName)
	forgetWaiting(cacheFileName)

	go s.run()

	return s, nil
}

// run is the goroutine of a session that is taking messages. It waits until no
// more are coming, then queues the journal of a complete session for delivery
// and ends.
func (s *Session) run() {
	queued := false
	defer func() {
		if !queued {
			s.finish()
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
		slog.Warn("Relay session ended without a final ExitMessage; the cached log is delivered if no restart resumes it within the grace period",
			"log_id", s.logID, "file", s.cacheFileName, "grace_period", restartGrace(s.parent, s.config))
		return
	}

	// Phase 2: The client session is complete. The journal is not held open
	// while it waits for the upstream.
	s.claim.unlock()
	s.phase.Store(&phaseFlushing)
	slog.Info("Client session complete, queueing its journal for delivery.", "log_id", s.logID, "file", s.cacheFileName)
	queued = true
	deliveries.add(&delivery{
		ctx: s.ctx, watch: s.parent, config: s.config,
		logID: s.logID, path: s.cacheFileName, claim: s.claim, done: s.finish,
	})
}

// finish gives the journal up and runs onDone. It is called once, by the runner
// or, for a queued journal, by the delivery pool.
func (s *Session) finish() {
	defer close(s.finished)
	defer s.end()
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
	// log_server_timeout (default 30s). With no I/O log there is none: C is
	// finished, and the client reads no more (PROTO-020).
	if isExitMessage(msg) {
		if err := s.seal(); err != nil {
			return nil, err
		}
		if s.eventOnly {
			return nil, nil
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
// that nothing may be acknowledged, and wraps ErrNotSealed or ErrNotDurable.
// The caller holds s.mu, or has the session to itself.
func (s *Session) seal() error {
	s.completed = true
	noteWaiting(s.cacheFileName)
	err := s.journal.close()
	s.endWrite()
	if err != nil {
		state := ErrNotDurable
		if s.journal.synced {
			state = ErrNotSealed
		}
		return fmt.Errorf("%w: %w", state, s.journalFailed(err))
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
	first := !s.closed
	if first {
		slog.Info("Client connection closed. Relay session writer will now complete.", "log_id", s.logID)
		s.closed = true
	}
	err := s.journal.close()
	// An incomplete journal is finished with as far as this session goes, so it
	// can be restarted as soon as Close returns. A complete one stays owned
	// until the delivery pool is through with it.
	if !s.completed {
		// Before the release, so that a restart cancels the grace period it
		// finds running.
		if first {
			s.leaveForRestart()
		}
		s.claim.release()
	}
	s.endWrite()
	if err != nil {
		return fmt.Errorf("close relay session %s: %w", s.logID, err)
	}
	return nil
}

// leaveForRestart notes the journal of a session that ended without an
// ExitMessage, and starts the grace period in which the client may resume it.
// The caller holds s.mu.
func (s *Session) leaveForRestart() {
	// A failed journal is parked, not delivered.
	if journalHasFailed(s.cacheFileName) {
		return
	}
	noteWaiting(s.cacheFileName)
	// At shutdown the journal is left to the next start.
	if s.ctx.Err() == nil {
		awaitRestart(s.parent, s.config, s.logID, s.cacheFileName)
	}
}

// Wait blocks until the session's journal is delivered or given up: its runner
// has ended and the delivery pool is through with it. Production connection
// cleanup deliberately does not call this; tests and coordinated shutdown paths
// can use it when they own the session lifecycle.
func (s *Session) Wait() {
	<-s.finished
}

// cancel stops the session: nothing more is accepted, and nothing of it is
// delivered, queued or not.
func (s *Session) cancel() {
	s.end()
	deliveries.purge()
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
	// Without this, the restores below fail and no journal is ever sent.
	if err := CheckNoReplaceRename(cfg.RelayCacheDirectory); err != nil {
		return nil, err
	}

	// Restore any mid-flush files from a prior crash by renaming them back to *.log.
	flushingPattern := filepath.Join(cfg.RelayCacheDirectory, "*.log"+FlushingSuffix)
	flushingFiles, err := filepath.Glob(flushingPattern)
	if err != nil {
		return nil, fmt.Errorf("failed to scan for in-flight relay files: %w", err)
	}
	for _, f := range flushingFiles {
		restored, err := restoreFlushing(f, f[:len(f)-len(FlushingSuffix)])
		if err != nil {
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
	// After the restores, which can bring back a name of a parked journal.
	files, err = dropParkedNames(cfg.RelayCacheDirectory, files)
	if err != nil {
		return nil, err
	}
	if err := scanInventory(cfg.RelayCacheDirectory); err != nil {
		return nil, fmt.Errorf("failed to count relay journals: %w", err)
	}
	return files, nil
}

// restoreFlushing renames an abandoned mid-flush journal back to its *.log name,
// unless it has an owner, and returns the name it gave it. Where another file
// has the *.log name, both are kept, this one under a numbered name.
func restoreFlushing(flushing, restored string) (string, error) {
	claim, err := claimJournal(flushing, 0)
	if err != nil {
		return "", err
	}
	defer claim.release()
	name, err := renameKeeping(flushing, restored)
	if err == nil && name != restored {
		slog.Warn("Another file already has the name of this mid-flush journal; both are kept and delivered",
			"path", restored, "renamed_to", name)
	}
	return name, err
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

// FlushOrphans queues the given cache files for delivery and returns once each
// has been tried, with the errors of those first tries. One that failed and can
// succeed later stays queued, and owned, until it is delivered or ctx is
// cancelled.
func FlushOrphans(ctx context.Context, cfg *config.RelayConfig, files []string) error {
	if len(files) == 0 {
		slog.Info("No orphaned relay files found")
		return nil
	}
	slog.Info("Found orphaned relay files", "count", len(files))

	var (
		flushErrors []error
		queued      int
		tried       = make(chan error, len(files))
	)
	for _, f := range files {
		d, err := claimRecovered(ctx, f, cfg)
		if err != nil {
			flushErrors = append(flushErrors, err)
		}
		if d == nil {
			continue
		}
		d.done, d.firstTry = d.claim.release, tried
		queued++
		deliveries.add(d)
	}
	for range queued {
		if err := <-tried; err != nil {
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

// claimRecovered takes ownership of an orphaned journal and leaves it unlocked,
// ready to be delivered. It returns nil and no error for one that has a live
// owner or is already gone: a session restarted it, or another worker or daemon
// has it.
func claimRecovered(ctx context.Context, filePath string, cfg *config.RelayConfig) (*delivery, error) {
	claim, err := claimJournal(filePath, 0)
	switch {
	case errors.Is(err, errJournalInUse):
		slog.Info("Skipping relay journal that has a live owner", "path", filePath)
		return nil, nil
	case errors.Is(err, fs.ErrNotExist):
		slog.Debug("Orphan file already claimed by another worker", "path", filePath)
		return nil, nil
	case err != nil:
		slog.Error("Could not claim orphaned file for flushing", "path", filePath, "error", err)
		return nil, fmt.Errorf("could not claim orphaned file %s: %w", filePath, err)
	}
	unfinished := unfinishedIO(filePath)
	claim.unlock()
	return &delivery{ctx: ctx, watch: ctx, config: cfg, path: filePath, claim: claim,
		recovered: true, unfinished: unfinished}, nil
}

// FlushOrphanedFile makes one attempt to send a single orphaned file upstream,
// outside the delivery pool.
func FlushOrphanedFile(ctx context.Context, filePath string, cfg *config.RelayConfig) error {
	slog.Info("Found orphaned relay file, attempting to flush", "path", filePath)
	d, err := claimRecovered(ctx, filePath, cfg)
	if d == nil {
		return err
	}
	defer d.claim.release()
	_, err = d.attempt()
	return err
}

// retireCacheFile is called after flushFile finishes sending a cache file's
// contents upstream. It removes the file. If Remove fails, the file is
// renamed to DeliveredSuffix, numbered if that name is taken, so orphan recovery cannot re-flush it on next
// startup — re-flushing already-delivered messages would duplicate audit
// records upstream, which is worse than leaking a stale on-disk file.
func retireCacheFile(filePath string) {
	err := os.Remove(filePath)
	if err == nil {
		removePeer(filePath)
		forgetWaiting(filePath)
		return
	}
	delivered, renameErr := renameKeeping(filePath, filePath+DeliveredSuffix)
	if renameErr != nil {
		slog.Error(
			"Failed to retire flushed cache file; orphan recovery may re-flush and duplicate upstream records",
			"path", filePath,
			"remove_error", err,
			"rename_error", renameErr,
		)
		return
	}
	removePeer(filePath)
	forgetWaiting(filePath)
	slog.Warn(
		"Could not remove flushed cache file; renamed to sentinel to prevent re-flush",
		"path", delivered,
		"remove_error", err,
	)
}

// deadLetter parks a journal that must not be retried but must not be lost
// either, under the given suffix. Any FlushingSuffix is stripped first so the
// result matches neither of orphan recovery's globs (*.log, *.log.flushing) and
// the file is therefore never picked up again. A journal already parked under
// that name is left as it is, and this one gets a numbered name.
//
// Removing these files is deliberately left to the operator: each one is the
// only copy of a privileged session that never reached the upstream, so the
// daemon reporting the path and stopping is the honest outcome. Nothing prunes
// them automatically -- the shipped logrotate fragments are kept away from the
// relay spool on purpose (see packaging_logrotate_test.go), because rotating a
// spool of pending sessions would rename them out from under orphan recovery.
func deadLetter(filePath, suffix, reason string) {
	base := strings.TrimSuffix(filePath, FlushingSuffix)
	target, err := renameKeeping(filePath, base+suffix)
	if err != nil {
		slog.Error("Could not park undeliverable relay journal; it may be retried on the next start",
			"path", filePath, "reason", reason, "error", err)
		return
	}
	noteParked(strings.TrimSuffix(target, suffix), suffix)
	slog.Warn("Relay journal parked and will NOT be retried; the session did not reach the upstream",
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
// is asymmetric here. Every retired journal has seen the upstream close the
// connection (AwaitClose); what comes before that differs:
//
//   - I/O session (first Accept has expect_iobufs=true): the upstream returns a
//     log_id for the accept (logsrvd/logsrvd_local.c:209-223, gated on
//     new_session && log_io) and a final commit_point once the ExitMessage is
//     stored (logsrvd/logsrvd.c handle_exit → state EXITED → commit_ev). The
//     commit point is the durability signal, and we wait for it. It carries the
//     session's elapsed time, which an interim one sent before the exit was
//     stored can carry too, so the close that follows is waited for as well.
//     A journal with no ExitMessage has no final commit point: the upstream
//     confirms what there is of it (unfinished.go) before the journal is set
//     aside.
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
	shape, damage, err := scanJournal(journal)
	if err != nil {
		return err
	}
	whole := shape.whole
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
		record  int  // the number of the message, as in shape
		// For a session without an ExitMessage: the elapsed time at its last
		// I/O record, and whether a commit point has already covered it.
		lastIOElapsed time.Duration
		covered       bool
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

		record++
		if expectAck && !shape.ended && record == shape.lastIO {
			lastIOElapsed = protocol.AddDelay(elapsed, protocol.DelayDuration(messageDelay(msg)))
			// With no I/O before it, the upstream answers this record with a
			// commit point as it is.
			if record != shape.firstIO {
				if covered, err = awaitCommitLull(ctx, proc, cfg, lastIOElapsed); err != nil {
					return fmt.Errorf("upstream did not take the unfinished session; keeping cache file: %w", err)
				}
			}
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
		// The ExitMessage adds no time, so a commit point that covers the
		// session can have been sent before the upstream stored the exit, and
		// cannot show that it did. The upstream closes once it has stored the
		// exit and sends an error if it could not.
		if err := logsrvclient.AwaitClose(ctx, proc, clientConfig(cfg)); err != nil {
			return fmt.Errorf("upstream did not take the end of the session; keeping cache file: %w", err)
		}

	case expectAck:
		// An I/O session whose journal holds no ExitMessage: the client died
		// mid-session, or damage hides the rest of it. The upstream never
		// acknowledges the session as a whole, but it can and must confirm
		// what there is of it before the journal stops being retried.
		//
		// Both of the obvious moves are wrong after that. Unlinking discards
		// the only copy of a session the upstream holds no complete record of
		// (RELAY-042; C unlinks only at FINISHED,
		// logsrvd/logsrvd.c:296-305). Keeping it for retry replays the same
		// unfinishable session on every restart, forever. So park it: the bytes
		// stay on disk for an operator, and the loop ends.
		// Conformance: docs/logsrvd-reference/ RELAY-042.
		if err := confirmUnfinished(ctx, proc, cfg, shape.lastIO > 0 && !covered, lastIOElapsed); err != nil {
			return fmt.Errorf("upstream did not take the unfinished session; keeping cache file: %w", err)
		}
		reason := "I/O session journal has no ExitMessage: what it holds was sent upstream, which has no complete session"
		if damage != nil {
			reason = fmt.Sprintf("cache file is damaged at offset %d, so the session has no ExitMessage; the records before the damage were sent: %v", whole, damage)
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
