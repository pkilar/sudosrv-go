// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/sink.go
package logshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"time"

	"uuid"

	"google.golang.org/protobuf/proto"
)

// Sink is where a session's messages go. Two implementations exist and the
// choice between them is what makes fail-closed a narrow condition rather than a
// fleet-wide outage switch.
type Sink interface {
	// Start delivers the AcceptMessage and returns the server's log id, which is
	// empty for a sink that has not spoken to a server yet.
	Start(ctx context.Context, accept *pb.ClientMessage) (string, error)
	// Send delivers one session message.
	Send(*pb.ClientMessage) error
	// Finish is called once the ExitMessage has been sent. It blocks until the
	// session is durable, or until it is certain it cannot be made durable.
	//
	// elapsed is the sum of the delays the session sent, which is how the FINAL
	// commit point is told apart from the interim ones the server emits during
	// a session. See logsrvclient.ReadCommitAtLeast.
	Finish(ctx context.Context, elapsed time.Duration) error
	Close() error
}

// JournalPrefix and the suffixes below name logsh's spool files. They are
// deliberately distinct from internal/relay's, which has its own directory,
// its own recovery pass, and its own idea of what each suffix means -- pointing
// the two at one directory would have each retiring the other's files.
const (
	JournalPrefix      = "logsh-"
	JournalSuffix      = ".journal"
	journalFlushing    = ".flushing"
	journalUndelivered = ".undelivered"
	// journalCorrupt marks a journal that cannot be parsed. Retrying it is
	// futile and deleting it would destroy whatever of the session survived.
	journalCorrupt = ".corrupt"
	// journalIndeterminate marks a journal whose bytes reached the server with
	// no acknowledgement coming back. Replaying it might store the session a
	// second time under a different log id, so it waits for a human.
	journalIndeterminate = ".indeterminate"
	// journalRejected marks a journal the server definitively refused. Distinct
	// from indeterminate: a refusal means it stored nothing, so there is no
	// duplication risk, just no point retrying.
	journalRejected = ".rejected"
	// journalIncomplete marks a journal that recording could not finish: it has
	// a gap that nothing in it marks, or lacks what it needs to be stored, or
	// may not all have reached the disk. It is never delivered as it stands.
	journalIncomplete = ".incomplete"
)

// Terminal outcomes a journal can reach. None of them is retryable, and all of
// them keep the bytes.
var (
	// ErrJournalCorrupt reports a journal that failed to parse.
	ErrJournalCorrupt = errors.New("journal is corrupt")
	// ErrJournalIndeterminate reports that delivery may or may not have
	// happened: the session was transmitted but never acknowledged.
	//
	// The sudo_logsrv protocol carries no idempotency key, so there is no way to
	// ask the server whether it already has this session, and no way to replay
	// it such that a duplicate would be recognised. Guessing "not delivered" and
	// retrying is what produces the same transcript under two log ids.
	ErrJournalIndeterminate = errors.New("journal delivery is indeterminate")
	// ErrJournalIncomplete reports a journal that was set aside unfinished.
	ErrJournalIncomplete = errors.New("journal is incomplete")
	// ErrRecordNotDurable reports a finished journal that could not be made
	// sure of on disk. It is a recording failure like any other.
	ErrRecordNotDurable = errors.New("the session record may not be on disk")
)

// OpenSink chooses how this session will be recorded.
//
//	journal_directory usable?  -> journal, forward when the session ends
//	otherwise, server reachable? -> stream live
//	neither                     -> ErrRecordingUnavailable
//
// Journalling FIRST when a spool is configured is deliberate. It keeps the
// network out of the keystroke path entirely, so a slow or distant log server
// cannot stall the user's terminal, and it means a server outage costs nothing
// at all -- the session records normally and is delivered afterwards. Streaming
// is the path for hosts with no writable spool, typically because they sit
// beside a local sudosrv relay on loopback that owns the spool as root.
//
// Fail-closed is reached only when BOTH are impossible. That narrowness is the
// point: were it triggered by an unreachable server alone, a network blip would
// lock every recorded account out of an entire fleet at once.
func OpenSink(ctx context.Context, cfg *Config) (Sink, error) {
	var journalErr, streamErr error

	if dir := cfg.Server.JournalDirectory; dir != "" {
		s, err := newJournalSink(dir, cfg)
		if err == nil {
			return newBufferedSink(wrapSink(s)), nil
		}
		journalErr = err
		slog.Warn("logsh journal unavailable, trying the log server directly", "dir", dir, "error", err)
	}

	// Not returned directly on failure: doing so would drop journalErr on a
	// host where both the spool and the server list are broken, reporting
	// only the half of the failure that happened to be checked second.
	//
	// cfgErr and a connectAny failure are not the same cause and must not
	// share a label: cfgErr means a configured server spec could not be
	// resolved to an address at all (a config problem), while connectAny
	// failing means resolved addresses were dialled and refused, timed out,
	// or -- if ctx was already done -- that the wait itself was cancelled.
	// Folding all three under "log server unreachable" blames the servers
	// for failures that were never theirs.
	cfgs, cfgErr := cfg.ClientConfigs()
	if cfgErr != nil {
		streamErr = fmt.Errorf("log servers unresolvable: %w", cfgErr)
	} else {
		proc, chosen, err := connectAny(ctx, cfgs)
		if err == nil {
			s := &streamSink{proc: proc, cfg: chosen}
			// Only a context marked by recordingContext is a session lifetime. Any
			// other deadline belongs to the caller's connect/accept step, and
			// keeping it would silently fail every later Send once it lapsed.
			if ctx.Value(recordingLifetimeKey{}) == true {
				s.lifetime = ctx
			}
			return newBufferedSink(wrapSink(s)), nil
		}
		streamErr = err
	}

	if journalErr != nil {
		return nil, fmt.Errorf("journal unusable (%w) and %w", journalErr, streamErr)
	}
	return nil, streamErr
}

// wrapSink is the seam through which tests make a sink fail.
var wrapSink = func(s Sink) Sink { return s }

// connectAny dials each configured log server in the order written and returns
// the first connection that succeeds, together with the config it was made
// with. sudo connects to the first available server; so does this.
//
// The chosen config is returned rather than assumed to be the first, because
// everything downstream -- the stream sink, the per-exchange timeouts -- must
// describe the server actually reached. Threading the first entry would
// attribute a session to a server it never touched.
func connectAny(ctx context.Context, cfgs []logsrvclient.Config) (protocol.Processor, logsrvclient.Config, error) {
	if len(cfgs) == 0 {
		return nil, logsrvclient.Config{}, fmt.Errorf("no log servers configured")
	}
	failures := make([]string, 0, len(cfgs))
	for _, cc := range cfgs {
		// Checked before every dial, not just once up front: a context that
		// is cancelled or times out partway through the list must stop the
		// walk here too, rather than let each remaining server fail fast
		// with its own "operation was canceled" and get folded into the
		// aggregate error below as if it were unreachable.
		if err := ctx.Err(); err != nil {
			return nil, logsrvclient.Config{}, err
		}
		proc, err := logsrvclient.Connect(ctx, cc)
		if err == nil {
			return proc, cc, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", cc.UpstreamHost, err))
	}
	return nil, logsrvclient.Config{}, fmt.Errorf("no log server reachable (%s)",
		strings.Join(failures, "; "))
}

// streamSink sends messages to the log server as they are produced.
type streamSink struct {
	// lifetime bounds sends and finalization for a supervised certificate session.
	// Nil retains the ordinary unbounded streaming write path.
	lifetime context.Context
	proc     protocol.Processor
	cfg      logsrvclient.Config
	// expectAck records whether this session will be acknowledged at all. An
	// I/O session gets a log id and, at the end, a commit point. An event-only
	// session gets NEITHER: the server's EventSession returns no ServerMessage
	// for either message. Reading for a reply that is never coming would hang
	// the session forever -- for logsh that means every scp and rsync on the
	// host.
	expectAck bool
}

func (s *streamSink) Start(ctx context.Context, accept *pb.ClientMessage) (string, error) {
	s.expectAck = accept.GetAcceptMsg().GetExpectIobufs()

	if err := s.cfg.WithTimeout(ctx, func(c context.Context) error {
		return s.proc.WriteClientMessageContext(c, accept)
	}); err != nil {
		return "", fmt.Errorf("send AcceptMessage: %w", err)
	}
	if !s.expectAck {
		return "", nil
	}

	var logID string
	err := s.cfg.WithTimeout(ctx, func(c context.Context) error {
		srv, readErr := s.proc.ReadServerMessageContext(c)
		if readErr != nil {
			return readErr
		}
		switch m := srv.Type.(type) {
		case *pb.ServerMessage_LogId:
			logID = m.LogId
			return nil
		case *pb.ServerMessage_Error:
			return fmt.Errorf("%w: %s", logsrvclient.ErrUpstreamRejected, m.Error)
		case *pb.ServerMessage_Abort:
			return fmt.Errorf("%w (abort): %s", logsrvclient.ErrUpstreamRejected, m.Abort)
		default:
			return fmt.Errorf("expected a log_id, got %T", srv.Type)
		}
	})
	if err != nil {
		return "", fmt.Errorf("AcceptMessage was not acknowledged: %w", err)
	}
	return logID, nil
}

func (s *streamSink) Send(msg *pb.ClientMessage) error {
	if s.lifetime != nil {
		return s.proc.WriteClientMessageContext(s.lifetime, msg)
	}
	return s.proc.WriteClientMessage(msg)
}

// Finish waits for the server's final commit point, which is its statement that
// the transcript is durable. Returning before it would let logsh exit -- and
// sshd tear the connection down -- while the session was still only in the
// server's memory.
func (s *streamSink) Finish(ctx context.Context, elapsed time.Duration) error {
	if s.lifetime != nil {
		ctx = s.lifetime
	}
	if !s.expectAck {
		// Transmission IS completion for an event-only session. See expectAck.
		return nil
	}
	return logsrvclient.ReadCommitAtLeast(ctx, s.proc, s.cfg, elapsed)
}

func (s *streamSink) Close() error { return s.proc.Close() }

// journalSink writes the session to a local file in wire framing and forwards it
// when the session ends.
type journalSink struct {
	path string
	file *os.File
	cfg  *Config
	// torn is set when a partial record could not be removed, after which
	// anything appended would be unreadable.
	torn error
}

func newJournalSink(dir string, cfg *Config) (*journalSink, error) {
	// A journal that cannot grow is an unusable spool, like one that cannot be
	// written: the server is tried instead.
	if err := checkFileSizeLimit(minJournalLimit); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil && !os.IsExist(err) {
		return nil, fmt.Errorf("create journal directory %s: %w", dir, err)
	}
	path := filepath.Join(dir, JournalPrefix+uuid.NewV4().String()+JournalSuffix)

	// 0600: a journal is a verbatim transcript of a privileged session, so it
	// must not be readable by other users even while it sits in a shared spool.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- path is built from a fresh UUID under a configured directory
	if err != nil {
		return nil, fmt.Errorf("create journal %s: %w", path, err)
	}
	return &journalSink{path: path, file: f, cfg: cfg}, nil
}

// Start writes the AcceptMessage as the journal's first record. No log id exists
// yet: the server assigns one when the journal is finally delivered, and nothing
// in the session needs it before then.
func (j *journalSink) Start(_ context.Context, accept *pb.ClientMessage) (string, error) {
	// A session is not begun that could not be closed. The 4 is the length
	// prefix.
	if err := checkFileSizeLimit(uint64(4 + proto.Size(accept) + closingRoom)); err != nil {
		// Nothing has been written, so there is no record to keep.
		return "", errors.Join(err, os.Remove(j.path))
	}
	return "", j.append(accept)
}

func (j *journalSink) Send(msg *pb.ClientMessage) error { return j.append(msg) }

// append writes one record whole or not at all. A journal that ends in half a
// record cannot be read past it, or delivered.
func (j *journalSink) append(msg *pb.ClientMessage) error {
	if j.torn != nil {
		return j.torn
	}
	end, err := j.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("journal %s: %w", j.path, err)
	}
	if err := logsrvclient.WriteMessage(j.file, msg); err != nil {
		undo := j.file.Truncate(end)
		if undo == nil {
			_, undo = j.file.Seek(end, io.SeekStart)
		}
		if undo != nil {
			j.torn = fmt.Errorf("journal %s ends in a partial record: %w", j.path, undo)
		}
		return errors.Join(fmt.Errorf("write journal %s: %w", j.path, err), j.torn)
	}
	return nil
}

// intact reports that the journal can still be completed and delivered.
func (j *journalSink) intact() bool { return j.torn == nil }

// Finish flushes the completed journal to the log server.
//
// The retries are bounded and happen while the user is logging out, where a few
// seconds of delay is tolerable and an unbounded wait is not. A journal that
// still cannot be delivered is renamed rather than deleted: it is the only copy
// of that session, and losing it silently is the one outcome worse than
// delivering it late.
func (j *journalSink) Finish(ctx context.Context, _ time.Duration) error {
	if err := j.seal(); err != nil {
		// What did not reach the disk is a gap that nothing in the journal can
		// mark, and the journal already says how the session ended. So it is
		// not delivered.
		kept, parkErr := j.abandon()
		recordingAlert(fmt.Sprintf("session record may be incomplete and is not delivered; journal kept at %s: %v", kept, err))
		return fmt.Errorf("%w; journal kept at %s: %w", ErrRecordNotDurable, kept, errors.Join(err, parkErr))
	}

	err := flushWithBudget(ctx, j.path, j.cfg, journalRetryBudget)
	if err == nil {
		return nil
	}

	// A terminal outcome has already been parked under its own name by
	// FlushJournal; the file is no longer at j.path and renaming it again would
	// fail and bury the real error.
	if errors.Is(err, ErrJournalCorrupt) ||
		errors.Is(err, ErrJournalIndeterminate) ||
		errors.Is(err, logsrvclient.ErrUpstreamRejected) {
		return err
	}

	// Retryable, but the budget ran out while the user waits to log out.
	dead := j.path + journalUndelivered
	if rnErr := os.Rename(j.path, dead); rnErr != nil {
		return fmt.Errorf("journal %s could not be delivered (%w) and could not be parked (%w)", j.path, err, rnErr)
	}
	return fmt.Errorf("session recorded to %s but not delivered: %w", dead, err)
}

// seal makes sure of the journal on disk and closes it.
func (j *journalSink) seal() error {
	if j.file == nil {
		return nil
	}
	syncErr := j.file.Sync()
	closeErr := j.file.Close()
	j.file = nil
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("sync journal %s: %w", j.path, err)
	}
	return nil
}

// abandon sets aside a journal that cannot be completed, under a name nothing
// delivers, and returns where it is.
func (j *journalSink) abandon() (kept string, err error) {
	err = j.seal()
	held := j.path + journalIncomplete
	if rnErr := os.Rename(j.path, held); rnErr != nil {
		return j.path, errors.Join(err, fmt.Errorf("set aside journal %s: %w", j.path, rnErr))
	}
	return held, err
}

func (j *journalSink) Close() error {
	if j.file == nil {
		return nil
	}
	return j.file.Close()
}

// FlushJournal replays one journal file to the log server and removes it once
// the server has confirmed the session is durable.
//
// It is exported so a sweeper -- a systemd timer, or an operator by hand -- can
// drain journals left behind by a session whose flush did not succeed. logsh
// itself deliberately does NOT sweep at login: a login shell that scanned a
// spool before handing over would add the cost of every undelivered session in
// the directory to somebody's ssh latency.
//
// Failures are not interchangeable, and treating them as if they were is how a
// spool loses or duplicates audit records:
//
//	corrupt        -> parked .corrupt.        Never replayable; retrying is futile.
//	incomplete     -> left where it is.       Recording set it aside.
//	indeterminate  -> parked .indeterminate.  Bytes reached the server but no
//	                                          acknowledgement came back, so a retry
//	                                          might store the session twice.
//	anything else  -> un-claimed.             Nothing was sent; safe to try again.
func FlushJournal(ctx context.Context, path string, cfg *Config) error {
	// Its name is what says so, and delivering it could store a session with a
	// gap that nothing marks. A person decides what to do with it.
	if strings.HasSuffix(path, journalIncomplete) {
		return fmt.Errorf("%w, not delivered: %s", ErrJournalIncomplete, path)
	}

	flushing := path + journalFlushing
	if err := os.Rename(path, flushing); err != nil {
		return fmt.Errorf("claim journal %s: %w", path, err)
	}

	// Validated BEFORE anything is sent. A journal is parsed end to end first so
	// a corrupt one is never half-transmitted, and -- more importantly -- never
	// mistaken for a delivered one and deleted.
	expectAck, elapsed, err := validateJournal(flushing)
	if err != nil {
		return park(flushing, path+journalCorrupt, ErrJournalCorrupt, err)
	}

	cfgs, cfgErr := cfg.ClientConfigs()
	if cfgErr != nil {
		// Nothing was sent, so the journal is exactly as it was. Un-claimed
		// for the same reason the connect-failure path just below un-claims:
		// this journal is still safe to retry, and leaving it at flushing
		// would strand it under a name orphan recovery never globs for
		// (logsh-*.journal, not logsh-*.journal.flushing).
		if rnErr := os.Rename(flushing, path); rnErr != nil {
			return fmt.Errorf("resolve log servers failed (%w) and the journal could not be un-claimed (%w)", cfgErr, rnErr)
		}
		return cfgErr
	}
	proc, chosen, err := connectAny(ctx, cfgs)
	if err != nil {
		// Nothing was sent, so the journal is exactly as it was.
		if rnErr := os.Rename(flushing, path); rnErr != nil {
			return fmt.Errorf("connect failed (%w) and the journal could not be un-claimed (%w)", err, rnErr)
		}
		return err
	}
	defer func() { _ = proc.Close() }()

	if err := transmitJournal(ctx, flushing, chosen, proc, expectAck, elapsed); err != nil {
		if errors.Is(err, logsrvclient.ErrUpstreamRejected) {
			// A definitive refusal: the server parsed the session and said no,
			// so it stored nothing and every retry gets the same answer.
			return park(flushing, path+journalRejected, err, nil)
		}
		// Bytes went out and no acknowledgement came back. Whether the server
		// committed the session is genuinely unknown from here, and the protocol
		// offers no way to ask -- there is no idempotency key to replay against,
		// so a retry that guesses wrong stores the same transcript twice under
		// two log ids. Parking makes the ambiguity an operator's decision
		// instead of silently picking the answer that corrupts audit counts.
		return park(flushing, path+journalIndeterminate, ErrJournalIndeterminate, err)
	}

	if err := os.Remove(flushing); err != nil {
		// Delivered but not removable. Renaming it out of the way is essential:
		// left as-is it would be replayed again on the next sweep and the server
		// would store the same session twice under two log ids.
		if rnErr := os.Rename(flushing, path+".delivered"); rnErr != nil {
			expiryAuditf(syslog.LOG_ERR, "journal %s was delivered but can be neither removed (%v) nor renamed (%v); replaying it would duplicate the session",
				flushing, err, rnErr)
		}
	}
	return nil
}

// park moves a journal aside under a terminal name and reports why.
//
// The bytes are always kept. A journal is frequently the only copy of a
// privileged session, so every failure path here ends in a rename rather than a
// delete.
func park(from, to string, sentinel, cause error) error {
	if rnErr := os.Rename(from, to); rnErr != nil {
		return fmt.Errorf("%w and the journal could not be parked: %w", errors.Join(sentinel, cause), rnErr)
	}
	if cause == nil {
		return fmt.Errorf("%w; journal kept at %s", sentinel, to)
	}
	// Joined rather than formatted so errors.Is matches BOTH the terminal
	// sentinel the caller switches on and whatever underlying failure caused it.
	return fmt.Errorf("%w; journal kept at %s", errors.Join(sentinel, cause), to)
}

// validateJournal parses a journal end to end without sending anything, and
// reports whether the session it holds will be acknowledged.
//
// Everything here used to be inferred while transmitting, with every read error
// -- truncation, a bad length prefix, unparseable protobuf -- treated as a clean
// end of file. That made a corrupt journal indistinguishable from a complete
// one, and because a malformed FIRST record also left expectAck false, the
// replay reported success and the caller deleted the only copy of the session.
func validateJournal(path string) (expectAck bool, elapsed time.Duration, err error) {
	f, err := os.Open(path) // #nosec G304 -- caller-supplied spool path, root-configured
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = f.Close() }()

	var count int
	var sawExit bool
	for {
		msg, readErr := logsrvclient.ReadMessage(f)
		if errors.Is(readErr, io.EOF) {
			break // a clean end, exactly at a record boundary
		}
		if readErr != nil {
			// io.ErrUnexpectedEOF is a record cut in half; anything else is a
			// bad length prefix or unparseable protobuf. Neither is an end.
			return false, 0, fmt.Errorf("record %d: %w", count+1, readErr)
		}

		if count == 0 {
			a, ok := msg.Type.(*pb.ClientMessage_AcceptMsg)
			if !ok {
				return false, 0, fmt.Errorf("first record is %T, not an AcceptMessage", msg.Type)
			}
			expectAck = a.AcceptMsg.GetExpectIobufs()
		}
		if _, ok := msg.Type.(*pb.ClientMessage_ExitMsg); ok {
			sawExit = true
		}
		// The server sums these into the elapsed clock it reports back in commit
		// points, so the total is how the final one is recognised on replay.
		elapsed += messageDelay(msg)
		count++
	}

	if count == 0 {
		return false, 0, errors.New("journal is empty")
	}
	// An I/O session is acknowledged only after its ExitMessage. Sending one
	// that has none and then waiting for a commit point hangs the logout
	// forever, so it is refused here rather than discovered later.
	if expectAck && !sawExit {
		return false, 0, errors.New("I/O journal has no ExitMessage; it can never be acknowledged")
	}
	return expectAck, elapsed, nil
}

// transmitJournal sends a validated journal and waits for acknowledgement.
func transmitJournal(ctx context.Context, path string, client logsrvclient.Config, proc protocol.Processor, expectAck bool, elapsed time.Duration) error {
	f, err := os.Open(path) // #nosec G304 -- caller-supplied spool path, root-configured
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	for {
		msg, readErr := logsrvclient.ReadMessage(f)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			// validateJournal just read this same file cleanly, so a failure
			// here means it changed underneath us.
			return fmt.Errorf("journal changed while being sent: %w", readErr)
		}
		if err := client.WithTimeout(ctx, func(c context.Context) error {
			return proc.WriteClientMessageContext(c, msg)
		}); err != nil {
			return err
		}
	}

	// An event-only session is never acknowledged: transmission IS completion.
	if !expectAck {
		return nil
	}
	return logsrvclient.ReadCommitAtLeast(ctx, proc, client, elapsed)
}

// bufferedSink moves the actual delivery onto its own goroutine.
//
// Without it the relay loop performs a network write for every buffer of
// terminal output, putting a round trip between the shell producing a character
// and the user seeing it. With it the relay hands the message over and returns.
//
// A full buffer BLOCKS rather than dropping. Dropping would silently punch holes
// in an audit record, which is the failure this whole program exists to prevent;
// blocking degrades the terminal instead, visibly, and only once 1024 messages
// are already outstanding. internal/relay makes the same trade for the same
// reason.
type bufferedSink struct {
	inner Sink
	ch    chan queuedMessage
	wg    sync.WaitGroup

	mu      sync.Mutex
	sendErr error
	closed  bool
	// failed is told of the first failure, and returns what to put in the
	// record to say so.
	failed func(error) *pb.ClientMessage
	// expectIO is set by Start: such a session is stored only if it has an exit.
	expectIO bool

	// What follows belongs to run until Finish has waited for it.
	marker   *pb.ClientMessage // says where the record has a gap
	marked   bool              // the marker is in the record
	exitKept bool              // and so is how the session ended
}

// closesRecord reports the messages still worth trying to send after a failure:
// the ones that say how the session ended and that its record is incomplete.
// Anything else would sit after a hole that nothing marks, and so would these
// until the marker of the gap is in.
func closesRecord(msg *pb.ClientMessage) bool {
	switch msg.Type.(type) {
	case *pb.ClientMessage_AlertMsg, *pb.ClientMessage_ExitMsg:
		return true
	}
	return false
}

func (b *bufferedSink) onFailure(failed func(error) *pb.ClientMessage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failed = failed
}

const sinkBufferDepth = 1024

func newBufferedSink(inner Sink) *bufferedSink {
	b := &bufferedSink{inner: inner, ch: make(chan queuedMessage, sinkBufferDepth)}
	b.wg.Add(1)
	go b.run()
	return b
}

// queuedMessage is one message on its way to the inner sink.
type queuedMessage struct {
	msg *pb.ClientMessage
	// done, if anyone is waiting, is told whether the message was written.
	done chan<- error
}

func (b *bufferedSink) run() {
	defer b.wg.Done()
	for q := range b.ch {
		err := b.write(q.msg)
		if q.done != nil {
			q.done <- err
		}
	}
}

// write gives msg to the inner sink, unless it may no longer have it, and
// returns nil only if it was written.
func (b *bufferedSink) write(msg *pb.ClientMessage) error {
	b.mu.Lock()
	broken := b.sendErr
	b.mu.Unlock()
	// The marker may not have fitted when it was first tried. Nothing goes in
	// ahead of it, least of all an exit, which would make the record look
	// complete.
	if broken != nil && (!closesRecord(msg) || !b.mark()) {
		return broken
	}
	err := b.inner.Send(msg)
	if err == nil {
		b.exitKept = b.exitKept || msg.GetExitMsg() != nil
		return nil
	}
	b.mu.Lock()
	if b.sendErr == nil {
		b.sendErr = err
	}
	failed := b.failed
	b.failed = nil
	b.mu.Unlock()
	if failed != nil {
		// The marker goes in here, directly behind the last record that was
		// kept, so that the record says it is incomplete however soon the
		// session ends.
		b.marker = failed(err)
		b.mark()
	}
	return err
}

// mark puts the marker of the gap into the record, if it is not there yet, and
// reports whether it is.
func (b *bufferedSink) mark() bool {
	if b.marked || b.marker == nil {
		return b.marked
	}
	if err := b.inner.Send(b.marker); err != nil {
		expiryAuditf(syslog.LOG_ERR, "session record could not be marked incomplete: %v", err)
		return false
	}
	b.marked = true
	return true
}

func (b *bufferedSink) Start(ctx context.Context, accept *pb.ClientMessage) (string, error) {
	// The accept goes synchronously: its log id is the session's identity and the
	// caller cannot proceed without knowing the server took the session.
	b.expectIO = accept.GetAcceptMsg().GetExpectIobufs()
	return b.inner.Start(ctx, accept)
}

// Send queues msg. That it returns nil says nothing of whether msg was written:
// see queue.
func (b *bufferedSink) Send(msg *pb.ClientMessage) error {
	return b.enqueue(queuedMessage{msg: msg})
}

// queue is Send for a caller that must know the message is written before it
// goes on: confirm waits for that, and returns why it was not.
func (b *bufferedSink) queue(msg *pb.ClientMessage) (confirm func() error, err error) {
	done := make(chan error, 1)
	if err := b.enqueue(queuedMessage{msg: msg, done: done}); err != nil {
		return nil, err
	}
	return func() error { return <-done }, nil
}

func (b *bufferedSink) enqueue(q queuedMessage) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("sink is closed")
	}
	err := b.sendErr
	b.mu.Unlock()
	if err != nil && !closesRecord(q.msg) {
		return err
	}
	b.ch <- q
	return nil
}

// Finish drains everything queued before asking the inner sink to make the
// session durable. Skipping the drain would ask the server to commit a
// transcript whose last buffers are still sitting in this channel.
func (b *bufferedSink) Finish(ctx context.Context, elapsed time.Duration) error {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.ch)
	}
	b.mu.Unlock()
	b.wg.Wait()

	b.mu.Lock()
	sendErr := b.sendErr
	b.mu.Unlock()
	if sendErr == nil {
		return b.inner.Finish(ctx, elapsed)
	}

	// A journal that is still readable is delivered for what it holds, provided
	// it says it has a gap, and can be stored: a session with I/O only with its
	// exit.
	if s, ok := b.inner.(interface{ intact() bool }); ok && s.intact() && b.marked && (b.exitKept || !b.expectIO) {
		return fmt.Errorf("records were lost: %w", errors.Join(sendErr, b.inner.Finish(ctx, elapsed)))
	}
	if j, ok := b.inner.(interface{ abandon() (string, error) }); ok {
		kept, err := j.abandon()
		recordingAlert("session record is incomplete and is not delivered; journal kept at " + kept)
		return fmt.Errorf("records were lost: %w", errors.Join(sendErr, fmt.Errorf("%w, kept at %s", ErrJournalIncomplete, kept), err))
	}
	// A broken stream has nothing left to finish.
	return fmt.Errorf("records were lost: %w", sendErr)
}

func (b *bufferedSink) Close() error {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.ch)
	}
	b.mu.Unlock()
	b.wg.Wait()
	return b.inner.Close()
}

// journalRetryBudget bounds how long flushWithBudget waits BETWEEN attempts
// before giving up -- it does not cap the total time a call can take. A
// variable, not a constant, so tests can shorten it.
//
// One attempt is a full FlushJournal call, which -- via connectAny -- walks
// every configured server in order. A server that accepts the TCP connection
// but never completes the ClientHello/ServerHello handshake costs up to
// ConnectTimeout, plus ResponseTimeout for the ClientHello write, plus
// ResponseTimeout again for the ServerHello read, before connectAny moves on
// to the next one: 65s per stalling server at the shipped 5s/30s defaults. So
// a single attempt against N stalling servers can run to roughly N times
// that, entirely before this budget is even consulted -- the deadline below
// is checked only after an attempt finishes, to decide whether to start
// another. Serial failover is what sudo does; this budget does not shrink to
// compensate for it.
var journalRetryBudget = 10 * time.Second

// flushWithBudget retries a flush with backoff until the budget is spent.
//
// The budget bounds ATTEMPTS, not wall-clock time: the deadline is tested
// only between one FlushJournal call finishing and the next one starting, so
// it stops the loop from retrying after a failure rather than capping how
// long any single attempt itself runs -- see journalRetryBudget for why a
// single attempt's own worst case scales with the number of configured
// servers. This runs during logout with the user watching, so giving up too
// early would park a journal that one more attempt would have delivered; when
// it does give up the journal is kept, so the cost of stopping is delay,
// never loss.
func flushWithBudget(ctx context.Context, path string, cfg *Config, budget time.Duration) error {
	deadline := time.Now().Add(budget)
	var err error
	for attempt := 0; ; attempt++ {
		if err = FlushJournal(ctx, path, cfg); err == nil {
			return nil
		}
		// Terminal outcomes. Retrying a refusal only delays the logout (the same
		// reasoning as RELAY-049); retrying a corrupt journal cannot work; and
		// retrying an indeterminate one is the specific mistake that duplicates
		// audit records. FlushJournal has already parked all three.
		if errors.Is(err, logsrvclient.ErrUpstreamRejected) ||
			errors.Is(err, ErrJournalCorrupt) ||
			errors.Is(err, ErrJournalIndeterminate) {
			return err
		}
		wait := logsrvclient.Backoff(attempt, time.Second)
		if time.Now().Add(wait).After(deadline) {
			return err
		}
		if sleepErr := logsrvclient.Sleep(ctx, wait); sleepErr != nil {
			return err
		}
	}
}

// messageDelay returns the delay a session message carries, or zero for one
// that carries none.
func messageDelay(msg *pb.ClientMessage) time.Duration {
	var ts *pb.TimeSpec
	switch m := msg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf:
		ts = m.TtyinBuf.GetDelay()
	case *pb.ClientMessage_TtyoutBuf:
		ts = m.TtyoutBuf.GetDelay()
	case *pb.ClientMessage_StdinBuf:
		ts = m.StdinBuf.GetDelay()
	case *pb.ClientMessage_StdoutBuf:
		ts = m.StdoutBuf.GetDelay()
	case *pb.ClientMessage_StderrBuf:
		ts = m.StderrBuf.GetDelay()
	case *pb.ClientMessage_WinsizeEvent:
		ts = m.WinsizeEvent.GetDelay()
	case *pb.ClientMessage_SuspendEvent:
		ts = m.SuspendEvent.GetDelay()
	}
	if ts == nil {
		return 0
	}
	return time.Duration(ts.GetTvSec())*time.Second + time.Duration(ts.GetTvNsec())
}
