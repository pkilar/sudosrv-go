// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/sink.go
package logshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"syscall"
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
	JournalPrefix = "logsh-"
	JournalSuffix = ".journal"
	// journalLockedSuffix ends the name of a journal whose writer holds a lock
	// on it while recording. One without it was written by an earlier logsh,
	// and nothing says whether its session is over.
	journalLockedSuffix = ".v2" + JournalSuffix
	journalNew          = ".new"
	journalDelivered    = ".delivered"
	journalFlushing     = ".flushing"
	journalUndelivered  = ".undelivered"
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
//	journal_directory usable and trusted? -> journal, forward when the session ends
//	otherwise, server reachable?          -> stream live
//	neither                               -> ErrRecordingUnavailable
//
// A spool in which another account could change a journal is not used (see
// checkSpool), and an alert says so. That never costs a recording that the
// server can take.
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
		if _, untrusted := errors.AsType[untrustedSpool](err); untrusted {
			recordingAlert(fmt.Sprintf("the journal spool is refused, so the session goes to the log server or is not recorded: %v", err))
		} else {
			slog.Warn("logsh journal unavailable, trying the log server directly", "dir", dir, "error", err)
		}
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
			s := &streamSink{proc: proc, cfg: chosen, servers: cfgs}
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

// fsyncJournal and fsyncSpool are the seams through which tests watch, and
// fail, what is forced to disk.
var (
	fsyncJournal = (*os.File).Sync
	fsyncSpool   = (*os.File).Sync
)

// journalSyncInterval is how long a written record may wait to be forced to
// disk. It is sudo_logsrvd's commit point interval (ACK_FREQUENCY).
var journalSyncInterval = 10 * time.Second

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
	proc protocol.Processor
	cfg  logsrvclient.Config
	// expectAck records whether this session will be acknowledged at all. An
	// I/O session gets a log id and, at the end, a commit point. An event-only
	// session gets NEITHER: the server's EventSession returns no ServerMessage
	// for either message. Reading for a reply that is never coming would hang
	// the session forever -- for logsh that means every scp and rsync on the
	// host.
	expectAck bool
	// servers is every configured server, for asking again when this one is
	// shutting down.
	servers []logsrvclient.Config
	// kept is what an event-only session has sent, the whole of which can be
	// sent again.
	kept []*pb.ClientMessage
	// broken is the first failed write. The stream may hold part of a message
	// after it, so nothing more is written.
	broken error
}

// Start sends the AcceptMessage. A server that answers that it is shutting down
// has refused nothing, so the session is offered once more, to the other
// servers first.
func (s *streamSink) Start(ctx context.Context, accept *pb.ClientMessage) (string, error) {
	s.expectAck = accept.GetAcceptMsg().GetExpectIobufs()

	logID, err := s.offer(ctx, accept)
	if errors.Is(err, logsrvclient.ErrServerShuttingDown) {
		if again := s.reconnect(ctx); again != nil {
			return "", errors.Join(err, again)
		}
		logID, err = s.offer(ctx, accept)
	}
	return logID, err
}

// offer sends the AcceptMessage and, for a session that gets a log id, reads it.
func (s *streamSink) offer(ctx context.Context, accept *pb.ClientMessage) (string, error) {
	if err := s.write(ctx, accept); err != nil {
		return "", fmt.Errorf("send AcceptMessage: %w", err)
	}
	if !s.expectAck {
		s.kept = append(s.kept[:0], accept)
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
			if m.Error == logsrvclient.ShutdownReason {
				return logsrvclient.ErrServerShuttingDown
			}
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

// reconnect drops the connection and opens another, trying the server it was
// to last and after a pause that lets a restart finish.
func (s *streamSink) reconnect(ctx context.Context) error {
	_ = s.proc.Close() // nothing on it is waited for
	if err := logsrvclient.Sleep(ctx, logsrvclient.Backoff(0, time.Second)); err != nil {
		return err
	}
	at := slices.IndexFunc(s.servers, func(c logsrvclient.Config) bool { return c.UpstreamHost == s.cfg.UpstreamHost })
	proc, chosen, err := connectAny(ctx, slices.Concat(s.servers[at+1:], s.servers[:at+1]))
	if err != nil {
		return err
	}
	s.proc, s.cfg, s.broken = proc, chosen, nil
	return nil
}

// write sends one message within the response timeout, so that a server which
// stops reading fails the sink rather than holding the session.
func (s *streamSink) write(ctx context.Context, msg *pb.ClientMessage) error {
	if s.broken != nil {
		return s.broken
	}
	err := s.cfg.WithTimeout(ctx, func(c context.Context) error {
		return s.proc.WriteClientMessageContext(c, msg)
	})
	// Only these can have left part of a message behind. One that could not be
	// encoded leaves the stream as it was.
	if _, ok := errors.AsType[net.Error](err); ok || errors.Is(err, context.Canceled) {
		s.broken = fmt.Errorf("write to the log server: %w", err)
		return s.broken
	}
	return err
}

// Send is bounded by the response timeout alone, as Finish is: see
// Recorder.Exit.
func (s *streamSink) Send(msg *pb.ClientMessage) error {
	err := s.write(context.Background(), msg)
	if err == nil && !s.expectAck {
		s.kept = append(s.kept, msg)
	}
	return err
}

// Finish waits for the server's final commit point, which is its statement that
// the transcript is durable, and then for it to end the exchange (see
// awaitStored). Returning before that would let logsh exit -- and sshd tear the
// connection down -- while the session was still only in the server's memory.
func (s *streamSink) Finish(ctx context.Context, elapsed time.Duration) error {
	if s.expectAck {
		return awaitStored(ctx, s.proc, s.cfg, elapsed)
	}
	// Nothing acknowledges an event-only session. A server that will not have it
	// may say so before it closes; a close without an error is taken as stored.
	err := logsrvclient.AwaitClose(ctx, s.proc, s.cfg)
	if !errors.Is(err, logsrvclient.ErrServerShuttingDown) {
		return err
	}
	if again := s.reconnect(ctx); again != nil {
		return errors.Join(err, again)
	}
	for _, msg := range s.kept {
		if err := s.write(ctx, msg); err != nil {
			return err
		}
	}
	return logsrvclient.AwaitClose(ctx, s.proc, s.cfg)
}

func (s *streamSink) Close() error {
	// A reconnect that failed has closed the connection already.
	if err := s.proc.Close(); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// journalSink writes the session to a local file in wire framing and forwards it
// when the session ends.
type journalSink struct {
	path string
	file *os.File
	// lock keeps the journal this session's until Close: see holdJournal.
	lock *os.File
	cfg  *Config
	// torn is set when a partial record could not be removed, after which
	// anything appended would be unreadable, or when the journal could not be
	// forced to disk, after which nothing says what it holds.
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
	// A journal that another account can replace or remove is not a record.
	if err := checkSpool(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, JournalPrefix+uuid.NewV4().String()+journalLockedSuffix)
	// Made under another name and locked before it takes its own, so that a
	// delivery never finds a journal of a live session unlocked.
	making := path + journalNew

	// 0600: a journal is a verbatim transcript of a privileged session, so it
	// must not be readable by other users even while it sits in a shared spool.
	f, err := os.OpenFile(making, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- path is built from a fresh UUID under a configured directory
	if err != nil {
		return nil, fmt.Errorf("create journal %s: %w", path, err)
	}
	lock, err := holdJournal(making)
	if err == nil {
		// The name it is due can be read off the one it has, and may be
		// taken by the time it gets there.
		if path, err = renameFree(making, path); err != nil {
			_ = lock.Close()
		}
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("create journal %s: %w", path, err), f.Close(), os.Remove(making))
	}
	return &journalSink{path: path, file: f, lock: lock, cfg: cfg}, nil
}

// Start writes the AcceptMessage as the journal's first record and forces it,
// and the journal's name, to disk. No log id exists yet: the server assigns one
// when the journal is finally delivered, and nothing in the session needs it
// before then.
func (j *journalSink) Start(_ context.Context, accept *pb.ClientMessage) (string, error) {
	// A session is not begun that could not be closed. The 4 is the length
	// prefix.
	if err := checkFileSizeLimit(uint64(4 + proto.Size(accept) + closingRoom)); err != nil {
		// Nothing has been written, so there is no record to keep.
		return "", errors.Join(err, os.Remove(j.path))
	}
	if err := j.append(accept); err != nil {
		return "", err
	}
	err := j.sync()
	if err == nil {
		err = syncSpool(filepath.Dir(j.path))
	}
	if err != nil {
		// The session does not begin, so this journal is not one to deliver.
		_, kept := j.abandon()
		return "", errors.Join(err, kept)
	}
	return "", nil
}

func (j *journalSink) Send(msg *pb.ClientMessage) error { return j.append(msg) }

// sync forces what has been written to disk. After a failure nothing says which
// records got there, so nothing more is added to the journal and it is not
// delivered.
func (j *journalSink) sync() error {
	if j.torn != nil || j.file == nil {
		return j.torn
	}
	if err := fsyncJournal(j.file); err != nil {
		j.torn = fmt.Errorf("journal %s may not have reached the disk: %w", j.path, err)
	}
	return j.torn
}

// syncSpool forces a journal's name to disk. A spool its writers may not list
// cannot be opened, and a filesystem may not sync a directory at all: neither
// is a reason to refuse the session, whose records are still synced.
func syncSpool(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the configured spool
	if err == nil {
		err = errors.Join(fsyncSpool(d), d.Close())
	}
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		expiryAuditf(syslog.LOG_INFO, "cannot force the name of a journal in %s to disk: %v", dir, err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("sync spool %s: %w", dir, err)
	}
	return nil
}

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

	err := retryFlush(ctx, journalRetryBudget, func() error {
		now, err := flushHeld(ctx, j.path, j.lock, j.cfg, nil)
		if now != "" {
			j.path = now
		}
		return err
	})
	if err == nil {
		return nil
	}

	// A terminal outcome has already been parked under its own name by
	// FlushJournal; the file is no longer at j.path and renaming it again would
	// fail and bury the real error.
	if terminalOutcome(err) {
		return err
	}

	// Retryable, but the budget ran out while the user waits to log out.
	dead, rnErr := renameFree(j.path, j.path+journalUndelivered)
	if rnErr != nil {
		return fmt.Errorf("journal %s could not be delivered (%w) and could not be parked (%w)", j.path, err, rnErr)
	}
	return fmt.Errorf("session recorded to %s but not delivered: %w", dead, err)
}

// seal makes sure of the journal on disk and closes it.
func (j *journalSink) seal() error {
	if j.file == nil {
		return nil
	}
	syncErr := fsyncJournal(j.file)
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
	held, rnErr := renameFree(j.path, j.path+journalIncomplete)
	if rnErr != nil {
		return j.path, errors.Join(err, fmt.Errorf("set aside journal %s: %w", j.path, rnErr))
	}
	return held, err
}

func (j *journalSink) Close() error {
	// A journal that was never finished is forced to disk as it stands.
	err := j.seal()
	if j.lock != nil {
		err = errors.Join(err, j.lock.Close())
		j.lock = nil
	}
	return err
}

// FlushJournal replays one journal file to the log server and removes it once
// the server has confirmed the session is durable or, for a session with no
// I/O, has taken all of it without refusing.
//
// It is exported so a delivery pass (see DeliverSpool) can drain journals left
// behind by a session whose flush did not succeed. A journal that a live session
// or another delivery holds is left alone, with ErrJournalInUse. logsh itself
// deliberately does NOT sweep at login: a login shell that scanned a
// spool before handing over would add the cost of every undelivered session in
// the directory to somebody's ssh latency.
//
// Failures are not interchangeable, and treating them as if they were is how a
// spool loses or duplicates audit records:
//
//	corrupt        -> parked .corrupt.        Never replayable; retrying is futile.
//	incomplete     -> .incomplete.            Set aside by recording, or an I/O
//	                                          session with no exit record.
//	shutting down  -> un-claimed.             The server refused nothing; try again.
//	indeterminate  -> parked .indeterminate.  Bytes reached the server but no
//	                                          acknowledgement came back, so a retry
//	                                          might store the session twice.
//	anything else  -> un-claimed.             Nothing was sent; safe to try again.
//
// The journal is read only as far as it reached when it was claimed. One whose
// size moves before anything is sent is un-claimed; one that moves later is
// parked .indeterminate, since the server holds only what was there.
//
// It does not ask who wrote the journal. DeliverSpool does.
func FlushJournal(ctx context.Context, path string, cfg *Config) error {
	_, err := flushJournal(ctx, path, cfg)
	return err
}

// flushJournal is FlushJournal that also returns the name the journal has
// afterwards, which is empty once it is delivered.
func flushJournal(ctx context.Context, path string, cfg *Config) (string, error) {
	// Its name is what says so, and delivering it could store a session with a
	// gap that nothing marks. A person decides what to do with it.
	if strings.HasSuffix(path, journalIncomplete) {
		return path, fmt.Errorf("%w, not delivered: %s", ErrJournalIncomplete, path)
	}

	held, err := holdJournal(path)
	if err != nil {
		return path, fmt.Errorf("claim journal %s: %w", path, err)
	}
	defer func() { _ = held.Close() }()
	return flushHeld(ctx, path, held, cfg, nil)
}

// flushHeld is FlushJournal for a journal whose lock the caller holds. It reads
// through held, so that what is sent is the file that was locked and validated,
// whatever its name comes to mean. Every record has to pass check, if there is
// one. It returns the name the journal has afterwards, which is empty once it is
// delivered.
func flushHeld(ctx context.Context, path string, held *os.File, cfg *Config, check recordCheck) (string, error) {
	claimed, err := held.Stat()
	if err != nil {
		return path, fmt.Errorf("claim journal %s: %w", path, err)
	}
	// The journal is what was there when it was claimed. Its writer may be able
	// to go on appending, and reading to the end would then never end.
	size := claimed.Size()
	journal := func() io.Reader { return io.NewSectionReader(held, 0, size) }
	unchanged := func() error {
		now, err := held.Stat()
		if err != nil {
			return err
		}
		if now.Size() != size {
			return fmt.Errorf("%w: %d bytes when claimed, %d now", errJournalChanged, size, now.Size())
		}
		return nil
	}

	// The claim is what keeps a crash from having the journal sent twice: no
	// delivery sends what is named .flushing, whoever named it so.
	flushing, err := renameFree(path, path+journalFlushing)
	if err != nil {
		return path, fmt.Errorf("claim journal %s: %w", path, err)
	}
	// putBack undoes the claim of a journal of which nothing was sent, so that
	// it is tried again.
	putBack := func(cause error) (string, error) {
		back, err := renameFree(flushing, path)
		if err != nil {
			return flushing, fmt.Errorf("%w, and the journal could not be un-claimed: %w", cause, err)
		}
		return back, cause
	}
	// A journal kept after an earlier attempt takes its terminal name from the
	// session, not from that attempt.
	name := strings.TrimSuffix(path, journalUndelivered)

	// Validated BEFORE anything is sent. A journal is parsed end to end first so
	// a corrupt one is never half-transmitted, and -- more importantly -- never
	// mistaken for a delivered one and deleted.
	expectAck, elapsed, err := checkRecords(ctx, journal(), check)
	// A journal that moved, or was not read to its end, is not judged.
	if moved := unchanged(); moved != nil {
		return putBack(moved)
	}
	switch {
	case ctx.Err() != nil:
		return putBack(ctx.Err())
	case errors.Is(err, errJournalRefused):
		return putBack(err)
	case errors.Is(err, ErrJournalIncomplete):
		return park(flushing, name+journalIncomplete, ErrJournalIncomplete, err)
	case err != nil:
		return park(flushing, name+journalCorrupt, ErrJournalCorrupt, err)
	}

	cfgs, cfgErr := cfg.ClientConfigs()
	if cfgErr != nil {
		// Nothing was sent, so the journal is exactly as it was. Leaving it at
		// flushing would strand it under a name delivery never sends.
		return putBack(cfgErr)
	}
	proc, chosen, err := connectAny(ctx, cfgs)
	if err != nil {
		return putBack(err)
	}
	defer func() { _ = proc.Close() }()

	// Once more, now that there is somewhere to send it and time has passed.
	if moved := unchanged(); moved != nil {
		return putBack(moved)
	}
	if ctx.Err() != nil {
		return putBack(ctx.Err())
	}

	if err := transmitJournal(ctx, journal(), chosen, proc, check, expectAck, elapsed); err != nil {
		if errors.Is(err, logsrvclient.ErrUpstreamRejected) {
			// A definitive refusal: the server parsed the session and said no,
			// so every retry gets the same answer. One that refused only the end
			// has the transcript; the journal has the rest.
			return park(flushing, name+journalRejected, err, nil)
		}
		if errors.Is(err, logsrvclient.ErrServerShuttingDown) {
			// The server says it did not finish, so the session is sent again.
			return putBack(err)
		}
		// Bytes went out and the session was not confirmed. Whether the server
		// committed the session is genuinely unknown from here, and the protocol
		// offers no way to ask -- there is no idempotency key to replay against,
		// so a retry that guesses wrong stores the same transcript twice under
		// two log ids. Parking makes the ambiguity an operator's decision
		// instead of silently picking the answer that corrupts audit counts.
		return park(flushing, name+journalIndeterminate, ErrJournalIndeterminate, err)
	}
	// The server has what was claimed. What was added since is nowhere else.
	if moved := unchanged(); moved != nil {
		return park(flushing, name+journalIndeterminate, ErrJournalIndeterminate, moved)
	}

	if err := os.Remove(flushing); err != nil {
		// Delivered but not removable. Renaming it out of the way is essential:
		// left as-is it would be replayed again on the next sweep and the server
		// would store the same session twice under two log ids.
		kept, rnErr := renameFree(flushing, name+journalDelivered)
		if rnErr != nil {
			expiryAuditf(syslog.LOG_ERR, "journal %s was delivered but can be neither removed (%v) nor renamed (%v); replaying it would duplicate the session",
				flushing, err, rnErr)
		}
		return kept, nil
	}
	return "", nil
}

// park moves a journal aside under a terminal name and reports why.
//
// The bytes are always kept. A journal is frequently the only copy of a
// privileged session, so every failure path here ends in a rename rather than a
// delete.
func park(from, to string, sentinel, cause error) (string, error) {
	kept, rnErr := renameFree(from, to)
	if rnErr != nil {
		return from, fmt.Errorf("%w and the journal could not be parked: %w", errors.Join(sentinel, cause), rnErr)
	}
	if cause == nil {
		return kept, fmt.Errorf("%w; journal kept at %s", sentinel, kept)
	}
	// Joined rather than formatted so errors.Is matches BOTH the terminal
	// sentinel the caller switches on and whatever underlying failure caused it.
	return kept, fmt.Errorf("%w; journal kept at %s", errors.Join(sentinel, cause), kept)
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
	return checkRecords(context.Background(), f, nil)
}

// readRecord is logsrvclient.ReadMessage for a journal, which never holds a
// record without a message. The zeros a crash can leave where blocks were
// allocated but not written read as such records, so one is damage.
func readRecord(r io.Reader) (*pb.ClientMessage, error) {
	msg, err := logsrvclient.ReadMessage(r)
	if err == nil && msg.GetType() == nil {
		return nil, errors.New("record holds no message")
	}
	return msg, err
}

// checkRecords is validateJournal for an open journal, whose records also have
// to pass check if there is one.
func checkRecords(ctx context.Context, r io.Reader, check recordCheck) (expectAck bool, elapsed time.Duration, err error) {
	var count int
	var sawExit bool
	for {
		if err := ctx.Err(); err != nil {
			return false, 0, err
		}
		msg, readErr := readRecord(r)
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
		if check != nil {
			if err := check(count == 0, msg); err != nil {
				return false, 0, err
			}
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
		return false, 0, fmt.Errorf("%w: no ExitMessage, so it can never be acknowledged", ErrJournalIncomplete)
	}
	return expectAck, elapsed, nil
}

// transmitJournal sends a validated journal and waits for acknowledgement.
func transmitJournal(ctx context.Context, journal io.Reader, client logsrvclient.Config, proc protocol.Processor, check recordCheck, expectAck bool, elapsed time.Duration) error {
	for count := 0; ; count++ {
		msg, readErr := readRecord(journal)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			// validateJournal just read this same file cleanly, so a failure
			// here means it changed underneath us.
			return fmt.Errorf("journal changed while being sent: %w", readErr)
		}
		// Checked again as it goes: the writer can rewrite a file in place
		// without changing its size.
		if check != nil {
			if err := check(count == 0, msg); err != nil {
				return err
			}
		}
		if err := client.WithTimeout(ctx, func(c context.Context) error {
			return proc.WriteClientMessageContext(c, msg)
		}); err != nil {
			return err
		}
	}

	// An event-only session is never acknowledged. That the server took all of
	// it and closed without refusing is the most that can be known.
	if !expectAck {
		return logsrvclient.AwaitClose(ctx, proc, client)
	}
	return awaitStored(ctx, proc, client, elapsed)
}

// awaitStored waits until the server has a whole I/O session. The commit point
// that covers the session counts its elapsed time, which an ExitMessage adds
// none of, so it does not show that the exit was stored: a server can commit the
// transcript and then shut down or die.
//
// A close without an error after that commit point is taken to mean the exit is
// stored, and it is all there is to go by: nothing in the protocol acknowledges
// an exit. A server that could not store it may send an error first, which fails
// the delivery here. sudo_logsrvd told to stop need not, and a server that read
// the exit and died before storing it cannot: that loss is not seen.
func awaitStored(ctx context.Context, proc protocol.Processor, cfg logsrvclient.Config, elapsed time.Duration) error {
	if err := logsrvclient.ReadCommitAtLeast(ctx, proc, cfg, elapsed); err != nil {
		return err
	}
	// The transcript has been taken by now, so unlike the wait for a session
	// that is never acknowledged this one does not grow with its length: a user
	// may be waiting to log out.
	err := cfg.WithTimeout(ctx, func(c context.Context) error {
		return logsrvclient.AwaitClose(c, proc, cfg)
	})
	if err != nil {
		return fmt.Errorf("the server committed the transcript and did not confirm the end of the session: %w", err)
	}
	return nil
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

// run writes what is queued, and has a sink that holds it on this host force it
// to disk within journalSyncInterval of being written.
func (b *bufferedSink) run() {
	defer b.wg.Done()
	held, _ := b.inner.(interface{ sync() error })
	var due <-chan time.Time
	for {
		select {
		case q, ok := <-b.ch:
			if !ok {
				return
			}
			err := b.write(q.msg)
			if q.done != nil {
				q.done <- err
			}
			// Armed by the first write since the last sync, so that output
			// that never pauses does not put it off.
			if held != nil && due == nil {
				due = time.After(journalSyncInterval)
			}
		case <-due:
			due = nil
			if err := held.sync(); err != nil {
				b.fail(err)
			}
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
	b.fail(err)
	return err
}

// fail notes that the record could not be kept, and on the first such failure
// puts the marker of the gap into it.
func (b *bufferedSink) fail(err error) {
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
	return retryFlush(ctx, budget, func() error {
		now, err := flushJournal(ctx, path, cfg)
		if now != "" {
			path = now
		}
		return err
	})
}

// terminalOutcome reports that a journal has been parked and is not to be tried
// again. Retrying a refusal only delays the logout (the same reasoning as
// RELAY-049); retrying a corrupt or unfinished journal cannot work; and
// retrying an indeterminate one is the specific mistake that duplicates audit
// records.
func terminalOutcome(err error) bool {
	return errors.Is(err, logsrvclient.ErrUpstreamRejected) ||
		errors.Is(err, ErrJournalCorrupt) ||
		errors.Is(err, ErrJournalIncomplete) ||
		errors.Is(err, ErrJournalIndeterminate)
}

// retryFlush is flushWithBudget's loop.
func retryFlush(ctx context.Context, budget time.Duration, flush func() error) error {
	deadline := time.Now().Add(budget)
	var err error
	for attempt := 0; ; attempt++ {
		if err = flush(); err == nil {
			return nil
		}
		if terminalOutcome(err) {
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
