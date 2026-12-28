package logshell

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/syslog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// ErrJournalInUse reports a journal that a live session is writing or a delivery
// is sending.
var ErrJournalInUse = errors.New("journal is in use")

// holdJournal opens the journal at path and takes the lock that its writer holds
// while recording and a delivery holds while sending. The kernel drops it with
// the process, however that ends, so a journal that can be locked has been left
// behind.
//
// A spool is shared by the accounts it records, so only a regular file that
// path still names once locked is accepted.
func holdJournal(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- spool path, root-configured
	if err != nil {
		return nil, err
	}
	err = func() error {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrJournalInUse
		} else if err != nil {
			return fmt.Errorf("lock: %w", err)
		}
		opened, err := f.Stat()
		if err != nil {
			return err
		}
		if !opened.Mode().IsRegular() {
			return errors.New("not a regular file")
		}
		named, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !os.SameFile(opened, named) {
			return fmt.Errorf("replaced while being opened: %w", fs.ErrNotExist)
		}
		return nil
	}()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// errJournalRefused reports a journal that delivery will not send because of who
// could have written it. It is left where it is.
var errJournalRefused = errors.New("journal is refused")

// errJournalChanged reports a journal whose size moved after delivery claimed it.
var errJournalChanged = errors.New("journal changed while it was being delivered")

// deliverJournal is FlushJournal for a journal found in a spool, which any
// account that is recorded may have put there: the file has to have one name
// and, unless root owns it, say nothing of another account having submitted the
// session. The attempt is noted on the file, which is what gives the journals
// their turns in later runs.
func deliverJournal(ctx context.Context, path string, cfg *Config) error {
	held, err := holdJournal(path)
	if err != nil {
		return fmt.Errorf("claim journal %s: %w", path, err)
	}
	defer func() { _ = held.Close() }()

	info, err := held.Stat()
	if err != nil {
		return fmt.Errorf("claim journal %s: %w", path, err)
	}
	mode := info.Mode() & (fs.ModePerm | outOfTime)
	noteAttempt(held, mode)
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot determine who owns %s", errJournalRefused, path)
	}
	// Another name for it could be somebody's way of having a file of another
	// account delivered, or of having this one delivered twice.
	if st.Nlink != 1 {
		return fmt.Errorf("%w: the file has %d names", errJournalRefused, st.Nlink)
	}
	_, err = flushHeld(ctx, path, held, cfg, submittedBy(st.Uid))
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		noteAttempt(held, mode|outOfTime)
	}
	return err
}

// outOfTime is the mode bit that marks a journal a delivery ran out of time on.
// It means nothing to the kernel on a regular file, and an owner who sets or
// clears it moves only that owner's journal.
const outOfTime = fs.ModeSticky

// noteAttempt sets the journal's mode, which also sets the time the file was
// last changed to now. Only the order of delivery hangs on it.
func noteAttempt(held *os.File, mode fs.FileMode) {
	if err := held.Chmod(mode); err != nil {
		expiryAuditf(syslog.LOG_INFO, "cannot note the delivery attempt on journal %s: %v", held.Name(), err)
	}
}

// recordCheck says whether one record of a journal may be sent. first marks the
// record the journal opens with.
type recordCheck func(first bool, msg *pb.ClientMessage) error

// submittedBy is the check for a journal owned by uid. Its writer chose every
// byte, so what ties it to an account is that the file is that account's: the
// session it opens has to name the same uid as its submituid, and nothing later
// in it may name another or open a second session. root's own journals name
// whoever sudo or sshd told logsh about, and are taken as they are.
func submittedBy(uid uint32) recordCheck {
	if uid == 0 {
		return nil
	}
	return func(first bool, msg *pb.ClientMessage) error {
		var infos []*pb.InfoMessage
		switch m := msg.Type.(type) {
		case *pb.ClientMessage_AcceptMsg:
			if !first {
				return fmt.Errorf("%w: it is owned by uid %d and opens a second session", errJournalRefused, uid)
			}
			infos = m.AcceptMsg.GetInfoMsgs()
		case *pb.ClientMessage_AlertMsg:
			infos = m.AlertMsg.GetInfoMsgs()
		case *pb.ClientMessage_TtyinBuf, *pb.ClientMessage_TtyoutBuf, *pb.ClientMessage_StdinBuf,
			*pb.ClientMessage_StdoutBuf, *pb.ClientMessage_StderrBuf, *pb.ClientMessage_WinsizeEvent,
			*pb.ClientMessage_SuspendEvent, *pb.ClientMessage_ExitMsg:
			return nil
		default:
			return fmt.Errorf("%w: it is owned by uid %d and holds a %T, which logsh never writes", errJournalRefused, uid, m)
		}
		named := false
		for _, info := range infos {
			if info.GetKey() != "submituid" {
				continue
			}
			// Every one of them: which of two a server keeps is its own affair.
			n, ok := info.GetValue().(*pb.InfoMessage_Numval)
			if !ok || n.Numval != int64(uid) {
				return fmt.Errorf("%w: it is owned by uid %d and names another submituid", errJournalRefused, uid)
			}
			named = true
		}
		if first && !named {
			return fmt.Errorf("%w: it is owned by uid %d and names no submituid", errJournalRefused, uid)
		}
		return nil
	}
}

// SpoolResult counts what DeliverSpool found.
type SpoolResult struct {
	Delivered int
	// Failed counts journals whose delivery was tried and did not succeed.
	Failed int
	// Waiting counts journals that only a person can deal with.
	Waiting int
	// InUse counts journals a session or another delivery holds.
	InUse int
	// NotTried counts journals left for the next run because this one had gone
	// on for DeliveryRunTimeout.
	NotTried int
}

// DeliverSpool sends the journals that sessions left behind: those parked as
// .undelivered, and those of a logsh that ended without finishing them. A
// journal is removed only when the server has acknowledged it as FlushJournal
// describes. Each outcome but "in use" is told to report.
//
// Whoever writes to a shared spool chooses what is in it, so what one journal
// can cost the others is bounded: it is read only as far as it reached when it
// was claimed and has DeliveryJournalTimeout. The run as a whole has
// DeliveryRunTimeout, after which it starts only one journal marked slow, if it
// has tried none. So a journal may have to wait for a later run; inTurn says in
// what order they go. Ending ctx interrupts the delivery in progress. A
// journal cut off before anything was sent is put back; one cut off later is
// parked, as any delivery that broke off is.
//
// It is meant to run as root on a timer, since each journal belongs to the
// account it records.
func DeliverSpool(ctx context.Context, cfg *Config, report func(string)) (SpoolResult, error) {
	var res SpoolResult
	dir := cfg.Server.JournalDirectory
	if dir == "" {
		return res, errors.New("server.journal_directory is not set")
	}
	if err := checkSpool(dir); err != nil {
		return res, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return res, fmt.Errorf("read spool %s: %w", dir, err)
	}
	if finishRenames(dir, entries, report) {
		if entries, err = os.ReadDir(dir); err != nil {
			return res, fmt.Errorf("read spool %s: %w", dir, err)
		}
	}

	budget := cmp.Or(cfg.Server.DeliveryJournalTimeout, defaultDeliveryJournalTimeout)
	stopStarting := time.Now().Add(cmp.Or(cfg.Server.DeliveryRunTimeout, defaultDeliveryRunTimeout))

	var ready []spoolEntry
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		name := entry.Name()
		if !strings.HasPrefix(name, JournalPrefix) || strings.HasSuffix(name, journalNew) {
			continue
		}
		path := filepath.Join(dir, name)
		switch {
		case !entry.Type().IsRegular():
			res.Waiting++
			report("left alone, not a regular file: " + name)
		case strings.HasSuffix(name, JournalSuffix+journalUndelivered),
			strings.HasSuffix(name, journalLockedSuffix):
			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue // taken since it was listed
			}
			if err != nil {
				res.Failed++
				report(fmt.Sprintf("not delivered: %s: %v", name, err))
				continue
			}
			ready = append(ready, spoolEntry{
				name:    name,
				owner:   journalOwner(name, info),
				changed: lastChanged(info),
				slow:    info.Mode()&outOfTime != 0,
			})
		case strings.HasSuffix(name, journalFlushing):
			held, err := holdJournal(path)
			switch {
			case errors.Is(err, ErrJournalInUse):
				res.InUse++
			case errors.Is(err, fs.ErrNotExist):
			default:
				if err == nil {
					_ = held.Close()
				}
				res.Waiting++
				report("left alone, a delivery of it was interrupted and the server may hold it: " + name)
			}
		case strings.HasSuffix(name, JournalSuffix):
			res.Waiting++
			report(fmt.Sprintf("left alone, written by an earlier logsh: %s (once its session is over, rename it to %s%s)",
				name, name, journalUndelivered))
		default:
			res.Waiting++
			report("left alone, needs a person: " + name)
		}
	}

	slowTried := false
	for _, entry := range inTurn(ready) {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		name := entry.name
		// One journal marked slow is tried in every run, however long those ahead
		// of it took: otherwise a steady supply of new ones would hold the
		// marked ones back for ever.
		if time.Now().After(stopStarting) && (slowTried || !entry.slow) {
			res.NotTried++
			report("not tried, this run has taken its time: " + name)
			continue
		}
		path := filepath.Join(dir, name)
		journalCtx, cancel := context.WithTimeout(ctx, budget)
		err := deliverJournal(journalCtx, path, cfg)
		cancel()
		// One that somebody holds, or that has gone, was not tried.
		if entry.slow && !errors.Is(err, ErrJournalInUse) && !errors.Is(err, fs.ErrNotExist) {
			slowTried = true
		}
		switch {
		case err == nil:
			res.Delivered++
			report("delivered " + name)
		case errors.Is(err, ErrJournalInUse):
			res.InUse++
		case errors.Is(err, fs.ErrNotExist): // taken since it was listed
		default:
			res.Failed++
			report(fmt.Sprintf("not delivered: %s: %v", name, err))
			switch {
			case terminalOutcome(err):
				expiryAuditf(syslog.LOG_ERR, "journal %s will not be tried again: %v", path, err)
			case errors.Is(err, errJournalRefused), errors.Is(err, errJournalChanged):
				expiryAuditf(syslog.LOG_ERR, "journal %s is not delivered and needs a person: %v", path, err)
			}
		}
	}
	return res, ctx.Err()
}

// spoolEntry is a journal that is due for delivery.
type spoolEntry struct {
	name  string
	owner uint32
	// changed is when the journal was last written or tried.
	changed time.Time
	// slow marks one that a delivery has run out of time on.
	slow bool
}

// journalOwner is a variable so that a test can give journals owners.
var journalOwner = func(_ string, info fs.FileInfo) uint32 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return 0
}

// inTurn orders journals for delivery:
//
//   - those no delivery has run out of time on come first, and then those marked
//     slow;
//   - in each of the two, every owner's first before anybody's second, since the
//     names and the number of journals are the writer's to choose;
//   - and within a turn the one that has waited longest since it was last
//     written or tried. That time can only be moved later, so however many
//     accounts somebody writes under, a journal that appears after another does
//     not get ahead of it, and each one tried goes to the back.
func inTurn(entries []spoolEntry) []spoolEntry {
	slowLast := func(a, b spoolEntry) int {
		switch {
		case a.slow == b.slow:
			return 0
		case b.slow:
			return -1
		}
		return 1
	}
	slices.SortStableFunc(entries, func(a, b spoolEntry) int {
		return cmp.Or(slowLast(a, b), a.changed.Compare(b.changed))
	})
	// Counted apart for the two: an owner's new journals must not put that
	// owner's marked one behind everybody else's.
	type queue struct {
		owner uint32
		slow  bool
	}
	before := map[queue]int{}
	turn := make(map[string]int, len(entries))
	for _, e := range entries {
		q := queue{e.owner, e.slow}
		turn[e.name] = before[q]
		before[q]++
	}
	slices.SortStableFunc(entries, func(a, b spoolEntry) int {
		return cmp.Or(slowLast(a, b), cmp.Compare(turn[a.name], turn[b.name]))
	})
	return entries
}
