package logshell

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// renameNoReplace is os.Rename that fails when to exists. Every name in a spool
// may be the only copy of a session, so none is ever written over.
func renameNoReplace(from, to string) error {
	err := os.Link(from, to)
	switch {
	case err == nil:
		if err := os.Remove(from); err != nil {
			return errors.Join(err, os.Remove(to))
		}
		return nil
	case errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EPERM):
		// A filesystem without hard links.
		if _, statErr := os.Lstat(to); errors.Is(statErr, fs.ErrNotExist) {
			return os.Rename(from, to)
		}
	}
	return err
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
}

// DeliverSpool sends the journals that sessions left behind: those parked as
// .undelivered, and those of a logsh that ended without finishing them. A
// journal is removed only when FlushJournal has the server's acknowledgement
// for it. Each outcome but "in use" is told to report.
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
			// A stop request is honoured between journals: cutting one off
			// part way would leave it unknown whether the server has it.
			err := FlushJournal(context.WithoutCancel(ctx), path, cfg)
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
				if terminalOutcome(err) {
					expiryAuditf(syslog.LOG_ERR, "journal %s will not be tried again: %v", path, err)
				}
			}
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
	return res, nil
}

// checkSpool refuses a directory in which another account than root or the
// caller could swap one journal for another.
func checkSpool(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("spool %s: %w", dir, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return fmt.Errorf("spool %s is not a directory", dir)
	case !ok:
		return fmt.Errorf("cannot determine the owner of spool %s", dir)
	case st.Uid != 0 && int(st.Uid) != os.Geteuid():
		return fmt.Errorf("spool %s is owned by uid %d, which could replace the journals in it", dir, st.Uid)
	case info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0:
		return fmt.Errorf("spool %s is writable by others and has no sticky bit (mode %v)", dir, info.Mode())
	}
	return nil
}
