// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/journal.go
package relay

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	pb "sudosrv/pkg/sudosrv_proto"
)

var errJournalClosed = errors.New("relay journal is closed")

// ErrNotSealed and ErrNotDurable are wrapped by the error of an ExitMessage,
// or of a record that is an exchange by itself, that is in the journal and
// will be forwarded although nothing may be acknowledged: the journal could not
// be closed properly. After ErrNotSealed the record has been synced. After
// ErrNotDurable it has not, and may not survive a crash. A caller must not
// report the record as not stored. Each error's text starts with its
// sentinel's.
var (
	ErrNotSealed  = errors.New("relay journal holds the record but was not sealed")
	ErrNotDurable = errors.New("relay journal holds the record but it may not be durable")
)

// journalFile is the part of *os.File the journal writer uses. Tests substitute
// it to make writes, syncs and closes fail.
type journalFile interface {
	io.Writer
	Sync() error
	Truncate(size int64) error
	Close() error
}

// journal is the append side of a session's cache file. It is not safe for
// concurrent use: the owning Session guards it with its mutex.
//
// The first append or sync failure is latched in err and returned by every
// later append and sync, so nothing can be stored after a hole in the record or
// reported durable after a failed fsync (which the kernel reports only once).
// A failed write, sync or close also marks the file itself, so the failure
// outlives this object; see markJournalFailed.
type journal struct {
	file      journalFile // nil once closed
	path      string
	size      int64 // length of the file up to the end of its last whole record
	dirSynced bool  // the directory entry has been made durable
	complete  bool  // nothing more is to come: see append
	synced    bool  // close got every record to disk
	err       error // first failure
	closeErr  error // result of the first close
}

func openJournal(path string, flag int) (*journal, error) {
	// 0600: cache files carry raw sudo I/O, sometimes including passwords
	// (the storage password filter is not applied to the relay write path).
	f, err := os.OpenFile(path, flag, 0600)
	if err != nil {
		return nil, fmt.Errorf("open relay journal: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("stat relay journal: %w", err), f.Close())
	}
	return &journal{file: f, path: path, size: info.Size()}, nil
}

// append writes one record. It does not make it durable; see sync. A message of
// no type is refused without failing the journal: nothing was written.
func (j *journal) append(msg *pb.ClientMessage) error {
	if j.err != nil {
		return j.err
	}
	if j.file == nil {
		return errJournalClosed
	}
	if msg.GetType() == nil {
		return errNoMessage
	}

	var frame bytes.Buffer
	if err := writeProtoMessage(&frame, msg); err != nil {
		j.err = fmt.Errorf("frame relay journal record: %w", err)
		return j.err
	}

	first := j.size == 0
	n, err := j.file.Write(frame.Bytes())
	if err == nil && n < frame.Len() {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = fmt.Errorf("append to relay journal %s: %w", j.path, err)
		// Cut a partial record off again, so the file still ends on a record
		// boundary. The error stays latched whether or not this works.
		if truncErr := j.file.Truncate(j.size); truncErr != nil {
			err = errors.Join(err, fmt.Errorf("truncate partial record: %w", truncErr))
		}
		return j.fail(err)
	}
	j.size += int64(n)
	j.complete = j.complete || isExitMessage(msg) || (first && isStandaloneRecord(msg))
	return nil
}

// fail latches err, the failure of a write, sync or close, and marks the
// journal before the caller can report it. A journal without a single whole
// record belongs to a session that was never admitted and is left to discard.
func (j *journal) fail(err error) error {
	j.err = err
	if j.size > 0 {
		markJournalFailed(j.path, j.complete, err)
	}
	return err
}

// sync makes every appended record durable: the file contents and, the first
// time, the directory entry that names the file.
func (j *journal) sync() error {
	if j.err != nil {
		return j.err
	}
	if j.file == nil {
		return errJournalClosed
	}
	if err := j.file.Sync(); err != nil {
		return j.fail(fmt.Errorf("fsync relay journal %s: %w", j.path, err))
	}
	if !j.dirSynced {
		if err := syncDir(filepath.Dir(j.path)); err != nil {
			return j.fail(fmt.Errorf("fsync relay cache directory: %w", err))
		}
		j.dirSynced = true
	}
	return nil
}

// close syncs and closes the file. Later calls return the first call's result.
// A journal that already failed still has its whole records synced.
func (j *journal) close() error {
	if j.file == nil {
		return j.closeErr
	}

	var err error
	if j.err == nil {
		err = j.sync()
		j.synced = err == nil
	} else if syncErr := j.file.Sync(); syncErr != nil {
		err = j.fail(fmt.Errorf("fsync failed relay journal %s: %w", j.path, syncErr))
	}
	if closeErr := j.file.Close(); closeErr != nil {
		// The close may be what reports a lost write.
		err = j.fail(errors.Join(err, fmt.Errorf("close relay journal %s: %w", j.path, closeErr)))
	}
	j.file = nil
	j.closeErr = err
	return err
}

// isStandaloneRecord reports whether msg, as the first record of a journal, is
// the whole of it: a reject or an alert outside a session is followed by
// nothing.
func isStandaloneRecord(msg *pb.ClientMessage) bool {
	switch msg.GetType().(type) {
	case *pb.ClientMessage_RejectMsg, *pb.ClientMessage_AlertMsg:
		return true
	}
	return false
}

// startJournal opens a new journal and writes its first record.
func startJournal(path string, first *pb.ClientMessage) (*journal, error) {
	j, err := openJournal(path, os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	// A second opening record in another session's journal would corrupt it.
	if j.size != 0 {
		return nil, errors.Join(fmt.Errorf("relay journal %s already holds a session", path), j.close())
	}
	if err := j.append(first); err != nil {
		j.discard()
		return nil, fmt.Errorf("could not journal %T: %w", first.GetType(), err)
	}
	return j, nil
}

// discard closes a journal whose session was never admitted, removing the file
// if it holds no record at all.
func (j *journal) discard() {
	if j.size == 0 {
		if err := os.Remove(j.path); err != nil {
			slog.Warn("Could not remove empty relay journal", "path", j.path, "error", err)
		}
	}
	if err := j.close(); err != nil {
		slog.Warn("Could not close discarded relay journal", "path", j.path, "error", err)
	}
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
