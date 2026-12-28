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
type journal struct {
	file      journalFile // nil once closed
	path      string
	size      int64 // length of the file up to the end of its last whole record
	dirSynced bool  // the directory entry has been made durable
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

// append writes one record. It does not make it durable; see sync.
func (j *journal) append(msg *pb.ClientMessage) error {
	if j.err != nil {
		return j.err
	}
	if j.file == nil {
		return errJournalClosed
	}

	var frame bytes.Buffer
	if err := writeProtoMessage(&frame, msg); err != nil {
		j.err = fmt.Errorf("frame relay journal record: %w", err)
		return j.err
	}

	n, err := j.file.Write(frame.Bytes())
	if err == nil && n < frame.Len() {
		err = io.ErrShortWrite
	}
	if err != nil {
		j.err = fmt.Errorf("append to relay journal %s: %w", j.path, err)
		// Cut a partial record off again, so the file still ends on a record
		// boundary. The error stays latched whether or not this works.
		if truncErr := j.file.Truncate(j.size); truncErr != nil {
			j.err = errors.Join(j.err, fmt.Errorf("truncate partial record: %w", truncErr))
		}
		return j.err
	}
	j.size += int64(n)
	return nil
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
		j.err = fmt.Errorf("fsync relay journal %s: %w", j.path, err)
		return j.err
	}
	if !j.dirSynced {
		if err := syncDir(filepath.Dir(j.path)); err != nil {
			j.err = fmt.Errorf("fsync relay cache directory: %w", err)
			return j.err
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
	} else if syncErr := j.file.Sync(); syncErr != nil {
		err = fmt.Errorf("fsync failed relay journal %s: %w", j.path, syncErr)
	}
	if closeErr := j.file.Close(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("close relay journal %s: %w", j.path, closeErr))
	}
	j.file = nil
	j.closeErr = err
	return err
}

// startJournal opens a new session's journal and writes its AcceptMessage.
func startJournal(path string, acceptMsg *pb.AcceptMessage) (*journal, error) {
	j, err := openJournal(path, os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	// A second AcceptMessage in another session's journal would corrupt it.
	if j.size != 0 {
		return nil, errors.Join(fmt.Errorf("relay journal %s already holds a session", path), j.close())
	}
	if err := j.append(&pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: acceptMsg}}); err != nil {
		j.discard()
		return nil, fmt.Errorf("could not journal accept message: %w", err)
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
