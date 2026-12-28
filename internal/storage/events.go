// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/events.go

//go:build unix

package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// fileEvents is the session's event sidecar: one compact JSON object per line
// for every alert, sub-command decision and restart.
//
// These are kept out of log.json because sudo's parser accepts only scalars and
// arrays of scalars there: one array of objects makes sudoreplay refuse to
// replay the session and leave it out of its listing. The file is append-only,
// so recording an event costs the size of that event and nothing is held in
// memory for it.
const fileEvents = "events.jsonl"

// Values of the "type" field of a sidecar record.
const (
	eventAlert            = "alert"
	eventSubCommandAccept = "sub_command_accept"
	eventSubCommandReject = "sub_command_reject"
	eventRestart          = "restart"
)

var errNotRegularFile = errors.New("not a regular file")

// sidecarFile is what eventSidecar needs of its open file.
type sidecarFile interface {
	io.WriteCloser
	Sync() error
	Truncate(size int64) error
}

// eventSidecar appends records to a session's event sidecar. The file is opened
// on the first record, so a session without events has none. Each record is on
// disk before append returns, as is the file's directory entry: an event is
// acknowledged or refused by itself, with no later commit point or atomic
// rewrite to make it durable. The caller holds the session's writer claim, which
// makes this the file's only writer.
type eventSidecar struct {
	root *os.Root
	perm os.FileMode

	mu     sync.Mutex
	file   sidecarFile // nil until the first record and after a failed write
	size   int64       // length of file up to the last complete record
	torn   bool        // the file ends part way through a line
	closed bool

	// entrySynced is set once the session directory has been synced. It is not
	// taken from having created the file: an earlier run, or an earlier attempt,
	// may have created it and failed before the sync.
	entrySynced bool

	// Seams for tests; nil otherwise.
	syncDir    func(*os.Root) error // replaces syncRootDir
	beforeOpen func()               // runs between examining and opening the file
}

// append writes record as one line with a single Write. The "type" and
// "received_at" fields are set here, over anything the client sent under those
// names. An error means the record is not stored.
func (e *eventSidecar) append(kind string, record map[string]any) error {
	record["type"] = kind
	record["received_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(eventlog.EscapeInvalidUTF8Map(record))
	if err != nil {
		return fmt.Errorf("failed to encode %s event: %w", kind, err)
	}
	line = append(line, '\n')

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return fmt.Errorf("failed to record %s event: %w", kind, os.ErrClosed)
	}
	if e.file == nil {
		if err := e.open(); err != nil {
			return fmt.Errorf("failed to open %s: %w", fileEvents, err)
		}
	}
	if !e.entrySynced {
		if err := e.syncEntry(); err != nil {
			return fmt.Errorf("failed to record %s event: sync session directory: %w", kind, err)
		}
		e.entrySynced = true
	}
	// A crash or a failed rollback can leave a partial line behind. It stays,
	// and the new record starts on a line of its own.
	if e.torn {
		line = append([]byte{'\n'}, line...)
	}
	step := "write"
	_, err = e.file.Write(line)
	if err == nil {
		step, err = "sync", e.file.Sync()
	}
	if err != nil {
		// The record is not acknowledged, so take back whatever part of it
		// reached the file. The next record reopens and re-examines the file.
		err = errors.Join(err, e.file.Truncate(e.size), e.file.Close())
		e.file = nil
		return fmt.Errorf("failed to %s %s event in %s: %w", step, kind, fileEvents, err)
	}
	e.size += int64(len(line))
	e.torn = false
	return nil
}

// syncEntry makes the sidecar's name in the session directory durable.
func (e *eventSidecar) syncEntry() error {
	if e.syncDir != nil {
		return e.syncDir(e.root)
	}
	return syncRootDir(e.root)
}

// syncRootDir syncs the directory root has open, and with it the names in it.
func syncRootDir(root *os.Root) (retErr error) {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()
	return dir.Sync()
}

// open opens the sidecar for appending, creating it if it is not there.
//
// os.Root follows a symlink that stays inside the session directory, even with
// O_NOFOLLOW, so one planted under this name could divert events into another
// session file. A new file is therefore created with O_EXCL, and an existing
// one must be a regular file that is still the one the open returned.
func (e *eventSidecar) open() (retErr error) {
	const flag = os.O_WRONLY | os.O_APPEND

	before, err := e.root.Lstat(fileEvents)
	if e.beforeOpen != nil {
		e.beforeOpen()
	}
	if errors.Is(err, fs.ErrNotExist) {
		f, err := e.root.OpenFile(fileEvents, flag|os.O_CREATE|os.O_EXCL, e.perm)
		if err != nil {
			return err
		}
		e.file, e.size, e.torn = f, 0, false
		return nil
	}
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return errNotRegularFile
	}

	f, err := e.root.OpenFile(fileEvents, flag, e.perm)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, f.Close())
		}
	}()
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) {
		return errors.New("file was replaced while it was being opened")
	}
	torn, err := e.endsMidLine(after.Size())
	if err != nil {
		return err
	}
	e.file, e.size, e.torn = f, after.Size(), torn
	return nil
}

// endsMidLine reports whether the sidecar's last byte is not a newline.
func (e *eventSidecar) endsMidLine(size int64) (_ bool, retErr error) {
	if size == 0 {
		return false, nil
	}
	r, err := e.root.Open(fileEvents)
	if err != nil {
		return false, err
	}
	defer func() { retErr = errors.Join(retErr, r.Close()) }()

	last := make([]byte, 1)
	if _, err := r.ReadAt(last, size-1); err != nil {
		return false, err
	}
	return !bytes.Equal(last, []byte{'\n'}), nil
}

// close closes the file. No record can be appended afterwards.
func (e *eventSidecar) close() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.closed = true
	if e.file == nil {
		return nil
	}
	err := e.file.Close()
	e.file = nil
	return err
}

// removeStaleEvents deletes the sidecar an earlier session left in a re-used
// directory. A new session overwrites every file of the one it replaces; an
// append-only file would otherwise mix the two sessions' events.
func removeStaleEvents(root *os.Root) error {
	if err := root.Remove(fileEvents); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to remove the previous session's %s: %w", fileEvents, err)
	}
	return nil
}

// alertRecord is the sidecar record of an AlertMessage.
func alertRecord(alertMsg *pb.AlertMessage) map[string]any {
	record := map[string]any{"reason": alertMsg.GetReason()}
	if t := alertMsg.GetAlertTime(); t != nil {
		record["alert_time"] = formatEventTime(t)
	}
	if info := protocol.InfoMsgsToMap(alertMsg.GetInfoMsgs()); len(info) > 0 {
		record["info"] = info
	}
	return record
}

// subCommandAcceptRecord is the sidecar record of a sub-command's
// AcceptMessage.
func subCommandAcceptRecord(acceptMsg *pb.AcceptMessage) map[string]any {
	record := map[string]any{"event_type": "accept"}
	if t := acceptMsg.GetSubmitTime(); t != nil {
		record["submit_time"] = formatEventTime(t)
	}
	mergePreservingExisting(record, protocol.InfoMsgsToMap(acceptMsg.GetInfoMsgs()))
	return record
}

// subCommandRejectRecord is the sidecar record of a sub-command's
// RejectMessage.
func subCommandRejectRecord(rejectMsg *pb.RejectMessage) map[string]any {
	record := map[string]any{"event_type": "reject", "reason": rejectMsg.GetReason()}
	if t := rejectMsg.GetSubmitTime(); t != nil {
		record["submit_time"] = formatEventTime(t)
	}
	mergePreservingExisting(record, protocol.InfoMsgsToMap(rejectMsg.GetInfoMsgs()))
	return record
}

func formatEventTime(t *pb.TimeSpec) string {
	return time.Unix(t.GetTvSec(), int64(t.GetTvNsec())).UTC().Format(time.RFC3339Nano)
}
