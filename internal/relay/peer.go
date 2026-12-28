// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/peer.go

package relay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sudosrv/internal/sessions"
)

// The client behind a journal is kept in a file of its own beside it, so that
// what is sent upstream does not change. It is JSON lines: one for the client
// that opened the session and one for each that resumed it. Its name matches
// neither of orphan recovery's globs. It stays beside a parked journal and is
// removed with a delivered one, which nothing can resume.
const peerSuffix = ".peer.jsonl"

const (
	peerOpened  = "open"
	peerResumed = "restart"
)

type peerRecord struct {
	Event string        `json:"event"`
	Time  string        `json:"time"`
	Peer  sessions.Peer `json:"server_peer"`
}

// Option adds to a session what its messages cannot say.
type Option func(*options)

type options struct {
	peer *sessions.Peer
}

// WithPeer records p as the client on the other end of the connection. A new
// session stores it beside its journal; a restart is checked against the one
// stored there and recorded after it.
func WithPeer(p sessions.Peer) Option {
	return func(o *options) { o.peer = &p }
}

func applyOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

func peerPath(journalPath string) string {
	return strings.TrimSuffix(journalKey(journalPath), ".log") + peerSuffix
}

// mayResume applies sessions.Peer.MayResume to the client that opened the
// journal at journalPath. A journal written before the client was recorded is
// not held to one; a record that cannot be read refuses the restart. A restart
// given no peer counts as one without a certificate.
func (o options) mayResume(journalPath string) error {
	f, err := os.Open(peerPath(journalPath))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the client of this session: %w", err)
	}
	defer func() { _ = f.Close() }() // opened only to read
	line, err := bufio.NewReader(f).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read the client of this session from %s: %w", f.Name(), err)
	}
	var first peerRecord
	if err := json.Unmarshal(line, &first); err != nil {
		return fmt.Errorf("read the client of this session from %s: %w", f.Name(), err)
	}
	switch first.Event {
	case peerOpened:
	case peerResumed:
		return nil // the journal is older than these records
	default:
		return fmt.Errorf("read the client of this session from %s: unknown event %q", f.Name(), first.Event)
	}
	var p sessions.Peer
	if o.peer != nil {
		p = *o.peer
	}
	return p.MayResume(first.Peer)
}

// recordPeer durably adds the connection's client to the journal's record. It
// does nothing without a peer. The first line is put in place whole, so that a
// crash cannot leave part of the one that later restarts are checked against.
func (o options) recordPeer(journalPath, event string) (retErr error) {
	if o.peer == nil {
		return nil
	}
	line, err := json.Marshal(peerRecord{Event: event, Time: time.Now().UTC().Format(time.RFC3339Nano), Peer: *o.peer})
	if err != nil {
		return fmt.Errorf("encode the client of the session: %w", err)
	}
	line = append(line, '\n')

	path := peerPath(journalPath)
	held, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return createPeerFile(path, line)
	case err != nil:
		return fmt.Errorf("record the client of the session: %w", err)
	}
	// A line torn by a crash is closed off rather than run into.
	if !bytes.HasSuffix(held, []byte{'\n'}) {
		line = append([]byte{'\n'}, line...)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("record the client of the session: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("record the client of the session in %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("record the client of the session in %s: %w", path, err)
	}
	return nil
}

func createPeerFile(path string, content []byte) (retErr error) {
	// CreateTemp makes the file 0600, as a journal is.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("record the client of the session: %w", err)
	}
	renamed := false
	defer func() {
		if !renamed {
			retErr = errors.Join(retErr, os.Remove(tmp.Name()))
		}
	}()
	_, err = io.Copy(tmp, bytes.NewReader(content))
	if err == nil {
		err = tmp.Sync()
	}
	if err := errors.Join(err, tmp.Close()); err != nil {
		return fmt.Errorf("record the client of the session: %w", err)
	}
	if err := renameNoReplace(tmp.Name(), path); err != nil {
		return fmt.Errorf("record the client of the session: %w", err)
	}
	renamed = true
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("record the client of the session: sync cache directory: %w", err)
	}
	return nil
}

// removePeer drops the record of a journal that has been delivered.
func removePeer(journalPath string) {
	if err := os.Remove(peerPath(journalPath)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("Could not remove the client record of a delivered journal", "path", peerPath(journalPath), "error", err)
	}
}
