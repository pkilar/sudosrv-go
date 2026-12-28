// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/peer.go

package storage

import (
	"encoding/json"
	"fmt"

	"sudosrv/internal/sessions"
)

// peerKey is where a session's records say which client sent them. The server
// owns it: protocol validation refuses an info message of that name.
const peerKey = "server_peer"

// Option adds to a session what its messages cannot say.
type Option func(*options)

type options struct {
	peer *sessions.Peer
}

// WithPeer records p as the client on the other end of the connection. A new
// session stores it in log.json; a restart is checked against the one stored
// there and recorded in events.jsonl.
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

func (o options) stamp(record map[string]any) {
	if o.peer != nil {
		record[peerKey] = *o.peer
	}
}

// mayResume applies sessions.Peer.MayResume to the client that opened the
// session whose log.json is logMeta. A session stored before the client was
// recorded has no peerKey and is not held to one; a peerKey that cannot be read
// refuses the restart. A restart given no peer counts as one without a
// certificate.
func (o options) mayResume(logMeta map[string]any) error {
	stored, ok := logMeta[peerKey]
	if !ok {
		return nil
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("read %s in %s: %w", peerKey, fileLogJSON, err)
	}
	var opened *sessions.Peer
	if err := json.Unmarshal(data, &opened); err != nil {
		return fmt.Errorf("read %s in %s: %w", peerKey, fileLogJSON, err)
	}
	if opened == nil {
		return fmt.Errorf("read %s in %s: it is null", peerKey, fileLogJSON)
	}
	var p sessions.Peer
	if o.peer != nil {
		p = *o.peer
	}
	return p.MayResume(*opened)
}
