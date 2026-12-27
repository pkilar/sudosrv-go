// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/record.go
package relay

import (
	"context"
	"fmt"
	"log/slog"
	"sudosrv/internal/config"
	pb "sudosrv/pkg/sudosrv_proto"
	"uuid"
)

// ForwardRecord journals a RejectMessage, or an AlertMessage that belongs to no
// session, and starts delivering it. Either one is a whole exchange by itself:
// it is delivered, retried, retired and parked like an event-only session.
//
// A nil error means the record is durable. With require_upstream set and the
// upstream unreachable nothing is written and the error matches
// ErrUpstreamUnreachable. If the record was written but could not be made
// durable it is delivered all the same, and the error says that the sender must
// not be told it is stored.
//
// The returned Session is for waiting on the delivery. It takes no messages and
// needs no Close.
func ForwardRecord(ctx context.Context, id uuid.UUID, msg *pb.ClientMessage, cfg *config.RelayConfig) (*Session, error) {
	if !isStandaloneRecord(msg) {
		return nil, fmt.Errorf("relay record: %T is not a reject or an alert", msg.GetType())
	}
	s, err := openSession(ctx, id, msg, cfg, nil)
	if err != nil {
		return nil, err
	}
	s.phase.Store(&phaseWriting)

	err = s.seal()
	s.wg.Go(s.run)
	if err != nil {
		return nil, err
	}
	slog.Debug("Journalled record for the upstream", "log_id", s.logID, "file", s.cacheFileName)
	return s, nil
}
