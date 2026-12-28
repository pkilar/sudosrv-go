// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/record.go
package relay

import (
	"context"
	"fmt"
	"log/slog"
	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"uuid"
)

// ForwardRecord journals a RejectMessage, or an AlertMessage that belongs to no
// session, and starts delivering it. Either one is a whole exchange by itself:
// it is delivered, retried, retired and parked like an event-only session.
//
// A nil error means the record is durable. With require_upstream set and the
// upstream unreachable the record is journalled and delivered all the same, and
// the error matches ErrUpstreamUnreachable: it reports something that already
// happened, so refusing the sender must not keep it from the upstream. If the
// record was written but could not be made durable it is delivered too, and the
// error says that the sender must not be told it is stored.
//
// The returned Session is for waiting on the delivery and naming the record. It
// takes no messages and needs no Close. It is returned whenever the record was
// written, with an error or without, delivery being under way then too.
func ForwardRecord(ctx context.Context, id uuid.UUID, msg *pb.ClientMessage, cfg *config.RelayConfig) (*Session, error) {
	if !isStandaloneRecord(msg) {
		return nil, fmt.Errorf("relay record: %T is not a reject or an alert", msg.GetType())
	}
	if err := protocol.ValidateClientMessage(msg, protocol.NoSession); err != nil {
		return nil, err
	}
	s, err := createSession(ctx, id, msg, cfg, nil)
	if err != nil {
		return nil, err
	}
	s.phase.Store(&phaseWriting)

	err = s.seal()
	go s.run()
	if err != nil {
		return s, err
	}
	// Probed only once the record is durable: the probe can take as long as
	// connect_timeout.
	if cfg.RequireUpstream {
		if err := probeUpstream(ctx, cfg); err != nil {
			slog.Warn("require_upstream is set and the upstream is unreachable; record journalled for delivery",
				"log_id", s.logID, "file", s.cacheFileName, "upstream", cfg.UpstreamHost, "error", err)
			return s, err
		}
	}
	slog.Debug("Journalled record for the upstream", "log_id", s.logID, "file", s.cacheFileName)
	return s, nil
}
