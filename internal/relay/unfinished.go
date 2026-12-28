// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/unfinished.go
package relay

import (
	"context"
	"errors"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
)

// The journal of an I/O session without an ExitMessage is set aside once it has
// been sent, and nothing sends it again. So the upstream has to show first that
// it has all of it. Writing the records shows nothing: closing the connection
// with the upstream's commit points unread resets it, and the reset discards
// what has not yet arrived.

// upstreamCommitInterval is how often an upstream sends a commit point while a
// session is running: ACK_FREQUENCY, logsrvd/logsrvd.h:44. sudo_logsrvd sends
// one that long after the first record it has not yet reported. A server of
// this project runs the same timer and sends what it had stored at the tick
// before, so a record is reported one to two intervals after it was stored.
// Older releases of it send one only as they store an I/O record that long
// after the previous commit point, which is what awaitCommitLull is for.
const upstreamCommitInterval = 10 * time.Second

// commitIntervalKey carries a replacement for upstreamCommitInterval in a
// context. Only tests set it, to match an upstream with a shorter one.
type commitIntervalKey struct{}

func commitInterval(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(commitIntervalKey{}).(time.Duration); ok {
		return d
	}
	return upstreamCommitInterval
}

// awaitCommitLull is called before the last I/O record of an unfinished session
// is sent. It reads commit points until none has arrived for more than the
// commit interval, so that the upstream answers that record with one that
// covers it. covered reports that one did already, which happens when the
// record adds no time to the session.
func awaitCommitLull(ctx context.Context, proc protocol.Processor, cfg *config.RelayConfig, target time.Duration) (covered bool, err error) {
	lull := clientConfig(cfg)
	interval := commitInterval(ctx)
	lull.ResponseTimeout = interval + interval/10
	err = logsrvclient.ReadCommitAtLeast(ctx, proc, lull, target)
	switch {
	case err == nil:
		return true, nil
	case ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded):
		return false, nil
	default:
		return false, err
	}
}

// confirmUnfinished waits, if awaitCommit is set, for a commit point covering
// target, then ends the connection and waits for the upstream to close it, as
// for a session that is never acknowledged. That covers the records that no
// commit point reports.
func confirmUnfinished(ctx context.Context, proc protocol.Processor, cfg *config.RelayConfig, awaitCommit bool, target time.Duration) error {
	if awaitCommit {
		patient := clientConfig(cfg)
		patient.ResponseTimeout = patient.OperationTimeout() + 2*commitInterval(ctx)
		if err := logsrvclient.ReadCommitAtLeast(ctx, proc, patient, target); err != nil {
			return err
		}
	}
	return logsrvclient.AwaitClose(ctx, proc, clientConfig(cfg))
}
