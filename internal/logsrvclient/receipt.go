// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/receipt.go
package logsrvclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// errUnacknowledged means the peer's TCP stack has not confirmed everything sent.
var errUnacknowledged = errors.New("server has not acknowledged everything sent to it")

// maxReceiptPoll is the longest pause between two looks at the socket.
const maxReceiptPoll = 50 * time.Millisecond

// recordAllowance is added to the wait for a server to close for each message
// written to it. A server stores every record durably before it reads the next,
// so what it needs grows with the journal. 100ms is generous for one synced
// write on a loaded disk, while a journal of a thousand records still gives up
// on a dead server within minutes.
const recordAllowance = 100 * time.Millisecond

// closeWaitCeiling is the longest a server is given to take what it was sent
// and close, however many records that was and whether or not it goes on
// acknowledging data. Without it a server that never closes holds the caller's
// delivery slot for recordAllowance a record, about 17 minutes for 10,000. An
// honest server has stored an I/O session's transcript by the time it commits
// it, which leaves only the ExitMessage. A session with no commit point, such as
// an event-only one of 10,000 sub-commands, still gets 30ms a record, ample for
// a synced write. A response_timeout set above this is honoured instead.
const closeWaitCeiling = 5 * time.Minute

// closeCeilingKey carries a replacement for closeWaitCeiling in a context, for
// the wait for a commit point as well. Only tests set it.
type closeCeilingKey struct{}

func closeCeiling(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(closeCeilingKey{}).(time.Duration); ok {
		return d
	}
	return closeWaitCeiling
}

// patience is how long a server is given to take what it was sent: a budget
// that grows with the number of records, renewed while the server is seen to
// acknowledge more data, and never past limit.
type patience struct {
	conn     *net.TCPConn
	renewal  time.Duration
	deadline time.Time
	limit    time.Time
	acked    uint64
}

func newPatience(conn *net.TCPConn, timeout time.Duration, records int64, ceiling time.Duration) *patience {
	now := time.Now()
	limit := now.Add(max(ceiling, timeout))
	p := &patience{
		conn:     conn,
		renewal:  timeout,
		deadline: limit,
		limit:    limit,
		acked:    bytesAcked(conn),
	}
	if budget := now.Add(timeout + time.Duration(records)*recordAllowance); budget.Before(limit) {
		p.deadline = budget
	}
	return p
}

// renew moves the deadline on if the server has acknowledged more since the last
// call, and returns it.
func (p *patience) renew() time.Time {
	if acked := bytesAcked(p.conn); acked > p.acked {
		p.acked = acked
		if renewed := time.Now().Add(p.renewal); renewed.After(p.deadline) {
			p.deadline = renewed
			if renewed.After(p.limit) {
				p.deadline = p.limit
			}
		}
	}
	return p.deadline
}

// watch keeps the read deadline of conn at p's, and ends it when ctx does. The
// returned function stops that and waits; it may be called more than once. Until
// it has been, p is the watcher's.
func (p *patience) watch(ctx context.Context, conn net.Conn) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(max(min(p.renewal/4, time.Second), time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = conn.SetReadDeadline(time.Now()) // fails only on a closed connection
				return
			case <-tick.C:
				_ = conn.SetReadDeadline(p.renew()) // likewise
			}
		}
	})
	return sync.OnceFunc(func() {
		close(done)
		wg.Wait()
	})
}

// awaitReceipt waits, as long as wait allows, for the peer to acknowledge
// everything written to the connection, our FIN included. The connection must
// have been shut down for writing. A reset, or any other error on the socket,
// means it was not all received.
func awaitReceipt(ctx context.Context, wait *patience) error {
	conn := wait.conn
	if conn == nil {
		return fmt.Errorf("%w: there is no TCP connection to ask", errUnacknowledged)
	}
	for pause := time.Millisecond; ; pause = min(2*pause, maxReceiptPoll) {
		done, err := acknowledged(conn)
		if done || err != nil {
			return err
		}
		if time.Now().After(wait.renew()) {
			return errUnacknowledged
		}
		if err := Sleep(ctx, pause); err != nil {
			return err
		}
	}
}
