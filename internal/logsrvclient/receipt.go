// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/receipt.go
package logsrvclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// errUnacknowledged means the peer's TCP stack has not confirmed everything sent.
var errUnacknowledged = errors.New("server has not acknowledged everything sent to it")

// maxReceiptPoll is the longest pause between two looks at the socket.
const maxReceiptPoll = 50 * time.Millisecond

// awaitReceipt waits, until deadline, for the peer to acknowledge everything
// written to conn, our FIN included. conn must have been shut down for writing.
// A reset, or any other error on the socket, means it was not all received.
func awaitReceipt(ctx context.Context, conn *net.TCPConn, deadline time.Time) error {
	if conn == nil {
		return fmt.Errorf("%w: there is no TCP connection to ask", errUnacknowledged)
	}
	for pause := time.Millisecond; ; pause = min(2*pause, maxReceiptPoll) {
		done, err := acknowledged(conn)
		if done || err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return errUnacknowledged
		}
		if err := Sleep(ctx, pause); err != nil {
			return err
		}
	}
}
