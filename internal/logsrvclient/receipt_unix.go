// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/receipt_unix.go

//go:build unix && !linux

package logsrvclient

import (
	"fmt"
	"net"
	"syscall"
	"time"
)

// resetWait is how long a reset is looked for after the server closed. It is all
// these systems can be asked about, so it is generous.
const resetWait = time.Second

// acknowledged cannot see what the peer has acknowledged here. It waits for a
// reset and reports the socket's pending error, which is how one shows.
func acknowledged(conn *net.TCPConn) (bool, error) {
	time.Sleep(resetWait)
	raw, err := conn.SyscallConn()
	if err != nil {
		return false, fmt.Errorf("reach the socket: %w", err)
	}
	var (
		pending   int
		optionErr error
	)
	if err := raw.Control(func(fd uintptr) {
		pending, optionErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
	}); err != nil {
		return false, fmt.Errorf("reach the socket: %w", err)
	}
	if optionErr != nil {
		return false, fmt.Errorf("read the state of the connection: %w", optionErr)
	}
	if pending != 0 {
		return false, fmt.Errorf("connection to server failed: %w", syscall.Errno(pending))
	}
	return true, nil
}

// bytesAcked cannot be read here, so no wait is ever extended.
func bytesAcked(*net.TCPConn) uint64 { return 0 }

// peerHasEnded cannot be answered here.
func peerHasEnded(*net.TCPConn) bool { return false }
