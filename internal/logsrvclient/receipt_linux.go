// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/receipt_linux.go
package logsrvclient

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// tcpState reads TCP_INFO and then the pending error of conn. The order matters:
// a reset empties the send queue, so one that arrives in between must still be
// seen as an error.
func tcpState(conn *net.TCPConn) (*unix.TCPInfo, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("reach the socket: %w", err)
	}
	var (
		info               *unix.TCPInfo
		pending            int
		infoErr, optionErr error
	)
	if err := raw.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		pending, optionErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
	}); err != nil {
		return nil, fmt.Errorf("reach the socket: %w", err)
	}
	if err := errors.Join(infoErr, optionErr); err != nil {
		return nil, fmt.Errorf("read the state of the connection: %w", err)
	}
	if pending != 0 {
		return nil, fmt.Errorf("connection to server failed: %w", syscall.Errno(pending))
	}
	return info, nil
}

// acknowledged reports whether the peer has acknowledged everything written to
// conn and the FIN after it.
func acknowledged(conn *net.TCPConn) (bool, error) {
	info, err := tcpState(conn)
	if err != nil {
		return false, err
	}
	switch info.State {
	// The states a socket reaches once its FIN is acknowledged. TIME_WAIT is
	// reported as CLOSE on a socket that is still open.
	case unix.BPF_TCP_FIN_WAIT2, unix.BPF_TCP_TIME_WAIT, unix.BPF_TCP_CLOSE:
		return info.Unacked == 0 && info.Notsent_bytes == 0, nil
	}
	return false, nil
}

// peerHasEnded reports whether the peer's FIN has arrived on a connection that
// has not sent its own. A socket whose state cannot be read is left to the
// write and read that follow.
func peerHasEnded(conn *net.TCPConn) bool {
	info, err := tcpState(conn)
	return err == nil && info.State == unix.BPF_TCP_CLOSE_WAIT
}
