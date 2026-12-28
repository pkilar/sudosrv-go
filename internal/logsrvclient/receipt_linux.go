// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/receipt_linux.go
package logsrvclient

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// socketDo runs fn on conn's descriptor.
func socketDo(conn *net.TCPConn, fn func(fd int) error) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("reach the socket: %w", err)
	}
	var fnErr error
	if err := raw.Control(func(fd uintptr) { fnErr = fn(int(fd)) }); err != nil {
		return fmt.Errorf("reach the socket: %w", err)
	}
	if fnErr != nil {
		return fmt.Errorf("read the state of the connection: %w", fnErr)
	}
	return nil
}

// tcpInfo reads TCP_INFO, leaving any pending error where it is.
func tcpInfo(conn *net.TCPConn) (info *unix.TCPInfo, err error) {
	err = socketDo(conn, func(fd int) error {
		info, err = unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		return err
	})
	return info, err
}

// tcpState reads TCP_INFO and then takes the pending error of conn. The order
// matters: a reset empties the send queue, so one that arrives in between must
// still be seen as an error.
func tcpState(conn *net.TCPConn) (*unix.TCPInfo, error) {
	info, err := tcpInfo(conn)
	if err != nil {
		return nil, err
	}
	var pending int
	if err := socketDo(conn, func(fd int) (err error) {
		pending, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		return err
	}); err != nil {
		return nil, err
	}
	if pending != 0 {
		return nil, fmt.Errorf("connection to server failed: %w", syscall.Errno(pending))
	}
	return info, nil
}

// bytesAcked is how much of what was written the peer has acknowledged, or zero
// if that cannot be read.
func bytesAcked(conn *net.TCPConn) uint64 {
	if conn == nil {
		return 0
	}
	info, err := tcpInfo(conn)
	if err != nil {
		return 0
	}
	return info.Bytes_acked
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
	info, err := tcpInfo(conn)
	return err == nil && info.State == unix.BPF_TCP_CLOSE_WAIT
}
