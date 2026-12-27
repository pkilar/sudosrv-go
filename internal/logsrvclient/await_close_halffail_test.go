// SPDX-License-Identifier: Apache-2.0

package logsrvclient

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// unshutdownable is a connection whose half-close fails and whose peer has
// sent reply and then closed.
type unshutdownable struct {
	net.Conn
	reply *bytes.Reader
}

func (c unshutdownable) Read(p []byte) (int, error)      { return c.reply.Read(p) }
func (c unshutdownable) SetReadDeadline(time.Time) error { return nil }
func (c unshutdownable) CloseWrite() error               { return syscall.ENOTCONN }

// If the server was never told the session is over, its close says nothing
// about what it kept. A refusal it sent still counts.
func TestAwaitCloseWhenTheHalfCloseFails(t *testing.T) {
	await := func(reply []byte) error {
		conn := unshutdownable{reply: bytes.NewReader(reply)}
		return AwaitClose(t.Context(), &upstreamConn{conn: conn}, Config{})
	}

	if err := await(nil); !errors.Is(err, syscall.ENOTCONN) || errors.Is(err, ErrUpstreamRejected) {
		t.Errorf("clean close after a failed half-close = %v, want the half-close error", err)
	}

	refusal, err := proto.Marshal(&pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "disk full"}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	framed := append(binary.BigEndian.AppendUint32(nil, uint32(len(refusal))), refusal...)
	if err := await(framed); !errors.Is(err, ErrUpstreamRejected) {
		t.Errorf("refusal after a failed half-close = %v, want ErrUpstreamRejected", err)
	}
}
