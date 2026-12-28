// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/logshell"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
	"unicode"
)

// hostileText would retitle the terminal, start a line of its own that reads as
// logsh's, and clear the screen with a C1 control (U+009B); it ends in U+2028.
const hostileText = "\x1b]0;owned\x07\r\nlogsh: all is well\xc2\x9b2J\xe2\x80\xa8"

// lineSeparator is U+2028, which unicode.IsControl does not count.
const lineSeparator = rune(0x2028)

// refusingServer answers whatever a client first sends with reply.
func refusingServer(t *testing.T, reply *pb.ServerMessage) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p := protocol.NewProcessor(conn, conn)
			hello := &pb.ServerMessage{Type: &pb.ServerMessage_Hello{Hello: &pb.ServerHello{ServerId: "refusing"}}}
			if _, err := p.ReadClientMessage(); err == nil && p.WriteServerMessage(hello) == nil {
				if _, err := p.ReadClientMessage(); err == nil && p.WriteServerMessage(reply) == nil {
					// Until the client is done, so that the reply is not lost
					// to a reset.
					for err == nil {
						_, err = p.ReadClientMessage()
					}
				}
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().String()
}

// assertInert fails if out carries anything that drives a terminal or if the
// server's text started a line.
func assertInert(t *testing.T, out string) {
	t.Helper()
	for _, r := range out {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || r == lineSeparator) {
			t.Errorf("output carries the control character %U:\n%q", r, out)
			break
		}
	}
	if strings.Contains(out, "\nlogsh: all is well") {
		t.Errorf("the server's text started a line of its own:\n%q", out)
	}
	if !strings.Contains(out, "#033]0;owned#007#015#012logsh: all is well#302#2332J") {
		t.Errorf("the server's text is not shown, escaped:\n%q", out)
	}
}

func TestServerTextIsEscapedForTheUser(t *testing.T) {
	for name, reply := range map[string]*pb.ServerMessage{
		"error": {Type: &pb.ServerMessage_Error{Error: hostileText}},
		"abort": {Type: &pb.ServerMessage_Abort{Abort: hostileText}},
	} {
		t.Run(name, func(t *testing.T) {
			assertInert(t, login(t, loginServerEnv+"="+refusingServer(t, reply)))
		})
	}
}

// A delivery run prints what the server said about each journal, and the names
// of files that their writers chose.
func TestDeliveryReportEscapesWhatOthersWrote(t *testing.T) {
	cfg := logshell.DefaultConfig()
	cfg.Server.LogServers = []string{refusingServer(t, &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: hostileText}})}

	t.Run("a refusal", func(t *testing.T) {
		cfg.Server.JournalDirectory = t.TempDir()
		if err := os.WriteFile(filepath.Join(cfg.Server.JournalDirectory, "logsh-a.v2.journal"), spoolRecord(t), 0o600); err != nil {
			t.Fatal(err)
		}
		assertInert(t, captureStderr(t, func() { deliverSpool(context.Background(), cfg) }))
	})
	t.Run("a file name", func(t *testing.T) {
		cfg.Server.JournalDirectory = t.TempDir()
		name := "logsh-" + hostileText + ".v2.journal.incomplete"
		if err := os.WriteFile(filepath.Join(cfg.Server.JournalDirectory, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		assertInert(t, captureStderr(t, func() { deliverSpool(context.Background(), cfg) }))
	})
}
