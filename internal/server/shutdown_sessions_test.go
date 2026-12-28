// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/metrics"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// shutdownBudget is the limit the shutdown is given, and shutdownPrompt what it
// may take: a handler that is not woken runs into the limit.
const (
	shutdownBudget = 30 * time.Second
	shutdownPrompt = 10 * time.Second
)

const midStreamBuffers = 20

func ttyOut(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvNsec: 1000}, Data: []byte(data),
	}}}
}

func (c testClient) post(t *testing.T, msgs ...*pb.ClientMessage) {
	t.Helper()
	for _, msg := range msgs {
		if err := c.proc.WriteClientMessage(msg); err != nil {
			t.Fatalf("WriteClientMessage(%T): %v", msg.Type, err)
		}
	}
}

// waitForMessages waits until the sessions in the registry have, between them,
// taken at least want messages.
func waitForMessages(t *testing.T, srv *Server, sessions int, want int64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var got int64
		all := srv.registry.Snapshot()
		for _, info := range all {
			if info.Provider != nil {
				got += info.Provider.LiveStats().MessagesReceived
			}
		}
		if len(all) == sessions && got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("registry holds %d sessions with %d messages, want %d with %d", len(all), got, sessions, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func filesNamed(t *testing.T, dir string, match func(string) bool) (paths []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && match(d.Name()) {
			paths = append(paths, path)
		}
		return err
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
	return paths
}

// recordedOutput returns a session's ttyout, which for a compressed one must be
// a complete gzip stream.
func recordedOutput(t *testing.T, path string, compressed bool) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !compressed {
		return string(data)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip header of %s: %v", path, err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gzip stream of %s is incomplete: %v", path, err)
	}
	return string(plain)
}

// journalledOutput returns the terminal output a relay journal holds. Every
// frame in it must be whole.
func journalledOutput(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	frames := protocol.NewProcessor(bytes.NewReader(data), io.Discard)
	var out strings.Builder
	for {
		msg, err := frames.ReadClientMessage()
		if errors.Is(err, io.EOF) {
			return out.String()
		}
		if err != nil {
			t.Fatalf("journal %s: %v", path, err)
		}
		out.Write(msg.GetTtyoutBuf().GetData())
	}
}

// A shutdown wakes every handler, whatever it is waiting for, and each closes
// its session before the server is done.
func TestShutdownClosesEverySession(t *testing.T) {
	for name, tc := range map[string]struct {
		mode     string
		compress bool
	}{
		"local":            {mode: "local"},
		"local compressed": {mode: "local", compress: true},
		"relay":            {mode: "relay"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureAllLogs(t)
			certPath, keyPath := generateSelfSignedCert(t)
			dir := t.TempDir()
			srv := newTestServer(t, &config.Config{
				Server: config.ServerConfig{
					Mode: tc.mode, ServerID: "test",
					ListenAddress: "127.0.0.1:0", ListenAddressTLS: "127.0.0.1:0",
					TLSCertFile: certPath, TLSKeyFile: keyPath,
					ServerTimeout: time.Minute,
				},
				LocalStorage: config.LocalStorageConfig{LogDirectory: dir, IologMode: 0o600, Compress: tc.compress},
				// Port 1 on loopback refuses the connection.
				Relay: config.RelayConfig{UpstreamHost: "127.0.0.1:1", ConnectTimeout: time.Second, RelayCacheDirectory: dir},
			})
			if err := srv.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			t.Cleanup(func() { shutdown(srv) })
			var plain, secure string
			for _, l := range srv.listeners {
				if l.isTLS {
					secure = l.ln.Addr().String()
				} else {
					plain = l.ln.Addr().String()
				}
			}
			roots := &tls.Config{RootCAs: serverRoots(t, certPath), ServerName: "localhost"}
			connsBefore := metrics.Global.GetActiveConnections()
			sessionsBefore := metrics.Global.GetActiveSessions()
			failedBefore := metrics.Global.GetFailedConnections()
			errorsBefore := metrics.Global.GetMessageErrors()

			// Connections with no session: silent, silent on the TLS port
			// (so still in the handshake), and after the hello exchange.
			dialTestClient(t, plain)
			dialTestClient(t, secure)
			dialTestClient(t, plain).exchange(t, helloMessage())
			dialSecure(t, secure, roots).exchange(t, helloMessage())
			// Half of a length prefix, so the handler is inside a message.
			if _, err := dialTestClient(t, plain).conn.Write([]byte{0, 0}); err != nil {
				t.Fatalf("Write: %v", err)
			}

			// Sessions mid-stream, the last from a peer that never reads.
			want := ""
			for i := range midStreamBuffers {
				want += strings.Repeat(string(rune('a'+i%26)), 100)
			}
			stream := []*pb.ClientMessage{}
			for i := range midStreamBuffers {
				stream = append(stream, ttyOut(want[i*100:(i+1)*100]))
			}
			for _, client := range []testClient{dialTestClient(t, plain), dialSecure(t, secure, roots)} {
				client.exchange(t, helloMessage())
				if reply := client.exchange(t, ioAccept("/bin/sh")); reply.GetLogId() == "" {
					t.Fatalf("reply to AcceptMessage = %v, want a log_id", reply)
				}
				client.post(t, stream...)
			}
			silent := dialTestClient(t, plain)
			silent.post(t, helloMessage(), ioAccept("/bin/sh"))
			silent.post(t, stream...)

			const sessions = 3
			// A session counts its accept along with the buffers.
			waitForMessages(t, srv, sessions, sessions*(midStreamBuffers+1))
			// Every connection has been accepted once it is counted.
			for deadline := time.Now().Add(20 * time.Second); metrics.Global.GetActiveConnections() < connsBefore+8; {
				if time.Now().After(deadline) {
					t.Fatalf("active connections = %d, want %d", metrics.Global.GetActiveConnections(), connsBefore+8)
				}
				time.Sleep(5 * time.Millisecond)
			}

			start := time.Now()
			srv.gracefulShutdown(shutdownBudget)
			if took := time.Since(start); took > shutdownPrompt {
				t.Errorf("shutdown took %v, want under %v", took, shutdownPrompt)
			}

			if n := srv.registry.Len(); n != 0 {
				t.Errorf("registry holds %d sessions after shutdown", n)
			}
			if got := metrics.Global.GetActiveConnections(); got != connsBefore {
				t.Errorf("active connections = %d, want %d", got, connsBefore)
			}
			if got := metrics.Global.GetActiveSessions(); got != sessionsBefore {
				t.Errorf("active sessions = %d, want %d", got, sessionsBefore)
			}
			if got := metrics.Global.GetFailedConnections(); got != failedBefore {
				t.Errorf("shutdown counted %d failed connections", got-failedBefore)
			}
			if got := metrics.Global.GetMessageErrors(); got != errorsBefore {
				t.Errorf("shutdown counted %d message errors", got-errorsBefore)
			}
			for line := range strings.SplitSeq(logs.String(), "\n") {
				if strings.Contains(line, "level=ERROR") || strings.Contains(line, "TLS handshake failed") {
					t.Errorf("shutdown logged a failure: %s", line)
				}
			}

			var recorded []string
			if tc.mode == "relay" {
				for _, path := range filesNamed(t, dir, func(n string) bool { return strings.HasSuffix(n, ".log") }) {
					recorded = append(recorded, journalledOutput(t, path))
				}
			} else {
				for _, path := range filesNamed(t, dir, func(n string) bool { return n == "ttyout" }) {
					recorded = append(recorded, recordedOutput(t, path, tc.compress))
				}
			}
			if len(recorded) != sessions {
				t.Fatalf("found %d recordings, want %d", len(recorded), sessions)
			}
			for _, got := range recorded {
				if got != want {
					t.Errorf("recorded output has %d bytes, want the %d sent", len(got), len(want))
				}
			}
		})
	}
}
