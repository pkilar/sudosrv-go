// SPDX-License-Identifier: Apache-2.0
package relay_test

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/connection"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"
)

// endListener puts beneath TLS what the server puts there: a record of whether
// the peer's stream has ended, without which the handler cannot tell that a
// client ended its TLS session, and severs an unfinished exchange.
type endListener struct{ net.Listener }

func (l endListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &endConn{Conn: conn}, nil
}

type endConn struct {
	net.Conn
	ended atomic.Bool
}

func (c *endConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.ended.Store(true)
	}
	return n, err
}

func (c *endConn) StreamEnded() bool { return c.ended.Load() }

// localUpstream runs this project's own server in local mode. served receives
// once for each connection the server has finished with.
func localUpstream(t *testing.T, compress bool, serverTLS *tls.Config) (addr, logDir string, served <-chan struct{}) {
	t.Helper()
	logDir = t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "upstream.yaml")
	yaml := "server:\n  mode: local\n  listen_address: 127.0.0.1:0\nlocal_storage:\n  log_directory: " + logDir +
		"\n  password_filter: false\n  compress: " + strconv.FormatBool(compress) + "\neventlog:\n  log_type: none\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write upstream config: %v", err)
	}
	cfg, err := config.LoadConfigRequired(cfgPath)
	if err != nil {
		t.Fatalf("load upstream config: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if serverTLS != nil {
		ln = tls.NewListener(endListener{ln}, serverTLS)
	}
	done := make(chan struct{}, 8)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				connection.NewHandler(conn, cfg).Handle()
				done <- struct{}{}
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), logDir, done
}

// storedTtyout returns the ttyout recording under root, decompressed.
func storedTtyout(t *testing.T, root string, compressed bool) []byte {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "ttyout" {
			paths = append(paths, path)
		}
		return err
	})
	if err != nil || len(paths) != 1 {
		t.Fatalf("ttyout recordings = %v, %v, want one", paths, err)
	}
	f, err := os.Open(paths[0])
	if err != nil {
		t.Fatalf("open recording: %v", err)
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if compressed {
		if r, err = gzip.NewReader(f); err != nil {
			t.Fatalf("open compressed recording: %v", err)
		}
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read recording: %v", err)
	}
	return data
}

// A journal without an ExitMessage is never sent again once it is set aside, so
// the upstream must hold all of it by then. The upstream here keeps the real
// commit interval.
func TestUnfinishedSessionIsStoredWholeBeforeItsJournalIsSetAside(t *testing.T) {
	// Any certificate will do: the relay does not verify this one.
	web := httptest.NewTLSServer(nil)
	cert := &tls.Config{Certificates: web.TLS.Certificates, MinVersion: tls.VersionTLS12}
	web.Close()
	for name, c := range map[string]struct {
		compress, useTLS bool
		records          int
	}{
		"plain":                           {records: 100},
		"compressed":                      {compress: true, records: 5},
		"compressed, many records":        {compress: true, records: 100},
		"compressed, TLS":                 {compress: true, useTLS: true, records: 100},
		"a single record, no wait needed": {compress: true, records: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var serverTLS *tls.Config
			if c.useTLS {
				serverTLS = cert
			}
			addr, logDir, served := localUpstream(t, c.compress, serverTLS)

			var want bytes.Buffer
			var journal bytes.Buffer
			msgs := []*pb.ClientMessage{{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
				SubmitTime: &pb.TimeSpec{TvSec: 1}, ExpectIobufs: true,
				InfoMsgs: []*pb.InfoMessage{
					info("submituser", "u"), info("submithost", "h"), info("runuser", "root"), info("command", "/bin/ls"),
					{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"ls"}}}},
				},
			}}}}
			random := rand.NewChaCha8([32]byte{1})
			for range c.records {
				data := make([]byte, 64<<10)
				_, _ = random.Read(data[:1<<10]) // some of it compresses
				want.Write(data)
				msgs = append(msgs, &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
					Delay: &pb.TimeSpec{TvNsec: 1000}, Data: data,
				}}})
			}
			for _, m := range msgs {
				if err := logsrvclient.WriteMessage(&journal, m); err != nil {
					t.Fatalf("write journal record: %v", err)
				}
			}
			path := filepath.Join(t.TempDir(), "00000000-0000-0000-0000-000000000001.log")
			if err := os.WriteFile(path, journal.Bytes(), 0o600); err != nil {
				t.Fatalf("write journal: %v", err)
			}

			cfg := &config.RelayConfig{
				UpstreamHost: addr, ConnectTimeout: 5 * time.Second, ResponseTimeout: 30 * time.Second,
				UseTLS: c.useTLS, TLSSkipVerify: c.useTLS,
			}
			if err := relay.FlushOrphanedFile(t.Context(), path, cfg); err != nil {
				t.Fatalf("flush: %v", err)
			}
			if _, err := os.Stat(path + relay.IncompleteSuffix); err != nil {
				t.Errorf("journal was not set aside: %v", err)
			}
			select {
			case <-served:
			case <-time.After(30 * time.Second):
				t.Fatal("the upstream did not finish with the connection")
			}
			if got := storedTtyout(t, logDir, c.compress); !bytes.Equal(got, want.Bytes()) {
				t.Errorf("upstream stored %d bytes of ttyout, want %d", len(got), want.Len())
			}
		})
	}
}

func info(key, value string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: value}}
}
