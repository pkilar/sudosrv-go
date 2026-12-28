// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/close_answer_test.go

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/connection"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/relay"
	pb "sudosrv/pkg/sudosrv_proto"
)

// A client that is owed no other answer takes the end of the TLS session to say
// that the server has its whole exchange, and deletes its copy. Someone on the
// network path, holding no key, can end the client's stream after any record.
// The server must not then end the TLS session in the client's direction.

func closeInfo(command string) []*pb.InfoMessage {
	str := func(k, v string) *pb.InfoMessage {
		return &pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}}
	}
	return []*pb.InfoMessage{str("command", command), str("submituser", "u"), str("submithost", "h"), str("runuser", "root"),
		{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{command}}}}}
}

func closeAccept(command string, io bool) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000000}, ExpectIobufs: io, InfoMsgs: closeInfo(command)}}}
}

func closeOutput(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte(data)}}}
}

// closeLast is output that adds no time to the session.
func closeLast(data string) *pb.ClientMessage {
	msg := closeOutput(data)
	msg.GetTtyoutBuf().Delay = &pb.TimeSpec{}
	return msg
}

func closeExit() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: 7, RunTime: &pb.TimeSpec{TvSec: 1}}}}
}

func closeAlert(reason string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: &pb.TimeSpec{TvSec: 1700000001}, Reason: reason}}}
}

func closeReject(reason string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1700000000}, Reason: reason, InfoMsgs: closeInfo("/bin/no")}}}
}

// closeShape is an exchange and what the server's files hold once it has all of
// what the client would delete.
type closeShape struct {
	name string
	msgs []*pb.ClientMessage
	// stored lists strings that are all in the server's files once it has
	// stored the record that ends the exchange, or everything there is.
	stored []string
	// parked: an unfinished I/O journal is set aside rather than deleted.
	parked bool
}

func closeShapes() []closeShape {
	return []closeShape{
		{name: "exit", stored: []string{"MARK-OUTPUT", "exit_value"},
			msgs: []*pb.ClientMessage{closeAccept("/bin/ls", true), closeOutput("MARK-OUTPUT"), closeExit()}},
		{name: "sub-command, alert and exit", stored: []string{"MARK-OUTPUT", "MARK-SUB", "MARK-ALERT", "MARK-LAST", "exit_value"},
			msgs: []*pb.ClientMessage{closeAccept("/bin/ls", true), closeOutput("MARK-OUTPUT"),
				closeAccept("/bin/MARK-SUB", true), closeAlert("MARK-ALERT"),
				// No time of its own, so a commit point for the first output
				// would cover the session.
				closeLast("MARK-LAST"), closeExit()}},
		{name: "reject only", stored: []string{"MARK-REJECT"}, msgs: []*pb.ClientMessage{closeReject("MARK-REJECT")}},
		{name: "alert only", stored: []string{"MARK-ALERT"}, msgs: []*pb.ClientMessage{closeAlert("MARK-ALERT")}},
		{name: "event-only with exit", stored: []string{"MARK-EVENT", "exit_value"},
			msgs: []*pb.ClientMessage{closeAccept("/bin/MARK-EVENT", false), closeExit()}},
		{name: "event-only without exit", stored: []string{"MARK-EVENT", "MARK-ALERT"},
			msgs: []*pb.ClientMessage{closeAccept("/bin/MARK-EVENT", false), closeAlert("MARK-ALERT")}},
		// One I/O record, so that the relay has no commit interval to wait out.
		{name: "unfinished I/O", stored: []string{"MARK-OUTPUT"}, parked: true,
			msgs: []*pb.ClientMessage{closeAccept("/bin/ls", true), closeOutput("MARK-OUTPUT")}},
	}
}

// halfClose ends what c sends. It fails only on a connection already gone.
func halfClose(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

// cutProxy passes what one client and the server at upstream send each other,
// except that once it has passed cutAfter of the client's TLS records it ends
// the stream to the server, as anyone on the path can. cut reports, once the
// connection is over, whether there was more to pass.
func cutProxy(t *testing.T, upstream string, cutAfter int) (addr string, cut <-chan bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	result := make(chan bool, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		down, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = down.Close() }()
		up, err := net.Dial("tcp", upstream)
		if err != nil {
			t.Errorf("dial upstream: %v", err)
			return
		}
		defer func() { _ = up.Close() }()
		if err := errors.Join(down.SetDeadline(time.Now().Add(20*time.Second)), up.SetDeadline(time.Now().Add(20*time.Second))); err != nil {
			t.Errorf("set deadlines: %v", err)
			return
		}
		back := make(chan struct{})
		go func() {
			defer close(back)
			_, _ = io.Copy(down, up) // ends with the server's close, or its reset
			halfClose(down)
		}()
		wasCut := false
		for passed := 0; ; passed++ {
			head := make([]byte, 5)
			if _, err := io.ReadFull(down, head); err != nil {
				break
			}
			body := make([]byte, binary.BigEndian.Uint16(head[3:]))
			if _, err := io.ReadFull(down, body); err != nil {
				break
			}
			if passed == cutAfter {
				wasCut = true
				halfClose(up)
				_, _ = io.Copy(io.Discard, down)
				break
			}
			if _, err := up.Write(append(head, body...)); err != nil {
				break // the server has closed
			}
		}
		halfClose(up)
		<-back
		result <- wasCut
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String(), result
}

// closeServer is a server with a TLS listener held to one protocol version, and
// every record it keeps under dir.
func closeServer(t *testing.T, dir, certPath, keyPath string, version uint16, commitInterval time.Duration) (srv *Server, addr string) {
	t.Helper()
	srv = newTestServer(t, &config.Config{
		Server: config.ServerConfig{Mode: "local", ListenAddressTLS: "127.0.0.1:0", TLSMinVersion: "1.2",
			TLSCertFile: certPath, TLSKeyFile: keyPath, ServerTimeout: 5 * time.Second},
		LocalStorage: config.LocalStorageConfig{LogDirectory: filepath.Join(dir, "logs"), IologMode: 0o600},
		EventLog:     config.EventLogConfig{LogType: "logfile", LogFormat: "json"},
		LogFile:      config.LogFileConfig{Path: filepath.Join(dir, "events")},
	})
	if commitInterval > 0 {
		srv.ctx = connection.WithCommitInterval(srv.ctx, commitInterval)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	tc := srv.tlsProvider.current.Load().Clone()
	tc.MaxVersion = version
	srv.tlsProvider.use(tc)
	return srv, srv.listeners[0].ln.Addr().String()
}

// filesContain reports whether each of the strings is in some file under dir.
func filesContain(t *testing.T, dir string, want []string) bool {
	t.Helper()
	var all bytes.Buffer
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		all.Write(data)
		return err
	})
	if err != nil {
		t.Fatalf("read the server's files: %v", err)
	}
	return !slices.ContainsFunc(want, func(s string) bool { return !strings.Contains(all.String(), s) })
}

// A deliverer sends an exchange and reports whether the sender gave up its copy.
type deliverer func(t *testing.T, shape closeShape, addr, certPath, version string) (retired bool)

// deliverJournal is the relay's delivery of a journal.
func deliverJournal(t *testing.T, shape closeShape, addr, certPath, version string) bool {
	t.Helper()
	cache := t.TempDir()
	var journal bytes.Buffer
	for _, m := range shape.msgs {
		if err := logsrvclient.WriteMessage(&journal, m); err != nil {
			t.Fatalf("write journal record: %v", err)
		}
	}
	path := filepath.Join(cache, "11111111-1111-1111-1111-111111111111.log")
	if err := os.WriteFile(path, journal.Bytes(), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	flushErr := relay.FlushOrphanedFile(t.Context(), path, &config.RelayConfig{
		UpstreamHost: addr, UseTLS: true, TLSCACertFile: certPath, TLSMinVersion: version,
		ConnectTimeout: 5 * time.Second, ResponseTimeout: 5 * time.Second, RelayCacheDirectory: cache,
	})
	kept, err := os.ReadFile(path)
	switch {
	case err == nil:
		if flushErr == nil {
			t.Error("the journal was kept and the delivery reported no error")
		}
		if !bytes.Equal(kept, journal.Bytes()) {
			t.Error("the kept journal is not what was written")
		}
		return false
	case !errors.Is(err, fs.ErrNotExist):
		t.Fatalf("read journal: %v", err)
	}
	if flushErr != nil {
		t.Errorf("the journal is gone though the delivery failed: %v", flushErr)
	}
	if _, err := os.Stat(path + relay.IncompleteSuffix); (err == nil) != shape.parked {
		t.Errorf("journal set aside = %v, want %v", err == nil, shape.parked)
	}
	return true
}

// deliverLive makes the calls logsh makes for a command it records live: the
// reply to an I/O accept, the commit point that covers the session, and the end
// of the exchange.
func deliverLive(t *testing.T, shape closeShape, addr, certPath, version string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cfg := logsrvclient.Config{ClientID: "test", UpstreamHost: addr, UseTLS: true, TLSCACertFile: certPath,
		TLSMinVersion: version, ConnectTimeout: 5 * time.Second, ResponseTimeout: 5 * time.Second}
	err := func() error {
		proc, err := logsrvclient.Connect(ctx, cfg)
		if err != nil {
			return err
		}
		defer func() { _ = proc.Close() }()
		var elapsed time.Duration
		expectAck, ended := false, false
		for i, m := range shape.msgs {
			if err := proc.WriteClientMessageContext(ctx, m); err != nil {
				return err
			}
			if i == 0 && m.GetAcceptMsg().GetExpectIobufs() {
				expectAck = true
				if err := logsrvclient.ReadAck(ctx, proc, cfg, false); err != nil {
					return err
				}
			}
			elapsed += time.Duration(m.GetTtyoutBuf().GetDelay().GetTvSec()) * time.Second
			ended = ended || m.GetExitMsg() != nil
		}
		if expectAck && ended {
			if err := logsrvclient.ReadCommitAtLeast(ctx, proc, cfg, elapsed); err != nil {
				return err
			}
		}
		return logsrvclient.AwaitClose(ctx, proc, cfg)
	}()
	return err == nil
}

// The exchange is cut after every one of the client's TLS records in turn, from
// the first of the handshake on, and then not at all.
func TestCutExchangeIsNeverAnsweredByTheClose(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	deliverers := map[string]deliverer{"relay": deliverJournal, "logsh": deliverLive}
	for version, id := range map[string]uint16{"1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13} {
		for name, deliver := range deliverers {
			for _, shape := range closeShapes() {
				// logsh does not wait for a commit point it cannot be sent.
				if name == "logsh" && shape.parked {
					continue
				}
				t.Run("TLS "+version+"/"+name+"/"+shape.name, func(t *testing.T) {
					for cutAfter := 0; ; cutAfter++ {
						if cutAfter > 40 {
							t.Fatal("the exchange never got through whole")
						}
						dir := t.TempDir()
						// An unfinished journal is given up only after a commit
						// point, which takes two ticks of the server's timer.
						var commitInterval time.Duration
						if shape.parked {
							commitInterval = 10 * time.Millisecond
						}
						srv, upstream := closeServer(t, dir, certPath, keyPath, id, commitInterval)
						addr, cut := cutProxy(t, upstream, cutAfter)
						start := time.Now()
						retired := deliver(t, shape, addr, certPath, version)
						took := time.Since(start)
						var wasCut bool
						select {
						case wasCut = <-cut:
						case <-time.After(30 * time.Second):
							t.Fatal("the proxied connection did not end")
						}
						srv.cancel()
						srv.gracefulShutdown(10 * time.Second)

						stored := filesContain(t, dir, shape.stored)
						if retired && !stored {
							t.Errorf("cut after %d records: the copy was given up and the server does not hold it", cutAfter)
						}
						if wasCut {
							continue
						}
						// The handshake's records and each message's: fewer
						// boundaries would mean nothing was cut where it counts.
						if cutAfter < len(shape.msgs)+2 {
							t.Errorf("only %d records from the client", cutAfter)
						}
						t.Logf("cut at each of %d record boundaries", cutAfter)
						if !retired || !stored {
							t.Errorf("uncut exchange: retired = %v, stored = %v, want both", retired, stored)
						}
						// A finished session is answered at once, not when
						// some timeout runs out.
						if took > 4*time.Second {
							t.Errorf("uncut exchange took %v", took)
						}
						return
					}
				})
			}
		}
	}
}
