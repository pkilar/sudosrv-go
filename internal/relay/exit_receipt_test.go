// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// commitBeforeExit is an upstream whose commit point for all the session's time
// goes out before it has read the ExitMessage, as an interim one can. Then it
// reads the ExitMessage and does then.
func commitBeforeExit(then exchange) exchange {
	return func(proc protocol.Processor, conn net.Conn) {
		for {
			msg, err := proc.ReadClientMessage()
			if err != nil {
				return
			}
			switch {
			case msg.GetAcceptMsg() != nil:
				err = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
			case msg.GetTtyoutBuf() != nil:
				err = proc.WriteServerMessage(commitPointMsg(time.Hour))
			case msg.GetExitMsg() != nil:
				then(proc, conn)
				return
			}
			if err != nil {
				return
			}
		}
	}
}

// ioSession is a parked journal of a whole I/O session.
func ioSession(t *testing.T) (parkedJournal, []byte) {
	t.Helper()
	j := newParkedJournal(t, ioAccept(), secTtyout("output"), exitMsg())
	return j, readBytes(t, j.path)
}

func answer(replies ...*pb.ServerMessage) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		for _, r := range replies {
			_ = proc.WriteServerMessage(r)
		}
		drain(proc)
	}
}

// A commit point does not show that the exit was stored, so what the upstream
// does next still counts.
func TestIOJournalIsParkedWhenTheExitIsRefusedAfterTheCommitPoint(t *testing.T) {
	cases := map[string]exchange{
		"error":                      answer(errorReply("error storing exit")),
		"abort":                      answer(abortReply("abort")),
		"error, then a close":        func(proc protocol.Processor, _ net.Conn) { _ = proc.WriteServerMessage(errorReply("x")) },
		"error after another commit": answer(commitPointMsg(time.Hour), errorReply("error storing exit")),
	}
	for name, then := range cases {
		t.Run(name, func(t *testing.T) {
			j, data := ioSession(t)
			addr := startExchangeUpstream(t, nil, commitBeforeExit(then))

			if err := flushParked(t, j, durabilityConfig(addr)); !errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("flush = %v, want ErrUpstreamRejected", err)
			}
			requireParkedAs(t, j.path, RejectedSuffix, data)
		})
	}
}

func TestIOJournalIsKeptUnlessTheUpstreamClosesCleanlyAfterTheExit(t *testing.T) {
	cases := map[string]exchange{
		"reset": func(_ protocol.Processor, conn net.Conn) {
			tcp := tcpUnder(t, conn)
			_ = tcp.SetLinger(0)
			_ = tcp.Close()
		},
		"silence":       nil, // it needs the subtest's channel
		"shutting down": answer(errorReply(logsrvclient.ShutdownReason)),
		"a cut-off reply": func(_ protocol.Processor, conn net.Conn) {
			_, _ = conn.Write([]byte{0, 0, 0, 9, 1})
		},
		"an unreadable reply": func(proc protocol.Processor, conn net.Conn) {
			_, _ = conn.Write([]byte{0, 0, 0, 2, 0xff, 0xff})
			drain(proc)
		},
	}
	for name, then := range cases {
		t.Run(name, func(t *testing.T) {
			j, data := ioSession(t)
			release := make(chan struct{})
			if then == nil {
				then = neverClose(release)
			}
			addr := startExchangeUpstream(t, nil, commitBeforeExit(then))
			// Registered after the upstream's cleanup, so it runs before it.
			t.Cleanup(func() { close(release) })
			cfg := durabilityConfig(addr)
			cfg.ResponseTimeout = 200 * time.Millisecond

			err := flushParked(t, j, cfg)
			if err == nil || errors.Is(err, ErrUpstreamRejected) {
				t.Errorf("flush = %v, want an error that leaves it for another attempt", err)
			}
			requireKeptForRetry(t, j, data)
		})
	}
}

// An upstream that dies on its commit point, before it has read the exit.
func TestIOJournalIsKeptWhenTheUpstreamDiesBeforeReadingTheExit(t *testing.T) {
	j, data := ioSession(t)
	addr := startExchangeUpstream(t, nil, func(proc protocol.Processor, conn net.Conn) {
		if _, err := proc.ReadClientMessage(); err != nil {
			return
		}
		_ = proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}})
		if _, err := proc.ReadClientMessage(); err != nil {
			return
		}
		tcp := tcpUnder(t, conn)
		_ = tcp.SetLinger(0)
		_ = proc.WriteServerMessage(commitPointMsg(time.Hour))
		_ = tcp.Close()
	})

	if err := flushParked(t, j, durabilityConfig(addr)); err == nil {
		t.Error("flush succeeded without the upstream reading the exit")
	}
	requireKeptForRetry(t, j, data)
}

func TestIOJournalIsRetiredWhenTheUpstreamClosesAfterTheExit(t *testing.T) {
	cases := map[string]exchange{
		"at once":                 func(protocol.Processor, net.Conn) {},
		"after the last commit":   func(proc protocol.Processor, _ net.Conn) { _ = proc.WriteServerMessage(commitPointMsg(time.Hour)) },
		"when the relay closes":   func(proc protocol.Processor, _ net.Conn) { drain(proc) },
		"some time after the end": func(proc protocol.Processor, _ net.Conn) { time.Sleep(100 * time.Millisecond) },
	}
	for name, then := range cases {
		t.Run(name, func(t *testing.T) {
			j, _ := ioSession(t)
			addr := startExchangeUpstream(t, nil, commitBeforeExit(then))

			if err := flushParked(t, j, durabilityConfig(addr)); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix, j.path+RejectedSuffix, j.path+IncompleteSuffix)
		})
	}
}

// Over TLS only the upstream's close_notify counts as its close.
func TestIOJournalDeliveryOverTLSNeedsAnAuthenticatedClose(t *testing.T) {
	f := newMTLSFixture(t)
	cert, err := tls.LoadX509KeyPair(f.srvCert, f.srvKey)
	if err != nil {
		t.Fatalf("load upstream key pair: %v", err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	for _, version := range []string{"1.2", "1.3"} {
		tlsCfg := func(addr string) *config.RelayConfig {
			cfg := durabilityConfig(addr)
			cfg.UseTLS, cfg.TLSCACertFile, cfg.TLSMinVersion = true, f.caPath, version
			return cfg
		}
		t.Run(version+" clean close", func(t *testing.T) {
			j, _ := ioSession(t)
			addr := startExchangeUpstream(t, serverTLS, commitBeforeExit(func(protocol.Processor, net.Conn) {}))
			if err := flushParked(t, j, tlsCfg(addr)); err != nil {
				t.Fatalf("flush: %v", err)
			}
			requireGone(t, j.path, j.path+FlushingSuffix, j.path+RejectedSuffix)
		})
		t.Run(version+" closed without close_notify", func(t *testing.T) {
			j, data := ioSession(t)
			addr := startExchangeUpstream(t, serverTLS, commitBeforeExit(func(_ protocol.Processor, conn net.Conn) {
				_ = tcpUnder(t, conn).Close()
			}))
			if err := flushParked(t, j, tlsCfg(addr)); err == nil {
				t.Error("flush succeeded on a close the upstream did not authenticate")
			}
			requireKeptForRetry(t, j, data)
		})
	}
}

// releasedShapes are the journals a released sudo_logsrvd must still retire.
func releasedShapes() map[string][]*pb.ClientMessage {
	// sudo always names the arguments, and 1.9.17p2 crashes on an I/O session
	// that does not.
	named := func(accept *pb.ClientMessage) *pb.ClientMessage {
		accept.GetAcceptMsg().InfoMsgs = append(accept.GetAcceptMsg().InfoMsgs, &pb.InfoMessage{Key: "runargv",
			Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"/bin/ls"}}}})
		return accept
	}
	io := func(msgs ...*pb.ClientMessage) []*pb.ClientMessage {
		return append(append([]*pb.ClientMessage{named(ioAccept())}, msgs...), exitMsg())
	}
	buffer := &pb.IoBuffer{Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("x")}
	many := make([]*pb.ClientMessage, 500)
	for i := range many {
		many[i] = secTtyout("line")
	}
	return map[string][]*pb.ClientMessage{
		"one record":   io(secTtyout("output")),
		"no I/O":       io(),
		"many records": io(many...),
		"every stream": io(
			&pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: buffer}},
			&pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: buffer}},
			&pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: buffer}},
			&pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: buffer}},
			&pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: buffer}},
		),
		"ends on a window size": io(secTtyout("output"), &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{
			WinsizeEvent: &pb.ChangeWindowSize{Delay: &pb.TimeSpec{TvSec: 1}, Rows: 24, Cols: 80}}}),
		"ends on a suspend": io(secTtyout("output"), &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{
			SuspendEvent: &pb.CommandSuspend{Delay: &pb.TimeSpec{TvSec: 1}, Signal: "TSTP"}}}),
		"event-only": {named(eventOnlyAccept()), exitMsg()},
	}
}

func TestReleasedSudoLogsrvdRetiresEveryShape(t *testing.T) {
	plain := startReleasedC(t)
	f := newMTLSFixture(t)
	secured := startReleasedCWith(t, "(tls)",
		"tls_cert = "+f.srvCert+"\ntls_key = "+f.srvKey+"\ntls_cacert = "+f.caPath+"\n")
	upstreams := map[string]func() *config.RelayConfig{
		"plaintext": func() *config.RelayConfig { return durabilityConfig(plain) },
		"TLS 1.2": func() *config.RelayConfig {
			cfg := durabilityConfig(secured)
			cfg.UseTLS, cfg.TLSCACertFile, cfg.TLSMinVersion = true, f.caPath, "1.2"
			return cfg
		},
		"TLS 1.3": func() *config.RelayConfig {
			cfg := durabilityConfig(secured)
			cfg.UseTLS, cfg.TLSCACertFile = true, f.caPath
			return cfg
		},
	}
	for upstream, cfg := range upstreams {
		for shape, msgs := range releasedShapes() {
			t.Run(upstream+"/"+shape, func(t *testing.T) {
				j := newParkedJournal(t, msgs...)
				if err := flushParked(t, j, cfg()); err != nil {
					t.Fatalf("flush: %v", err)
				}
				requireGone(t, j.path, j.path+FlushingSuffix, j.path+RejectedSuffix, j.path+IncompleteSuffix)
			})
		}
	}
}

// sudo_logsrvd stops reading at the ExitMessage, so the relay's end of the
// stream does not disturb it even when it is sent before the server has
// answered the exit.
func TestReleasedSudoLogsrvdAnswersAHalfClosedExit(t *testing.T) {
	cfg := durabilityConfig(startReleasedC(t))
	proc, err := connectToUpstream(t.Context(), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = proc.Close() }()
	msgs := releasedShapes()["one record"]
	if err := proc.WriteClientMessage(msgs[0]); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := readUpstreamAck(t.Context(), proc, cfg, false); err != nil {
		t.Fatalf("log_id: %v", err)
	}
	for _, msg := range msgs[1:] {
		if err := proc.WriteClientMessage(msg); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	// No commit point is read first: the close is all that is waited for.
	if err := logsrvclient.AwaitClose(t.Context(), proc, clientConfig(cfg)); err != nil {
		t.Fatalf("AwaitClose: %v", err)
	}
}
