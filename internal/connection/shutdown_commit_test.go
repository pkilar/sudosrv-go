// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// bufferOf is one buffer of the named stream that takes micros microseconds of
// session time.
func bufferOf(stream string, micros int32) *pb.ClientMessage {
	for _, s := range secIoBuffers {
		if s.name == stream {
			return s.wrap(&pb.IoBuffer{Delay: &pb.TimeSpec{TvNsec: micros * 1000}, Data: []byte("data\n")})
		}
	}
	panic("no stream " + stream)
}

// handled returns once the handler has dealt with everything sent before it,
// and leaves it waiting for the rest of a message.
func handled(t *testing.T, lh *liveHandler) {
	t.Helper()
	if _, err := lh.conn.Write([]byte{0}); err != nil {
		t.Fatalf("Write: %v", err)
	}
}

// requireCommit reads one commit point and requires it to be micros
// microseconds of session time.
func requireCommit(t *testing.T, lh *liveHandler, micros int32) {
	t.Helper()
	requirePoint(t, lh.reply(t), micros)
}

// requirePoint requires reply to be a commit point of micros microseconds.
func requirePoint(t *testing.T, reply *pb.ServerMessage, micros int32) {
	t.Helper()
	point := reply.GetCommitPoint()
	if point == nil || point.GetTvSec() != 0 || point.GetTvNsec() != micros*1000 {
		t.Fatalf("reply = %v, want a commit_point of %dus", reply, micros)
	}
}

// startRecording opens an I/O session, records one buffer and waits for it to be
// acknowledged. It returns the session's log_id.
func startRecording(t *testing.T, lh *liveHandler) string {
	t.Helper()
	lh.send(t, acceptFrom("alice", true))
	logID := lh.reply(t).GetLogId()
	if logID == "" {
		t.Fatal("no log_id for the accept")
	}
	requirePoint(t, commitAfter(t, lh, bufferOf("ttyout", 1)), 1)
	return logID
}

func localCommitConfig(t *testing.T, fsync, compress bool) *config.Config {
	t.Helper()
	cfg := templatedLocalConfig(t)
	cfg.LocalStorage.FsyncOnCommit = fsync
	cfg.LocalStorage.Compress = compress
	return cfg
}

// commitModes are the ways a session can be stored.
func commitModes() map[string]func(*testing.T) *config.Config {
	return map[string]func(*testing.T) *config.Config{
		"local":           func(t *testing.T) *config.Config { return localCommitConfig(t, false, false) },
		"local, fsync":    func(t *testing.T) *config.Config { return localCommitConfig(t, true, false) },
		"local, compress": func(t *testing.T) *config.Config { return localCommitConfig(t, false, true) },
		"relay":           func(t *testing.T) *config.Config { return relayRecordConfig(deadUpstream(t), t.TempDir()) },
	}
}

// What a session stored since its last commit_point is acknowledged before the
// client is told of the shutdown, short of the last record.
func TestShutdownSendsAFinalCommitPoint(t *testing.T) {
	cases := map[string]struct {
		send []*pb.ClientMessage
		want int32
	}{
		"output": {[]*pb.ClientMessage{bufferOf("ttyout", 2), bufferOf("stdout", 4), bufferOf("stderr", 8)}, 7},
		"window size and suspend": {[]*pb.ClientMessage{
			winsizeOf(&pb.TimeSpec{TvNsec: 2000}, 24, 80),
			suspendOf(&pb.TimeSpec{TvNsec: 4000}, "TSTP"),
		}, 3},
		"records that take no session time": {[]*pb.ClientMessage{
			bufferOf("ttyout", 2), bufferOf("ttyout", 4), alertFor("seen"), rejectFor("sub-command"),
		}, 3},
	}
	for mode, newConfig := range commitModes() {
		for name, tc := range cases {
			t.Run(mode+"/"+name, func(t *testing.T) {
				lh, shutDown := shutDownable(t, newConfig(t), nil)
				startRecording(t, lh)
				for _, msg := range tc.send {
					lh.send(t, msg)
				}
				handled(t, lh)

				shutDown()
				requireCommit(t, lh, tc.want)
				requireShutdownNotice(t, lh)
			})
		}
	}
}

// Only what is ahead of the last commit_point is acknowledged again.
func TestShutdownSendsNoCommitPointWithNothingNewStored(t *testing.T) {
	cases := map[string]struct {
		expectIO bool
		send     []*pb.ClientMessage
	}{
		"nothing recorded":                   {expectIO: true},
		"all acknowledged":                   {expectIO: true, send: []*pb.ClientMessage{bufferOf("ttyout", 1)}},
		"an alert since":                     {expectIO: true, send: []*pb.ClientMessage{bufferOf("ttyout", 1), alertFor("seen")}},
		"session without an I/O log":         {},
		"session without an I/O log, alerts": {send: []*pb.ClientMessage{alertFor("seen")}},
	}
	for mode, newConfig := range commitModes() {
		for name, tc := range cases {
			t.Run(mode+"/"+name, func(t *testing.T) {
				lh, shutDown := shutDownable(t, newConfig(t), nil)
				lh.send(t, acceptFrom("alice", tc.expectIO))
				if tc.expectIO {
					lh.reply(t)
				}
				for i, msg := range tc.send {
					if i == 0 && msg.GetTtyoutBuf() != nil {
						requirePoint(t, commitAfter(t, lh, msg), 1)
						continue
					}
					lh.send(t, msg)
				}
				handled(t, lh)

				shutDown()
				requireShutdownNotice(t, lh)
			})
		}
	}
}

// A resumed session holds what the client named in its resume point, so only
// what is recorded after it is acknowledged.
func TestShutdownCommitPointOfAResumedSession(t *testing.T) {
	for mode, newConfig := range commitModes() {
		if mode == "local, compress" {
			continue // a compressed session cannot be resumed
		}
		for name, more := range map[string][]int32{"nothing more": nil, "more recorded": {4, 8}} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				cfg := newConfig(t)
				first, _ := shutDownable(t, cfg, nil)
				logID := startRecording(t, first)
				_ = first.conn.Close()
				first.expectReturned(t)

				lh, shutDown := shutDownable(t, cfg, nil)
				restart := restartOf(logID)
				restart.GetRestartMsg().ResumePoint = &pb.TimeSpec{TvNsec: 1000}
				lh.send(t, restart)
				// Only a local session answers a restart.
				if cfg.Server.Mode == "local" {
					if reply := lh.reply(t); reply.GetLogId() != logID {
						t.Fatalf("restart reply = %v, want the log_id", reply)
					}
				}
				for _, micros := range more {
					lh.send(t, winsizeOf(&pb.TimeSpec{TvNsec: micros * 1000}, 24, 80))
				}
				handled(t, lh)

				shutDown()
				if more != nil {
					requireCommit(t, lh, 1+more[0])
				}
				requireShutdownNotice(t, lh)
			})
		}
	}
}

// A stream file first written since the last commit_point is named on disk when
// the session is closed, so the commit_point of a shutdown covers it, with
// fsync_on_commit or without.
func TestShutdownCommitPointCoversANewStreamFile(t *testing.T) {
	for _, stream := range []string{"stdin", "ttyin"} {
		for _, fsync := range []bool{true, false} {
			name := stream
			if fsync {
				name += ", fsync"
			}
			t.Run(name, func(t *testing.T) {
				lh, shutDown := shutDownable(t, localCommitConfig(t, fsync, false), nil)
				startRecording(t, lh)
				for _, msg := range []*pb.ClientMessage{bufferOf("ttyout", 2), bufferOf(stream, 4), bufferOf("ttyout", 8)} {
					lh.send(t, msg)
				}
				handled(t, lh)

				shutDown()
				requireCommit(t, lh, 1+2+4)
				requireShutdownNotice(t, lh)
			})
		}
	}
}

// The session is closed before the commit_point is written, so what it covers
// has left the server's buffers.
func TestShutdownClosesTheSessionBeforeAcknowledgingIt(t *testing.T) {
	cfg := localCommitConfig(t, false, true)
	lh, shutDown := shutDownable(t, cfg, nil)
	startRecording(t, lh)
	lh.send(t, bufferOf("ttyout", 2))
	lh.send(t, bufferOf("ttyout", 4))
	handled(t, lh)

	shutDown()
	requireCommit(t, lh, 3)
	// The handler is now held writing the error: nothing has closed the
	// session since the commit_point.
	streams, err := filepath.Glob(filepath.Join(cfg.LocalStorage.LogDirectory, "alice", "*", "*", "*", "ttyout"))
	if err != nil || len(streams) != 1 {
		t.Fatalf("ttyout = %v, %v; want one", streams, err)
	}
	data, err := os.ReadFile(streams[0])
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	// A stream cut off before its trailer is an unexpected EOF.
	if got, err := io.ReadAll(reader); err != nil || string(got) != "data\ndata\ndata\n" {
		t.Errorf("ttyout = %q, %v; want all three buffers and the gzip trailer", got, err)
	}
	requireShutdownNotice(t, lh)
}

// commitScript is a session that acknowledges its first buffer and takes those
// after it without a reply, as a real one does. The one numbered failAt, if any,
// ends in fail instead.
func commitScript(failAt int, fail func() error, closeErr error) *mockSessionHandler {
	buffers := 0
	return &mockSessionHandler{
		HandleClientFn: func(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
			if msg.GetAcceptMsg() != nil {
				return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "stored"}}, nil
			}
			switch buffers++; buffers {
			case 1:
				return &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{CommitPoint: &pb.TimeSpec{TvNsec: 1000}}}, nil
			case failAt:
				return nil, fail()
			}
			return nil, nil
		},
		CloseFn: func() error { return closeErr },
	}
}

func scripted(session *mockSessionHandler) func(*Handler) {
	return func(h *Handler) {
		h.sessionFactories.newLocalStorageSession = func(uuid.UUID, *pb.AcceptMessage, *config.LocalStorageConfig) (SessionHandler, error) {
			return session, nil
		}
	}
}

// Nothing is acknowledged for a session that could not be closed, or one that
// failed to store a message, even as the server shuts down.
func TestShutdownSendsNoCommitPointForWhatMayNotBeStored(t *testing.T) {
	t.Run("close fails", func(t *testing.T) {
		session := commitScript(0, nil, errors.New("disk full"))
		lh, shutDown := shutDownable(t, templatedLocalConfig(t), scripted(session))
		startRecording(t, lh)
		lh.send(t, bufferOf("ttyout", 2))
		lh.send(t, bufferOf("ttyout", 4))
		handled(t, lh)

		shutDown()
		requireShutdownNotice(t, lh)
	})

	for name, tc := range map[string]struct {
		err    error
		commit int32 // 0 for none
		want   string
	}{
		"store fails": {errors.New("disk full"), 0, logsrvclient.ShutdownReason},
		// The message was given up, not lost part way: what came before it
		// is stored.
		"message abandoned": {context.Canceled, 3, logsrvclient.ShutdownReason},
	} {
		t.Run(name, func(t *testing.T) {
			var shutDown context.CancelFunc
			session := commitScript(4, func() error { shutDown(); return tc.err }, nil)
			lh, cancel := shutDownable(t, templatedLocalConfig(t), scripted(session))
			shutDown = cancel
			startRecording(t, lh)
			lh.send(t, bufferOf("ttyout", 2))
			lh.send(t, bufferOf("ttyout", 4))
			lh.send(t, bufferOf("ttyout", 8))

			if tc.commit > 0 {
				requireCommit(t, lh, tc.commit)
			}
			if got := lh.reply(t).GetError(); got != tc.want {
				t.Fatalf("error = %q, want %q", got, tc.want)
			}
			lh.expectClosed(t)
			lh.expectReturned(t)
		})
	}
}

// With an ExitMessage read and not stored, nothing more is acknowledged.
func TestShutdownDoesNotAcknowledgeAnExchangeWhoseExitItDropped(t *testing.T) {
	t.Run("abandoned", func(t *testing.T) {
		var shutDown context.CancelFunc
		session := commitScript(4, func() error { shutDown(); return context.Canceled }, nil)
		lh, cancel := shutDownable(t, templatedLocalConfig(t), scripted(session))
		shutDown = cancel
		startRecording(t, lh)
		lh.send(t, bufferOf("ttyout", 2))
		lh.send(t, bufferOf("ttyout", 4))
		lh.send(t, exitOf(0, ""))
		requireShutdownNotice(t, lh)
	})

	// The handler is held for a rate token with the message in hand.
	t.Run("waiting for the rate limit", func(t *testing.T) {
		var handler *Handler
		session := commitScript(0, nil, nil)
		store := session.HandleClientFn
		session.HandleClientFn = func(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
			reply, err := store(msg)
			if msg.GetTtyoutBuf().GetDelay().GetTvNsec() == 4000 {
				handler.rateTokens = -rateRefillPerSec * 3600
			}
			return reply, err
		}
		lh, shutDown := shutDownable(t, templatedLocalConfig(t), func(h *Handler) {
			handler = h
			scripted(session)(h)
		})
		startRecording(t, lh)
		lh.send(t, bufferOf("ttyout", 2))
		lh.send(t, bufferOf("ttyout", 4))
		lh.send(t, exitOf(0, ""))

		shutDown()
		requireShutdownNotice(t, lh)
	})
}

// A client that has stopped reading holds the shutdown for one write bound.
func TestShutdownFinalCommitPointDoesNotWaitForAStalledClient(t *testing.T) {
	cfg := localCommitConfig(t, false, false)
	cfg.Server.ServerTimeout = time.Minute
	lh, shutDown := shutDownable(t, cfg, nil)
	startRecording(t, lh)
	lh.send(t, bufferOf("ttyout", 2))
	lh.send(t, bufferOf("ttyout", 4))
	handled(t, lh)

	started := time.Now()
	shutDown()
	lh.expectReturned(t)
	if took := time.Since(started); took > shutdownWriteTimeout*3/2 {
		t.Errorf("the handler took %v to return, want about %v", took, shutdownWriteTimeout)
	}
}
