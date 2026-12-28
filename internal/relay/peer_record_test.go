// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/peer_record_test.go
package relay

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"

	"google.golang.org/protobuf/proto"
)

func certPeer(name string) sessions.Peer {
	return sessions.Peer{Address: "192.0.2.1:4000", Certificate: &sessions.PeerCertificate{
		Subject: "CN=" + name, DNSNames: []string{name},
	}}
}

// unreachableConfig leaves every journal in the cache.
func unreachableConfig(t *testing.T) *config.RelayConfig {
	t.Helper()
	return &config.RelayConfig{
		RelayCacheDirectory:  t.TempDir(),
		UpstreamHost:         "127.0.0.1:1",
		ConnectTimeout:       time.Second,
		MaxReconnectInterval: 10 * time.Millisecond,
	}
}

// journalForWeb1 journals an accept and one buffer for web1 and closes.
func journalForWeb1(t *testing.T, cfg *config.RelayConfig) (logID, journal, record string) {
	t.Helper()
	id := uuid.NewV4()
	s, err := NewSession(t.Context(), id, createTestAcceptMessage(), cfg, nil, WithPeer(certPeer("web1")))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	logID = s.logID
	journal = filepath.Join(cfg.RelayCacheDirectory, id.String()+".log")
	if _, err := s.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("x"),
	}}}); err != nil {
		t.Fatalf("HandleClientMessage: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return logID, journal, peerPath(journal)
}

func restartOf(t *testing.T, cfg *config.RelayConfig, logID string, opts ...Option) (*Session, error) {
	t.Helper()
	return NewRestartSession(t.Context(), &pb.RestartMessage{LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: 1}}, cfg, nil, opts...)
}

// requireRestart takes the journal over and gives it up again.
func requireRestart(t *testing.T, cfg *config.RelayConfig, logID string, opts ...Option) {
	t.Helper()
	var s *Session
	// The session before gives up its claim on its own goroutine.
	eventually(t, "the journal to be resumed", func() bool {
		var err error
		s, err = restartOf(t, cfg, logID, opts...)
		if err != nil && !errors.Is(err, errJournalInUse) {
			t.Fatalf("NewRestartSession: %v", err)
		}
		return err == nil
	})
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func contents(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	return string(data)
}

func TestClientRecordGoesWhenTheJournalIsDelivered(t *testing.T) {
	server, err := newMockUpstreamServer(t, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock upstream: %v", err)
	}
	defer server.Close()

	cfg := unreachableConfig(t)
	accept := createTestAcceptMessage()
	exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: 0, RunTime: &pb.TimeSpec{TvSec: 1}}}}
	id := uuid.NewV4()
	s, err := NewSession(t.Context(), id, accept, cfg, nil, WithPeer(certPeer("web1")))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if _, err := s.HandleClientMessage(exit); err != nil {
		t.Fatalf("HandleClientMessage: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s.Wait()
	record := filepath.Join(cfg.RelayCacheDirectory, id.String()+peerSuffix)
	if got := contents(t, record); !strings.Contains(got, `"CN=web1"`) {
		t.Fatalf("record of an undelivered journal = %q", got)
	}
	if info, err := os.Stat(record); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("record mode: %v, %v, want 0600", info.Mode(), err)
	}

	cfg.UpstreamHost = server.Addr()
	if err := RecoverOrphans(t.Context(), cfg); err != nil {
		t.Fatalf("RecoverOrphans: %v", err)
	}
	eventually(t, "the journal and its record to go", func() bool {
		left, err := os.ReadDir(cfg.RelayCacheDirectory)
		return err == nil && len(left) == 0
	})
	for _, want := range []*pb.ClientMessage{
		{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}},
		exit,
	} {
		select {
		case got := <-server.receivedMsgs:
			if !proto.Equal(got, want) {
				t.Errorf("upstream got %v, want %v", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("upstream did not get %v", want)
		}
	}
}

func TestClientRecordStaysBesideAParkedJournal(t *testing.T) {
	server, err := newMockUpstreamServer(t, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock upstream: %v", err)
	}
	defer server.Close()

	cfg := unreachableConfig(t)
	_, journal, record := journalForWeb1(t, cfg)
	cfg.UpstreamHost = server.Addr()
	eventually(t, "the journal to be parked", func() bool {
		// Refused while the closed session still has it.
		_ = FlushOrphanedFile(t.Context(), journal, cfg)
		_, err := os.Stat(journal + IncompleteSuffix)
		return err == nil
	})
	if got := contents(t, record); !strings.Contains(got, `"CN=web1"`) {
		t.Errorf("record = %q", got)
	}
}

func TestSessionThatCannotRecordItsClientIsRefused(t *testing.T) {
	cfg := unreachableConfig(t)
	id := uuid.NewV4()
	journal := filepath.Join(cfg.RelayCacheDirectory, id.String()+".log")
	// A directory in its place cannot be read or written as the record.
	if err := os.Mkdir(peerPath(journal), 0700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if s, err := NewSession(t.Context(), id, createTestAcceptMessage(), cfg, nil, WithPeer(certPeer("web1"))); err == nil {
		_ = s.Close()
		t.Fatal("the session was admitted without a record of its client")
	}
	if _, err := os.Stat(journal); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("journal of the refused session: %v, want none", err)
	}
}

func TestRestartThatCannotRecordItsClientIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only file")
	}
	cfg := unreachableConfig(t)
	logID, journal, record := journalForWeb1(t, cfg)
	if err := os.Chmod(record, 0400); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	before := contents(t, journal)
	eventually(t, "the refusal", func() bool {
		s, err := restartOf(t, cfg, logID, WithPeer(certPeer("web1")))
		if err == nil {
			_ = s.Close()
			t.Fatal("resumed without recording the client")
		}
		return errors.Is(err, fs.ErrPermission)
	})
	if contents(t, journal) != before {
		t.Error("the refused restart changed the journal")
	}
	if err := os.Chmod(record, 0600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	requireRestart(t, cfg, logID, WithPeer(certPeer("web1")))
}

func TestTornClientRecordKeepsTheOpeningClient(t *testing.T) {
	cfg := unreachableConfig(t)
	logID, _, record := journalForWeb1(t, cfg)
	opening := contents(t, record)
	if err := os.WriteFile(record, []byte(opening+`{"event":"rest`), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	for range 2 {
		requireRestart(t, cfg, logID, WithPeer(certPeer("web1")))
	}
	got := contents(t, record)
	if !strings.HasPrefix(got, opening) || strings.Count(got, `"event":"restart","time"`) != 2 ||
		!strings.Contains(got, "\"rest\n{") {
		t.Errorf("record = %q, want the opening line, the torn one closed off and two restarts", got)
	}
	for name, opts := range map[string][]Option{
		"another certificate": {WithPeer(certPeer("web2"))},
		"nothing said":        nil,
	} {
		eventually(t, name+" to be refused", func() bool {
			_, err := restartOf(t, cfg, logID, opts...)
			return errors.Is(err, sessions.ErrPeerMismatch)
		})
	}
	if contents(t, record) != got {
		t.Error("a refused restart was recorded")
	}
}
