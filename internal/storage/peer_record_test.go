// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/peer_record_test.go
package storage

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

func certPeer(name string) sessions.Peer {
	return sessions.Peer{Address: "192.0.2.1:4000", Certificate: &sessions.PeerCertificate{
		Subject: "CN=" + name, DNSNames: []string{name},
	}}
}

func TestSessionRecordKeepsTheClientThatOpenedIt(t *testing.T) {
	cfg := eventTestConfig(t)
	accept := createTestAcceptMessage()
	s, err := NewSession(uuid.NewV4(), accept, cfg, WithPeer(certPeer("web1")))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
	send(t, s, outputMsg("REPLAYED-OUTPUT\n"))
	logID, dir := s.logID, s.sessionDir
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadFile: %v", err)
		}
		return string(data)
	}
	restart := &pb.RestartMessage{LogId: logID, ResumePoint: &pb.TimeSpec{TvNsec: 1}}

	before := read("log.json") + read("events.jsonl") + read("timing")
	for name, opts := range map[string][]Option{
		"another certificate": {WithPeer(certPeer("web2"))},
		"no certificate":      {WithPeer(sessions.Peer{Address: "192.0.2.1:4000"})},
		"nothing said":        nil,
	} {
		if _, err := NewRestartSession(t.Context(), restart, cfg, opts...); !errors.Is(err, sessions.ErrPeerMismatch) {
			t.Errorf("%s: NewRestartSession = %v, want ErrPeerMismatch", name, err)
		}
	}
	if after := read("log.json") + read("events.jsonl") + read("timing"); after != before {
		t.Errorf("a refused restart changed the session:\n%s\nwas\n%s", after, before)
	}

	moved := certPeer("web1")
	moved.Address = "192.0.2.9:9"
	for i := range 2 {
		// The end of what is stored, so that nothing is cut.
		restart.ResumePoint.TvNsec = int32(i + 1)
		r, err := NewRestartSession(t.Context(), restart, cfg, WithPeer(moved))
		if err != nil {
			t.Fatalf("NewRestartSession: %v", err)
		}
		// Rewrites log.json from what was read back.
		send(t, r, outputMsg("more\n"))
		if err := r.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	var record struct {
		Peer sessions.Peer `json:"server_peer"`
	}
	if err := json.Unmarshal([]byte(read("log.json")), &record); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if record.Peer.Address != "192.0.2.1:4000" || record.Peer.Certificate == nil || record.Peer.Certificate.Subject != "CN=web1" {
		t.Errorf("log.json server_peer = %+v, want the client that opened the session", record.Peer)
	}
	if got := strings.Count(read("events.jsonl"), "192.0.2.9:9"); got != 2 {
		t.Errorf("events.jsonl names the resuming client %d times, want 2:\n%s", got, read("events.jsonl"))
	}

	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	replayed, err := exec.CommandContext(t.Context(), sudoreplay, "-m", "0.001",
		"-d", filepath.Dir(dir), filepath.Base(dir)).CombinedOutput()
	if err != nil || !strings.Contains(string(replayed), "REPLAYED-OUTPUT") {
		t.Errorf("sudoreplay cannot replay the session: %v, output %q", err, replayed)
	}
	list, err := exec.CommandContext(t.Context(), sudoreplay, "-d", cfg.LogDirectory, "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(list), "TSID=") {
		t.Errorf("sudoreplay -l: %v, output %q, want the session listed", err, list)
	}
}

func TestEventOnlyRecordKeepsTheClient(t *testing.T) {
	cfg := eventTestConfig(t)
	accept := createTestAcceptMessage()
	accept.ExpectIobufs = false
	s, err := NewEventSession(uuid.NewV4(), accept, cfg, WithPeer(certPeer("web1")))
	if err != nil {
		t.Fatalf("NewEventSession: %v", err)
	}
	dir := s.sessionDir
	send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: 0}}})
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "log.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(data), `"CN=web1"`) || !strings.Contains(string(data), `"exit_value"`) {
		t.Errorf("log.json = %s, want the client and the exit", data)
	}
}
