// SPDX-License-Identifier: Apache-2.0
// Filename: internal/api/sensitive_fields_test.go
package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/connection"
	"sudosrv/internal/protocol"
	"sudosrv/internal/sessions"
	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"
)

type client struct {
	conn     net.Conn
	proc     protocol.Processor
	returned chan struct{}
}

// connect runs a real Handler that registers its sessions in reg.
func connect(t *testing.T, cfg *config.Config, reg *sessions.Registry) *client {
	t.Helper()
	near, far := net.Pipe()
	if err := near.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	c := &client{conn: near, proc: protocol.NewProcessor(near, near), returned: make(chan struct{})}
	// Tests wait for the commit point of a record to know that it is stored,
	// which takes two ticks of the handler's timer.
	h := connection.NewHandlerWithContext(connection.WithCommitInterval(t.Context(), 10*time.Millisecond), far, cfg, reg)
	go func() {
		defer close(c.returned)
		h.Handle()
	}()
	t.Cleanup(c.hangUp)
	return c
}

func (c *client) hangUp() {
	_ = c.conn.Close()
	<-c.returned
}

// exchange sends msg and returns the reply to it.
func (c *client) exchange(t *testing.T, msg *pb.ClientMessage) *pb.ServerMessage {
	t.Helper()
	c.send(t, msg)
	reply, err := c.proc.ReadServerMessage()
	if err != nil {
		t.Fatalf("ReadServerMessage: %v", err)
	}
	if reply.GetError() != "" {
		t.Fatalf("server: %s", reply.GetError())
	}
	return reply
}

func (c *client) send(t *testing.T, msg *pb.ClientMessage) {
	t.Helper()
	if err := c.proc.WriteClientMessage(msg); err != nil {
		t.Fatalf("WriteClientMessage: %v", err)
	}
}

func text(key, value string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: value}}
}

func list(key string, values ...string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: values}}}
}

func ttyout() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvSec: 1}, Data: []byte("x"),
	}}}
}

// newestSessionID is the session_id of the first session listed.
func newestSessionID(t *testing.T, listing string) string {
	t.Helper()
	var out struct {
		Sessions []sessionSummary `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(listing), &out); err != nil || len(out.Sessions) == 0 {
		t.Fatalf("no session listed: %v: %s", err, listing)
	}
	return out.Sessions[0].SessionID
}

// requireStorageUUID checks that a response holds the storage UUID only when
// sensitive fields are exposed, and then under its own name.
func requireStorageUUID(t *testing.T, where, body, id string, expose bool) {
	t.Helper()
	if expose {
		if !strings.Contains(body, `"storage_uuid":"`+id+`"`) {
			t.Errorf("%s does not give the storage UUID %s: %s", where, id, body)
		}
		return
	}
	if strings.Contains(body, "storage_uuid") || strings.Contains(body, id) ||
		strings.Contains(body, strings.ReplaceAll(id, "-", "")) {
		t.Errorf("%s gives away the storage UUID %s: %s", where, id, body)
	}
}

func TestSessionResponsesOmitWhatIsSensitive(t *testing.T) {
	environment := []string{"ENVSECRET-run", "ENVSECRET-submit", "ENVSECRET-override", "ENVSECRET-custom"}
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: &pb.TimeSpec{TvSec: 1}, ExpectIobufs: true,
		InfoMsgs: []*pb.InfoMessage{
			text("submituser", "alice"), text("submithost", "web1"), text("runuser", "root"),
			text("command", "/bin/sh"), list("runargv", "/bin/sh", "ARGV-marker"),
			list("runenv", environment[0]), list("submitenv", environment[1]),
			list("runenv_override", environment[2]), text("MY_ENVIRONMENT", environment[3]),
		},
	}}}

	for _, mode := range []string{"local", "relay"} {
		for _, expose := range []bool{false, true} {
			name := mode + map[bool]string{false: "/default", true: "/exposed"}[expose]
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				cfg := &config.Config{
					Server:       config.ServerConfig{Mode: mode},
					LocalStorage: config.LocalStorageConfig{LogDirectory: dir, IologDir: dir + "/%{user}", IologFile: "%{seq}", IologMode: 0600},
					Relay: config.RelayConfig{
						RelayCacheDirectory: dir, UpstreamHost: "127.0.0.1:1",
						ConnectTimeout: time.Second, MaxReconnectInterval: time.Second,
					},
				}
				reg := sessions.NewRegistry()
				srv, err := NewServer(config.APIConfig{
					ListenAddress: "127.0.0.1:0", AuthToken: testToken, ExposeSensitiveFields: expose,
				}, reg)
				if err != nil {
					t.Fatalf("NewServer: %v", err)
				}

				opener := connect(t, cfg, reg)
				logID := opener.exchange(t, accept).GetLogId()
				id, _, err := storage.DecodeLogID(logID)
				if err != nil {
					t.Fatalf("DecodeLogID: %v", err)
				}
				opener.exchange(t, ttyout())

				get := func(path string) (int, string) {
					rec := serve(t, srv, http.MethodGet, path, "Bearer "+testToken)
					if !json.Valid(rec.Body.Bytes()) {
						t.Fatalf("%s is not JSON: %q", path, rec.Body)
					}
					return rec.Code, rec.Body.String()
				}
				_, listing := get("/api/v1/sessions")
				name := newestSessionID(t, listing)
				code, detail := get("/api/v1/sessions/" + name)
				if code != http.StatusOK {
					t.Fatalf("detail: %d %s", code, detail)
				}
				for where, body := range map[string]string{"list": listing, "detail": detail} {
					if strings.Contains(body, logID) || strings.Contains(body, "log_id") {
						t.Errorf("%s gives away the log_id %s: %s", where, logID, body)
					}
					requireStorageUUID(t, where, body, id.String(), expose)
				}
				for _, value := range environment {
					if strings.Contains(detail, value) != expose {
						t.Errorf("detail holds %s: %v, want %v", value, !expose, expose)
					}
					if strings.Contains(listing, value) {
						t.Errorf("list holds %s", value)
					}
				}
				if !strings.Contains(detail, "ARGV-marker") {
					t.Errorf("detail lost argv: %s", detail)
				}
				if strings.Contains(listing, dir) || strings.Contains(detail, dir) != expose {
					t.Errorf("paths under %s: want them in detail %v, never in the list\n%s\n%s", dir, expose, listing, detail)
				}
				pathKey := map[string]string{"local": `"session_dir"`, "relay": `"cache_file"`}[mode]
				if strings.Contains(detail, pathKey) != expose {
					t.Errorf("detail has %s: %v, want %v", pathKey, !expose, expose)
				}
				for what, other := range map[string]string{"log_id": url.PathEscape(logID), "UUID": id.String()} {
					if code, body := get("/api/v1/sessions/" + other); code != http.StatusNotFound {
						t.Errorf("lookup by %s: %d %s, want 404", what, code, body)
					}
				}

				// A resumed session is registered under its log_id.
				opener.hangUp()
				resumer := connect(t, cfg, reg)
				resumer.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{
					LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: 1},
				}}})
				if mode == "local" {
					if _, err := resumer.proc.ReadServerMessage(); err != nil {
						t.Fatalf("ReadServerMessage: %v", err)
					}
				}
				resumer.exchange(t, ttyout())
				_, listing = get("/api/v1/sessions")
				resumed := newestSessionID(t, listing)
				if resumed == name {
					t.Errorf("the resumed session has the identifier of the one it resumes: %s", name)
				}
				code, detail = get("/api/v1/sessions/" + resumed)
				if code != http.StatusOK || !strings.Contains(detail, `"event_type":"restart"`) {
					t.Errorf("detail of the resumed session: %d %s", code, detail)
				}
				if strings.Contains(listing+detail, logID) {
					t.Errorf("a resumed session gives away its log_id:\n%s\n%s", listing, detail)
				}
				requireStorageUUID(t, "resumed list", listing, id.String(), expose)
				requireStorageUUID(t, "resumed detail", detail, id.String(), expose)
			})
		}
	}
}
