// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"

	"uuid"
)

// everyString returns the strings in a decoded JSON value, keys included.
func everyString(value any) []string {
	var out []string
	switch v := value.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, element := range v {
			out = append(out, everyString(element)...)
		}
	case map[string]any:
		for key, element := range v {
			out = append(append(out, key), everyString(element)...)
		}
	}
	return out
}

// logIDsFrom returns the log_ids that can be computed from text read as the 16
// bytes of a storage UUID: the UUID alone, as in relay mode, and with the path
// of the default local layout.
func logIDsFrom(text string) []string {
	raw, err := hex.DecodeString(strings.ReplaceAll(text, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil
	}
	var id uuid.UUID
	copy(id[:], raw)
	digits := hex.EncodeToString(raw)
	path := digits[0:2] + "/" + digits[2:4] + "/" + digits[4:6] + "/" + id.String()
	return []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(append(raw, path...)),
	}
}

// resumes reports whether the server takes a RestartMessage for logID.
func resumes(t *testing.T, cfg *config.Config, reg *sessions.Registry, logID string) bool {
	t.Helper()
	c := connect(t, cfg, reg)
	c.send(t, &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{
		LogId: logID, ResumePoint: &pb.TimeSpec{TvSec: 1},
	}}})
	// A relay answers nothing until there is something to commit. The write
	// fails if the server has refused the restart and closed.
	var writer sync.WaitGroup
	writer.Go(func() { _ = c.proc.WriteClientMessage(ttyout()) })
	reply, err := c.proc.ReadServerMessage()
	if err != nil {
		t.Fatalf("ReadServerMessage: %v", err)
	}
	c.hangUp()
	writer.Wait()
	return reply.GetError() == ""
}

// The log_id resumes a session and is computed from its storage UUID, so
// nothing the API returns by default may lead to it.
func TestNothingTheAPIReturnsByDefaultResumesASession(t *testing.T) {
	for _, mode := range []string{"local", "relay"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{
				Server:       config.ServerConfig{Mode: mode},
				LocalStorage: config.LocalStorageConfig{LogDirectory: dir, IologMode: 0600},
				Relay: config.RelayConfig{
					RelayCacheDirectory: dir, UpstreamHost: "127.0.0.1:1",
					ConnectTimeout: time.Second, MaxReconnectInterval: time.Second,
				},
			}
			reg := sessions.NewRegistry()
			srv, err := NewServer(config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken}, reg)
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			victim := connect(t, cfg, reg)
			logID := victim.exchange(t, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
				SubmitTime: &pb.TimeSpec{TvSec: 1}, ExpectIobufs: true,
				InfoMsgs: []*pb.InfoMessage{
					text("submituser", "alice"), text("submithost", "web1"), text("runuser", "root"),
					text("command", "/bin/sh"), list("runargv", "/bin/sh"),
				},
			}}}).GetLogId()
			victim.exchange(t, ttyout())

			get := func(path string) any {
				rec := serve(t, srv, http.MethodGet, path, "Bearer "+testToken)
				var body any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK {
					t.Fatalf("%s: %d %v %s", path, rec.Code, err, rec.Body)
				}
				return body
			}
			listing := get("/api/v1/sessions")
			snapshot := reg.Snapshot()
			if len(snapshot) != 1 {
				t.Fatalf("%d sessions registered, want 1", len(snapshot))
			}
			returned := everyString(listing)
			returned = append(returned, everyString(get("/api/v1/sessions/"+snapshot[0].APIID))...)
			victim.hangUp()

			tried := 0
			for _, value := range returned {
				for _, guess := range logIDsFrom(value) {
					tried++
					if guess == logID || resumes(t, cfg, reg, guess) {
						t.Errorf("a log_id computed from %q resumes the session", value)
					}
				}
			}
			if tried == 0 {
				t.Errorf("nothing returned reads as 16 bytes, not even the session_id: %q", returned)
			}

			// The controls: the storage UUID does lead to the log_id, and the
			// log_id does resume.
			computed := false
			for _, guess := range logIDsFrom(snapshot[0].SessionUUID.String()) {
				computed = computed || guess == logID
			}
			if !computed {
				t.Errorf("the log_id %s is no longer computed from the UUID this way", logID)
			}
			if !resumes(t, cfg, reg, logID) {
				t.Error("the real log_id resumes nothing, so the guesses above prove nothing")
			}
		})
	}
}
