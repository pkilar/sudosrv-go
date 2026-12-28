// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/info_rules_test.go

//go:build unix

package storage

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"uuid"

	pb "sudosrv/pkg/sudosrv_proto"
)

// acceptSending is the test accept with every entry under info's key replaced
// by info.
func acceptSending(info *pb.InfoMessage) *pb.AcceptMessage {
	accept := createTestAcceptMessage()
	accept.InfoMsgs = append(slices.DeleteFunc(accept.InfoMsgs, func(m *pb.InfoMessage) bool {
		return m.GetKey() == info.GetKey()
	}), info)
	return accept
}

func numInfoMsg(key string, value int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numval{Numval: value}}
}

// Each of these, stored as it was sent, makes sudoreplay 1.9.17p2 give up on
// log.json: the session neither replays nor shows in the list. Both kinds of
// session refuse it and write nothing.
func TestInfoThatWouldHideASessionIsRefused(t *testing.T) {
	for name, info := range map[string]*pb.InfoMessage{
		"exit_value string":  strInfoMsg("exit_value", "x"),
		"dumped_core string": strInfoMsg("dumped_core", "x"),
		"run_time string":    strInfoMsg("run_time", "x"),
		"signal number":      numInfoMsg("signal", 1),
		"iolog_offset":       strInfoMsg("iolog_offset", "x"),
		"server_compressed":  strInfoMsg("server_compressed", "no"),
		"key cut by a NUL":   strInfoMsg("columns\x00x", "wide"),
	} {
		t.Run(name, func(t *testing.T) {
			for _, expectIO := range []bool{true, false} {
				cfg := eventTestConfig(t)
				accept := acceptSending(info)
				accept.ExpectIobufs = expectIO
				var err error
				if expectIO {
					_, err = NewSession(uuid.NewV4(), accept, cfg)
				} else {
					_, err = NewEventSession(uuid.NewV4(), accept, cfg)
				}
				if err == nil {
					t.Errorf("expect_iobufs=%t: the accept was stored", expectIO)
				}
				if entries, err := os.ReadDir(cfg.LogDirectory); err != nil || len(entries) != 0 {
					t.Errorf("expect_iobufs=%t: log directory holds %v (err %v)", expectIO, entries, err)
				}
			}
		})
	}
}

// What is accepted, however odd, stays readable: sudoreplay lists the session
// and replays it.
func TestAcceptedInfoStaysReadableBySudoreplay(t *testing.T) {
	sudoreplay, err := exec.LookPath("sudoreplay")
	if err != nil {
		t.Skip("sudoreplay is not installed")
	}
	// Characters encoding/json writes as escapes, among them the two it
	// escapes that sudo's parser does not decode.
	odd := "a\x00b\x01\n\t\"\\<>&\xe2\x80\xa8\xe2\x80\xa9\xf0\x9f\x98\x80"
	for name, info := range map[string]*pb.InfoMessage{
		"largest lines":        numInfoMsg("lines", math.MaxInt32),
		"largest columns":      numInfoMsg("columns", math.MaxInt32),
		"largest runuid":       numInfoMsg("runuid", math.MaxUint32-1),
		"empty runargv":        {Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{}}},
		"empty runenv":         {Key: "runenv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{}}},
		"odd key":              strInfoMsg(strings.ReplaceAll(odd, "\x00", ""), "v"),
		"odd value":            strInfoMsg("logsh_session", odd),
		"odd command":          strInfoMsg("command", "/bin/"+odd),
		"longest key":          strInfoMsg(strings.Repeat("k", 255), "v"),
		"extreme numbers":      numInfoMsg("x", math.MinInt64),
		"unknown number list":  numListInfo("rungids", 0, math.MaxInt64),
		"unknown without data": {Key: "nothing"},
		// Left out of the record rather than refused.
		"lines negative":  numInfoMsg("lines", -1),
		"columns string":  strInfoMsg("columns", "wide"),
		"runenv number":   numInfoMsg("runenv", 1),
		"runcwd list":     {Key: "runcwd", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{}}},
		"ttyname unset":   {Key: "ttyname"},
		"runuid past max": numInfoMsg("runuid", math.MaxInt64),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := eventTestConfig(t)
			accept := acceptSending(info)
			s, err := NewSession(uuid.NewV4(), accept, cfg)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			send(t, s, &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
			send(t, s, outputMsg("REPLAYED-OUTPUT\n"))
			// Left unfinished, so that nothing is overwritten by an exit.
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			replayed, err := exec.CommandContext(t.Context(), sudoreplay, "-m", "0.001",
				"-d", filepath.Dir(s.sessionDir), filepath.Base(s.sessionDir)).CombinedOutput()
			if err != nil || !strings.Contains(string(replayed), "REPLAYED-OUTPUT") {
				t.Errorf("sudoreplay cannot replay the session: %v, output %q", err, replayed)
			}
			list, err := exec.CommandContext(t.Context(), sudoreplay, "-d", cfg.LogDirectory, "-l").CombinedOutput()
			if err != nil || !strings.Contains(string(list), "TSID=") {
				t.Errorf("sudoreplay -l: %v, output %q, want the session listed", err, list)
			}
		})
	}
}
