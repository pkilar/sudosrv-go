package connection

import (
	"io/fs"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	"sudosrv/internal/relay"
	"sudosrv/internal/storage"
	pb "sudosrv/pkg/sudosrv_proto"
)

// The relay acknowledges a record long before the central server sees it, so it
// has to refuse exactly what that server would refuse. These tests hold the two
// modes to one answer.

// opening is what a connection has sent before the message under test.
type opening int

const (
	nothingOpen opening = iota
	ioOpen
	eventOpen
)

func validInfo(extra ...*pb.InfoMessage) []*pb.InfoMessage {
	return append([]*pb.InfoMessage{
		strInfo("submituser", "alice"), strInfo("submithost", "web1"),
		strInfo("runuser", "root"), strInfo("command", "/bin/sh"), listInfo("runargv", "/bin/sh"),
	}, extra...)
}

// infoWith is validInfo with the value of key replaced, or removed.
func infoWith(key string, replacement *pb.InfoMessage) []*pb.InfoMessage {
	info := slices.DeleteFunc(validInfo(), func(i *pb.InfoMessage) bool { return i.GetKey() == key })
	if replacement != nil {
		info = append(info, replacement)
	}
	return info
}

func numInfo(key string, v int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numval{Numval: v}}
}

func acceptOf(at *pb.TimeSpec, expectIO bool, info []*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime: at, ExpectIobufs: expectIO, InfoMsgs: info,
	}}}
}

func rejectOf(at *pb.TimeSpec, reason string, info []*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
		SubmitTime: at, Reason: reason, InfoMsgs: info,
	}}}
}

func alertOf(at *pb.TimeSpec, reason string, info []*pb.InfoMessage) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: at, Reason: reason, InfoMsgs: info,
	}}}
}

func ttyoutOf(delay *pb.TimeSpec, data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{Delay: delay, Data: []byte(data)}}}
}

func winsizeOf(delay *pb.TimeSpec, rows, cols int32) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{Delay: delay, Rows: rows, Cols: cols}}}
}

func suspendOf(delay *pb.TimeSpec, signal string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: delay, Signal: signal}}}
}

func exitOf(value int32, signal string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{ExitValue: value, Signal: signal}}}
}

var at = &pb.TimeSpec{TvSec: 1700000000}

type validationCase struct {
	open opening
	msg  *pb.ClientMessage
}

func invalidMessages() map[string]validationCase {
	long := func(n int) string { return strings.Repeat("a", n) }
	cases := map[string]validationCase{
		"accept without submit_time":    {nothingOpen, acceptOf(nil, true, validInfo())},
		"event accept without time":     {nothingOpen, acceptOf(nil, false, validInfo())},
		"accept without info":           {nothingOpen, acceptOf(at, true, nil)},
		"accept with empty command":     {nothingOpen, acceptOf(at, true, infoWith("command", strInfo("command", "")))},
		"accept with numeric command":   {nothingOpen, acceptOf(at, true, infoWith("command", numInfo("command", 1)))},
		"accept user too long":          {nothingOpen, acceptOf(at, true, infoWith("submituser", strInfo("submituser", long(protocol.LoginNameMax+1))))},
		"accept user of dots":           {nothingOpen, acceptOf(at, true, infoWith("submituser", strInfo("submituser", "..")))},
		"accept runuser of dots":        {nothingOpen, acceptOf(at, false, infoWith("runuser", strInfo("runuser", "..")))},
		"accept command ending in dots": {nothingOpen, acceptOf(at, true, infoWith("command", strInfo("command", "/bin/..")))},
		"reject without submit_time":    {nothingOpen, rejectOf(nil, "no", validInfo())},
		"reject without reason":         {nothingOpen, rejectOf(at, "", validInfo())},
		"reject without info":           {nothingOpen, rejectOf(at, "no", nil)},
		"reject without runuser":        {nothingOpen, rejectOf(at, "no", infoWith("runuser", nil))},
		"alert without alert_time":      {nothingOpen, alertOf(nil, "r", nil)},
		"alert without reason":          {nothingOpen, alertOf(at, "", nil)},
		"alert with partial info":       {nothingOpen, alertOf(at, "r", infoWith("submithost", nil))},
		"restart without log_id":        {nothingOpen, &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{ResumePoint: at}}}},
		"restart without resume_point":  {nothingOpen, &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{LogId: "x"}}}},
		"sub-command accept no time":    {ioOpen, acceptOf(nil, false, validInfo())},
		"sub-command accept no user":    {ioOpen, acceptOf(at, false, infoWith("submituser", nil))},
		"sub-command reject no reason":  {ioOpen, rejectOf(at, "", validInfo())},
		"in-session alert no time":      {ioOpen, alertOf(nil, "r", nil)},
		"in-session alert oversized":    {eventOpen, alertOf(at, "r", validInfo(strInfo("ttyname", long(protocol.PathMax+1))))},
		"empty frame in session":        {ioOpen, &pb.ClientMessage{}},
		"empty frame in event session":  {eventOpen, &pb.ClientMessage{}},
		"buffer without delay":          {ioOpen, ttyoutOf(nil, "x")},
		"buffer without data":           {ioOpen, ttyoutOf(&pb.TimeSpec{}, "")},
		"winsize without delay":         {ioOpen, winsizeOf(nil, 1, 1)},
		"suspend without delay":         {ioOpen, suspendOf(nil, "STOP")},
		"suspend with signal KILL":      {ioOpen, suspendOf(&pb.TimeSpec{}, "KILL")},
		"suspend with prefixed signal":  {ioOpen, suspendOf(&pb.TimeSpec{}, "SIGSTOP")},
		"negative exit value":           {ioOpen, exitOf(-1, "")},
		"exit signal too long":          {ioOpen, exitOf(1, "ABCDEFGHIJK")},
		"exit signal in lower case":     {eventOpen, exitOf(1, "kill")},
		"buffer in an event session":    {eventOpen, ttyoutOf(&pb.TimeSpec{}, "x")},
		"winsize in an event session":   {eventOpen, winsizeOf(&pb.TimeSpec{}, 1, 1)},
		"suspend in an event session":   {eventOpen, suspendOf(&pb.TimeSpec{}, "STOP")},
	}
	maps.Copy(cases, infoRuleCases())
	return cases
}

func validMessages() map[string]validationCase {
	long := func(n int) string { return strings.Repeat("a", n) }
	return map[string]validationCase{
		"accept at every bound": {nothingOpen, acceptOf(&pb.TimeSpec{}, true, []*pb.InfoMessage{
			strInfo("submituser", long(protocol.LoginNameMax)), strInfo("submithost", long(protocol.HostNameMax)),
			strInfo("runuser", "root"), strInfo("command", "/"+long(protocol.PathMax-1)), listInfo("runargv", "/"+long(protocol.PathMax-1)),
			numInfo("runuid", 0), numInfo("rungid", math.MaxUint32-1),
		})},
		"accept with dots inside names": {nothingOpen, acceptOf(at, true, infoWith("submituser", strInfo("submituser", "..a..")))},
		"event-only accept":             {nothingOpen, acceptOf(at, false, validInfo())},
		"reject":                        {nothingOpen, rejectOf(at, "no", validInfo())},
		"reject of a user of dots":      {nothingOpen, rejectOf(at, "no", infoWith("submituser", strInfo("submituser", "..")))},
		"alert without info":            {nothingOpen, alertOf(at, "r", nil)},
		"alert with info":               {nothingOpen, alertOf(at, "r", validInfo())},
		"sub-command accept":            {ioOpen, acceptOf(at, false, validInfo())},
		"sub-command reject":            {eventOpen, rejectOf(at, "no", validInfo())},
		"buffer with no delay to speak": {ioOpen, ttyoutOf(&pb.TimeSpec{}, "x")},
		"buffer at the last nanosecond": {ioOpen, ttyoutOf(&pb.TimeSpec{TvNsec: 999999999}, "x")},
		"winsize of nothing":            {ioOpen, winsizeOf(&pb.TimeSpec{}, 0, 0)},
		"suspend TTOU":                  {ioOpen, suspendOf(&pb.TimeSpec{}, "TTOU")},
		"suspend CONT":                  {ioOpen, suspendOf(&pb.TimeSpec{}, "CONT")},
		"exit":                          {ioOpen, exitOf(0, "")},
		"exit of an event session":      {eventOpen, exitOf(255, "")},
		"exit on a real-time signal":    {ioOpen, exitOf(128, "RTMAX-14")},
	}
}

func openingAccept(open opening) *pb.ClientMessage {
	return acceptOf(at, open == ioOpen, validInfo())
}

func validationConfig(t *testing.T, mode, dir string) *config.Config {
	t.Helper()
	if mode == "local" {
		return &config.Config{
			Server:       config.ServerConfig{Mode: "local"},
			LocalStorage: config.LocalStorageConfig{LogDirectory: dir, IologDir: dir + "/%{user}", IologFile: "%{seq}", IologMode: 0600},
		}
	}
	return relayRecordConfig(deadUpstream(t), dir)
}

// storedFiles returns every file below dir, the sequence counter excepted.
func storedFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "seq" {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return files
}

// requireNothingFromRefused checks that dir holds no trace of anything after
// the accept that opened the connection, or nothing at all without one.
func requireNothingFromRefused(t *testing.T, mode, dir string, open opening) {
	t.Helper()
	if open == nothingOpen {
		if files := storedFiles(t, dir); len(files) != 0 {
			t.Errorf("%s mode stored %v", mode, slices.Collect(maps.Keys(files)))
		}
		return
	}
	if mode == "relay" {
		if got := journalled(t, dir); len(got) != 1 || got[0].GetAcceptMsg() == nil {
			t.Errorf("journal holds %d records, want the accept alone: %v", len(got), got)
		}
		return
	}
	for path, content := range storedFiles(t, dir) {
		switch name := filepath.Base(path); name {
		case "timing", "ttyout":
			if content != "" {
				t.Errorf("%s holds %q", name, content)
			}
		case "log.json":
			if strings.Contains(content, "exit_value") {
				t.Errorf("log.json records an exit: %s", content)
			}
		case "uuid", "log", "stdout", "stderr":
		default:
			t.Errorf("unexpected file %s", path)
		}
	}
}

// isIOMessage reports whether msg belongs to a session's I/O log.
func isIOMessage(msg *pb.ClientMessage) bool {
	switch msg.Type.(type) {
	case *pb.ClientMessage_TtyoutBuf, *pb.ClientMessage_WinsizeEvent, *pb.ClientMessage_SuspendEvent:
		return true
	}
	return false
}

func TestInvalidMessagesAreRefusedAlikeAndNeverStored(t *testing.T) {
	for name, tc := range invalidMessages() {
		for _, mode := range []string{"local", "relay"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				lh := startHandler(t, validationConfig(t, mode, dir), nil)
				if tc.open != nothingOpen {
					lh.send(t, openingAccept(tc.open))
					if tc.open == ioOpen {
						if lh.reply(t).GetLogId() == "" {
							t.Fatal("no log_id for the opening accept")
						}
					}
				}
				lh.send(t, tc.msg)

				reply := lh.reply(t)
				want := "Internal Server Error"
				switch {
				case tc.msg.Type == nil:
					want = wireUnrecognized
				case tc.open == eventOpen && isIOMessage(tc.msg):
					want = wireProtocol
				}
				if got := reply.GetError(); got != want {
					t.Errorf("reply = %v, want the error %q", reply, want)
				}
				lh.expectClosed(t)
				lh.expectReturned(t)
				requireNothingFromRefused(t, mode, dir, tc.open)
			})
		}
	}
}

// decide runs one message through the state machine of a fresh connection and
// reports whether it was taken.
func decide(t *testing.T, cfg *config.Config, tc validationCase) bool {
	t.Helper()
	h := NewHandlerWithContext(t.Context(), &mockConnForRuncwd{}, cfg, nil)
	defer func() {
		if h.session != nil {
			if err := h.session.Close(); err != nil {
				t.Errorf("close session: %v", err)
			}
		}
	}()
	if tc.open != nothingOpen {
		if _, err := h.processMessage(openingAccept(tc.open)); err != nil {
			t.Fatalf("opening accept: %v", err)
		}
	}
	resp, err := h.processMessage(tc.msg)
	return err == nil && resp.GetError() == ""
}

func TestValidEdgeCasesAreAcceptedInBothModes(t *testing.T) {
	for name, tc := range validMessages() {
		for _, mode := range []string{"local", "relay"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				cfg := validationConfig(t, mode, dir)
				if mode == "local" {
					cfg.LocalStorage.IologDir, cfg.LocalStorage.IologFile = "", ""
				}
				if !decide(t, cfg, tc) {
					t.Fatalf("%s was refused", name)
				}
				isRecord := tc.msg.GetExitMsg() == nil
				if mode == "relay" && isRecord {
					want := 1
					if tc.open != nothingOpen {
						want = 2
					}
					if got := journalled(t, dir); len(got) != want {
						t.Errorf("journal holds %d records, want %d", len(got), want)
					}
				}
			})
		}
	}
}

// generatedMessages combines every value of every field of each message type,
// good and bad.
func generatedMessages() []validationCase {
	times := []*pb.TimeSpec{nil, at, {}}
	reasons := []string{"", "why"}
	infos := [][]*pb.InfoMessage{
		nil,
		validInfo(),
		infoWith("command", nil),
		infoWith("submithost", strInfo("submithost", strings.Repeat("h", protocol.HostNameMax+1))),
		infoWith("submituser", strInfo("submituser", "..")),
		validInfo(numInfo("rungid", -5)),
	}
	delays := []*pb.TimeSpec{nil, {}, {TvSec: 3, TvNsec: 4}, {TvSec: -1}, {TvNsec: 1_000_000_000}}
	signals := []string{"", "STOP", "KILL", "kill", "NOTASIGNALNAME"}

	var cases []validationCase
	for _, open := range []opening{nothingOpen, ioOpen, eventOpen} {
		add := func(msg *pb.ClientMessage) { cases = append(cases, validationCase{open, msg}) }
		for _, ts := range times {
			for _, info := range infos {
				add(acceptOf(ts, open == nothingOpen, info))
				for _, reason := range reasons {
					add(rejectOf(ts, reason, info))
					add(alertOf(ts, reason, info))
				}
			}
		}
		if open == nothingOpen {
			// An event-only accept opens a session too.
			for _, ts := range times {
				for _, info := range infos {
					add(acceptOf(ts, false, info))
				}
			}
			continue // the rest is a state machine error before any accept
		}
		add(&pb.ClientMessage{})
		for _, delay := range delays {
			add(ttyoutOf(delay, ""))
			add(ttyoutOf(delay, "x"))
			for _, size := range []int32{-1, 0, 65535, 65536} {
				add(winsizeOf(delay, size, 80))
				add(winsizeOf(delay, 24, size))
			}
			for _, signal := range signals {
				add(suspendOf(delay, signal))
			}
		}
		for _, signal := range signals {
			add(exitOf(0, signal))
			add(exitOf(-2, signal))
		}
		for _, runTime := range delays {
			add(exitAfter(runTime))
		}
	}
	return cases
}

func TestLocalAndRelayModeDecideAlike(t *testing.T) {
	cases := generatedMessages()
	upstream := deadUpstream(t)
	accepted := 0
	for i, tc := range cases {
		local := validationConfig(t, "local", t.TempDir())
		local.LocalStorage.IologDir, local.LocalStorage.IologFile = "", ""
		localTook := decide(t, local, tc)
		relayTook := decide(t, relayRecordConfig(upstream, t.TempDir()), tc)
		if localTook != relayTook {
			t.Errorf("case %d (open %d) %v: local accepted %t, relay accepted %t", i, tc.open, tc.msg, localTook, relayTook)
		}
		if localTook {
			accepted++
		}
	}
	// Guards the test itself: both outcomes have to be well represented.
	if accepted < 20 || len(cases)-accepted < 100 {
		t.Fatalf("%d of %d generated messages accepted", accepted, len(cases))
	}
}

// The handler checks every message first, so this asks the two stores
// themselves, which have to agree without it.
func TestLocalStoreAndRelaySessionDecideAlike(t *testing.T) {
	upstream := deadUpstream(t)
	for i, tc := range generatedMessages() {
		local := &config.LocalStorageConfig{LogDirectory: t.TempDir(), IologMode: 0600}
		cache := t.TempDir()
		remote := &relayRecordConfig(upstream, cache).Relay
		if tc.open == nothingOpen {
			accept := tc.msg.GetAcceptMsg()
			if accept == nil {
				continue // the handler, not the store, keeps a lone reject or alert
			}
			localTook := storeAccepts(t, local, accept)
			r, err := relay.NewSession(t.Context(), uuid.NewV4(), accept, remote, nil)
			if err == nil {
				if cerr := r.Close(); cerr != nil {
					t.Errorf("case %d: close relay session: %v", i, cerr)
				}
			} else if files := storedFiles(t, cache); len(files) != 0 {
				t.Errorf("case %d: relay refused an accept and left %v", i, files)
			}
			if localTook != (err == nil) {
				t.Errorf("case %d: %v: store accepted %t, relay: %v", i, tc.msg, localTook, err)
			}
			continue
		}

		opening := openingAccept(tc.open).GetAcceptMsg()
		var stored SessionHandler
		var err error
		if tc.open == ioOpen {
			stored, err = asSessionHandler(storage.NewSession(uuid.NewV4(), opening, local))
		} else {
			stored, err = asSessionHandler(storage.NewEventSession(uuid.NewV4(), opening, local))
		}
		if err != nil {
			t.Fatalf("local session: %v", err)
		}
		relayed, err := relay.NewSession(t.Context(), uuid.NewV4(), opening, remote, nil)
		if err != nil {
			t.Fatalf("relay session: %v", err)
		}
		if tc.open == ioOpen {
			for _, s := range []SessionHandler{stored, relayed} {
				if _, err := s.HandleClientMessage(openingAccept(tc.open)); err != nil {
					t.Fatalf("replayed accept: %v", err)
				}
			}
		}
		_, localErr := stored.HandleClientMessage(tc.msg)
		_, relayErr := relayed.HandleClientMessage(tc.msg)
		if (localErr == nil) != (relayErr == nil) {
			t.Errorf("case %d (open %d) %v: store: %v, relay: %v", i, tc.open, tc.msg, localErr, relayErr)
		}
		if relayErr != nil {
			if got := journalled(t, cache); len(got) != 1 {
				t.Errorf("case %d: refused message left %d records in the journal", i, len(got))
			}
		}
		for _, s := range []SessionHandler{stored, relayed} {
			if err := s.Close(); err != nil {
				t.Errorf("case %d: close: %v", i, err)
			}
		}
	}
}

func storeAccepts(t *testing.T, cfg *config.LocalStorageConfig, accept *pb.AcceptMessage) bool {
	t.Helper()
	var session SessionHandler
	var err error
	if accept.GetExpectIobufs() {
		session, err = asSessionHandler(storage.NewSession(uuid.NewV4(), accept, cfg))
		if err == nil {
			_, err = session.HandleClientMessage(&pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: accept}})
		}
	} else {
		session, err = asSessionHandler(storage.NewEventSession(uuid.NewV4(), accept, cfg))
	}
	if session != nil {
		if cerr := session.Close(); cerr != nil {
			t.Errorf("close local session: %v", cerr)
		}
	}
	return err == nil
}

func TestRecordRefusedByTheRelayIsNeverJournalled(t *testing.T) {
	for name, tc := range invalidMessages() {
		if tc.msg.GetRejectMsg() == nil && tc.msg.GetAlertMsg() == nil || tc.open != nothingOpen {
			continue
		}
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			cfg := relayRecordConfig(deadUpstream(t), cache)
			if _, err := relay.ForwardRecord(t.Context(), uuid.NewV4(), tc.msg, &cfg.Relay); err == nil {
				t.Error("ForwardRecord took it")
			}
			if files := storedFiles(t, cache); len(files) != 0 {
				t.Errorf("cache holds %v", files)
			}
		})
	}
}

// localUpstream is a local-mode server, applying the rules a real central
// server does.
func localUpstream(t *testing.T, logDir string) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	// Signalled for each connection once all it carried has been handled.
	served := make(chan struct{}, 16)
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				NewHandler(conn, localRejectConfig(logDir)).Handle()
				served <- struct{}{}
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), served
}

// One message the central server would refuse used to park the whole journal
// there, keeping everything recorded after it from the server.
func TestClientCannotGetAJournalRejectedUpstream(t *testing.T) {
	refused := map[string]*pb.ClientMessage{
		"empty frame":            {},
		"bad suspend signal":     suspendOf(&pb.TimeSpec{}, "KILL"),
		"winsize without delay":  winsizeOf(nil, 1, 1),
		"sub-command without id": acceptOf(at, false, nil),
		"negative exit value":    exitOf(-1, ""),
	}
	for name, msg := range refused {
		t.Run(name, func(t *testing.T) {
			logDir, cache := t.TempDir(), t.TempDir()
			upstream, served := localUpstream(t, logDir)
			cfg := relayRecordConfig(upstream, cache)
			lh := startHandler(t, cfg, nil)
			lh.send(t, openingAccept(ioOpen))
			lh.reply(t)
			lh.send(t, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "BEFORE"))
			if lh.reply(t).GetCommitPoint() == nil {
				t.Fatal("no commit point for the output")
			}
			lh.send(t, msg)
			if reply := lh.reply(t); reply.GetError() == "" {
				t.Fatalf("reply = %v, want an error", reply)
			}
			lh.expectClosed(t)
			lh.expectReturned(t)

			// The session never ended, so its journal is sent at the next
			// startup and then kept as incomplete.
			if err := relay.RecoverOrphans(t.Context(), &cfg.Relay); err != nil {
				t.Fatalf("RecoverOrphans: %v", err)
			}
			for _, entry := range journalFiles(cacheEntries(t, cache)) {
				if !strings.HasSuffix(entry, relay.IncompleteSuffix) {
					t.Errorf("journal left as %s, want it delivered as far as it goes", entry)
				}
			}
			// Nothing answers for an unfinished session, so the upstream may
			// still be writing what it was sent.
			select {
			case <-served:
			case <-time.After(10 * time.Second):
				t.Fatal("the upstream did not finish with the session")
			}
			var output []string
			for path, content := range storedFiles(t, logDir) {
				if filepath.Base(path) == "ttyout" {
					output = append(output, content)
				}
			}
			if !slices.Equal(output, []string{"BEFORE"}) {
				t.Errorf("upstream holds output %q, want what was acknowledged", output)
			}
		})
	}
}
