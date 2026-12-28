package connection

import (
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// A delay or window size goes into the timing file as sent, and sudoreplay
// stops at the first line it cannot parse, hiding the rest of the session.

var badTimeSpecs = map[string]*pb.TimeSpec{
	"missing":                  nil,
	"negative seconds":         {TvSec: -100},
	"least seconds":            {TvSec: math.MinInt64},
	"negative nanoseconds":     {TvNsec: -5},
	"both negative":            {TvSec: -100, TvNsec: -5},
	"a second of nanoseconds":  {TvNsec: 1_000_000_000},
	"most nanoseconds":         {TvNsec: math.MaxInt32},
	"negative nanos after one": {TvSec: 1, TvNsec: -1},
}

var delayBearing = map[string]func(*pb.TimeSpec) *pb.ClientMessage{
	"ttyin": func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: &pb.IoBuffer{Delay: d, Data: []byte("x")}}}
	},
	"ttyout": func(d *pb.TimeSpec) *pb.ClientMessage { return ttyoutOf(d, "x") },
	"stdin": func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdinBuf{StdinBuf: &pb.IoBuffer{Delay: d, Data: []byte("x")}}}
	},
	"stdout": func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: &pb.IoBuffer{Delay: d, Data: []byte("x")}}}
	},
	"stderr": func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_StderrBuf{StderrBuf: &pb.IoBuffer{Delay: d, Data: []byte("x")}}}
	},
	"winsize": func(d *pb.TimeSpec) *pb.ClientMessage { return winsizeOf(d, 24, 80) },
	"suspend": func(d *pb.TimeSpec) *pb.ClientMessage { return suspendOf(d, "STOP") },
}

func exitAfter(runTime *pb.TimeSpec) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{RunTime: runTime}}}
}

func outOfRangeMessages() map[string]*pb.ClientMessage {
	msgs := map[string]*pb.ClientMessage{}
	for valueName, value := range badTimeSpecs {
		for msgName, build := range delayBearing {
			msgs[msgName+" delay "+valueName] = build(value)
		}
		if value != nil { // run_time is optional
			msgs["run_time "+valueName] = exitAfter(value)
		}
	}
	delay := &pb.TimeSpec{TvSec: 1}
	for name, size := range map[string]int32{
		"negative": -1, "least": math.MinInt32, "above 16 bits": 65536, "most": math.MaxInt32,
	} {
		msgs["rows "+name] = winsizeOf(delay, size, 80)
		msgs["cols "+name] = winsizeOf(delay, 24, size)
	}
	return msgs
}

// readTiming returns what the only session below dir has in its timing file.
func readTiming(t *testing.T, dir string) string {
	t.Helper()
	for path, content := range storedFiles(t, dir) {
		if filepath.Base(path) == "timing" {
			return content
		}
	}
	t.Fatalf("no timing file below %s", dir)
	return ""
}

func TestOutOfRangeDelaysAndSizesWriteNothing(t *testing.T) {
	for name, msg := range outOfRangeMessages() {
		for _, mode := range []string{"local", "relay"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				dir := t.TempDir()
				lh := startHandler(t, validationConfig(t, mode, dir), nil)
				lh.send(t, openingAccept(ioOpen))
				lh.reply(t)
				lh.send(t, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "good"))
				if lh.reply(t).GetCommitPoint() == nil {
					t.Fatal("no commit point for the good buffer")
				}

				// A message that is wrongly accepted is not answered at once.
				// Fail promptly, not at the suite's timeout.
				if err := lh.conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatalf("SetDeadline: %v", err)
				}
				lh.send(t, msg)
				if reply := lh.reply(t); reply.GetError() == "" {
					t.Errorf("reply = %v, want an error", reply)
				}
				lh.expectClosed(t)
				lh.expectReturned(t)

				if mode == "relay" {
					if got := journalled(t, dir); len(got) != 2 {
						t.Errorf("journal holds %d records, want the accept and the good buffer", len(got))
					}
					return
				}
				if got, want := readTiming(t, dir), "4 1.000000000 4\n"; got != want {
					t.Errorf("timing = %q, want %q", got, want)
				}
				for path, content := range storedFiles(t, dir) {
					if filepath.Base(path) == "log.json" && strings.Contains(content, "run_time") {
						t.Errorf("log.json records the refused exit: %s", content)
					}
				}
			})
		}
	}
}

// Elapsed time is a sum of client-supplied delays. It must stop at the largest
// value rather than wrap, in the commit point of either mode.
func TestElapsedTimeSaturates(t *testing.T) {
	most := &pb.TimeSpec{TvSec: math.MaxInt64, TvNsec: 999999999}
	for _, mode := range []string{"local", "relay"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			lh := startHandler(t, validationConfig(t, mode, dir), nil)
			lh.send(t, openingAccept(ioOpen))
			lh.reply(t)
			lh.send(t, winsizeOf(most, 24, 80))
			lh.send(t, suspendOf(most, "STOP"))
			lh.send(t, winsizeOf(&pb.TimeSpec{TvSec: 5}, 24, 80))
			lh.send(t, exitOf(0, ""))

			commit := lh.reply(t).GetCommitPoint()
			want := &pb.TimeSpec{TvSec: math.MaxInt64 / 1_000_000_000, TvNsec: math.MaxInt64 % 1_000_000_000}
			if commit.GetTvSec() != want.TvSec || commit.GetTvNsec() != want.TvNsec {
				t.Errorf("commit point = %v, want %v", commit, want)
			}
		})
	}
}
