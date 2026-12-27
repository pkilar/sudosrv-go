// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	pb "sudosrv/pkg/sudosrv_proto"
)

// textFields is every place a string from the file is printed, each as a
// message holding s there.
func textFields() map[string]func(s string) *pb.ClientMessage {
	info := func(key string) func(string) *pb.ClientMessage {
		return func(s string) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
				InfoMsgs: []*pb.InfoMessage{{Key: key, Value: &pb.InfoMessage_Strval{Strval: s}}},
			}}}
		}
	}
	return map[string]func(string) *pb.ClientMessage{
		"command": info("command"),
		"ttyname": info("ttyname"),
		"lines":   info("lines"),
		"columns": info("columns"),
		"suspend signal": func(s string) *pb.ClientMessage {
			// Long enough a delay to be listed in the summary as well.
			return &pb.ClientMessage{Type: &pb.ClientMessage_SuspendEvent{
				SuspendEvent: &pb.CommandSuspend{Delay: spec(2 * time.Second), Signal: s},
			}}
		},
		"exit signal": func(s string) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{Signal: s}}}
		},
		"restart log_id": func(s string) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_RestartMsg{RestartMsg: &pb.RestartMessage{LogId: s}}}
		},
		"alert reason": func(s string) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{Reason: s}}}
		},
		"buffer": func(s string) *pb.ClientMessage {
			return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{
				TtyoutBuf: &pb.IoBuffer{Delay: spec(2 * time.Second), Data: []byte(s)},
			}}
		},
	}
}

// requireTerminalSafe fails if out holds anything a terminal would act on
// rather than show, newlines aside.
func requireTerminalSafe(t *testing.T, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Errorf("output is not valid UTF-8: %q", out)
	}
	for _, r := range out {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("output holds %U: %q", r, out)
			return
		}
	}
}

func TestDumpEscapesTextFromTheFile(t *testing.T) {
	hostile := map[string]string{
		"escape sequence":  "x\x1b[2J\x1b]0;owned\x07",
		"carriage return":  "x\rforged",
		"line feed":        "x\nforged",
		"forged row":       "x\n    9      0.000        0.000 exit            0  exit_value=0",
		"invalid UTF-8":    "x\xff\xfe\xc3",
		"8-bit CSI byte":   "x\x9b2J",
		"C1 CSI":           "x\U0000009b2J",
		"DEL":              "x\x7f\x7f",
		"NUL and tab":      "x\x00\ty",
		"backspace":        "rm -rf /\b\b\b\b\b\b\b\bls",
		"line separator":   "x\U00002028y\U00002029z",
		"direction change": "x\U0000202ey",
	}
	for field, message := range textFields() {
		var benign bytes.Buffer
		dump(journal(t, message("ok")), &benign, true)
		lines := strings.Count(benign.String(), "\n")

		for name, payload := range hostile {
			t.Run(field+"/"+name, func(t *testing.T) {
				var out bytes.Buffer
				res := dump(journal(t, message(payload)), &out, true)
				if res.err != nil {
					t.Fatalf("dump: %v", res.err)
				}
				requireTerminalSafe(t, out.String())
				if got := strings.Count(out.String(), "\n"); got != lines {
					t.Errorf("%d lines of output, want %d:\n%s", got, lines, out.String())
				}
			})
		}
	}
}

func TestDumpLeavesPrintableTextUnchanged(t *testing.T) {
	for _, s := range []string{"SIGTSTP", "/dev/pts/8", "Grüße-日本", "a,b;c:d[e]{f}"} {
		if got := printable(s); got != s {
			t.Errorf("printable(%q) = %s, want it unchanged", s, got)
		}
		for field, message := range textFields() {
			if field == "command" || field == "buffer" {
				continue // command is always quoted; a buffer is a byte preview.
			}
			var out bytes.Buffer
			dump(journal(t, message(s)), &out, true)
			if !strings.Contains(out.String(), s) {
				t.Errorf("%s %q was not printed as is:\n%s", field, s, out.String())
			}
		}
	}
}

// A quoted value and a literal one that looks like it must print differently,
// and a value cannot pose as further key=value fields.
func TestDumpKeepsQuotedAndLiteralTextApart(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb":     `"a\nb"`,
		`a\nb`:     `"a\\nb"`,
		`say "hi"`: `"say \"hi\""`,
		"plain":    "plain",
		"":         "",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %s, want %s", in, got, want)
		}
	}
	var out bytes.Buffer
	dump(journal(t, textFields()["ttyname"]("pts/1 expect_iobufs=true")), &out, true)
	if !strings.Contains(out.String(), `ttyname="pts/1 expect_iobufs=true"`) {
		t.Errorf("a ttyname with spaces is not set apart:\n%s", out.String())
	}
}

// delayCarriers is every message with a delay the tool adds up.
func delayCarriers(d *pb.TimeSpec) map[string]*pb.ClientMessage {
	buf := &pb.IoBuffer{Delay: d, Data: []byte("x")}
	return map[string]*pb.ClientMessage{
		"ttyin":   {Type: &pb.ClientMessage_TtyinBuf{TtyinBuf: buf}},
		"ttyout":  {Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: buf}},
		"stdin":   {Type: &pb.ClientMessage_StdinBuf{StdinBuf: buf}},
		"stdout":  {Type: &pb.ClientMessage_StdoutBuf{StdoutBuf: buf}},
		"stderr":  {Type: &pb.ClientMessage_StderrBuf{StderrBuf: buf}},
		"winsize": {Type: &pb.ClientMessage_WinsizeEvent{WinsizeEvent: &pb.ChangeWindowSize{Delay: d}}},
		"suspend": {Type: &pb.ClientMessage_SuspendEvent{SuspendEvent: &pb.CommandSuspend{Delay: d}}},
	}
}

func TestDumpNeverWrapsADelay(t *testing.T) {
	const second = int64(time.Second)
	maxSec, maxNsec := math.MaxInt64/second, int32(math.MaxInt64%second)
	tests := []struct {
		name  string
		delay *pb.TimeSpec
		want  time.Duration
	}{
		{"absent", nil, 0},
		{"largest nanoseconds", &pb.TimeSpec{TvNsec: int32(second - 1)}, time.Second - 1},
		{"largest exact", &pb.TimeSpec{TvSec: maxSec, TvNsec: maxNsec}, maxDelay},
		{"one nanosecond over", &pb.TimeSpec{TvSec: maxSec, TvNsec: maxNsec + 1}, maxDelay},
		{"one second over", &pb.TimeSpec{TvSec: maxSec + 1}, maxDelay},
		{"wraps to zero", &pb.TimeSpec{TvSec: 1 << 55}, maxDelay},
		{"largest possible", &pb.TimeSpec{TvSec: math.MaxInt64, TvNsec: int32(second - 1)}, maxDelay},
		{"negative seconds", &pb.TimeSpec{TvSec: -1}, badDelay},
		{"most negative seconds", &pb.TimeSpec{TvSec: math.MinInt64}, badDelay},
		{"negative nanoseconds", &pb.TimeSpec{TvSec: 5, TvNsec: -1}, badDelay},
		{"a whole second of nanoseconds", &pb.TimeSpec{TvNsec: int32(second)}, badDelay},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := duration(tt.delay); got != tt.want {
				t.Fatalf("duration = %d, want %d", got, tt.want)
			}
			for kind, msg := range delayCarriers(tt.delay) {
				var out bytes.Buffer
				res := dump(journal(t, ttyout(time.Second, "before"), msg), &out, false)
				wantTotal, wantInvalid := time.Second, 0
				switch tt.want {
				case badDelay:
					wantInvalid = 1
				case maxDelay:
					wantTotal = maxDelay
				default:
					wantTotal += tt.want
				}
				if res.total != wantTotal || res.invalid != wantInvalid {
					t.Errorf("%s: total %d invalid %d, want %d and %d", kind, res.total, res.invalid, wantTotal, wantInvalid)
				}
				if got := strings.Contains(out.String(), " invalid "); got != (tt.want == badDelay) {
					t.Errorf("%s: shown as invalid = %v:\n%s", kind, got, out.String())
				}
				if got := strings.Contains(out.String(), ">=9223372036.855"); got != (tt.want == maxDelay) {
					t.Errorf("%s: shown as saturated = %v:\n%s", kind, got, out.String())
				}
				// Apart from these two, a "-" in the output is a minus sign.
				if strings.Contains(strings.NewReplacer("client-recorded", "", "->", "").Replace(out.String()), "-") {
					t.Errorf("%s: a negative number was printed:\n%s", kind, out.String())
				}
			}
		})
	}
}

func TestDumpShowsUnusableRunTimes(t *testing.T) {
	for want, runTime := range map[string]*pb.TimeSpec{
		"run_time=1.5s":                       {TvSec: 1, TvNsec: 500_000_000},
		"run_time=invalid":                    {TvSec: -3},
		"run_time=>=2562047h47m16.854775807s": {TvSec: 1 << 55},
	} {
		var out bytes.Buffer
		dump(journal(t, &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{
			ExitMsg: &pb.ExitMessage{RunTime: runTime},
		}}), &out, true)
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q in:\n%s", want, out.String())
		}
	}
}
