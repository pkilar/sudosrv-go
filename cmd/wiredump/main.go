// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/wiredump/main.go

// Command wiredump decodes a sudosrv wire-format file and prints what it
// contains: one line per message with the delay the CLIENT recorded, a running
// total, the message kind and the payload size.
//
// It reads the framing used by logsh's journals and by internal/relay's cache —
// a 4-byte big-endian length followed by a protobuf ClientMessage. Point it at
// any of them:
//
//	{journal_directory}/logsh-*.journal          and the parked .undelivered,
//	                                             .incomplete, .corrupt, .rejected
//	{relay_cache_directory}/{uuid}.log           and .flushing, the parked
//	                                             .incomplete, .rejected, .failed,
//	                                             .delivered, and the .cut<n>
//	                                             copies of cut-off ends
//
// The delays it prints are the ones the client computed, before any server ever
// saw them, which is what makes it the tool for answering "did the client
// record this timeline wrongly, or did something downstream change it?" A
// replay that pauses where the session did not will show the offending delay
// here, attached to the message that carries it.
//
// It decodes with logsrvclient.ReadMessage — the same reader the flush path
// uses — deliberately, so a file this tool reports as intact cannot be one the
// real code chokes on, and vice versa.
//
// PRIVACY. -content prints the first bytes of each buffer, which is session
// content. A journal is written by the client, so it has NOT been through the
// server's password filter: ttyin may hold a password that would have been
// masked in the finished I/O log. Use -content=false when that matters: no byte
// of any I/O buffer is then printed. Message metadata, which includes the
// command and any alert text, is printed either way.
//
// Everything else in the file is client-controlled, so text from it is escaped
// before it reaches the terminal, and a delay that is negative or malformed is
// shown as "invalid". One too large to represent is shown as ">=" the largest
// that can be.
//
// Exit status is 0 for a file that decodes cleanly to its end, 1 for one that
// is truncated, oversized or malformed, and 2 for a usage or I/O error.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"
)

// previewBytes is how much of each buffer -content shows. Enough to tell a
// prompt from command output from a keystroke echo, which is what the tool is
// for, without reproducing the session.
const previewBytes = 46

const (
	// badDelay stands for a TimeSpec that is negative or malformed.
	badDelay = time.Duration(-1)
	maxDelay = time.Duration(math.MaxInt64)
)

// duration converts a TimeSpec from the file. It returns badDelay for one that
// is not a length of time, and stops at maxDelay rather than wrapping.
func duration(ts *pb.TimeSpec) time.Duration {
	sec, nsec := ts.GetTvSec(), time.Duration(ts.GetTvNsec())
	if sec < 0 || nsec < 0 || nsec >= time.Second {
		return badDelay
	}
	if sec > int64(maxDelay/time.Second) {
		return maxDelay
	}
	return addDelay(time.Duration(sec)*time.Second, nsec)
}

// addDelay adds two non-negative durations, stopping at maxDelay.
func addDelay(a, b time.Duration) time.Duration {
	if a > maxDelay-b {
		return maxDelay
	}
	return a + b
}

// seconds renders a delay or a total for the timing columns.
func seconds(d time.Duration) string {
	switch d {
	case badDelay:
		return "invalid"
	case maxDelay:
		return fmt.Sprintf(">=%.3f", d.Seconds())
	}
	return fmt.Sprintf("%.3f", d.Seconds())
}

// runTime renders an exit message's run_time.
func runTime(d time.Duration) string {
	switch d {
	case badDelay:
		return "invalid"
	case maxDelay:
		return ">=" + d.String()
	}
	return d.String()
}

// printable is how text from the file is printed. Text that is all printable
// characters comes through unchanged. Anything else is quoted as a Go string,
// so that no control character, DEL, line break or invalid byte reaches the
// terminal; so is text holding a quote or backslash, which keeps the two forms
// apart.
func printable(s string) string {
	quoted := strconv.Quote(s)
	if quoted[1:len(quoted)-1] == s {
		return s
	}
	return quoted
}

// field is printable for a key=value position, where a space or an equals sign
// would let a value pass itself off as further fields.
func field(s string) string {
	if strings.ContainsAny(s, " =") {
		return strconv.Quote(s)
	}
	return printable(s)
}

// preview renders bytes on one line. Escapes are shown as <ESC> because
// recognising them is most of reading a terminal transcript; everything else
// unprintable becomes '.' so the column cannot be broken by the data.
func preview(b []byte) string {
	if len(b) > previewBytes {
		b = b[:previewBytes]
	}
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == 0x1b:
			sb.WriteString("<ESC>")
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c < 0x20 || c > 0x7e:
			sb.WriteByte('.')
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// describe reduces one message to the kind, delay, payload size and a preview.
//
// showContent governs the preview of the I/O buffers, which carry what the user
// typed and saw; without it none is built. The accept summary, the exit status
// and the window size are not session data: they identify a session and are the
// most useful thing on the line. Suppressing those along with the buffers would
// make -content=false a way to hide the structure rather than the content.
func describe(msg *pb.ClientMessage, showContent bool) (kind string, delay time.Duration, size int, prev string) {
	buf := func(b *pb.IoBuffer) (time.Duration, int, string) {
		var p string
		if showContent {
			p = preview(b.GetData())
		}
		return duration(b.GetDelay()), len(b.GetData()), p
	}
	switch m := msg.Type.(type) {
	case *pb.ClientMessage_AcceptMsg:
		info := map[string]string{}
		for _, i := range m.AcceptMsg.GetInfoMsgs() {
			switch v := i.Value.(type) {
			case *pb.InfoMessage_Strval:
				info[i.GetKey()] = v.Strval
			case *pb.InfoMessage_Numval:
				info[i.GetKey()] = strconv.FormatInt(v.Numval, 10)
			}
		}
		return "accept", 0, 0, fmt.Sprintf(
			"command=%q ttyname=%s lines=%s cols=%s expect_iobufs=%v",
			info["command"], field(info["ttyname"]), field(info["lines"]), field(info["columns"]),
			m.AcceptMsg.GetExpectIobufs())
	case *pb.ClientMessage_TtyoutBuf:
		d, n, p := buf(m.TtyoutBuf)
		return "ttyout", d, n, p
	case *pb.ClientMessage_TtyinBuf:
		d, n, p := buf(m.TtyinBuf)
		return "ttyin", d, n, p
	case *pb.ClientMessage_StdoutBuf:
		d, n, p := buf(m.StdoutBuf)
		return "stdout", d, n, p
	case *pb.ClientMessage_StderrBuf:
		d, n, p := buf(m.StderrBuf)
		return "stderr", d, n, p
	case *pb.ClientMessage_StdinBuf:
		d, n, p := buf(m.StdinBuf)
		return "stdin", d, n, p
	case *pb.ClientMessage_WinsizeEvent:
		e := m.WinsizeEvent
		return "winsize", duration(e.GetDelay()), 0,
			fmt.Sprintf("%dx%d", e.GetRows(), e.GetCols())
	case *pb.ClientMessage_SuspendEvent:
		e := m.SuspendEvent
		return "suspend", duration(e.GetDelay()), 0, printable(e.GetSignal())
	case *pb.ClientMessage_ExitMsg:
		e := m.ExitMsg
		return "exit", 0, 0, fmt.Sprintf("exit_value=%d signal=%q run_time=%s",
			e.GetExitValue(), e.GetSignal(), runTime(duration(e.GetRunTime())))
	case *pb.ClientMessage_RestartMsg:
		return "restart", 0, 0, printable(m.RestartMsg.GetLogId())
	case *pb.ClientMessage_AlertMsg:
		return "alert", 0, 0, printable(m.AlertMsg.GetReason())
	default:
		return fmt.Sprintf("%T", m), 0, 0, ""
	}
}

// gapThreshold is the delay at or above which a message is called out in the
// summary. A replay pause a viewer notices is at least this long, and listing
// them turns "the recording stalls somewhere" into a specific message.
const gapThreshold = time.Second

type result struct {
	messages int
	// total is the sum of the valid delays; invalid counts the others.
	total   time.Duration
	invalid int
	gaps    []string
	// err is set when the file did not decode cleanly to its end. A truncated
	// journal is the normal shape of a session interrupted mid-write, so this
	// is reported rather than treated as a crash -- but it is never silent.
	err error
}

// Write errors are deliberately not checked per call. main writes through a
// bufio.Writer, which latches its first error, turns later writes into no-ops
// and returns that error from Flush -- which main does check, and exits 2 on.
// Tests write to a bytes.Buffer, which cannot fail. Checking each call would
// add a branch per line that no caller can reach.
func dump(r io.Reader, w io.Writer, showContent bool) result {
	var res result
	_, _ = fmt.Fprintf(w, "%5s %10s %12s %-9s %7s  %s\n",
		"#", "delay", "cumulative", "kind", "bytes", "preview")

	for {
		msg, err := logsrvclient.ReadMessage(r)
		if err != nil {
			// io.EOF at a message boundary is the clean end of the file.
			// Anything else -- a partial length, a partial body, an oversized
			// length, bad protobuf -- means the rest of the file is not
			// recoverable, so stop and say why.
			if !errors.Is(err, io.EOF) {
				res.err = fmt.Errorf("after %d messages: %w", res.messages, err)
			}
			break
		}
		res.messages++

		kind, delay, size, prev := describe(msg, showContent)
		if delay == badDelay {
			res.invalid++
		} else {
			res.total = addDelay(res.total, delay)
		}
		if delay >= gapThreshold {
			gap := fmt.Sprintf("#%d %s after %ss", res.messages, kind, seconds(delay))
			if prev != "" {
				gap += " -> " + prev
			}
			res.gaps = append(res.gaps, gap)
		}
		_, _ = fmt.Fprintf(w, "%5d %10s %12s %-9s %7d  %s\n",
			res.messages, seconds(delay), seconds(res.total), kind, size, prev)
	}

	_, _ = fmt.Fprintf(w, "\n%d messages, total client-recorded time %ss\n",
		res.messages, seconds(res.total))
	if res.invalid > 0 {
		_, _ = fmt.Fprintf(w, "%d invalid delays, not counted in the total\n", res.invalid)
	}
	if len(res.gaps) == 0 {
		_, _ = fmt.Fprintf(w, "no single delay >= %v\n", gapThreshold)
	} else {
		_, _ = fmt.Fprintf(w, "%d delays >= %v:\n", len(res.gaps), gapThreshold)
		for _, g := range res.gaps {
			_, _ = fmt.Fprintf(w, "  %s\n", g)
		}
	}
	if res.err != nil {
		_, _ = fmt.Fprintf(w, "\nfile does not decode to its end: %s\n", failure(res, showContent))
	}
	return res
}

// failure words the decode error. An oversized length is whatever four bytes
// stood where a length was expected, and after damage those can be part of a
// buffer, so without -content only errors that carry no file data are quoted.
func failure(res result, showContent bool) string {
	_, ioFailed := errors.AsType[*fs.PathError](res.err)
	if showContent || ioFailed || errors.Is(res.err, io.ErrUnexpectedEOF) {
		return res.err.Error()
	}
	return fmt.Sprintf("after %d messages: malformed or oversized record", res.messages)
}

func main() {
	showContent := flag.Bool("content", true,
		"show a short preview of each I/O buffer; this is session content, and "+
			"a journal has not been through the server's password filter. "+
			"With -content=false no byte of a buffer is printed; message "+
			"metadata is shown either way")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr,
			"usage: wiredump [-content=false] <journal-or-cache-file>\n\n"+
				"Decodes a logsh journal or relay cache file and prints the delay,\n"+
				"kind and size of every message it holds.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	os.Exit(run(flag.Arg(0), *showContent))
}

// run holds everything after flag parsing so its deferred close actually runs.
// os.Exit does not unwind defers, so calling it from main alongside a
// `defer f.Close()` reads as if the file is released when it never is.
func run(path string, showContent bool) int {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wiredump:", err)
		return 2
	}
	defer f.Close()

	out := bufio.NewWriter(os.Stdout)
	res := dump(bufio.NewReader(f), out, showContent)
	if err := out.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "wiredump:", err)
		return 2
	}
	if res.err != nil {
		return 1
	}
	return 0
}
