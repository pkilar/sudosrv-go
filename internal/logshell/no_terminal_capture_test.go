// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/no_terminal_capture_test.go
package logshell

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// defaultStreamConfig is a configuration that says nothing about the stream toggles.
func defaultStreamConfig(addr string) *Config {
	cfg := DefaultConfig()
	cfg.Server.LogServers = []string{addr}
	return cfg
}

// peerStream is one of the three streams of a session with no terminal. collect
// reads it at the client's end, and returns what arrived once the session's end
// has been closed.
type peerStream struct {
	session *os.File // handed to logsh
	peer    *os.File // held by the client
}

func (p peerStream) collect() func() []byte {
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(p.peer)
		got <- b
	}()
	return func() []byte {
		_ = p.session.Close()
		return <-got
	}
}

// noTerminal builds the standard streams of `ssh -T`, either as pipes or as
// sshd's default socket pairs, in which stdin and stdout are one socket.
func noTerminal(t *testing.T, sockets bool) (std StdIO, in, out, errOut peerStream) {
	t.Helper()
	if sockets {
		s0, c0 := socketPair(t)
		s2, c2 := socketPair(t)
		in = peerStream{session: s0, peer: c0}
		out = in
		errOut = peerStream{session: s2, peer: c2}
	} else {
		r0, w0 := pipes(t)
		r1, w1 := pipes(t)
		r2, w2 := pipes(t)
		in = peerStream{session: r0, peer: w0}
		out = peerStream{session: w1, peer: r1}
		errOut = peerStream{session: w2, peer: r2}
	}
	return StdIO{In: in.session, Out: out.session, Err: errOut.session}, in, out, errOut
}

// closeInput ends the client's side of stdin, leaving the other directions open.
func closeInput(t *testing.T, in peerStream, sockets bool) {
	t.Helper()
	if !sockets {
		_ = in.peer.Close()
		return
	}
	raw, err := in.peer.SyscallConn()
	if err != nil {
		t.Error(err)
		return
	}
	_ = raw.Control(func(fd uintptr) { _ = unix.Shutdown(int(fd), unix.SHUT_WR) })
}

// Every way of handing a shell its commands without a terminal is recorded
// under a configuration that says nothing about the streams.
func TestShellWithNoTerminalIsRecordedByDefault(t *testing.T) {
	const script = "echo typed-$((40+2))\necho oops >&2\nexit 5\n"
	for name, inv := range map[string]struct {
		args  []string
		login bool
		stdin string
	}{
		"ssh -T: login shell reading stdin":  {login: true, stdin: script},
		"ssh host sh: shell reading stdin":   {stdin: script},
		"ssh host sh -s < script":            {args: []string{"-s"}, stdin: script},
		"ssh host command: -c":               {args: []string{"-c", script}},
		"-c running a shell that reads more": {args: []string{"-c", "exec /bin/sh"}, stdin: script},
	} {
		for _, sockets := range []bool{false, true} {
			for _, expiry := range []bool{false, true} {
				t.Run(name+"/sockets="+strconv.FormatBool(sockets)+"/expiry="+strconv.FormatBool(expiry), func(t *testing.T) {
					srv := newStreamServer(t)
					std, in, out, errOut := noTerminal(t, sockets)
					spec := RunSpec{
						Config:     defaultStreamConfig(srv.addr),
						Invocation: Invocation{Name: "lsh", LoginShell: inv.login, Args: inv.args},
						ShellPath:  "/bin/sh",
						Std:        std,
					}
					if expiry {
						spec.ExpiryDeadline = time.Now().Add(time.Hour)
					}
					readOut := out.collect()
					readErr := errOut.collect()
					wait := startSession(t, spec, func() { closeInput(t, in, sockets) })
					if _, err := in.peer.WriteString(inv.stdin); err != nil {
						t.Fatal(err)
					}
					closeInput(t, in, sockets)
					r := wait()
					if r.err != nil {
						t.Fatalf("RunNonInteractive: %v", r.err)
					}
					if r.outcome.ExitCode != 5 {
						t.Errorf("exit code = %d, want 5", r.outcome.ExitCode)
					}
					if exit := srv.exitMessage(t); exit.GetExitValue() != 5 {
						t.Errorf("recorded exit value = %d, want 5", exit.GetExitValue())
					}
					for stream, want := range map[string]string{
						"stdin": inv.stdin, "stdout": "typed-42\n", "stderr": "oops\n",
					} {
						if got := string(srv.stream(stream)); got != want {
							t.Errorf("recorded %s = %q, want %q", stream, got, want)
						}
					}
					if got := string(readOut()); got != "typed-42\n" {
						t.Errorf("client received stdout %q", got)
					}
					if got := string(readErr()); got != "oops\n" {
						t.Errorf("client received stderr %q", got)
					}
				})
			}
		}
	}
}

func TestLargeBinaryStreamsCrossAnUnterminatedSessionUnchanged(t *testing.T) {
	for _, sockets := range []bool{false, true} {
		t.Run("sockets="+strconv.FormatBool(sockets), func(t *testing.T) {
			srv := newStreamServer(t)
			payload := binaryPayload()
			std, in, out, _ := noTerminal(t, sockets)
			readOut := out.collect()
			wait := startSession(t, shellSpec(defaultStreamConfig(srv.addr), std, "exec cat"),
				func() { closeInput(t, in, sockets) })
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				_, _ = in.peer.Write(payload)
				closeInput(t, in, sockets)
			}()
			r := wait()
			<-sent
			if r.err != nil || r.outcome.ExitCode != 0 {
				t.Fatalf("RunNonInteractive: exit=%d err=%v", r.outcome.ExitCode, r.err)
			}
			srv.exitMessage(t)
			for what, got := range map[string][]byte{
				"client output":   readOut(),
				"recorded stdin":  srv.stream("stdin"),
				"recorded stdout": srv.stream("stdout"),
			} {
				if !bytes.Equal(got, payload) {
					t.Errorf("%s is %d bytes, want the %d sent, unchanged", what, len(got), len(payload))
				}
			}
		})
	}
}

// A client that stops reading holds the child back instead of being buffered
// for, and gets everything once it reads again.
func TestUnreadOutputHoldsTheChildBack(t *testing.T) {
	for _, sockets := range []bool{false, true} {
		t.Run("sockets="+strconv.FormatBool(sockets), func(t *testing.T) {
			srv := newStreamServer(t)
			std, _, out, _ := noTerminal(t, sockets)
			std.In = emptyStdin(t)
			finished := filepath.Join(t.TempDir(), "finished")
			const size = 16 << 20
			wait := startSession(t, shellSpec(defaultStreamConfig(srv.addr), std,
				"head -c "+strconv.Itoa(size)+" /dev/zero; : > "+finished),
				func() { _ = out.peer.Close() })

			// Give an unbounded relay the time to swallow the lot.
			time.Sleep(time.Second)
			if _, err := os.Stat(finished); err == nil {
				t.Error("the child wrote 16 MiB with nobody reading it")
			}
			if got := len(srv.stream("stdout")); got > size/4 {
				t.Errorf("%d bytes were taken from the child with nobody reading", got)
			}

			read := out.collect()
			r := wait()
			if r.err != nil || r.outcome.ExitCode != 0 {
				t.Fatalf("RunNonInteractive: exit=%d err=%v", r.outcome.ExitCode, r.err)
			}
			if got := len(read()); got != size {
				t.Errorf("client received %d bytes, want %d", got, size)
			}
		})
	}
}

func TestExpiryReleasesARelayBlockedOnAnUnreadSocket(t *testing.T) {
	srv := newStreamServer(t)
	std, _, out, _ := noTerminal(t, true)
	std.In = emptyStdin(t)
	spec := shellSpec(defaultStreamConfig(srv.addr), std, "exec head -c 16777216 /dev/zero")
	spec.ExpiryDeadline = time.Now().Add(2 * time.Second)
	r := startSession(t, spec, func() { _ = out.peer.Close() })()
	if r.err != nil {
		t.Fatalf("RunNonInteractive: %v", r.err)
	}
	if r.outcome.Signal == "" && r.outcome.ExitCode == 0 {
		t.Errorf("outcome %+v, want the child ended by expiry", r.outcome)
	}
	srv.exitMessage(t)
}

func TestEachStreamCanBeOptedOut(t *testing.T) {
	const script = "read line; echo \"got $line\"; echo oops >&2"
	for _, off := range []string{"", "stdin", "stdout", "stderr", "stdin stdout stderr"} {
		t.Run("off="+off, func(t *testing.T) {
			srv := newStreamServer(t)
			cfg := defaultStreamConfig(srv.addr)
			for key, setting := range map[string]**bool{
				"stdin": &cfg.LogStdin, "stdout": &cfg.LogStdout, "stderr": &cfg.LogStderr,
			} {
				if strings.Contains(off, key) {
					*setting = new(false)
				}
			}
			std, in, out, errOut := noTerminal(t, false)
			readOut, readErr := out.collect(), errOut.collect()
			wait := startSession(t, shellSpec(cfg, std, script), func() { _ = in.peer.Close() })
			if _, err := in.peer.WriteString("hello\n"); err != nil {
				t.Fatal(err)
			}
			_ = in.peer.Close()
			if r := wait(); r.err != nil {
				t.Fatalf("RunNonInteractive: %v", r.err)
			}
			srv.exitMessage(t)
			if got := string(readOut()); got != "got hello\n" {
				t.Errorf("client received stdout %q", got)
			}
			if got := string(readErr()); got != "oops\n" {
				t.Errorf("client received stderr %q", got)
			}
			for stream, want := range map[string]string{
				"stdin": "hello\n", "stdout": "got hello\n", "stderr": "oops\n",
			} {
				if strings.Contains(off, stream) {
					want = ""
				}
				if got := string(srv.stream(stream)); got != want {
					t.Errorf("recorded %s = %q, want %q", stream, got, want)
				}
			}
			srv.mu.Lock()
			defer srv.mu.Unlock()
			if got, want := srv.accept.GetExpectIobufs(), off != "stdin stdout stderr"; got != want {
				t.Errorf("expect_iobufs = %v, want %v", got, want)
			}
		})
	}
}

// A routed command is recorded like any other. Only a route with record: false
// is handed the client's own descriptors and recorded as metadata only,
// whatever the settings for all sessions say.
func TestRoutedCommandStreamsAreRecordedUnlessTheRouteSaysNot(t *testing.T) {
	for name, test := range map[string]struct {
		set        *bool
		unrecorded bool
		captured   bool
	}{
		"unset":                     {nil, false, true},
		"false":                     {new(false), false, false},
		"true":                      {new(true), false, true},
		"route set aside":           {nil, true, false},
		"route set aside, all true": {new(true), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newStreamServer(t)
			cfg := defaultStreamConfig(srv.addr)
			cfg.LogStdin, cfg.LogStdout, cfg.LogStderr = test.set, test.set, test.set
			std, in, out, errOut := noTerminal(t, false)
			want, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(std.In.Fd())))
			if err != nil {
				t.Fatal(err)
			}
			spec := shellSpec(cfg, std, "readlink /proc/self/fd/0; cat >/dev/null")
			spec.Unrecorded = test.unrecorded
			readOut, readErr := out.collect(), errOut.collect()
			wait := startSession(t, spec, func() { _ = in.peer.Close() })
			if _, err := in.peer.WriteString("payload"); err != nil {
				t.Fatal(err)
			}
			_ = in.peer.Close()
			if r := wait(); r.err != nil {
				t.Fatalf("RunNonInteractive: %v", r.err)
			}
			srv.exitMessage(t)
			childStdin := strings.TrimSpace(string(readOut()))
			_ = readErr()
			if passed := childStdin == want; passed == test.captured {
				t.Errorf("child stdin = %s, client stdin = %s; captured should be %v", childStdin, want, test.captured)
			}
			if got := string(srv.stream("stdin")); (got == "payload") != test.captured {
				t.Errorf("recorded stdin = %q; captured should be %v", got, test.captured)
			}
		})
	}
}

// Only a command a route actually matched is treated as routed. Anything that
// merely resembles one runs in the shell, and is recorded.
func TestOnlyAMatchedCommandCountsAsRouted(t *testing.T) {
	routes := ForceCommandConfig{Routes: map[string]Route{
		"sftp-server":     {Exec: []string{"/usr/lib/ssh/sftp-server"}},
		"git-upload-pack": {Command: "/usr/bin/git-shell"},
		"broken":          {},
	}}
	for command, want := range map[string]bool{
		"/usr/lib/openssh/sftp-server -l INFO": true,
		"git-upload-pack '/srv/repo.git'":      true,
		"":                                     false,
		"bash":                                 false,
		"sh -s":                                false,
		"sftp-server; bash":                    false,
		"Sftp-server":                          false,
		"sftp-server.sh":                       false,
		"bash -c sftp-server":                  false,
		"FOO=1 sftp-server":                    false,
		"broken":                               false,
	} {
		if got := routes.Resolve(command).Routed(); got != want {
			t.Errorf("Resolve(%q).Routed() = %v, want %v", command, got, want)
		}
	}
}

func TestStreamToggleParsing(t *testing.T) {
	load := func(t *testing.T, body string) (*Config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "logsh.yaml")
		// A file has to say who is recorded before it loads at all.
		if err := os.WriteFile(path, []byte("record_users: []\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadUnchecked(path)
	}
	describe := func(b *bool) string {
		if b == nil {
			return "unset"
		}
		return strconv.FormatBool(*b)
	}
	for body, want := range map[string]string{
		"":                                       "unset",
		"log_ttyout: true\n":                     "unset",
		"log_stdin:\nlog_stdout:\nlog_stderr:\n": "unset",
		"log_stdin: ~\nlog_stdout: null\n":       "unset",
		"log_stdin: true\nlog_stdout: true\nlog_stderr: true\n":    "true",
		"log_stdin: false\nlog_stdout: false\nlog_stderr: false\n": "false",
		"log_stdin: no\nlog_stdout: off\nlog_stderr: False\n":      "false",
	} {
		cfg, err := load(t, body)
		if err != nil {
			t.Errorf("%q: %v", body, err)
			continue
		}
		for key, got := range map[string]*bool{"log_stdin": cfg.LogStdin, "log_stdout": cfg.LogStdout, "log_stderr": cfg.LogStderr} {
			if describe(got) != want {
				t.Errorf("%q: %s = %s, want %s", body, key, describe(got), want)
			}
		}
	}
	for _, body := range []string{"log_stdin: 0\n", "log_stdout: \"false\"\n", "log_stderr: nope\n", "log_stdin: []\n"} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}

func TestWarningsNameWhatIsLeftUnrecorded(t *testing.T) {
	// Only the lines about what goes unrecorded: other warnings depend on the
	// host.
	joined := func(c *Config) string {
		var lines []string
		for _, w := range c.Warnings() {
			if strings.Contains(w, "log_stdin") || strings.Contains(w, "record: false") {
				lines = append(lines, w)
			}
		}
		return strings.Join(lines, "\n")
	}

	if got := joined(DefaultConfig()); got != "" {
		t.Errorf("the default configuration warns: %s", got)
	}

	cfg := DefaultConfig()
	cfg.LogStdin, cfg.LogStderr = new(false), new(false)
	if got := joined(cfg); !strings.Contains(got, "log_stdin, log_stderr set to false") {
		t.Errorf("warnings = %q, want the disabled streams named", got)
	}

	cfg = DefaultConfig()
	cfg.ForceCommand.Routes = map[string]Route{
		"sftp-server": {Exec: []string{"/usr/bin/cat"}, Record: new(false)},
		"deploy":      {Command: "/bin/bash", Record: new(false)},
		"menu":        {Exec: []string{"/usr/local/bin/zsh", "-l"}, Record: new(false)},
	}
	got := joined(cfg)
	for _, want := range []string{
		"routes[deploy] has record: false and runs /bin/bash",
		"routes[menu] has record: false and runs /usr/local/bin/zsh",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("warnings = %q, want %q", got, want)
		}
	}
	if strings.Contains(got, "sftp-server") {
		t.Errorf("warnings = %q: a single-purpose program of root's", got)
	}
	cfg.ForceCommand.Routes = map[string]Route{"deploy": {Command: "/bin/bash"}}
	if got := joined(cfg); got != "" {
		t.Errorf("warnings for a route that is recorded: %s", got)
	}
}

// Exec tracing starts the child its own way, and falls back to a second start
// where the kernel refuses it. Neither may lose input or output.
func TestCommandLogAndStreamCaptureTogether(t *testing.T) {
	srv := newStreamServer(t)
	cfg := defaultStreamConfig(srv.addr)
	cfg.CommandLog.Enabled = true
	payload := binaryPayload()
	std, in, out, errOut := noTerminal(t, false)
	readOut, readErr := out.collect(), errOut.collect()
	spec := shellSpec(cfg, std, "cat; true")
	spec.CmdLog = &CommandLog{sessionID: "capture-test", maxLen: DefaultCommandLogMaxLen, out: func(string) {}}
	wait := startSession(t, spec, func() { _ = in.peer.Close() })
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = in.peer.Write(payload)
		_ = in.peer.Close()
	}()
	r := wait()
	<-sent
	if r.err != nil || r.outcome.ExitCode != 0 {
		t.Fatalf("RunNonInteractive: exit=%d err=%v", r.outcome.ExitCode, r.err)
	}
	srv.exitMessage(t)
	if got := readOut(); !bytes.Equal(got, payload) {
		t.Errorf("client received %d bytes, want %d unchanged", len(got), len(payload))
	}
	if got := srv.stream("stdin"); !bytes.Equal(got, payload) {
		t.Errorf("recorded %d bytes of stdin, want %d unchanged", len(got), len(payload))
	}
	_ = readErr()
}

func TestSignalledChildIsReportedAndRecorded(t *testing.T) {
	srv := newStreamServer(t)
	std, _, out, errOut := noTerminal(t, false)
	std.In = emptyStdin(t)
	readOut, readErr := out.collect(), errOut.collect()
	r := startSession(t, shellSpec(defaultStreamConfig(srv.addr), std, "echo before; kill -TERM $$"), func() {})()
	if r.err != nil {
		t.Fatalf("RunNonInteractive: %v", r.err)
	}
	if r.outcome.Signal != "TERM" {
		t.Errorf("signal = %q, want TERM", r.outcome.Signal)
	}
	if got := srv.exitMessage(t).GetSignal(); got != "TERM" {
		t.Errorf("recorded signal = %q, want TERM", got)
	}
	if got := string(srv.stream("stdout")); got != "before\n" {
		t.Errorf("recorded stdout = %q", got)
	}
	_, _ = readOut(), readErr()
}

// Output still coming from something the shell left behind reaches the client,
// as it does without logsh, and is recorded.
func TestOutputAfterTheShellExitsIsRecorded(t *testing.T) {
	srv := newStreamServer(t)
	std, _, out, errOut := noTerminal(t, false)
	std.In = emptyStdin(t)
	readOut, readErr := out.collect(), errOut.collect()
	r := startSession(t, shellSpec(defaultStreamConfig(srv.addr), std, "(sleep 0.5; echo late) & echo early"), func() {})()
	if r.err != nil {
		t.Fatalf("RunNonInteractive: %v", r.err)
	}
	srv.exitMessage(t)
	const want = "early\nlate\n"
	if got := string(srv.stream("stdout")); got != want {
		t.Errorf("recorded stdout = %q, want %q", got, want)
	}
	if got := string(readOut()); got != want {
		t.Errorf("client received %q, want %q", got, want)
	}
	_ = readErr()
}

func TestClosedOutputDoesNotRefuseTheSession(t *testing.T) {
	srv := newStreamServer(t)
	closed, err := os.CreateTemp(t.TempDir(), "closed")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	cfg := defaultStreamConfig(srv.addr)
	cfg.FailClosed = false // a refusal here would run the command unrecorded
	spec := shellSpec(cfg, StdIO{In: emptyStdin(t), Out: closed, Err: closed}, "echo unseen")
	r := startSession(t, spec, func() {})()
	if r.err != nil {
		t.Fatalf("RunNonInteractive: %v", r.err)
	}
	srv.exitMessage(t)
	if got := string(srv.stream("stdout")); got != "unseen\n" {
		t.Errorf("recorded stdout = %q, want the output nobody could receive", got)
	}
}

func TestUnreachableLogServerStartsNoShell(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	std, _, _, _ := noTerminal(t, false)
	_, err := RunNonInteractive(t.Context(), shellSpec(defaultStreamConfig(deadAddr(t)), std, ": > "+marker))
	if !errors.Is(err, ErrRecordingUnavailable) {
		t.Fatalf("err = %v, want ErrRecordingUnavailable", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the command ran although it could not be recorded")
	}
}

func TestJournalledSessionKeepsTheCommandsReadFromStdin(t *testing.T) {
	cfg := defaultStreamConfig(deadAddr(t))
	cfg.Server.JournalDirectory = t.TempDir()
	std, in, out, errOut := noTerminal(t, false)
	readOut, readErr := out.collect(), errOut.collect()
	wait := startSession(t, RunSpec{Config: cfg, Invocation: Invocation{Name: "lsh"}, ShellPath: "/bin/sh", Std: std},
		func() { _ = in.peer.Close() })
	if _, err := in.peer.WriteString("echo journalled-marker\n"); err != nil {
		t.Fatal(err)
	}
	_ = in.peer.Close()
	// Delivery fails, and says so; the journal is what is left.
	if r := wait(); r.err == nil {
		t.Error("an undelivered journal was reported as recorded")
	}
	_, _ = readOut(), readErr()
	var all []byte
	for _, path := range journalFiles(t, cfg.Server.JournalDirectory) {
		if !filepath.IsAbs(path) {
			path = filepath.Join(cfg.Server.JournalDirectory, path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	for _, want := range []string{"echo journalled-marker\n", "journalled-marker\n"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Errorf("the journal does not hold %q", want)
		}
	}
}

// TestBrokenPipeHelperProcess runs a session on the process's own descriptors 0, 1 and 2,
// where the Go runtime treats a broken pipe as fatal.
func TestBrokenPipeHelperProcess(t *testing.T) {
	addr := os.Getenv("LOGSH_TEST_BROKEN_PIPE_ADDR")
	if addr == "" {
		return
	}
	outcome, err := RunNonInteractive(t.Context(), shellSpec(defaultStreamConfig(addr), StdStreams(), os.Getenv("LOGSH_TEST_SCRIPT")))
	report := "signal=" + outcome.Signal + " exit=" + strconv.Itoa(outcome.ExitCode)
	if err != nil {
		report += " err=" + err.Error()
	}
	if err := os.WriteFile(os.Getenv("LOGSH_TEST_REPORT"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	// The testing package would report to descriptor 1, which may be broken now.
	os.Exit(0)
}

// `lsh -c yes | head -1`: the client going away must cost the child a broken
// pipe, as without logsh, and must not cost the record its exit.
func TestClientClosingItsOutputDoesNotKillTheRecorder(t *testing.T) {
	for name, script := range map[string]string{
		"stdout": "exec yes",
		"stderr": "exec yes >&2",
	} {
		for _, sockets := range []bool{false, true} {
			t.Run(name+"/sockets="+strconv.FormatBool(sockets), func(t *testing.T) {
				srv := newStreamServer(t)
				report := filepath.Join(t.TempDir(), "report")
				std, _, out, errOut := noTerminal(t, sockets)
				cmd := exec.Command(os.Args[0], "-test.run=^TestBrokenPipeHelperProcess$")
				cmd.Env = append(os.Environ(), "LOGSH_TEST_BROKEN_PIPE_ADDR="+srv.addr,
					"LOGSH_TEST_SCRIPT="+script, "LOGSH_TEST_REPORT="+report)
				cmd.Stdin, cmd.Stdout, cmd.Stderr = emptyStdin(t), std.Out, std.Err
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				peer := out.peer
				if name == "stderr" {
					peer = errOut.peer
				}
				_ = std.Out.Close()
				_ = std.Err.Close()
				if _, err := io.ReadFull(peer, make([]byte, 2)); err != nil {
					t.Fatal(err)
				}
				_ = peer.Close()
				if err := cmd.Wait(); err != nil {
					t.Fatalf("the recorder did not survive: %v", err)
				}
				got, err := os.ReadFile(report)
				if err != nil {
					t.Fatal(err)
				}
				if want := "signal=PIPE exit=141"; string(got) != want {
					t.Errorf("outcome = %q, want %q", got, want)
				}
				if got := srv.exitMessage(t).GetSignal(); got != "PIPE" {
					t.Errorf("recorded signal = %q, want PIPE", got)
				}
				if len(srv.stream(name)) == 0 {
					t.Error("nothing of the output was recorded")
				}
			})
		}
	}
}

// The commands and their output reach the real daemon's session directory.
func TestEndToEndShellWithNoTerminalLandsOnDisk(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the daemon")
	}
	addr, logDir := startSudosrv(t)
	std, in, out, errOut := noTerminal(t, false)
	readOut, readErr := out.collect(), errOut.collect()
	wait := startSession(t, RunSpec{
		Config:     defaultStreamConfig(addr),
		Invocation: Invocation{Name: "lsh", LoginShell: true},
		ShellPath:  "/bin/sh",
		Std:        std,
	}, func() { _ = in.peer.Close() })
	const script = "echo on-disk-marker\necho on-disk-error >&2\n"
	if _, err := in.peer.WriteString(script); err != nil {
		t.Fatal(err)
	}
	_ = in.peer.Close()
	if r := wait(); r.err != nil {
		t.Fatalf("RunNonInteractive: %v", r.err)
	}
	_, _ = readOut(), readErr()
	session := findSessionDir(t, logDir)
	for stream, want := range map[string]string{
		"stdin": script, "stdout": "on-disk-marker\n", "stderr": "on-disk-error\n",
	} {
		got, err := os.ReadFile(filepath.Join(session, stream))
		if err != nil {
			t.Errorf("%s: %v", stream, err)
		} else if string(got) != want {
			t.Errorf("stored %s = %q, want %q", stream, got, want)
		}
	}
}
