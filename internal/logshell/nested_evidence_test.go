// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/nested_evidence_test.go
package logshell

// What it takes to make logsh believe a session is already recorded, or that
// somebody else is at the keyboard. These run real processes: the evidence is
// the kernel's account of them, which nothing in one process can imitate.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	nestedRoleEnv = "LOGSH_TEST_NESTED_ROLE"
	nestedOutEnv  = "LOGSH_TEST_NESTED_OUT"
	nestedProcEnv = "LOGSH_TEST_NESTED_PROC"
	nestedSudoEnv = "LOGSH_TEST_NESTED_SUDO"
	nestedSwapEnv = "LOGSH_TEST_NESTED_SWAP"
	nestedExeEnv  = "LOGSH_TEST_NESTED_BINARY"

	nestedHelperRun = "-test.run=^TestNestedHelperProcess$"

	// A uid with no account on any host.
	nobodysUID = 2000000123
)

// detection is what a nested logsh concluded.
type detection struct {
	Kind    NestingKind
	Session string
	Submit  string
	Claim   string
}

// TestNestedHelperProcess is not a test: it is the processes of the tests
// below. "detect" plays a logsh being started, "recorder" an outer logsh that
// announces its session, "bystander" one that does not.
func TestNestedHelperProcess(t *testing.T) {
	role := os.Getenv(nestedRoleEnv)
	if role == "" {
		t.Skip("helper process only")
	}
	fail := func(err error) {
		if err != nil {
			_, _ = os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
	}

	if role == "detect" {
		if dir := os.Getenv(nestedProcEnv); dir != "" {
			procRoot = dir
		}
		if path := os.Getenv(nestedSudoEnv); path != "" {
			sudoPaths = []string{path}
		}
		n := DetectNesting()
		meta := SessionMeta{SubmitUser: "current"}
		meta.ApplyNesting(n)
		raw, err := json.Marshal(detection{n.Kind, n.ParentSession, meta.SubmitUser, meta.SudoClaim})
		fail(err)
		fail(os.WriteFile(os.Getenv(nestedOutEnv), raw, 0o600))
		os.Exit(0)
	}

	switch role {
	case "bystander":
		// Wait until the test is ready.
		_, err := io.ReadAll(os.NewFile(3, "go"))
		fail(err)
	case "recorder":
		beacon := startRecorderBeacon("helper-session")
		beacon.cover([]*os.File{os.Stdin}, []*os.File{os.Stdout, os.Stderr})
		defer beacon.close()
	}

	program := os.Getenv(nestedExeEnv)
	if program == "" {
		program = os.Args[0]
	}
	child := exec.CommandContext(t.Context(), program, nestedHelperRun)
	child.Env = append(os.Environ(), nestedRoleEnv+"=detect")
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	// A stream may be swapped for a file the recorder never saw.
	if swap := os.Getenv(nestedSwapEnv); swap != "" {
		f, err := os.OpenFile(filepath.Join(t.TempDir(), "elsewhere"), os.O_CREATE|os.O_RDWR, 0o600)
		fail(err)
		switch swap {
		case "stdin":
			child.Stdin = f
		case "stdout":
			child.Stdout = f
		case "stderr":
			child.Stderr = f
		}
	}
	fail(child.Run())
}

// testBinary also spares the helpers the second the race detector waits before
// a process exits.
func testBinary(t *testing.T) string {
	t.Helper()
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// copyProgram puts a copy of src, a different file with the same contents,
// under a name of the test's choosing.
func copyProgram(t *testing.T, src, name string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), name)
	// Copied by another process so that no fork here holds it open for writing.
	if out, err := exec.CommandContext(t.Context(), "cp", src, dst).CombinedOutput(); err != nil {
		t.Fatalf("copying %s: %v: %s", src, err, out)
	}
	return dst
}

func readDetection(t *testing.T, path string) detection {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the nested process reported nothing: %v", err)
	}
	var d detection
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// detectUnder starts program and returns what the detecting process under it
// concluded. Its streams are pipes, so a recorder can name them.
func detectUnder(t *testing.T, program string, args []string, env ...string) detection {
	t.Helper()
	out := filepath.Join(t.TempDir(), "detection")
	cmd := exec.CommandContext(t.Context(), program, args...)
	cmd.Env = append(append(os.Environ(), nestedOutEnv+"="+out), env...)
	cmd.Stdin = strings.NewReader("")
	var output strings.Builder
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v: %s", program, err, output.String())
	}
	return readDetection(t, out)
}

// underShell runs the detecting process as the child of shell, which stays in
// between because it has another command to run afterwards.
func underShell(t *testing.T, shell string, env ...string) detection {
	t.Helper()
	script := nestedRoleEnv + "=detect '" + testBinary(t) + "' '" + nestedHelperRun + "'; true"
	return detectUnder(t, shell, []string{"-c", script}, env...)
}

// TestAProcessNameIdentifiesNeitherARecorderNorSudo: the parent's name is the
// name of whatever file was executed, which the user chooses.
func TestAProcessNameIdentifiesNeitherARecorderNorSudo(t *testing.T) {
	skipIfAlreadyNested(t)
	for _, name := range []string{"lsh", "lbash", "sudo", AdminName} {
		t.Run(name, func(t *testing.T) {
			got := underShell(t, copyProgram(t, "/bin/sh", name),
				LogshSessionEnv+"=forged", "SUDO_USER=victim", "SUDO_UID="+strconv.Itoa(os.Getuid()))
			want := detection{Kind: NestedNone, Submit: "current", Claim: "victim"}
			if got != want {
				t.Errorf("under a program merely named %q: %+v, want %+v", name, got, want)
			}
		})
	}
}

// TestOnlyALiveRecorderOfTheseStreamsIsBelieved covers what an ancestor has to
// be for a session under it to count as recorded.
func TestOnlyALiveRecorderOfTheseStreamsIsBelieved(t *testing.T) {
	skipIfAlreadyNested(t)
	exe := testBinary(t)
	recorded := detection{Kind: NestedLogsh, Session: "helper-session", Submit: "current"}
	notRecorded := detection{Kind: NestedNone, Submit: "current"}
	recorder := nestedRoleEnv + "=recorder"

	tests := []struct {
		name    string
		program string
		env     []string
		want    detection
	}{
		{"a recorder", exe, []string{recorder}, recorded},
		{"another program announcing the same", copyProgram(t, exe, "lsh"),
			[]string{recorder, nestedExeEnv + "=" + exe}, notRecorded},
		{"input not recorded", exe, []string{recorder, nestedSwapEnv + "=stdin"}, notRecorded},
		{"output not recorded", exe, []string{recorder, nestedSwapEnv + "=stdout"}, notRecorded},
		{"errors not recorded", exe, []string{recorder, nestedSwapEnv + "=stderr"}, notRecorded},
		{"/proc unreadable", exe, []string{recorder, nestedProcEnv + "=" + t.TempDir()}, notRecorded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detectUnder(t, tt.program, []string{nestedHelperRun},
				append([]string{"SUDO_USER="}, tt.env...)...)
			if got != tt.want {
				t.Errorf("%+v, want %+v", got, tt.want)
			}
		})
	}
	t.Run("this program announcing nothing", func(t *testing.T) {
		if got := detectUnderBystander(t, nil, "SUDO_USER="); got != notRecorded {
			t.Errorf("%+v, want %+v", got, notRecorded)
		}
	})
}

// detectUnderBystander runs a process of this very binary that announces
// nothing, with a detecting process under it. meanwhile runs after it has
// started and before its child does, with the files the child will hold.
func detectUnderBystander(t *testing.T, meanwhile func(pid int, stdin, output *os.File), env ...string) detection {
	t.Helper()
	dir := t.TempDir()
	stdin, err := os.Create(filepath.Join(dir, "stdin"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close() }()
	output, err := os.Create(filepath.Join(dir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = output.Close() }()
	goR, goW := pipes(t)

	out := filepath.Join(dir, "detection")
	cmd := exec.CommandContext(t.Context(), testBinary(t), nestedHelperRun)
	cmd.Env = append(append(os.Environ(), nestedOutEnv+"="+out, nestedRoleEnv+"=bystander"), env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, output, output
	cmd.ExtraFiles = []*os.File{goR}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if meanwhile != nil {
		meanwhile(cmd.Process.Pid, stdin, output)
	}
	if err := goW.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("bystander: %v", err)
	}
	return readDetection(t, out)
}

// TestASquattedRecorderNameIsNotBelieved: anyone can bind the name a recorder
// would use. What they cannot do is send as that process.
func TestASquattedRecorderNameIsNotBelieved(t *testing.T) {
	skipIfAlreadyNested(t)
	var squatter *recorderBeacon
	got := detectUnderBystander(t, func(pid int, stdin, output *os.File) {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: recorderSocketName(pid), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		squatter = &recorderBeacon{listener: l, reply: recorderReply{Session: "forged"}}
		squatter.cover([]*os.File{stdin}, []*os.File{output})
		squatter.wg.Go(squatter.serve)
	}, "SUDO_USER=")
	squatter.close()

	if got.Kind != NestedNone || got.Session != "" {
		t.Errorf("an answer from another process was believed: %+v", got)
	}
}

// TestOnlyTheSudoBinaryMovesAttribution uses a stand-in in sudo's place in the
// list of paths, since the tests cannot run as root.
func TestOnlyTheSudoBinaryMovesAttribution(t *testing.T) {
	skipIfAlreadyNested(t)
	me, err := user.Current()
	if err != nil {
		t.Skipf("no account for the current user: %v", err)
	}
	fakeSudo := copyProgram(t, "/bin/sh", "elevate")
	uid := os.Getuid()

	tests := []struct {
		name string
		user string
		uid  int
		want detection
	}{
		{"run by the user it names", me.Username, uid,
			detection{Kind: NestedSudo, Submit: me.Username}},
		{"names a user who did not run it", "victim", nobodysUID,
			detection{Kind: NestedSudo, Submit: "current", Claim: "victim"}},
		{"name does not go with the uid", "victim", uid,
			detection{Kind: NestedSudo, Submit: me.Username, Claim: "victim"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := underShell(t, fakeSudo, nestedSudoEnv+"="+fakeSudo,
				"SUDO_USER="+tt.user, "SUDO_UID="+strconv.Itoa(tt.uid), "SUDO_GID=")
			if got != tt.want {
				t.Errorf("%+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestAnUnverifiedSudoClaimIsRecordedAsAClaim: under sudo to an ordinary
// account the ancestor cannot be inspected, so the name must not be lost.
func TestAnUnverifiedSudoClaimIsRecordedAsAClaim(t *testing.T) {
	meta := SessionMeta{SubmitUser: "bob", SubmitUID: 1001}
	meta.ApplyNesting(Nesting{SudoUser: "alice", SudoUID: 1000, SudoGID: 1000})

	if meta.SubmitUser != "bob" || meta.SubmitUID != 1001 {
		t.Errorf("submitter = %s/%d, want bob/1001 unchanged", meta.SubmitUser, meta.SubmitUID)
	}
	info := map[string]string{}
	for _, i := range meta.InfoMessages() {
		info[i.GetKey()] = i.GetStrval()
	}
	if info["logsh_unverified_sudo_user"] != "alice" {
		t.Errorf("logsh_unverified_sudo_user = %q, want alice", info["logsh_unverified_sudo_user"])
	}
}

// TestLogshInsideASessionDependsOnWhatThatSessionRecords drives the real
// recording paths: what a nested logsh concludes has to follow what the outer
// one keeps.
func TestLogshInsideASessionDependsOnWhatThatSessionRecords(t *testing.T) {
	skipIfAlreadyNested(t)
	probe := nestedRoleEnv + "=detect '" + testBinary(t) + "' '" + nestedHelperRun + "'"

	tests := []struct {
		name     string
		terminal bool
		config   func(*Config)
		script   string // %s is the probe
		metadata bool
		recorded bool
	}{
		{name: "terminal", terminal: true, script: "%s; true", recorded: true},
		{name: "terminal, output redirected", terminal: true, script: "%s >/dev/null; true"},
		{name: "terminal, input redirected", terminal: true, script: "%s </dev/null; true"},
		{name: "terminal, output not logged", terminal: true, script: "%s; true",
			config: func(c *Config) { c.LogTTYOut = false }},
		{name: "terminal, metadata only", terminal: true, script: "%s; true", metadata: true},
		{name: "streams", script: "%s; true", recorded: true},
		{name: "streams, output redirected", script: "%s >/dev/null; true"},
		{name: "streams, input not logged", script: "%s; true",
			config: func(c *Config) { c.LogStdin = new(false) }},
		{name: "streams, metadata only", script: "%s; true", metadata: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newStreamServer(t)
			cfg := streamConfig(srv.addr)
			cfg.LogTTYOut = true
			if tt.config != nil {
				tt.config(cfg)
			}
			cmdLog, err := OpenCommandLog(cfg)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "detection")
			t.Setenv("SUDO_USER", "")
			spec := shellSpec(cfg, StdIO{},
				strings.Replace(tt.script, "%s", nestedOutEnv+"='"+out+"' "+probe, 1))
			spec.CmdLog = cmdLog

			run := RunNonInteractive
			if tt.metadata {
				run = func(ctx context.Context, spec RunSpec) (Outcome, error) {
					return RunMetadataOnly(ctx, spec, Nesting{Kind: NestedSudo})
				}
			}
			var stdin *os.File
			if tt.terminal {
				_, stdin = outerTerminal(t)
				spec.Std = StdIO{In: stdin, Out: stdin, Err: stdin}
			} else {
				r, w := pipes(t)
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				stdin = r
				spec.Std = StdIO{In: stdin, Out: devNull(t), Err: devNull(t)}
			}
			if tt.terminal && !tt.metadata {
				_, err = RunRecorded(t.Context(), spec, TerminalIO{In: stdin, Out: io.Discard})
			} else {
				_, err = run(t.Context(), spec)
			}
			if err != nil {
				t.Fatal(err)
			}

			got := readDetection(t, out)
			want := detection{Kind: NestedNone, Submit: "current"}
			if tt.recorded {
				want = detection{Kind: NestedLogsh, Session: cmdLog.SessionID(), Submit: "current"}
			}
			if got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
			if _, err := askRecorder(os.Getpid()); err == nil {
				t.Error("the recorder still answers after its session ended")
			}
		})
	}
}
