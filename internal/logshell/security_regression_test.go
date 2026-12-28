// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/security_regression_test.go
package logshell

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/cryptotest"
	"time"

	pb "sudosrv/pkg/sudosrv_proto"
)

// --- break-glass marker ---------------------------------------------------

// breakGlassAlert evaluates the marker and returns what was reported about it.
func breakGlassAlert(t *testing.T, path string) (bool, string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	old := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = old }()

	cfg := DefaultConfig()
	cfg.BreakGlassMarker = path
	active := BreakGlassActive(cfg)
	said, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return active, string(said)
}

// rootOwnedFile returns path's mode, skipping when it is not a root-owned file
// on this host (a container with remapped ids, for example).
func rootOwnedFile(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Skipf("no %s here: %v", path, err)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 || st.Mode()&os.ModeSymlink != 0 {
		t.Skipf("%s is not a root-owned non-symlink here", path)
	}
	return st.Mode()
}

// Pins that only a real root-owned file opens the escape hatch. Without it any
// user who can create the marker switches off their own recording.
func TestBreakGlassRefusesUntrustedMarker(t *testing.T) {
	if mode := rootOwnedFile(t, "/etc/passwd"); mode.Perm()&0o022 != 0 {
		t.Skip("/etc/passwd is writable by group or other here")
	}

	t.Run("root-owned file is honoured", func(t *testing.T) {
		if active, said := breakGlassAlert(t, "/etc/passwd"); !active {
			t.Fatalf("a root-owned marker was refused: %q", said)
		}
	})

	t.Run("absent", func(t *testing.T) {
		active, said := breakGlassAlert(t, filepath.Join(t.TempDir(), "bypass"))
		if active || said != "" {
			t.Errorf("absent marker: active=%v alert=%q, want inactive and silent", active, said)
		}
	})

	t.Run("symlink to a root-owned file", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "bypass")
		if err := os.Symlink("/etc/passwd", link); err != nil {
			t.Fatal(err)
		}
		active, said := breakGlassAlert(t, link)
		if active {
			t.Error("a symlink marker was honoured; anyone could point one at a root-owned file")
		}
		if !strings.Contains(said, "is a symlink") {
			t.Errorf("alert = %q, want it refused as a symlink", said)
		}
	})

	t.Run("not owned by root", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("running as root; a self-owned marker is root-owned")
		}
		path := filepath.Join(t.TempDir(), "bypass")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		active, said := breakGlassAlert(t, path)
		if active {
			t.Error("a marker owned by the recorded user was honoured")
		}
		if !strings.Contains(said, "is owned by uid ") || !strings.Contains(said, "IGNORED") {
			t.Errorf("alert = %q, want an ownership refusal", said)
		}
	})

	// Root-owned files with write bits that exist on ordinary hosts, for where
	// the user-namespace test below cannot run.
	for _, path := range []string{"/dev/null", "/run/utmp", "/var/log/wtmp"} {
		t.Run("writable "+path, func(t *testing.T) {
			if rootOwnedFile(t, path).Perm()&0o022 == 0 {
				t.Skip("not writable by group or other here")
			}
			if active, _ := breakGlassAlert(t, path); active {
				t.Errorf("writable marker %s was honoured", path)
			}
		})
	}
}

// Pins each write bit separately. Without it a marker that a group, or everyone,
// can write is a recording off switch for them.
//
// A file owned by uid 0 is needed, so an unprivileged run re-executes itself in
// a user namespace that maps the test user to root.
func TestBreakGlassRefusesWritableRootOwnedMarker(t *testing.T) {
	const inNamespace = "LOGSH_TEST_BREAKGLASS_NS"
	if os.Getuid() != 0 {
		cmd := exec.CommandContext(t.Context(), os.Args[0],
			"-test.run=^TestBreakGlassRefusesWritableRootOwnedMarker$", "-test.v")
		cmd.Env = append(os.Environ(), inNamespace+"=1", "GORACE=atexit_sleep_ms=0")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Skipf("user namespaces are unavailable: %v", err)
		}
		if err := cmd.Wait(); err != nil || !strings.Contains(out.String(), "--- PASS") {
			t.Fatalf("in user namespace: %v\n%s", err, out.String())
		}
		return
	}

	path := filepath.Join(t.TempDir(), "bypass")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode   os.FileMode
		active bool
	}{{0o600, true}, {0o644, true}, {0o620, false}, {0o602, false}, {0o666, false}} {
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		if active, said := breakGlassAlert(t, path); active != tc.active {
			t.Errorf("mode %04o: active = %v, want %v (alert %q)", tc.mode, active, tc.active, said)
		}
	}
}

// --- configuration gate ----------------------------------------------------

// Pins the owner check on the config FILE, apart from the directory's. Without
// it a user-owned file chooses which binary a login shell execs.
func TestLoadRejectsConfigFileOwnedByAnotherUser(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root; needs a file whose owner differs from the directory's")
	}
	rootOwnedFile(t, "/etc/passwd")
	// The directory is ours and passes; the file resolves to one owned by uid 0.
	path := writeConfig(t, "record_users: [root]\n")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", path); err != nil {
		t.Fatal(err)
	}
	_, err := load(path, selfUID(t))
	if err == nil || !strings.Contains(err.Error(), "config file "+path+" is owned by uid 0") {
		t.Errorf("load = %v, want the config file refused for its owner", err)
	}
}

// --- dispatch and routing --------------------------------------------------

// Pins the shells map as an allowlist. Without it a symlink named after anything
// becomes a way to run it as a login shell.
func TestUnknownInvocationNameIsNeverTreatedAsAShell(t *testing.T) {
	cfg := DefaultConfig()
	for _, argv0 := range []string{"sh", "bash", "-bash", "/bin/sh", "-/bin/bash", "lrm", "lsh.bak", "x"} {
		inv := ParseInvocation([]string{argv0})
		if inv.IsAdmin() || inv.IsEntry() {
			t.Errorf("argv[0] %q dispatched as admin or entry", argv0)
			continue
		}
		shell, err := cfg.ResolveShell(inv.Name)
		if shell != "" || err == nil || !strings.Contains(err.Error(), "not in the shells map") {
			t.Errorf("argv[0] %q: ResolveShell = %q, %v; want it refused as unmapped", argv0, shell, err)
		}
	}

	// No argv, or an empty argv[0], is an administrative run with nothing to exec.
	for _, argv := range [][]string{nil, {}, {""}, {"-"}} {
		if inv := ParseInvocation(argv); !inv.IsAdmin() || len(inv.Args) != 0 {
			t.Errorf("ParseInvocation(%q) = %+v, want a bare admin invocation", argv, inv)
		}
	}
}

// Pins exact-key matching. A matcher that trims or splits on punctuation would
// run a route and silently drop, or reinterpret, the rest of the client string.
func TestRouteMetacharactersNeverSelectARoute(t *testing.T) {
	f := testRoutes()
	for key := range f.Routes {
		for _, meta := range []string{";", "&", "&&", "|", "||", ">", "<", "`", "$", "$(id)", "(", ")", "'", "\"", "\\", "#", "=x", "\x00", ";id"} {
			for _, original := range []string{key + meta, key + meta + " -x", meta + key} {
				got := f.Resolve(original)
				if got.Kind != RouteDefault || got.Path != "" || !slices.Equal(got.Args, []string{"-c", original}) {
					t.Errorf("Resolve(%q) = %v %q %q, want the default route with one -c element",
						original, got.Kind, got.Path, got.Args)
				}
			}
		}
	}

	// A matched Command route carries the client string as ONE element.
	const original = "git-shell -c 'a b'; rm -rf / && $(id) | tee x"
	got := f.Resolve(original)
	if got.Kind != RouteCommand || !slices.Equal(got.Args, []string{"-c", original}) {
		t.Errorf("command route = %v %q, want [-c <original>]", got.Kind, got.Args)
	}
}

// --- descriptor inheritance ------------------------------------------------

// fdProbe prints every descriptor above 2 that the shell running it holds.
const fdProbe = `i=3; while [ $i -le 1023 ]; do [ -e /proc/$$/fd/$i ] && echo "leaked $i $(readlink /proc/$$/fd/$i)"; i=$((i+1)); done; echo probed`

func leakedLines(out string) []string {
	var lines []string
	for l := range strings.Lines(out) {
		if l = strings.TrimRight(l, "\r\n"); strings.HasPrefix(l, "leaked ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// Pins that the recorded child gets 0, 1 and 2 only. With the journal or the
// server connection inherited, the recorded user rewrites their own transcript.
func TestRecordedChildInheritsOnlyStandardDescriptors(t *testing.T) {
	// Whatever the test runner itself leaked into this process is not logsh's.
	raw, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", fdProbe).Output()
	if err != nil {
		t.Fatal(err)
	}
	baseline := leakedLines(string(raw))

	for _, tc := range []struct {
		name        string
		interactive bool
		journal     bool
	}{
		{"non-interactive stream", false, false},
		{"non-interactive journal", false, true},
		{"interactive stream", true, false},
		{"interactive journal", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newMockServer(t)
			cfg := testConfig(srv.addr)
			cfg.LogStdout = new(true) // an I/O session, so the sink stays open
			script := fdProbe
			spool := t.TempDir()
			if tc.journal {
				cfg.Server.JournalDirectory = spool
				script += "; ls " + spool
			}
			spec := RunSpec{
				Config:     cfg,
				Invocation: Invocation{Name: "lsh", Args: []string{"-c", script}},
				ShellPath:  "/bin/sh",
				EnvShell:   "/bin/sh",
			}

			var out string
			if tc.interactive {
				_, slave := outerTerminal(t)
				var saw bytes.Buffer
				if _, err := RunRecorded(t.Context(), spec, TerminalIO{In: slave, Out: &saw}); err != nil {
					t.Fatalf("RunRecorded: %v", err)
				}
				out = saw.String()
			} else {
				f, err := os.CreateTemp(t.TempDir(), "out")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = f.Close() }()
				spec.Std = StdIO{In: emptyStdin(t), Out: f, Err: f}
				if _, err := RunNonInteractive(t.Context(), spec); err != nil {
					t.Fatalf("RunNonInteractive: %v", err)
				}
				b, err := os.ReadFile(f.Name())
				if err != nil {
					t.Fatal(err)
				}
				out = string(b)
			}

			if !strings.Contains(out, "probed") {
				t.Fatalf("the probe did not run: %q", out)
			}
			if tc.journal && !strings.Contains(out, JournalPrefix) {
				t.Fatalf("no journal existed while the child ran, so this proves nothing: %q", out)
			}
			for _, l := range leakedLines(out) {
				if !slices.Contains(baseline, l) {
					t.Errorf("the recorded child inherited a descriptor: %s", l)
				}
			}
		})
	}
}

// --- journal files ---------------------------------------------------------

// Pins the journal's name and mode. Without them other users read a privileged
// transcript, or session values steer where it is written.
func TestJournalFileIsPrivateAndRandomlyNamed(t *testing.T) {
	old := syscall.Umask(0) // the mode must come from logsh, not from the umask
	t.Cleanup(func() { syscall.Umask(old) })

	dir := t.TempDir()
	// A shared spool, which has to be sticky to be journalled into.
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	hostile := acceptFor(t)
	for _, key := range []string{"submituser", "runuser", "command", "ttyname", "submithost"} {
		hostile.GetAcceptMsg().InfoMsgs = append(hostile.GetAcceptMsg().InfoMsgs,
			&pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: "../../escape"}})
	}

	name := regexp.MustCompile(`^logsh-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.v2\.journal$`)
	for range 2 {
		sink, err := newJournalSink(dir, testConfig("127.0.0.1:1"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sink.Close(); _ = sink.file.Close() })
		if _, err := sink.Start(t.Context(), hostile); err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(sink.path) != dir || !name.MatchString(filepath.Base(sink.path)) {
			t.Errorf("journal path %q is not %s/logsh-<uuid4>.v2.journal", sink.path, dir)
		}
		st, err := os.Lstat(sink.path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode() != 0o600 {
			t.Errorf("journal mode = %v, want a regular file 0600", st.Mode())
		}
	}
	if got := journalFiles(t, dir); len(got) != 2 {
		t.Errorf("spool holds %q, want exactly the two journals", got)
	}
}

// Pins O_EXCL. Without it a file or symlink planted at the journal's path is
// opened and written as if it were a new journal.
func TestJournalCreationRefusesAPlantedPath(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig("127.0.0.1:1")

	// The same seed yields the same UUID, which makes the path predictable here.
	cryptotest.SetGlobalRandom(t, 1)
	first, err := newJournalSink(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.file.Close()
	if err := os.Remove(first.path); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, first.path); err != nil {
		t.Fatal(err)
	}

	// At the name a journal takes once it is made: it takes another, and what
	// was planted stays as it is.
	cryptotest.SetGlobalRandom(t, 1)
	second, err := newJournalSink(dir, cfg)
	if err != nil {
		t.Fatalf("a taken name stopped the journal: %v", err)
	}
	defer func() { _ = second.Close() }()
	if second.path == first.path {
		t.Fatalf("a planted path was taken by a new journal: %s", second.path)
	}
	if got, err := os.Readlink(first.path); err != nil || got != victim {
		t.Errorf("what was planted was touched: %q, %v", got, err)
	}

	// At the name it is made under, which nothing shows in advance: refused,
	// and not followed.
	if err := os.Symlink(victim, first.path+journalNew); err != nil {
		t.Fatal(err)
	}
	cryptotest.SetGlobalRandom(t, 1)
	third, err := newJournalSink(dir, cfg)
	if err == nil {
		_ = third.Close()
		t.Fatalf("a planted path was opened as a new journal: %s", third.path)
	}
	if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), first.path) {
		t.Errorf("error = %v, want fs.ErrExist for %s", err, first.path+journalNew)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "keep me" {
		t.Errorf("the victim changed: %q, %v", got, err)
	}
}

// Pins that a record cut short is corruption, not a clean end. Without it a
// damaged journal is sent without its tail and then deleted.
//
// The cut exactly after the 4-byte length prefix is deliberately absent: it is a
// known defect.
func TestTornJournalRecordIsCorrupt(t *testing.T) {
	for _, iobufs := range []bool{true, false} {
		name := map[bool]string{true: "io session", false: "event-only session"}[iobufs]
		t.Run(name, func(t *testing.T) {
			srv := newMockServer(t)
			cfg := testConfig(srv.addr)
			accept := acceptFor(t)
			accept.GetAcceptMsg().ExpectIobufs = iobufs
			exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
				ExitValue: 3, RunTime: timeSpec(time.Unix(1_000_000, 5)), Signal: "TERM"}}}
			full := framed(t, accept, exit)
			head := len(framed(t, accept))

			for cut := 1; cut < len(full)-head; cut++ {
				if cut == 4 {
					continue
				}
				body := full[:head+cut]
				path := writeJournal(t, t.TempDir(), body)
				err := FlushJournal(t.Context(), path, cfg)
				if !errors.Is(err, ErrJournalCorrupt) || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("cut %d bytes into the last record: error = %v, want a corrupt, "+
						"unexpected-EOF journal", cut, err)
				}
				kept, err := os.ReadFile(path + journalCorrupt)
				if err != nil || !bytes.Equal(kept, body) {
					t.Fatalf("cut %d: the journal was not kept intact: %v", cut, err)
				}
			}
			if _, _, _, _, acc := srv.snapshot(); acc != nil {
				t.Error("a torn journal was partly transmitted")
			}
		})
	}
}

// --- command log -----------------------------------------------------------

// Pins escaping on every kind of command-log record, not only CMD. Without it a
// newline in a file name or account name forges a second audit record.
func TestCommandLogEscapesEveryRecordKind(t *testing.T) {
	const forged = "x\nSESSION=forged\r\x1b[2K\x7f"
	cl := newCaptureLog(t)
	cl.Bind(SessionMeta{User: forged, TTYName: "/dev/" + forged, Command: forged}, forged)
	// Exe differs from argv[0], so the record carries both EXE= and CMD=.
	cl.Exec(ExecEvent{PID: 1, Exe: "/tmp/" + forged, Argv: []string{forged, forged}})
	cl.End(Outcome{Signal: forged})
	cl.Note(forged)

	records := cl.records()
	if len(records) != 4 {
		t.Fatalf("got %d records, want start, exec, end and note: %q", len(records), records)
	}
	if !strings.Contains(records[1], "EXE=/tmp/x#012") {
		t.Errorf("exec record has no escaped EXE field: %q", records[1])
	}
	for _, r := range records {
		if i := strings.IndexFunc(r, func(c rune) bool { return c < 0x20 || c == 0x7f }); i >= 0 {
			t.Errorf("control character %q survived into %q", r[i], r)
		}
		if !strings.Contains(r, "x#012SESSION=forged#015#033") {
			t.Errorf("record does not carry the escaped value: %q", r)
		}
	}
}
