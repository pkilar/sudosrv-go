package logshell

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	pb "sudosrv/pkg/sudosrv_proto"
)

// byteStrings are values a user can put in an argument, an environment variable
// or a directory name that are not valid UTF-8.
var byteStrings = []struct{ name, value string }{
	{"lone 0xff", "a\xffb"},
	{"cut multi-byte sequence", "a\xe2\x82"},
	{"overlong encoding", "a\xc0\xafb"},
	{"surrogate half", "a\xed\xa0\x80b"},
}

// recordedStrings is every user-controlled string in an accept, by info key.
type recordedStrings map[string][]string

func stringsOf(accept *pb.AcceptMessage) recordedStrings {
	got := recordedStrings{}
	for _, info := range accept.GetInfoMsgs() {
		switch v := info.Value.(type) {
		case *pb.InfoMessage_Strval:
			got[info.GetKey()] = []string{v.Strval}
		case *pb.InfoMessage_Strlistval:
			got[info.GetKey()] = v.Strlistval.GetStrings()
		}
	}
	return got
}

// TestRecordedStringsArriveByteForByte runs a session whose argv, directory,
// requested command, client address and timezone all hold bytes that are not
// UTF-8, down each of the three delivery paths. None may refuse or skip
// the session, and the server must receive exactly the bytes the user supplied.
func TestRecordedStringsArriveByteForByte(t *testing.T) {
	for _, path := range []string{"streamed", "journalled", "journalled while the server is down"} {
		for _, tc := range byteStrings {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "cwd-"+tc.value)
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Skipf("filesystem refuses the name: %v", err)
				}
				t.Chdir(dir)
				t.Setenv("TZ", "tz-"+tc.value)

				srv := newMockServer(t)
				cfg := testConfig(srv.addr)
				if path != "streamed" {
					cfg.Server.JournalDirectory = t.TempDir()
				}
				if path == "journalled while the server is down" {
					quicken(t)
					cfg.Server.LogServers = []string{unreachableServer}
				}

				command := "true #" + tc.value
				null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = null.Close() }()
				outcome, err := RunNonInteractive(t.Context(), RunSpec{
					Config:     cfg,
					Invocation: Invocation{Name: "lsh", Args: []string{"-c", command}},
					ShellPath:  "/bin/sh",
					Std:        StdIO{In: null, Out: null, Err: null},
					Info:       SessionInfo{SSHCommand: command, SSHClient: "client-" + tc.value},
				})
				if path != "journalled while the server is down" && err != nil {
					t.Fatalf("RunNonInteractive: %v", err)
				}
				if outcome.ExitCode != 0 {
					t.Errorf("exit code = %d, want 0", outcome.ExitCode)
				}

				if path == "journalled while the server is down" {
					journal := readJournal(t, cfg.Server.JournalDirectory)
					cfg.Server.LogServers = []string{srv.addr}
					if err := FlushJournal(context.WithoutCancel(t.Context()), journal.path, cfg); err != nil {
						t.Fatalf("FlushJournal: %v", err)
					}
				}

				srv.mu.Lock()
				got := stringsOf(srv.accept)
				srv.mu.Unlock()
				for key, want := range map[string][]string{
					"runargv":           {"sh", "-c", command},
					"runcwd":            {dir},
					"submitcwd":         {dir},
					"logsh_ssh_command": {command},
					"logsh_ssh_client":  {"client-" + tc.value},
					"runenv":            {"TZ=tz-" + tc.value},
				} {
					if !slices.Equal(got[key], want) {
						t.Errorf("%s = %q, want %q", key, got[key], want)
					}
				}
			})
		}
	}
}

// TestLongNonASCIICommandArrivesValid runs a session whose requested command is
// longer than the record keeps, and checks what the server receives.
func TestLongNonASCIICommandArrivesValid(t *testing.T) {
	// Six bytes of prefix put the budget in the middle of a character.
	command := "true #" + strings.Repeat("é", 1000)
	srv := newMockServer(t)
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if _, err := RunNonInteractive(t.Context(), RunSpec{
		Config:     testConfig(srv.addr),
		Invocation: Invocation{Name: "lsh", Args: []string{"-c", command}},
		ShellPath:  "/bin/sh",
		Std:        StdIO{In: null, Out: null, Err: null},
		Info:       SessionInfo{SSHCommand: command},
	}); err != nil {
		t.Fatalf("RunNonInteractive: %v", err)
	}

	srv.mu.Lock()
	got := stringsOf(srv.accept)
	srv.mu.Unlock()
	short := strings.Join(got["logsh_ssh_command"], "")
	kept, marked := strings.CutSuffix(short, "...")
	if !marked || !utf8.ValidString(short) || !strings.HasPrefix(command, kept) || len(short) > DefaultCommandLogMaxLen {
		t.Errorf("logsh_ssh_command = %d bytes ending %q", len(short), short[max(len(short)-8, 0):])
	}
	if want := []string{"sh", "-c", command}; !slices.Equal(got["runargv"], want) {
		t.Errorf("runargv was not kept whole")
	}
}

// TestCommandLogShowsBytesThatAreNotUTF8 pins that the command log records a
// command holding such bytes, with each one visible as an escape.
func TestCommandLogShowsBytesThatAreNotUTF8(t *testing.T) {
	var line string
	log := &CommandLog{maxLen: DefaultCommandLogMaxLen, out: func(s string) { line = s }}
	log.Exec(ExecEvent{PID: 7, Argv: []string{"echo", "a\xffb", "c\xc0\xaf", "d\xe2\x82"}})
	if want := "CMD=echo a#377b c#300#257 d#342#202"; !strings.Contains(line, want) {
		t.Errorf("command log line = %q, want it to contain %q", line, want)
	}
}

// TestUnverifiedSudoUserArrivesByteForByte covers the one recorded string a
// non-interactive passthrough does not carry: the SUDO_USER claim of a nested
// session.
func TestUnverifiedSudoUserArrivesByteForByte(t *testing.T) {
	for _, tc := range byteStrings {
		t.Run(tc.name, func(t *testing.T) {
			srv := newMockServer(t)
			null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = null.Close() }()
			if _, err := RunMetadataOnly(t.Context(), RunSpec{
				Config:     testConfig(srv.addr),
				Invocation: Invocation{Name: "lsh", Args: []string{"-c", "true"}},
				ShellPath:  "/bin/sh",
				Std:        StdIO{In: null, Out: null, Err: null},
			}, Nesting{Kind: NestedSudo, SudoUser: "sudo-" + tc.value, SudoUID: -1, SudoGID: -1}); err != nil {
				t.Fatalf("RunMetadataOnly: %v", err)
			}

			srv.mu.Lock()
			got := stringsOf(srv.accept)["logsh_unverified_sudo_user"]
			srv.mu.Unlock()
			if want := []string{"sudo-" + tc.value}; !slices.Equal(got, want) {
				t.Errorf("logsh_unverified_sudo_user = %q, want %q", got, want)
			}
		})
	}
}

// straddling places a character of each multi-byte width across every byte
// offset around limit.
func straddling(limit int, each func(value string)) {
	for _, char := range []string{"é", "€", "𝄞"} {
		for start := limit - 12; start <= limit; start++ {
			each(strings.Repeat("a", start) + strings.Repeat(char, 40))
		}
	}
}

// TestTruncatedSSHCommandIsCutBetweenCharacters pins that shortening a valid
// UTF-8 command never turns it into an invalid one, and stays visibly marked.
func TestTruncatedSSHCommandIsCutBetweenCharacters(t *testing.T) {
	straddling(DefaultCommandLogMaxLen-len("..."), func(value string) {
		got := truncateForRecord(value)
		kept, marked := strings.CutSuffix(got, "...")
		if !marked || !utf8.ValidString(got) || !strings.HasPrefix(value, kept) ||
			len(got) > DefaultCommandLogMaxLen || len(got) <= DefaultCommandLogMaxLen-utf8.UTFMax {
			t.Fatalf("truncateForRecord(%d bytes) = %d bytes ending %q", len(value), len(got), got[len(got)-10:])
		}
	})
}

// TestTruncatedCommandLogLineIsCutBetweenCharacters is the same property for the
// command log, whose marker also says how long the record was.
func TestTruncatedCommandLogLineIsCutBetweenCharacters(t *testing.T) {
	const limit = 200
	var line string
	log := &CommandLog{maxLen: limit, out: func(s string) { line = s }}
	// The marker names the original length, so its own width is known.
	straddling(limit-len("...[truncated, 200 bytes]"), func(value string) {
		log.write(value)
		kept, _, marked := strings.Cut(line, "...[truncated, ")
		if !marked || !utf8.ValidString(line) || !strings.HasPrefix(value, kept) || len(line) > limit {
			t.Fatalf("write(%d bytes) produced %q", len(value), line)
		}
	})
}

// TestTruncationKeepsBytesThatAreNotUTF8 pins that the boundary rule only ever
// backs off from the middle of a real character: other bytes are cut where the
// budget ends and are otherwise unchanged.
func TestTruncationKeepsBytesThatAreNotUTF8(t *testing.T) {
	budget := DefaultCommandLogMaxLen - len("...")
	for name, value := range map[string]string{
		"continuation bytes only": strings.Repeat("\x80", 2000),
		"0xff only":               strings.Repeat("\xff", 2000),
		"cut sequence at the cut": strings.Repeat("a", budget-2) + "\xe2\x82" + strings.Repeat("b", 100),
		"overlong at the cut":     strings.Repeat("a", budget-1) + "\xc0\xaf" + strings.Repeat("b", 100),
	} {
		if got, want := truncateForRecord(value), value[:budget]+"..."; got != want {
			t.Errorf("%s: kept %d bytes ending %q, want the first %d unchanged", name, len(got), got[len(got)-8:], budget)
		}
	}
	// A character straddling the cut in an otherwise invalid value still stays
	// whole.
	value := "\xff" + strings.Repeat("a", budget-2) + "€" + strings.Repeat("b", 100)
	if got, want := truncateForRecord(value), value[:budget-1]+"..."; got != want {
		t.Errorf("mixed value ends %q, want %q", got[len(got)-8:], want[len(want)-8:])
	}
}
