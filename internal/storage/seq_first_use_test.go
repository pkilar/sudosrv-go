package storage

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The in-process mutex hides the race, so it takes processes: each takes one
// number from each of many new sequence files, and whichever is behind catches
// up with the one creating them.
func TestProcessesSharingANewSequenceFileAllGetANumber(t *testing.T) {
	const (
		childEnv  = "SUDOSRV_SEQ_FIRST_USE_CHILD"
		rounds    = 1500
		processes = 4
	)
	// A child works in the directory it was started in, on relative paths.
	if os.Getenv(childEnv) != "" {
		// Wait, so that the processes start together.
		fmt.Println("ready")
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		cfg := eventTestConfig(t)
		for i := range rounds {
			if _, err := getNextSeq(strconv.Itoa(i), cfg); err != nil {
				t.Errorf("round %d: %v", i, err)
				return
			}
		}
		return
	}

	root := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type child struct {
		cmd    *exec.Cmd
		start  func() error
		output *bufio.Reader
	}
	var children []child
	for range processes {
		cmd := exec.CommandContext(t.Context(), self, "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), childEnv+"=1")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		output := bufio.NewReader(stdout)
		for line := ""; line != "ready\n"; {
			if line, err = output.ReadString('\n'); err != nil {
				t.Fatalf("child did not get ready: %v", err)
			}
		}
		children = append(children, child{cmd, func() error {
			_, err := stdin.Write([]byte("go\n"))
			return errors.Join(err, stdin.Close())
		}, output})
	}
	for _, c := range children {
		if err := c.start(); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range children {
		var out strings.Builder
		_, readErr := c.output.WriteTo(&out)
		if err := errors.Join(readErr, c.cmd.Wait()); err != nil || !strings.Contains(out.String(), "--- PASS: "+t.Name()) {
			t.Errorf("child: %v\n%s", err, out.String())
		}
	}
	if t.Failed() {
		return
	}
	// One number for each process, none lost and none given twice.
	want := string(formatSeqFile(processes))
	for i := range rounds {
		if got := mustRead(t, filepath.Join(root, strconv.Itoa(i), "seq")); got != want {
			t.Fatalf("round %d: seq = %q, want %q", i, got, want)
		}
	}
}

func requireNoTemporarySequenceFiles(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, ".seq-*"))
	if err != nil || len(left) != 0 {
		t.Errorf("temporary files left: %v, %v", left, err)
	}
}

func TestFirstSequenceNumber(t *testing.T) {
	cfg := eventTestConfig(t)
	dir := t.TempDir()
	// What a crash between writing and linking leaves is no hindrance.
	stray := filepath.Join(dir, ".seq-stray")
	if err := os.WriteFile(stray, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := getNextSeq(dir, cfg)
	if err != nil || got != "00/00/01" {
		t.Fatalf("getNextSeq = %q, %v", got, err)
	}
	seq := filepath.Join(dir, "seq")
	if content := mustRead(t, seq); content != "000001\n" {
		t.Errorf("seq = %q", content)
	}
	info, err := os.Stat(seq)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("seq mode = %v", info.Mode())
	}
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	requireNoTemporarySequenceFiles(t, dir)
}

func TestCreatingTheSequenceFile(t *testing.T) {
	linkFails := func(errno syscall.Errno) func(string, string) error {
		return func(oldname, newname string) error {
			return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: errno}
		}
	}
	tests := map[string]struct {
		link    func(oldname, newname string) error
		want    string
		wantErr error
	}{
		"linked": {link: os.Link, want: "000000\n"},
		"another process got there first": {
			link: func(oldname, newname string) error {
				if err := os.WriteFile(newname, []byte("000007\n"), 0o600); err != nil {
					return err
				}
				return os.Link(oldname, newname)
			},
			want: "000007\n",
		},
		"no hard links, as on vfat":   {link: linkFails(syscall.EPERM), want: "000000\n"},
		"no hard links, not offered":  {link: linkFails(syscall.EOPNOTSUPP), want: "000000\n"},
		"no hard links, no such call": {link: linkFails(syscall.ENOSYS), want: "000000\n"},
		"link fails":                  {link: linkFails(syscall.EIO), wantErr: syscall.EIO},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "seq")
			f, err := openSeqFile(path, 0o600, tc.link)
			if f != nil {
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			requireNoTemporarySequenceFiles(t, dir)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("error = %v, want %v", err, tc.wantErr)
				}
				if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("seq file left: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := mustRead(t, path); got != tc.want {
				t.Errorf("seq = %q, want %q", got, tc.want)
			}
		})
	}
}

// A link in the sequence file's place is refused, dangling or not, and nothing
// is created through it.
func TestSequenceFileThatIsASymlinkIsRefused(t *testing.T) {
	cfg := eventTestConfig(t)
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(target, filepath.Join(dir, "seq")); err != nil {
		t.Fatal(err)
	}
	if _, err := getNextSeq(dir, cfg); err == nil {
		t.Error("a number was given out through a symlink")
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("target created: %v", err)
	}
}
