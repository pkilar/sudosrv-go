//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"sudosrv/internal/logshell"
)

const (
	unusableDirEnv = "LOGSH_UNUSABLE_DIR"
	unusableArgEnv = "LOGSH_UNUSABLE_ARGV0"
	unusableNSEnv  = "LOGSH_UNUSABLE_NS"

	childRan   = "CHILD-RAN"
	sayItRan   = "printf CHILD-%s RAN"
	bannerText = "SESSION RECORDING IS DISABLED"
	viaMarker  = "proceeding UNRECORDED via break-glass marker"
	refusedLog = "session REFUSED"
)

// TestUnusableConfigSession is one logsh session, run as a subprocess because a
// session that proceeds replaces its process. It runs what main runs, with the
// configuration and the marker in a test directory.
func TestUnusableConfigSession(t *testing.T) {
	dir := os.Getenv(unusableDirEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	fallback := logshell.FallbackConfig()
	fallback.BreakGlassMarker = filepath.Join(dir, "bypass")
	fallback.ForceCommand.Shell = "/bin/sh"
	argv := []string{os.Getenv(unusableArgEnv)}
	if filepath.Base(argv[0]) != logshell.EntryName {
		argv = append(argv, "-c", os.Getenv("SSH_ORIGINAL_COMMAND"))
	}
	os.Exit(run(logshell.ParseInvocation(argv), func() (*logshell.Config, error) {
		return logshell.Load(filepath.Join(dir, "logsh.yaml"))
	}, fallback))
}

// recoveryHost is a configuration directory in some state of disrepair.
type recoveryHost struct {
	config     string      // contents of logsh.yaml; "" for none unless emptyFile
	emptyFile  bool        // create an empty logsh.yaml
	configMode os.FileMode // 0 for 0644
	marker     os.FileMode // 0 for no marker
	symlink    bool        // the marker is a symlink to a trusted file
	dirMode    os.FileMode // 0 for 0755
}

func (h recoveryHost) create(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Chmod after creating, so that the umask does not choose the mode.
	file := func(name, body string, mode os.FileMode) {
		path := filepath.Join(dir, name)
		must(os.WriteFile(path, []byte(body), 0o600))
		must(os.Chmod(path, mode))
	}
	must(os.Mkdir(dir, 0o700))
	if h.config != "" || h.emptyFile {
		file("logsh.yaml", h.config, orMode(h.configMode, 0o644))
	}
	switch {
	case h.symlink:
		file("real-marker", "", 0o600)
		must(os.Symlink("real-marker", filepath.Join(dir, "bypass")))
	case h.marker != 0:
		file("bypass", "", h.marker)
	}
	must(os.Chmod(dir, orMode(h.dirMode, 0o755)))
	return dir
}

func orMode(mode, fallback os.FileMode) os.FileMode {
	if mode == 0 {
		return fallback
	}
	return mode
}

// startSession runs one session against dir and returns its exit status and
// everything it printed.
func startSession(t *testing.T, dir, argv0, command, stdin, authInfo string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUnusableConfigSession$")
	cmd.Env = append(os.Environ(), unusableDirEnv+"="+dir, unusableArgEnv+"="+argv0,
		"SSH_ORIGINAL_COMMAND="+command, "SSH_USER_AUTH="+authInfo, "SSH_CONNECTION=",
		"GORACE=atexit_sleep_ms=0")
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("session did not end: %v\n%s", ctx.Err(), out)
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return exit.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatalf("session: %v\n%s", err, out)
	}
	return 0, string(out)
}

// asNamespaceRoot runs the calling test again as uid 0 of a new user namespace,
// where the files it creates are root-owned, and reports whether it did. The
// caller returns if so.
func asNamespaceRoot(t *testing.T) bool {
	t.Helper()
	if os.Getuid() == 0 {
		return false
	}
	if os.Getenv(unusableNSEnv) != "" {
		t.Fatal("the user namespace did not make this process root")
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), unusableNSEnv+"=1", "GORACE=atexit_sleep_ms=0")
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
	return true
}

// entryPoints are the two ways a session reaches logsh.
var entryPoints = []struct{ name, argv0 string }{
	{"login shell", "/usr/sbin/lsh"},
	{"forced command", "/usr/sbin/" + logshell.EntryName},
}

const brokenConfig = "record_users: [root\n"

// TestUnusableConfigHonoursTheBreakGlassMarker: whatever stops the
// configuration loading, a trusted marker lets the session run, unrecorded and
// loudly, and without one it is refused with a way out.
func TestUnusableConfigHonoursTheBreakGlassMarker(t *testing.T) {
	if asNamespaceRoot(t) {
		return
	}
	broken := map[string]recoveryHost{
		"syntax error":        {config: brokenConfig},
		"unknown key":         {config: "record_user: [root]\n"},
		"second document":     {config: "record_users: [root]\n---\nrecord_users: []\n"},
		"invalid value":       {config: "record_users: [root]\nshells:\n  lsh: sh\n"},
		"empty file":          {emptyFile: true},
		"no file":             {},
		"unsafe file mode":    {config: "record_users: [root]\n", configMode: 0o666},
		"unreadable as a map": {config: "- root\n"},
	}
	for _, entry := range entryPoints {
		for name, host := range broken {
			t.Run(entry.name+"/"+name, func(t *testing.T) {
				code, out := startSession(t, host.create(t), entry.argv0, sayItRan, "", "")
				if code != exitRefused || strings.Contains(out, childRan) {
					t.Fatalf("without a marker: code %d, output:\n%s", code, out)
				}
				for _, want := range []string{refusedLog, "configuration is unusable", "logsh -validate", "bypass"} {
					if !strings.Contains(out, want) {
						t.Errorf("refusal does not say %q:\n%s", want, out)
					}
				}

				host.marker = 0o600
				code, out = startSession(t, host.create(t), entry.argv0, sayItRan, "", "")
				if code != exitOK {
					t.Fatalf("with a marker: code %d, output:\n%s", code, out)
				}
				for _, want := range []string{childRan, bannerText, viaMarker, "configuration is unusable"} {
					if !strings.Contains(out, want) {
						t.Errorf("with a marker the output lacks %q:\n%s", want, out)
					}
				}
			})
		}
	}
}

// TestUnusableConfigRefusesAnUntrustedMarker covers every marker that a user
// other than root could have made or moved into place.
func TestUnusableConfigRefusesAnUntrustedMarker(t *testing.T) {
	if asNamespaceRoot(t) {
		return
	}
	for name, tc := range map[string]struct {
		host recoveryHost
		why  string
	}{
		"group-writable marker": {recoveryHost{marker: 0o620}, "IGNORED"},
		"world-writable marker": {recoveryHost{marker: 0o602}, "IGNORED"},
		"symlinked marker":      {recoveryHost{symlink: true}, "is a symlink and was ignored"},
		"group-writable directory": {
			recoveryHost{marker: 0o600, dirMode: 0o775}, "its directory"},
		"world-writable directory": {
			recoveryHost{marker: 0o600, dirMode: 0o777}, "its directory"},
		// What a user who can write the directory would leave behind after
		// renaming the root-owned configuration to the marker's name.
		"configuration renamed to the marker": {
			recoveryHost{marker: 0o644, dirMode: 0o777}, "its directory"},
	} {
		for _, entry := range entryPoints {
			t.Run(entry.name+"/"+name, func(t *testing.T) {
				host := tc.host
				host.config = brokenConfig
				code, out := startSession(t, host.create(t), entry.argv0, sayItRan, "", "")
				if code != exitRefused || strings.Contains(out, childRan) || strings.Contains(out, bannerText) {
					t.Fatalf("code %d, output:\n%s", code, out)
				}
				if !strings.Contains(out, tc.why) {
					t.Errorf("refused without saying %q:\n%s", tc.why, out)
				}
			})
		}
	}
}

// TestUnusableConfigLimitsOfTheMarker pins what the built-in settings cannot do
// and what they still allow.
func TestUnusableConfigLimitsOfTheMarker(t *testing.T) {
	if asNamespaceRoot(t) {
		return
	}
	host := recoveryHost{config: brokenConfig, marker: 0o600}

	t.Run("a name only the file maps is refused", func(t *testing.T) {
		code, out := startSession(t, host.create(t), "/usr/sbin/lcustom", sayItRan, "", "")
		if code != exitRefused || strings.Contains(out, childRan) {
			t.Fatalf("code %d, output:\n%s", code, out)
		}
		if !strings.Contains(out, "not in the shells map") {
			t.Errorf("refusal does not say why:\n%s", out)
		}
	})

	t.Run("forced command with no command gets the shell", func(t *testing.T) {
		code, out := startSession(t, host.create(t), "/usr/sbin/"+logshell.EntryName, "", sayItRan+"\n", "")
		if code != exitOK || !strings.Contains(out, childRan) || !strings.Contains(out, bannerText) {
			t.Fatalf("code %d, output:\n%s", code, out)
		}
	})

	for _, entry := range entryPoints {
		t.Run(entry.name+"/expired certificate is still refused", func(t *testing.T) {
			auth := expiringAuthFile(t, time.Now().Add(-time.Minute))
			code, out := startSession(t, host.create(t), entry.argv0, sayItRan, "", auth)
			if code != exitRefused || strings.Contains(out, childRan) {
				t.Fatalf("code %d, output:\n%s", code, out)
			}
			if !strings.Contains(out, "SSH certificate has expired") {
				t.Errorf("refused for another reason:\n%s", out)
			}
		})

		t.Run(entry.name+"/certificate expiry still ends the session", func(t *testing.T) {
			auth := expiringAuthFile(t, time.Now().Add(3*time.Second))
			code, out := startSession(t, host.create(t), entry.argv0,
				sayItRan+"; trap '' HUP TERM; while :; do sleep 60; done", "", auth)
			if code != 137 || !strings.Contains(out, childRan) || !strings.Contains(out, viaMarker) {
				t.Fatalf("code %d, output:\n%s", code, out)
			}
		})
	}
}

// TestLoadedConfigIgnoresTheFallback pins that a configuration which loads is
// applied as before, whether or not a marker happens to be there.
func TestLoadedConfigIgnoresTheFallback(t *testing.T) {
	if asNamespaceRoot(t) {
		return
	}
	for name, marker := range map[string]os.FileMode{"marker": 0o600, "no marker": 0} {
		for _, entry := range entryPoints {
			t.Run(entry.name+"/"+name, func(t *testing.T) {
				host := recoveryHost{config: "record_users: []\n", marker: marker}
				code, out := startSession(t, host.create(t), entry.argv0, sayItRan, "", "")
				if code != exitOK || !strings.Contains(out, childRan) {
					t.Fatalf("code %d, output:\n%s", code, out)
				}
				if strings.Contains(out, bannerText) || strings.Contains(out, "unusable") {
					t.Errorf("a working configuration was treated as broken:\n%s", out)
				}
			})
		}
	}
}

// expiringAuthFile writes an auth-info file whose certificate asks for the
// session to end at validBefore.
func expiringAuthFile(t *testing.T, validBefore time.Time) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: signer.PublicKey(), CertType: ssh.UserCert, KeyId: "alice",
		ValidPrincipals: []string{"alice"}, ValidBefore: uint64(validBefore.Unix()),
		Extensions: map[string]string{logshell.TerminateOnCertExpiryExtension: ""},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "auth")
	raw := "publickey " + cert.Type() + " " + base64.StdEncoding.EncodeToString(cert.Marshal()) + "\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
