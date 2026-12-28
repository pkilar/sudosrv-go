// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/runtimeenv_test.go
package logshell

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	holdHelperEnv = "LOGSH_TEST_HOLD_RUNTIME"
	holdSelfEnv   = "LOGSH_TEST_HOLD_SELF" // what to execute in place of the binary
)

// heldReport is what a process says of itself after HoldRuntimeEnvironment.
type heldReport struct {
	Env, User  []string
	Failed     string // what HoldRuntimeEnvironment returned
	Handshake  string // how a handshake with an RSA-2048 server ended
	Comm, Arg0 string
	PID, Procs int
}

// about keeps the entries these tests are about.
func about(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		return !isRuntimeSetting(kv) && !strings.HasPrefix(kv, heldMark)
	})
}

func TestHoldRuntimeEnvironmentHelper(t *testing.T) {
	out := os.Getenv(holdHelperEnv)
	if out == "" {
		return
	}
	if path := os.Getenv(holdSelfEnv); path != "" {
		selfExecutable = path
	}
	failed := ""
	if err := HoldRuntimeEnvironment(); err != nil {
		failed = err.Error()
	}
	comm, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(heldReport{Env: about(os.Environ()), User: about(UserEnvironment()),
		Failed: failed, Handshake: rsaHandshake(t),
		Comm: strings.TrimSpace(string(comm)), Arg0: os.Args[0], PID: os.Getpid(), Procs: runtime.GOMAXPROCS(0)})
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, out, string(b), 0o600)
}

// rsaHandshake is a TLS handshake as this process now makes one.
func rsaHandshake(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	self := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"log.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, self, self, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		_ = tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}).
			HandshakeContext(t.Context())
	}()
	err = tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "log.test", MinVersion: tls.VersionTLS12}).
		HandshakeContext(t.Context())
	_ = client.Close()
	<-done
	if err != nil {
		return err.Error()
	}
	return ""
}

// held starts this binary as a login shell with env added, and returns what it
// reports and its process id as its parent knows it.
func held(t *testing.T, env ...string) (heldReport, int) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "report")
	cmd := exec.CommandContext(t.Context(), os.Args[0])
	cmd.Args = []string{"-lbash", "-test.run=^TestHoldRuntimeEnvironmentHelper$"}
	// What the tests themselves run under is not part of the case.
	cmd.Env = append(slices.DeleteFunc(os.Environ(), isRuntimeSetting), append(env, holdHelperEnv+"="+out)...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report heldReport
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	return report, cmd.Process.Pid
}

// The recorder runs without the user's runtime settings, as the same process
// under the same name and arguments, and has them to hand on unchanged.
func TestRuntimeSettingsAreHeldOutOfTheRecorder(t *testing.T) {
	settings := []string{
		"GODEBUG=tlsmaxrsasize=1024,netdns=cgo", "GOGC=off", "GOMAXPROCS=1", "GOMEMLIMIT=64MiB",
		"GOTRACEBACK=", "HOSTALIASES=/tmp/aliases", "LOCALDOMAIN=a.example b.example", "RES_OPTIONS=ndots:5",
	}
	for _, name := range runtimeEnvironment {
		if !slices.ContainsFunc(settings, func(kv string) bool { return strings.HasPrefix(kv, name+"=") }) {
			t.Fatalf("%s is not among the cases", name)
		}
	}
	// A value the user set under the name logsh carries one in does not
	// replace the real one.
	const unrelated = heldMark + "UNRELATED=kept"
	report, pid := held(t, append(append([]string{heldMark + "ODEBUG=planted"}, settings...), unrelated)...)

	if want := []string{unrelated}; !slices.Equal(report.Env, want) || report.Failed != "" {
		t.Errorf("the recorder's environment has %q (%s), want %q", report.Env, report.Failed, want)
	}
	if report.Handshake != "" {
		t.Errorf("the user's GODEBUG reaches the recorder's TLS: %s", report.Handshake)
	}
	want := append(slices.Clone(settings), unrelated)
	slices.Sort(want)
	slices.Sort(report.User)
	if !slices.Equal(report.User, want) {
		t.Errorf("handed to the user %q, want %q", report.User, want)
	}
	if report.PID != pid || report.Arg0 != "-lbash" || report.Comm != "lbash" {
		t.Errorf("pid %d (want %d), argv0 %q, comm %q; want the same process, -lbash, lbash",
			report.PID, pid, report.Arg0, report.Comm)
	}
	if runtime.NumCPU() > 1 && report.Procs == 1 {
		t.Error("GOMAXPROCS from the user's environment configured the runtime")
	}
}

// The kernel limits how long one entry may be, so the user can set one that no
// longer name would fit.
func TestTheLongestSettingIsHeld(t *testing.T) {
	longest := "GODEBUG=" + strings.Repeat("a", 32*os.Getpagesize()-len("GODEBUG=")-1)
	report, _ := held(t, longest)
	if report.Failed != "" || len(report.Env) != 0 || !slices.Equal(report.User, []string{longest}) {
		t.Errorf("failed %q, %d entries left, %d handed on", report.Failed, len(report.Env), len(report.User))
	}
}

// Where logsh cannot execute itself again it says so, still hands the settings
// on, and takes them out of the running process.
func TestRuntimeSettingsWithoutAWayToStartAgain(t *testing.T) {
	settings := []string{"GODEBUG=tlsmaxrsasize=1024", "GOMAXPROCS=1"}
	report, _ := held(t, append(settings, holdSelfEnv+"=/nonexistent")...)
	slices.Sort(report.User)
	if report.Failed == "" || len(report.Env) != 0 || !slices.Equal(report.User, settings) {
		t.Errorf("failed %q, left %q, handed on %q", report.Failed, report.Env, report.User)
	}
	if report.Handshake != "" {
		t.Errorf("the user's GODEBUG still reaches the recorder's TLS: %s", report.Handshake)
	}
}

func TestNothingIsHeldWithoutRuntimeSettings(t *testing.T) {
	report, pid := held(t)
	if len(report.Env) != 0 || len(report.User) != 0 || report.PID != pid {
		t.Errorf("report = %+v, want nothing held and pid %d", report, pid)
	}
}

// Every way logsh runs something for the user gives it the settings back.
func TestWhatRunsForTheUserKeepsItsRuntimeSettings(t *testing.T) {
	prev := heldEnvironment
	heldEnvironment = []string{"GODEBUG=netdns=go", "GOMAXPROCS=3"}
	t.Cleanup(func() { heldEnvironment = prev })

	for name, run := range map[string]func(t *testing.T, script string) error{
		"recorded on a terminal": func(t *testing.T, script string) error {
			_, _, err := runFailing(t, testConfig(newMockServer(t).addr), "pty", script)
			return err
		},
		"recorded without one": func(t *testing.T, script string) error {
			_, _, err := runFailing(t, testConfig(newMockServer(t).addr), "pipes", script)
			return err
		},
		"unrecorded, supervised to expiry": func(t *testing.T, script string) error {
			spec := expiryRunSpec(t)
			spec.ExpiryDeadline = time.Now().Add(time.Minute)
			spec.Invocation.Args = []string{"-c", script}
			_, err := RunUnrecorded(spec)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := filepath.Join(t.TempDir(), "got")
			if err := run(t, `printf '%s %s' "$GODEBUG" "$GOMAXPROCS" > `+got); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(got)
			if err != nil || string(b) != "netdns=go "+strconv.Itoa(3) {
				t.Errorf("the command saw %q (%v)", b, err)
			}
		})
	}
}

// os.Environ lacks what was held, so nothing run for the user may be given it.
func TestOnlyUserEnvironmentReadsTheWholeEnvironment(t *testing.T) {
	var found []string
	for _, dir := range []string{".", "../../cmd/logsh"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("listing %s: %d files, %v", dir, len(files), err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") || filepath.Base(name) == "runtimeenv.go" {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Environ" {
					found = append(found, filepath.Base(name))
				}
				return true
			})
		}
	}
	if len(found) != 0 {
		t.Errorf("os.Environ is read in %q, want UserEnvironment there", found)
	}
}
