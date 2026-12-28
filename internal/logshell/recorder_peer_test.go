package logshell

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The recorder's socket is abstract, so any local user can connect to it. Only
// its own user is told which session it records and which files it covers.
//
// A second user takes root, or a user namespace over the caller's subordinate
// uids (newuidmap).
func TestRecorderAnswersOnlyItsOwnUser(t *testing.T) {
	beacon := startRecorderBeacon("the-session")
	if beacon == nil {
		t.Fatal("no beacon")
	}
	defer beacon.close()
	if reply, err := askRecorder(os.Getpid()); err != nil || reply.Session != "the-session" {
		t.Fatalf("its own user: reply %+v, %v", reply, err)
	}

	// Run the test binary by descriptor: the other user cannot reach its path.
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = self.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	asOtherUser := func(args ...string) *exec.Cmd {
		argv := append([]string{"/proc/self/fd/3"}, args...)
		if os.Getuid() != 0 {
			argv = append([]string{
				"unshare", "--user", "--map-root-user", "--map-auto", "--",
				"setpriv", "--reuid=1", "--regid=1", "--clear-groups", "--",
			}, argv...)
		}
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.ExtraFiles = []*os.File{self}
		cmd.Dir = "/"
		// An unshare that fails can leave a child holding the output open,
		// which would be waited for forever.
		cmd.WaitDelay = 5 * time.Second
		if os.Getuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		return cmd
	}
	if os.Getuid() != 0 {
		needUserNamespace(t)
	}
	if out, err := asOtherUser("-test.run=^$").CombinedOutput(); err != nil {
		t.Skipf("cannot run as a second user: %v: %s", err, out)
	}

	cmd := asOtherUser("-test.run=^TestRecorderPeerHelperProcess$", "-test.v")
	cmd.Env = append(os.Environ(), "LOGSH_RECORDER_PEER="+strconv.Itoa(os.Getpid()))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	// "connected" shows the check is what kept the answer back.
	if !strings.Contains(string(out), `connected, answered ""`) {
		t.Errorf("another user was not refused:\n%s", out)
	}
}

func TestRecorderPeerHelperProcess(t *testing.T) {
	pid, err := strconv.Atoi(os.Getenv("LOGSH_RECORDER_PEER"))
	if err != nil {
		t.Skip("helper process")
	}
	conn, err := net.DialTimeout("unix", recorderSocketName(pid), beaconTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(beaconTimeout)); err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("connected, answered %q\n", answer)
}

// needUserNamespace skips the test where this account may not make a user
// namespace. It is asked before an unshare with --map-auto, which, refused, can
// leave a child holding its output that is then waited for forever. Without
// that flag unshare forks nothing.
func needUserNamespace(t *testing.T) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "unshare", "--user", "--map-root-user", "true").CombinedOutput()
	if err != nil {
		t.Skipf("cannot create a user namespace: %v: %s", err, out)
	}
}
