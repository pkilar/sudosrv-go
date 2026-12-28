// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/spool_names_test.go
package logshell

// The other accounts of a shared spool see the names in it and can create
// files there. Nothing they create may stop a journal being made, moved or
// delivered, and a move that a crash cut off has to be finished.

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// recorded makes a journal of an event-only session that is over but for its
// delivery.
func recorded(t *testing.T, dir string, cfg *Config) *journalSink {
	t.Helper()
	j, err := newJournalSink(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err := j.Start(t.Context(), eventAccept()); err != nil {
		t.Fatal(err)
	}
	if err := j.Send(exitMsg()); err != nil {
		t.Fatal(err)
	}
	return j
}

// takeName puts a directory, which nothing can be renamed over, at path.
func takeName(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

// onlyJournal returns the one regular file in the spool.
func onlyJournal(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			files = append(files, e.Name())
		}
	}
	if len(files) != 1 {
		t.Fatalf("spool holds the files %q, want one", files)
	}
	return files[0]
}

func TestTakenClaimNamesDoNotStopTheDeliveryAtLogout(t *testing.T) {
	dir := t.TempDir()
	srv := newScriptedServer(t, takes)
	j := recorded(t, dir, spoolConfig(dir, srv.addr))
	takeName(t, j.path+journalFlushing)
	takeName(t, j.path+journalUndelivered+journalFlushing)

	if err := j.Finish(t.Context(), 0); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got := srv.received(0); len(got) != 2 {
		t.Errorf("the server received %d messages, want 2", len(got))
	}
}

// A journal that cannot be sent at logout is parked, and one that the timer
// cannot send either is put back, each past a name somebody else holds.
func TestTakenNamesDoNotStopAParkedJournalBeingDeliveredLater(t *testing.T) {
	shortRetries(t)
	dir := t.TempDir()
	down := spoolConfig(dir, unreachableServer)
	j := recorded(t, dir, down)
	parked := j.path + journalUndelivered
	takeName(t, parked)
	takeName(t, j.path+journalFlushing)

	if err := j.Finish(t.Context(), 0); err == nil {
		t.Fatal("Finish succeeded with no server")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	name := onlyJournal(t, dir)
	if !strings.HasPrefix(name, JournalPrefix) || !strings.HasSuffix(name, JournalSuffix+journalUndelivered) {
		t.Fatalf("parked as %q", name)
	}
	takeName(t, filepath.Join(dir, name+journalFlushing))
	if res, report := deliverNow(t, down); res.Failed != 1 {
		t.Fatalf("with no server: %+v: %s", res, report)
	}
	name = onlyJournal(t, dir)
	if !strings.HasSuffix(name, JournalSuffix+journalUndelivered) {
		t.Fatalf("put back as %q", name)
	}
	if res, report := deliverNow(t, spoolConfig(dir, newScriptedServer(t, takes).addr)); res.Delivered != 1 {
		t.Fatalf("with a server: %+v: %s", res, report)
	}
}

func shortRetries(t *testing.T) {
	t.Helper()
	prev := journalRetryBudget
	journalRetryBudget = time.Millisecond
	t.Cleanup(func() { journalRetryBudget = prev })
}

// The name a claimed journal came from is free while it is claimed, for anybody
// to take.
func TestJournalIsPutBackPastANameTakenWhileItWasClaimed(t *testing.T) {
	dir := t.TempDir()
	data := framed(t, eventAccept())
	journal := spoolFile(t, dir, "logsh-a.v2.journal", data)
	srv := newHookedServer(t, func(int, *scriptedServer) {
		if err := os.Mkdir(journal, 0o700); err != nil {
			t.Error(err)
		}
	}, answers(&pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "server shutting down"}}))

	if err := FlushJournal(t.Context(), journal, spoolConfig(dir, srv.addr)); err == nil {
		t.Fatal("FlushJournal succeeded")
	}
	name := onlyJournal(t, dir)
	if !strings.HasSuffix(name, journalLockedSuffix) {
		t.Fatalf("put back as %q", name)
	}
	if res, report := deliverNow(t, spoolConfig(dir, newScriptedServer(t, takes).addr)); res.Delivered != 1 {
		t.Fatalf("%+v: %s", res, report)
	}
}

// Each terminal name can be taken, and the journal still leaves the state it
// was in for the one it has reached.
func TestTakenNamesDoNotStopAJournalBeingSetAside(t *testing.T) {
	for suffix, tc := range map[string]struct {
		data   func(t *testing.T) []byte
		script func(int, *scriptedServer, protocol.Processor, net.Conn)
	}{
		journalCorrupt:       {func(*testing.T) []byte { return []byte("not a journal") }, takes},
		journalIncomplete:    {func(t *testing.T) []byte { return framed(t, ioAccept()) }, takes},
		journalRejected:      {func(t *testing.T) []byte { return framed(t, eventAccept()) }, answers(errorReply("no"))},
		journalIndeterminate: {func(t *testing.T) []byte { return framed(t, ioAccept(), exitMsg()) }, takes},
	} {
		t.Run(suffix, func(t *testing.T) {
			dir := t.TempDir()
			data := tc.data(t)
			journal := spoolFile(t, dir, "logsh-a.v2.journal", data)
			takeName(t, journal+suffix)

			err := FlushJournal(t.Context(), journal, spoolConfig(dir, newScriptedServer(t, tc.script).addr))
			if !terminalOutcome(err) {
				t.Fatalf("FlushJournal = %v, want a terminal outcome", err)
			}
			name := onlyJournal(t, dir)
			if !strings.HasSuffix(name, journalLockedSuffix+suffix) {
				t.Errorf("kept as %q", name)
			}
			if !strings.Contains(err.Error(), filepath.Join(dir, name)) {
				t.Errorf("the error does not say where the journal is: %v", err)
			}
			if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != string(data) {
				t.Errorf("the journal changed: %v", err)
			}
		})
	}
	t.Run("abandoned by recording", func(t *testing.T) {
		dir := t.TempDir()
		j := recorded(t, dir, spoolConfig(dir, unreachableServer))
		takeName(t, j.path+journalIncomplete)
		kept, err := j.abandon()
		if err != nil {
			t.Fatal(err)
		}
		if name := onlyJournal(t, dir); filepath.Join(dir, name) != kept || !strings.HasSuffix(name, journalIncomplete) {
			t.Errorf("kept as %q, said to be %q", name, kept)
		}
	})
}

// Another process takes the name a journal is due as soon as it can read it off
// the one the journal is made under.
func TestWatchingTheSpoolDoesNotStopJournalsBeingMade(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Skipf("no inotify: %v", err)
	}
	events := os.NewFile(uintptr(fd), "inotify")
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_CREATE); err != nil {
		t.Fatal(errors.Join(err, events.Close()))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			n, err := events.Read(buf)
			if err != nil {
				return
			}
			for off := 0; off < n; {
				ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off])) // #nosec G103 -- the kernel's event layout
				name := strings.TrimRight(string(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+int(ev.Len)]), "\x00")
				off += unix.SizeofInotifyEvent + int(ev.Len)
				if due, ok := strings.CutSuffix(name, journalNew); ok {
					_ = os.Mkdir(filepath.Join(dir, due), 0o700) // too late is fine
				}
			}
		}
	}()
	defer func() {
		if err := events.Close(); err != nil {
			t.Error(err)
		}
		<-done
	}()

	cfg := spoolConfig(dir, unreachableServer)
	for i := range 40 {
		j, err := newJournalSink(dir, cfg)
		if err != nil {
			t.Fatalf("journal %d was not made: %v", i, err)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A rename by link and remove that a crash cuts off leaves both names on one
// file. Each pair a move of a journal can leave is finished by the next run.
func TestSpoolDeliveryFinishesARenameThatWasCutOff(t *testing.T) {
	const plain = "logsh-a.v2.journal"
	undelivered := plain + journalUndelivered
	for name, tc := range map[string]struct {
		from, to, kept string
		delivered      bool
	}{
		"naming a new journal":       {plain + journalNew, plain, plain, true},
		"claiming":                   {plain, plain + journalFlushing, plain, true},
		"claiming a parked one":      {undelivered, undelivered + journalFlushing, undelivered, true},
		"un-claiming":                {plain + journalFlushing, plain, plain, true},
		"un-claiming a parked one":   {undelivered + journalFlushing, undelivered, undelivered, true},
		"parking after logout":       {plain, undelivered, undelivered, true},
		"setting aside at recording": {plain, plain + journalIncomplete, plain + journalIncomplete, false},
		"parking as incomplete":      {plain + journalFlushing, plain + journalIncomplete, plain + journalIncomplete, false},
		"parking as corrupt":         {plain + journalFlushing, plain + journalCorrupt, plain + journalCorrupt, false},
		"parking as rejected":        {plain + journalFlushing, plain + journalRejected, plain + journalRejected, false},
		"parking as indeterminate":   {plain + journalFlushing, plain + journalIndeterminate, plain + journalIndeterminate, false},
		"parking as delivered":       {plain + journalFlushing, plain + journalDelivered, plain + journalDelivered, false},
		"to an unforeseen name":      {plain, unforeseenName(undelivered), "", true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.kept == "" {
				tc.kept = tc.to
			}
			dir := t.TempDir()
			data := framed(t, eventAccept(), exitMsg())
			from := spoolFile(t, dir, tc.from, data)
			if err := os.Link(from, filepath.Join(dir, tc.to)); err != nil {
				t.Fatal(err)
			}
			srv := newScriptedServer(t, takes)

			res, report := deliverNow(t, spoolConfig(dir, srv.addr))

			if !strings.Contains(report, "finished a rename") {
				t.Errorf("nothing said of the rename: %s", report)
			}
			if tc.delivered {
				if res != (SpoolResult{Delivered: 1}) {
					t.Fatalf("result = %+v: %s", res, report)
				}
				if left := journalFiles(t, dir); len(left) != 0 {
					t.Errorf("left %q", left)
				}
				return
			}
			if got := contents(t, dir); len(got) != 1 || got[tc.kept] != string(data) {
				t.Errorf("spool holds %q, want only %q: %s", journalFiles(t, dir), tc.kept, report)
			}
			if got := srv.received(0); len(got) != 0 {
				t.Errorf("sent %v", got)
			}
		})
	}
}

func TestSpoolDeliveryLeavesTwoNamesThatNoRenameLeft(t *testing.T) {
	for name, pair := range map[string][2]string{
		"two sessions":          {"logsh-a.v2.journal", "logsh-b.v2.journal"},
		"two states of the end": {"logsh-a.v2.journal" + journalRejected, "logsh-a.v2.journal" + journalUndelivered},
		"parked back":           {"logsh-a.v2.journal" + journalUndelivered, "logsh-a.v2.journal" + journalIncomplete},
		"not a journal's name":  {"logsh-a.v2.journal", "other"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			first := spoolFile(t, dir, pair[0], framed(t, eventAccept()))
			if err := os.Link(first, filepath.Join(dir, pair[1])); err != nil {
				t.Fatal(err)
			}
			srv := newScriptedServer(t, takes)
			res, report := deliverNow(t, spoolConfig(dir, srv.addr))
			if res.Delivered != 0 {
				t.Errorf("delivered: %s", report)
			}
			for _, path := range pair {
				if _, err := os.Lstat(filepath.Join(dir, path)); err != nil {
					t.Errorf("%s is gone: %v", path, err)
				}
			}
		})
	}
}

// The writer of a journal may be between the two steps itself.
func TestSpoolDeliveryLeavesBothNamesOfAHeldJournal(t *testing.T) {
	dir := t.TempDir()
	making := spoolFile(t, dir, "logsh-a.v2.journal"+journalNew, framed(t, eventAccept()))
	held, err := holdJournal(making)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if err := os.Link(making, filepath.Join(dir, "logsh-a.v2.journal")); err != nil {
		t.Fatal(err)
	}
	res, report := deliverNow(t, spoolConfig(dir, unreachableServer))
	if res != (SpoolResult{InUse: 1}) {
		t.Errorf("result = %+v: %s", res, report)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 2 {
		t.Errorf("spool holds %v: %v", left, err)
	}
}

// failRenames has renameat2 answer every call that fails accepts with err.
func failRenames(t *testing.T, err error, fails func(from, to string) bool) {
	t.Helper()
	prev := renameat2
	renameat2 = func(olddirfd int, from string, newdirfd int, to string, flags uint) error {
		if fails(from, to) {
			return err
		}
		return prev(olddirfd, from, newdirfd, to, flags)
	}
	t.Cleanup(func() { renameat2 = prev })
}

// A filesystem that cannot rename without replacing gets the same answers by
// link and remove.
func TestSpoolWorksWhereRenameCannotBeToldNotToReplace(t *testing.T) {
	failRenames(t, unix.EINVAL, func(string, string) bool { return true })
	shortRetries(t)
	dir := t.TempDir()
	j := recorded(t, dir, spoolConfig(dir, unreachableServer))
	other := spoolFile(t, dir, filepath.Base(j.path)+journalUndelivered, []byte("another record"))
	if err := j.Finish(t.Context(), 0); err == nil {
		t.Fatal("Finish succeeded with no server")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(other); err != nil || string(got) != "another record" {
		t.Errorf("the other file was written over: %q, %v", got, err)
	}
	if got := journalFiles(t, dir); len(got) != 2 {
		t.Errorf("spool holds %q", got)
	}
}

// A rename that fails for any other reason leaves the journal where it is, and
// nothing is sent that could be sent again.
func TestJournalThatCannotBeMovedStaysWhereItIs(t *testing.T) {
	data := func(t *testing.T) []byte { return framed(t, eventAccept()) }
	t.Run("claim", func(t *testing.T) {
		dir := t.TempDir()
		journal := spoolFile(t, dir, "logsh-a.v2.journal", data(t))
		failRenames(t, unix.EIO, func(string, string) bool { return true })
		srv := newScriptedServer(t, takes)
		if err := FlushJournal(t.Context(), journal, spoolConfig(dir, srv.addr)); !errors.Is(err, unix.EIO) {
			t.Fatalf("FlushJournal = %v", err)
		}
		if _, err := os.Lstat(journal); err != nil {
			t.Error(err)
		}
		if got := srv.received(0); len(got) != 0 {
			t.Errorf("sent %v", got)
		}
	})
	t.Run("park", func(t *testing.T) {
		dir := t.TempDir()
		journal := spoolFile(t, dir, "logsh-a.v2.journal", data(t))
		failRenames(t, unix.EIO, func(_, to string) bool { return strings.HasSuffix(to, journalRejected) })
		cfg := spoolConfig(dir, newScriptedServer(t, answers(errorReply("no"))).addr)
		if err := FlushJournal(t.Context(), journal, cfg); !errors.Is(err, unix.EIO) {
			t.Fatalf("FlushJournal = %v", err)
		}
		if _, err := os.Lstat(journal + journalFlushing); err != nil {
			t.Error(err)
		}
		if res, report := deliverNow(t, cfg); res != (SpoolResult{Waiting: 1}) {
			t.Errorf("a claimed journal was taken up again: %+v: %s", res, report)
		}
	})
}

func TestUnforeseenNames(t *testing.T) {
	for _, name := range []string{
		"logsh-0b5e2c1a-1111-4222-8333-944455556666.v2.journal",
		"logsh-a.journal" + journalUndelivered,
		"logsh-a.v2.journal" + journalUndelivered + journalFlushing,
	} {
		path := filepath.Join("/var/spool.d/logsh", name)
		first := unforeseenName(path)
		second := unforeseenName(first)
		id, rest, _ := strings.Cut(name, ".")
		for _, got := range []string{first, second} {
			base := filepath.Base(got)
			if filepath.Dir(got) != filepath.Dir(path) || !strings.HasPrefix(base, id+".") || !strings.HasSuffix(base, "."+rest) {
				t.Errorf("%s became %s", path, got)
			}
			if len(base) != len(name)+2*nonceBytes+1 {
				t.Errorf("%s has not the length of one added part", base)
			}
		}
		if first == second {
			t.Errorf("the same name twice: %s", first)
		}
	}
}

// asRootOfManyAccounts reports whether the test is running where it can act as
// several accounts, and if not runs it again in a user namespace that can.
func asRootOfManyAccounts(t *testing.T) bool {
	t.Helper()
	const child = "LOGSH_TEST_MANY_ACCOUNTS"
	if os.Getenv(child) != "" {
		// The host's root has no uid here, and shows as one that does.
		prev := spoolHostOwner
		spoolHostOwner = func(uid uint32) bool { return prev(uid) || uid == 65534 }
		t.Cleanup(func() { spoolHostOwner = prev })
		return true
	}
	needUserNamespace(t)
	unshare := []string{"--map-auto", "--map-root-user"}
	// Giving a file away is what the test does there, and where AppArmor
	// restricts user namespaces unshare succeeds yet leaves no capability.
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "unshare", append(unshare, "chown", "1", probe)...).CombinedOutput(); err != nil {
		t.Skipf("needs a user namespace that can give a file to another account (unshare --map-auto, chown): %v: %s", err, out)
	}
	cmd := exec.CommandContext(t.Context(), "unshare", append(unshare, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")...)
	cmd.Env = append(os.Environ(), child+"=1", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	switch {
	case err == nil && strings.Contains(string(out), "--- SKIP"):
		t.Skipf("cannot run in the user namespace:\n%s", out)
	case err != nil || !strings.Contains(string(out), "--- PASS"):
		t.Fatalf("in user namespace: %v\n%s", err, out)
	}
	return false
}

// The victim and the other account are two real uids in a spool set up as the
// deployment guide says.
func TestAnotherAccountCannotStopADeliveryByTakingNames(t *testing.T) {
	if !asRootOfManyAccounts(t) {
		return
	}
	dir, err := os.MkdirTemp("", "spool")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	cfg := spoolConfig(dir, newScriptedServer(t, takes).addr)
	victim := spoolFile(t, dir, "logsh-v.v2.journal", framed(t, acceptNaming(submituid(1000)), exitMsg()))
	if err := os.Chown(victim, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	take := exec.CommandContext(ctx, "sh", "-c",
		`for j in "$1"/logsh-*.journal; do mkdir "$j.flushing" "$j.undelivered.flushing"; done`, "sh", dir)
	take.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1001, Gid: 1001, NoSetGroups: true}}
	if out, err := take.CombinedOutput(); err != nil {
		t.Skipf("the other account cannot reach %s: %v: %s", dir, err, out)
	}
	res, report := deliverNow(t, cfg)
	if res.Delivered != 1 {
		t.Fatalf("result = %+v: %s", res, report)
	}
}

// waitedSince gives the journals times of last change in the order they are
// listed, however coarse the filesystem's clock.
func waitedSince(t *testing.T, paths ...string) {
	t.Helper()
	var last time.Time
	for _, path := range paths {
		for {
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if at := lastChanged(info); at.After(last) {
				last = at
				break
			}
		}
	}
}

// silentServer accepts connections and never says hello.
func silentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var open []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open = append(open, c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		for _, c := range open {
			_ = c.Close()
		}
	})
	return ln.Addr().String()
}

// oneByOne has a configuration whose every journal runs out of its time and
// whose runs are over about as soon as one has.
func oneByOne(t *testing.T, dir string) *Config {
	t.Helper()
	cfg := spoolConfig(dir, silentServer(t))
	cfg.Server.DeliveryJournalTimeout = 100 * time.Millisecond
	cfg.Server.DeliveryRunTimeout = 50 * time.Millisecond
	return cfg
}

// tried runs deliveries until n journals have been tried, and returns the
// session ids in the order they were.
func tried(t *testing.T, cfg *Config, n int) []string {
	t.Helper()
	var ids []string
	for range n {
		_, report := deliverNow(t, cfg)
		for line := range strings.Lines(report) {
			if name, ok := strings.CutPrefix(line, "not delivered: "+JournalPrefix); ok {
				id, _, _ := strings.Cut(name, ".")
				ids = append(ids, id)
			}
		}
		if len(ids) >= n {
			return ids[:n]
		}
	}
	t.Fatalf("after %d runs only %q had been tried", n, ids)
	return nil
}

func eventJournal(t *testing.T, dir, id string) string {
	t.Helper()
	return spoolFile(t, dir, JournalPrefix+id+journalLockedSuffix, framed(t, eventAccept()))
}

// What has waited longest goes first, and what has run out of its time goes
// after what has not been tried, even where that appeared later. A run that has
// taken its time on those still tries one that ran out.
func TestSpoolDeliveryTakesUpFirstWhatHasWaitedLongest(t *testing.T) {
	dir := t.TempDir()
	cfg := oneByOne(t, dir)
	b, a, c := eventJournal(t, dir, "b"), eventJournal(t, dir, "a"), eventJournal(t, dir, "c")
	waitedSince(t, c, a, b)

	expect := func(want ...string) {
		t.Helper()
		if got := triedInRun(t, cfg); !slices.Equal(got, want) {
			t.Fatalf("tried %q, want %q", got, want)
		}
	}
	expect("c")
	expect("a", "c")
	eventJournal(t, dir, "d")
	// b has waited since before d appeared; c and a have run out of time, and a
	// has waited longer since.
	expect("b", "a")
	expect("d", "c")
}

// ownedByID gives journals an owner each, taken from the first letter of their
// ids.
func ownedByID(t *testing.T) {
	t.Helper()
	prev := journalOwner
	journalOwner = func(name string, _ fs.FileInfo) uint32 { return uint32(name[len(JournalPrefix)]) }
	t.Cleanup(func() { journalOwner = prev })
}

// One account can put any number of journals into a spool ahead of another's.
func TestSpoolDeliveryRunGivesEveryOwnerATurn(t *testing.T) {
	ownedByID(t)
	dir := t.TempDir()
	cfg := spoolConfig(dir, unreachableServer)
	waitedSince(t, eventJournal(t, dir, "a1"), eventJournal(t, dir, "a2"), eventJournal(t, dir, "a3"), eventJournal(t, dir, "b1"))

	got := tried(t, cfg, 4)
	if want := []string{"a1", "b1", "a2", "a3"}; !slices.Equal(got, want) {
		t.Errorf("tried %q, want %q", got, want)
	}
}

// An account with subordinate uids owns journals under as many as it likes.
// None of them takes the turn of a journal that appeared after them: only the one
// marked one a run tries besides is tried a second time first.
func TestManyOwnersOfSlowJournalsDoNotStarveAnother(t *testing.T) {
	ownedByID(t)
	dir := t.TempDir()
	cfg := oneByOne(t, dir)
	var slow []string
	for _, id := range []string{"a", "b", "c", "d"} {
		slow = append(slow, eventJournal(t, dir, id))
	}
	waitedSince(t, append(slow, eventJournal(t, dir, "v"))...)

	var got []string
	for range 5 {
		ids := triedInRun(t, cfg)
		if len(ids) == 0 || len(ids) > 2 {
			t.Fatalf("a run tried %q", ids)
		}
		got = append(got, ids[0])
	}
	if want := []string{"a", "b", "c", "d", "v"}; !slices.Equal(got, want) {
		t.Errorf("tried first %q, want %q", got, want)
	}
}

// One that is turned away before it is claimed has had its turn too, or it
// would stay at the head of every run.
func TestEveryAttemptIsNotedOnTheJournal(t *testing.T) {
	dir := t.TempDir()
	journal := eventJournal(t, dir, "a")
	if err := os.Link(journal, filepath.Join(t.TempDir(), "elsewhere")); err != nil {
		t.Fatal(err)
	}
	other := eventJournal(t, dir, "b")
	waitedSince(t, journal, other)

	err := deliverJournal(t.Context(), journal, spoolConfig(dir, unreachableServer))
	if !errors.Is(err, errJournalRefused) {
		t.Fatalf("deliverJournal = %v", err)
	}
	var at [2]time.Time
	for i, path := range []string{journal, other} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		at[i] = lastChanged(info)
	}
	if at[0].Before(at[1]) {
		t.Errorf("still counts as waiting longer than a journal not tried: %v before %v", at[0], at[1])
	}
}

// Only running out of its own time puts a journal behind: not a server that is
// down, and not a run that is stopped.
func TestOnlyAJournalThatRanOutOfTimeIsMarkedSlow(t *testing.T) {
	slow := func(t *testing.T, path string) bool {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode()&outOfTime != 0
	}
	t.Run("server down", func(t *testing.T) {
		dir := t.TempDir()
		journal := eventJournal(t, dir, "a")
		deliverNow(t, spoolConfig(dir, unreachableServer))
		if slow(t, journal) {
			t.Error("marked slow")
		}
	})
	t.Run("run stopped", func(t *testing.T) {
		dir := t.TempDir()
		journal := eventJournal(t, dir, "a")
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		timer := time.AfterFunc(100*time.Millisecond, stop)
		defer timer.Stop()
		_, err := DeliverSpool(ctx, spoolConfig(dir, silentServer(t)), func(string) {})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DeliverSpool = %v", err)
		}
		if slow(t, journal) {
			t.Error("marked slow")
		}
	})
	t.Run("out of time", func(t *testing.T) {
		dir := t.TempDir()
		journal := eventJournal(t, dir, "a")
		deliverNow(t, oneByOne(t, dir))
		if !slow(t, journal) {
			t.Error("not marked slow")
		}
	})
}
