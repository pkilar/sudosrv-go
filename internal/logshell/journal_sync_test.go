// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/journal_sync_test.go
package logshell

import (
	"errors"
	"os"
	"path/filepath"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// synced is one call that forced something to disk.
type synced struct {
	dir  bool
	path string
	size int64
}

// watchSyncs reports every file and directory forced to disk. fail, when not
// nil, decides what each call returns instead.
func watchSyncs(t *testing.T, fail func(synced) error) <-chan synced {
	t.Helper()
	calls := make(chan synced, 1024)
	watch := func(dir bool) func(*os.File) error {
		return func(f *os.File) error {
			info, err := f.Stat()
			if err != nil {
				return err
			}
			call := synced{dir: dir, path: f.Name(), size: info.Size()}
			calls <- call
			if fail != nil {
				if err := fail(call); err != nil {
					return err
				}
			}
			return f.Sync()
		}
	}
	oldFile, oldDir := fsyncJournal, fsyncSpool
	fsyncJournal, fsyncSpool = watch(false), watch(true)
	t.Cleanup(func() { fsyncJournal, fsyncSpool = oldFile, oldDir })
	return calls
}

func syncEvery(t *testing.T, interval time.Duration) {
	t.Helper()
	old := journalSyncInterval
	journalSyncInterval = interval
	t.Cleanup(func() { journalSyncInterval = old })
}

func drainSyncs(calls <-chan synced) (all []synced) {
	for {
		select {
		case c := <-calls:
			all = append(all, c)
		default:
			return all
		}
	}
}

// awaitFileSync waits for the journal to be forced to disk holding at least
// size bytes.
func awaitFileSync(t *testing.T, calls <-chan synced, size int64) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case c := <-calls:
			if !c.dir && c.size >= size {
				return
			}
		case <-deadline:
			t.Fatalf("the journal was not forced to disk with %d bytes in it", size)
		}
	}
}

func journalBytes(msgs ...*pb.ClientMessage) (n int64) {
	for _, m := range msgs {
		n += 4 + int64(proto.Size(m))
	}
	return n
}

func outputMessage(data string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{TtyoutBuf: &pb.IoBuffer{
		Delay: &pb.TimeSpec{TvNsec: 1}, Data: []byte(data),
	}}}
}

// openJournalRecord begins a journalled record, as a session does.
func openJournalRecord(t *testing.T, cfg *Config, expectIO bool) (*journalSink, *bufferedSink, *pb.ClientMessage) {
	t.Helper()
	journal, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
	if err != nil {
		t.Fatal(err)
	}
	buffered := newBufferedSink(journal)
	t.Cleanup(func() { _ = buffered.Close() })
	return journal, buffered, testAccept(expectIO)
}

// The accept record and the journal's name are on disk before the session is
// allowed to begin, whether or not it carries I/O.
func TestJournalIsForcedToDiskAsTheSessionBegins(t *testing.T) {
	for name, expectIO := range map[string]bool{"with I/O": true, "events only": false} {
		t.Run(name, func(t *testing.T) {
			calls := watchSyncs(t, nil)
			cfg := spooledConfig(t)
			journal, sink, accept := openJournalRecord(t, cfg, expectIO)
			if _, err := sink.Start(t.Context(), accept); err != nil {
				t.Fatal(err)
			}
			var file, dir bool
			for _, c := range drainSyncs(calls) {
				file = file || !c.dir && c.path != "" && c.size == journalBytes(accept)
				dir = dir || c.dir && c.path == filepath.Dir(journal.path)
			}
			if !file || !dir {
				t.Errorf("forced to disk as the session began: accept record %v, directory %v; want both", file, dir)
			}
		})
	}
}

// What a session has written is forced to disk within the interval, although
// nothing more is written and the session has not ended.
func TestJournalTailOfAnIdleSessionIsForcedToDisk(t *testing.T) {
	calls := watchSyncs(t, nil)
	syncEvery(t, 20*time.Millisecond)
	_, sink, accept := openJournalRecord(t, spooledConfig(t), true)
	if _, err := sink.Start(t.Context(), accept); err != nil {
		t.Fatal(err)
	}
	drainSyncs(calls)

	output := outputMessage("rm -rf /srv\r\n")
	for round := range int64(2) {
		if err := sink.Send(output); err != nil {
			t.Fatal(err)
		}
		awaitFileSync(t, calls, journalBytes(accept)+(round+1)*journalBytes(output))

		// A session that writes nothing more is not synced over and over.
		select {
		case c := <-calls:
			t.Fatalf("an idle session was forced to disk again: %+v", c)
		case <-time.After(5 * journalSyncInterval):
		}
	}
}

// Output that never pauses does not put the sync off.
func TestJournalOfABusySessionIsForcedToDisk(t *testing.T) {
	calls := watchSyncs(t, nil)
	syncEvery(t, 50*time.Millisecond)
	_, sink, accept := openJournalRecord(t, spooledConfig(t), true)
	if _, err := sink.Start(t.Context(), accept); err != nil {
		t.Fatal(err)
	}
	drainSyncs(calls)

	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := sink.Send(outputMessage("y\n")); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-calls:
			if !c.dir && c.size > journalBytes(accept) {
				return
			}
		case <-deadline:
			t.Fatal("a busy session was never forced to disk")
		case <-tick.C:
		}
	}
}

// A journal closed without being finished is forced to disk too.
func TestJournalIsForcedToDiskWhenClosedUnfinished(t *testing.T) {
	calls := watchSyncs(t, nil)
	_, sink, accept := openJournalRecord(t, spooledConfig(t), true)
	if _, err := sink.Start(t.Context(), accept); err != nil {
		t.Fatal(err)
	}
	output := outputMessage("x")
	if err := sink.Send(output); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	awaitFileSync(t, calls, journalBytes(accept, output))
}

// A sync that fails part way through a session is a recording failure at once:
// nothing says which records are on disk, so nothing more goes into the journal
// and it is set aside under a name nothing delivers.
func TestFailedJournalSyncStopsTheRecording(t *testing.T) {
	for name, expectIO := range map[string]bool{"with I/O": true, "events only": false} {
		t.Run(name, func(t *testing.T) {
			quicken(t)
			captureAlerts(t, nil)
			failure := errors.New("input/output error")
			cfg := spooledConfig(t)
			server := newScriptedServer(t, takes)
			cfg.Server.LogServers = []string{server.addr}
			begun := false
			watchSyncs(t, func(c synced) error {
				if begun && !c.dir {
					return failure
				}
				return nil
			})
			syncEvery(t, 20*time.Millisecond)
			journal, err := newJournalSink(cfg.Server.JournalDirectory, cfg)
			if err != nil {
				t.Fatal(err)
			}
			rec := startOn(t, journal, cfg, expectIO)
			begun = true // the next write is what arms the sync, after this
			if err := rec.sink.Send(outputMessage("secret")); err != nil {
				t.Fatal(err)
			}

			select {
			case <-rec.Failed():
			case <-time.After(5 * time.Second):
				t.Fatal("the failed sync did not fail the recording")
			}
			if !errors.Is(rec.Err(), failure) {
				t.Errorf("recording failure = %v, want the sync's", rec.Err())
			}
			if err := rec.sink.Finish(t.Context(), 0); !errors.Is(err, failure) || !errors.Is(err, ErrJournalIncomplete) {
				t.Errorf("Finish = %v, want the sync's failure and ErrJournalIncomplete", err)
			}
			kept := journalFiles(t, cfg.Server.JournalDirectory)
			if len(kept) != 1 || kept[0] != filepath.Base(journal.path)+journalIncomplete {
				t.Errorf("spool holds %v, want the journal marked incomplete", kept)
			}
			if got := server.received(0); len(got) != 0 {
				t.Errorf("the server was sent %d messages of a journal that may have holes", len(got))
			}
		})
	}
}

// A journal that cannot be forced to disk as it begins begins no session, and
// what was written is kept where nothing delivers it.
func TestJournalThatCannotBeSyncedBeginsNoSession(t *testing.T) {
	for name, failDir := range map[string]bool{"the file": false, "the directory": true} {
		t.Run(name, func(t *testing.T) {
			failure := errors.New("input/output error")
			watchSyncs(t, func(c synced) error {
				if c.dir == failDir {
					return failure
				}
				return nil
			})
			cfg := spooledConfig(t)
			journal, sink, accept := openJournalRecord(t, cfg, true)
			if _, err := sink.Start(t.Context(), accept); !errors.Is(err, failure) {
				t.Fatalf("Start = %v, want the sync's failure", err)
			}
			kept := journalFiles(t, cfg.Server.JournalDirectory)
			if len(kept) != 1 || kept[0] != filepath.Base(journal.path)+journalIncomplete {
				t.Errorf("spool holds %v, want the journal marked incomplete", kept)
			}
		})
	}
}

// Neither a spool its writers may not list nor a filesystem that cannot sync a
// directory is a reason to refuse a session.
func TestSpoolWhoseDirectoryCannotBeSyncedStillRecords(t *testing.T) {
	t.Run("unsupported by the filesystem", func(t *testing.T) {
		watchSyncs(t, func(c synced) error {
			if c.dir {
				return &os.PathError{Op: "sync", Path: c.path, Err: syscall.EINVAL}
			}
			return nil
		})
		_, sink, accept := openJournalRecord(t, spooledConfig(t), true)
		if _, err := sink.Start(t.Context(), accept); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("not readable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can open any directory")
		}
		cfg := spooledConfig(t)
		if err := os.Chmod(cfg.Server.JournalDirectory, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfg.Server.JournalDirectory, 0o700) })
		_, sink, accept := openJournalRecord(t, cfg, true)
		if _, err := sink.Start(t.Context(), accept); err != nil {
			t.Fatal(err)
		}
	})
}
