// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	pb "sudosrv/pkg/sudosrv_proto"
	"syscall"
	"testing"
)

// interruptedJournal is an I/O session with no exit, followed by tail.
func interruptedJournal(t *testing.T, tail []byte) (parkedJournal, []byte, []byte) {
	t.Helper()
	j := newParkedJournal(t)
	whole := recordBytes(t, ioAccept(), secTtyout("one"))
	content := slices.Concat(whole, tail)
	if err := os.WriteFile(j.path, content, 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	return j, content, whole
}

func restartAndClose(t *testing.T, j parkedJournal) error {
	t.Helper()
	s, err := restart(t, j.dir, j.id)
	if err != nil {
		return err
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s.Wait()
	return nil
}

// Every tail a restart cuts off is kept next to the journal, above all one that
// is really whole records behind a damaged length prefix.
func TestRestartKeepsWhatItCutsFromTheJournal(t *testing.T) {
	inflated := recordBytes(t, secTtyout("two"), secTtyout("three-acknowledged"), secTtyout("four-acknowledged"))
	binary.BigEndian.PutUint32(inflated, 1<<20) // one bit of the first prefix
	torn := recordBytes(t, secTtyout("two"))
	tails := map[string][]byte{
		"whole records behind an inflated length prefix": inflated,
		"a torn record":            torn[:len(torn)-1],
		"part of a length prefix":  torn[:2],
		"zeros never written over": make([]byte, 4096),
	}
	for name, tail := range tails {
		t.Run(name, func(t *testing.T) {
			j, _, whole := interruptedJournal(t, tail)

			if err := restartAndClose(t, j); err != nil {
				t.Fatalf("restart: %v", err)
			}
			if got := readBytes(t, j.path); !bytes.Equal(got, whole) {
				t.Errorf("journal = %d bytes, want the %d of its whole records", len(got), len(whole))
			}
			if got := readBytes(t, j.path+".cut1"); !bytes.Equal(got, tail) {
				t.Errorf(".cut1 = %d bytes, want the %d cut off", len(got), len(tail))
			}
			if info, err := os.Stat(j.path + ".cut1"); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("Stat .cut1 = %v, %v, want mode 0600", info, err)
			}
		})
	}
}

// A second cut does not overwrite the first, and neither copy is ever delivered
// or removed.
func TestCutCopiesAccumulateAndStayOnTheRelay(t *testing.T) {
	first := recordBytes(t, secTtyout("first tail"))
	first = first[:len(first)-1]
	second := recordBytes(t, secTtyout("second tail"))
	second = second[:len(second)-2]
	j, _, whole := interruptedJournal(t, first)
	if err := restartAndClose(t, j); err != nil {
		t.Fatalf("restart: %v", err)
	}
	// The daemon dies again part way through a record.
	if err := os.WriteFile(j.path, slices.Concat(whole, second), 0o600); err != nil {
		t.Fatalf("write journal: %v", err)
	}
	if err := restartAndClose(t, j); err != nil {
		t.Fatalf("second restart: %v", err)
	}

	up := &received{}
	cfg := durabilityConfig(up.upstream(t))
	cfg.RelayCacheDirectory = j.dir
	files, err := ScanOrphans(cfg)
	if err != nil {
		t.Fatalf("ScanOrphans: %v", err)
	}
	if !slices.Equal(files, []string{j.path}) {
		t.Errorf("orphans = %v, want only the journal", files)
	}
	if err := FlushOrphans(t.Context(), cfg, files); err != nil {
		t.Fatalf("FlushOrphans: %v", err)
	}
	up.requireExactly(t, []*pb.ClientMessage{ioAccept(), secTtyout("one")})
	for name, want := range map[string][]byte{".cut1": first, ".cut2": second} {
		if got := readBytes(t, j.path+name); !bytes.Equal(got, want) {
			t.Errorf("%s = %d bytes, want %d", name, len(got), len(want))
		}
	}
}

// unreadableTail is a journal whose end cannot be read back to be copied.
type unreadableTail struct{ *os.File }

func (unreadableTail) ReadAt([]byte, int64) (int, error) { return 0, syscall.EIO }

func TestNothingIsCutUnlessTheCopySucceeded(t *testing.T) {
	torn := recordBytes(t, secTtyout("two"))
	torn = torn[:len(torn)-1]

	t.Run("the tail cannot be read", func(t *testing.T) {
		j, content, whole := interruptedJournal(t, torn)
		f, err := os.OpenFile(j.path, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer func() { _ = f.Close() }()

		if err := dropTornTail(unreadableTail{f}, int64(len(whole)), "log-id"); !errors.Is(err, syscall.EIO) {
			t.Fatalf("dropTornTail = %v, want EIO", err)
		}
		if got := readBytes(t, j.path); !bytes.Equal(got, content) {
			t.Errorf("journal = %d bytes, want %d untouched", len(got), len(content))
		}
		if copies, _ := filepath.Glob(j.path + ".cut*"); len(copies) != 0 {
			t.Errorf("a partial copy was left: %v", copies)
		}
	})
	t.Run("the copy cannot be created", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only directory")
		}
		j, content, _ := interruptedJournal(t, torn)
		if err := os.Chmod(j.dir, 0o500); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(j.dir, 0o700) })

		if err := restartAndClose(t, j); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("restart = %v, want it refused for want of permission", err)
		}
		if got := readBytes(t, j.path); !bytes.Equal(got, content) {
			t.Errorf("journal = %d bytes, want %d untouched", len(got), len(content))
		}
	})
}
