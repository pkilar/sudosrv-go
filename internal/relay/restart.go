// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/restart.go
package relay

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"time"
)

type byteCounter struct {
	r io.Reader
	n int64
}

func (c *byteCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// requireZeroTail returns an error unless only zero bytes are left in r.
// Anything else behind a damaged record would be destroyed by truncating there.
func requireZeroTail(r io.Reader) error {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if len(bytes.TrimLeft(buf[:n], "\x00")) > 0 {
			return errors.New("cached session holds an empty record before its end")
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read cached session: %w", err)
		}
	}
}

// checkResumable reads a journal and refuses to resume it unless it holds an
// I/O session that is not complete and reaches resume_point. It returns the
// length of the journal's whole records. A torn last record ends the scan and is
// not counted, and so does an empty one with nothing but zeros behind it; any
// other damage refuses the restart, since none of this can then be established.
func checkResumable(journal io.Reader, resumePoint *pb.TimeSpec) (int64, error) {
	r := &byteCounter{r: bufio.NewReader(journal)}
	var (
		end       int64
		records   int
		eventOnly bool
		elapsed   time.Duration
	)
	for {
		msg, err := readProtoMessage(r)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if errors.Is(err, errNoMessage) {
			if err := requireZeroTail(r); err != nil {
				return 0, err
			}
			break
		}
		if err != nil {
			return 0, fmt.Errorf("read cached session: %w", err)
		}
		if records == 0 {
			accept := msg.GetAcceptMsg()
			if accept == nil {
				return 0, errors.New("cached session does not begin with an AcceptMessage")
			}
			eventOnly = !accept.GetExpectIobufs()
		}
		if isExitMessage(msg) {
			return 0, errors.New("cached session is complete and cannot be resumed")
		}
		elapsed = protocol.AddDelay(elapsed, protocol.DelayDuration(messageDelay(msg)))
		records++
		end = r.n
	}
	if records == 0 {
		return 0, errors.New("cached session holds no whole record")
	}
	// No I/O was ever expected of it, so there is nothing to resume.
	if eventOnly {
		return 0, errors.New("cached session is event-only and cannot be resumed")
	}

	// Seconds are compared first: converting a huge value to a Duration would
	// overflow.
	if resumePoint.GetTvSec() > int64(elapsed/time.Second) || protocol.DelayDuration(resumePoint) > elapsed {
		return 0, fmt.Errorf("resume_point %d.%09ds is beyond the %v the cached session holds",
			resumePoint.GetTvSec(), resumePoint.GetTvNsec(), elapsed)
	}
	return end, nil
}

// truncatable is the part of *os.File dropTornTail uses.
// OpeningAccept returns the AcceptMessage at the head of the session's
// journal. A resumed session's accept arrived on an earlier connection, and
// this is what its later events are identified by.
func (s *Session) OpeningAccept() (*pb.AcceptMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.cacheFileName)
	if err != nil {
		return nil, fmt.Errorf("open cached session: %w", err)
	}
	defer func() { _ = f.Close() }() // opened only to read
	msg, err := readProtoMessage(bufio.NewReader(f))
	if err != nil {
		return nil, fmt.Errorf("read cached session: %w", err)
	}
	accept := msg.GetAcceptMsg()
	if accept == nil {
		return nil, errors.New("cached session does not begin with an AcceptMessage")
	}
	return accept, nil
}

type truncatable interface {
	io.ReaderAt
	Name() string
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Sync() error
}

// cutSuffix, with a number, names the copy of what a restart cut from a
// journal, as the local store names its copies. Neither of orphan recovery's
// globs matches it, so it is never delivered, and the relay never removes it.
const cutSuffix = ".cut"

// keepTail copies the bytes of journal from end up to size into a new file next
// to the one at path, durably, and returns its name.
func keepTail(journal io.ReaderAt, path string, end, size int64) (string, error) {
	var (
		name string
		dst  *os.File
		err  error
	)
	for n := 1; ; n++ {
		name = path + cutSuffix + strconv.Itoa(n)
		dst, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return "", err
	}
	_, err = io.CopyN(dst, io.NewSectionReader(journal, end, size-end), size-end)
	if err == nil {
		err = dst.Sync()
	}
	err = errors.Join(err, dst.Close())
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		// The journal is still whole, so this partial copy holds nothing else.
		return "", errors.Join(err, os.Remove(name))
	}
	noteCut(name)
	return name, nil
}

// dropTornTail cuts a journal back to end, the length of its whole records.
// Anything appended behind a torn record would be read as that record's
// payload, so the journal could never be parsed or delivered again.
//
// A torn record cannot be told from a damaged length prefix with whole,
// acknowledged records behind it, so what is cut is first copied to
// <journal>.cut<n>, and nothing is cut unless that succeeded.
func dropTornTail(journal truncatable, end int64, logID string) error {
	info, err := journal.Stat()
	if err != nil {
		return fmt.Errorf("stat cached session: %w", err)
	}
	if info.Size() == end {
		return nil
	}
	kept, err := keepTail(journal, journal.Name(), end, info.Size())
	if err != nil {
		return fmt.Errorf("keep the end of the cached session before cutting it: %w", err)
	}
	if err := journal.Truncate(end); err != nil {
		return fmt.Errorf("drop torn record from cached session: %w", err)
	}
	if err := journal.Sync(); err != nil {
		err = fmt.Errorf("fsync truncated cached session: %w", err)
		markJournalFailed(journal.Name(), false, err)
		return err
	}
	slog.Warn("Dropped a damaged tail from a relay journal",
		"log_id", logID, "file", journal.Name(), "bytes_dropped", info.Size()-end, "kept_in", kept)
	return nil
}
