// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/restart.go
package relay

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	pb "sudosrv/pkg/sudosrv_proto"
	"time"
)

// checkResumePoint refuses a resume_point that is not a well-formed TimeSpec,
// as C's handle_restart does with valid_timespec.
func checkResumePoint(rp *pb.TimeSpec) error {
	switch {
	case rp == nil:
		return errors.New("resume_point is missing")
	case rp.GetTvSec() < 0:
		return fmt.Errorf("resume_point has negative seconds %d", rp.GetTvSec())
	case rp.GetTvNsec() < 0 || rp.GetTvNsec() >= int32(time.Second):
		return fmt.Errorf("resume_point has nanoseconds %d out of range", rp.GetTvNsec())
	}
	return nil
}

// byteCounter counts what has been read from r.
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
		elapsed += durationFromTimeSpec(messageDelay(msg))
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
	if resumePoint.GetTvSec() > int64(elapsed/time.Second) || durationFromTimeSpec(resumePoint) > elapsed {
		return 0, fmt.Errorf("resume_point %d.%09ds is beyond the %v the cached session holds",
			resumePoint.GetTvSec(), resumePoint.GetTvNsec(), elapsed)
	}
	return end, nil
}

// truncatable is the part of *os.File dropTornTail uses.
type truncatable interface {
	Name() string
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Sync() error
}

// dropTornTail cuts a journal back to end, the length of its whole records.
// Anything appended behind a torn record would be read as that record's
// payload, so the journal could never be parsed or delivered again.
func dropTornTail(journal truncatable, end int64, logID string) error {
	info, err := journal.Stat()
	if err != nil {
		return fmt.Errorf("stat cached session: %w", err)
	}
	if info.Size() == end {
		return nil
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
		"log_id", logID, "file", journal.Name(), "bytes_dropped", info.Size()-end)
	return nil
}
