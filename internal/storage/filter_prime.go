package storage

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// prime brings f to the state it was in when the session in root had recorded
// the first end bytes of its timing file, so that the input a resumed client
// sends is masked as it would have been without the interruption.
//
// Both TTY streams are replayed, in the order timing gives: output arms the
// filter and a newline in input disarms it, and input is stored with its
// newlines intact. The whole recording is replayed rather than a window at its
// end, because a prompt stays armed however much output follows it.
//
// If the recording cannot be read, f is left armed. Masking a line that was not
// a password is the safe failure.
func (f *PasswordFilter) prime(root *os.Root, end int64) (retErr error) {
	defer func() {
		if retErr != nil {
			f.arm()
		}
	}()

	timing, err := root.Open(fileTiming)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, timing.Close()) }()

	// Opened on their first record: a session need not have any input.
	streams := make(map[int]*os.File)
	defer func() {
		for _, file := range streams {
			retErr = errors.Join(retErr, file.Close())
		}
	}()
	names := map[int]string{IO_EVENT_TTYIN: "ttyin", IO_EVENT_TTYOUT: "ttyout"}

	lines := bufio.NewScanner(io.LimitReader(timing, end))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 2 {
			return fmt.Errorf("malformed timing record %q", lines.Text())
		}
		marker, err := strconv.Atoi(fields[0])
		if err != nil {
			return fmt.Errorf("bad timing marker %q: %w", fields[0], err)
		}
		name, isTTY := names[marker]
		if !isTTY {
			continue
		}
		if len(fields) < 3 {
			return fmt.Errorf("I/O timing record missing byte count: %q", lines.Text())
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return fmt.Errorf("bad timing byte count %q: %w", fields[2], err)
		}
		file, ok := streams[marker]
		if !ok {
			if file, err = root.Open(name); err != nil {
				return err
			}
			streams[marker] = file
		}
		// Read as far as the file goes, not as far as the count claims.
		data, err := io.ReadAll(io.LimitReader(file, size))
		if err != nil {
			return err
		}
		if int64(len(data)) != size {
			return fmt.Errorf("%s ends before the data timing records: %w", name, io.ErrUnexpectedEOF)
		}
		if marker == IO_EVENT_TTYOUT {
			f.CheckOutput(data)
		} else {
			f.FilterInput(data) // only its effect on the state is wanted
		}
	}
	return lines.Err()
}

// arm starts masking input, as a password prompt does.
func (f *PasswordFilter) arm() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isFiltering = true
}
