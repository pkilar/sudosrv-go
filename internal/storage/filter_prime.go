package storage

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	// primeBudget bounds the work a restart spends on the password filter. It
	// is counted in bytes searched, each record costing its own length plus the
	// tail searched with it, so that many tiny records cost what they take.
	primeBudget = 4 << 20

	// primeStateWork is how many times the budget may be searched over all the
	// states a replay has to carry. See run.
	primeStateWork = 2

	// primeWarmUp is how much terminal output ahead of the last answered line
	// is replayed first, to settle what the rolling tail holds there.
	primeWarmUp = 4 << 10
)

// primeLimits bounds one priming of a filter.
type primeLimits struct {
	budget int64
	warmUp int64
}

// primeResult says how much of a recording priming the filter took.
type primeResult struct {
	read   int64 // bytes read from the two TTY streams
	capped bool  // the budget ran out, and the filter was armed for it
}

// ttyRecord is where one record of a TTY stream lies in its file.
type ttyRecord struct {
	input     bool
	off, size int64
}

// prime brings f to the state it was in when the session in root had recorded
// the first end bytes of its timing file, so that the input a resumed client
// sends is masked as it would have been without the interruption.
//
// Output arms the filter and a newline in input disarms it, so only what
// follows the last newline in the recorded input decides whether it is armed,
// together with the rolling tail of output at that point. Just that much of the
// two streams is read and searched, so neither grows with the length of the
// recording; only timing is read whole, as it is to find the resume point.
// A prompt stays armed however much output follows it, so where more than the
// budget allows has followed the last newline, the filter is armed without
// looking.
//
// If the recording cannot be read, f is left armed. Masking a line that was not
// a password is the safe failure.
func (f *PasswordFilter) prime(ctx context.Context, root *os.Root, end int64) (primeResult, error) {
	return f.primeWithin(ctx, root, end, primeLimits{budget: primeBudget, warmUp: primeWarmUp})
}

func (f *PasswordFilter) primeWithin(ctx context.Context, root *os.Root, end int64, limits primeLimits) (res primeResult, retErr error) {
	defer func() {
		if retErr != nil {
			f.arm()
		}
	}()

	records, err := ttyRecords(ctx, root, end)
	if err != nil {
		return res, err
	}
	r := &primeReplay{ctx: ctx, filter: f, records: records, budget: limits.budget}
	defer func() {
		res.read = r.read
		retErr = errors.Join(retErr, r.close())
	}()
	if err := r.open(root); err != nil {
		return res, err
	}

	newline, capped, err := r.lastNewline()
	if err != nil {
		return res, err
	}
	if !capped {
		state, err := r.settle(newline, limits.warmUp)
		if err != nil {
			return res, err
		}
		if state != nil {
			f.adopt(state.isFiltering, state.tail)
			return res, nil
		}
	}

	// Arm, and replay only the end of the recording for the tail that the
	// resumed output will be searched with.
	res.capped = true
	f.arm()
	r.budget = limits.budget
	start := r.startBefore(len(r.records), limits.warmUp)
	if r.cost(start) > r.budget {
		return res, nil
	}
	states, err := r.run(start, -1)
	if err != nil || states == nil {
		return res, err
	}
	longest := slices.MaxFunc(states, func(a, b *PasswordFilter) int { return len(a.tail) - len(b.tail) })
	f.adopt(true, longest.tail)
	return res, nil
}

// settle replays from far enough back that only one state is left at the end,
// and returns it; nil if the budget does not stretch that far.
func (r *primeReplay) settle(newline int, warmUp int64) (*PasswordFilter, error) {
	// Without a newline nothing has disarmed the filter, so the replay has to
	// cover the whole recording.
	anchor := max(newline, 0)
	for {
		start := r.startBefore(anchor, warmUp)
		if r.cost(start) > r.budget {
			return nil, nil
		}
		states, err := r.run(start, newline)
		if err != nil || states == nil {
			return nil, err
		}
		if len(states) == 1 {
			return states[0], nil
		}
		// The tail at the start still shows: go further back.
		warmUp = max(2*warmUp, 1)
	}
}

// ttyRecords reads from the first end bytes of the timing file where each
// record of the two TTY streams lies. No stream data is read.
func ttyRecords(ctx context.Context, root *os.Root, end int64) (_ []ttyRecord, retErr error) {
	timing, err := openFileAt(root, fileTiming, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, timing.Close()) }()

	var (
		records       []ttyRecord
		inOff, outOff int64
	)
	lines := bufio.NewScanner(io.LimitReader(timing, end))
	for n := 0; lines.Scan(); n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fields := strings.Fields(lines.Text())
		if len(fields) < 2 {
			return nil, fmt.Errorf("malformed timing record %q", lines.Text())
		}
		marker, err := strconv.Atoi(fields[0])
		if err != nil {
			return nil, fmt.Errorf("bad timing marker %q: %w", fields[0], err)
		}
		if marker != IO_EVENT_TTYIN && marker != IO_EVENT_TTYOUT {
			continue
		}
		if len(fields) < 3 {
			return nil, fmt.Errorf("I/O timing record missing byte count: %q", lines.Text())
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad timing byte count %q: %w", fields[2], err)
		}
		off := &outOff
		if marker == IO_EVENT_TTYIN {
			off = &inOff
		}
		if size < 0 || size > math.MaxInt64-*off {
			return nil, fmt.Errorf("bad timing byte count %q", fields[2])
		}
		records = append(records, ttyRecord{input: marker == IO_EVENT_TTYIN, off: *off, size: size})
		*off += size
	}
	return records, lines.Err()
}

// primeReplay reads the parts of a recording that priming a filter needs.
type primeReplay struct {
	ctx     context.Context
	filter  *PasswordFilter // for its patterns
	records []ttyRecord
	in, out *os.File
	buf     []byte
	budget  int64 // what may still be searched
	read    int64
}

// open opens the streams that have records, and checks that they hold what
// timing says they do before any of the counts is relied on.
func (r *primeReplay) open(root *os.Root) error {
	var inEnd, outEnd int64
	for _, rec := range r.records {
		if rec.input {
			inEnd = rec.off + rec.size
		} else {
			outEnd = rec.off + rec.size
		}
	}
	for _, stream := range []struct {
		name string
		end  int64
		file **os.File
	}{{"ttyin", inEnd, &r.in}, {"ttyout", outEnd, &r.out}} {
		if stream.end == 0 {
			// A session need not have any input.
			continue
		}
		file, err := openFileAt(root, stream.name, os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		*stream.file = file
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.Size() < stream.end {
			return fmt.Errorf("%s ends before the data timing records: %w", stream.name, io.ErrUnexpectedEOF)
		}
	}
	return nil
}

func (r *primeReplay) close() error {
	var errs []error
	for _, file := range []*os.File{r.in, r.out} {
		if file != nil {
			errs = append(errs, file.Close())
		}
	}
	return errors.Join(errs...)
}

// data returns size bytes of file from off, valid until the next call.
func (r *primeReplay) data(file *os.File, off, size int64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	r.buf = slices.Grow(r.buf[:0], int(size))[:size]
	if _, err := file.ReadAt(r.buf, off); err != nil {
		return nil, fmt.Errorf("read %d bytes at %d of %s: %w", size, off, file.Name(), err)
	}
	r.read += size
	return r.buf, nil
}

// lastNewline returns the index of the last input record holding a newline, or
// -1. capped reports that the search ran out of budget first.
func (r *primeReplay) lastNewline() (_ int, capped bool, _ error) {
	budget := r.budget
	for i, rec := range slices.Backward(r.records) {
		if !rec.input {
			continue
		}
		if rec.size > budget-tailWindowSize {
			return -1, true, nil
		}
		budget -= rec.size + tailWindowSize
		if err := r.ctx.Err(); err != nil {
			return -1, false, err
		}
		data, err := r.data(r.in, rec.off, rec.size)
		if err != nil {
			return -1, false, err
		}
		if bytes.ContainsAny(data, "\r\n") {
			return i, false, nil
		}
	}
	return -1, false, nil
}

// startBefore returns the index to replay from so that at least warmUp bytes of
// output lie between it and the record at anchor, or 0.
func (r *primeReplay) startBefore(anchor int, warmUp int64) int {
	var output int64
	i := anchor
	for i > 0 && output < warmUp {
		i--
		if !r.records[i].input {
			output += r.records[i].size
		}
	}
	return i
}

// cost is what replaying the output from the record at start takes at least.
func (r *primeReplay) cost(start int) int64 {
	var cost int64
	for _, rec := range r.records[start:] {
		if rec.input {
			continue
		}
		// Capped, so that the sum of huge counts cannot wrap.
		cost += min(rec.size, primeBudget) + tailWindowSize
		if cost > r.budget {
			break
		}
	}
	return cost
}

// run replays the records from start, disarming at the record at newline, and
// returns every state the filter can be in at the end; nil if the budget ran
// out.
//
// What the rolling tail holds at start depends on where the last prompt before
// it matched, so each possibility is replayed: the output since some record
// boundary within the window, or the whole window. Those that come to agree
// are merged.
func (r *primeReplay) run(start, newline int) ([]*PasswordFilter, error) {
	states, err := r.statesAt(start)
	if err != nil {
		return nil, err
	}
	// Every state searches every record, so that is bounded too.
	work := primeStateWork * r.budget
	for i := start; i < len(r.records); i++ {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		if i == newline {
			for _, state := range states {
				state.isFiltering = false
			}
		}
		rec := r.records[i]
		if rec.input {
			continue
		}
		if rec.size > work {
			return nil, nil
		}
		data, err := r.data(r.out, rec.off, rec.size)
		if err != nil {
			return nil, err
		}
		for _, state := range states {
			work -= rec.size + int64(len(state.tail))
			state.CheckOutput(data)
		}
		if work < 0 {
			return nil, nil
		}
		states = mergeStates(states)
	}
	return mergeStates(states), nil
}

// statesAt returns the states to replay the record at start from. Whether input
// is being masked is not among what differs: a newline later in the replay
// settles that, or there is nothing before start.
func (r *primeReplay) statesAt(start int) ([]*PasswordFilter, error) {
	var at int64 // output recorded before start
	for i := start - 1; i >= 0; i-- {
		if rec := r.records[i]; !rec.input {
			at = rec.off + rec.size
			break
		}
	}
	states := []*PasswordFilter{r.filter.withTail(nil)}
	if at == 0 {
		return states, nil
	}
	from := max(at-tailWindowSize, 0)
	window, err := r.data(r.out, from, at-from)
	if err != nil {
		return nil, err
	}
	window = bytes.Clone(window)
	states = append(states, r.filter.withTail(window))
	for i := start - 1; i >= 0; i-- {
		rec := r.records[i]
		if rec.input {
			continue
		}
		if rec.off <= from {
			break
		}
		states = append(states, r.filter.withTail(window[rec.off-from:]))
	}
	return mergeStates(states), nil
}

// mergeStates drops the states that are the same as an earlier one.
func mergeStates(states []*PasswordFilter) []*PasswordFilter {
	if len(states) < 2 {
		return states
	}
	type key struct {
		filtering bool
		tail      string
	}
	seen := make(map[key]bool, len(states))
	return slices.DeleteFunc(states, func(f *PasswordFilter) bool {
		k := key{f.isFiltering, string(f.tail)}
		if seen[k] {
			return true
		}
		seen[k] = true
		return false
	})
}

// withTail returns a filter with f's patterns, unarmed, holding tail.
func (f *PasswordFilter) withTail(tail []byte) *PasswordFilter {
	return &PasswordFilter{patterns: f.patterns, tail: bytes.Clone(tail)}
}

// adopt sets the filter's state to that of a replay.
func (f *PasswordFilter) adopt(filtering bool, tail []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isFiltering = filtering
	f.tail = append(f.tail[:0], tail...)
}

// arm starts masking input, as a password prompt does.
func (f *PasswordFilter) arm() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isFiltering = true
}
