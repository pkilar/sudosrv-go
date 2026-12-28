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

	// primeRecords and primeBytes bound the records of the TTY streams kept
	// while timing is read, by their number and by the stream data they cover.
	// The budget reaches no further: each record it pays for costs at least
	// the tail searched with it, and that much of each stream.
	primeRecords = 2 * primeBudget / tailWindowSize
	primeBytes   = 2 * primeBudget

	// primeRetries is how many times a replay that ran out of work is started
	// again from further back.
	primeRetries = 3
)

// primeLimits bounds one priming of a filter. records and bytes, if zero, are
// primeRecords and primeBytes.
type primeLimits struct {
	budget  int64
	warmUp  int64
	records int
	bytes   int64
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
// two streams is read and searched, and timing is read as a stream of which the
// latest records are kept, so neither the reading nor the memory grows with the
// length of the recording. A prompt stays armed however much output follows it,
// so where more than the budget allows has followed the last newline, the
// filter is armed without looking, and allows for every tail it may have held
// at the resume point, for a prompt split across it.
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

	recording, err := ttyRecords(ctx, root, end, limits)
	if err != nil {
		return res, err
	}
	r := &primeReplay{ctx: ctx, filter: f, ttyRecording: recording, budget: limits.budget}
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

	// Arm, with what the resumed output may be searched with. It is read
	// whatever the budget: an empty tail would miss a prompt split across the
	// resume point once a newline had disarmed the filter.
	res.capped = true
	f.arm()
	window, err := r.window(r.outEnd)
	if err != nil {
		return res, err
	}
	f.armForAnyTail(window)
	return res, nil
}

// settle replays from far enough back that only one state is left at the end,
// and returns it; nil if the budget or the records kept do not stretch that
// far.
func (r *primeReplay) settle(newline int, warmUp int64) (*PasswordFilter, error) {
	// Without a newline nothing has disarmed the filter, so the replay has to
	// cover the whole recording, which statesAt refuses to take for one that
	// output records have been left out of.
	anchor := max(newline, 0)
	start := r.startBefore(anchor, warmUp)
	for retries := 0; r.cost(start) <= r.budget; {
		states, err := r.run(start, newline)
		switch {
		case err != nil:
			return nil, err
		case len(states) == 1:
			return states[0], nil
		case states != nil && start > 0:
			// The tail at the start still shows: go further back.
			warmUp = max(2*warmUp, 1)
			start = r.startBefore(anchor, warmUp)
		case start == 0 || retries == primeRetries:
			return nil, nil
		default:
			retries++
			start = r.earlier(start)
		}
	}
	return nil, nil
}

// earlier returns where to replay from after running out of work at start. Many
// short records ahead of a long one make as many states, each searching all of
// the long one. Just behind a long record there are only two, which the budget
// always pays for; and states from a window of short records further back agree
// before the long one is reached.
func (r *primeReplay) earlier(start int) int {
	var output int64
	for i := start - 1; i >= 0; i-- {
		rec := r.records[i]
		if rec.input {
			continue
		}
		if rec.size >= tailWindowSize && output > 0 {
			return i + 1
		}
		output += rec.size
		if output >= 2*tailWindowSize {
			return i
		}
	}
	return 0
}

// ttyRecording is what priming keeps of timing: the latest records of the two
// TTY streams, and where each stream ends.
type ttyRecording struct {
	records       []ttyRecord
	partial       bool // older records were left out
	inEnd, outEnd int64
}

// ttyRecords reads the first end bytes of the timing file as a stream and keeps
// the latest records of the two TTY streams, up to the limits, and at least
// one. No stream data is read.
func ttyRecords(ctx context.Context, root *os.Root, end int64, limits primeLimits) (_ ttyRecording, retErr error) {
	var rec ttyRecording
	timing, err := openFileAt(root, fileTiming, os.O_RDONLY, 0)
	if err != nil {
		return rec, err
	}
	defer func() { retErr = errors.Join(retErr, timing.Close()) }()

	maxRecords, maxBytes := limits.records, limits.bytes
	if maxRecords == 0 {
		maxRecords = primeRecords
	}
	if maxBytes == 0 {
		maxBytes = primeBytes
	}
	var (
		kept []ttyRecord // those from head on are retained
		head int
		held uint64 // stream data they cover
	)
	lines := bufio.NewScanner(io.LimitReader(timing, end))
	for n := 0; lines.Scan(); n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return rec, ctx.Err()
		}
		fields := strings.Fields(lines.Text())
		if len(fields) < 2 {
			return rec, fmt.Errorf("malformed timing record %q", lines.Text())
		}
		marker, err := strconv.Atoi(fields[0])
		if err != nil {
			return rec, fmt.Errorf("bad timing marker %q: %w", fields[0], err)
		}
		if marker != IO_EVENT_TTYIN && marker != IO_EVENT_TTYOUT {
			continue
		}
		if len(fields) < 3 {
			return rec, fmt.Errorf("I/O timing record missing byte count: %q", lines.Text())
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return rec, fmt.Errorf("bad timing byte count %q: %w", fields[2], err)
		}
		off := &rec.outEnd
		if marker == IO_EVENT_TTYIN {
			off = &rec.inEnd
		}
		if size < 0 || size > math.MaxInt64-*off {
			return rec, fmt.Errorf("bad timing byte count %q", fields[2])
		}
		kept = append(kept, ttyRecord{input: marker == IO_EVENT_TTYIN, off: *off, size: size})
		*off += size
		held += uint64(size)
		for len(kept)-head > 1 && (len(kept)-head > maxRecords || held > uint64(maxBytes)) {
			held -= uint64(kept[head].size)
			head++
			rec.partial = true
		}
		// Moved down once as many are dead as alive, which keeps the slice
		// within a small multiple of what is retained.
		if head > len(kept)-head {
			kept = kept[:copy(kept, kept[head:])]
			head = 0
		}
	}
	rec.records = kept[head:]
	return rec, lines.Err()
}

// primeReplay reads the parts of a recording that priming a filter needs.
type primeReplay struct {
	ttyRecording
	ctx     context.Context
	filter  *PasswordFilter // for its patterns
	in, out *os.File
	buf     []byte
	budget  int64 // what may still be searched
	read    int64
}

// open opens the streams that have records, and checks that they hold what
// timing says they do before any of the counts is relied on.
func (r *primeReplay) open(root *os.Root) error {
	for _, stream := range []struct {
		name string
		end  int64
		file **os.File
	}{{"ttyin", r.inEnd, &r.in}, {"ttyout", r.outEnd, &r.out}} {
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
	// What a restart replays is within its budget, far below this. A size
	// that is not is refused rather than cut down to an int.
	if size < 0 || size > math.MaxInt32 {
		return nil, fmt.Errorf("read %d bytes at %d of %s: not the size of a record", size, off, file.Name())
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
	if err != nil || states == nil {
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
		// Before any of it is read or searched: many states and a long record
		// would spend all the work and settle nothing.
		if rec.size > work/int64(len(states)) {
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

// statesAt returns the states to replay the record at start from; nil if the
// record boundaries they need are among those left out. Whether input is being
// masked is not among what differs: a newline later in the replay settles that,
// or there is nothing before start.
func (r *primeReplay) statesAt(start int) ([]*PasswordFilter, error) {
	at := r.outEnd // output recorded before start
	for _, rec := range r.records[start:] {
		if !rec.input {
			at = rec.off
			break
		}
	}
	states := []*PasswordFilter{r.filter.withTail(nil)}
	if at == 0 {
		return states, nil
	}
	window, err := r.window(at)
	if err != nil {
		return nil, err
	}
	// The whole window: no prompt matched within it.
	states = append(states, r.filter.withTail(window))
	from := at - int64(len(window))
	reached := false
	for i := start - 1; i >= 0 && !reached; i-- {
		rec := r.records[i]
		if rec.input {
			continue
		}
		if rec.off <= from {
			reached = true
			continue
		}
		states = append(states, r.filter.withTail(window[rec.off-from:]))
	}
	if !reached && r.partial {
		return nil, nil
	}
	return mergeStates(states), nil
}

// window returns a copy of the output that ends at at, as much of it as the
// rolling tail holds.
func (r *primeReplay) window(at int64) ([]byte, error) {
	from := max(at-tailWindowSize, 0)
	data, err := r.data(r.out, from, at-from)
	return bytes.Clone(data), err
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
	f.tail, f.others = append(f.tail[:0], tail...), nil
}

// armForAnyTail arms the filter where the state at the resume point could not be
// settled. window is the output that ends there. The rolling tail held some end
// of it, depending on where a prompt last showed, and no one of them serves for
// the rest: a tail that is too long can put a word character in front of a
// prompt that a pattern wants at a word boundary, and one that is too short can
// lack the start of a prompt. So each is allowed for, which masks at least what
// the filter would have.
func (f *PasswordFilter) armForAnyTail(window []byte) {
	tails := make([][]byte, 0, len(window)+1)
	for i := range len(window) + 1 {
		tails = append(tails, bytes.Clone(window[i:]))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isFiltering = true
	f.hold(tails)
}

// arm starts masking input, as a password prompt does.
func (f *PasswordFilter) arm() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isFiltering = true
}
