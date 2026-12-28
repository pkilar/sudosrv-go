// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// shortRecords is the root of a session whose ttyout came in records of one
// byte, and the length of its timing file.
func shortRecords(t *testing.T, n int) (*os.Root, int64) {
	t.Helper()
	return writeRecording(t, repeatRecord(n, ttyWrite{data: "a"}))
}

// What a restart keeps of timing does not grow with the session.
func TestPrimingKeepsABoundedNumberOfRecords(t *testing.T) {
	const n = 4 * primeRecords
	root, end := shortRecords(t, n)
	tests := map[string]struct {
		limits primeLimits
		want   int
	}{
		"the built-in limits": {primeLimits{}, primeRecords},
		"by number":           {primeLimits{records: 100}, 100},
		"by stream data":      {primeLimits{bytes: 1000}, 1000},
		"at least one":        {primeLimits{records: 1, bytes: 1}, 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			kept, err := ttyRecords(t.Context(), root, end, tc.limits)
			if err != nil {
				t.Fatal(err)
			}
			if len(kept.records) != tc.want || !kept.partial {
				t.Errorf("kept %d records, partial %v; want %d of %d", len(kept.records), kept.partial, tc.want, n)
			}
			// Nothing is held behind what is kept either.
			if limit := 3*tc.want + 8; cap(kept.records) > limit {
				t.Errorf("room for %d records is held, want at most %d", cap(kept.records), limit)
			}
			if kept.outEnd != n || kept.inEnd != 0 {
				t.Errorf("streams end at %d and %d, want %d and 0", kept.outEnd, kept.inEnd, n)
			}
			last := kept.records[len(kept.records)-1]
			if last != (ttyRecord{off: n - 1, size: 1}) {
				t.Errorf("last record kept = %+v", last)
			}
		})
	}
}

// A record larger than the bound by stream data is still known of.
func TestPrimingKeepsARecordLargerThanTheBound(t *testing.T) {
	root, end := writeRecording(t, []ttyWrite{{data: "a"}, {data: strings.Repeat("b", 100)}})
	kept, err := ttyRecords(t.Context(), root, end, primeLimits{bytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.records) != 1 || kept.records[0] != (ttyRecord{off: 1, size: 100}) {
		t.Errorf("kept %+v, want the last record", kept.records)
	}
}

// The resume point is found without reading all of timing into memory.
func TestFindingAResumePointDoesNotReadAllOfTiming(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileTiming)
	if err := os.WriteFile(path, []byte("4 1.000000000 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A sparse file: the length of a long session without its size on disk.
	const size = 8 << 20
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	off, _, err := computeResumeOffsetsAt(root, fileTiming, 1e9)
	runtime.ReadMemStats(&after)
	if err != nil || off != 16 {
		t.Fatalf("offset = %d, %v; want 16", off, err)
	}
	if took := after.TotalAlloc - before.TotalAlloc; took > size/8 {
		t.Errorf("allocated %d bytes to read the first record of %d", took, size)
	}
}

// A record that every state would have to search, at more than the work a replay
// has left, is not read at all.
func TestPrimingDoesNotReadWhatItCannotAffordToSearch(t *testing.T) {
	// Each of the short records ahead of the answered line makes a state.
	records := repeatRecord(tailWindowSize, ttyWrite{data: "x"})
	long := strings.Repeat(".", 5000)
	records = append(records, ttyWrite{input: true, data: "typed\n"}, ttyWrite{data: long})

	_, res := primed(t, records, primeLimits{budget: 10_000, warmUp: 0})
	if !res.capped {
		t.Fatal("priming did not give up: the case shows nothing")
	}
	if res.read >= int64(len(long)) {
		t.Errorf("read %d bytes of the terminal streams, the long record among them", res.read)
	}
}

// onePrompt is a pattern set of one, which these tests are quicker with: what
// they are about does not depend on the patterns.
var onePrompt = []string{`(?i)pass(word|phrase|wd)[\s:：]*`}

func primed(t *testing.T, records []ttyWrite, limits primeLimits) (*PasswordFilter, primeResult) {
	t.Helper()
	root, end := writeRecording(t, records)
	filter, err := NewPasswordFilterWithPatterns(onePrompt)
	if err != nil {
		t.Fatal(err)
	}
	res, err := filter.primeWithin(t.Context(), root, end, limits)
	if err != nil {
		t.Fatal(err)
	}
	return filter, res
}

func defaultPrimeLimits() primeLimits {
	return primeLimits{budget: primeBudget, warmUp: primeWarmUp}
}

// The echo of a typed line and then a full read of output make many states,
// each of which would search all of that output. That must not leave the filter
// armed where no prompt was recorded.
func TestPrimingDoesNotArmForManyShortRecordsAheadOfALongOne(t *testing.T) {
	echo := repeatRecord(130, ttyWrite{data: "e"})
	long := ttyWrite{data: strings.Repeat("a", 64<<10)}
	enter := ttyWrite{input: true, data: "\n"}
	join := func(parts ...[]ttyWrite) []ttyWrite {
		var records []ttyWrite
		for _, part := range parts {
			records = append(records, part...)
		}
		return records
	}
	one := func(rec ttyWrite) []ttyWrite { return []ttyWrite{rec} }
	block := join(echo, one(long))
	tests := map[string][]ttyWrite{
		"the line entered after it":  join(block, one(enter)),
		"the line entered before it": join(echo, one(enter), one(long)),
		"over and over":              join(block, block, block, block, one(enter)),
		"behind a long history": join(repeatRecord(1100, ttyWrite{data: strings.Repeat(".", 4096)}),
			block, one(enter)),
		"behind a long history of short records": join(repeatRecord(primeRecords+100, ttyWrite{data: "."}),
			one(long), one(enter)),
	}
	for name, records := range tests {
		t.Run(name, func(t *testing.T) {
			filter, res := primed(t, records, defaultPrimeLimits())
			want := replayEverything(t, onePrompt, records)
			if res.capped || filter.isFiltering || !bytes.Equal(filter.tail, want.tail) {
				t.Errorf("armed %v, capped %v, tail %q; want %v, false, %q",
					filter.isFiltering, res.capped, filter.tail, want.isFiltering, want.tail)
			}
		})
	}
}

// Whatever runs out, the filter is armed with the output that ends at the
// resume point: a prompt split across it is still seen once a line has been
// entered.
func TestPrimingThatGivesUpKeepsASplitPrompt(t *testing.T) {
	records := append(repeatRecord(8, ttyWrite{data: strings.Repeat(".", 300)}),
		ttyWrite{input: true, data: "typed"}, ttyWrite{data: "Pa"}, ttyWrite{data: "ss"})
	limits := map[string]primeLimits{}
	for _, budget := range []int64{0, 1, 100, 200, 1000} {
		limits[fmt.Sprintf("budget %d", budget)] = primeLimits{budget: budget, warmUp: primeWarmUp}
	}
	limits["one record kept"] = primeLimits{budget: primeBudget, warmUp: primeWarmUp, records: 1}
	limits["one byte kept"] = primeLimits{budget: primeBudget, warmUp: primeWarmUp, bytes: 1}
	for name, limit := range limits {
		t.Run(name, func(t *testing.T) {
			filter, res := primed(t, records, limit)
			if !res.capped || !filter.isFiltering {
				t.Fatalf("capped %v, armed %v; want both", res.capped, filter.isFiltering)
			}
			filter.FilterInput([]byte("\n"))
			filter.CheckOutput([]byte("word:"))
			if !filter.IsFiltering() {
				t.Error("the prompt split across the resume point was missed")
			}
		})
	}
}

// The state in which no prompt matched within the window before the start of a
// replay is among those replayed. Here it is the true one: most of the split
// prompt is at the end of a long record, which no shorter tail reaches.
func TestPrimingSeesAPromptSplitAcrossTheStartOfTheReplay(t *testing.T) {
	records := []ttyWrite{
		{data: strings.Repeat(".", 200) + "Pa"}, {data: "ss"},
		{input: true, data: "\n"}, {data: "word:"},
	}
	filter, res := primed(t, records, primeLimits{budget: primeBudget, warmUp: 1})
	if res.capped || !filter.isFiltering || len(filter.tail) != 0 {
		t.Errorf("capped %v, armed %v, tail %q; want the prompt matched", res.capped, filter.isFiltering, filter.tail)
	}
}

// Where the boundaries that the tail could begin at are among the records left
// out, no replay from the ones kept stands for the recording: here the line
// that was answered hides the prompt that the last one completes.
func TestPrimingArmsWhereTheBoundariesItNeedsWereLeftOut(t *testing.T) {
	records := []ttyWrite{
		{data: "Password: "}, {input: true, data: "hunter2\n"}, {data: "Pa"}, {data: "ss"},
		{input: true, data: "\n"}, {data: "word:"}, {data: strings.Repeat(".", 200)},
	}
	for kept := 1; kept <= len(records); kept++ {
		filter, res := primed(t, records, primeLimits{budget: primeBudget, warmUp: 1, records: kept})
		if !filter.isFiltering {
			t.Errorf("%d records kept: not armed (capped %v), but the last prompt was not answered", kept, res.capped)
		}
	}
}

// With records left out, priming still agrees with replaying everything, or
// arms and keeps the last of the output.
func TestPrimingAgreesWithRecordsLeftOut(t *testing.T) {
	fragments := []string{"Password: ", "Pass", "word", ": ", "phrase", "s", "\x1b[", "K", " ", "\r\n", "$ "}
	rng := rand.New(rand.NewPCG(3, 4))
	var exact, gaveUp int
	for i := range 80 {
		var records []ttyWrite
		for range 1 + rng.IntN(4) {
			records = append(records, randomRecording(rng, fragments, []int{1, 11, 300})...)
		}
		var output []byte
		for _, rec := range records {
			if !rec.input {
				output = append(output, rec.data...)
			}
		}
		limits := primeLimits{
			budget: primeBudget, warmUp: rng.Int64N(400),
			records: 1 + len(records)/4 + rng.IntN(len(records)),
			bytes:   1 + int64(len(output))/4 + rng.Int64N(int64(len(output))+1),
		}
		filter, res := primed(t, records, limits)
		want := replayEverything(t, onePrompt, records)
		if res.capped {
			gaveUp++
			last := output[max(len(output)-tailWindowSize, 0):]
			if !filter.isFiltering || !bytes.Equal(filter.tail, last) {
				t.Fatalf("case %d: gave up with armed %v, tail %q; want %q", i, filter.isFiltering, filter.tail, last)
			}
			continue
		}
		exact++
		if filter.isFiltering != want.isFiltering || !bytes.Equal(filter.tail, want.tail) {
			t.Fatalf("case %d, limits %+v: armed %v, tail %q; want %v, %q\nrecords: %+v",
				i, limits, filter.isFiltering, filter.tail, want.isFiltering, want.tail, records)
		}
	}
	if exact < 10 || gaveUp < 10 {
		t.Errorf("weak cases: %d exact, %d gave up", exact, gaveUp)
	}
}

// A size that no record has is refused before it is made a length: where an int
// has 32 bits the conversion would cut it down, and a negative one is no length
// at all.
func TestReplayRefusesASizeNoRecordHas(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "ttyout"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.WriteString("output"); err != nil {
		t.Fatal(err)
	}
	r := &primeReplay{}
	for _, size := range []int64{-1, math.MaxInt32 + 1, math.MaxInt64} {
		// The refusal itself, not the read failing for want of that much data.
		if _, err := r.data(file, 0, size); err == nil || !strings.Contains(err.Error(), "not the size of a record") {
			t.Errorf("data(%d): %v, want it refused as no size of a record", size, err)
		}
	}
	if data, err := r.data(file, 0, 6); err != nil || string(data) != "output" {
		t.Errorf("data(6) = %q, %v", data, err)
	}
}
