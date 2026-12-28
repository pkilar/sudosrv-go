package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "sudosrv/pkg/sudosrv_proto"
)

// ttyWrite is one record of a recording made directly on disk.
type ttyWrite struct {
	input bool
	data  string
}

// writeRecording writes the timing and stream files a session with these records
// would have left, and returns its directory and the length of timing.
func writeRecording(t *testing.T, records []ttyWrite) (*os.Root, int64) {
	t.Helper()
	var timing, ttyin, ttyout bytes.Buffer
	for _, rec := range records {
		marker, stream := IO_EVENT_TTYOUT, &ttyout
		if rec.input {
			marker, stream = IO_EVENT_TTYIN, &ttyin
		}
		fmt.Fprintf(&timing, "%d 0.000000001 %d\n", marker, len(rec.data))
		stream.WriteString(rec.data)
	}
	dir := t.TempDir()
	for name, content := range map[string]*bytes.Buffer{fileTiming: &timing, "ttyin": &ttyin, "ttyout": &ttyout} {
		if err := os.WriteFile(filepath.Join(dir, name), content.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root, int64(timing.Len())
}

// replayEverything is what priming has to agree with: the filter that saw every
// record as it was made.
func replayEverything(t *testing.T, patterns []string, records []ttyWrite) *PasswordFilter {
	t.Helper()
	filter, err := NewPasswordFilterWithPatterns(patterns)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		if rec.input {
			filter.FilterInput([]byte(rec.data))
		} else {
			filter.CheckOutput([]byte(rec.data))
		}
	}
	return filter
}

func repeatRecord(n int, rec ttyWrite) []ttyWrite {
	records := make([]ttyWrite, n)
	for i := range records {
		records[i] = rec
	}
	return records
}

func TestPrimingReadsOnlyWhatFollowsTheLastAnsweredLine(t *testing.T) {
	// 16 MiB of ordinary output.
	line := ttyWrite{data: strings.Repeat("ordinary terminal output, nothing to see here\r\n", 1400)}
	long := repeatRecord(16<<20/len(line.data)+1, line)
	answered := []ttyWrite{{data: "Password: "}, {input: true, data: "hunter2\n"}}
	after := func(tail ...ttyWrite) []ttyWrite {
		return append(append(append([]ttyWrite{}, long...), answered...), tail...)
	}
	// Room for the warm-up, which ends on a record boundary.
	bound := int64(2*len(line.data) + primeWarmUp)

	tests := map[string]struct {
		records    []ttyWrite
		wantArmed  bool
		wantCapped bool
		wantRead   int64
		patterns   []string // nil for the built-in set
	}{
		"answered at the end": {
			records: after(), wantRead: bound,
		},
		"prompt after the answer": {
			records: after(ttyWrite{data: "Password: "}), wantArmed: true, wantRead: bound,
		},
		"no newline ever typed": {
			records: long, wantArmed: true, wantCapped: true, wantRead: bound,
		},
		"prompt, then more output than is searched": {
			records:   append([]ttyWrite{{data: "Password: "}}, long...),
			wantArmed: true, wantCapped: true, wantRead: bound,
		},
		"more output than is searched after the answer": {
			records:   append(append([]ttyWrite{}, answered...), long...),
			wantArmed: true, wantCapped: true, wantRead: bound + 64,
		},
		"a flood of one-byte records": {
			records:   repeatRecord(40_000, ttyWrite{data: "."}),
			wantArmed: true, wantCapped: true, wantRead: 4 * primeWarmUp,
			// Thousands of searches: one literal keeps them quick.
			patterns: []string{"Password"},
		},
		"a flood of empty records": {
			records:   repeatRecord(40_000, ttyWrite{}),
			wantArmed: true, wantCapped: true,
		},
		"more unfinished input than is searched": {
			records: append([]ttyWrite{{input: true, data: "\n"}},
				repeatRecord(40_000, ttyWrite{input: true, data: "x"})...),
			wantArmed: true, wantCapped: true, wantRead: primeBudget / tailWindowSize,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			root, end := writeRecording(t, tc.records)
			filter, err := NewPasswordFilterWithPatterns(tc.patterns)
			if err != nil {
				t.Fatal(err)
			}
			res, err := filter.prime(t.Context(), root, end)
			if err != nil {
				t.Fatal(err)
			}
			if res.read > tc.wantRead {
				t.Errorf("read %d bytes of the recording, want at most %d", res.read, tc.wantRead)
			}
			if res.capped != tc.wantCapped {
				t.Errorf("capped = %v, want %v", res.capped, tc.wantCapped)
			}
			if got := filter.IsFiltering(); got != tc.wantArmed {
				t.Errorf("armed = %v, want %v", got, tc.wantArmed)
			}
		})
	}
}

// The tail is what the resumed output is searched with, so it has to be right
// even where the budget ran out: here the prompt straddles the resume point.
func TestPrimingKeepsTheTailWhenItGivesUp(t *testing.T) {
	records := append(repeatRecord(1100, ttyWrite{data: strings.Repeat(".", 4096)}), ttyWrite{data: "Pass"})
	root, end := writeRecording(t, records)
	filter := NewPasswordFilter()
	res, err := filter.prime(t.Context(), root, end)
	if err != nil {
		t.Fatal(err)
	}
	if !res.capped {
		t.Fatal("the recording is within the budget; the test needs a longer one")
	}
	filter.FilterInput([]byte("\n"))
	filter.CheckOutput([]byte("word:"))
	if !filter.IsFiltering() {
		t.Error("the prompt split across the resume point was missed")
	}
}

// randomRecording returns records that split prompts, escape sequences and
// newlines in every way, from the fragments given.
// The longest record of one is picked from lengths.
func randomRecording(rng *rand.Rand, fragments []string, lengths []int) []ttyWrite {
	var stream strings.Builder
	for range 1 + rng.IntN(40) {
		if rng.IntN(12) == 0 {
			stream.WriteString(strings.Repeat("-", rng.IntN(400)))
			continue
		}
		stream.WriteString(fragments[rng.IntN(len(fragments))])
	}
	output := stream.String()

	// Short records make the tail depend on many of them at once.
	longest := lengths[rng.IntN(len(lengths))]
	inputs := []string{"a", "hun", "ter2", "\n", "\r", "x\ny", ""}
	inputChance := []int{0, 3, 10, 60}[rng.IntN(4)]
	var records []ttyWrite
	for len(output) > 0 {
		if inputChance > 0 && rng.IntN(inputChance) == 0 {
			records = append(records, ttyWrite{input: true, data: inputs[rng.IntN(len(inputs))]})
			continue
		}
		n := min(1+rng.IntN(longest), len(output))
		records = append(records, ttyWrite{data: output[:n]})
		output = output[n:]
	}
	return records
}

func TestPrimingAgreesWithReplayingEverything(t *testing.T) {
	sets := map[string]struct {
		patterns  []string
		fragments []string
		lengths   []int // of the records
	}{
		"built-in prompts": {
			fragments: []string{"Password: ", "Pass", "word", ": ", "pass", "phrase", "PIN", "s",
				"пароль", "密码", "\x1b[", "K", "\x1b[K", "\x1b[0;1m", " ", "\r\n", "$ ", "compass "},
			// Records of a byte or two cost a search per byte of tail,
			// which nine patterns make slow under the race detector.
			lengths: []int{11, 40, 300},
		},
		"prompt that overlaps itself": {
			patterns:  []string{"aa", "abab"},
			fragments: []string{"a", "a", "b", "ab", "\x1b[", "m", "."},
			lengths:   []int{1, 2, 7, 40},
		},
		"anchored prompts": {
			patterns:  []string{`^Secret`, `\bcode:`, `(?i)token\? $`},
			fragments: []string{"Sec", "ret", "Secret", " code:", "co", "de:", "Token? ", "To", "ken", "? ", "x", " "},
			lengths:   []int{2, 7, 40, 300},
		},
		"prompt longer than a record": {
			patterns: []string{"enter the one time value"},
			fragments: []string{"enter ", "the one ", "time value", "ent", "er the", " one time value",
				"enter the one time value", "? "},
			lengths: []int{1, 7, 40, 300},
		},
	}
	for name, set := range sets {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(1, 2))
			var windowed, armed, disarmed int
			for i := range 25 {
				records := randomRecording(rng, set.fragments, set.lengths)
				kept := records[:rng.IntN(len(records)+1)]
				want := replayEverything(t, set.patterns, kept)
				if want.isFiltering {
					armed++
				} else {
					disarmed++
				}
				// The recording goes on past the resume point.
				root, _ := writeRecording(t, records)
				_, end := writeRecording(t, kept)

				for _, warmUp := range []int64{0, 129} {
					filter, err := NewPasswordFilterWithPatterns(set.patterns)
					if err != nil {
						t.Fatal(err)
					}
					res, err := filter.primeWithin(t.Context(), root, end, primeLimits{budget: 1 << 40, warmUp: warmUp})
					if err != nil {
						t.Fatal(err)
					}
					if res.capped {
						t.Fatalf("case %d: capped with room to spare", i)
					}
					var total int
					for _, rec := range kept {
						total += len(rec.data)
					}
					if res.read < int64(total) {
						windowed++
					}
					if filter.isFiltering != want.isFiltering || !bytes.Equal(filter.tail, want.tail) {
						t.Fatalf("case %d, warm-up %d: armed %v, tail %q; want %v, %q\nrecords: %+v",
							i, warmUp, filter.isFiltering, filter.tail, want.isFiltering, want.tail, kept)
					}

					// Short of budget, it may give up, but only by arming.
					filter.Reset()
					budget := rng.Int64N(20_000)
					res, err = filter.primeWithin(t.Context(), root, end, primeLimits{budget: budget, warmUp: warmUp})
					if err != nil {
						t.Fatal(err)
					}
					switch {
					case res.capped && !filter.isFiltering:
						t.Fatalf("case %d, budget %d: gave up without arming", i, budget)
					case !res.capped && (filter.isFiltering != want.isFiltering || !bytes.Equal(filter.tail, want.tail)):
						t.Fatalf("case %d, budget %d: armed %v, tail %q; want %v, %q\nrecords: %+v",
							i, budget, filter.isFiltering, filter.tail, want.isFiltering, want.tail, kept)
					}
				}
			}
			// The cases have to be ones that could tell the two apart.
			if windowed < 3 || armed < 3 || disarmed < 3 {
				t.Errorf("weak cases: %d windowed, %d armed, %d disarmed", windowed, armed, disarmed)
			}
		})
	}
}

// cancelledAfter is a context that reports cancellation from its nth check on.
type cancelledAfter struct {
	context.Context
	checks *int
}

func (c cancelledAfter) Err() error {
	if *c.checks <= 0 {
		return context.Canceled
	}
	*c.checks--
	return nil
}

func TestCancelledRestartIsRefusedAndChangesNothing(t *testing.T) {
	cfg := filteringConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	send(t, s, out("Password: "))
	send(t, s, in("hunter2\n"))
	for range 8 {
		send(t, s, out("$ "))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restart := &pb.RestartMessage{LogId: s.LogID(), ResumePoint: &pb.TimeSpec{TvNsec: 10}}
	before := sessionState(t, s.sessionDir)

	// Cancelled at each point in turn, until the restart outlives the checks.
	refused := 0
	for checks := 0; ; checks++ {
		if checks > 1000 {
			t.Fatal("the restart never succeeded")
		}
		left := checks
		r, err := NewRestartSession(cancelledAfter{t.Context(), &left}, restart, cfg)
		if err == nil {
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			break
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("after %d checks: %v, want context.Canceled", checks, err)
		}
		if after := sessionState(t, s.sessionDir); !maps.Equal(before, after) {
			t.Fatalf("after %d checks the session changed:\n%q\nwas:\n%q", checks, after, before)
		}
		refused++
	}
	// Reading timing and each record both look at the context.
	if refused < 8 {
		t.Errorf("refused at only %d points", refused)
	}
}
