package storage

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// cutSession is one session, recorded whole by a filter that saw all of it.
type cutSession struct {
	patterns []string
	records  []ttyWrite // as the client sends them
	stored   []ttyWrite // as they are recorded
}

func recordWhole(t *testing.T, patterns []string, records []ttyWrite) cutSession {
	t.Helper()
	filter, err := NewPasswordFilterWithPatterns(patterns)
	if err != nil {
		t.Fatal(err)
	}
	stored := slices.Clone(records)
	for i, rec := range records {
		if rec.input {
			stored[i].data = string(filter.FilterInput([]byte(rec.data)))
		} else {
			filter.CheckOutput([]byte(rec.data))
		}
	}
	return cutSession{patterns: patterns, records: records, stored: stored}
}

// restartAt primes a filter from the first k records, written into dir, gives it
// the rest as a resumed client would, and reports whether input that the whole
// session masks came out clear.
func (s cutSession) restartAt(t *testing.T, dir string, k int, limits primeLimits) (leaked bool, res primeResult) {
	t.Helper()
	var timing, ttyin, ttyout []byte
	for _, rec := range s.stored[:k] {
		marker := IO_EVENT_TTYOUT
		if rec.input {
			marker, ttyin = IO_EVENT_TTYIN, append(ttyin, rec.data...)
		} else {
			ttyout = append(ttyout, rec.data...)
		}
		timing = append(timing, strconv.Itoa(marker)+" 0.000000001 "+strconv.Itoa(len(rec.data))+"\n"...)
	}
	for name, content := range map[string][]byte{fileTiming: timing, "ttyin": ttyin, "ttyout": ttyout} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	filter, err := NewPasswordFilterWithPatterns(s.patterns)
	if err != nil {
		t.Fatal(err)
	}
	res, err = filter.primeWithin(t.Context(), root, int64(len(timing)), limits)
	if err != nil {
		t.Fatal(err)
	}
	for i := k; i < len(s.records); i++ {
		rec := s.records[i]
		if !rec.input {
			filter.CheckOutput([]byte(rec.data))
			continue
		}
		got := filter.FilterInput([]byte(rec.data))
		for j := range got {
			// A '*' typed by the user reads the same masked or not.
			if s.stored[i].data[j] == '*' && got[j] != '*' && rec.data[j] != '*' {
				return true, res
			}
		}
	}
	return false, res
}

// A restart that cannot tell what the rolling tail held still sees every prompt
// that is split across the resume point, whichever end of the output the tail
// was: a longer one can put a word character before a word boundary, and a
// shorter one can lack the start of the prompt.
func TestPromptSplitAcrossAnUnsettledResumePointIsMasked(t *testing.T) {
	out := func(data string) ttyWrite { return ttyWrite{data: data} }
	enter := ttyWrite{input: true, data: "\r"}
	secret := ttyWrite{input: true, data: "1234"}
	gaveUp := primeLimits{budget: 0}
	for name, c := range map[string]struct {
		patterns      []string
		before, after []ttyWrite
		limits        primeLimits
	}{
		// The window ahead of the last part would join it to " PIN".
		"more records than are kept": {
			patterns: []string{`(?i)\bPIN\b[\s:]*`}, // the one at work, which is quicker
			before:   append(repeatRecord(70000, out(".")), out(" PIN")),
			after:    []ttyWrite{out("P"), enter, out("I"), out("N"), secret},
			limits:   defaultPrimeLimits(),
		},
		// The tail is neither empty nor the whole window here: it began after
		// the record that matched.
		"PIN after a PIN prompt": {
			before: []ttyWrite{out("PIN"), out("PI")},
			after:  []ttyWrite{enter, out("N"), secret}, limits: gaveUp,
		},
		"senha after a senha prompt": {
			before: []ttyWrite{out("senha"), out("sen")},
			after:  []ttyWrite{enter, out("ha"), secret}, limits: gaveUp,
		},
		"passwort after a passwort prompt": {
			patterns: []string{`\bpasswort\b`},
			before:   []ttyWrite{out("passwort"), out("pass")},
			after:    []ttyWrite{enter, out("wort"), secret}, limits: gaveUp,
		},
		"a pattern anchored at the start": {
			patterns: []string{"^Password:"},
			before:   []ttyWrite{out("Password:"), out("Pass")},
			after:    []ttyWrite{enter, out("word:"), secret}, limits: gaveUp,
		},
		"a prompt wholly in the kept window": {
			before: []ttyWrite{out("login: x\r\nPass")},
			after:  []ttyWrite{enter, out("word:"), secret}, limits: gaveUp,
		},
		"split over many records after the resume point": {
			before: []ttyWrite{out("PIN"), out("P")},
			after:  []ttyWrite{enter, out(""), out("I"), enter, out("N"), secret}, limits: gaveUp,
		},
	} {
		t.Run(name, func(t *testing.T) {
			session := recordWhole(t, c.patterns, append(slices.Clone(c.before), c.after...))
			if last := session.stored[len(session.stored)-1].data; last != "****" {
				t.Fatalf("the whole session records %q: the case shows nothing", last)
			}
			leaked, res := session.restartAt(t, t.TempDir(), len(c.before), c.limits)
			if !res.capped {
				t.Fatal("priming did not give up: the case shows nothing")
			}
			if leaked {
				t.Error("input masked in the whole session is stored in clear after a restart")
			}
		})
	}
}

// Whatever was recorded and wherever it was cut, a filter whose priming gave up
// masks everything that the filter of the whole session masks.
func TestPrimingThatGivesUpMasksAllThatTheSessionDoes(t *testing.T) {
	fragments := []string{"Password:", "Pass", "word", "word: ", "pass", "phrase", "PI", "N", "N: ", " PIN ",
		"passwd", "[sudo] ", "\x1b[", "31m", "0m", "K", "\x1b", "\n", " ", ":", "x", "senha", "sen", "ha",
		"token > ", "tok", "en> ", "contras", "eña", "\xc3", "\xb1", "Enter ", "secret", "A"}
	inputs := []string{"a", "hunter2", "\r", "ls\r", "", "b\rc", " "}
	patternSets := [][]string{
		nil,
		{"^Password:"},
		{"token > $", `^\[sudo\] `},
		{"Enter .{100,140}secret"},
		{`\bPIN\b`},
	}
	rng := rand.New(rand.NewPCG(5, 6))
	output := func() string {
		switch rng.IntN(30) {
		case 0:
			return strings.Repeat("y", rng.IntN(300))
		case 1:
			return strings.Repeat("z", 120+rng.IntN(16))
		}
		var b strings.Builder
		for range rng.IntN(4) {
			b.WriteString(fragments[rng.IntN(len(fragments))])
		}
		return b.String()
	}
	dir := t.TempDir()
	restarts := 0
	for i := range 250 {
		set := rng.IntN(len(patternSets))
		records := make([]ttyWrite, 2+rng.IntN(16))
		for j := range records {
			if rng.IntN(4) == 0 {
				records[j] = ttyWrite{input: true, data: inputs[rng.IntN(len(inputs))]}
			} else {
				records[j] = ttyWrite{data: output()}
			}
		}
		session := recordWhole(t, patternSets[set], records)
		for k := 1; k < len(records); k++ {
			leaked, res := session.restartAt(t, dir, k, primeLimits{budget: 0})
			// With no input before the cut there is no last answered line to
			// search for, and a short recording can still be settled.
			if res.capped {
				restarts++
			}
			if leaked {
				t.Fatalf("recording %d, patterns %q, resumed at %d (gave up %v): input stored in clear\nrecords: %+v",
					i, patternSets[set], k, res.capped, records)
			}
		}
	}
	if restarts < 1000 {
		t.Errorf("only %d restarts gave up", restarts)
	}
}

// The tails a restart allows for come to agree once a full window of output has
// followed, so they cost nothing from then on.
func TestTailsAllowedForAfterARestartComeToAgree(t *testing.T) {
	filter := NewPasswordFilter()
	filter.armForAnyTail([]byte(strings.Repeat("abcdefgh", tailWindowSize/8)))
	if len(filter.others) == 0 {
		t.Fatal("one tail: the test shows nothing")
	}
	for range tailWindowSize {
		filter.CheckOutput([]byte("."))
	}
	if len(filter.others) != 0 || !bytes.Equal(filter.tail, []byte(strings.Repeat(".", tailWindowSize))) {
		t.Errorf("%d other tails, tail %q; want only the last window of output", len(filter.others), filter.tail)
	}

	filter.armForAnyTail([]byte("Pass"))
	filter.Reset()
	filter.CheckOutput([]byte("word:"))
	if filter.IsFiltering() || len(filter.others) != 0 {
		t.Error("Reset left a tail that a restart allowed for")
	}
}

// A record too large to search once for every tail is not searched: it arms the
// filter, and leaves the two tails it can leave.
func TestLargeRecordAfterARestartThatGaveUpArmsTheFilter(t *testing.T) {
	filter := NewPasswordFilter()
	filter.armForAnyTail([]byte(strings.Repeat("abcdefgh", tailWindowSize/8)))
	filter.FilterInput([]byte("\n"))

	large := strings.Repeat(".", primeBudget/tailWindowSize) + "Pa"
	filter.CheckOutput([]byte(large))
	if !filter.IsFiltering() || len(filter.others) != 1 {
		t.Fatalf("armed %v with %d other tails; want armed with one", filter.IsFiltering(), len(filter.others))
	}
	// A prompt split behind it is seen as in any session.
	filter.FilterInput([]byte("\n"))
	filter.CheckOutput([]byte("ssword:"))
	if !filter.IsFiltering() {
		t.Error("the prompt split behind the large record was missed")
	}
	filter.FilterInput([]byte("\n"))
	if got := filter.FilterInput([]byte("ls")); string(got) != "ls" {
		t.Errorf("input after an answered prompt = %q, want it clear", got)
	}
}
