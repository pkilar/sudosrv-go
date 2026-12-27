// SPDX-License-Identifier: Apache-2.0
// Filename: internal/eventlog/syslog_split_test.go
package eventlog

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// lineUnits are what a rendered record is made of. Each must arrive in one
// message.
var lineUnits = []string{
	"a", "b", "/", "=", ";", " ", " ",
	"é", "密", "😀", // two, three and four bytes
	"#033", "#000", "#040", "#377", // escaped bytes
	`\\`, `\'`, // escaped backslash and quote
}

// checkSplit splits the line made of units and fails unless every message fits,
// is marked as what it is, and ends between two units, and the messages join up
// to the line again.
func checkSplit(t *testing.T, user string, units []string, maxLen int) []string {
	t.Helper()
	line := strings.Join(units, "")
	boundaries := map[int]bool{0: true}
	offset := 0
	for _, u := range units {
		offset += len(u)
		boundaries[offset] = true
	}

	parts := splitSyslogLine(user, line, maxLen)
	var rejoined strings.Builder
	for i, part := range parts {
		prefix := syslogPrefix(user)
		if i > 0 {
			prefix += continuationMarker
		}
		payload, ok := strings.CutPrefix(part, prefix)
		if !ok {
			t.Fatalf("maxlen %d: message %d does not start with %q, so reads as a record of its own: %q", maxLen, i, prefix, part)
		}
		if len(part) > maxLen {
			t.Fatalf("maxlen %d: message %d is %d bytes: %q", maxLen, i, len(part), part)
		}
		if payload == "" {
			t.Fatalf("maxlen %d: message %d is empty", maxLen, i)
		}
		rejoined.WriteString(payload)
		if !boundaries[rejoined.Len()] || !utf8.ValidString(part) {
			t.Fatalf("maxlen %d: message %d ends inside a character or escape: %q", maxLen, i, part)
		}
	}
	if rejoined.String() != line {
		t.Fatalf("maxlen %d: messages join up to\n%q\nwant\n%q", maxLen, rejoined.String(), line)
	}
	return parts
}

// smallestMaxLen holds the marked prefix and the longest unit.
func smallestMaxLen(user string) int {
	return len(syslogPrefix(user)+continuationMarker) + 4
}

func TestSplitSyslogMessagesKeepUnitsWholeAndFit(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for _, user := range []string{"alice", "a", "bob#007", "пользователь"} {
		for range 200 {
			units := make([]string, 1+random.IntN(120))
			for i := range units {
				units[i] = lineUnits[random.IntN(len(lineUnits))]
			}
			for maxLen := smallestMaxLen(user); maxLen < smallestMaxLen(user)+24; maxLen++ {
				checkSplit(t, user, units, maxLen)
			}
		}
	}
}

// Every unit is tried at every position across a break, with and without a
// space to break at.
func TestSplitSyslogMessagesAtEveryOffset(t *testing.T) {
	for _, unit := range lineUnits {
		for _, filler := range []string{"a", " "} {
			for _, maxLen := range []int{smallestMaxLen("alice"), 64, DefaultSyslogMaxLen} {
				for before := maxLen - 40; before <= maxLen+8; before++ {
					if before < 0 {
						continue
					}
					units := slices.Repeat([]string{filler}, before)
					units = append(units, unit, unit, unit)
					units = append(units, slices.Repeat([]string{"z"}, maxLen)...)
					checkSplit(t, "alice", units, maxLen)
				}
			}
		}
	}
}

// A literal backslash or hash, as a directory name may hold, must not let the
// break fall inside the escaped byte after it.
func TestSplitSyslogMessagesAroundLookalikeEscapes(t *testing.T) {
	for _, units := range [][]string{
		{`\`, "#033"},      // a literal backslash before an escaped byte
		{"#", "#033"},      // a literal hash before one
		{"#", "0", "#377"}, // and a partial one
	} {
		for before := range 48 {
			all := append(slices.Repeat([]string{"a"}, before), units...)
			all = append(all, "a", "a", "a", "a")
			for maxLen := smallestMaxLen("alice"); maxLen < smallestMaxLen("alice")+12; maxLen++ {
				checkSplit(t, "alice", all, maxLen)
			}
		}
	}
}

func TestSplitSyslogLinePrefersSpaces(t *testing.T) {
	maxLen := len(syslogPrefix("alice")+continuationMarker) + 10
	got := checkSplit(t, "alice", strings.Split("COMMAND=/bin/echo one two three four five six", ""), maxLen)
	for i, part := range got[:len(got)-1] {
		if !strings.HasSuffix(part, " ") && len(part) < maxLen {
			t.Errorf("message %d breaks a word although it is not full: %q", i, part)
		}
	}
	if want := "   alice : COMMAND=/bin/echo one two "; got[0] != want {
		t.Errorf("first message = %q, want %q", got[0], want)
	}
}

// A directory name of about one message's length, with text shaped like a
// record where the break falls, never yields a message without the marker.
func TestLongWorkingDirectoryCannotStartARecord(t *testing.T) {
	forged := " HOST=db1 ; TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/true"
	for _, filler := range []string{"a", "é", "\x1b", " "} {
		for padding := 850; padding < 1000; padding++ {
			e := &Event{
				Type: Accept, SubmitHost: "web01", RunUser: "root", Command: "/bin/sh",
				RunCwd: "/tmp/" + strings.Repeat(filler, padding) + forged,
			}
			line := e.SudoLine()
			var rejoined strings.Builder
			for i, part := range splitSyslogLine("alice", line, DefaultSyslogMaxLen) {
				prefix := "   alice : "
				if i > 0 {
					prefix += "(command continued) "
				}
				payload, ok := strings.CutPrefix(part, prefix)
				if !ok || len(part) > DefaultSyslogMaxLen || !utf8.ValidString(part) {
					t.Fatalf("filler %q, padding %d: message %d of %d bytes: %q", filler, padding, i, len(part), part)
				}
				rejoined.WriteString(payload)
			}
			if rejoined.String() != line {
				t.Fatalf("filler %q, padding %d: record altered", filler, padding)
			}
		}
	}
}

// A maxlen that cannot hold the prefix and one character is not honoured, but
// the record still arrives whole and no character is divided.
func TestSplitSyslogLineWithImpossibleMaxLen(t *testing.T) {
	line := "COMMAND=/bin/é#033 密"
	for maxLen := -1; maxLen < smallestMaxLen("alice"); maxLen++ {
		var rejoined strings.Builder
		for i, part := range splitSyslogLine("alice", line, maxLen) {
			prefix := "   alice : "
			if i > 0 {
				prefix += "(command continued) "
			}
			payload, ok := strings.CutPrefix(part, prefix)
			if !ok || !utf8.ValidString(part) {
				t.Fatalf("maxlen %d: message %d: %q", maxLen, i, part)
			}
			rejoined.WriteString(payload)
		}
		if rejoined.String() != line {
			t.Fatalf("maxlen %d: got %q", maxLen, rejoined.String())
		}
	}
}

// A JSON record too large for a datagram is split by the same rule.
func TestSyslogSplitsAnOversizeMultibyteRecordBetweenCharacters(t *testing.T) {
	line := (&Event{Type: Accept, Command: "/bin/env", RunEnv: []string{strings.Repeat("密é", 120_000)}}).JSONLine()

	var rejoined strings.Builder
	for i, message := range syslogMessages(t, line, false) {
		if !utf8.ValidString(message) || len(message) > DefaultSyslogMaxLen {
			t.Fatalf("message %d of %d bytes is not whole text", i, len(message))
		}
		message = strings.TrimPrefix(message, "   alice : ")
		rejoined.WriteString(strings.TrimPrefix(message, "(command continued) "))
	}
	if rejoined.String() != line {
		t.Fatalf("record altered: %d bytes, want %d", rejoined.Len(), len(line))
	}
}
