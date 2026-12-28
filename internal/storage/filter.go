// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/filter.go
package storage

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"sync"
)

// tailWindowSize is the number of trailing output bytes carried over between
// CheckOutput calls so prompts split across I/O buffer boundaries still match.
// 128 bytes fits a long multi-byte prompt plus ANSI escape sequences.
const tailWindowSize = 128

// csiPattern matches a single ANSI/CSI escape sequence. Terminals often emit
// these when redrawing a prompt line ("Password\x1b[K:" for clear-to-EOL),
// which would otherwise prevent the password regex from matching and let the
// secret through to disk in plaintext. Stripping CSI from the search window
// (not from the on-the-wire data) keeps prompt detection robust to redraw.
var csiPattern = regexp.MustCompile("\x1b\\[[0-9;?]*[a-zA-Z@]")

// PasswordFilter provides regex-based password prompt detection and input masking.
// It maintains a sliding window of recent tty output so prompts that straddle
// message boundaries still trigger filtering. All methods are safe for
// concurrent use.
//
// A PasswordFilter must NOT be reused across sessions without calling Reset() —
// a half-detected prompt from a previous session would carry isFiltering=true
// into the next session and mask its first input line. The Session type creates
// a fresh filter per session, so this is enforced by construction.
type PasswordFilter struct {
	mu          sync.Mutex
	patterns    []*regexp.Regexp
	tail        []byte // rolling tail of recent output to catch split prompts
	isFiltering bool
	// others holds what else the rolling tail may be, after a restart that
	// could not tell. A prompt seen behind any of them arms the filter.
	others [][]byte
}

// DefaultPromptPatterns is the built-in prompt set: common password /
// passphrase / PIN prompts spanning several locales and prompt styles. It is
// used whenever the operator configures no passprompt_regex of their own.
//
// The patterns are case-insensitive and match common sudo, ssh, and su prompts:
//   - "password"/"passwd" (en), "passphrase", "PIN"
//   - "passwort" (de), "contraseña" (es), "mot de passe" (fr), "senha" (pt),
//     "пароль" (ru), "密码"/"パスワード" (CJK)
//
// The trailing [\s:：]* MUST stay a zero-or-more quantifier, mirroring C's sole
// default PASSPROMPT_REGEX "[Pp]assword[: ]*" (include/sudo_iolog.h:65), which
// likewise permits zero terminator characters. Requiring a colon here would
// leave colon-less prompts ("Enter your password", "Password > ", "Password?",
// localised prompts with the keyword mid-sentence) undetected, and the secret
// would then be written verbatim into the session's ttyin stream while
// sudo_logsrvd would have masked it. This is the one place the filter could be
// less safe than C, so do not tighten it. Matching a keyword with no terminator
// can arm masking spuriously (see IOLOG-040), but that only ever masks more
// than C, never less.
var DefaultPromptPatterns = []string{
	`(?i)pass(word|phrase|wd)[\s:：]*`,
	`(?i)\bPIN\b[\s:：]*`,
	`(?i)\bpasswort\b[\s:：]*`,
	`(?i)contrase[ñn]a[\s:：]*`,
	`(?i)mot de passe[\s:：]*`,
	`(?i)\bsenha\b[\s:：]*`,
	`пароль[\s:：]*`,
	`密码[\s:：]*`,
	`パスワード[\s:：]*`,
}

// NewPasswordFilter creates a password filter seeded with DefaultPromptPatterns.
func NewPasswordFilter() *PasswordFilter {
	filter, err := NewPasswordFilterWithPatterns(nil)
	if err != nil {
		// Unreachable: DefaultPromptPatterns are compile-time constants covered
		// by TestDefaultPromptPatternsCompile.
		panic("storage: built-in password prompt patterns failed to compile: " + err.Error())
	}
	return filter
}

// NewPasswordFilterWithPatterns creates a filter using the supplied prompt
// patterns. An empty list selects DefaultPromptPatterns; a non-empty list
// REPLACES the built-ins entirely rather than adding to them, matching C, where
// the first passprompt_regex line discards the default and subsequent lines
// append (logsrvd/logsrvd_conf.c:507-519).
//
// Callers reach here only after config.ValidatePassPromptRegex has already
// rejected an uncompilable or over-long pattern at load time, so an error
// return means a caller bypassed validation.
// Conformance: docs/logsrvd-reference/ CONF-057.
func NewPasswordFilterWithPatterns(patterns []string) (*PasswordFilter, error) {
	if len(patterns) == 0 {
		patterns = DefaultPromptPatterns
	}
	filter := &PasswordFilter{}
	for _, p := range patterns {
		if err := filter.AddPattern(p); err != nil {
			return nil, fmt.Errorf("password prompt pattern %q: %w", p, err)
		}
	}
	return filter, nil
}

// AddPattern compiles and appends a prompt-detection regex.
func (f *PasswordFilter) AddPattern(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.patterns = append(f.patterns, re)
	f.mu.Unlock()
	return nil
}

// CheckOutput examines terminal output for password prompts. A rolling tail
// from prior calls is prepended so a prompt split across two I/O buffers (for
// example "Passw" arriving in one message and "ord:" in the next) still
// matches. CSI escape sequences (cursor movement, clear-to-EOL, color codes
// commonly emitted by prompt redraw) are stripped from the search window
// before regex matching. Call on TTYOUT data.
func (f *PasswordFilter) CheckOutput(data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.others) > 0 {
		f.checkEveryTail(data)
		return
	}
	var prompted bool
	f.tail, prompted = f.follow(f.tail, data)
	f.isFiltering = f.isFiltering || prompted
}

// follow returns what the rolling tail holds once data has followed tail,
// written over tail's array, and whether a password prompt showed.
func (f *PasswordFilter) follow(tail, data []byte) ([]byte, bool) {
	// Build the raw window: previous tail + current data.
	raw := data
	if len(tail) > 0 {
		raw = make([]byte, 0, len(tail)+len(data))
		raw = append(raw, tail...)
		raw = append(raw, data...)
	}

	// Match against an escape-stripped copy. Keep the raw bytes for the tail
	// so multi-byte UTF-8 prompts that straddle the boundary still match next
	// call after stripping.
	search := csiPattern.ReplaceAll(raw, nil)
	for _, pattern := range f.patterns {
		if pattern.Match(search) {
			// Clear the tail on a match so the next prompt doesn't keep firing
			// on the stale window; input will flip filtering off on newline.
			return tail[:0], true
		}
	}

	// Preserve the last tailWindowSize bytes of raw data for the next call.
	return append(tail[:0], lastWindow(raw)...), false
}

// lastWindow returns as much of the end of data as the rolling tail holds.
func lastWindow(data []byte) []byte {
	return data[max(len(data)-tailWindowSize, 0):]
}

// checkEveryTail is CheckOutput while the rolling tail may be one of several.
// The tails come to agree once a prompt has shown behind each of them or a full
// window of output has followed, and the filter is then as it ever was.
func (f *PasswordFilter) checkEveryTail(data []byte) {
	tails := append(f.others, f.tail)
	if len(data) > primeBudget/len(tails) {
		// Too much to search once for each. Arm for it without looking, and
		// keep the two tails it can leave: none, or its own end.
		f.isFiltering = true
		tails = [][]byte{nil, bytes.Clone(lastWindow(data))}
	} else {
		for i := range tails {
			var prompted bool
			tails[i], prompted = f.follow(tails[i], data)
			f.isFiltering = f.isFiltering || prompted
		}
	}
	f.hold(tails)
}

// hold sets the tails the rolling tail may be, dropping repeats. The first is
// the one kept in tail.
func (f *PasswordFilter) hold(tails [][]byte) {
	seen := make(map[string]bool, len(tails))
	tails = slices.DeleteFunc(tails, func(tail []byte) bool {
		repeat := seen[string(tail)]
		seen[string(tail)] = true
		return repeat
	})
	f.tail, f.others = tails[0], tails[1:]
}

// FilterInput masks input bytes while filtering is active. A carriage return
// or newline disables filtering and is itself passed through unmasked; any
// bytes after a newline in the same chunk are returned as-is (they belong to
// the next line, not the password). Call on TTYIN data.
func (f *PasswordFilter) FilterInput(data []byte) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.isFiltering {
		return data
	}

	masked := make([]byte, len(data))
	disabledAt := -1
	for i, b := range data {
		if disabledAt >= 0 {
			// Already past the newline boundary — pass through unchanged.
			masked[i] = b
			continue
		}
		if b == '\n' || b == '\r' {
			masked[i] = b
			disabledAt = i
			continue
		}
		masked[i] = '*'
	}
	if disabledAt >= 0 {
		f.isFiltering = false
	}
	return masked
}

// Reset clears filtering state and the sliding window.
func (f *PasswordFilter) Reset() {
	f.mu.Lock()
	f.isFiltering = false
	f.tail, f.others = f.tail[:0], nil
	f.mu.Unlock()
}

// IsFiltering reports whether the filter is currently masking input.
func (f *PasswordFilter) IsFiltering() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.isFiltering
}
