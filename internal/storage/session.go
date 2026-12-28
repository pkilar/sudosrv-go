// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/session.go

//go:build unix

package storage

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/protocol"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"uuid"

	"google.golang.org/protobuf/proto"
)

// Session handles saving I/O logs for one session to the local filesystem.
//
// Lock ordering (must be observed by any code added later):
//
//	fileMux  → passwordFilter.mu
//
// HandleClientMessage acquires fileMux and may then call into passwordFilter
// methods (CheckOutput/FilterInput) which take passwordFilter.mu internally.
// Acquiring locks in the reverse order will deadlock.
type Session struct {
	logID       string
	sessionUUID uuid.UUID
	config      *config.LocalStorageConfig
	sessionDir  string
	// root pins sessionDir; all session file I/O is resolved relative to it.
	// Closed by Close() after every file handle inside it. See openSessionRoot.
	root *os.Root
	// claim makes this the only writer of sessionDir until Close.
	claim *writerClaim
	// compress is whether the streams this session creates are compressed.
	compress    bool
	files       map[string]*os.File
	gzipWriters map[string]*gzip.Writer // Gzip writers for compressed streams
	timingFile  *os.File
	// cumulativeDelay is a SINGLE counter summed across every I/O, winsize, and
	// suspend delay — mirroring C sudo_logsrvd's one closure->elapsed_time. Every
	// commit_point is taken from this clock, the final one on Exit being exactly
	// what the client compares against its own global elapsed time before
	// leaving the CLOSING state. A per-stream value would never satisfy
	// the client's committed==elapsed equality for multi-stream sessions.
	cumulativeDelay time.Duration
	logMeta         map[string]any
	events          eventSidecar    // alerts, sub-commands and restarts
	passwordFilter  *PasswordFilter // Password filtering for security
	fileMux         sync.Mutex
	closeOnce       sync.Once
	isInitialized   bool
	// Live stats exposed to the management API. Each counter is an independent
	// atomic, so a reader may observe an incoherent triple (e.g. msgCount
	// incremented but bytesReceived not yet, or lastActivity stale by one
	// message). Eventual consistency is acceptable for an admin UI; do not
	// rely on these for correctness checks.
	msgCount      atomic.Int64
	bytesReceived atomic.Int64
	lastActivity  atomic.Pointer[time.Time]
	// failed is the first failure to store part of this session, guarded by
	// fileMux. Once set, no later message is stored or acknowledged.
	failed error
	// filesClosed records that closeFiles has run.
	filesClosed bool
	// pendingCuts are the files of a resumed session that may still hold data
	// past the resume point, timing first; see cutAtResumePoint.
	pendingCuts []resumeCut
}

// errSessionFailed refuses a message of a session that has already failed to
// store something.
var errSessionFailed = errors.New("session stopped after an earlier storage failure")

// ErrNotSealed is wrapped by the error of an ExitMessage whose session is
// stored in full, exit included, but whose timing file could not then be made
// read-only. The session cannot be restarted, although timing is still
// writable. A caller must not report the exit as lost.
var ErrNotSealed = errors.New("session stored but not sealed")

// Compile-time check that Session satisfies the sessions.MetadataProvider
// contract consumed by the management API.
var _ sessions.MetadataProvider = (*Session)(nil)

// IO event types for the timing file, matching native sudo implementation.
const (
	IO_EVENT_STDIN        = 0
	IO_EVENT_STDOUT       = 1
	IO_EVENT_STDERR       = 2
	IO_EVENT_TTYIN        = 3
	IO_EVENT_TTYOUT       = 4
	IO_EVENT_WINSIZE      = 5
	IO_EVENT_TTYOUT_1_8_7 = 6 // Legacy sudo 1.8.7 bug compatibility (not used)
	IO_EVENT_SUSPEND      = 7 // Used for both suspend and resume events
)

// Map stream names to filenames and timing file markers
var streamMap = map[string]struct {
	filename string
	marker   byte
}{
	"stdin":  {filename: "stdin", marker: IO_EVENT_STDIN},
	"stdout": {filename: "stdout", marker: IO_EVENT_STDOUT},
	"stderr": {filename: "stderr", marker: IO_EVENT_STDERR},
	"ttyin":  {filename: "ttyin", marker: IO_EVENT_TTYIN},
	"ttyout": {filename: "ttyout", marker: IO_EVENT_TTYOUT},
}

// preCreateStreams lists I/O streams that are created at session initialization.
// stdin and ttyin are created on-demand when data arrives, matching C sudo_logsrvd behavior.
var preCreateStreams = map[string]bool{
	"stdout": true, "stderr": true, "ttyout": true,
}

// validateAccept checks the accept that opens a session here.
func validateAccept(acceptMsg *pb.AcceptMessage) error {
	return protocol.ValidateClientMessage(&pb.ClientMessage{
		Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: acceptMsg},
	}, protocol.NoSession)
}

var seqMutexMap = make(map[string]*sync.Mutex)
var seqMutexMapLock sync.RWMutex

const alphanumericChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// Fixed file names inside a session directory. Every session file operation
// goes through Session.root / EventSession.root, so these are single-component
// names resolved relative to that root — never joined into a full path.
const (
	fileUUID    = "uuid"
	fileLog     = "log"
	fileLogJSON = "log.json"
	fileTiming  = "timing"
	// tmp sibling used for the atomic log.json replace.
	fileLogJSONTmp = fileLogJSON + ".tmp"
)

// sanitizePathComponent replaces forward slashes in user-controlled path values
// with underscores, preventing path traversal via escape-sequence expansion
// while matching C sudo_logsrvd's strlcpy_no_slash() (lib/iolog/iolog_path.c),
// which maps '/' to '_'. This both blocks traversal and produces the same
// on-disk component a C server would (e.g. a submituser "a/b" -> "a_b").
//
// Every other byte is kept, valid UTF-8 or not, as C keeps it: a file name is
// bytes, distinct values stay distinct, and sudoreplay lists and replays them.
// NUL is the exception, since no file name can hold it. C's strings end there,
// so it cannot arise; here it becomes '_' rather than refusing the session.
func sanitizePathComponent(s string) string {
	return pathByteReplacer.Replace(s)
}

var pathByteReplacer = strings.NewReplacer("/", "_", "\x00", "_")

// sanitizeLogSummaryField makes a client-supplied value safe for the plaintext
// `log` summary file, whose first line is colon-delimited and whose records are
// newline-delimited. Control characters (including CR/LF) are replaced with '?'
// so a hostile client cannot split a record or forge additional ones, and ':'
// is replaced with '_' in colon-delimited fields so field boundaries cannot be
// shifted. A byte that is not part of valid UTF-8 is written in octal, #ooo, as
// the event log writes it. log.json is unaffected by all of this: it is built
// from the original value.
func sanitizeLogSummaryField(s string, colonDelimited bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "#%03o", s[i])
		case colonDelimited && r == ':':
			b.WriteByte('_')
		case r < 0x20 || r == 0x7f:
			b.WriteByte('?')
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// logSummaryCommand builds the third line of the plaintext `log` file: the
// command followed by its arguments.
//
// C writes evlog->command and then every element of runargv EXCEPT the first,
// separated by single spaces (lib/iolog/iolog_loginfo.c:128-135). Skipping
// runargv[0] is not an oversight there: argv[0] is the invoked name, which the
// command path already accounts for, so including it would print the program
// twice.
//
// This used to write the bare command. The result was a `log` file whose third
// line said "/bin/sh" for a session that ran "/bin/sh -c ...", so anything
// reading the legacy file -- rather than log.json, which carries runargv as an
// array and was always correct -- saw a command that could not be told apart
// from an interactive shell. Verified against the real sudo_logsrvd fed the
// identical session; see TestLogSummaryIncludesCommandArguments.
func (s *Session) logSummaryCommand(command string) string {
	var b strings.Builder
	b.WriteString(sanitizeLogSummaryField(command, false))
	if argv, ok := s.logMeta["runargv"].([]string); ok {
		for _, arg := range argv[min(1, len(argv)):] {
			b.WriteByte(' ')
			b.WriteString(sanitizeLogSummaryField(arg, false))
		}
	}
	return b.String()
}

// expandIologTemplate substitutes the sudoers-style "%{name}" escapes in a
// single left-to-right pass over the template, reproducing the scan loop of C's
// expand_iolog_path (lib/iolog/iolog_path.c:88-126). A single pass is the whole
// point: nothing it writes is ever re-read, so a substituted value cannot be
// mistaken for a template construct.
//
// Four cases, and the order they are tested in is what makes the semantics
// match C:
//
//  1. "%{name}" with a known name expands to its value, with every "%" in that
//     value DOUBLED so the strftimeExpand pass that follows reads it as a
//     literal. Without the doubling a client-supplied submituser of "%H" would
//     become the hour (upstream dd3e52b14, escape_percent()).
//  2. "%%" is copied through as "%%", not collapsed here. The single collapse
//     happens in strftimeExpand, exactly as C defers it to strftime (or to its
//     own collapse loop when no strftime pass is needed). Consuming BOTH bytes
//     here is also what keeps "%%{user}" from being read as "%" followed by
//     "%{user}": it yields a literal "%{user}", as C does.
//  3. An unknown "%{name}", or a "%{" with no closing brace, leaves the "%"
//     literal and lets the braces be copied as ordinary characters -- C's
//     fall-through when no escape matches.
//  4. Any other "%X" is left alone for strftimeExpand to interpret.
//
// Values are looked up by the bare name, so there is no longest-match ordering
// hazard between overlapping escapes such as %{command} and %{command_path}.
func expandIologTemplate(template string, values map[string]string) string {
	if !strings.ContainsRune(template, '%') {
		return template
	}
	var b strings.Builder
	b.Grow(len(template))
	for i := 0; i < len(template); {
		if template[i] != '%' || i+1 >= len(template) {
			b.WriteByte(template[i])
			i++
			continue
		}
		switch template[i+1] {
		case '%':
			b.WriteString("%%")
			i += 2
		case '{':
			end := strings.IndexByte(template[i+2:], '}')
			if end < 0 {
				b.WriteByte('%') // unterminated: the '%' is literal
				i++
				continue
			}
			value, known := values[template[i+2:i+2+end]]
			if !known {
				b.WriteByte('%') // unknown escape: the '%' is literal
				i++
				continue
			}
			b.WriteString(strings.ReplaceAll(value, "%", "%%"))
			i += end + 3 // past "%{", the name, and "}"
		default:
			b.WriteByte('%') // a bare strftime code; leave it for strftimeExpand
			i++
		}
	}
	return b.String()
}

// strftimeExpand expands C strftime-style "%X" date/time escapes against t,
// matching the strftime pass C sudo applies to an iolog path after %{...}
// expansion (lib/iolog/iolog_path.c). "%%" collapses to a literal "%". Only the
// common atomic codes are supported; codes that would introduce a path
// separator or control character (e.g. %D, %F, %T, %n, %t) and any unrecognized
// code are copied through verbatim, so an unknown escape can never inject a "/"
// into a path component.
func strftimeExpand(s string, t time.Time) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case '%':
			b.WriteByte('%')
		case 'Y':
			b.WriteString(t.Format("2006"))
		case 'y':
			b.WriteString(t.Format("06"))
		case 'C':
			fmt.Fprintf(&b, "%02d", t.Year()/100)
		case 'm':
			b.WriteString(t.Format("01"))
		case 'd':
			b.WriteString(t.Format("02"))
		case 'e':
			fmt.Fprintf(&b, "%2d", t.Day())
		case 'H':
			b.WriteString(t.Format("15"))
		case 'I':
			b.WriteString(t.Format("03"))
		case 'M':
			b.WriteString(t.Format("04"))
		case 'S':
			b.WriteString(t.Format("05"))
		case 'p':
			b.WriteString(t.Format("PM"))
		case 'A':
			b.WriteString(t.Format("Monday"))
		case 'a':
			b.WriteString(t.Format("Mon"))
		case 'B':
			b.WriteString(t.Format("January"))
		case 'b', 'h':
			b.WriteString(t.Format("Jan"))
		case 'j':
			fmt.Fprintf(&b, "%03d", t.YearDay())
		case 'u': // ISO weekday, 1=Mon .. 7=Sun
			if wd := int(t.Weekday()); wd == 0 {
				b.WriteByte('7')
			} else {
				b.WriteString(strconv.Itoa(wd))
			}
		case 'w': // weekday, 0=Sun .. 6=Sat
			b.WriteString(strconv.Itoa(int(t.Weekday())))
		default:
			// Unknown / unsupported code: copy verbatim (never expands to a
			// path separator), matching glibc's pass-through for unknown codes.
			b.WriteByte('%')
			b.WriteByte(c)
		}
	}
	return b.String()
}

// writeSessionFileAt is a replacement for os.WriteFile used for files that a
// session creates at startup. It truncates a pre-existing file rather than
// refusing it, matching C sudo_logsrvd, which opens `uuid` with
// O_CREAT|O_TRUNC|O_WRONLY (logsrvd/iolog_writer.c:717) and `log`/`log.json`
// the same way (lib/iolog/iolog_loginfo.c:106,183). Do NOT reintroduce O_EXCL:
// a re-used session directory (iolog_file without a uniquifier, a lost or
// restored seq file, or seq wrapping at maxseq) would then fail with EEXIST,
// which reaches the client as "Internal Server Error" and — because sudoers
// defaults ignore_iolog_errors to false — makes sudo kill the user's running
// privileged command. Conformance: docs/logsrvd-reference/ IOLOG-049.
//
// Symlink safety does not depend on O_EXCL: see openFileAt.
func writeSessionFileAt(root *os.Root, name string, data []byte, perm os.FileMode, durable bool) (err error) {
	f, err := openSessionFileAt(root, name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if durable {
		return syncHandle(f)
	}
	return nil
}

// openSessionFileAt opens a session file through root, restoring the owner
// write bit and retrying once if the open is refused with EACCES. A file that
// had no write bit is given the configured mode, refused or not.
//
// This is the Go equivalent of C's iolog_openat (lib/iolog/iolog_openat.c:58-67),
// through which sudo_logsrvd routes every session file — uuid
// (logsrvd/iolog_writer.c:717), log and log.json (lib/iolog/iolog_loginfo.c:
// 106,183), and timing plus every stream via iolog_open
// (lib/iolog/iolog_open.c:83). On EACCES it stats the file and, if the write
// bits implied by iolog_filemode are missing, fchmodat()s them back and repeats
// the open.
//
// Without this, dropping O_EXCL (IOLOG-049) only half-fixes directory re-use.
// finalize() takes the write bits off `timing` to mark the session complete, as C
// does (logsrvd/logsrvd_local.c:427-431), so every NORMALLY COMPLETED session
// leaves a read-only timing file behind. A later session landing on that
// directory then gets EACCES from the O_TRUNC open instead of the old EEXIST —
// the same fatal accept, the same "Internal Server Error" to the client, and
// (ignore_iolog_errors defaulting to false) the same SIGKILL of the user's
// already-running privileged command. Re-use after a *completed* session is the
// common case; the aborted-session case that leaves timing writable is the rare
// one.
//
// A privileged process is not refused, so the successful open looks for the
// missing bit too: otherwise a daemon run as root would leave a re-used file
// with whatever mode the earlier session gave it, wider than iolog_mode or not.
//
// Only the owner write bit is restored, and only on a regular file that already
// exists: openFileAt and chmodFileAt refuse anything else. C's second fallback —
// retrying as iolog_uid/iolog_gid for NFS — has no analogue here and is
// deliberately not emulated.
func openSessionFileAt(root *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := openFileAt(root, name, flag, perm)
	if err == nil {
		info, statErr := f.Stat()
		if statErr != nil {
			return nil, errors.Join(fmt.Errorf("failed to stat %s: %w", name, statErr), f.Close())
		}
		if info.Mode().Perm()&0200 != 0 {
			return f, nil
		}
		return setSessionFileMode(f, name, perm)
	}
	if !errors.Is(err, fs.ErrPermission) {
		return nil, err
	}

	info, statErr := statFileAt(root, name)
	if statErr != nil || info.Mode().Perm()&0200 != 0 {
		// Not the missing-write-bit case: report the original open error.
		return nil, err
	}
	if chmodErr := chmodFileAt(root, name, info.Mode().Perm()|0200); chmodErr != nil {
		return nil, errors.Join(err, chmodErr)
	}
	slog.Debug("Restored write bit on a read-only session file from a previous session",
		"file", name, "previous_mode", info.Mode().Perm())

	f, retryErr := openFileAt(root, name, flag, perm)
	if retryErr != nil {
		return nil, retryErr
	}
	// Put the intended mode back; the restore above was only to get the fd.
	return setSessionFileMode(f, name, perm)
}

// setSessionFileMode gives the open session file f the mode perm, and closes it
// if that fails.
func setSessionFileMode(f *os.File, name string, perm os.FileMode) (*os.File, error) {
	if err := f.Chmod(perm); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to reset the mode of %s: %w", name, err), f.Close())
	}
	return f, nil
}

// containsDotDot checks whether a path contains a ".." component,
// matching C sudo_logsrvd's contains_dot_dot() check.
func containsDotDot(path string) bool {
	for seg := range strings.SplitSeq(filepath.ToSlash(path), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// pathWithinBase returns true when target stays lexically within base.
// Both values are cleaned before checking.
func pathWithinBase(base, target string) (bool, error) {
	relPath, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
	if err != nil {
		return false, err
	}

	return relPath != ".." && !strings.HasPrefix(relPath, ".."+string(filepath.Separator)), nil
}

// deriveLogIDRelativePath returns the path component that should be embedded in
// log_id. It only strips logDirectory when sessionDir is a true descendant.
func deriveLogIDRelativePath(logDirectory, sessionDir string) string {
	cleanLogDirectory := filepath.Clean(logDirectory)
	cleanSessionDir := filepath.Clean(sessionDir)

	relPath, err := filepath.Rel(cleanLogDirectory, cleanSessionDir)
	if err != nil {
		return cleanSessionDir
	}
	if relPath == "." {
		return ""
	}
	if relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator)) {
		return cleanSessionDir
	}

	return relPath
}

// generateLogID creates a log ID matching the C sudo_logsrvd format:
// base64(16-byte UUID + relative_path).
func generateLogID(sessionUUID uuid.UUID, relativePath string) string {
	idBytes := make([]byte, 0, 16+len(relativePath))
	idBytes = append(idBytes, sessionUUID[:]...)
	idBytes = append(idBytes, []byte(relativePath)...)
	return base64.StdEncoding.EncodeToString(idBytes)
}

// NewSession creates a new local storage session handler.
func NewSession(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.LocalStorageConfig, opts ...Option) (_ *Session, retErr error) {
	// Nothing is created for a message that may not be stored.
	if err := validateAccept(acceptMsg); err != nil {
		return nil, err
	}
	// The directory is created before log_id is derived: an mkdtemp template
	// (and the legacy-layout fallback of createUUIDSessionDir) makes the
	// created path differ from the one buildSessionPath produced, and log_id
	// must name the directory that really exists. C does the same, setting
	// evlog->iolog_path from the buffer iolog_mkpath rewrote
	// (logsrvd/iolog_writer.c:622-630).
	sessionDir, err := makeSessionDir(sessionUUID, cfg, acceptMsg)
	if err != nil {
		return nil, fmt.Errorf("failed to create session directory: %w", err)
	}

	// Compute relative path for log_id generation (matches C sudo_logsrvd behavior).
	relativePath := deriveLogIDRelativePath(cfg.LogDirectory, sessionDir)
	logID := generateLogID(sessionUUID, relativePath)

	slog.Debug("Resolved session log path", "log_id", logID, "path", sessionDir)
	base, err := sessionBase(cfg, sessionDir)
	if err != nil {
		return nil, err
	}
	root, err := openSessionRoot(base, sessionDir)
	if err != nil {
		return nil, err
	}
	// Claimed before anything is written: a templated path can name the
	// directory of a session another connection is still recording.
	claim, err := claimNewSession(root, os.FileMode(cfg.EffectiveFileMode()), true)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("session directory %s: %w", sessionDir, err), root.Close())
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, claim.release(), root.Close())
		}
	}()

	session := &Session{
		logID:       logID,
		sessionUUID: sessionUUID,
		config:      cfg,
		sessionDir:  sessionDir,
		root:        root,
		claim:       claim,
		compress:    cfg.Compress,
		files:       make(map[string]*os.File),
		gzipWriters: make(map[string]*gzip.Writer),
		logMeta:     make(map[string]any),
		events:      eventSidecar{root: root, perm: os.FileMode(cfg.EffectiveFileMode())},
	}
	applyOptions(opts).stamp(session.logMeta)

	// Initialize password filter if enabled
	if cfg.PasswordFilter {
		filter, err := NewPasswordFilterWithPatterns(cfg.PassPromptRegex)
		if err != nil {
			return nil, fmt.Errorf("failed to build password filter: %w", err)
		}
		session.passwordFilter = filter
		slog.Debug("Password filtering enabled for session", "log_id", logID)
	}

	return session, nil
}

// EventSession persists accepted commands that do not have I/O buffers. These
// commands still need an audit record and final exit status, but they should not
// create sudoreplay stream/timing files.
type EventSession struct {
	logID      string
	config     *config.LocalStorageConfig
	sessionDir string
	// root pins sessionDir; see Session.root and openSessionRoot.
	root *os.Root
	// claim makes this the only writer of sessionDir until Close.
	claim     *writerClaim
	logMeta   map[string]any
	events    eventSidecar
	closeOnce sync.Once
	// Live stats exposed to the management API. Same eventual-consistency
	// contract as Session: each counter is an independent atomic and an API
	// reader may observe an incoherent triple. Do not use for correctness.
	msgCount      atomic.Int64
	bytesReceived atomic.Int64
	lastActivity  atomic.Pointer[time.Time]
	// failed is the first failure to store part of this session; see
	// Session.failed.
	failed atomic.Pointer[error]
}

// Compile-time check that EventSession satisfies sessions.MetadataProvider.
var _ sessions.MetadataProvider = (*EventSession)(nil)

// NewEventSession creates a local metadata-only session for an accepted command
// where ExpectIobufs is false.
func NewEventSession(sessionUUID uuid.UUID, acceptMsg *pb.AcceptMessage, cfg *config.LocalStorageConfig, opts ...Option) (_ *EventSession, retErr error) {
	if err := validateAccept(acceptMsg); err != nil {
		return nil, err
	}
	// Create the directory before deriving log_id; see NewSession for why the
	// order matters when iolog_file is an mkdtemp template.
	sessionDir, err := makeSessionDir(sessionUUID, cfg, acceptMsg)
	if err != nil {
		return nil, fmt.Errorf("failed to create event session directory: %w", err)
	}
	relativePath := deriveLogIDRelativePath(cfg.LogDirectory, sessionDir)
	logID := generateLogID(sessionUUID, relativePath)

	base, err := sessionBase(cfg, sessionDir)
	if err != nil {
		return nil, err
	}
	root, err := openSessionRoot(base, sessionDir)
	if err != nil {
		return nil, err
	}
	// The caller only gets a session it can Close() on the success path, so any
	// failure below has to release what was acquired here.
	var claim *writerClaim
	defer func() {
		if retErr != nil {
			if claim != nil {
				retErr = errors.Join(retErr, claim.release())
			}
			retErr = errors.Join(retErr, root.Close())
		}
	}()
	claim, err = claimNewSession(root, os.FileMode(cfg.EffectiveFileMode()), false)
	if err != nil {
		return nil, fmt.Errorf("event session directory %s: %w", sessionDir, err)
	}

	event := &EventSession{
		logID:      logID,
		config:     cfg,
		sessionDir: sessionDir,
		root:       root,
		claim:      claim,
		logMeta:    make(map[string]any),
		events:     eventSidecar{root: root, perm: os.FileMode(cfg.EffectiveFileMode())},
	}
	maps.Copy(event.logMeta, protocol.InfoMsgsToMap(acceptMsg.GetInfoMsgs()))
	event.logMeta["event_type"] = "accept"
	applyOptions(opts).stamp(event.logMeta)
	event.logMeta["server_log_id"] = logID
	event.logMeta["expect_iobufs"] = false
	submitTime := time.Unix(acceptMsg.SubmitTime.TvSec, int64(acceptMsg.SubmitTime.TvNsec))
	event.logMeta["submit_time"] = submitTime.UTC().Format(time.RFC3339Nano)

	if err := removeStaleEvents(root); err != nil {
		return nil, err
	}
	if err := writeSessionFileAt(root, fileUUID, []byte(sessionUUID.String()+"\n"), os.FileMode(cfg.EffectiveFileMode()), cfg.FsyncOnCommit); err != nil {
		return nil, fmt.Errorf("failed to write event uuid file: %w", err)
	}
	if err := event.updateLogJSON(); err != nil {
		return nil, fmt.Errorf("failed to write event log.json: %w", err)
	}

	slog.Info("Started local event-only session", "log_id", logID, "path", sessionDir)
	return event, nil
}

// LogID returns the base64-encoded sudo log_id assigned when the event session
// was created. It is stable for the lifetime of the session.
func (s *EventSession) LogID() string { return s.logID }

// LiveStats returns a snapshot of mutable counters for the management API.
func (s *EventSession) LiveStats() sessions.LiveStats {
	stats := sessions.LiveStats{
		MessagesReceived: s.msgCount.Load(),
		BytesReceived:    s.bytesReceived.Load(),
		SessionDir:       s.sessionDir,
	}
	if t := s.lastActivity.Load(); t != nil {
		stats.LastActivity = *t
	}
	return stats
}

func (s *EventSession) HandleClientMessage(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
	s.msgCount.Add(1)
	s.bytesReceived.Add(int64(proto.Size(msg)))
	now := time.Now()
	s.lastActivity.Store(&now)
	if first := s.failed.Load(); first != nil {
		return nil, fmt.Errorf("%w: %w", errSessionFailed, *first)
	}
	if err := protocol.ValidateClientMessage(msg, protocol.EventSession); err != nil {
		return nil, err
	}
	err := s.store(msg)
	if err != nil {
		s.failed.CompareAndSwap(nil, &err)
	}
	return nil, err
}

// store records one validated message. An event-only session never replies.
func (s *EventSession) store(msg *pb.ClientMessage) error {
	switch event := msg.Type.(type) {
	case *pb.ClientMessage_ExitMsg:
		return s.finalize(event.ExitMsg)
	case *pb.ClientMessage_AlertMsg:
		return s.events.append(eventAlert, alertRecord(event.AlertMsg))
	case *pb.ClientMessage_AcceptMsg:
		return s.events.append(eventSubCommandAccept, subCommandAcceptRecord(event.AcceptMsg))
	case *pb.ClientMessage_RejectMsg:
		return s.events.append(eventSubCommandReject, subCommandRejectRecord(event.RejectMsg))
	default:
		return fmt.Errorf("event-only session received unexpected message type %T", event)
	}
}

func (s *EventSession) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		closeErr = errors.Join(s.events.close(), s.claim.release(), s.root.Close())
		slog.Info("Closed local event-only session", "log_id", s.logID)
	})
	return closeErr
}

func (s *EventSession) finalize(exitMsg *pb.ExitMessage) error {
	s.logMeta["exit_value"] = exitMsg.GetExitValue()
	if runTime := exitMsg.GetRunTime(); runTime != nil {
		s.logMeta["run_time"] = struct {
			Seconds     int64 `json:"seconds"`
			Nanoseconds int32 `json:"nanoseconds"`
		}{
			Seconds:     runTime.GetTvSec(),
			Nanoseconds: runTime.GetTvNsec(),
		}
	}
	if exitMsg.GetSignal() != "" {
		s.logMeta["signal"] = exitMsg.GetSignal()
	}
	if exitMsg.GetDumpedCore() {
		s.logMeta["dumped_core"] = true
	}
	if err := s.updateLogJSON(); err != nil {
		return fmt.Errorf("failed to record the exit in event log.json: %w", err)
	}
	return nil
}

func (s *EventSession) updateLogJSON() (err error) {
	data, err := EncodeLogJSON(s.logMeta)
	if err != nil {
		return fmt.Errorf("failed to encode JSON for event log.json: %w", err)
	}

	f, err := openFileAt(s.root, fileLogJSONTmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(s.config.EffectiveFileMode()))
	if err != nil {
		return fmt.Errorf("failed to open event log.json tempfile: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeTempfile(s.root))
		}
	}()

	if _, err = f.Write(data); err != nil {
		return errors.Join(fmt.Errorf("failed to write event log.json tempfile: %w", err), f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("failed to fsync event log.json tempfile: %w", err), f.Close())
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("failed to close event log.json tempfile: %w", err)
	}
	if err = s.root.Rename(fileLogJSONTmp, fileLogJSON); err != nil {
		return fmt.Errorf("failed to rename event log.json tempfile into place: %w", err)
	}
	if s.config.FsyncOnCommit {
		if err = syncRootDir(s.root); err != nil {
			return fmt.Errorf("failed to sync the event session directory: %w", err)
		}
	}
	return nil
}

// removeTempfile cleans up after a log.json replace that did not happen.
func removeTempfile(root *os.Root) error {
	if err := root.Remove(fileLogJSONTmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to remove %s: %w", fileLogJSONTmp, err)
	}
	return nil
}

// randomAlphanumericString generates a cryptographically secure random alphanumeric string of length n.
func randomAlphanumericString(n int) (string, error) {
	b := make([]byte, n)
	for i := range b {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphanumericChars))))
		if err != nil {
			return "", err
		}
		b[i] = alphanumericChars[num.Int64()]
	}
	return string(b), nil
}

// mkdtempSuffixLen is the number of trailing 'X' characters that mark an
// expanded iolog path as an mkdtemp(3) template rather than a literal name.
const mkdtempSuffixLen = 6

// mkdtempAttempts bounds the retries on a name collision, standing in for the
// TMP_MAX loop inside libc's mkdtemp().
const mkdtempAttempts = 64

// isMkdtempPath reports whether createSessionDir replaces the end of path.
func isMkdtempPath(path string) bool {
	return strings.HasSuffix(filepath.Base(path), strings.Repeat("X", mkdtempSuffixLen))
}

// createSessionDir creates the session directory and returns the path actually
// created, which is not necessarily the path passed in.
//
// If the last path component ends in six 'X' characters it is an mkdtemp(3)
// template, and the X's are replaced with random characters to make the
// directory unique. C sudo_logsrvd applies exactly this rule: every expanded
// iolog path goes through iolog_mkpath (logsrvd/iolog_writer.c:622), which
// dispatches to iolog_mkdtemp() instead of iolog_mkdirs() when the path ends in
// at least six X's (lib/iolog/iolog_mkpath.c:41-50). sudoers(5) documents the
// template as the way to make iolog_file unique without a shared seq file, so
// operators do configure it.
//
// Without this, the template is taken literally: every session on the server
// shares one directory named "XXXXXX" and each new session truncates the
// previous session's uuid, log, log.json, timing and I/O streams — silent loss
// of the audit trail. Do not replace this with a bare os.MkdirAll.
//
// Only the trailing six X's are substituted, matching mkdtemp(3): a template of
// "run-XXXXXXXX" keeps "run-XX" literally and randomizes the last six.
func createSessionDir(base, path string, perm os.FileMode) (string, error) {
	leaf := filepath.Base(path)
	if !isMkdtempPath(path) {
		if err := mkdirAllUnder(base, path, perm); err != nil {
			return "", err
		}
		return path, nil
	}

	// Intermediate directories are created first, as C's iolog_mkdtemp does via
	// sudo_open_parent_dir (lib/iolog/iolog_mkdtemp.c).
	parent := filepath.Dir(path)
	if err := mkdirAllUnder(base, parent, perm); err != nil {
		return "", err
	}
	prefix := leaf[:len(leaf)-mkdtempSuffixLen]
	for range mkdtempAttempts {
		suffix, err := randomAlphanumericString(mkdtempSuffixLen)
		if err != nil {
			return "", fmt.Errorf("failed to generate unique directory suffix: %w", err)
		}
		candidate := filepath.Join(parent, prefix+suffix)
		// Mkdir is exclusive, so a losing racer simply retries with a new name.
		err = mkdirUnder(base, candidate, perm)
		if err == nil {
			return candidate, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("failed to create unique directory for template %s after %d attempts", path, mkdtempAttempts)
}

// UUIDHierarchyPath is the default session directory for a UUID, used when no
// iolog_dir/iolog_file template is configured: an aa/bb/cc fan-out over the
// first three bytes, which keeps any single directory from accumulating every
// session on the host, and a leaf named after the whole UUID. The fan-out
// levels alone are only 24 bits and are shared by unrelated sessions; the leaf
// is what makes the directory belong to one session.
//
// Exported because internal/connection needs the same layout for reject records
// and previously open-coded it. Two copies of a directory layout is the kind of
// duplication that stays correct right up until one of them is changed, at which
// point reject records quietly stop landing beside the sessions they relate to.
// The first six hex digits are the first 24 BITS of the UUID, so this only
// spreads sessions if those bits are random. That is why every session UUID is
// minted with uuid.NewV4 rather than uuid.New: the standard library documents
// New as "at this time" equivalent to NewV4, and a future release is free to
// make it version 7 instead. A v7 UUID opens with the top bits of a
// millisecond timestamp, which change roughly every 4.7 hours -- every session
// recorded in that window would land in ONE directory, which is the exact
// pileup this hierarchy exists to avoid. Guarded by
// TestUUIDHierarchySpreadsSessions.
func UUIDHierarchyPath(logDirectory string, sessionUUID uuid.UUID) string {
	sessID := sessionUUID.String()
	return filepath.Join(logDirectory, sessID[:2], sessID[2:4], sessID[4:6], sessID)
}

// usesUUIDHierarchy reports whether sessions are filed by UUIDHierarchyPath
// rather than by the iolog_dir/iolog_file templates.
func usesUUIDHierarchy(cfg *config.LocalStorageConfig) bool {
	return cfg.IologDir == "" || cfg.IologFile == ""
}

// makeSessionDir creates the directory of a NEW session and returns the path
// that was actually created, which is what log_id must name.
//
// A UUID-layout leaf, and the leaf of a template that asks for a directory per
// session (config.UniqueSessionDirs), is created exclusively: finding it there
// means another session has it. A UUID is then refused; a template takes its
// next %{seq} or a new %{rand}. Any other templated path may name a directory
// that already exists, and is re-used as C does (IOLOG-049).
func makeSessionDir(sessionUUID uuid.UUID, cfg *config.LocalStorageConfig, acceptMsg *pb.AcceptMessage) (string, error) {
	// Found before anything is created: what is made now has to be synced into
	// the directory that was there.
	var logTop string
	if cfg.FsyncOnCommit {
		var err error
		if logTop, err = existingDir(cfg.LogDirectory); err != nil {
			return "", err
		}
	}
	path, top, err := createNewSessionDir(sessionUUID, cfg, acceptMsg)
	if err != nil || !cfg.FsyncOnCommit {
		return path, err
	}
	if top == "" {
		top = logTop
	}
	if err := syncDirsUpTo(top, path); err != nil {
		return "", err
	}
	return path, nil
}

// createNewSessionDir does the work of makeSessionDir. For a directory outside
// log_directory it also returns, with fsync_on_commit, the closest directory
// that was there beforehand.
func createNewSessionDir(sessionUUID uuid.UUID, cfg *config.LocalStorageConfig, acceptMsg *pb.AcceptMessage) (created, top string, _ error) {
	perm := os.FileMode(cfg.EffectiveDirMode())
	for range newSessionDirAttempts {
		path, err := buildSessionPath(sessionUUID, cfg, acceptMsg)
		if err != nil {
			return "", "", fmt.Errorf("failed to build session path: %w", err)
		}
		base, err := sessionBase(cfg, path)
		if err != nil {
			return "", "", err
		}
		if cfg.FsyncOnCommit && base != cfg.LogDirectory {
			if top, err = existingDir(base); err != nil {
				return "", "", err
			}
		}
		switch {
		case usesUUIDHierarchy(cfg):
			created, err = createUUIDSessionDir(base, path, perm)
			return created, top, err
		case !cfg.UniqueSessionDirs() || isMkdtempPath(path):
			created, err = createSessionDir(base, path, perm)
			return created, top, err
		}
		if err := mkdirAllUnder(base, filepath.Dir(path), perm); err != nil {
			return "", "", err
		}
		err = mkdirUnder(base, path, perm)
		if err == nil {
			return path, top, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", "", err
		}
		slog.Warn("Session directory is taken, drawing another", "path", eventlog.EscapeInvalidUTF8(path))
	}
	return "", "", fmt.Errorf("no unused session directory after %d attempts; check the seq file in %s",
		newSessionDirAttempts, cfg.LogDirectory)
}

// newSessionDirAttempts bounds the search for an unused templated directory.
// Each attempt at a %{seq} template advances the counter, so a counter that has
// fallen behind the sessions on disk catches up over a few refused sessions.
const newSessionDirAttempts = 1000

// createUUIDSessionDir exclusively creates the leaf of the UUID layout.
//
// The layout used to end at aa/bb/cc, so an upgraded log directory holds
// sessions AT that level. A new session is not nested inside one of those:
// `sudoreplay -l` does not descend into a directory that has a `log` file, and
// expiring the old session by removing its directory would take the new one
// with it. Such a session goes one level up, to aa/bb/<uuid>.
func createUUIDSessionDir(base, path string, perm os.FileMode) (string, error) {
	parent := filepath.Dir(path)
	occupied, err := holdsSessionRecord(parent)
	if err != nil {
		return "", err
	}
	if occupied {
		parent = filepath.Dir(parent)
		path = filepath.Join(parent, filepath.Base(path))
	}
	if err := mkdirAllUnder(base, parent, perm); err != nil {
		return "", err
	}
	if err := mkdirUnder(base, path, perm); err != nil {
		return "", fmt.Errorf("session directory must be new: %w", err)
	}
	return path, nil
}

// holdsSessionRecord reports whether dir is itself a session or event record
// directory.
func holdsSessionRecord(dir string) (bool, error) {
	for _, name := range []string{fileUUID, fileLog, fileLogJSON} {
		_, err := os.Lstat(filepath.Join(dir, name))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("failed to inspect %s: %w", dir, err)
		}
	}
	return false, nil
}

// buildSessionPath constructs the full path to the log directory based on config settings.
func buildSessionPath(sessionUUID uuid.UUID, cfg *config.LocalStorageConfig, acceptMsg *pb.AcceptMessage) (string, error) {
	// If iolog_dir is not configured, use a simple default behavior.
	if usesUUIDHierarchy(cfg) {
		return UUIDHierarchyPath(cfg.LogDirectory, sessionUUID), nil
	}

	// Create a map of info messages for easy lookup.
	infoMap := make(map[string]string)
	for _, info := range protocol.RecordedInfo(acceptMsg.InfoMsgs) {
		key := info.GetKey()
		switch v := info.Value.(type) {
		case *pb.InfoMessage_Strval:
			infoMap[key] = v.Strval
		case *pb.InfoMessage_Numval:
			infoMap[key] = strconv.FormatInt(v.Numval, 10)
		}
	}

	// Get values for dynamic escapes
	// A number is drawn only for a template that names one, so that a damaged
	// seq file stops no other.
	var seq string
	if config.UsesIologEscape(cfg.IologDir, "seq") || config.UsesIologEscape(cfg.IologFile, "seq") {
		var err error
		if seq, err = getNextSeq(cfg.LogDirectory, cfg); err != nil {
			return "", err
		}
	}
	randStr, err := randomAlphanumericString(6)
	if err != nil {
		return "", fmt.Errorf("failed to generate random string: %w", err)
	}
	now := time.Now()
	epochStr := strconv.FormatInt(now.Unix(), 10)

	// Values for the sudoers-style %{...} escapes.
	// User-controlled values are sanitized ("/" -> "_") to prevent traversal,
	// matching C sudo_logsrvd's strlcpy_no_slash() behavior.
	runuser := sanitizePathComponent(infoMap["runuser"])
	rungroup := sanitizePathComponent(infoMap["rungroup"])
	escapes := map[string]string{
		// User/Group escapes (sanitized — user-controlled)
		"user":  sanitizePathComponent(infoMap["submituser"]),
		"uid":   sanitizePathComponent(infoMap["submituid"]),
		"group": sanitizePathComponent(infoMap["submitgroup"]),
		"gid":   sanitizePathComponent(infoMap["submitgid"]),

		"runuser":  runuser,
		"runuid":   sanitizePathComponent(infoMap["runuid"]),
		"rungroup": rungroup,
		"rungid":   sanitizePathComponent(infoMap["rungid"]),
		// Canonical sudo names for the run-as identity (lib/iolog/iolog_path.c:
		// fill_runas_user / fill_runas_group). Aliased to the same values so a
		// template copied from a C sudoers config expands identically.
		"runas_user":  runuser,
		"runas_group": rungroup,

		// Host/Command escapes (sanitized — user-controlled)
		"hostname":     sanitizePathComponent(infoMap["submithost"]),
		"command_path": sanitizePathComponent(infoMap["command"]),
		"command":      sanitizePathComponent(filepath.Base(infoMap["command"])),

		// Sequence and Random escapes (server-generated, safe)
		"seq":  seq,
		"rand": randStr,

		// Time/Date escapes (server-generated, safe) — Go brace-style extensions
		"year":   fmt.Sprintf("%04d", now.Year()),
		"month":  fmt.Sprintf("%02d", now.Month()),
		"day":    fmt.Sprintf("%02d", now.Day()),
		"hour":   fmt.Sprintf("%02d", now.Hour()),
		"minute": fmt.Sprintf("%02d", now.Minute()),
		"second": fmt.Sprintf("%02d", now.Second()),
		"epoch":  epochStr,

		// Path escapes
		"LIVEDIR": cfg.LogDirectory,
	}

	iologDir := expandIologTemplate(cfg.IologDir, escapes)
	iologFile := expandIologTemplate(cfg.IologFile, escapes)

	// After %{...} expansion, apply C-style strftime over the path for bare
	// "%X" date/time codes and to collapse "%%" -> "%". C sudo runs strftime on
	// the whole iolog path (lib/iolog/iolog_path.c), so a template using the
	// standard sudo date escapes (e.g. "%Y-%m-%d") expands the same way here.
	iologDir = strftimeExpand(iologDir, now)
	iologFile = strftimeExpand(iologFile, now)

	// Reject paths containing ".." to prevent directory traversal.
	// This check must run before filepath.Join, which cleans the path and
	// could otherwise hide the original ".." components.
	// Matches C sudo_logsrvd's contains_dot_dot() behavior on expanded values.
	if containsDotDot(iologDir) || containsDotDot(iologFile) {
		return "", fmt.Errorf("path traversal detected in constructed path components: dir=%q file=%q", iologDir, iologFile)
	}

	fullPath := filepath.Join(iologDir, iologFile)

	return fullPath, nil
}

// getMutexForDir returns a mutex for the given directory, creating one if needed
func getMutexForDir(dir string) *sync.Mutex {
	seqMutexMapLock.RLock()
	if mutex, exists := seqMutexMap[dir]; exists {
		seqMutexMapLock.RUnlock()
		return mutex
	}
	seqMutexMapLock.RUnlock()

	seqMutexMapLock.Lock()
	defer seqMutexMapLock.Unlock()

	// Double-check pattern
	if mutex, exists := seqMutexMap[dir]; exists {
		return mutex
	}

	mutex := &sync.Mutex{}
	seqMutexMap[dir] = mutex
	return mutex
}

// mergePreservingExisting copies keys from src into dst that are not already
// present in dst. Used wherever client-supplied InfoMsgs are merged into a
// sub-command event entry — the authoritative fields (event_type, reason,
// submit_time) must never be clobbered by a client-controlled key collision.
func mergePreservingExisting(dst, src map[string]any) {
	for k, v := range src {
		if _, exists := dst[k]; exists {
			continue
		}
		dst[k] = v
	}
}

// readLogJSON opens, decodes, and closes a log.json file. Keeping the file
// handle scoped to this helper prevents the double-close hazard that arose
// when the decode-then-close sequence was inlined into a restart path with
// multiple downstream error returns.
func readLogJSONAt(root *os.Root, name string) (_ map[string]any, retErr error) {
	f, err := openFileAt(root, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open log.json for restart: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()

	var logMeta map[string]any
	decoder := json.NewDecoder(f)
	// The resumed session writes these back: a number must not pass through a
	// float64, which rounds anything past 2^53.
	decoder.UseNumber()
	if err := decoder.Decode(&logMeta); err != nil {
		return nil, fmt.Errorf("%w: %w", errCorruptLogJSON, err)
	}
	// The value null decodes without an error and leaves no map.
	if logMeta == nil {
		return nil, fmt.Errorf("%w: it is null", errCorruptLogJSON)
	}
	// The rewrite would drop whatever follows the object.
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: something follows the object", errCorruptLogJSON)
	}
	return logMeta, nil
}

// errCorruptLogJSON reports a log.json that a session cannot be resumed from.
var errCorruptLogJSON = errors.New("log.json is not one JSON object")

// getNextSeq generates a sudo-compatible 6-character sequence number with file locking.
func getNextSeq(baseDir string, cfg *config.LocalStorageConfig) (_ string, retErr error) {
	mutex := getMutexForDir(baseDir)
	mutex.Lock()
	defer mutex.Unlock()

	// The sequence file is stored in the base log directory
	seqFile := filepath.Join(baseDir, "seq")

	// Ensure the base directory exists
	if err := os.MkdirAll(baseDir, os.FileMode(cfg.EffectiveDirMode())); err != nil {
		return "", fmt.Errorf("could not create base directory %s: %w", baseDir, err)
	}

	f, err := openSeqFile(seqFile, os.FileMode(cfg.EffectiveFileMode()), os.Link)
	if err != nil {
		return "", fmt.Errorf("could not open sequence file %s: %w", seqFile, err)
	}
	// Closing f releases the lock.
	defer func() { retErr = errors.Join(retErr, f.Close()) }()

	if err := lockExclusiveWait(f); err != nil {
		return "", fmt.Errorf("could not lock sequence file: %w", err)
	}

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("could not stat sequence file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("sequence file %s is not a regular file", seqFile)
	}
	// One byte more than the format allows, to tell a longer file.
	content, err := io.ReadAll(io.LimitReader(f, seqFileLen+1))
	if err != nil {
		return "", fmt.Errorf("could not read sequence file: %w", err)
	}

	// The file is never created empty, so an empty one has lost its counter.
	currentSeq, err := parseSeqFile(content)
	if err != nil {
		return "", fmt.Errorf("could not parse sequence file %s: %w", seqFile, err)
	}

	// Sequence numbers are encoded as 6-char base36 strings; 36^6 = 2,176,782,336
	// is the maximum representable. Beyond that we'd silently truncate via the
	// modulo loop and collide with earlier sequences, corrupting session
	// uniqueness. Fail loudly instead.
	const maxSeq uint32 = 36 * 36 * 36 * 36 * 36 * 36
	if currentSeq >= maxSeq-1 {
		return "", fmt.Errorf("sequence space exhausted at %d (max %d); rotate %s to recover",
			currentSeq, maxSeq-1, seqFile)
	}
	nextSeq := currentSeq + 1

	// Write the new sequence back as ASCII base36 text (6 chars + newline),
	// matching C sudo's on-disk seq format (lib/iolog/iolog_nextid.c) so a C
	// sudo_logsrvd and this server can interoperate on a shared iolog tree.
	data := formatSeqFile(nextSeq)
	if _, err := f.WriteAt(data, 0); err != nil {
		return "", fmt.Errorf("could not write to sequence file: %w", err)
	}
	// Truncate to the exact ASCII length so migrating from the shorter legacy
	// binary format leaves no stale trailing bytes.
	if err := f.Truncate(int64(len(data))); err != nil {
		return "", fmt.Errorf("could not truncate sequence file: %w", err)
	}

	// Ensure the write is flushed to disk
	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("could not sync sequence file: %w", err)
	}

	// Convert the number to a 6-character, zero-padded base36 string using the
	// UPPERCASE alphabet C sudo uses (lib/iolog/iolog_nextid.c:57), then split it
	// into the XX/XX/XX directory hierarchy C's fill_seq emits
	// (logsrvd/iolog_writer.c:469). sudoreplay resolves a session by building
	// session_dir/%.2s/%.2s/%.2s from the 6-char id (sudoreplay.c:327), so the
	// on-disk layout must use this split form, not a flat 6-char directory.
	const base36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var raw [6]byte
	val := nextSeq
	for i := 5; i >= 0; i-- {
		raw[i] = base36[val%36]
		val /= 36
	}

	return fmt.Sprintf("%c%c/%c%c/%c%c", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]), nil
}

// openSeqFile opens the sequence file for update, creating it if there is none.
// A symlink in its place is refused, as C's O_NOFOLLOW does
// (lib/iolog/iolog_nextid.c). link is os.Link.
func openSeqFile(path string, perm os.FileMode, link func(oldname, newname string) error) (*os.File, error) {
	// O_NONBLOCK so that a FIFO in its place cannot block the open.
	const flags = os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags, 0)
	if !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	if err := createSeqFile(path, perm, link); err != nil {
		return nil, err
	}
	return os.OpenFile(path, flags, 0)
}

// createSeqFile puts a sequence file that counts from zero at path, unless one
// appears there first. It is written under another name and linked into place,
// so that no other process can find it empty and take that for a lost counter.
func createSeqFile(path string, perm os.FileMode, link func(oldname, newname string) error) (retErr error) {
	tmp := filepath.Join(filepath.Dir(path), ".seq-"+uuid.NewV4().String())
	if err := writeNewSeqFile(tmp, perm); err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(tmp); err != nil {
			slog.Warn("Failed to remove a temporary sequence file", "path", tmp, "error", err)
		}
	}()

	err := link(tmp, path)
	// vfat and some network and FUSE filesystems have no hard links. Creating
	// the file in place is all there is, though another process may then find
	// it empty for a moment and refuse one session.
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EPERM) {
		err = writeNewSeqFile(path, perm)
	}
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

// writeNewSeqFile creates a sequence file holding zero. It leaves none behind
// if it cannot fill it.
func writeNewSeqFile(path string, perm os.FileMode) (retErr error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer func() {
		retErr = errors.Join(retErr, f.Close())
		if retErr != nil {
			retErr = errors.Join(retErr, os.Remove(path))
		}
	}()
	if _, err := f.Write(formatSeqFile(0)); err != nil {
		return err
	}
	return f.Sync()
}

// seqFileLen is the length of the sequence file C writes: six base36 digits and
// a newline.
const seqFileLen = 7

// parseSeqFile decodes the on-disk sequence counter: six base36 digits, as C's
// iolog_nextid writes them, with the newline it also accepts the absence of.
// Older releases of this server wrote a 4-byte big-endian number instead, which
// for any counter they reached starts with a zero byte; it is migrated by the
// next write.
//
// Anything else is an error. C starts again from zero there, and so would give
// new sessions the directories of old ones.
func parseSeqFile(raw []byte) (uint32, error) {
	if len(raw) == 4 && raw[0] == 0 {
		// Never zero: those releases wrote a number only after counting it.
		if v := binary.BigEndian.Uint32(raw); v != 0 {
			return v, nil
		}
	}
	digits := strings.TrimSuffix(string(raw), "\n")
	if len(digits) == seqFileLen-1 {
		if v, err := strconv.ParseUint(digits, 36, 32); err == nil {
			return uint32(v), nil
		}
	}
	return 0, fmt.Errorf("unrecognized sequence file content (%d bytes read), want six base36 digits; "+
		"write the last number used, or remove the file to count from the start", len(raw))
}

// formatSeqFile renders the sequence counter in C sudo's on-disk format: six
// uppercase base36 digits followed by a newline (7 bytes total).
func formatSeqFile(seq uint32) []byte {
	const base36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	buf := make([]byte, 7)
	v := seq
	for i := 5; i >= 0; i-- {
		buf[i] = base36[v%36]
		v /= 36
	}
	buf[6] = '\n'
	return buf
}

// LogID returns the base64-encoded sudo log_id assigned when the session was
// created. It is stable for the lifetime of the session.
func (s *Session) LogID() string { return s.logID }

// LiveStats returns a snapshot of mutable counters for the management API.
// Counters are read with atomic loads; this method does not contend with the
// file-write fileMux.
func (s *Session) LiveStats() sessions.LiveStats {
	stats := sessions.LiveStats{
		MessagesReceived: s.msgCount.Load(),
		BytesReceived:    s.bytesReceived.Load(),
		SessionDir:       s.sessionDir,
	}
	if t := s.lastActivity.Load(); t != nil {
		stats.LastActivity = *t
	}
	return stats
}

// recordActivity updates the live counters used by the management API. Called
// from HandleClientMessage on every message.
func (s *Session) recordActivity(msg *pb.ClientMessage) {
	s.msgCount.Add(1)
	s.bytesReceived.Add(int64(proto.Size(msg)))
	now := time.Now()
	s.lastActivity.Store(&now)
}

// HandleClientMessage processes a message from the client. A reply that
// acknowledges the message is returned only once everything belonging to it has
// been stored. After the first storage failure every later message is refused.
func (s *Session) HandleClientMessage(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
	s.recordActivity(msg)
	s.fileMux.Lock()
	defer s.fileMux.Unlock()

	if s.failed != nil {
		return nil, fmt.Errorf("%w: %w", errSessionFailed, s.failed)
	}

	open := protocol.IOSession
	if !s.isInitialized {
		open = protocol.NoSession
	}
	if err := protocol.ValidateClientMessage(msg, open); err != nil {
		return nil, err
	}

	reply, err := s.store(msg)
	if err != nil {
		s.failed = err
		return nil, err
	}
	return reply, nil
}

// store records one validated message. The caller holds fileMux.
func (s *Session) store(msg *pb.ClientMessage) (*pb.ServerMessage, error) {
	switch msg.Type.(type) {
	case *pb.ClientMessage_TtyinBuf, *pb.ClientMessage_TtyoutBuf, *pb.ClientMessage_StdinBuf,
		*pb.ClientMessage_StdoutBuf, *pb.ClientMessage_StderrBuf,
		*pb.ClientMessage_WinsizeEvent, *pb.ClientMessage_SuspendEvent:
		// These are the messages that add to the transcript.
		if err := s.cutAtResumePoint(); err != nil {
			return nil, fmt.Errorf("failed to cut the log at the resume point: %w", err)
		}
	}

	if !s.isInitialized {
		acceptMsg := msg.GetAcceptMsg()
		if acceptMsg == nil {
			return nil, fmt.Errorf("protocol error: first message to session handler was not AcceptMessage")
		}
		if err := s.initialize(acceptMsg); err != nil {
			return nil, fmt.Errorf("failed to initialize local storage session: %w", err)
		}
		s.isInitialized = true
		// Respond with the log_id
		return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: s.logID}}, nil
	}

	switch event := msg.Type.(type) {
	case *pb.ClientMessage_AlertMsg:
		return s.handleAlert(event.AlertMsg)
	case *pb.ClientMessage_AcceptMsg:
		return s.handleSubCommandAccept(event.AcceptMsg)
	case *pb.ClientMessage_RejectMsg:
		return s.handleSubCommandReject(event.RejectMsg)
	case *pb.ClientMessage_TtyinBuf:
		return nil, s.writeIoEntry("ttyin", event.TtyinBuf.Delay, event.TtyinBuf.Data)
	case *pb.ClientMessage_TtyoutBuf:
		return nil, s.writeIoEntry("ttyout", event.TtyoutBuf.Delay, event.TtyoutBuf.Data)
	case *pb.ClientMessage_StdinBuf:
		return nil, s.writeIoEntry("stdin", event.StdinBuf.Delay, event.StdinBuf.Data)
	case *pb.ClientMessage_StdoutBuf:
		return nil, s.writeIoEntry("stdout", event.StdoutBuf.Delay, event.StdoutBuf.Data)
	case *pb.ClientMessage_StderrBuf:
		return nil, s.writeIoEntry("stderr", event.StderrBuf.Delay, event.StderrBuf.Data)
	case *pb.ClientMessage_WinsizeEvent:
		return s.handleWinsize(event.WinsizeEvent)
	case *pb.ClientMessage_SuspendEvent:
		return s.handleSuspend(event.SuspendEvent)
	case *pb.ClientMessage_ExitMsg:
		// Send a FINAL commit_point carrying the full cumulative elapsed time,
		// matching C sudo_logsrvd's handle_exit (it schedules an immediate commit
		// event before closing). The stock client enters CLOSING after Exit and
		// blocks until it receives a commit_point where committed==elapsed; without
		// this the client stalls log_server_timeout (default 30s) and warns.
		final := s.commitPointMsg()
		if err := s.finalize(event.ExitMsg); err != nil {
			return nil, err
		}
		return final, nil
	default:
		slog.Warn("Local storage session received unhandled message type", "type", fmt.Sprintf("%T", event))
		return nil, nil // Ignore unhandled
	}
}

// initialize sets up all the files for the session log.
func (s *Session) initialize(acceptMsg *pb.AcceptMessage) (retErr error) {
	// Clean up partially-opened files if initialization fails
	defer func() {
		if retErr != nil {
			for _, gzWriter := range s.gzipWriters {
				retErr = errors.Join(retErr, gzWriter.Close())
			}
			for _, f := range s.files {
				retErr = errors.Join(retErr, f.Close())
			}
			if s.timingFile != nil {
				retErr = errors.Join(retErr, s.timingFile.Close())
				s.timingFile = nil
			}
			s.files = make(map[string]*os.File)
			s.gzipWriters = make(map[string]*gzip.Writer)
		}
	}()

	// Create a map of info messages for easy lookup of string values.
	infoMap := make(map[string]string)

	slog.Debug("--- Begin AcceptMessage InfoMsgs ---")
	for _, info := range protocol.RecordedInfo(acceptMsg.InfoMsgs) {
		key := info.GetKey()
		var value string
		switch v := info.Value.(type) {
		case *pb.InfoMessage_Numlistval:
			if !protocol.TakesNumberList(key) {
				slog.Warn("InfoMessage number list not recorded: the key holds another type",
					"log_id", s.logID, "key", eventlog.EscapeInvalidUTF8(key))
				continue
			}
			list := protocol.NumberList(v.Numlistval)
			value = fmt.Sprint(list)
			s.logMeta[key] = list
		case *pb.InfoMessage_Strval:
			value = v.Strval
			s.logMeta[key] = v.Strval
		case *pb.InfoMessage_Numval:
			value = strconv.FormatInt(v.Numval, 10)
			s.logMeta[key] = v.Numval
		case *pb.InfoMessage_Strlistval:
			// Via the helper so an empty list lands in log.json as [] rather
			// than null; see protocol.StringList. It is also nil-safe, which
			// the previous direct field access was not.
			list := protocol.StringList(v.Strlistval)
			value = strings.Join(list, " ")
			s.logMeta[key] = list
		}
		infoMap[key] = value
		slog.Debug("Received InfoMessage",
			"key", eventlog.EscapeInvalidUTF8(key), "value", eventlog.EscapeInvalidUTF8(value))
	}
	slog.Debug("--- End AcceptMessage InfoMsgs ---")

	// Apply defaults for absent optional fields, matching C sudo_logsrvd behavior.
	for _, field := range []string{"submitcwd", "submitgroup", "ttyname"} {
		if infoMap[field] == "" {
			infoMap[field] = "unknown"
			s.logMeta[field] = "unknown"
		}
	}
	// C seeds the terminal size to 24x80 before it parses any info message
	// (logsrvd/iolog_writer.c:167-168), so a client that omits them -- any
	// tty-less session -- still yields a well-formed log line and a log.json
	// carrying both members, which IOLOG-023 requires it to emit always.
	// Without this the legacy log line ends in two empty colon-delimited
	// fields.
	for _, d := range []struct {
		field string
		value int64
	}{{"lines", 24}, {"columns", 80}} {
		if infoMap[d.field] == "" {
			infoMap[d.field] = strconv.FormatInt(d.value, 10)
			s.logMeta[d.field] = d.value
		}
	}

	s.logMeta["server_log_id"] = s.logID // Add our own server-side log ID for reference
	s.logMeta[compressedKey] = s.compress
	submitTime := time.Unix(acceptMsg.SubmitTime.TvSec, int64(acceptMsg.SubmitTime.TvNsec))
	s.logMeta["submit_time"] = submitTime.UTC().Format(time.RFC3339Nano)
	// `timestamp` is the session's START time and must be recorded HERE, at
	// accept, from the client's submit_time -- not stamped at exit. sudoreplay -l
	// displays it as the session start and filters fromdate/todate on it, so a
	// value taken at exit reports every session as starting when it ended, and a
	// session that never exits gets none at all and lists as "Dec 31 1969".
	// C takes it from the client's event_time (lib/eventlog/eventlog.c:943).
	// Conformance: docs/logsrvd-reference/ IOLOG-024.
	s.logMeta["timestamp"] = struct {
		Seconds     int64 `json:"seconds"`
		Nanoseconds int32 `json:"nanoseconds"`
	}{
		Seconds:     acceptMsg.SubmitTime.TvSec,
		Nanoseconds: acceptMsg.SubmitTime.TvNsec,
	}

	// --- Write the UUID file (matches C sudo_logsrvd's iolog_store_uuid) ---
	// A pre-existing file is truncated, not refused (see writeSessionFileAt).
	// openFileAt refuses a symlink or FIFO pre-planted under a session file's
	// name in a predictable sessionDir.
	if err := removeStaleEvents(s.root); err != nil {
		return err
	}
	if err := removeStaleCuts(s.root); err != nil {
		return err
	}
	if err := writeSessionFileAt(s.root, fileUUID, []byte(s.sessionUUID.String()+"\n"), os.FileMode(s.config.EffectiveFileMode()), s.config.FsyncOnCommit); err != nil {
		return fmt.Errorf("failed to write uuid file: %w", err)
	}
	slog.Debug("Created UUID file", "log_id", s.logID, "path", filepath.Join(s.sessionDir, fileUUID))

	// --- Write the plain text `log` file ---
	summaryLine := fmt.Sprintf("%d:%s:%s:%s:%s:%s:%s\n%s\n%s\n",
		submitTime.Unix(),
		sanitizeLogSummaryField(infoMap["submituser"], true),
		sanitizeLogSummaryField(infoMap["runuser"], true),
		sanitizeLogSummaryField(infoMap["rungroup"], true),
		sanitizeLogSummaryField(infoMap["ttyname"], true),
		sanitizeLogSummaryField(infoMap["lines"], true),
		sanitizeLogSummaryField(infoMap["columns"], true),
		sanitizeLogSummaryField(infoMap["submitcwd"], false),
		s.logSummaryCommand(infoMap["command"]),
	)
	if err := writeSessionFileAt(s.root, fileLog, []byte(summaryLine), os.FileMode(s.config.EffectiveFileMode()), s.config.FsyncOnCommit); err != nil {
		return fmt.Errorf("failed to create 'log' summary file: %w", err)
	}
	slog.Debug("Created log summary file", "log_id", s.logID, "path", filepath.Join(s.sessionDir, fileLog))

	// --- Create timing and I/O stream files and initialize log.json ---
	var err error
	// O_TRUNC, not O_EXCL: C opens timing in mode "w", i.e. O_CREAT|O_TRUNC
	// (lib/iolog/iolog_open.c:61 via iolog_create, logsrvd/iolog_writer.c:658),
	// so a re-used session directory is overwritten rather than rejected. With
	// O_EXCL the second session on a re-used path failed, the client saw
	// "Internal Server Error" and killed the user's privileged command.
	//
	// And openSessionFileAt rather than root.OpenFile, because O_TRUNC alone is
	// not enough here: finalize() leaves this file read-only on every completed
	// session, so the O_TRUNC open of a re-used directory fails EACCES instead.
	// C restores the write bit and retries (lib/iolog/iolog_openat.c:58-67).
	// Conformance: docs/logsrvd-reference/ IOLOG-049.
	s.timingFile, err = openSessionFileAt(s.root, fileTiming, os.O_APPEND|os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(s.config.EffectiveFileMode()))
	if err != nil {
		return err
	}
	slog.Debug("Opened timing file for session", "log_id", s.logID, "path", filepath.Join(s.sessionDir, fileTiming))

	// Write initial metadata to log.json
	if err := s.updateLogJSON(); err != nil {
		return fmt.Errorf("failed to write initial metadata to log.json: %w", err)
	}

	// Create pre-initialized I/O stream files (stdout, stderr, ttyout).
	// stdin and ttyin are created on-demand when data arrives, matching C sudo_logsrvd.
	for streamName := range preCreateStreams {
		if err := s.ensureStreamFile(streamName); err != nil {
			return err
		}
	}
	return nil
}

// ensureStreamFile creates the I/O stream file if it doesn't already exist.
// This supports on-demand creation for stdin/ttyin, matching C sudo_logsrvd behavior.
func (s *Session) ensureStreamFile(streamName string) error {
	if _, exists := s.files[streamName]; exists {
		return nil
	}
	streamInfo, ok := streamMap[streamName]
	if !ok {
		return fmt.Errorf("unknown stream name: %s", streamName)
	}
	// O_TRUNC, not O_EXCL — same reason as the timing file above: C's iolog_open
	// mode "w" is O_CREAT|O_TRUNC (lib/iolog/iolog_open.c:61), so a stale stream
	// left behind in a re-used directory is truncated, not treated as a fatal
	// error. openSessionFileAt for the same reason as timing: C routes the
	// streams through iolog_openat too (iolog_open.c:83), so a stale read-only
	// stream is made writable and truncated, not treated as fatal.
	// Conformance: docs/logsrvd-reference/ IOLOG-049.
	f, err := openSessionFileAt(s.root, streamInfo.filename, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(s.config.EffectiveFileMode()))
	if err != nil {
		return err
	}
	slog.Debug("Created IO stream file", "log_id", s.logID, "stream", streamName,
		"path", filepath.Join(s.sessionDir, streamInfo.filename), "compressed", s.compress)
	s.files[streamName] = f

	if s.compress {
		s.gzipWriters[streamName] = gzip.NewWriter(f)
	}
	return nil
}

// updateLogJSON writes the current metadata to log.json atomically.
// A crash mid-write can only leave either the old or new complete file on
// disk — never an empty or partial one. Implementation: marshal → write to
// sibling ".tmp" → fsync → rename. The rename is atomic on POSIX when source
// and destination are on the same filesystem.
//
// It works until Close releases s.root, which outlives the session's other
// files so that the exit can be recorded after they have closed cleanly.
func (s *Session) updateLogJSON() (err error) {
	data, err := EncodeLogJSON(s.logMeta)
	if err != nil {
		return fmt.Errorf("failed to encode JSON for log.json: %w", err)
	}

	// Clobber any stale tempfile from a prior interrupted write.
	f, err := openFileAt(s.root, fileLogJSONTmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(s.config.EffectiveFileMode()))
	if err != nil {
		return fmt.Errorf("failed to open log.json tempfile: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeTempfile(s.root))
		}
	}()

	if _, err = f.Write(data); err != nil {
		return errors.Join(fmt.Errorf("failed to write log.json tempfile: %w", err), f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("failed to fsync log.json tempfile: %w", err), f.Close())
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("failed to close log.json tempfile: %w", err)
	}
	if err = s.root.Rename(fileLogJSONTmp, fileLogJSON); err != nil {
		return fmt.Errorf("failed to rename log.json tempfile into place: %w", err)
	}
	if s.config.FsyncOnCommit {
		if err = syncRootDir(s.root); err != nil {
			return fmt.Errorf("failed to sync the session directory: %w", err)
		}
	}

	slog.Debug("Updated log.json", "log_id", s.logID)
	return nil
}

// writeIoEntry writes I/O data and a corresponding timing entry.
func (s *Session) writeIoEntry(streamName string, delay *pb.TimeSpec, data []byte) error {
	streamInfo, ok := streamMap[streamName]
	if !ok {
		return fmt.Errorf("unknown stream name: %s", streamName)
	}

	// Ensure the stream file exists (on-demand creation for stdin/ttyin)
	if err := s.ensureStreamFile(streamName); err != nil {
		return fmt.Errorf("failed to create stream file %s: %w", streamName, err)
	}

	// Apply password filtering if enabled -- to the TTY streams ONLY.
	//
	// C's iolog_pwfilt_run switches on exactly IO_EVENT_TTYOUT and IO_EVENT_TTYIN;
	// stdin, stdout and stderr fall through the switch untouched
	// (lib/iolog/iolog_filter.c:189-241). Its rationale, verbatim from the comment
	// at :182-187: echo can only be disabled when a tty is present, and filtering
	// the input log for a prompt that appeared on the output log is pointless.
	//
	// This used to also run stdout -> stdin, described in a comment as matching C
	// when it did the opposite. The cost was corrupting logs that are not secrets:
	// with plain `log_input`/`log_output` and no tty, piping a file into a sudo'd
	// filter (`sudo tee`, `sudo mysql`, config management piping a template) masks
	// the remainder of a line the moment the piped CONTENT happens to contain
	// something prompt-shaped. What it bought in exchange was thin -- with no tty
	// on the session, stdin is a pipe or a file rather than a human typing, so any
	// secret in it was already at rest somewhere else.
	// Conformance: docs/logsrvd-reference/ IOLOG-039.
	// Guarded by TestPasswordFilterIgnoresNonTTYStreams.
	dataToWrite := data
	if s.passwordFilter != nil {
		switch streamName {
		case "ttyout":
			s.passwordFilter.CheckOutput(data)
		case "ttyin":
			dataToWrite = s.passwordFilter.FilterInput(data)
			if len(dataToWrite) != len(data) || string(dataToWrite) != string(data) {
				slog.Debug("Password input masked", "log_id", s.logID, "original_len", len(data), "masked_len", len(dataToWrite))
			}
		}
	}

	// Write data - use gzip writer if compression is enabled, otherwise write directly.
	// One map lookup serves both the choice of writer and the post-write Flush call.
	gzWriter, compressed := s.gzipWriters[streamName]
	var writer io.Writer = s.files[streamName]
	if compressed {
		writer = gzWriter
	}

	if _, err := writer.Write(dataToWrite); err != nil {
		return err
	}

	// Flush gzip writer if using compression (equivalent to sudo's Z_SYNC_FLUSH)
	if compressed {
		if err := gzWriter.Flush(); err != nil {
			return fmt.Errorf("failed to flush gzip writer for %s: %w", streamName, err)
		}
	}

	// Write timing info using integer format matching C sudo_logsrvd: "%d %lld.%09d %zu\n"
	s.cumulativeDelay = protocol.AddDelay(s.cumulativeDelay, protocol.DelayDuration(delay))

	timingRecord := fmt.Sprintf("%d %d.%09d %d\n",
		streamInfo.marker,
		delay.TvSec,
		delay.TvNsec,
		len(dataToWrite))
	slog.Debug("Writing timing entry", "log_id", s.logID, "stream", streamName, "record", strings.TrimSpace(timingRecord))
	if _, err := s.timingFile.WriteString(timingRecord); err != nil {
		return err
	}

	return nil
}

// Commit makes what the session has stored as durable as a commit_point that
// covers it requires, which is nothing more unless fsync_on_commit is set.
func (s *Session) Commit() error {
	s.fileMux.Lock()
	defer s.fileMux.Unlock()
	if s.failed != nil {
		return fmt.Errorf("%w: %w", errSessionFailed, s.failed)
	}
	if !s.config.FsyncOnCommit {
		return nil
	}
	if err := s.syncBeforeCommit(); err != nil {
		s.failed = err
		return err
	}
	return nil
}

// syncBeforeCommit makes everything a commit point is about to cover durable:
// the streams, then the timing file that refers to them, then the names of
// those made since the last time.
func (s *Session) syncBeforeCommit() error {
	if err := s.syncRecording(); err != nil {
		return err
	}
	if err := syncRootDir(s.root); err != nil {
		return fmt.Errorf("failed to sync the session directory: %w", err)
	}
	return nil
}

// syncRecording syncs the open stream files and the timing file.
func (s *Session) syncRecording() error {
	for name, f := range s.files {
		if err := syncHandle(f); err != nil {
			return fmt.Errorf("failed to sync stream file %s: %w", name, err)
		}
	}
	if s.timingFile != nil {
		if err := syncHandle(s.timingFile); err != nil {
			return fmt.Errorf("failed to sync timing file: %w", err)
		}
	}
	return nil
}

// commitPointMsg builds a ServerMessage carrying the session's cumulative
// elapsed time. The client compares this value against its own global elapsed
// time; integer second/nanosecond split matches C's commit_point encoding.
// Callers must hold fileMux (cumulativeDelay is mutated under it).
func (s *Session) commitPointMsg() *pb.ServerMessage {
	d := s.cumulativeDelay
	return &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
		CommitPoint: &pb.TimeSpec{
			TvSec:  int64(d / time.Second),
			TvNsec: int32(d % time.Second),
		},
	}}
}

func (s *Session) handleWinsize(event *pb.ChangeWindowSize) (*pb.ServerMessage, error) {
	// Advance the cumulative elapsed clock, matching C's update_elapsed_time on
	// winsize events. The value is reported by the next periodic commit and by
	// the final commit on Exit; winsize itself emits no commit point.
	s.cumulativeDelay = protocol.AddDelay(s.cumulativeDelay, protocol.DelayDuration(event.Delay))

	timingRecord := fmt.Sprintf("%d %d.%09d %d %d\n", IO_EVENT_WINSIZE, event.Delay.TvSec, event.Delay.TvNsec, event.Rows, event.Cols)
	slog.Debug("Writing winsize entry", "log_id", s.logID, "record", strings.TrimSpace(timingRecord))
	if _, err := s.timingFile.WriteString(timingRecord); err != nil {
		return nil, err
	}

	return nil, nil // No commit point for winsize
}

func (s *Session) handleSuspend(event *pb.CommandSuspend) (*pb.ServerMessage, error) {
	// Advance the cumulative elapsed clock, matching C's update_elapsed_time on
	// suspend events, so the final commit on Exit includes suspend/resume gaps.
	s.cumulativeDelay = protocol.AddDelay(s.cumulativeDelay, protocol.DelayDuration(event.Delay))

	// Sudo uses marker 7 for all suspend/resume events; signal name differentiates them
	timingRecord := fmt.Sprintf("%d %d.%09d %s\n", IO_EVENT_SUSPEND, event.Delay.TvSec, event.Delay.TvNsec, event.Signal)
	slog.Debug("Writing suspend/resume entry", "log_id", s.logID, "record", strings.TrimSpace(timingRecord))
	if _, err := s.timingFile.WriteString(timingRecord); err != nil {
		return nil, err
	}

	return nil, nil // No commit point for suspend
}

// handleAlert records a security alert in the session's event sidecar.
func (s *Session) handleAlert(alertMsg *pb.AlertMessage) (*pb.ServerMessage, error) {
	if err := s.events.append(eventAlert, alertRecord(alertMsg)); err != nil {
		return nil, err
	}
	slog.Info("Recorded alert in session", "log_id", s.logID,
		"reason", eventlog.EscapeInvalidUTF8(alertMsg.GetReason()))
	return nil, nil // No commit point for alerts
}

// handleSubCommandAccept records a sub-command accept in the session's event
// sidecar. Sub-commands share the parent session's iolog_path, matching C
// sudo_logsrvd behavior.
func (s *Session) handleSubCommandAccept(acceptMsg *pb.AcceptMessage) (*pb.ServerMessage, error) {
	if err := s.events.append(eventSubCommandAccept, subCommandAcceptRecord(acceptMsg)); err != nil {
		return nil, err
	}
	slog.Info("Recorded sub-command accept", "log_id", s.logID)
	// Return the same log_id — sub-commands share iolog_path
	return &pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: s.logID}}, nil
}

// handleSubCommandReject records a sub-command reject in the session's event
// sidecar.
func (s *Session) handleSubCommandReject(rejectMsg *pb.RejectMessage) (*pb.ServerMessage, error) {
	if err := s.events.append(eventSubCommandReject, subCommandRejectRecord(rejectMsg)); err != nil {
		return nil, err
	}
	slog.Info("Recorded sub-command reject", "log_id", s.logID,
		"reason", eventlog.EscapeInvalidUTF8(rejectMsg.GetReason()))
	return nil, nil // No response for sub-command rejects
}

// OpeningAccept returns what the AcceptMessage that opened the session said,
// as far as it identifies anything and log.json keeps it: the string and string
// list info values and the submit time. A resumed session's accept arrived on an earlier connection, and this
// is what its later events are identified by. The accept is returned with an
// error when it is only partly readable.
func (s *Session) OpeningAccept() (*pb.AcceptMessage, error) {
	s.fileMux.Lock()
	defer s.fileMux.Unlock()

	accept := &pb.AcceptMessage{ExpectIobufs: true}
	for key, value := range s.logMeta {
		info := &pb.InfoMessage{Key: key}
		switch v := value.(type) {
		case string:
			info.Value = &pb.InfoMessage_Strval{Strval: v}
		case []any: // a list, as decoded from log.json
			list := make([]string, 0, len(v))
			for _, item := range v {
				if text, ok := item.(string); ok {
					list = append(list, text)
				}
			}
			if len(list) < len(v) {
				continue // a list of numbers identifies nothing
			}
			info.Value = &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: list}}
		default:
			continue // numbers and objects identify nothing
		}
		accept.InfoMsgs = append(accept.InfoMsgs, info)
	}

	submitted, ok := s.logMeta["submit_time"].(string)
	if !ok {
		return accept, errors.New("log.json holds no submit_time")
	}
	at, err := time.Parse(time.RFC3339Nano, submitted)
	if err != nil {
		return accept, fmt.Errorf("log.json submit_time: %w", err)
	}
	accept.SubmitTime = &pb.TimeSpec{TvSec: at.Unix(), TvNsec: int32(at.Nanosecond())}
	return accept, nil
}

// DecodeLogID decodes a log ID back into the UUID and relative path components.
// The log ID format is: base64(16-byte UUID + relative_path).
func DecodeLogID(logID string) (uuid.UUID, string, error) {
	decoded, err := base64.StdEncoding.DecodeString(logID)
	if err != nil {
		return uuid.UUID{}, "", fmt.Errorf("failed to base64 decode log_id: %w", err)
	}
	if len(decoded) < 16 {
		return uuid.UUID{}, "", fmt.Errorf("decoded log_id too short: %d bytes (need at least 16)", len(decoded))
	}

	var sessionUUID uuid.UUID
	copy(sessionUUID[:], decoded[:16])
	relativePath := string(decoded[16:])

	return sessionUUID, relativePath, nil
}

// parseTimingDelay parses a "sec.nsec" timing delay field into a Duration.
func parseTimingDelay(s string) (time.Duration, error) {
	secStr, nsecStr, ok := strings.Cut(s, ".")
	if !ok {
		return 0, fmt.Errorf("missing decimal in delay %q", s)
	}
	sec, err := strconv.ParseInt(secStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("bad seconds in delay %q: %w", s, err)
	}
	// Written as %09d; pad short fields and use the first 9 digits defensively.
	for len(nsecStr) < 9 {
		nsecStr += "0"
	}
	// Nine digits fit 32 bits: asked for that many, ParseInt itself refuses
	// what would not, and the conversion below has nothing to cut off.
	nsec, err := strconv.ParseInt(nsecStr[:9], 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad nanoseconds in delay %q: %w", s, err)
	}
	return protocol.DelayDuration(&pb.TimeSpec{TvSec: sec, TvNsec: int32(nsec)}), nil
}

// timingLineMax bounds a record of a timing file, which is under a hundred
// bytes.
const timingLineMax = 64 << 10

// errResumePointMisaligned marks a resume_point that does not land on a record
// boundary of a timing file that was otherwise read and parsed cleanly. Like
// every other computeResumeOffsetsAt failure it refuses the restart.
var errResumePointMisaligned = errors.New("resume_point does not align with stored timing")

// computeResumeOffsets replays the timing file to find the byte offset at which a
// restart should resume so resent I/O OVERWRITES (not duplicates) everything
// recorded after target. It mirrors C sudo's iolog_seekto: each record's delay
// is accumulated and each stream's offset advanced by the record's byte count
// until the cumulative elapsed time equals target. An exact match is required —
// an overshoot or hitting EOF first means resume_point does not align with the
// stored log (same condition C treats as an error) and is reported wrapping
// errResumePointMisaligned. A zero target resumes at the start.
func computeResumeOffsetsAt(root *os.Root, name string, target time.Duration) (_ int64, _ map[string]int64, retErr error) {
	streamOffsets := make(map[string]int64)
	if target <= 0 {
		return 0, streamOffsets, nil
	}
	timing, err := openFileAt(root, name, os.O_RDONLY, 0)
	if err != nil {
		return 0, nil, fmt.Errorf("read timing file: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, timing.Close()) }()
	markerToStream := map[int]string{
		IO_EVENT_STDIN: "stdin", IO_EVENT_STDOUT: "stdout", IO_EVENT_STDERR: "stderr",
		IO_EVENT_TTYIN: "ttyin", IO_EVENT_TTYOUT: "ttyout",
	}

	var elapsed time.Duration
	var timingOffset int64
	// Read as a stream: a long session's timing file is large.
	lines := bufio.NewReaderSize(timing, timingLineMax)
	for {
		data, err := lines.ReadSlice('\n')
		// A line with no newline is a write that did not complete, not a
		// record: resuming after it would join the next record to it.
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, nil, fmt.Errorf("read timing file: %w", err)
		}
		timingOffset += int64(len(data))
		line := string(data[:len(data)-1])

		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, nil, fmt.Errorf("malformed timing record %q", line)
		}
		marker, err := strconv.Atoi(fields[0])
		if err != nil {
			return 0, nil, fmt.Errorf("bad timing marker %q: %w", fields[0], err)
		}
		delay, err := parseTimingDelay(fields[1])
		if err != nil {
			return 0, nil, err
		}
		elapsed = protocol.AddDelay(elapsed, delay)
		if stream, isIO := markerToStream[marker]; isIO {
			if len(fields) < 3 {
				return 0, nil, fmt.Errorf("I/O timing record missing byte count: %q", line)
			}
			// ParseUint, not ParseInt: a byte count is never negative, and a
			// negative one would drive the resume offset backwards (or cancel
			// out a later record) so the session resumes mid-transcript and
			// overwrites bytes already stored. The running sum is checked for
			// overflow for the same reason -- a wrapped sum is a small positive
			// offset that silently truncates the stream. C rejects both with
			// EOVERFLOW (upstream 2642dc5d2, ce87ba7f0); the timing file is
			// ours, so this only bites on corruption or tampering; the caller
			// refuses the restart rather than seeking blind.
			nbytes, err := strconv.ParseUint(fields[2], 10, 63)
			if err != nil {
				return 0, nil, fmt.Errorf("bad timing byte count %q: %w", fields[2], err)
			}
			if int64(nbytes) > math.MaxInt64-streamOffsets[stream] {
				return 0, nil, fmt.Errorf("timing byte counts for %s overflow at record %q", stream, line)
			}
			streamOffsets[stream] += int64(nbytes)
		}

		if elapsed >= target {
			if elapsed == target {
				return timingOffset, streamOffsets, nil
			}
			return 0, nil, fmt.Errorf("%w: %v overshoots stored timing (nearest boundary %v)", errResumePointMisaligned, target, elapsed)
		}
	}
	return 0, nil, fmt.Errorf("%w: %v is beyond the end of the stored timing", errResumePointMisaligned, target)
}

// openForRestartAt opens an existing session file for a restart, positioned at
// off so that resumed I/O follows what was recorded up to the resume point.
// Resolution through root guards against a symlink swap between finalize and
// restart.
//
// Nothing is removed here: a RestartMessage that is followed by no I/O leaves
// the session as it was. See cutAtResumePoint.
func openForRestartAt(root *os.Root, name string, cfg *config.LocalStorageConfig, off int64) (*os.File, error) {
	f, err := openFileAt(root, name, os.O_WRONLY, os.FileMode(cfg.EffectiveFileMode()))
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, errors.Join(fmt.Errorf("seek to resume offset %d: %w", off, err), f.Close())
	}
	return f, nil
}

// gzipHeader is how a compressed stream begins, whether this server or
// sudo_logsrvd wrote it: deflate, with no flags and no modification time.
var gzipHeader = []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0}

// compressedKey is the member of log.json that records whether a session's
// streams were written compressed. Sessions stored before it was recorded have
// none. It is the server's: a client's info value can only be a string, a number
// or a list, and a new session overwrites whatever a client sent under it.
const compressedKey = "server_compressed"

// storedCompressed reports whether a stream file starts as gzip data does. Its
// offsets in timing count uncompressed bytes, so it can be neither cut nor
// appended to at one of them. It is a guess, since a command's output can start
// that way too, and is made only for a session without compressedKey.
func storedCompressed(root *os.Root, name string) (_ bool, retErr error) {
	f, err := openFileAt(root, name, os.O_RDONLY, 0)
	if err != nil {
		return false, err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()

	head := make([]byte, len(gzipHeader))
	if _, err := io.ReadFull(f, head); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return bytes.Equal(head, gzipHeader), nil
}

// resumeCut is a file of a resumed session and the offset in it that the
// resume point maps to.
type resumeCut struct {
	name string
	file *os.File
	off  int64
}

// cutSuffix, with a number, names the copy of what was cut from a file.
const cutSuffix = ".cut"

// cutAtResumePoint removes what a resumed session holds past its resume point,
// before the first resumed record is written. The client sends all of that
// again, possibly divided differently; written over the old data without
// cutting it, a shorter record would leave part of a longer one behind, and
// replay stops at such a line.
//
// What is removed is first copied to <name>.cut<n> beside the file. A log_id is
// not a secret, so whoever resumes a session may not be the client that
// recorded it, and must not be able to make data disappear.
//
// sudo_logsrvd overwrites in place and never truncates.
// Conformance: docs/logsrvd-reference/ IOLOG-045.
func (s *Session) cutAtResumePoint() error {
	var tails []resumeCut
	for _, c := range s.pendingCuts {
		info, err := c.file.Stat()
		if err != nil {
			return err
		}
		// Truncate would lengthen a shorter file.
		if info.Size() <= c.off {
			continue
		}
		if err := s.keepTail(c, info.Size()); err != nil {
			return fmt.Errorf("failed to keep the end of %s: %w", c.name, err)
		}
		tails = append(tails, c)
	}
	if len(tails) > 0 {
		if err := syncRootDir(s.root); err != nil {
			return fmt.Errorf("failed to sync the session directory: %w", err)
		}
	}
	// timing comes first: a crash part way through then leaves no record that
	// refers to stream data already cut.
	for _, c := range tails {
		if err := c.file.Truncate(c.off); err != nil {
			return err
		}
		if err := c.file.Sync(); err != nil {
			return err
		}
		slog.Info("Cut a resumed session file at the resume point", "log_id", s.logID, "file", c.name, "offset", c.off)
	}
	s.pendingCuts = nil
	return nil
}

// keepTail copies the bytes of c from its offset up to size into a new file.
func (s *Session) keepTail(c resumeCut, size int64) (retErr error) {
	src, err := openFileAt(s.root, c.name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, src.Close()) }()

	var dst *os.File
	for n := 1; ; n++ {
		dst, err = s.root.OpenFile(c.name+cutSuffix+strconv.Itoa(n),
			os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(s.config.EffectiveFileMode()))
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, dst.Close()) }()

	if _, err := io.Copy(dst, io.NewSectionReader(src, c.off, size-c.off)); err != nil {
		return err
	}
	return dst.Sync()
}

// removeStaleCuts deletes the copies an earlier session left in a re-used
// directory, so that they are not taken for part of the new one.
func removeStaleCuts(root *os.Root) error {
	names := []string{fileTiming}
	for _, stream := range streamMap {
		names = append(names, stream.filename)
	}
	for _, name := range names {
		old, err := fs.Glob(root.FS(), name+cutSuffix+"*")
		if err != nil {
			return fmt.Errorf("failed to look for the previous session's files: %w", err)
		}
		for _, match := range old {
			if err := root.Remove(match); err != nil {
				return fmt.Errorf("failed to remove the previous session's %s: %w", match, err)
			}
		}
	}
	return nil
}

// NewRestartSession creates a session that resumes an existing log from a
// RestartMessage.
//
// Only an interrupted session can be resumed: one that no other writer holds
// and that has not recorded its exit. Holding the log_id is not enough, since
// it is visible to more than the client the session belongs to. A refused
// restart changes nothing on disk. Cancelling ctx refuses a restart that is
// still reading the recording.
func NewRestartSession(ctx context.Context, restartMsg *pb.RestartMessage, cfg *config.LocalStorageConfig, opts ...Option) (_ *Session, retErr error) {
	sessionUUID, relativePath, err := DecodeLogID(restartMsg.GetLogId())
	if err != nil {
		return nil, fmt.Errorf("invalid log_id in RestartMessage: %w", err)
	}
	if err := protocol.ValidateClientMessage(&pb.ClientMessage{
		Type: &pb.ClientMessage_RestartMsg{RestartMsg: restartMsg},
	}, protocol.NoSession); err != nil {
		return nil, fmt.Errorf("invalid RestartMessage: %w", err)
	}
	resumeDur, err := resumeDuration(restartMsg.GetResumePoint())
	if err != nil {
		return nil, fmt.Errorf("invalid RestartMessage: %w", err)
	}

	// Path safety check
	if filepath.IsAbs(relativePath) || strings.HasPrefix(filepath.ToSlash(relativePath), "/") || filepath.VolumeName(relativePath) != "" {
		return nil, fmt.Errorf("absolute path detected in log_id path: %s", relativePath)
	}
	if containsDotDot(relativePath) {
		return nil, fmt.Errorf("path traversal detected in log_id path: %s", relativePath)
	}

	sessionDir := filepath.Join(cfg.LogDirectory, relativePath)
	withinLogRoot, err := pathWithinBase(cfg.LogDirectory, sessionDir)
	if err != nil {
		return nil, fmt.Errorf("failed to validate session path: %w", err)
	}
	if !withinLogRoot {
		return nil, fmt.Errorf("log_id path escapes log root: %s", relativePath)
	}

	// Verify session directory exists, then pin it. Every check and open below
	// resolves against this descriptor, so the directory the UUID is verified in
	// cannot be swapped out before the streams are reopened.
	if _, err := os.Stat(sessionDir); os.IsNotExist(err) {
		return nil, fmt.Errorf("session directory does not exist: %s", sessionDir)
	}
	root, err := openSessionRoot(cfg.LogDirectory, sessionDir)
	if err != nil {
		return nil, err
	}

	var (
		claim      *writerClaim
		timingFile *os.File
		files      = make(map[string]*os.File)
	)
	// Released on every failure below; on success all of it transfers to the
	// Session, whose Close() owns it.
	defer func() {
		if retErr == nil {
			return
		}
		for _, f := range files {
			retErr = errors.Join(retErr, f.Close())
		}
		if timingFile != nil {
			retErr = errors.Join(retErr, timingFile.Close())
		}
		if claim != nil {
			retErr = errors.Join(retErr, claim.release())
		}
		retErr = errors.Join(retErr, root.Close())
	}()

	// Claimed before the session is examined, so that what is examined cannot
	// be changed by another writer afterwards.
	claim, err = claimSessionDir(root)
	if err != nil {
		return nil, fmt.Errorf("cannot restart session: %w", err)
	}

	// Read and verify UUID file
	uuidData, err := readFileAt(root, fileUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to read uuid file: %w", err)
	}
	storedUUID := strings.TrimSpace(string(uuidData))
	if storedUUID != sessionUUID.String() {
		return nil, fmt.Errorf("UUID mismatch: log_id contains %s but session has %s", sessionUUID.String(), storedUUID)
	}

	// Check timing file is writable (not completed — finalize() makes it read-only)
	timingInfo, err := statFileAt(root, fileTiming)
	if err != nil {
		return nil, fmt.Errorf("failed to stat timing file: %w", err)
	}
	if timingFinalised(timingInfo) {
		return nil, errTimingReadOnly
	}

	// Keep other processes out for as long as this one writes the session.
	lockTarget, err := openFileAt(root, fileTiming, os.O_WRONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open timing file for locking: %w", err)
	}
	if err := claim.lockFile(lockTarget); err != nil {
		return nil, fmt.Errorf("cannot restart session: %w", err)
	}

	// Another process may have completed the session between the check above
	// and the lock; from here on it cannot.
	timingInfo, err = lockTarget.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat timing file: %w", err)
	}
	if timingFinalised(timingInfo) {
		return nil, errTimingReadOnly
	}

	// Read existing log.json; the subsequent atomic rewrite goes through root.
	// Decoded in a helper so the file handle is scoped strictly to the decode
	// and cannot leak into later error paths.
	logMeta, err := readLogJSONAt(root, fileLogJSON)
	if err != nil {
		return nil, err
	}
	// Before anything in the session is changed.
	o := applyOptions(opts)
	if err := o.mayResume(logMeta); err != nil {
		return nil, fmt.Errorf("cannot restart %s: %w", restartMsg.GetLogId(), err)
	}
	// A compressed session is not resumed: its offsets in timing count
	// uncompressed bytes. What it was recorded with decides, not the setting
	// now, and a resumed session stays uncompressed.
	compressed, compressionRecorded := logMeta[compressedKey].(bool)
	if compressed {
		return nil, fmt.Errorf("restart not supported for compressed sessions: it was recorded compressed")
	}
	// The exit is recorded before timing is made read-only, so it marks the
	// session complete even if that chmod failed or never ran.
	if _, exited := logMeta["exit_value"]; exited {
		return nil, fmt.Errorf("session already completed (log.json records its exit)")
	}

	// Determine where to resume. C sudo's iolog_seekto (logsrvd/logsrv_util.c)
	// replays the timing file to find the byte offset of resume_point in each
	// stream, then OVERWRITES everything after it so resent I/O is not
	// duplicated. We do the same: compute the offsets, then seek each file to
	// its resume position.
	//
	// Every failure refuses the restart, as C does for every iolog_seekto
	// failure (logsrvd/logsrvd_local.c:617-620). That includes a resume_point
	// that is not a record boundary: appending instead would store the overlap
	// twice, and a timing file that cannot be read or parsed leaves the offsets
	// unknown. Nothing has been written at this point.
	//
	// Conformance: docs/logsrvd-reference/ IOLOG-045.
	timingOffset, streamOffsets, err := computeResumeOffsetsAt(root, fileTiming, resumeDur)
	if err != nil {
		return nil, fmt.Errorf("cannot restart %s: %w", restartMsg.GetLogId(), err)
	}

	// Open the timing file positioned at the resume point.
	timingFile, err = openForRestartAt(root, fileTiming, cfg, timingOffset)
	if err != nil {
		return nil, fmt.Errorf("failed to open timing file for restart: %w", err)
	}

	// timing is cut before the streams; see cutAtResumePoint.
	cuts := []resumeCut{{name: fileTiming, file: timingFile, off: timingOffset}}

	// Open existing I/O stream files at their resume offset. stdin/ttyin may
	// not exist (on-demand creation), so only open files that are present; an
	// absent stream must then have had no data before the resume point.
	for streamName, streamInfo := range streamMap {
		// Lstat: a dangling symlink is not a stream that has yet to be created.
		if _, statErr := root.Lstat(streamInfo.filename); os.IsNotExist(statErr) {
			if streamOffsets[streamName] > 0 {
				return nil, fmt.Errorf("cannot restart session: timing records %s data but the file is missing", streamName)
			}
			continue // On-demand file not yet created, will be created on first write
		}
		if !compressionRecorded {
			compressed, err := storedCompressed(root, streamInfo.filename)
			if err != nil {
				return nil, fmt.Errorf("failed to examine stream file %s for restart: %w", streamName, err)
			}
			if compressed {
				// Written while compression was on.
				return nil, fmt.Errorf("restart not supported for compressed sessions: %s is compressed", streamName)
			}
		}
		f, err := openForRestartAt(root, streamInfo.filename, cfg, streamOffsets[streamName])
		if err != nil {
			return nil, fmt.Errorf("failed to open stream file %s for restart: %w", streamName, err)
		}
		files[streamName] = f
		// A stream that lost data would be written past its end, leaving a
		// run of zero bytes that replays as part of the session.
		info, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("failed to examine stream file %s for restart: %w", streamName, err)
		}
		if info.Size() < streamOffsets[streamName] {
			return nil, fmt.Errorf("cannot restart session: %s holds %d bytes, but timing records %d before the resume point",
				streamName, info.Size(), streamOffsets[streamName])
		}
		cuts = append(cuts, resumeCut{name: streamInfo.filename, file: f, off: streamOffsets[streamName]})
	}

	session := &Session{
		logID:       restartMsg.GetLogId(),
		sessionUUID: sessionUUID,
		config:      cfg,
		sessionDir:  sessionDir,
		root:        root,
		claim:       claim,
		files:       files,
		gzipWriters: make(map[string]*gzip.Writer), // empty: only an uncompressed session is resumed
		// Commit points after the restart continue from where the prior
		// session left off.
		cumulativeDelay: resumeDur,
		logMeta:         logMeta,
		events:          eventSidecar{root: root, perm: os.FileMode(cfg.EffectiveFileMode())},
		timingFile:      timingFile,
		pendingCuts:     cuts,
		isInitialized:   true, // Already initialized from existing session
	}

	// Initialize password filter if enabled
	if cfg.PasswordFilter {
		filter, err := NewPasswordFilterWithPatterns(cfg.PassPromptRegex)
		if err != nil {
			return nil, fmt.Errorf("failed to build password filter: %w", err)
		}
		// A prompt recorded before the resume point is still waiting for its
		// answer. A failure leaves the filter armed, so the restart goes on.
		primed, err := filter.prime(ctx, root, timingOffset)
		switch {
		case ctx.Err() != nil:
			// Nothing has been written yet, so the restart can be sent again.
			return nil, fmt.Errorf("cannot restart %s: %w", restartMsg.GetLogId(), ctx.Err())
		case err != nil:
			slog.Warn("Failed to read the stored terminal session; masking input until the next newline",
				"log_id", session.logID, "error", err)
		case primed.capped:
			slog.Warn("Too much terminal session to search for an unanswered password prompt; masking input until the next newline",
				"log_id", session.logID, "limit_bytes", primeBudget)
		}
		session.passwordFilter = filter
	}

	// An earlier run, perhaps without fsync_on_commit, made these. The streams
	// and timing are synced before the first commit point.
	if cfg.FsyncOnCommit {
		for _, name := range []string{fileUUID, fileLog} {
			if err := syncFileAt(root, name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("cannot restart %s: failed to sync %s: %w", restartMsg.GetLogId(), name, err)
			}
		}
		if err := syncDirsUpTo(cfg.LogDirectory, sessionDir); err != nil {
			return nil, fmt.Errorf("cannot restart %s: %w", restartMsg.GetLogId(), err)
		}
	}

	// Last, so that only a restart which is otherwise going ahead is recorded,
	// and refused if it cannot be.
	record := map[string]any{
		"time":              time.Now().UTC().Format(time.RFC3339Nano),
		"resume_point_sec":  restartMsg.GetResumePoint().GetTvSec(),
		"resume_point_nsec": restartMsg.GetResumePoint().GetTvNsec(),
	}
	o.stamp(record)
	if err := session.events.append(eventRestart, record); err != nil {
		return nil, fmt.Errorf("cannot restart %s: %w", restartMsg.GetLogId(), err)
	}

	slog.Info("Resumed session via RestartMessage", "log_id", session.logID, "session_dir", sessionDir)
	return session, nil
}

var errTimingReadOnly = errors.New("session already completed (timing file is read-only)")

// timingFinalised reports whether a timing file carries the completion marker:
// finalize removes its write bits.
func timingFinalised(info fs.FileInfo) bool {
	return info.Mode().Perm()&0200 == 0
}

// resumeDuration returns a validated resume_point as a duration.
func resumeDuration(ts *pb.TimeSpec) (time.Duration, error) {
	sec, nsec := ts.GetTvSec(), ts.GetTvNsec()
	// Past this the conversion would wrap, and no stored session is that long.
	if sec >= int64(math.MaxInt64/time.Second) {
		return 0, fmt.Errorf("%w: %d seconds is beyond the end of any session", errResumePointMisaligned, sec)
	}
	return time.Duration(sec)*time.Second + time.Duration(nsec)*time.Nanosecond, nil
}

// finalize records the exit and marks the log as complete. It returns nil only
// if the whole session is on disk; otherwise the caller must not acknowledge
// the exit.
//
// The stream and timing files are closed first, because a deferred write can
// fail as late as that. The exit is recorded in log.json only once they have all
// closed cleanly, and timing is made read-only only once the exit is recorded,
// so a session that failed stays visibly incomplete and can be restarted.
func (s *Session) finalize(exitMsg *pb.ExitMessage) (retErr error) {
	slog.Info("Finalizing local storage session", "log_id", s.logID, "exit_value", exitMsg.ExitValue)

	// The claim and s.root are released only after the chmod that needs them.
	// Neither carries session data, so a failure there is not one of storage.
	defer func() {
		if err := s.Close(); err != nil {
			slog.Error("Failed to close session", "log_id", s.logID, "error", err)
		}
	}()

	if err := s.closeFiles(); err != nil {
		return err
	}

	// Update metadata with exit information
	s.logMeta["exit_value"] = exitMsg.GetExitValue()
	if runTime := exitMsg.GetRunTime(); runTime != nil {
		s.logMeta["run_time"] = struct {
			Seconds     int64 `json:"seconds"`
			Nanoseconds int32 `json:"nanoseconds"`
		}{
			Seconds:     runTime.GetTvSec(),
			Nanoseconds: runTime.GetTvNsec(),
		}
	}

	if exitMsg.GetSignal() != "" {
		s.logMeta["signal"] = exitMsg.GetSignal()
	}
	if exitMsg.GetDumpedCore() {
		s.logMeta["dumped_core"] = true
	}

	// Update log.json with final exit information
	if err := s.updateLogJSON(); err != nil {
		return fmt.Errorf("failed to record the exit in log.json: %w", err)
	}

	// Mark the timing file read-only to indicate completion, per sudo spec.
	slog.Debug("Setting timing file to read-only", "log_id", s.logID, "path", filepath.Join(s.sessionDir, fileTiming))
	// As C does: iolog_mode without its write bits.
	sealed := os.FileMode(s.config.EffectiveFileMode()).Perm() &^ 0o222
	if err := chmodFileAt(s.root, fileTiming, sealed); err != nil {
		return fmt.Errorf("%w: failed to make the timing file read-only: %w", ErrNotSealed, err)
	}
	return nil
}

// closeFiles closes every file the session writes to and returns everything
// that went wrong. Only the first call does anything.
func (s *Session) closeFiles() error {
	if s.filesClosed {
		return nil
	}
	s.filesClosed = true

	var errs []error
	// First, close all gzip writers to ensure all data is flushed
	for name, gzWriter := range s.gzipWriters {
		slog.Debug("Closing gzip writer", "log_id", s.logID, "stream", name)
		if err := gzWriter.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close gzip writer for %s: %w", name, err))
		}
	}

	// The final commit point covers the trailers just written, and the names of
	// stream files made since the last one.
	if s.config.FsyncOnCommit {
		if err := s.syncBeforeCommit(); err != nil {
			errs = append(errs, err)
		}
	}

	// Then close the underlying file handles. log.json has no persistent
	// fd — updateLogJSON writes it atomically by tempfile + rename.
	for name, f := range s.files {
		slog.Debug("Closing stream file", "log_id", s.logID, "stream", name)
		if err := f.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close stream file %s: %w", name, err))
		}
	}
	if s.timingFile != nil {
		slog.Debug("Closing timing file", "log_id", s.logID)
		if err := s.timingFile.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close timing file: %w", err))
		}
	}

	if err := s.events.close(); err != nil {
		errs = append(errs, fmt.Errorf("failed to close event sidecar: %w", err))
	}

	// Nil out to prevent use-after-close
	s.files = nil
	s.gzipWriters = nil
	s.timingFile = nil
	return errors.Join(errs...)
}

// Close closes all open file handles for the session.
// Safe to call multiple times; only the first call performs cleanup.
func (s *Session) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		filesErr := s.closeFiles()

		// Only now that nothing can write through this session may another one
		// claim the directory.
		releaseErr := s.claim.release()

		// Release the session directory descriptor last — every file opened
		// through it is closed by this point. The field is deliberately left
		// non-nil: a stray call after Close then fails with os.ErrClosed
		// instead of panicking on a nil dereference.
		closeErr = errors.Join(filesErr, releaseErr, s.root.Close())
		slog.Info("Closed all log files for session", "log_id", s.logID)
	})
	return closeErr
}
