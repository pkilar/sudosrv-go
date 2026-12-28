// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/record.go
package logshell

import (
	"context"
	"errors"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	pb "sudosrv/pkg/sudosrv_proto"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// SessionInfo is what the forced-command entry point learns from sshd.
//
// It is separate from SessionMeta because it arrives from a different place --
// sshd's environment rather than the process's own identity -- and because the
// login-shell path has none of it. A zero value stamps nothing, which is what
// keeps every existing caller unchanged.
type SessionInfo struct {
	// Auth is the credential that opened the session.
	Auth AuthInfo

	// SSHCommand is the client's requested command, verbatim, truncated by
	// ApplyAuthInfo. It answers R-5's "what command" for a non-interactive
	// session, and is kept separate from `command`/`runargv` so those keep
	// meaning what they mean for a sudo record: the program actually exec'd.
	SSHCommand string

	// SSHClient is the source address and port from SSH_CONNECTION.
	SSHClient string

	// PolicyOnly marks a credential that came from an environment the session
	// user controls (the login-shell path). It may RESTRICT the session --
	// certificate expiry and renewal read Auth -- but must never ATTRIBUTE it:
	// ParseAuthInfo does not verify signatures, so such a credential can be
	// forged. ApplyAuthInfo stamps nothing for a PolicyOnly session.
	PolicyOnly bool
}

// SessionMeta is everything the log server needs to describe a session. The
// field set is exactly the info keys internal/storage consumes, so a session
// recorded by logsh produces the same on-disk shape as one recorded by sudo and
// replays under sudoreplay unchanged.
//
// There is no privilege transition here the way there is for sudo: logsh runs as
// the logging-in user and execs their shell as the same user. The run* values
// therefore equal the submit* values. They are still sent, because the server
// and sudoreplay both expect them and an absent runuser would leave the path
// escapes and the `log` summary with empty fields.
type SessionMeta struct {
	// User/UID/Group/GID are who the session RUNS as.
	User  string
	UID   int
	Group string
	GID   int
	Home  string
	Host  string
	Cwd   string

	// SubmitUser/UID/Group/GID are who INVOKED it, which is the same thing
	// except when sudo is in the chain.
	//
	// Keeping them apart matters for more than tidiness. Under `sudo -i` the
	// session runs as root but alice is the one at the keyboard, and a record
	// naming root in both fields cannot answer the only question anybody asks of
	// it. sudo's own logs make exactly this distinction; logsh reporting root as
	// the submitter was simply wrong.
	SubmitUser  string
	SubmitUID   int
	SubmitGroup string
	SubmitGID   int

	// SudoClaim is what SUDO_USER said where it could not be verified. It is
	// recorded as a claim and attributes nothing.
	SudoClaim string

	// Nested and ParentSession describe an enclosing recorder, if any.
	Nested        string
	ParentSession string

	// TTYName is the INNER pty, not the outer one.
	//
	// That is the terminal the shell and everything under it actually see, so it
	// is what sudo running inside this session will report as its own tty. Using
	// the outer name would make the two records impossible to correlate, which
	// is the only handle anyone has on the double-recording that happens when
	// `sudo -i` runs inside a recorded shell.
	TTYName string

	Rows, Cols uint16

	// Command is the real shell; Argv is how it was invoked, argv[0] included.
	Command string
	Argv    []string

	// Source is the path to the logsh binary that recorded this session, and
	// answers "what produced this record?" A host can have sessions written by
	// sudo and by logsh in the same log store, and until now nothing in a logsh
	// record said which. It is the resolved binary, not the multi-call symlink
	// the user invoked -- the symlink name is a property of the account, while
	// this identifies the recorder.
	Source string

	// RunEnv is the environment recorded with the session, as KEY=VALUE.
	//
	// Deliberately NOT the whole environment. sudo can be configured to log it,
	// but an interactive login environment routinely carries API tokens, agent
	// sockets and proxy credentials, and this transcript is written to a log
	// store with a wider audience than the session had. What a replay actually
	// needs is TZ, without which every timestamp in the recording renders in
	// whatever timezone the person replaying it happens to be in.
	RunEnv []string

	// SessionID is logsh's own per-session UUID, minted locally rather than
	// taken from the server's log id -- that id does not exist for a journalled
	// session and does not exist at all when recording is off. It is sent as an
	// info key so a recorded session carries the same identifier the command log
	// stamps on every line, and the two can be joined.
	SessionID string

	// Info is what sshd told us about this session, when logsh was invoked as a
	// forced command. Zero for a login-shell session.
	Info SessionInfo
}

// CollectMeta gathers session metadata for the current process.
//
// A failure to resolve the user's name or group is not fatal. logsh is a static
// binary, so os/user cannot consult NSS and an LDAP account resolves to nothing;
// recording a session with a numeric identity is enormously better than refusing
// to record it, and the uid is authoritative regardless.
func CollectMeta(ttyName string, size WinSize, shellPath string, argv []string) SessionMeta {
	uid, gid := os.Getuid(), os.Getgid()

	meta := SessionMeta{
		UID:     uid,
		GID:     gid,
		TTYName: ttyName,
		Rows:    size.Rows,
		Cols:    size.Cols,
		Command: shellPath,
		Argv:    argv,
	}

	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		meta.User = u.Username
		meta.Home = u.HomeDir
	}
	if g, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil {
		meta.Group = g.Name
	}
	// Submitter defaults to the runner; ApplyNesting corrects it under sudo.
	meta.SubmitUser, meta.SubmitUID = meta.User, uid
	meta.SubmitGroup, meta.SubmitGID = meta.Group, gid
	if h, err := os.Hostname(); err == nil {
		meta.Host = hostFQDN(h)
	}
	if cwd, err := os.Getwd(); err == nil {
		meta.Cwd = cwd
	}
	// os.Executable resolves /proc/self/exe on Linux, so an invocation through
	// the lbash symlink still reports the real binary. An error here is not
	// worth failing a login over; the key is simply omitted.
	if exe, err := os.Executable(); err == nil {
		meta.Source = exe
	}
	meta.RunEnv = []string{"TZ=" + timezoneName(localtimePath, timezoneFilePath)}
	return meta
}

// Paths consulted to resolve the system timezone when $TZ is unset. They are
// constants because nothing reassigns them: timezoneName takes the paths as
// arguments, which is what lets the tests point it at a fixture without
// mutating package state.
const (
	localtimePath    = "/etc/localtime"
	timezoneFilePath = "/etc/timezone"
)

// timezoneName reports the timezone to record with the session.
//
// $TZ wins and is passed through VERBATIM, including an empty value, which
// POSIX defines as UTC -- rewriting that would misreport the session.
//
// When $TZ is unset the value is DERIVED rather than omitted. That makes this
// entry not strictly a copy of the environment, which is the point: the session
// still ran in a definite timezone, and a transcript whose timestamps cannot be
// placed in one is materially harder to use as evidence. The derivation order
// is the one every distribution agrees on before it disagrees: the /etc/localtime
// symlink target, then Debian's /etc/timezone, then the zone abbreviation.
func timezoneName(localtime, timezoneFile string) string {
	if tz, ok := os.LookupEnv("TZ"); ok {
		return tz
	}
	if target, err := os.Readlink(localtime); err == nil {
		// .../zoneinfo/Europe/Berlin -> Europe/Berlin. The zoneinfo component is
		// what makes this a name rather than a path; without it there is nothing
		// to extract and the next source is tried.
		if _, name, found := strings.Cut(target, "zoneinfo/"); found && name != "" {
			return name
		}
	}
	if b, err := os.ReadFile(timezoneFile); err == nil {
		if name := strings.TrimSpace(string(b)); name != "" {
			return name
		}
	}
	// Last resort. An abbreviation like "CEST" is not a tzdata identifier and
	// cannot be looked up, but it is not nothing, and reaching here means the
	// host has no machine-readable answer to give.
	name, _ := time.Now().Zone()
	if name == "" {
		return "UTC"
	}
	return name
}

// ApplyNesting records an enclosing recorder and, under a verified sudo,
// corrects the submitter to the account that escalated.
//
// SUDO_USER is believed only when a sudo ancestor was verified and was run by
// the user SUDO_UID names. Verifying one takes permission to inspect it, in
// practice root, so under sudo to another account the claim is kept beside the
// submitter instead of replacing it: neither trusted nor lost.
func (m *SessionMeta) ApplyNesting(n Nesting) {
	m.Nested = n.Kind.String()
	m.ParentSession = n.ParentSession

	if n.SudoUser == "" {
		return
	}
	if n.Kind != NestedSudo || !slices.Contains(n.sudoUIDs, n.SudoUID) {
		m.SudoClaim = n.SudoUser
		return
	}
	m.SubmitUser = accountName(n.SudoUser, n.SudoUID)
	if m.SubmitUser != n.SudoUser {
		m.SudoClaim = n.SudoUser
	}
	if n.SudoUID >= 0 {
		m.SubmitUID = n.SudoUID
	}
	if n.SudoGID >= 0 {
		m.SubmitGID = n.SudoGID
		if g, err := user.LookupGroupId(strconv.Itoa(n.SudoGID)); err == nil {
			m.SubmitGroup = g.Name
		} else {
			m.SubmitGroup = ""
		}
	}
}

// accountName reconciles the name SUDO_USER claims with the uid sudo was
// verifiably run by. The name is kept unless it demonstrably is not that uid's.
// For an account that neither lookup knows, as with LDAP and a static binary,
// the name is as the environment gave it and only the uid is verified.
func accountName(claimed string, uid int) string {
	id := strconv.Itoa(uid)
	named, namedErr := user.Lookup(claimed)
	if namedErr == nil && named.Uid == id {
		return claimed
	}
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	if namedErr == nil {
		return "#" + id // the claimed name is somebody else's
	}
	return claimed
}

// ApplyAuthInfo records what sshd reported and, for a verified certificate,
// names the human in submituser. An unverified certificate names nobody: the
// record carries its claims under logsh_unverified_* keys only.
//
// The same correction ApplyNesting makes under sudo, for the same reason: the
// session RUNS as root, but a person authenticated it, and a record naming root
// in both fields cannot answer the only question anybody asks of it. Under a
// certificate that person is the key ID.
//
// SubmitUID is deliberately NOT changed. There is no local uid for
// jsmith@CORP.EXAMPLE.COM, so the numeric ids go on describing the process while
// the name describes the authenticated identity. This is a real asymmetry with
// sudo's records, where submituid is the invoking human's uid, and consumers
// joining on submituid must not read it as identifying a person.
//
// A PolicyOnly session is not stamped at all: m.Info stays zero and SubmitUser
// is untouched, so the record equals the pre-credential login-shell record.
func (m *SessionMeta) ApplyAuthInfo(info SessionInfo, stripRealms []string) {
	if info.PolicyOnly {
		return
	}
	info.SSHCommand = truncateForRecord(info.SSHCommand)
	m.Info = info

	// Only submituser is shortened. m.Info keeps the key ID exactly as the
	// certificate carried it, so logsh_cert_keyid still reports the realm and
	// nothing about the authenticated identity becomes unrecoverable.
	if info.Auth.Method == AuthMethodCert && info.Auth.Verified && info.Auth.KeyID != "" {
		m.SubmitUser = stripRealm(info.Auth.KeyID, stripRealms)
	}
}

// authInfoMessages describes the session's credential. An unverified
// certificate is only a claim, so its key ID, serial, CA and validity are sent
// under names that no reader can take for attribution.
func authInfoMessages(a AuthInfo) []*pb.InfoMessage {
	if a.Method == "" {
		return nil
	}
	method, prefix := a.Method, "logsh_cert_"
	unverified := a.Method == AuthMethodCert && !a.Verified
	if unverified {
		method, prefix = AuthMethodCertUnverified, "logsh_unverified_cert_"
	}
	msgs := []*pb.InfoMessage{strInfo("logsh_auth_method", method)}
	if a.KeyID != "" {
		msgs = append(msgs, strInfo(prefix+"keyid", a.KeyID))
	}
	if a.Serial != 0 {
		// A string, not a numval: serials are uint64 and numInfo takes int64, so
		// a serial past 2^63 would silently wrap into a negative number.
		msgs = append(msgs, strInfo(prefix+"serial", strconv.FormatUint(a.Serial, 10)))
	}
	if a.CAFingerprint != "" {
		msgs = append(msgs, strInfo(prefix+"ca", a.CAFingerprint))
	}
	if a.Method == AuthMethodCert {
		msgs = append(msgs,
			strInfo(prefix+"valid_after", certTime(a.ValidAfter, 0, "always")),
			strInfo(prefix+"valid_before", certTime(a.ValidBefore, ssh.CertTimeInfinity, "forever")))
	}
	if unverified {
		return msgs
	}
	if a.KeyFingerprint != "" {
		msgs = append(msgs, strInfo("logsh_auth_key", a.KeyFingerprint))
	}
	if len(a.Principals) > 0 {
		msgs = append(msgs, &pb.InfoMessage{Key: "logsh_cert_principals", Value: &pb.InfoMessage_Strlistval{
			Strlistval: &pb.InfoMessage_StringList{Strings: a.Principals},
		}})
	}
	return msgs
}

// certTime writes one bound of a certificate's validity: the word for no bound,
// the time in UTC, or the number itself where that is no time RFC 3339 can
// write.
func certTime(seconds, unbounded uint64, word string) string {
	// The last second of the year 9999.
	const latest = 253402300799
	switch {
	case seconds == unbounded:
		return word
	case seconds > latest:
		return strconv.FormatUint(seconds, 10)
	}
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}

// stripRealm removes a trailing Kerberos realm from a certificate key ID when
// that realm is one the operator listed, and returns keyID unchanged otherwise.
//
// Restricted to listed realms rather than stripping any: submituser reads as a
// username, and turning an unrecognised principal into a bare one would let a
// certificate issued under a realm this host never expected land in the record
// looking like a local account. An unfamiliar realm is exactly the detail worth
// keeping visible.
//
// The realm is whatever follows the LAST "@", so an instance -- jsmith/admin --
// survives, and matching is case-insensitive because a realm is conventionally
// upper case and a config written in lower case means the same realm.
func stripRealm(keyID string, realms []string) string {
	at := strings.LastIndex(keyID, "@")
	// No realm, or nothing before it: an empty submituser answers no question
	// that the full key ID does not answer better.
	if at <= 0 {
		return keyID
	}
	for _, r := range realms {
		if strings.EqualFold(keyID[at+1:], r) {
			return keyID[:at]
		}
	}
	return keyID
}

// cutText returns the longest prefix of s that is at most n bytes and does not
// end inside a UTF-8 character. Shortening valid UTF-8 therefore leaves valid
// UTF-8. Bytes that are not part of a character are kept as they are, since a
// recorded value is whatever the user supplied. n must be less than len(s).
func cutText(s string, n int) string {
	for start := n - 1; start >= 0 && start > n-utf8.UTFMax; start-- {
		// An encoding error has size 1, so only a whole character can reach
		// past n.
		if _, size := utf8.DecodeRuneInString(s[start:]); size > n-start {
			return s[:start]
		}
	}
	return s[:n]
}

// truncateForRecord bounds an attacker-controlled string, visibly.
//
// SSH_ORIGINAL_COMMAND has no length limit worth relying on, and this value goes
// into every session record. The budget is the command log's, so one over-long
// value cannot be recorded two different ways by the two paths.
func truncateForRecord(s string) string {
	if len(s) <= DefaultCommandLogMaxLen {
		return s
	}
	return cutText(s, DefaultCommandLogMaxLen-len("...")) + "..."
}

func strInfo(key, val string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: val}}
}

func numInfo(key string, val int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numval{Numval: val}}
}

// InfoMessages renders the metadata in the encoding sudo itself uses: names as
// strval, ids and dimensions as numval, argv as a string list. The server
// coerces either scalar form to a string, but matching C keeps a transcript
// recorded here byte-comparable with one recorded by sudo.
func (m SessionMeta) InfoMessages() []*pb.InfoMessage {
	msgs := []*pb.InfoMessage{
		strInfo("submituser", m.SubmitUser),
		numInfo("submituid", int64(m.SubmitUID)),
		strInfo("submitgroup", m.SubmitGroup),
		numInfo("submitgid", int64(m.SubmitGID)),
		strInfo("submithost", m.Host),
		strInfo("submitcwd", m.Cwd),

		strInfo("runuser", m.User),
		numInfo("runuid", int64(m.UID)),
		strInfo("rungroup", m.Group),
		numInfo("rungid", int64(m.GID)),
		strInfo("runcwd", m.Cwd),
		strInfo("runhome", m.Home),

		strInfo("ttyname", m.TTYName),

		strInfo("command", m.Command),
		// internal/storage copies every info key into log.json, so this lands in
		// the recorded session's metadata without needing server-side support.
		strInfo("logsh_session", m.SessionID),
		strInfo("logsh_nested", m.Nested),
		strInfo("logsh_parent_session", m.ParentSession),
		{Key: "runargv", Value: &pb.InfoMessage_Strlistval{
			Strlistval: &pb.InfoMessage_StringList{Strings: m.Argv},
		}},
	}

	// Both are appended rather than listed above because an absent value must be
	// OMITTED, not sent empty: the server copies every key it receives straight
	// into log.json, so an empty string would write `"source": ""` and assert
	// that the recorder is unknown rather than that it was not determined. C
	// omits optional scalars whose struct member is NULL for the same reason
	// (IOLOG-023).
	// lines and columns are OMITTED when the terminal did not report a size,
	// rather than sent as zero.
	//
	// Zero is not a neutral value here: sudoreplay refuses a session recorded as
	// 0x0, silently, exiting 1 with no message and replaying nothing. A capture
	// from a pty whose size was never set -- which is what a terminal that fails
	// TIOCGWINSZ leaves us with -- was therefore unplayable, and gave no clue
	// why. Leaving the keys out instead lets the server apply the same 24x80 it
	// uses for any client that omits them, which is what C seeds evlog with
	// before parsing info messages (logsrvd/iolog_writer.c:167-168). A default
	// that makes the recording playable beats an honest zero that makes it
	// unreadable.
	if m.Rows > 0 {
		msgs = append(msgs, numInfo("lines", int64(m.Rows)))
	}
	if m.Cols > 0 {
		msgs = append(msgs, numInfo("columns", int64(m.Cols)))
	}

	if m.Source != "" {
		msgs = append(msgs, strInfo("source", m.Source))
	}
	if m.SudoClaim != "" {
		msgs = append(msgs, strInfo("logsh_unverified_sudo_user", m.SudoClaim))
	}
	if len(m.RunEnv) > 0 {
		msgs = append(msgs, &pb.InfoMessage{Key: "runenv", Value: &pb.InfoMessage_Strlistval{
			Strlistval: &pb.InfoMessage_StringList{Strings: m.RunEnv},
		}})
	}

	// Attribution. Each key is OMITTED when unset, for the same reason `source`
	// is: the server copies every key it receives into log.json, so an empty
	// value asserts "determined to be nothing" rather than "not determined".
	msgs = append(msgs, authInfoMessages(m.Info.Auth)...)
	if m.Info.SSHCommand != "" {
		msgs = append(msgs, strInfo("logsh_ssh_command", m.Info.SSHCommand))
	}
	if m.Info.SSHClient != "" {
		msgs = append(msgs, strInfo("logsh_ssh_client", m.Info.SSHClient))
	}

	// submitenv is sent ALWAYS, and always empty. That is the opposite rule to
	// the two above, deliberately: they are omitted when unknown, whereas this
	// is a positive statement that no submit environment was recorded. C writes
	// all three arrays into log.json (IOLOG-023), so a consumer walking that
	// field set finds submitenv present and empty rather than having to guess
	// whether an absent key means "empty" or "this recorder does not send it".
	//
	// logsh has no separate submit environment to record in any case: it is the
	// login shell, so the environment it is exec'd with IS the session's. Under
	// sudo the submitter's environment belonged to a process that has already
	// been replaced, and sudo's own env_reset means what survives is not that
	// environment anyway.
	msgs = append(msgs, &pb.InfoMessage{Key: "submitenv", Value: &pb.InfoMessage_Strlistval{
		Strlistval: &pb.InfoMessage_StringList{Strings: []string{}},
	}})
	return msgs
}

// Recorder streams one session to the log server.
//
// All methods are safe for concurrent use: the ttyin and ttyout relay directions
// run on separate goroutines and both send. The mutex covers the delay
// computation as well as the write, because a delay is a delta from the previous
// event -- computing it outside the lock would let two events interleave and
// produce a transcript whose timings do not add up.
type Recorder struct {
	sink  Sink
	cfg   *Config
	start time.Time

	mu   sync.Mutex
	last time.Time // when the previous event was sent
	sent bool      // an ExitMessage has been sent; further events are dropped
	// elapsed is the running sum of the delays sent so far, which is exactly the
	// clock the server accumulates and reports back in commit points. It is what
	// tells the FINAL commit point apart from the interim ones the server emits
	// during a session -- see logsrvclient.ReadCommitAtLeast.
	elapsed time.Duration

	logID string
	// info describes the session, for the alerts raised against it.
	info []*pb.InfoMessage

	// failure is the first error that kept something out of the record.
	// failed is closed once it is set.
	failMu  sync.Mutex
	failed  chan struct{}
	failure error
	// reported is set once the failure has been alerted and the user told.
	reported bool
}

// ErrFailureReported marks an error for a recording failure that was alerted,
// and shown to the user, when it happened: a caller need not say it again.
var ErrFailureReported = errors.New("recording failure already reported")

// newRecorder wraps a sink that has accepted the session.
func newRecorder(sink Sink, cfg *Config, start time.Time, logID string, accept *pb.ClientMessage) *Recorder {
	r := &Recorder{sink: sink, cfg: cfg, start: start, last: start, logID: logID,
		info: accept.GetAcceptMsg().GetInfoMsgs()}
	if s, ok := sink.(interface {
		onFailure(func(error) *pb.ClientMessage)
	}); ok {
		s.onFailure(func(err error) *pb.ClientMessage {
			r.fail(err)
			return r.gapMarker(err)
		})
	}
	return r
}

// Failed is closed as soon as anything could not be recorded.
func (r *Recorder) Failed() <-chan struct{} {
	r.failMu.Lock()
	defer r.failMu.Unlock()
	if r.failed == nil {
		r.failed = make(chan struct{})
	}
	return r.failed
}

// Err is the first recording failure, or nil.
func (r *Recorder) Err() error {
	r.failMu.Lock()
	defer r.failMu.Unlock()
	return r.failure
}

func (r *Recorder) fail(err error) {
	r.Failed() // make the channel
	r.failMu.Lock()
	defer r.failMu.Unlock()
	if r.failure == nil {
		r.failure = err
		close(r.failed)
	}
}

// conclude is what a runner returns for a session that ended with o and err:
// under fail_closed, one that lost part of its record is never a success.
func (r *Recorder) conclude(o Outcome, err error) (Outcome, error) {
	r.failMu.Lock()
	failure, reported := r.failure, r.reported
	r.failMu.Unlock()
	if failure != nil && o.ExitCode == 0 && r.cfg.FailClosed {
		o.ExitCode = 1
	}
	if err != nil && reported {
		// Whether what was left of the record got through is still worth knowing.
		expiryAuditf(syslog.LOG_WARNING, "session ended after the recording failure: %v", err)
		err = fmt.Errorf("%w: %w", ErrFailureReported, err)
	}
	return o, err
}

func (r *Recorder) markReported() {
	r.failMu.Lock()
	defer r.failMu.Unlock()
	r.reported = true
}

// check is for the callers of TTYOut and its like, which carry on whatever the
// error: it is acted on by whoever watches Failed.
func (r *Recorder) check(err error) {
	if err != nil {
		r.fail(err)
	}
}

func (r *Recorder) alertMessage(reason string) *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
		AlertTime: timeSpec(time.Now()),
		Reason:    reason,
		InfoMsgs:  r.info,
	}}}
}

// gapMarker is the alert that says a record has a gap. It is written when there
// may be hardly any room left, so it is kept small: the fault without the
// paths, and of the session only what a server requires of an alert that says
// whose it is.
func (r *Recorder) gapMarker(cause error) *pb.ClientMessage {
	reason := "recording failed, this record is incomplete"
	if errno, ok := errors.AsType[syscall.Errno](cause); ok {
		reason += ": " + errno.Error()
	}
	marker := r.alertMessage(reason)
	var identity []*pb.InfoMessage
	for _, info := range r.info {
		switch info.GetKey() {
		case "submituser", "submithost", "runuser", "command":
			identity = append(identity, info)
		}
	}
	marker.GetAlertMsg().InfoMsgs = identity
	return marker
}

// StartRecorder opens a sink for the session and delivers its AcceptMessage.
//
// expect_iobufs is true here because this is an interactive transcript. That
// choice is what makes the log id meaningful: an I/O session is acknowledged
// with one, while an event-only session is never acknowledged at all. See
// logsrvclient.ReadAck.
func StartRecorder(ctx context.Context, cfg *Config, meta SessionMeta) (*Recorder, error) {
	sink, err := OpenSink(ctx, cfg)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		SubmitTime:   timeSpec(now),
		InfoMsgs:     meta.InfoMessages(),
		ExpectIobufs: true,
	}}}

	logID, err := sink.Start(ctx, accept)
	if err != nil {
		_ = sink.Close()
		return nil, err
	}

	return newRecorder(sink, cfg, now, logID, accept), nil
}

// Alert records that something happened to the session itself, as opposed to
// something it did. Like every event, it is dropped once the exit is recorded.
func (r *Recorder) Alert(reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sent {
		return nil
	}
	// An alert has no delay: it takes no part in the elapsed clock.
	return r.sink.Send(r.alertMessage(reason))
}

// LogID is the server-assigned identifier for this session.
func (r *Recorder) LogID() string { return r.logID }

func timeSpec(t time.Time) *pb.TimeSpec {
	return &pb.TimeSpec{TvSec: t.Unix(), TvNsec: int32(t.Nanosecond())}
}

func durationSpec(d time.Duration) *pb.TimeSpec {
	if d < 0 {
		d = 0
	}
	return &pb.TimeSpec{TvSec: int64(d / time.Second), TvNsec: int32(d % time.Second)}
}

// send writes one message, stamping it with the delay since the previous event.
//
// Under fail_closed it returns only once the message is written, so that the
// caller passes on no byte whose record might still fail. Otherwise the message
// is queued, and a failure is found out later.
func (r *Recorder) send(build func(delay *pb.TimeSpec) *pb.ClientMessage) error {
	confirm, err := r.queue(build)
	if err != nil || confirm == nil {
		return err
	}
	return confirm()
}

// queue puts the message in order. It does not wait for the write, which would
// make the other streams wait behind r.mu: confirm does, where it is wanted.
func (r *Recorder) queue(build func(delay *pb.TimeSpec) *pb.ClientMessage) (confirm func() error, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sent {
		return nil, nil
	}
	now := time.Now()
	// Clamped: a backwards clock step would otherwise make the elapsed total
	// disagree with the server's, and the final commit point would never match.
	delta := max(now.Sub(r.last), 0)
	msg := build(durationSpec(delta))
	r.last = now
	r.elapsed += delta
	if q, ok := r.sink.(interface {
		queue(*pb.ClientMessage) (func() error, error)
	}); ok && r.cfg.FailClosed {
		return q.queue(msg)
	}
	return nil, r.sink.Send(msg)
}

// TTYOut records terminal output.
func (r *Recorder) TTYOut(data []byte) error {
	if !r.cfg.LogTTYOut || len(data) == 0 {
		return nil
	}
	buf := append([]byte(nil), data...)
	return r.send(func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyoutBuf{
			TtyoutBuf: &pb.IoBuffer{Delay: d, Data: buf},
		}}
	})
}

// TTYIn records terminal input.
//
// Off by default, and worth restating why that default means less than it looks:
// terminal echo puts nearly every keystroke into the ttyout stream anyway.
// Disabling ttyin protects only the moments echo is off, which is to say
// password prompts -- which the SERVER additionally masks on its own, by
// watching ttyout for a prompt and starring out the ttyin that follows.
func (r *Recorder) TTYIn(data []byte) error {
	if !r.cfg.LogTTYIn || len(data) == 0 {
		return nil
	}
	buf := append([]byte(nil), data...)
	return r.send(func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_TtyinBuf{
			TtyinBuf: &pb.IoBuffer{Delay: d, Data: buf},
		}}
	})
}

// WinSize records a terminal resize.
func (r *Recorder) WinSize(s WinSize) error {
	return r.send(func(d *pb.TimeSpec) *pb.ClientMessage {
		return &pb.ClientMessage{Type: &pb.ClientMessage_WinsizeEvent{
			WinsizeEvent: &pb.ChangeWindowSize{Delay: d, Rows: int32(s.Rows), Cols: int32(s.Cols)},
		}}
	})
}

// Exit sends the ExitMessage and waits for a commit point covering the whole
// session.
//
// Waiting matters: a commit point is the server's statement that everything up
// to that elapsed time is durable. Returning without one would let logsh exit,
// and sshd tear the connection down, while the transcript was still only in the
// server's memory.
//
// KNOWN RESIDUAL GAP, and it is small but real. The server emits a commit point
// on the first I/O event and every ACK_FREQUENCY after, then one more after
// processing the exit. When no time passes between the last output and the exit
// -- a shell that prints once and returns -- the interim commit point already
// covers the full elapsed clock, so it is indistinguishable from the final one
// by the only field the protocol gives us. Exit can therefore return on the
// interim one.
//
// What that costs is bounded: the TRANSCRIPT is durable either way, because the
// commit point that was accepted covers all of the I/O. Only the exit metadata
// -- exit_value, run_time, signal -- may be lost, and only if the daemon dies in
// the sub-millisecond window between the two. Closing it properly means draining
// server messages concurrently for the whole session, the way sudo's event loop
// does, which is a lot of machinery for that window in a login shell.
func (r *Recorder) Exit(ctx context.Context, code int, signal string, coreDumped bool) error {
	r.mu.Lock()
	if r.sent {
		r.mu.Unlock()
		return nil
	}
	exit := &pb.ClientMessage{Type: &pb.ClientMessage_ExitMsg{ExitMsg: &pb.ExitMessage{
		RunTime:    durationSpec(time.Since(r.start)),
		ExitValue:  int32(code),
		Signal:     signal,
		DumpedCore: coreDumped,
	}}}
	r.sent = true
	r.mu.Unlock()

	if err := r.sink.Send(exit); err != nil {
		return fmt.Errorf("send ExitMessage: %w", err)
	}

	r.mu.Lock()
	elapsed := r.elapsed
	r.mu.Unlock()
	// What ends ctx here is the certificate running out, which ends the shell
	// and not the record of it: the session is still closed and delivered,
	// within the bounds delivery always has.
	err := r.sink.Finish(context.WithoutCancel(ctx), elapsed)
	// Delivery that failed leaves the record whole. A journal that may not be
	// on disk does not.
	if errors.Is(err, ErrRecordNotDurable) {
		r.fail(err)
	}
	// A failure found only now, while the record was being finished, has had
	// nobody watching for it.
	r.failMu.Lock()
	failure, reported := r.failure, r.reported
	r.failMu.Unlock()
	if failure != nil && !reported {
		recordingAlert("session recording failed while the record was being finished: " + failure.Error())
	}
	return err
}

// Close releases the sink. Safe to call after Exit.
func (r *Recorder) Close() error { return r.sink.Close() }

// release is Close for a runner, whose session is over either way.
func (r *Recorder) release() {
	if err := r.Close(); err != nil {
		expiryAuditf(syslog.LOG_WARNING, "closing the session recorder: %v", err)
	}
}

// hostsPath is the static name table, consulted before DNS to match the
// "hosts: files dns" order of a default nsswitch.conf.
const hostsPath = "/etc/hosts"

// fqdnTimeout bounds the DNS fallback in hostFQDN. logsh sits in the login
// path, so this is the longest a login may ever wait for a name to be
// qualified; on expiry the short name is reported instead.
const fqdnTimeout = time.Second

// hostFQDN qualifies the kernel's node name for submithost, which sudo fills
// from ctx->user.host -- the fully qualified name when sudoers sets fqdn.
// os.Hostname returns gethostname(2), which on most hosts is the short name.
//
// It cannot fail. A session recorded against a short name is worse than one
// recorded against an FQDN, but both are enormously better than a login
// refused or stalled because a name would not resolve, so every failure path
// returns the name we started with.
func hostFQDN(short string) string {
	if short == "" || strings.Contains(short, ".") {
		return short // already qualified: no lookup, no login-path latency
	}
	if b, err := os.ReadFile(hostsPath); err == nil {
		if fq := canonicalFromHosts(b, short); fq != "" {
			return fq
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), fqdnTimeout)
	defer cancel()
	cname, err := net.DefaultResolver.LookupCNAME(ctx, short)
	if err != nil {
		return short
	}
	if cname = strings.TrimSuffix(cname, "."); strings.Contains(cname, ".") {
		return cname
	}
	return short
}

// canonicalFromHosts returns the canonical name -- the first one on the line --
// of the hosts entry that lists short among its names, or "" when there is no
// such entry or its canonical name is itself unqualified.
//
// This file is parsed directly because Go's pure resolver, which is all a
// static binary gets, never consults it for a name: LookupCNAME queries DNS,
// and a reverse lookup yields whichever name is registered first for the
// address -- "localhost" for the loopback line that commonly carries a host's
// own FQDN -- rather than the host's own. glibc's files backend returns
// exactly what this returns, so reading it keeps a static logsh reporting the
// name sudo would report on the same machine.
//
// First match wins, as it does in glibc. Scanning on for a qualified name
// after an unqualified match would let one host's entry supply another host's
// canonical name, which in an audit record is worse than reporting the short
// name and letting DNS have its turn.
func canonicalFromHosts(hosts []byte, short string) string {
	for line := range strings.Lines(string(hosts)) {
		if i := strings.IndexByte(line, '#'); i != -1 {
			line = line[:i]
		}
		// An entry is an address followed by one or more names, the first of
		// which is canonical; anything shorter carries no name to match.
		names := strings.Fields(line)
		if len(names) < 2 {
			continue
		}
		names = names[1:]
		for _, n := range names {
			if strings.EqualFold(n, short) {
				if strings.Contains(names[0], ".") {
					return names[0]
				}
				return ""
			}
		}
	}
	return ""
}
