// SPDX-License-Identifier: Apache-2.0
// Filename: cmd/logsh/entry.go
package main

import (
	"fmt"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"sudosrv/internal/logshell"
)

// sessionInfoFromEnv gathers what sshd told us about this session.
//
// Every field is optional and no failure here is fatal. Attribution failure
// warns and proceeds: an unattributed recording is enormously better than a
// refused login, and putting a file sshd wrote on the critical path of every
// root login is exactly the fragility this design avoids elsewhere.
func sessionInfoFromEnv(cfg *logshell.Config, caOwner uint32) logshell.SessionInfo {
	info := logshell.SessionInfo{SSHCommand: os.Getenv("SSH_ORIGINAL_COMMAND")}

	// SSH_CONNECTION is "<client ip> <client port> <server ip> <server port>".
	// Only the client half is kept: the server half is this host, which the
	// record already names. Indexing is guarded because the shape of this value
	// is sshd's promise, not ours to assume.
	if fields := strings.Fields(os.Getenv("SSH_CONNECTION")); len(fields) >= 2 {
		info.SSHClient = fields[0] + " " + fields[1]
	}

	auth, err := logshell.ReadAuthInfo(os.Getenv("SSH_USER_AUTH"))
	if err != nil {
		logshell.Alertf(syslog.LOG_CRIT,
			"no usable SSH_USER_AUTH (%v): this SSH session will be recorded without "+
				"certificate attribution or expiry enforcement. Is ExposeAuthInfo enabled?", err)
		return info
	}
	if auth.Method == logshell.AuthMethodKey {
		// Under the certificate design this is the break-glass account or a key
		// the fallback audit missed. Worth saying out loud, not just recording.
		logshell.Alertf(syslog.LOG_CRIT,
			"SSH session authenticated by a plain key (%s), not a certificate: "+
				"no human is named in this session's credential", auth.KeyFingerprint)
	}
	if err := cfg.VerifyAuthInfo(&auth, caOwner); err != nil {
		logshell.Alertf(syslog.LOG_CRIT,
			"SSH certificate claiming key ID %q is not verified (%v): this session is "+
				"recorded as unverified and attributed to nobody", auth.KeyID, err)
	}
	info.Auth = auth
	return info
}

// policyInfoFromEnv is the login-shell counterpart of sessionInfoFromEnv.
//
// A login shell runs with an environment the user controls entirely (su without
// a dash keeps it), and ParseAuthInfo does not verify certificate signatures, so
// whatever SSH_USER_AUTH names may be forged. The result is therefore marked
// PolicyOnly: it can restrict the session (certificate expiry, renewal) but
// ApplyAuthInfo will not attribute the record to it. SSH_CONNECTION and
// SSH_ORIGINAL_COMMAND are deliberately not read.
//
// Every failure returns the zero value silently. The CRIT alerts in
// sessionInfoFromEnv were written for the forced-command certificate design and
// would fire on every ordinary login here (no ExposeAuthInfo, plain keys,
// password logins).
func policyInfoFromEnv() logshell.SessionInfo {
	path := os.Getenv("SSH_USER_AUTH")
	if path == "" {
		return logshell.SessionInfo{}
	}
	auth, err := logshell.ReadAuthInfo(path)
	if err != nil {
		return logshell.SessionInfo{}
	}
	return logshell.SessionInfo{Auth: auth, PolicyOnly: true}
}

// runForceCommand is the path taken when sshd runs logsh as a forced command.
//
// REVIEW THIS AS SECURITY-RELEVANT CODE. It runs before anything else in the
// session, on a command string the client chose. A bug here is either a lockout
// or an unrecorded root session.
//
// Every path below ends in exec-a-resolved-target or refuse(). There is no
// fall-through: a forced command that returns 0 without exec'ing anything hands
// the client a session that nothing recorded.
//
// cfg is a parameter rather than a path this function loads itself: acquiring
// it -- via logshell.Load, which enforces logshell.RequiredOwnerUID -- is run's
// job, before runForceCommand is ever called, and unusable says why cfg is the
// fallback when that failed. This function TRUSTS cfg without re-checking
// ownership, because run is the only production caller and obtained cfg through
// that gate. A test may hand it a config built with
// logshell.LoadUnchecked instead, which validates content but skips the gate --
// deliberately, since exercising routing here is not exercising the
// authentication path's file-selection decision, and an unprivileged test
// process cannot manufacture a root-owned file to satisfy Load in the first
// place (chown to a uid you do not hold requires CAP_CHOWN). There is
// deliberately NO environment override anywhere in this chain: this runs with
// an environment the client influences, at the start of a root session, and the
// file main loads decides both which binary gets exec'd and whether the session
// is recorded at all.
func runForceCommand(cfg *logshell.Config, unusable string) int {
	// Read the credential before anything else: sshd removes the file at session
	// end, and every later moment is another chance for it to be gone.
	info := sessionInfoFromEnv(cfg, logshell.RequiredOwnerUID)

	target := cfg.ForceCommand.Resolve(info.SSHCommand)

	uid := os.Getuid()
	username := lookupUsername(uid)

	// The interactive and default routes run the account's own shell, which
	// routing does not resolve. An exec or command route named its own program.
	if target.NeedsShell() {
		shell, shellErr := cfg.ResolveEntryShell(logshell.PasswdPath, username, uid)
		if shellErr != nil {
			// Distinct from every other failure: there is no shell to fall back
			// to, so neither fail-open nor break-glass can rescue this. sshd
			// would equally have failed to exec this entry. Same treatment
			// runShell gives an unresolvable shell.
			if unusable != "" {
				return refuse(cfg, nil, fmt.Sprintf("%s; cannot resolve a shell: %v", unusable, shellErr))
			}
			logshell.Alertf(syslog.LOG_ERR, "cannot resolve a shell: %v", shellErr)
			return exitConfig
		}
		target.Path = shell
	}

	tgt := targetFromRoute(target)

	return runSession(session{
		Config:   cfg,
		Unusable: unusable,
		Target:   tgt,
		// The route's argv, expressed as an Invocation so the recorders build
		// argv[0] the one way ChildArgv0 knows.
		Invocation: logshell.Invocation{
			Name:       filepath.Base(tgt.path),
			LoginShell: target.Kind == logshell.RouteInteractive,
			Args:       tgt.args,
		},
		Info:       info,
		Unrecorded: target.Unrecorded,
		// Under sshd nothing above us is recording, so this is normally
		// NestedNone and NestedMode returns "record" -- the same branch this
		// path took before it shared a runner. "Normally" is doing real work:
		// DetectNesting walks process ancestry, so an sshd itself started under
		// a process named `sudo` reports NestedSudo instead. That still maps to
		// "record" unless nested_sessions has also been set away from its
		// default, which is why the refactor changes nothing in any shipped
		// configuration rather than in every conceivable one. Consulting
		// it anyway is what makes a logsh-entry that somehow ran inside another
		// logsh skip rather than capture the same bytes a second time.
		Nesting:  logshell.DetectNesting(),
		UID:      uid,
		Username: username,
		Kind:     kindForceCommand,
	})
}
