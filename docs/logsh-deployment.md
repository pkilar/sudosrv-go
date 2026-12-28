# Deploying logsh

`logsh` is a recording login shell. Setting it as an account's shell in
`/etc/passwd` makes that account's sessions record to a sudosrv log server, in
the same sudoreplay-compatible format sudo produces.

It is also the only component in this repository that can lock an administrator
out of a host. Read the rollout section before deploying to anything you cannot
walk up to.

There is a second, independent way to deploy it: attached to `sshd` as a
`ForceCommand`, which records sessions that authenticate **as root** without
touching root's `/etc/passwd` entry. That is a different set of trade-offs and
has its own runbook — see
[logsh-forcecommand.md](logsh-forcecommand.md). The two can coexist.

Terminal certificate-expiration notices default to reminders at `1h,15m,5m,1m`
and timestamps in UTC. Set `session_expiration_timezone: local` in
`/etc/logsh/logsh.yaml` to use the server's timezone, or
`session_expiration_reminders: ""` to keep only the startup banner. Reminders
whose thresholds have already passed at login are skipped.

SSH certificates can opt sessions into forced termination at expiry with the
empty-valued `terminate-on-cert-expiry@cerberus` extension. Set `ExposeAuthInfo yes`
in sshd for either deployment; see the
[certificate expiry instructions](logsh-forcecommand.md#terminate-sessions-when-their-certificate-expires)
for issuance, enforcement and scope.

Renewable certificates additionally carry `permit-session-renewal@cerberus`.
The updated Cerberus client lets users run `cssh --extend` inside the connected
shell, with no account, host or session ID arguments. See
[session renewal](logsh-forcecommand.md#extending-the-connected-session) for the
client helper and SSH Unix-socket forwarding setup.

---

## What it does and does not record

**Records:** interactive SSH sessions, local console logins, `su -`, `sudo -i` —
anything that execs the shell named in the account's passwd entry. Sessions
without a terminal (`ssh -T host`, `ssh host bash`, `ssh host cmd`, scp, rsync,
git-over-ssh) have their stdin, stdout and stderr recorded. As a login shell that
includes every transferred byte, and sftp where sshd runs an external
`sftp-server` through the shell. Forced-command deployments record routed programs
too, and can set `record: false` on a route to keep a transfer program's session as
[metadata only](logsh-forcecommand.md#7-what-gets-recorded), which also lists what
capture costs.

**Routes written for an earlier release are now recorded.** No routed command's
streams used to be recorded. Add `record: false` to a route for a bulk transfer
program if you want it to stay that way, and never to one for a shell or
`git-shell`.

**A configuration from an earlier release may switch this off.** The example
`logsh.yaml` used to set `log_stdin`, `log_stdout` and `log_stderr` to `false`, and
an upgrade does not replace your file. Those lines keep their meaning, so a shell
with no terminal stays unrecorded until you delete them. `logsh -validate` warns
while they are there. Before deleting them, check the log store has room.

**Does not record:**

- **sftp via `internal-sftp`** — no shell is exec'd, so logsh never runs. Not
  broken, invisible. Audit file transfer some other way if you need it.
- **Port forwards and tunnels** — `ssh -N`, `-L`, `-R`, `-D`, agent forwarding.
  A tunnel to a production database is a real exfiltration path this cannot see.
- **Anything not reached through a login shell** — cron, systemd units, `at`,
  `docker exec`, `kubectl exec`.
- **Syscall-level activity.** This is a terminal recorder, not auditd.

**`log_ttyin: false` does not mean "we do not record what you type."** Terminal
echo puts nearly every keystroke into the `ttyout` stream regardless. Disabling
ttyin protects only the moments echo is off — password prompts. Any notice you
show users must say this; claiming otherwise is a promise the software does not
keep.

**A known regression, inherent to every second-PTY recorder** (`tlog`,
`script(1)`, and sudo-inside-SSH all share it): sshd emits `SSH_MSG_IGNORE`
padding against keystroke-timing traffic analysis only while the PTY has `ECHO`
off *and* `ICANON` on (`channels.c:2339-2352`). Raw mode clears both, so that
countermeasure silently stops firing for the whole session. There is no
recorder-level fix.

**root can turn it off.** root can edit `/etc/passwd`. The act is recorded if
recording is up when it happens, and relay mode makes after-the-fact log
tampering hard, but this is an accountability control, not containment — the same
property sudo has.

### What the session record carries

Alongside the identity, tty and command fields sudo also sends, each session's
`log.json` gets:

| Key | Value |
|---|---|
| `source` | Path to the logsh binary that recorded the session. A host can hold sessions written by both sudo and logsh; this is what tells them apart. It is the resolved binary, not the `lbash` symlink — that name is a property of the account. |
| `runenv` | `TZ=<zone>` only. |
| `submitenv` | Always present, always empty. logsh has no separate submit environment: it *is* the login shell, so the environment it is exec'd with is the session's. The key is sent so a consumer walking C's field set finds it, rather than having to guess whether an absent key means "empty" or "this recorder does not send it". |
| `logsh_session` | logsh's own session UUID, which the command log stamps on every line. |
| `logsh_nested`, `logsh_parent_session` | The enclosing recorder, if any. |
| `logsh_unverified_sudo_user` | A `SUDO_USER` that could not be verified, or did not match the uid sudo was run by. Absent otherwise. See [Nested sessions](#nested-sessions-sudo--i-and-friends). |

**`runenv` is deliberately not the whole environment.** sudo can be configured
to log it, and doing so here would be a privacy regression rather than a
feature: an interactive login environment routinely carries API tokens, agent
sockets and proxy credentials, and the transcript is written to a log store with
a wider audience than the session had. TZ is there because without it every
timestamp in a replay renders in whatever timezone the person replaying it
happens to be in, which is a real problem when reconstructing an incident across
sites.

**Values are recorded byte for byte.** File names, arguments and environment
values need not be UTF-8, and logsh sends them as they are, as sudo does; bytes
that are not UTF-8 never stop a session being recorded. Two values are
shortened when long, and both are cut between characters rather than inside
one: `logsh_ssh_command` is kept to 960 bytes and then ends in `...`, and a
command log record is kept to `command_log.max_len` bytes by cutting out its
middle: its beginning and end are kept around `...[truncated, N bytes]...`,
where `N` is its full length. The command log shows `#`, `;`, control characters
and bytes that are not UTF-8 as octal escapes: `#043`, `#073`, `#012`, `#377`.

`TZ` is passed through verbatim when the session has it set, including the empty
value POSIX defines as UTC. When it is unset the value is *derived* — the
`/etc/localtime` symlink target, then `/etc/timezone`, then the zone
abbreviation — so the entry is not strictly a copy of the environment. That is
intentional: the session still ran in a definite timezone, and a transcript
whose timestamps cannot be placed in one is materially harder to use as
evidence.

---

## Topology

Run a sudosrv in **relay mode on loopback** on each recorded host:

```
logsh (as the user) --127.0.0.1--> sudosrv relay (as root) --mTLS--> central sudosrv
```

logsh cannot safely hold a TLS client key: it runs as the logging-in user — it
is their login shell, exec'd after sshd drops privileges — so any key it could
read, that user could read, and use to forge or suppress audit records at the
central server. `server.tls_cert_file` and `server.tls_key_file` do not exist
as config keys; logsh never presents a client certificate. The local relay
holds the host credentials and the spool as root instead.

Leave `server.journal_directory` empty in that topology: the relay already
spools.

### What the loopback relay does not authenticate

**The loopback relay port is plaintext and unauthenticated: any local user can
submit sessions under any identity (forwarded upstream with the host's
credentials), or bind the port while the relay is down and swallow other users'
transcripts.** `submituser`, `runuser` and `command` in a session that came
through the relay are what the sender wrote.

logsh cannot authenticate itself to the relay: it presents no client
certificate, and could not keep one from the account it records. Two measures
narrow the exposure today.

**Make logsh verify the relay.** Serve TLS on loopback only, with a certificate
from a private CA whose subject alternative name is `IP:127.0.0.1`, and a key
that only the relay's account can read:

```yaml
# the relay: /etc/sudosrv/config.yaml
server:
  mode: relay
  listen_address: ""                      # no plaintext listener
  listen_address_tls: "127.0.0.1:30344"
  tls_cert_file: /etc/sudosrv/loopback.crt
  tls_key_file: /etc/sudosrv/loopback.key

# /etc/logsh/logsh.yaml
server:
  log_servers: ["127.0.0.1:30344(tls)"]
  ca_bundle: /etc/logsh/loopback-ca.pem   # readable by every recorded account
```

A program that takes the port while the relay is down then has no certificate
logsh accepts: the session is handled as [unrecordable](#failure-behaviour)
instead of being handed to it. This does nothing about who may submit, and the
port can still be held to keep the relay off it.

**Let only the accounts that must reach the relay connect to it.** With
nftables, matching the connecting socket's uid (here `root` and uids 1001 and
1002):

```
table inet logsh_relay {
    chain output {
        type filter hook output priority filter; policy accept;
        ip daddr 127.0.0.1 tcp dport 30344 meta skuid != { 0, 1001, 1002 } reject with tcp reset
    }
}
```

List every account in `record_users`: one that is left out cannot reach the
relay, so under `fail_closed` it cannot log in. To also stop another account
binding the port, use one below 1024, which needs the
`CAP_NET_BIND_SERVICE` drop-in described in `sudosrv.service`.

**What remains.** The accounts that are let through, which are the recorded ones
themselves, can still connect with a program of their own and submit sessions
under any identity. Closing that needs a recorder under another uid. Where the
identity on a record must be trustworthy, confirm it against evidence the
account cannot write, such as `sshd`'s authentication log or kernel audit.

---

## Upgrading from 0.3.x

**0.4.0 is a deliberate hard break in the `server:` block's syntax**, and
`/etc/logsh/logsh.yaml` is a conffile (`%config(noreplace)` / a `postinst`
conffile / a `.pacnew`-style backup): a package upgrade pairs the NEW binary
with the OLD config file, on every distribution this ships for. logsh refuses
rather than fails open, so pairing does not mean silent misbehaviour -- it
means every login to that host is refused.

Every key `removedKeyError` (`internal/logshell/config.go`) checks for, and
what replaces it:

| Old key (0.3.x) | Replacement (0.4.0) |
|---|---|
| `server.upstream_host` | `server.log_servers`, e.g. `["127.0.0.1"]` or `["host(tls)"]` |
| `server.use_tls` | the `"(tls)"` suffix on a `server.log_servers` entry, e.g. `["host(tls)"]` |
| `server.tls_skip_verify` | `server.verify: false` |
| `server.tls_cacert_file` | `server.ca_bundle` |
| `server.tls_cert_file` | nothing: logsh no longer presents a client certificate |
| `server.tls_key_file` | nothing: logsh no longer presents a client certificate |
| `server.tls_min_version` | nothing: the TLS floor is pinned at 1.3 |

**The package upgrade does not stop for this.** `%post` / `postinst` /
`post_upgrade` all run `logsh-install.sh verify` (`-validate` and
`-selftest`) against whatever config is already on disk and print a loud
warning naming every offending key above and its replacement -- but the
scriptlet only warns. It does not fail the transaction, so `dnf upgrade`,
`apt upgrade` and `pacman -Syu` all report success regardless, and an
unattended upgrade will not stop for this: there is no non-zero exit status
for automation to trip on, and a warning printed during a batch upgrade is
easy for nobody to read.

**The failure that actually blocks a login happens at the NEXT LOGIN on that
host, and that login is refused.** By the time anyone notices, the package is
already installed and every account switched to logsh is locked out, short
of the break-glass drill above.

**Get the order right: roll the converted `logsh.yaml` out AT OR BEFORE the
package upgrade, never after.** For a fleet, stage the new config to every
host first, confirm it took, and only then push the package.

**Check a host before and after:**

```sh
logsh -validate  # config + permissions; no session or server required
logsh -selftest  # also confirms server reachability and force_command routing
```

Run `-validate` against the OLD binary and the CANDIDATE new config before
rollout, and run it again -- along with `-selftest` -- immediately after the
package lands, to catch a host whose config slipped through unconverted.

---

## The configuration is read strictly

A file logsh cannot account for in full is unusable, not partly applied:

- an unknown key, at any level;
- a second YAML document (a `---` with anything after it);
- an empty file, or one holding only comments;
- a `record_users` that is absent or empty-handed (`record_users:` with
  nothing after it), or that has an empty entry;
- a `record_users` entry that could never name an account.

An entry is an account name (letters, digits, `_`, `-` and `.`, not starting
with `-`, with an optional final `$`) or a uid in plain decimal. There is no
group or wildcard syntax: `%wheel`, `ALL`, `*`, `root,alice`, a name with a
space or an `@` in it, and numbers written as `00` or `0x0` are refused, since
each would record nobody. An account whose name has other characters is listed
by its uid. `-validate` also warns about a name that has no account in
`/etc/passwd`; that is only a warning.

**Recording nobody has to be written as `record_users: []`.** Earlier releases
read each of the files above without complaint and recorded nobody, which is
also what a truncated or half-edited file looks like.

An unusable configuration (these, a syntax error, unsafe ownership, a missing
file) is a recording failure that fails closed, whatever the file says about
`fail_closed`. The session is refused, with a syslog alert that says why,
unless the break-glass marker is in place, and then it runs unrecorded with the
banner and a `crit` alert. Nothing is read from the file in that state:

- the marker is **`/etc/logsh/bypass`**, even if `break_glass_marker` names
  another path;
- `/etc/logsh` itself must be root-owned and not group- or world-writable, or
  the marker is ignored: whoever can write the directory could rename the
  configuration to `bypass`;
- only the built-in shell names (`lsh`, `lbash`, `lzsh`, `lksh`, `lfish`) can
  be resolved, to their usual paths. An account whose shell is a name only your
  `shells` map knows stays locked out;
- `force_command` is not applied: a forced-command session runs the account's
  own shell, so a transfer that depends on a route may fail;
- certificate expiry is still enforced.

So check a host's file with the new binary's `logsh -validate` **before**
upgrading it; a file an earlier release accepted can lock recorded and
unrecorded accounts alike out of the new one.

---

## Rollout

The install script enforces the ordering. Use it rather than doing these by hand.

```sh
packaging/logsh/logsh-install.sh install            # binary, symlinks, /etc/shells
packaging/logsh/logsh-install.sh verify             # -validate and -selftest
packaging/logsh/logsh-install.sh enable root lbash  # ONE account
```

`install` deliberately switches **no** account. A package that enabled itself
would turn the first bad config into a fleet-wide lockout at `apt upgrade` time
with no operator in the loop.

### The rule that matters

**Keep an open, working root session in another terminal until you have
confirmed a fresh login works.** Every lockout story starts with someone
skipping this.

1. Deploy to one canary host.
2. `enable` one account.
3. From a **second** terminal, log in fresh. Confirm you get a shell, that
   `~/.bash_profile` ran (check `$PATH`), and that `echo $SHELL` shows the real
   shell, not the logsh symlink.
4. Confirm the session appears on the log server and replays:
   `sudoreplay -d <logdir> -l` then `sudoreplay -d <logdir> <id>`.
5. Run `scp` a file both ways. Confirm it still works and is byte-exact.
6. **Run the break-glass drill below.** Do not skip it.
7. Only then widen.

### Break-glass drill — mandatory before fleet rollout

Untested break-glass is not break-glass. Both paths must be exercised on the
canary, by the person who will be woken up at 3am.

**Path 1 — marker file.** Covers "the box is reachable but recording is broken."

```sh
touch /etc/logsh/bypass && chmod 0600 /etc/logsh/bypass
```

Log in fresh. You must get a shell, a loud banner on the terminal, and a
`crit`-priority syslog entry. Then remove the marker and confirm recording
resumes. The marker is honoured only if root owns it and nobody else can write
it — otherwise any user could switch off their own recording.

Drill it a second time with a deliberately broken `logsh.yaml` (on the canary,
with a root session held open). Without the marker the login must be refused
with a message naming the marker; with it you must get in.

**Path 2 — second uid-0 account.** Covers "the box is not reachable and you
cannot create the marker."

Create a second uid-0 account with a plain shell, key-only authentication,
`AllowUsers`-gated to a bastion, alerting on every authentication. Log in with
it. Confirm the alert fires.

Neither path substitutes for the other: the marker is useless if you cannot reach
the host, and the account is useless if you have lost the key.

---

## Nested sessions (`sudo -i` and friends)

`sudo -i` runs the **target** account's passwd shell. Once logsh is root's shell,
the same session is captured twice — three times when the invoking account also
uses logsh:

```
sshd pty
└─ logsh(alice)      pty #2  ← transcript 1
   └─ bash(alice)
      └─ sudo -i     pty #3  ← transcript 2 (if sudoers has log_output)
         └─ logsh(root) pty #4  ← transcript 3
            └─ bash(root)
```

Four pseudo-terminals for one session, the same keystrokes stored three times,
and the raw-mode keystroke-timing regression stacked at every layer.

`nested_sessions` controls it.

**Inside another logsh it skips**, whatever the setting says, but only on proof
that the outer logsh is recording this very session. Otherwise it records. The
proof includes reading which binary the outer process runs, which a recorder
[denies to other processes of its user](#what-the-recorder-does-and-does-not-withstand),
so in practice only a logsh running as root (with `CAP_SYS_PTRACE`) skips. A
logsh of an ordinary account records the session a second time.

**How an enclosing recorder is recognised.** Skipping and attribution are things
a user would want to fake, so neither rests on an environment variable or a
process name. `LOGSH_SESSION` is published for correlation and never read.

- *Another logsh*: an ancestor process that runs the same binary, as the same
  user, and answers on a local socket with the files it records. The kernel has
  to confirm that the answer came from that process, and the files have to
  include this process's standard input, output and error.
- *sudo*: an ancestor whose executable is the installed sudo binary (by device
  and inode, at `/usr/bin/sudo` and the other usual paths, including sudo-rs).

Whatever cannot be verified counts as absent, so the session is recorded in
full. That includes a `/proc` that cannot be read, and these ordinary cases,
which therefore produce a second transcript:

- logsh started with any of its three standard streams redirected or piped to
  something the outer logsh does not record;
- a logsh of an account other than root (or a root without `CAP_SYS_PTRACE`,
  as in most containers), which may not inspect the outer recorder; its record
  also carries no `logsh_parent_session`;
- a logsh inside `tmux`, `screen`, `script` or anything else that allocates its
  own terminal;
- a logsh under `su` to a different account, or an outer logsh that keeps no
  transcript (not in `record_users`, metadata only, `log_ttyout: false`, or a
  stream of a session without a terminal switched off);
- a shell that outlives an upgrade of the logsh binary.

**What this does not guarantee.** logsh runs as the recorded user. That user can
still interfere with a recorder of their own, for instance by stopping it, or by
running one under a debugger from its start. The checks above only mean that
faking a recorder takes that, not setting a variable or renaming a file.

### What the recorder does and does not withstand

At startup logsh clears its dumpable flag (`PR_SET_DUMPABLE`), as does the
expiry supervisor it executes. Another process of the recorded user then cannot
attach to the running recorder with `ptrace`, or open its memory, environment or
descriptors through `/proc`, and it leaves no core file. What it records keeps
its usual flag, and the command log traces it as before.

**This raises the cost of tampering. It is not a boundary.** The recorder still
runs as the user it records:

- The user can kill it. That ends what they can reach: the terminal is hung up,
  or the pipes close, and nothing more passes between the client and the session.
  A process that ignores the hangup goes on running without that terminal,
  unrecorded, and so does anything holding a stream that was not being recorded.
  No exit record is written, and a journal in the spool is then
  [set aside](#what-to-do-with-an-incomplete-journal) and not sent to the server.
- The user can stop it (`SIGSTOP`), which freezes the session.
- The user can change, replace or delete the journal until it is delivered.
- The user can influence how it starts, and root, or anything with
  `CAP_SYS_PTRACE`, is not held off at all.

A real boundary needs a recorder under another uid, which logsh does not have.
Treat its records as evidence from a subject who did not set out to defeat it,
and use kernel audit where that is not enough.

**Under sudo it is a judgement call, and logsh cannot make it.** sudo records I/O
only when the matched sudoers rule carries `log_output`, and nothing visible from
inside the session reveals whether it did. Determining it would mean
reimplementing the policy engine.

| Value | Behaviour |
|---|---|
| `metadata` | No second pty, no transcript, but a record is kept: who escalated, what shell, when, exit status, and both session UUIDs. If sudo was not logging you still know the session happened. |
| `skip` | Plain exec through. Nothing recorded, nothing emitted. Only safe when **every** sudoers rule reaching a shell has `log_output` — otherwise a root session is recorded by nobody and nothing says so. |
| `record` *(default)* | Full second transcript. Never a gap, at the cost of duplication and the extra pty. De-duplicate downstream on the shared UUID. |

The default is `record`, and it is deliberately the wasteful option. `metadata`
was the default first, on the reasoning that it drops the duplicate transcript
while still recording that the session happened. That reasoning fails in one
specific and important case: on a host whose sudoers rule lacks `log_output`,
`ordinary shell -> sudo -i -> root logsh` leaves the root session's commands and
output captured by nothing. A de-duplication feature that manufactures a silent
audit gap in its default configuration has made things worse, not better.

Duplication is recoverable -- both copies carry the same session UUID, so a SIEM
can drop one. A transcript nobody took is gone. Choose `metadata` or `skip` once
you can state that every sudoers rule reaching a shell carries `log_output`;
until then the cost of the default is disk. `logsh -validate` warns when either
non-default value is set.

**Who escalated.** Under sudo, logsh records `submituser` as the account that
escalated (alice) and `runuser` as the account the session runs as (root),
matching sudo's own convention.

`SUDO_USER` and `SUDO_UID` are environment variables, so they are believed only
when a sudo ancestor is verified *and* the kernel says it was run by
`SUDO_UID`. A name that belongs to a different uid is replaced by the uid's own.
(For an account that `/etc/passwd` does not list, such as an LDAP account, only
the uid is verified.) Inspecting sudo takes root, so under `sudo -u` to an
ordinary account nothing can be verified: `submituser` stays the account the
session runs as, the claim is recorded as `logsh_unverified_sudo_user`, and
`nested_sessions` does not apply. The same field holds any other claim that was
not believed.

---

## Command log (optional, off by default)

One syslog record per command executed in the session: a separate toggle, written
to local syslog rather than to the log server.

**It is a best-effort convenience, not a control.** A session can get commands
past it. The control a session cannot switch off is kernel audit: add `execve`
rules to `auditd` for the accounts that matter, for example

```
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=unset -k logsh-exec
-a always,exit -F arch=b64 -S execve,execveat -F auid=0 -k logsh-exec-root
```

```
SESSION=<uuid> ; USER=root ; UID=0 ; TTY=pts/3 ; PID=4711 ; CMD=/usr/bin/vi /etc/passwd
```

Every record carries `SESSION=<uuid>`, and the same uuid is attached to the
recorded session as `logsh_session` in its `log.json`, so a command record and
the transcript it came from join on one field.

It runs for the sessions of accounts in `record_users` that are recorded or
logged as metadata only. It does **not** run for an account that is not listed,
for a session skipped by `nested_sessions: skip`, or for one that runs
unrecorded because recording was unavailable (`fail_closed: false`, the
break-glass marker, or a configuration that cannot be loaded).

**What the command log does not show.** A line says what the tracer saw. A
command can be missing, and a session can be arranged so that it is, so no line
is not evidence that nothing ran.

Whatever `command_log_setid` is:

- a program started with `clone(CLONE_UNTRACED)` is never traced;
- a job left in the background when the session's shell exits is let go, and
  what it runs afterwards is not logged;
- what a scheduler or service manager is asked to run (`systemd-run`, `at`,
  `cron`, a `tmux` server started elsewhere) runs outside the session;
- killing `logsh`, which the session user is allowed to do, ends the tracing;
- where tracing cannot start there are no commands at all, only a record that
  says so, unless `command_log.required` refuses the session.

Under `release`, the default, the tracer also lets a process go before it
executes a set-id program. From there on the log does not have, unless a later
line shows it:

- what the set-id program and its children run;
- if the session's own shell was let go, anything that shell does afterwards;
- if the `exec` failed, what the process runs before it is traced again. A job of
  a shell with job control, and a process continued with `SIGCONT`, run on
  meanwhile, and a thread that stays busy is told from one still in `execve` only
  after up to two seconds;
- processes it started meanwhile that have ended before they are looked for, or
  that fork and exit faster than they are found.

Each of these comes after a `FOLLOW=let go ...` line for the process concerned,
and a session in which anything was let go ends with an `EVENT=summary` line,
unless `logsh` itself is killed first. A `MISSED=` line is written where the
tracer sees that something got away, which is not everywhere.

A line can also name the wrong program: a path swapped between two set-id
programs while the tracer lets go has the record name the other one, and it then
says that it may (`UNSURE=`, see below, with its limits).

Under `deny` nothing is let go, so none of the second list applies. The set-id
programs themselves do not work.

### Set-id programs: `command_log_setid`

The kernel withholds the privilege of a setuid, setgid or file-capability
program from a process that an unprivileged tracer is attached to. An
unprivileged recorder can therefore keep `sudo` working or follow everything a
session runs, not both. The top-level setting `command_log_setid` chooses:

| value | set-id programs | command log |
|---|---|---|
| `release` (default) | work | has a gap from where one is executed |
| `deny` | run **without** privilege: `sudo`, `su`, `passwd` and the like fail for recorded users | nothing is ever let go |

```yaml
command_log:
  enabled: true
  required: true
command_log_setid: deny
```

`logsh -validate` prints which is in force when `command_log` is on. Under
`deny` each such program has its record, with `PRIVILEGE=lost`. Set
`command_log.required: true` with it: where tracing cannot start and the setting
is false, the session runs with no command log and with its privileged programs
working. Neither value changes anything for an account that is root, which
keeps privilege under a tracer. `deny` does not make the command log a control:
the other ways past it, listed above, remain.

**What `release` records.** The tracer lets go just before a set-id program is
executed, and writes a record saying that and no more:

```
SESSION=<uuid> ; USER=alice ; UID=1000 ; PID=4712 ; FOLLOW=let go before an exec of the setuid program /usr/bin/sudo. Whether that ran is not recorded, and what this process and its children run from here on is not in this log unless a later line shows it ; CMD=sudo -i
```

It is not a record that `sudo` ran: the `exec` can still fail. If the process
is the session's own shell (`exec sudo -i`, or `ssh host sudo cmd`), the record
adds that the command log ends there. A session in which anything was let go
ends with one `EVENT=summary` record: how many processes were let go, how many
were traced again, and that commands may be missing.

Only one thread of a process is let go at a time. A second thread that executes
a set-id program meanwhile does so traced, without privilege, and the record has
`PRIVILEGE=lost`.

An argument list too long to record whole is cut at 1024 arguments and 32 KiB
an argument: the record then has a `CUT=` field with the true count and length,
and a `...[truncated` mark where something is missing.

The tracer lets go only for a file that root owns and that grants privilege: a
set-user-ID or set-group-ID bit, or file capabilities, on a filesystem not
mounted `nosuid`. A set-id file that a user made, with a subordinate group from
`/etc/subgid` for one, is traced like any other program and recorded with
`PRIVILEGE=lost`. So is a set-id program that a distribution gives to another
system account (`at` on Debian is owned by `daemon`): **it does not get its
privilege in a session with the command log.**

The tracer has to decide before the `exec`, from the path, and resolves it as
the process will, `/proc/self` and symbolic links included. Nothing stops the
path from being changed before the kernel reads it, and that needs no race: a
filesystem the user serves (FUSE) can answer the tracer and the kernel
differently, and a symbolic link can be swapped. The record has an `UNSURE=`
field where someone other than root could have changed what the path leads to,
or where the memory holding the path could be rewritten by another thread or by
a process sharing it. It is a warning, not a proof: a process of the same user
that writes into another's memory is not detected.

A record has the field too where the tracer could not look at the file that
ran: without `CAP_SYS_PTRACE`, as for root in most containers, it is refused
that of a process that changed group by running a setgid program, or that runs
a file it may not read. Such a record has no `EXE=`, which otherwise means that
the file is the one `CMD=` names; here `CMD=` is only what the caller named the
program.

**What the tracer adds later, and only when it sees it.** It watches the
process for the privilege that the file grants. A change of credentials of
another kind, a new user namespace for one, does not count.

- The process still runs the program it ran before: `EXEC=failed`, and it is
  traced again.
- It runs something without that privilege: the record names what it runs, with
  `EXEC=seen after letting go for the ...`, and it is traced again. Whether the
  program it was let go for ran before is not recorded.
- It has the privilege, or it is gone, or its image cannot be read: nothing is
  added.

Taking a process back is best effort. The processes it started meanwhile are
looked for, each recorded with `MISSED=started while its parent was not traced`;
the recorder adopts orphans (`PR_SET_CHILD_SUBREAPER`) so that one whose parent
has gone can still be found. Where one has already ended, or new ones keep
appearing for a second, a record says so. One that had ended and been waited for
by then leaves no sign.

Until the tracer has attached again the shell runs nothing: it is stopped as
`execve` returns. That stop is not used on a process that is a job of a shell
with job control, which would see its job stop, and it does not hold against the
user, whose other processes can send `SIGCONT`. **In both cases commands run
right after a failed `exec` are not logged if they are over before the tracer
looks**, and the record has `MISSED=what it ran before it was traced again may
not be logged`. A user who sends `SIGCONT` and `SIGSTOP` in step with a second
failing `exec` may get past the check that sets the mark.

Log what `sudo` runs with `sudo`'s own logging. To let go in time the tracer
stops shells, and every new process until it executes something, at each system
call (under `deny` it does not). One case is not caught: a program other than a
shell or a wrapper such as `env`, `nohup` or `timeout` that replaces itself with
a setuid program. That one runs **without** its privilege, and the record
carries `PRIVILEGE=lost`. Root's sessions need none of this: privilege is not
withheld from them.

It is implemented with **ptrace** over the session's process tree. That catches
what no shell hook can — commands run from scripts, from subshells and from
inside editors — at these costs:

- **`strace` and `gdb` do not work inside a recorded session.** A process can
  have only one tracer. For an admin shell this is a real loss, and it is the
  most common reason to leave the command log off.
- **Every exec stops the process briefly.** Invisible interactively; measurable
  in a build spawning 100k processes.
- **For users other than root, shells are slower** under
  `command_log_setid: release`. Starting processes costs
  about half as much again, and a shell loop that makes a system call per step
  (`while read line` from a pipe) can be many times slower. Other programs run
  at full speed.
- **`kernel.yama.ptrace_scope` of 2 or 3 blocks it entirely.** logsh runs
  unprivileged and cannot work around it. It warns to syslog, emits a `note`
  record in the command stream, and carries on with session recording intact —
  unless `command_log.required: true`, which refuses the session instead.

It records *executions*, not commands as typed: a pipeline produces three
records, and `ls` produces one for `/usr/bin/ls`. If you want commands as the
user typed them, this is the wrong mechanism.

`logsh -validate` warns whenever it is enabled, so the costs are stated at
deploy time rather than discovered later.

---

## Failure behaviour

Recording is refused only when **both** paths fail:

```
journal_directory usable and trusted?  -> journal, forward at logout
otherwise, server reachable?           -> stream live
neither                                -> session REFUSED (fail_closed: true)
```

A spool is **untrusted** when another account could replace or remove a journal
in it, or put another directory in its place:

- it is owned by neither root nor the recorded user, or a group or everybody may
  write it and it has no sticky bit;
- or a directory or symbolic link on the way to it, up to `/`, is owned by
  another account, or such a directory is writable by everybody or by a group
  other than root's and has no sticky bit. (`/var/local` on Debian is
  group-writable by `staff`, so a spool below it is refused.)

logsh journals nothing into such a spool. The session streams to the log server
instead, and an alert at `crit` names the directory and what is wrong with it.
Only when no server can take it either is it a recording failure, handled by
`fail_closed` like any other (refused, or run unrecorded). `logsh -selftest`
fails on such a spool, so `enable` does too, and `logsh -deliver-spool` will not
read it.

A network blip alone never refuses a session — that is what the journal absorbs.
Were it otherwise, one outage would lock every recorded account out of the whole
fleet at the same moment.

The journal is forced to disk (`fsync`) when the session begins, together with
its name in the spool, within 10 seconds of anything written to it (the interval
at which `sudo_logsrvd` commits), and when the session ends. A host that loses
power loses at most the last seconds of a session. A sync that fails is a
recording failure like any other (below). A spool that recorded accounts may
write but not list (mode 1733), or a filesystem that cannot sync a directory,
leaves the name to the filesystem, and says so in syslog at `info`.

Certificate expiry ends the shell, not the record of it: the session it ended is
closed and delivered within the same time limits as any other.

Once the shell has already run, a delivery failure is **not** treated as a
refusable session. The audit gap has happened and cannot be undone by refusing;
logsh parks the journal, alerts at `crit`, and returns the user's real exit
status.

### The recorded user's environment does not configure the recorder

logsh is exec'd with the environment of the person it records, and the Go runtime
reads some of it before the program starts: `GODEBUG=tlsmaxrsasize=1024` is
enough to fail every handshake with an RSA log server. Where `GODEBUG`, `GOGC`,
`GOMAXPROCS`, `GOMEMLIMIT`, `GOTRACEBACK`, `HOSTALIASES`, `LOCALDOMAIN` or
`RES_OPTIONS` is set, a session therefore starts logsh a second time without
them. It is the same process, with the same arguments, and the user's shell and
commands get the variables as they were. If logsh cannot start itself again (no
`/proc`, for instance) it alerts at `err` and clears them in the running process,
which undoes most of `GODEBUG`.

A value the runtime cannot parse, such as `GOMEMLIMIT=junk`, stops logsh before
it can do anything. No shell starts, so nothing goes unrecorded, but the account
cannot log in until the variable is gone.

The last three variables matter only to a logsh linked against the C library's
resolver, where they choose the address a short server name resolves to. The
packaged and `make` builds are static and ignore them.

### What logsh expects of a log server

- **A certificate the host trusts.** `server.ca_bundle`, when set, is the only
  authority logsh accepts. Otherwise it uses the system store, and ignores
  `SSL_CERT_FILE` and `SSL_CERT_DIR`: logsh runs with the environment of the
  person it records, who must not choose which server it believes. A host that
  relied on either variable (in `/etc/environment`, or in the delivery timer's
  unit) has to name the file in `ca_bundle` instead. The user's shell and
  commands still get both variables as they were. What a server says, like
  everything else logsh quotes in an alert or a notice, is shown with control
  characters written as `#ooo`, as in the command log; a message of several
  lines is shown as one.
- **A greeting.** A server that answers the opening message with anything but
  `ServerHello` is not used; the next one in `log_servers` is tried.
- **Progress.** Every read and write on the connection is bounded by
  `response_timeout` (the connect and TLS handshake by `connect_timeout`). A
  server that stops reading is a recording failure after that long, handled by
  `fail_closed` as below.
- **Acknowledgement before anything is deleted.** A commit point shows that the
  I/O of a session is stored, not that its exit is: the exit adds no session
  time. So once the server has committed all of a session, logsh ends its side of
  the connection and removes the journal only if the server then closes it
  without refusing, within `response_timeout`. A metadata-only session is never
  committed, and has only that close (within longer for a longer journal). A
  server that replies with an error leaves the journal as `.rejected`; one that
  resets the connection or says nothing more leaves it `.indeterminate`. A
  streamed session has no journal, and the failure is reported instead. A server
  therefore has to close the connection once it has stored the exit, as
  `sudosrv` and `sudo_logsrvd` do (over TLS, with `close_notify`).
- **A close is not an acknowledgement.** The protocol has none for an exit, or
  for a metadata-only session, and a server does not always send an error before
  it closes: `sudo_logsrvd` told to stop closes a metadata-only connection at
  once, and over plain TCP the connection of a server that crashed closes like
  any other. A close without an error, after the covering commit point where
  there is one, is taken as stored. A server that reads the last message and dies
  before storing it cannot be told from one that stored it. That is a limit of
  the protocol.
- **`server shutting down` is not a refusal.** The journal stays and is sent
  again, whole. A server that had already stored some or all of it then holds
  that twice: the I/O it had committed, or a metadata-only record in full.
  Nothing is lost by it. A streamed session is offered once more where it can be:
  at its start, or a metadata-only one as a whole, which can duplicate it in the
  same way.

### Hangups and termination signals

A dropped connection, `systemctl stop` or a `kill` does not end the recorder
before the record does. On `SIGHUP`, `SIGTERM`, `SIGINT` or `SIGQUIT` logsh:

1. stops taking input from the user;
2. hangs up the session — with a terminal, `SIGHUP` and `SIGCONT` go to the
   shell's process group and to the foreground job, as losing the terminal would;
   without one, the signal is passed to the command and its input ends;
3. keeps recording what is still written. A shell that has not exited after 5
   seconds is killed (with its whole session where it has one of its own). If
   something else still holds the terminal or the output streams a second later,
   they are closed under it;
4. sends the exit record, delivers or parks the journal, and exits with 128 plus
   the signal number. The record carries the shell's own exit status or signal.

Jobs that were detached from the terminal (`nohup`, `setsid`) keep running, as
after any logout; certificate expiry still applies to them. A session hung up
while logsh is still connecting to the log server starts no shell. Each hangup is
noted in syslog as `session_hangup`, and each forced kill as
`session_hangup_killed`.

#### When the user's output fails

Output is recorded before it is written to the user, and a write that fails does
not stop the recording. It does end the session: logsh hangs it up as above,
records an alert saying which stream failed, notes `session_output_lost` in
syslog and exits 129. A shell nobody can see is not left running.

One case is left to the command first. In a session without a terminal, a
consumer that stops reading (`ssh host yes | head -1`) gives the command a
broken pipe, as it would without logsh, after what it had already written is
recorded. Only if it is still running 5 seconds later is the session hung up.

Closing standard output (`>&-`) is not a failure: the Go runtime puts
`/dev/null` in its place, and the record is complete.

`SIGKILL` and `SIGSTOP` cannot be handled. The recorded user owns the recorder
process and can send either; the journal is then left as `*.v2.journal`, for
[delivery](#delivering-what-sessions-left-behind) to pick up.

### Recording that fails during a session

A session does not carry on unnoticed once part of it could not be recorded: a
write to the journal fails (a full or broken spool), or the connection of a
streamed session does.

| `fail_closed` | What happens |
|---|---|
| `true` (default) | From the moment the failure is known nothing more passes in either direction: input is not handed to the shell, output is read and discarded, and the shell is killed (`SIGKILL`, with no grace period) together with its session or process group. The user is told why, one `crit` alert goes to local syslog, and the exit status is not 0 (129 when logsh ended the session). |
| `false` | The session carries on, **unrecorded**. The user is told once and one `crit` alert goes to local syslog. |

In both cases:

- Nothing is appended behind the gap. After the failure only an alert record
  saying the recording is incomplete and the record of how the session ended are
  still written, **in that order**: the record of how it ended is never written
  without the alert ahead of it, so a record with a hole cannot look complete.
  The alert is kept small (it names the user, host and command) so that it fits
  where little else does.
- A journal keeps everything before the failure and is delivered as usual once
  it holds the alert; a half-written record is removed first. If the alert still
  cannot be written, or a session with I/O has no exit record, the journal is not
  delivered: it is renamed to `*.journal.incomplete` and a second `crit` alert
  says where it is. The same happens to a journal that cannot be synced to disk,
  at whatever point of the session: nothing says which records got there, so
  nothing more is added to it.
- A streamed session keeps the alert and tries it again before sending the exit
  record. A broken stream cannot take either, so the server is left with a
  session that never exited.
- A `logsh` started inside the session records itself again instead of relying on
  the recorder that failed.

A command log line that cannot be written is reported the same way (once), but
does not end the session.

What this cannot see:

- A streamed session notices a lost server only when it next has something to
  record, and the buffer written as the connection broke may be lost without an
  error. An idle session notices nothing. The journal does not have either
  limit.
- A server that stops reading is noticed only once something fills the
  connection's buffers, or at the end of the session.
- Under `fail_closed` a record is confirmed written (to the journal, or sent on
  the stream) before the bytes it covers are passed on, so a failure is known
  before they are acted on or shown. This adds some tens of microseconds to
  each keystroke and burst of output. "Sent" on a stream means handed to the
  network, not stored by the server.
- What is not relayed cannot be withheld, only cut short by the kill: the
  streams of a route that is not recorded, `log_stdin` or `log_stdout`
  set to false, and with `log_ttyin: false` the keystrokes themselves, whose
  only record is the echo that follows them.
- The kill reaches the shell's session when it has a terminal, and its process
  group when it has none. A job that left them (`setsid`) is not reached,
  though nothing more passes to or from it through `logsh`. Where `logsh`
  itself was run from a terminal without one on its standard input, the shell
  stays in `logsh`'s process group and only the processes still descended from
  it are killed.
- A recorder that is killed between a failed write and the alert leaves a
  journal with no exit record. Delivery sets such a journal of a session with
  I/O aside as `.incomplete`; an event-only one is delivered and shows no exit.
  The same is true of any recorder that is killed (`kill -9`, the kernel's
  out-of-memory killer, a power failure): see
  [incomplete journals](#what-to-do-with-an-incomplete-journal).

#### A spool that fills up

A session during which the spool fills is handled as above, and its journal
often ends up `*.journal.incomplete`: the alert and the exit record need room of
their own, and a full filesystem may have none. **Such a journal is never
delivered**, by the timer or by hand, although the session up to that point is in
it. (Where both still fit, or room has been made before the session ends, it is
delivered as usual, and the alert in it says that it has a gap.)

Watch the free space on the spool, and for:

- the `crit` alert `session record is incomplete and is not delivered; journal
  kept at ...` (or `may be incomplete`, where it could not be synced);
- the `waiting for a person` count that every `logsh -deliver-spool` run prints.
  Such journals do not make the run or its unit fail.

Then free space first, without removing journals you have not copied: while the
spool is full no new session can be journalled, and each is streamed to a server
instead or, where none can be reached, handled by `fail_closed`. After that see
[what to do with an `.incomplete` journal](#what-to-do-with-an-incomplete-journal).

#### File size limits

The limit on file size (`ulimit -f`) is one the user can set before `logsh`
starts, through `su` or from a shell of their own. While it records, `logsh`
raises its own soft limit to the hard one; the shell is still started with the
limits `logsh` was given. A hard limit that leaves no room for a session's
record is a failure to record from the start: a limit under 4096 bytes makes the
spool unusable and the server is tried instead, and a session refused for it is
subject to `fail_closed` like any other. A hard limit large enough to start with
can still be reached during a long session, which is then handled as above.

### Parked journals

A journal is never deleted on failure — it is frequently the only copy of a
privileged session. Each failure gets its own terminal name so an operator can
tell them apart:

| Suffix | Meaning |
|---|---|
| `.undelivered` | Not delivered; the retry budget ran out. `logsh -deliver-spool` sends it. |
| `.flushing` | Being delivered. One that stays was interrupted: the server may hold part or all of it, so treat it as `.indeterminate`. |
| `.indeterminate` | Transmitted, but no acknowledgement came back, the delivery was cut off part way, or the file grew while it was sent. **Do not blindly replay.** The server may already hold it, and the protocol carries no idempotency key, so a second attempt can store the same transcript under a different log id. Reconcile against the server first. |
| `.incomplete` | The journal could not be completed: a gap that nothing marks, no exit record, or a failed sync. **Never delivered automatically**; read it with `wiredump` and decide. |
| `.corrupt` | Failed to parse — truncated, bad framing, a record holding no message (the zeros a crash can leave), or no opening AcceptMessage. Never replayable; kept because whatever survived is still evidence. |
| `.rejected` | The server answered with an error, and **it is not retried**, although the fault may be a passing one of the server's. One that refused at the start stored nothing. One that refused at the end may hold the transcript without the exit. See [below](#what-to-do-with-a-rejected-journal). |

A journal is named `logsh-<uuid>.v2.journal` followed by these suffixes. Where
something else already has the name a journal is due, it takes one with 32 hex
digits of fresh randomness behind the uuid
(`logsh-<uuid>.<random>.v2.journal.undelivered`), so search by the uuid.

None of these is ever pruned or written over. `.undelivered` is handled by the
timer below; the rest want a human. **Never point logrotate at the spool
directory.**

#### What to do with an `.incomplete` journal

The server does not have it, or has only what was streamed before the failure,
and no delivery run will send it. It waits for a person, and `logsh
-deliver-spool` keeps reporting it until it is gone. It is evidence of a
privileged session, so:

1. Find out why it is there: the `crit` alert in syslog, or a host or recorder
   that died at the time of its last record.
2. Copy it, unchanged, to wherever your site keeps audit evidence, with the
   owner, the modification time and that reason.
3. Read it with `wiredump` (see [below](#reading-a-parked-journal)). It names
   the user, host and command, and holds the I/O up to where it stops.
4. Remove it from the spool once the copy is verified.

Do not rename it to have it sent. One with no exit record is set aside again, and
one set aside for a gap or a failed sync may be sent and stored as if it were
whole.

#### What to do with a `.rejected` journal

A delivery takes any error from the server as final, apart from `server shutting
down`. It cannot tell a session the server will never accept from a passing fault
of the server's, a full disk on the log server for one: both park the journal.

1. Find the reason, which the server's log has, and put it right.
2. Look at what the server already holds. One that refused at the end of a
   session may have the transcript, and sending the journal again then stores it
   a second time.
3. Give the journal the name that delivery looks for, replacing nothing and
   keeping its owner:

   ```sh
   cd /var/spool/logsh
   mv -n logsh-<uuid>.v2.journal.rejected logsh-<uuid>.v2.journal.undelivered
   ```

   A name with random digits keeps them: only the `.rejected` at the end changes.

The next run sends it; `logsh -deliver-spool` does so at once.

### Delivering what sessions left behind

The `logsh` packages ship two units for this: `logsh-deliver.service` runs
`logsh -deliver-spool` as root, and `logsh-deliver.timer` starts it five minutes
after boot and every five minutes after that. The command can also be run by
hand, as root.

It sends every `*.undelivered` journal, and every `*.v2.journal` whose `logsh`
has gone without finishing it, and removes one only when the server has
acknowledged it as above. A journal that a running session or another delivery
holds is left alone. Each outcome is printed; the exit status is not 0 if a
journal could not be delivered or was not reached. What was not sent at all stays
for the next run. SIGTERM and SIGINT interrupt the delivery in progress: a
journal of which nothing was sent is put back, and one cut off part way is parked
`.indeterminate`.

A run does not let one journal keep the others waiting:

- `server.delivery_journal_timeout` (default 10m) bounds what is spent on one
  journal. One cut off by it is treated as above, so raise it where a session can
  be too large to send in that time.
- `server.delivery_run_timeout` (default 1h) is how long a run goes on starting
  journals; the rest are reported and go next time. The one in progress still has
  its own budget, and one marked journal (below) is started afterwards if the run
  has tried none, so a run takes at most the run timeout and two journal
  budgets.
- Journals no run has run out of time on are tried first, and then the marked
  ones: those a delivery ran out of time on, which it marks by setting the sticky
  bit on the file. In each of the two, every owner's first goes before anybody's
  second, and within that the one that has waited longest since it was written or
  last tried. So a journal that waits is overtaken by none that appears after it
  in the same turn, however many accounts somebody writes journals under, and a
  run too short for all of them takes up the others next time. Every run tries at
  least one marked journal, where there is one that nobody holds, so a steady
  supply of new journals does not keep the marked ones waiting for ever.

Debian enables and starts the timer. On RHEL, Fedora and Arch enable it (RPM
follows systemd presets, a stock host has none for it, and an upgrade never
enables it; Arch leaves it disabled):

```sh
systemctl enable --now logsh-deliver.timer
```

- The service skips its run when `logsh.yaml` names no
  `server.journal_directory`.
- A run that could not deliver something leaves the unit failed:
  `systemctl status logsh-deliver.service` shows it, and the journal of the unit
  says why.
- The service can write only to `/var/spool/logsh`. A spool elsewhere needs a
  drop-in (`systemctl edit logsh-deliver.service`), and must not be under
  `/tmp`, `/var/tmp` or `/home`, which the unit does not see:

  ```ini
  [Service]
  ReadWritePaths=/srv/logsh-spool
  ```

- Units of the same names made by hand under `/etc/systemd/system` override the
  packaged ones. Delete them, and run `systemctl daemon-reload`.

Without systemd, a line in `/etc/cron.d` does the same:
`*/15 * * * * root /usr/sbin/logsh -deliver-spool`. On Fedora and Arch the
binary is in `/usr/bin`.

- Journals named `*.journal` without `.v2` were written by an earlier logsh,
  which did not mark the ones still being written. They are listed and left
  alone. Once the session is over, rename one to `*.journal.undelivered`.
- A journal belongs to the account it records, which can change or remove it
  until it is delivered. Where that matters, leave `journal_directory` empty and
  use a local relay that spools as root.

#### Shared spools

In a spool that recorded accounts can write (mode 1777), every byte and every
file name is the writer's choice. Delivery, which runs as root, therefore holds
them to this:

- The spool is owned by root and, being writable by others, has the sticky bit,
  and nothing on the way to it can be replaced by another account, or neither
  recording nor delivery uses it.
- A journal is a regular file with one name (link count 1). Where a crash cut
  off a move of a journal by link and remove (a filesystem that cannot rename
  without replacing, such as NFS), the next run removes the second name. Keep
  `fs.protected_hardlinks=1`, the default of the usual distributions: without
  it an account can give another's journal a second name, which delivery then
  refuses.
- A journal that root does not own must name its owner's uid as `submituid`,
  must not name another uid later, and must hold only what `logsh` writes. A
  journal that fails this is **refused**: it stays where it is, and is reported
  and logged at `err` on every run until a person removes it.
- A journal is read only as far as it reached when delivery claimed it. One that
  changed before anything was sent is left for the next run; one that changed
  while it was being sent is parked `.indeterminate` with all of its bytes.
- Delivery claims a journal by giving it the suffix `.flushing`. No file is
  ever written over, and no name that is taken stops a journal being made, moved
  or delivered: it gets one that nobody can foresee instead. What was put in the
  way stays, and may be reported as waiting for a person.
- A file named `.flushing` is never sent, whoever named it so, and what is sent
  from any other name has passed the checks above on the file that was opened.

What this does not do: `submituid` is the only thing tied to the file. An account
chooses the rest of what its own journals say, `submituser`, `runuser` and
`command` included. For sessions delivered from a shared spool, join on the
`submituid` in the session's `log.json`: `sudosrv`'s event-log lines carry
`submituser` and not `submituid`. Or keep the spool root's by using a local
relay. A journal of a session
under `sudo -u` to an account other than root, whose `sudo` `logsh` could verify,
would be refused for naming the escalating user; an unprivileged `logsh` cannot
verify `sudo`, so none is expected.

### Reading a parked journal

A journal is wire format, not text, so `less` tells you nothing. `wiredump`
decodes it — the same reader the flush path uses, so a file it calls intact is
one the real code can replay:

```sh
make build-wiredump
./wiredump /var/spool/logsh/logsh-<uuid>.v2.journal.undelivered
```

It prints one line per message with the delay the CLIENT recorded, a running
total, the kind and the size, and lists every delay of a second or more at the
end. That last part is what answers "why does this replay pause where the
session did not" — the pause, if it is in the recording at all, is attached to a
message the summary names. Exit status is 0 for a file that decodes to its end,
1 for one that is truncated or malformed, which makes it usable in a sweeper.

It prints a short preview of each I/O buffer by default. That is session
content, and a journal has **not** been through the server's password filter, so
ttyin may hold a secret that would have been masked in the finished I/O log. Use
`-content=false` when that matters; message metadata is shown either way.

---

## Recovery

`disable` works with the binary deleted, the config broken, and the log server
gone — those are precisely the conditions under which it is needed:

```sh
packaging/logsh/logsh-install.sh disable root /bin/bash
```

Removing the package restores every account it switched before deleting
anything:

```sh
packaging/logsh/logsh-install.sh uninstall
```

Every account whose shell leads to logsh is restored, to `/bin/sh` unless
`FALLBACK_SHELL` names another, including one that spells the path through an
alias (`/sbin/lbash`) or a symlink of your own. Config and spooled journals are
left in place deliberately.

`uninstall`, like `enable` and `disable`, changes shells with `usermod`, so
`usermod` has to be installed. If any account cannot be restored, the script
tries the rest, then stops and removes nothing:

```
logsh-install: could not restore: root alice; nothing removed
```

The usual cause is another program holding the password file lock: the script
waits ten seconds for it in all. On Debian and RPM hosts the package removal
fails too, and can be run again. **On Arch, pacman removes the package even
though the removal script failed**, so the accounts named are left with a shell
that no longer exists and cannot log in. After `pacman -R logsh`, look for that
message before closing your root session, and give each account named a shell
that exists with `usermod -s /bin/sh <user>`.

---

## Known interactions

- **Double recording.** `sudo -i` inside a recorded session produces two
  transcripts — sudo's, with the privilege metadata, and logsh's, with the full
  session context. Both are legitimate. logsh reports the *inner* pty as
  `ttyname`, which is what makes them correlatable.
- **`$SHELL`** is rewritten to the real shell before exec, so vim's `:sh`, tmux
  and screen do not each start a nested recorder.
- **Files the account controls, around the recorder.** With logsh as the login
  shell, `sshd` starts everything through logsh, and the wrapped shell reads its
  startup files inside the session. Two things remain. `~/.ssh/rc` runs at each
  login as a separate command before the session: it goes through logsh and its
  streams are recorded, but the script itself is not, so set `PermitUserRC no`
  for recorded accounts. On the forced-command path the account's shell reads its
  files **before** logsh starts; see
  [the forced-command guide](logsh-forcecommand.md#shell-startup-files-run-before-the-recorder).
- **NSS accounts.** logsh is built `CGO_ENABLED=0` so a broken dynamic linker
  cannot make a login shell unexecutable. `os/user` then cannot consult NSS, so
  list LDAP/SSSD accounts in `record_users` by **numeric uid**, not by name, or
  they will silently go unrecorded. A name listed there also covers every other
  local account with the same uid (`root` and a second uid-0 account are
  recorded alike).

---

## Packaging

logsh ships as its own package, separate from `sudosrv`: it belongs on every
managed host, the daemon usually does not.

| Distribution | Package | Maintainer scripts |
|---|---|---|
| Debian/Ubuntu | `logsh` binary package from the same source | `packaging/debian/logsh.postinst`, `packaging/debian/logsh.prerm` |
| RHEL/Fedora | `logsh` subpackage of the `sudosrv` spec | `%post -n logsh`, `%preun -n logsh` |
| Arch | `logsh` in a split PKGBUILD | `packaging/arch/logsh.install` |

Each installs the static binary, the install script under the distribution's
libexec directory, `examples/logsh.yaml` as `/etc/logsh/logsh.yaml` (a conffile,
so upgrades never clobber it), and this runbook under `/usr/share/doc/logsh/`.

The binary lands in `/usr/sbin` on Debian and RHEL but in **`/usr/bin` on
Fedora and Arch**, and so do the `l*` symlinks. Arch is usr-merged with `/usr/sbin` a
symlink owned by the `filesystem` package, so a package that installs there
fails the transaction outright. This is the one place the three formats
genuinely differ, and it is why `/etc/passwd` on an Arch host reads
`/usr/bin/lbash`. Check with `command -v logsh` before copying a shell path out
of this document.

**Installation switches no account.** The maintainer scripts run `install` and
`verify` only. Enabling an account stays a deliberate per-host decision, because
a package that enabled itself would turn the first bad config into a fleet-wide
lockout at upgrade time with no operator in the loop. A test asserts none of the
scripts calls `enable`.

**Removal restores accounts from the PRE-removal hook**, before any file is
deleted — by post-removal time the binary and symlinks are gone, and an account
still pointing at `/usr/sbin/lbash` has a login shell that does not exist. The
Debian and RPM hooks also run on upgrade, so both guard on it: restoring accounts
during an update would silently switch recording off. Arch routes upgrades to
`pre_upgrade` and needs no guard. Tests cover all of it.

**`verify` failing does not fail the install.** Nothing has been switched at that
point, so a bad config leaves no account worse off, whereas a failed postinst
leaves the package manager half-configured. It warns loudly instead; do not
enable an account until it passes.

### Verified

Recipes that parse prove almost nothing, so each format is built and then
**installed and upgraded in a clean container**:

| Format | Image | Tiers run |
|---|---|---|
| RPM | `fedora:43` | build (build-deps satisfiable, no `--nodeps`), rpmlint, install, upgrade 0.1.0 → 0.1.1, remove |
| deb | `debian:trixie` | build **from a clean `git archive` export**, lintian, install, upgrade, remove |
| Arch | `archlinux:latest` | build **with `check()`**, namcap, install, upgrade, remove |

Each run asserts the things that would hurt a real deployment: the service
account exists, `/var/log/sudosrv` and `/var/spool/sudosrv-cache` are
`sudosrv:sudosrv` mode 0700, the shipped config is the packaged one rather than
a maintainer's, both man pages are present, a site edit to
`/etc/logsh/logsh.yaml` survives the upgrade, an account switched to logsh
**stays** switched across it, and removal puts every switched account back on a
real shell.

That same persistence -- a site edit surviving the upgrade -- is exactly the
mechanism that produces a 0.3.x-to-0.4.0 lockout when the edit is never
converted. See "Upgrading from 0.3.x" above before relying on it.

The Debian build runs from `git archive HEAD` specifically, because the defect
it replaces — installing an untracked `config.yaml` — was invisible to any test
that built from a working tree.

Not covered: a live systemd, non-x86_64 architectures, and SELinux enforcing.

### Known linter findings, and why they stand

- **`statically-linked-binary`** (rpmlint, lintian) and **`lacks PIE` / `lacks
  FULL RELRO`** (namcap) — deliberate. Both binaries are built CGO-free; for
  logsh in particular that is load-bearing, since it is an account's login
  shell and a dynamic linker that cannot resolve it prevents login entirely
  rather than degrading it. `packaging/debian/logsh.lintian-overrides` and
  `sudosrv.lintian-overrides` record the reasoning next to the suppression; the
  RPM and Arch findings are left visible.
- **`Dependency included, but may not be needed`** (namcap, for coreutils,
  gawk, grep, bash) — wrong. namcap infers dependencies from ELF linkage and
  cannot see inside a shell script; `logsh-install.sh` uses all four, and it
  drives every install and removal step.
- **`initial-upload-closes-no-bugs`** (lintian) and rpmlint's spelling
  complaints about "sudoreplay", "lbash" and friends — artefacts of targeting
  a distribution archive, which these packages do not.

### What the packages deliberately do not own

The `l*` symlinks and the `/etc/shells` entries are created by
`logsh-install.sh`, not shipped as package files. `/etc/shells` is a shared file
no package owns, so it has to be edited by script either way, and splitting
ownership — the package manager for the symlinks, a script for the registration —
would give removal two masters. One owner, with a tested uninstall path.