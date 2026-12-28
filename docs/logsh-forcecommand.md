# logsh in forced-command mode

How to record SSH sessions that authenticate **as root**, by attaching logsh to
`sshd` rather than to root's login shell.

This is a different deployment from [logsh-deployment.md](logsh-deployment.md),
which covers installing logsh as an account's shell in `/etc/passwd`. The two are
independent and can coexist; read that document first if you have not.

## 1. What this is for

An SSH certificate carrying the principal `root` authenticates straight into the
root account. `sudo` is not in that path, so nothing records the session — the
transcript you would get from `sudo`'s I/O logging simply does not exist.

The fix attaches the recorder to `sshd`:

```
# /etc/ssh/sshd_config
Match User root
    ForceCommand /usr/sbin/logsh-entry
```

`ForceCommand` replaces the command the client asked for, skips `~/.ssh/rc`, and
applies to shell, command **and subsystem** execution. No client option changes
that. **It does not stop the account's own shell startup files running first**:
`sshd` starts the forced command as `$SHELL -c /usr/sbin/logsh-entry`, and
[some shells read a file of the account's before that](#shell-startup-files-run-before-the-recorder).

**root's `/etc/passwd` entry is not touched.** That is the point of doing it this
way rather than making logsh root's login shell: console login, serial and IPMI,
single-user mode, rescue boot, `su -` and `sudo -i` all behave exactly as they do
today. The worst realistic failure is "root cannot log in over SSH on this host",
with the console, any non-root account, and the untouched sudo path all still
available.

What this does **not** cover, deliberately: console, serial and IPMI logins, and
`su -`. Those are unrecorded today and are not made worse. It also does not
prevent a determined root user from evading recording — see §11.

## 2. sshd configuration

```
# --- Attribution: expose the authenticating certificate to the session ------
# Writes a temporary file listing the credentials used to authenticate, and
# names it in $SSH_USER_AUTH. This is how a session running AS root learns
# WHICH HUMAN's certificate opened it. Without it every transcript is
# attributed to "root" and to nothing else.
ExposeAuthInfo yes

# --- File transfer: logged, not transcribed ---------------------------------
# -l INFO is load-bearing; the default is ERROR, so without it you get nothing.
# sshd_config's own LogLevel and SyslogFacility do NOT apply to the sftp
# server -- they must be passed as arguments here.
Subsystem sftp internal-sftp -l INFO -f AUTH

# --- Direct root login over SSH: recorded -----------------------------------
Match User root
    ForceCommand         /usr/sbin/logsh-entry
    AllowTcpForwarding   no
    AllowAgentForwarding no
    X11Forwarding        no
    PermitTunnel         no
    PermitTTY            yes
```

### Shell startup files run before the recorder

`sshd` runs a forced command through the shell in the account's passwd entry.
What that shell reads before `-c` runs **ahead of logsh, unrecorded**, and can
`exec` something else in its place or prepare the environment the recorder
starts in. The file belongs to the account, so one recorded session is enough to
write it, and every later login can then go unrecorded.

| Account's shell | Read before the forced command |
|---|---|
| `zsh` | `~/.zshenv`, always (and `/etc/zshenv`) |
| `csh`, `tcsh` | `~/.cshrc` or `~/.tcshrc`, always |
| `fish` | `~/.config/fish/config.fish`, always |
| `bash` | `~/.bashrc`, if bash was built with `SSH_SOURCE_BASHRC` (several distributions do). This cannot be detected from outside: assume it |
| `sh`, `dash`, `bash` run as `sh` | nothing |

logsh cannot close this from inside: it has not started yet. For an account
that **must** be recorded, either:

- record it in [login-shell mode](logsh-deployment.md) instead, so that `sshd`
  starts the command through logsh itself; or
- give it a root-owned shell that reads no file of its own, and name the shell
  people should get, which then starts inside the recording:

  ```sh
  usermod -s /bin/sh root        # sshd runs: /bin/sh -c /usr/sbin/logsh-entry
  ```

  ```yaml
  force_command:
    shell: /bin/bash             # what the recorded session runs
  ```

  Console logins and `su -` then get `/bin/sh` too.

Keep `PermitUserEnvironment` at its default, `no`, and `AcceptEnv` free of
`BASH_ENV`, `ENV`, `ZDOTDIR` and `HOME`: each chooses what a shell reads.
The variables that would configure logsh itself, `GODEBUG` among them, it drops
on its own (see [logsh-deployment.md](logsh-deployment.md#the-recorded-users-environment-does-not-configure-the-recorder)).

`logsh -validate` warns for every account in `record_users` whose shell is one of
the above, when it can see that the forced command is in use: `sshd_config`
forces `logsh-entry`, `logsh.yaml` has a `force_command` section, or a key in the
account's `~/.ssh/authorized_keys` has `command="...logsh-entry"`. The last is seen
only when `-validate` can read that file, which for other accounts means running
it as root, and only at that path (not another `AuthorizedKeysFile`). It cannot
see a `force-command` carried only by a certificate, or the shells of accounts
that are not in `/etc/passwd`.

The `/bin/sh` remedy holds only while the account cannot change its shell back. A
user who may run `chsh` can choose any shell in `/etc/shells`, `bash` and `zsh`
among them, and then runs a startup file ahead of `logsh` again. Where the
account is one you do not trust to leave it, deny it `chsh` (through
`/etc/pam.d/chsh`, for one) or deploy login-shell mode, and run
`logsh -validate` regularly.

Deploy this the way you deploy any `sshd_config` change and no other way:
package it, gate it on `sshd -t`, **reload rather than restart**, canary one
host, then stage the rollout. A `ForceCommand` pointing at a missing binary makes
root's SSH login fail on that host.

`AllowTcpForwarding no` and its neighbours matter because port forwarding is the
one exfiltration path no terminal recorder can see. Refusing it beats recording
it badly.

## 3. Certificate critical options

The same value can be carried by the credential, so it applies on a host whose
configuration management has not converged yet:

```
ssh-keygen -s ca_key \
  -I "jsmith@CORP.EXAMPLE.COM" \
  -n root-web \
  -O clear \
  -O permit-pty \
  -O force-command=/usr/sbin/logsh-entry \
  user_key.pub
```

Three things to know:

- **`sshd_config`'s `ForceCommand` supersedes the certificate's.** That ordering
  is what you want — the host-level setting is the one configuration management
  owns and can fix in a hurry — but it means a host-level misconfiguration can
  silently defeat the credential-level one.
- **If an `authorized_keys` entry also carries a `command=`, the two must be
  byte-identical**, or `sshd` refuses the certificate. Audit the estate for
  existing `command=` entries — backup keys, `rrsync` wrappers, monitoring —
  before issuing certificates with `force-command`.
- **Keep the path stable.** `/usr/sbin/logsh-entry`, never a versioned path:
  rotating the forced command means reissuing certificates.
- **`~/.ssh/rc` still runs under a certificate's `force-command`**, unlike
  `sshd_config`'s, unless the certificate lacks `permit-user-rc` (`-O clear`
  above removes it) or `sshd` has `PermitUserRC no`. Shell startup files run first
  either way.

Unknown critical options cause a certificate to be *refused* rather than ignored,
so this fails closed on an sshd too old to understand it.

### Terminate sessions when their certificate expires

Issue an empty-valued `terminate-on-cert-expiry@cerberus` extension to opt a
certificate into expiry enforcement:

```sh
ssh-keygen -s ca_key -I "jsmith@CORP.EXAMPLE.COM" -n root-web -V +1h \
  -O clear -O permit-pty -O force-command=/usr/sbin/logsh-entry \
  -O extension:terminate-on-cert-expiry@cerberus user_key.pub
```

With `ExposeAuthInfo yes`, logsh reads the extension and the certificate's
`ValidBefore` timestamp from the credential accepted by sshd. At that instant,
it stops and then sends `SIGKILL` to the supervised shell or command and every
process in its Linux session, including separate job-control groups and
children forked while the session is being torn down, closes its relay, and
closes and delivers the record within the same time limits as for any other
session, so logsh can stay for a while after the shell has gone. This applies to
interactive shells, remote commands and routed file transfers.

Processes that outlive the shell (`nohup job &` followed by logging out) stay
subject to the deadline. When the shell exits while members of its session are
still running, logsh hands them to a detached supervisor
(`logsh __expiry-supervisor`, an internal command) that kills them at expiry and
exits as soon as the session is empty.

Each termination is logged to syslog (`authpriv`, tag `logsh`) as
`session_expired serial=<n> sid=<n> processes=<n>`, keyed by the certificate
serial. A member that could not be killed is logged at `err` as
`session_expiry_kill_failed`, and a session that could not be handed to the
detached supervisor as `session_expiry_handoff_failed`. Already expired
certificates are refused before launch, even if recording is configured to fail
open. The extension must have no
value; a nonempty value is refused. Infinite-validity certificates have no expiry
deadline. Certificates without the extension and plain keys keep their usual
session lifetime.

Terminal sessions show a startup banner with the expiration timestamp and the
time remaining. Configure the terminal notices in `/etc/logsh/logsh.yaml`:

```yaml
session_expiration_reminders: "1h,15m,5m,1m"
session_expiration_timezone: "UTC"
```

These defaults send reminders at one hour, fifteen minutes, five minutes and one
minute before expiry. Use comma-separated positive Go durations (such as `30m`
or `90s`); whitespace is trimmed and intervals are sorted automatically.
Duplicate durations, zero, negative and invalid durations are rejected.
Thresholds already passed at login are skipped to avoid a burst of reminders;
the startup banner still reports the remaining time. Set
`session_expiration_reminders: ""` to disable reminders while keeping the banner.
Set `session_expiration_timezone: local` to display timestamps in the server's
local timezone; the only accepted values are `UTC` and `local`.

Notices go directly to the user's terminal, preserving program stdout and stderr. Sessions without
a terminal, including ordinary SFTP, SCP and remote commands, receive no banner
or warning. Notice writes are best effort and time-limited so a client that stops
reading cannot hold up session termination.

Enforcement also applies when `record_users` excludes the account, nested
recording is skipped, or a recording failure uses fail-open or break-glass.
Those sessions retain a supervisor instead of replacing logsh with the target.
SSH logins using the login-shell symlinks also enforce the extension when sshd
exposes their authentication information; local logins are unaffected. A login
shell's environment is the user's to change (`su` without `-` keeps it), so on
that path the credential only restricts the session: it drives expiry and
renewal but never names who ran the session in the record.

This requires Linux pidfd support. OpenSSH ignores unknown extensions, so the
flag has no effect on hosts that do not run a supporting logsh, or when
`SSH_USER_AUTH` cannot be read. Expiry ends the supervised session, not other SSH
channels such as forwarding; keep the forwarding restrictions above. Processes
that logsh lacks permission to signal, processes that detach into a new session
with `setsid`, and a privileged user who disables the supervisor, are outside
this enforcement. After the shell exits, membership is tracked through
processes already known to be in the session; a process forked by a member that
then exits within about a second, before the detached supervisor rescans, can
escape. It is not process containment.

### Extending the connected session

To permit renewal, issue certificates with both empty-valued extensions:
`terminate-on-cert-expiry@cerberus` and `permit-session-renewal@cerberus`.
Connect using the updated Cerberus `cssh` client, then run in that shell:

```sh
cssh --extend
```

The command extends only the connected session. No account, hostname or session
identifier is needed. The local client requests a fresh certificate using the
original Cerberus request mode and retains Kerberos/OIDC credentials and the
private key locally. The supervisor verifies the CA, identity, underlying key,
principals, certificate restrictions and fresh proof of key possession before
adopting the new expiration. Failed renewal leaves the current deadline intact;
an expired session cannot be revived. Reminders are rescheduled after renewal.
Nested logsh sessions (for example a login shell started in each tmux window)
follow the outer session, whether or not they keep a transcript of their own: they verify each renewed certificate against the
original, adopt only later deadlines, and `cssh --extend` works from them too.
A new nested session started after an extension is accepted even though its
inherited certificate has expired. If the renewal socket cannot be created, the
session still runs and the original deadline stands.

The bridge uses remote Unix socket forwarding. Configure the SSH server:

```text
AcceptEnv CERBERUS_RENEW_SOCKET
# Place this in the appropriate Match block for accounts using logsh:
AllowTcpForwarding remote
PermitListen none
AllowStreamLocalForwarding remote
```

The certificate must also carry `permit-port-forwarding`; `DisableForwarding`
or other forwarding restrictions can prevent the bridge from opening. OpenSSH
also requires the remote forwarding permission for Unix sockets, so replace
`AllowTcpForwarding no` with `AllowTcpForwarding remote` and `PermitListen none`
in this account's existing Match block. The latter refuses remote TCP listeners;
local TCP and agent forwarding remain disabled. Install Cerberus's `cerberus-session`
helper on the client and its `cssh` shell function on both client and server;
the server-side function dispatches renewal to `logsh extend`.

## 4. logsh configuration

Add a `force_command` section to `/etc/logsh/logsh.yaml`. The shipped
[examples/logsh.yaml](../examples/logsh.yaml) carries a fully commented copy.

```yaml
record_users:
  - root            # WITHOUT THIS NOTHING IS RECORDED. See below.
# WITHOUT THIS NO CERTIFICATE NAMES ANYBODY. See "Trust the user CA" in section 8.
trusted_user_ca_keys: /etc/ssh/trusted_user_ca_keys
```

`record_users` must name `root` or `0`. This is the single most likely
misconfiguration and the most silent one: sessions are routed correctly and
recorded not at all. `logsh -validate` warns about it.

**Most hosts need no routes at all.** Whether an `internal-sftp` route is
required depends on what `sshd_config` does with sftp, and the shipped
configuration therefore ships without one:

| `Subsystem sftp` says | What you need |
|---|---|
| a real binary — RHEL, Fedora and Debian all do this by default | nothing; the client sends that path as its command and the default route runs it |
| `internal-sftp` | a route, because there is no binary to exec |

Do not guess from a table of paths — `logsh -selftest` reads `sshd_config` and
says which case the host is in, naming the `sftp-server` path that exists there
if a route is required:

```yaml
force_command:
  routes:
    internal-sftp:
      exec: [/usr/libexec/openssh/sftp-server, -l, INFO]   # path is per-distro
      record: false   # do not record the files themselves; see section 7
```

The binary lives in `/usr/libexec/openssh` on RHEL and Fedora,
`/usr/lib/openssh` on Debian and Ubuntu, and `/usr/lib/ssh` on Arch — which is
exactly why the shipped file names none of them.

## 5. Routing, and why the table is small

`ForceCommand` intercepts subsystems as well as commands, so a forced command
that unconditionally started an interactive recorder would break SFTP and modern
`scp` — OpenSSH 9.0 and later route `scp` over the SFTP protocol. logsh therefore
routes on `$SSH_ORIGINAL_COMMAND`.

The table is a **literal allowlist**, not a pattern language. A key is matched
exactly against the basename of the first whitespace-separated field: no globs,
no regular expressions, no prefix matching, no case folding.

| Client asked for | What runs |
|---|---|
| nothing | the account's own shell, as a login shell; recorded in full, with or without a terminal |
| `internal-sftp …` | the `sftp-server` binary named in the route |
| anything else | `<shell> -c "<the client's command>"`; recorded in full, with or without a terminal |

Only `internal-sftp` genuinely needs a route, because it is implemented
in-process inside `sshd` and has no binary to exec. A host whose `sshd_config`
names an external `sftp-server` binary needs no routes at all — that is already a
real command and the default route runs it.

**A route's argv comes from the configuration file and never from the client.**
The client's command reaches the program only through `$SSH_ORIGINAL_COMMAND` in
the environment, which is how `sshd` would have delivered it and how `rrsync`
expects to receive it.

Two consequences worth understanding before you extend the table:

- **An unmatched command is not restricted.** It reaches the default route as a
  single `-c` argument, which is exactly what `sshd` does with no `ForceCommand`
  at all. The table exists for commands that *cannot run as-is*, not to limit
  what root may do. Restriction belongs in the certificate's critical options.
- **Metacharacters defeat matching rather than exploiting it.**
  `internal-sftp; rm -rf /` has a first field of `internal-sftp;`, which is not
  the key `internal-sftp`, so it does not match — it falls to the default route
  and the shell handles the whole string as it always would. This is deliberate:
  a matcher that stripped punctuation first would match the route and silently
  discard the rest of the command, a change in meaning invisible to both the
  client and the transcript.

## 6. Which shell runs

The interactive and default routes run **the account's own shell, from its
`/etc/passwd` entry** — exactly what `sshd` would have exec'd had `ForceCommand`
not been there. So enabling the recorder changes which shell runs on no host.

This matters more than it looks. A single shell configured in `logsh.yaml` and
deployed fleet-wide would silently replace root's shell on every host where
root's shell is something else, and would leave an SSH login and a console login
giving different shells for the same account.

`force_command.shell` exists as an override for a host whose passwd shell is
unsuitable. It is normally unset, and `logsh -validate` warns when it is set. When
set, it must be one of the **values** in the `shells` map — that allowlist is what
stops an override naming a logsh symlink, which would make logsh exec itself and
record the session twice.

If root's passwd shell *is* a logsh symlink — a host running both deployments —
it is resolved through the `shells` map to the real shell, so the two compose into
one recorder rather than nesting a second.

`logsh -selftest` prints what will actually run, per host:

```
ok    force_command: interactive shell for root: /bin/zsh (from /etc/passwd)
ok    force_command: no internal-sftp route needed (/etc/ssh/sshd_config runs /usr/libexec/openssh/sftp-server)
```

On a host configured for `internal-sftp` with no route, it fails and gives you
the entry to paste, with the path that exists on that host:

```
FAIL  force_command.routes: /etc/ssh/sshd_config says 'Subsystem sftp internal-sftp',
      which has no binary to exec, and no internal-sftp route is configured
        internal-sftp:
          exec: [/usr/libexec/openssh/sftp-server, -l, INFO]
```

## 7. What gets recorded

| Session | Record |
|---|---|
| with a terminal | full `ttyout` transcript with timing, replayable with `sudoreplay` |
| no terminal: `ssh -T host`, `ssh host bash`, `ssh host cmd`, `sh -s`, `scp`, `rsync`, and any command matched by a route | `stdin`, `stdout` and `stderr` byte for byte, with who, what command, when and exit status |
| no terminal, command matched by a route with `record: false` | attributable metadata only: who, what command, when, exit status |
| sftp through a route with `record: false` | metadata, plus the sftp server's own per-operation syslog at `-l INFO` |

Whether there is a transcript or three separate streams is decided by **whether a
terminal is attached, never by whether a command was supplied**. `ssh -t
root@host cmd` supplies a command *and* allocates a pty, so it gets the terminal
transcript. That is deliberate: keying off the command would hand anyone who
passed `-t` a fully interactive session that nothing recorded.

A shell started without a terminal is still a shell. It runs whatever arrives on
stdin, so its streams are recorded unless the configuration says otherwise.
`log_stdin`, `log_stdout` and `log_stderr` control this:

| Setting | Shell, any unrouted command, and a routed one | Command matched by a route with `record: false` |
|---|---|---|
| unset (the default) | recorded | not recorded |
| `false` | not recorded | not recorded |
| `true` | recorded | not recorded |

A route's program is recorded like anything else unless the route says
`record: false`, which is for a program that moves bulk data and cannot be made
to run anything else, such as `sftp-server`. **Do not set it for `git-shell`.**
`git-shell` runs whatever the user has put in `~/git-shell-commands`, so
`ssh host git-shell` can start any program, including a shell.

`logsh -validate` warns about a stream set to `false`. It also warns about a route
with `record: false` whose program is a shell or `git-shell`, or could be replaced
by a user other than root because of who can write it or a directory above it.

**Upgrading with your own routes.** Earlier releases did not record the streams of
any routed command. They do now. To keep a transfer program unrecorded, add
`record: false` to its route. This includes an `internal-sftp` route copied from an
earlier example: without the setting, the files it transfers are recorded.

Recorded streams reach the program and the client unchanged, end-of-file is
passed on, a slow reader or log server holds the producer back, and exit status
and signals are preserved. What does differ, and is worth knowing:

- **Volume.** The log store grows by the size of the data moved, file transfers
  included. With `server.journal_directory` set, so does the spool.
- **Secrets.** Whatever is piped to a command is recorded as sent. The server's
  password filter masks terminal input only.
- **Pipes.** The program sees pipes where it would have seen `sshd`'s sockets.
- **Order.** When stdout and stderr go to the same place (`2>&1`), the relative
  order of the two is not guaranteed.
- **Read-ahead.** Input is read before the program asks for it. In a loop such as
  `while read h; do su - user -c ...; done < hosts`, redirect the command's
  stdin from `/dev/null`.
- **A reader that goes away.** The program gets a broken pipe, as it would
  without logsh. If it carries on regardless for 5 seconds the session is hung
  up (see the deployment guide).
- **Background processes.** The session lasts until everything holding its output
  has closed it, as it does for an `ssh` client. Input is no longer forwarded
  once the command itself has exited.

A route with `record: false` hands its program the client's own descriptors -- no
pipe, no copying goroutine -- so an sftp transfer is full speed and does not
produce a record the size of the payload.

**`log_ttyin: false` does not mean keystrokes go unrecorded.** Terminal echo puts
nearly everything typed into the `ttyout` stream regardless. What the setting
protects is the moments echo is *off* — password and passphrase prompts — which is
the material worth keeping out of a transcript store. Say that plainly in any
user-facing notice; the opposite claim is a promise the software does not keep.

## 8. The session record

A certificate-authenticated root session whose certificate verifies against
[`trusted_user_ca_keys`](#trust-the-user-ca) carries the human in `submituser`, the
same field `sudo` uses for the account that escalated:

```
submituser              jsmith@CORP.EXAMPLE.COM
submituid               0
runuser                 root
runuid                  0
logsh_cert_keyid        jsmith@CORP.EXAMPLE.COM
logsh_cert_serial       20260819000137
logsh_cert_ca           SHA256:FF270WGkZMiYH/uz…
logsh_cert_principals   ["root-web","root-everywhere"]
logsh_cert_valid_after  2026-08-19T08:00:00Z
logsh_cert_valid_before 2026-08-19T16:00:00Z
logsh_auth_method       publickey-cert
logsh_ssh_command       internal-sftp -l INFO -f AUTH
logsh_ssh_client        10.20.30.41 51234
```

Note that **`submituid` stays 0** while `submituser` names a person. There is no
local uid for a certificate principal. The numeric ids describe the process; the
name describes the authenticated identity. Anything joining on `submituid` must
not read it as identifying a human.

### Stripping the Kerberos realm

`strip_cert_realms` lists realms to remove from the key ID before it is recorded
as `submituser`, which is useful when the rest of your estate keys on bare
usernames:

```yaml
strip_cert_realms:
  - CORP.EXAMPLE.COM
```

With that set, the record above carries `submituser jsmith` while
`logsh_cert_keyid` still reads `jsmith@CORP.EXAMPLE.COM`. **The raw certificate
field is never shortened**, so the realm remains recoverable from every record.

Matching is case-insensitive, and only the realm after the last `@` is removed,
so an instance survives: `jsmith/admin@CORP.EXAMPLE.COM` becomes `jsmith/admin`.

Realms not listed are left in place. A certificate issued under a realm this
host never expected keeps it, rather than being recorded as a bare name that
reads like a local account.

This sharpens the `submituid` caveat above rather than softening it: with the
realm gone, `submituser jsmith` *looks* like a local account while `submituid`
still describes the root process. It is not a local account, and nothing should
join the two.

**A session with `logsh_auth_method: publickey` and no key ID is a root login
that arrived without a certificate** — the break-glass account, or a key a
fallback audit missed. Its credential is identified by `logsh_auth_key` alone.
That is worth a SIEM rule: it is precisely what a certificate migration means to
eliminate.

### Trust the user CA

A certificate names somebody only if a CA you trust signed it. Tell logsh which
CAs those are, in `/etc/logsh/logsh.yaml`. The file has the format of sshd's
`TrustedUserCAKeys`, and can be the same file:

```yaml
trusted_user_ca_keys: /etc/ssh/trusted_user_ca_keys
```

The file and its directory must be owned by root and writable by nobody else.
logsh runs as the session user, so the file also has to be readable by that
user. Without this setting, if the signature does not verify, or if the
certificate is not valid when the session starts, `submituser` is
left as the account and the record carries only what the certificate claims:

```
logsh_auth_method             publickey-cert-unverified
logsh_unverified_cert_keyid   jsmith@CORP.EXAMPLE.COM
logsh_unverified_cert_serial  20260819000137
logsh_unverified_cert_ca      SHA256:FF270WGkZMiYH/uz…
logsh_unverified_cert_valid_after   2026-08-19T08:00:00Z
logsh_unverified_cert_valid_before  2026-08-19T16:00:00Z
```

logsh also logs this at `crit`, with the reason. Alert on it: on a host
configured correctly it means somebody ran `logsh-entry` with a certificate of
their own making or an old one, a CA is missing from the file, or a connection
opened while the certificate was valid (`ControlMaster`) started another session
after it ran out. `logsh -selftest` warns when the file cannot be used.

sshd checks the validity period when a connection authenticates. logsh checks it
again when the session starts, because certificates are not secret and an
expired copy must not name its holder. A bound that is not set is recorded as
`always` or `forever`.

logsh does not check whether a certificate has been revoked. sshd's
`RevokedKeys` is what refuses a revoked certificate at login. A copy of a revoked
certificate that is still in date, presented to `logsh-entry` by hand, would
still name its holder.

One more limit remains. logsh cannot bind the certificate to the key that
authenticated this connection: it shows that a trusted CA issued it and that it
is in date, and relies on `SSH_USER_AUTH` naming the file sshd wrote for who
presented it. Somebody who can run `logsh-entry` with an environment of their own
can present another person's certificate while it is still valid.

logsh reads the file named by `SSH_USER_AUTH` only if it is a regular file (not
a symbolic link), owned by the session user or root and not writable by group or
other, which is how sshd creates it.

Attribution failure is never fatal. If `SSH_USER_AUTH` is missing, unreadable or
refused, logsh logs at `crit` and records the session unattributed — an
unattributed recording beats a refused root login.

## 9. Enabling a host

In this order:

```bash
logsh -validate                    # config content and permissions
logsh -selftest                    # what will actually run on THIS host
```

`-selftest` fails if a route's program is missing or not executable, so a package
postinst can gate on it. Read its `interactive shell for root:` line and confirm
it is the shell you expect.

Then push the `sshd_config` change, and **before closing your existing session**,
open a fresh `ssh root@host` from a second terminal. Confirm you get a shell,
that `$PATH` looks right — which proves the profile ran, i.e. the shell was
exec'd as a login shell — and that `sftp` and `scp` still work.

## 10. Removing it — ordering matters

**Remove the `Match User root` block and reload `sshd` before removing the
package.**

On an enrolled host, `sshd_config` names `/usr/sbin/logsh-entry`. Removing the
package deletes that symlink, and root can no longer log in over SSH to that
host. Unlike the login-shell deployment, no `/etc/passwd` entry is involved, so
the installer's restore-accounts-first ordering does not protect you here.

`logsh-install.sh uninstall` refuses while `sshd_config` or `sshd_config.d/`
still mentions `logsh-entry`, naming the file and line. Pass `--force` only when
automation has already removed the block. (`--force` is not listed in the
script's `usage` output; the refusal message names it.)

The guard refuses in two cases, and they read alike but are not:

- **A reference was found.** The message names the file and line. The check is a
  substring match, so a commented-out `ForceCommand` line or a stale `.bak` file
  under `sshd_config.d/` will also trip it.
- **A config could not be read.** The message says so explicitly: `cannot be read,
  so it cannot be cleared of references`. `grep` exits differently for "no match"
  and "could not read", and treating them alike would be fail-open on a guard
  whose whole purpose is preventing a lockout — an unreadable `sshd_config` would
  read as "no reference" and the symlink it still names would be deleted.

Both directions over-refuse rather than under-refuse, which is the correct bias
here. **Read which message you got before reaching for `--force`.** The second
case usually means a permissions problem unrelated to logsh, and the fix is to
make the file readable rather than to override the guard — `--force` on an
unreadable config removes the symlink without anyone having established whether
sshd still needs it.

## 11. Break-glass, and the residual

Two paths, both to be drilled before any widening:

- **Recording is broken, host reachable.** The root-owned marker file
  `/etc/logsh/bypass`. While it exists, sessions proceed unrecorded with a loud
  banner on the terminal and a `crit` syslog entry. It is honoured only if root
  owns it and nobody else can write it. It also works when `logsh.yaml` cannot
  be loaded; then no route applies, and `/etc/logsh` must be writable by root
  alone. See [the deployment guide](logsh-deployment.md#the-configuration-is-read-strictly).
- **Host unreachable.** A second uid-0 account with a distinct username, so
  `Match User root` does not apply to it, key-only, gated to a bastion, alerting
  on every authentication.

State the trade plainly: a break-glass path that bypasses recording is a path
that bypasses recording. Keep it available but expensive, and test it quarterly —
an untested break-glass path is a fiction.

**Known residual.** `SSH_USER_AUTH` is an environment variable, and certificates
are not secret. Anybody who can run `/usr/sbin/logsh-entry` by hand and holds a
copy of another person's genuine certificate can write it to a file of their own,
point the variable at it and produce a misattributed record; the CA signature
proves who the certificate was issued to, not who is presenting it. The record's
`submituid` and `runuser` still show the account that really ran it. This is
accepted rather than mitigated: any mitigation available to a process running as
the session user is defeatable by that same user. Session recording buys accountability
and forensics within a bounded tampering window; it does not buy containment. The
control that actually bounds the window is getting records off the host quickly
and alerting when one does not arrive.
