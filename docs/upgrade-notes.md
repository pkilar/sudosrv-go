# Upgrade notes

## Unreleased

This release tightens the server, the relay and `logsh`. Some configurations
that used to work are now refused, and some clients, scripts and monitoring
rules need changing. Read the first section before you upgrade a host.

The [README](../README.md) and the
[logsh deployment guide](logsh-deployment.md) describe the behaviour in full.

### Action required

Check these before upgrading each host:

1. **logsh: check the configuration.** `logsh.yaml` is now read strictly. An
   unknown key, a second YAML document, an empty file or a missing
   `record_users` makes it unusable, and `logsh` then refuses sessions. A host
   that records nobody must say `record_users: []`. Entries must be account names
   or decimal uids. Run the new release's `logsh -validate` against the host's
   file before installing it.
2. **logsh: name the SSH user CA.** A certificate names a person only if a CA in
   the new `trusted_user_ca_keys` file signed it. It is a top-level key of
   `logsh.yaml`. Until it is set, certificate sessions are recorded as
   unattributed, with a `crit` alert.
3. **Server: check the configuration.** Run the new release's
   `sudosrv -validate` as the service user. It checks more than it did and can
   fail where it passed. The causes are listed under
   [Configuration](#configuration).
4. **Packaged server: check the listener.** The packaged configuration now binds
   the plaintext listener to `127.0.0.1:30343`, not `0.0.0.0:30343`. Package
   managers replace a configuration file that was never edited, so remote `sudo`
   clients of such a host can no longer connect after the upgrade. Configure a
   TLS listener, or edit the file, first.
5. **Packaged server: check what the service needs.** The unit no longer grants
   `CAP_NET_BIND_SERVICE`, so a port below 1024 needs a drop-in. See
   [Packaging](#packaging).
6. **Relay chains: upgrade a relay and the server it forwards to together.** A
   relay of an earlier release takes the new `server shutting down` message for
   a refusal and parks the journal as `*.log.rejected`, and it acknowledges some
   messages that an upgraded upstream refuses. An upgraded relay in front of an
   old upstream can forward bytes that are not UTF-8, which the old server
   cannot decode. Where the two cannot be upgraded together, upgrade the relay
   first: only sessions that carry such bytes then wait for the upstream.
7. **Sequence files: repair damaged ones.** An empty or damaged `seq` file now
   stops `%{seq}` sessions with an error instead of counting from zero. Write the
   last number used into it, or remove it. Do not run an earlier release and this
   one on the same log directory at the same time.

### logsh

- A configuration that cannot be loaded refuses sessions. The break-glass marker
  `/etc/logsh/bypass` is now honoured in that state too.
- **More is recorded.** Sessions without a terminal (commands, `scp`, `rsync`,
  `git`, `sftp`) have their streams recorded unless `log_stdin`, `log_stdout` and
  `log_stderr` are `false`, as the old example file set them. Commands matched by
  a `force_command` route are recorded unless the route sets `record: false`.
  Make room in the log store and the journal spool. Secrets piped to a command
  are recorded.
- **A recording failure now acts at once.** Under `fail_closed` the session is
  killed with `SIGKILL` and no further input or output passes, so a full spool or
  a lost stream ends sessions.
- **Spools are checked.** A spool directory, or a parent of it, that another
  account could tamper with is a recording failure at the start of the session.
  A shared spool must be owned by root with the sticky bit.
- **Spooled journals are delivered by `logsh -deliver-spool`**, which the
  packages run from `logsh-deliver.timer` (see [Packaging](#packaging)). Replace
  hand-made units. New journals are named `*.v2.journal`; journals left by an
  earlier release are listed and not sent. A refused journal is kept as
  `*.rejected`, one with no exit as `*.incomplete`, one whose outcome is unknown
  as `*.indeterminate`. A record with a gap is renamed `*.journal.incomplete`
  and never sent. New settings `server.delivery_journal_timeout` (10m) and
  `server.delivery_run_timeout` (1h) bound a run.
- **The log server must close the connection** once it has stored the exit, as
  `sudosrv` and `sudo_logsrvd` do. Otherwise the journal is kept.
- **TLS 1.2 is AEAD only**, and `SSL_CERT_FILE` and `SSL_CERT_DIR` of the
  recorded user are ignored. Name a private CA in `server.ca_bundle`.
- **Certificates** name their holder only while valid. `logsh` checks no
  revocation. Listing an account in `record_users` also records other local
  accounts with the same uid.
- **A certificate can end its session.** A certificate issued with the
  `terminate-on-cert-expiry@cerberus` extension has its session killed when it
  expires, and is refused at login once it has expired, also where recording
  fails open. Terminal sessions show the expiry time at login and reminders
  before it: `session_expiration_reminders` (default `1h,15m,5m,1m`) and
  `session_expiration_timezone` (default `UTC`) are new top-level keys of
  `logsh.yaml`. Where the certificate also carries
  `permit-session-renewal@cerberus`, `cssh --extend` renews the connected
  session. Other certificates and plain keys are not affected. See the
  [forced-command guide](logsh-forcecommand.md#terminate-sessions-when-their-certificate-expires).
- **Command log.** With `command_log` enabled, a program run through `sudo`,
  `su` or another set-id program is no longer traced: the log says where it let
  go, in `FOLLOW=` and `EXEC=` fields, and when such a program replaces the
  session's shell the log of that session ends there. The new setting
  `command_log_setid: deny` never lets go, so those programs run without
  privilege and fail for recorded users. A set-id program not owned by root gets
  no privilege under the command log. Shell loops are much slower under it for
  users other than root. `#` and `;` in values are written `#043` and `#073`.
- **Nested sessions** are skipped only on proof of an outer recorder. A second
  transcript is now kept inside `tmux` or `screen`, under `su` to another
  account, with redirected streams, and for a nested `logsh` of an ordinary
  account. `LOGSH_SESSION` is no longer read. Under `sudo` to an account other
  than root, `submituser` is that account and the claimed name is kept as
  `logsh_unverified_sudo_user`.
- A session ends when its command exits even if the client keeps stdin open. A
  hangup or termination signal finalises the record; a child still running five
  seconds later is killed. After certificate expiry `logsh` can outlive the shell
  while it delivers the record. A background process left behind reads
  end-of-file on a captured stdin.
- `GODEBUG`, `GOGC`, `GOMAXPROCS`, `GOMEMLIMIT`, `GOTRACEBACK`, `HOSTALIASES`,
  `LOCALDOMAIN` and `RES_OPTIONS` no longer affect the recorder. The user's shell
  still gets them.
- `logsh -validate` warns about shells that read a startup file ahead of a forced
  command, and about mistakes in routes and `record_users`.

### Configuration

The server now refuses to start, and to reload, when:

- a file or directory path is relative (`iolog_dir` may start with
  `%{LIVEDIR}`), a listen address is not `host:port` or has `*` as its host
  (leave the host empty), a host does not resolve, a duration is negative, or
  `server_operational_log_level` is unknown;
- `tls_check_peer` is set without `tls_cacert_file` (or the new
  `tls_check_peer_system_roots: true`), or with a plaintext listener off
  loopback;
- `tls_ciphers_v12` names a CBC suite or a TLS 1.3 suite;
- `iolog_mode`, `dir_permissions` or `file_permissions` is not octal, exceeds
  `0777`, or leaves files or directories group-writable. The values are now read
  as octal with or without a leading `0` or `0o`, so an unquoted `440` changes
  meaning;
- `logfile.path` of the event log is not a regular file (`/dev/null` is refused:
  use `log_type: none`);
- the management API has a token shorter than 32 characters, an
  `auth_token_file` that is a symbolic link (a mounted secret often is) or is
  owned by neither root nor the daemon's user, or a plaintext listener off
  loopback without `api.allow_plaintext_non_loopback: true`;
- in relay mode, the cache directory's filesystem has neither no-replace rename
  nor hard links.

A file that sets only `listen_address_tls` no longer opens the plaintext port
`127.0.0.1:30343` as well. Anything local that relied on it, such as a `logsh`
without `(tls)`, needs `listen_address` set. An empty value there is an error.

A reload is now all or nothing, re-reads the TLS files every time, and is
rejected if one of them cannot be read. A new `relay.relay_cache_directory` is
ignored until a restart, and journals already waiting keep the old delivery
settings.

### Packaging

- The packaged configuration is mode `0640`, owner root and group `sudosrv`, and
  logrotate creates the event log `0640`. An edited configuration or logrotate
  file keeps its old owner, mode and `create` line: tighten them by hand.
- The `sudosrv` unit is sandboxed: `UMask=0027`, no capabilities, only IPv4, IPv6
  and UNIX sockets, and a system call filter. A port below 1024 needs
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` in a drop-in; a zoned link-local
  listen address needs `RestrictAddressFamilies=AF_NETLINK`; a directory outside
  `/var/log/sudosrv` and `/var/spool/sudosrv-cache` needs `ReadWritePaths=`.
  `TimeoutStopSec` is 90 seconds.
- The `logsh` packages ship `logsh-deliver.service` and `logsh-deliver.timer`.
  Debian enables and starts the timer. RPM follows systemd presets, which do not
  enable it on a stock host, and Arch leaves it disabled: run
  `systemctl enable --now logsh-deliver.timer`. A unit of the same name under
  `/etc/systemd/system` overrides the packaged one.
- `logsh-install.sh` now uses `usermod`, which the packages require. It fails if
  the password file is locked; on Arch, pacman removes the package even then, so
  check that no account still uses `logsh`. A line of `/etc/shells` that an
  earlier install joined together is not repaired.
- On Fedora, new links and `/etc/shells` entries are under `/usr/bin`.
- Release binaries are built with `-trimpath`.
- Regenerating the protocol code, which `make build` does, needs `protoc` 27.0
  or newer.

### Relay

- **A journal is now written and synced before the client is told it is
  stored.** A journal that cannot be opened or written refuses the command, and
  a stalled cache disk stalls the client.
- **Look for parked journals.** `*.log.rejected`, `*.log.failed` (a failed write
  or fsync of an unfinished session), `*.log.incomplete` (no exit, or damage) and
  `<journal>.cut<n>` (what a restart cut off) are never sent or removed. A taken
  name gets a numbered form such as `<uuid>.2.log`. They are counted on the
  metrics line, in a warning at startup and at `GET /api/v1/relay`.
- **A journal is deleted only once the upstream is known to have it.** For every
  kind of session the upstream must close the connection cleanly, with
  `close_notify` over TLS. An upstream or TLS proxy that does not is sent the
  same sessions again and again.
- **Rejects and alerts outside a session are now forwarded upstream**, also
  while `require_upstream` refuses the client.
- An abandoned session is delivered after a grace period, five minutes by
  default, and cannot be resumed after that. At most eight deliveries run at
  once, four of them for unfinished sessions. Each of those holds its slot while
  the relay waits for the upstream's commit points, more than 10 seconds: to a
  server of this project it allows two of the server's commit intervals. A wait
  for the upstream to close ends after five minutes, or `response_timeout` if
  longer.
- A restart is refused while the journal is in use, after its exit, after a
  failed write, for an event-only session and for a `resume_point` that is
  missing, malformed or beyond what is held.
- With `require_upstream` set, a refused command now closes the connection and
  is logged as an alert, not as an accept.
- The relay offers only AEAD suites for TLS 1.2.

### Server

- **Commit points come later.** The first I/O record of a session is no longer
  answered at once. A 10-second timer starts with it, and each tick acknowledges
  the position reached at the previous one: a commit point arrives 10 to 20
  seconds after the records it covers, never together with a record, and an idle
  session gets one too. The commit point after a stored exit still comes at once
  and covers everything. A client that reconnects resumes from a slightly older
  point. The reason is that `sudo` takes a commit point equal to its elapsed
  time, arriving after it has sent its exit, as the end of the session, and could
  then report success before the server had stored the exit. As with
  `sudo_logsrvd`, an exit delayed in the network more than an interval behind its
  last record can still be overtaken.
- **One writer per session.** A restart is refused while another connection
  holds the session, after its exit, for a `resume_point` that is not on a record
  boundary, or when a stored stream is shorter than `timing` says. A session
  opened with a client certificate is resumed only by a client whose
  certificate has the same subject and names.
- **More messages are refused**, in both modes: rows or cols above 65535,
  negative delays, an I/O accept with an empty `runargv`, `..` as a user, group,
  host or command name, rejects and alerts that lack what `sudo_logsrvd`
  requires, and info lists that could not be recorded as sent (repeated or
  server-owned keys, over-long keys or more than 1024 entries). Info entries that
  `sudo_logsrvd` ignores are left out with a warning. Out-of-state messages are
  answered with the error texts of the current `sudo_logsrvd` source.
- **Field lengths are checked**, as `sudo_logsrv.proto(5)` documents them: 255
  bytes for a user or group name, 1023 for `submithost`, and 4095 for `command`,
  `runchroot`, `runcwd`, `source`, `submitcwd` and `ttyname`. A message with a
  longer value is refused.
- **Errors end the exchange.** An error reply closes the connection, and so does
  a lone reject or alert. A message that cannot be stored fails the session
  instead of being acknowledged.
- A peer that sends no accept, reject or restart within `server_timeout` is
  dropped. `server_timeout: 0` removes the limit.
- **Shutdown** tells clients with an unfinished exchange
  `server shutting down`, after a last commit point that stops one record short
  of what is stored. `sudo` treats this as a lost connection.
- **Over TLS** the server ends the TLS session cleanly only for an exchange it
  has stored or refused. Otherwise it cuts the connection, so that the sender
  keeps its journal.
- **Management API.** Sessions are named by a random `session_id`, which changes
  on restart; lookup by UUID or `log_id` is gone, and `server_log_id` is no
  longer returned. Paths, environment and storage UUID need
  `api.expose_sensitive_fields: true`. Every request is authenticated before it
  is routed. At most 64 connections with the token are served (the next gets
  `503`) and 1024 without it (one at random is closed), and a request is read
  for at most five seconds.
- `SIGHUP` or `SIGTERM` during startup no longer kills the daemon. A panic in one
  connection or relay task is logged and counted, not fatal.
- Each session records the client's address and certificate identity. The new
  `server.tls_check_submithost` (off by default) also refuses an accept whose
  `submithost` is not named by the client certificate. It does not belong on a
  server that receives from relays.
- The daemon's own log writes a byte that is not UTF-8 as `\xHH`.
- **wiredump** with `-content=false` prints no buffer bytes, and escapes
  unprintable text taken from a file.

### Storage layout

- **The default layout is one level deeper**:
  `<log_directory>/aa/bb/cc/<session-uuid>`. Reject records are there too, or at
  `aa/bb/<uuid>` under an older session. Update scripts that expire or collect
  by depth.
- **A `%` in a substituted value stays a `%`.** A value put into `iolog_dir` or
  `iolog_file` for a `%{...}` escape, such as a user name, was read again as a
  time code, so a client that called itself `%H` chose the directory its
  sessions went to. It is now kept as it is.
- **Symlinks** below `log_directory` that are absolute or lead out of it now
  refuse the session. Use a bind mount to keep part of the tree elsewhere.
- **A completed `timing` file** has the `iolog_mode` permissions without the write
  bits: `0400` by default, where it was `0440`. Set `iolog_mode: 0640` to keep
  group read access.
- **Re-used files under root.** When a later session re-uses a directory, a
  daemon run as root now gives a file that an earlier session left read-only
  the `iolog_mode` permissions, as an unprivileged daemon already did. Before,
  such a file kept the mode it had.
- **`log.json` no longer has `alerts`, `sub_commands` or `restarts`.** Read
  `events.jsonl`. It now carries `server_peer` and `server_compressed`, and
  integer lists such as `rungids`.
- A backslash in `log.json` and `events.jsonl` is written as the six-character
  JSON escape `\u005c`, so a text search for the raw form no longer matches.
  A byte that is not UTF-8 is written `\xHH` in JSON and `#ooo` in the plain
  formats.
- Resumed sessions may leave `<name>.cut<n>` files holding what was cut off. The
  password filter is restored on resume, and masks to the next newline when it
  cannot tell.
- `%{seq}`, `%{rand}` and `XXXXXX` templates never reuse a directory. A template
  with none of them is warned about, because later commands replace earlier
  recordings. A crash can leave a `.seq-*` file, which can be deleted.
- The new `local_storage.fsync_on_commit` (off by default) syncs before every
  commit point.

### Event log

- **Records change.** `COMMAND=` now includes the arguments, spaces in the
  command path are written `#040`, `;` in other values `#073`, and the JSON
  format adds `runargv`, `runenv`, `submitenv` and the integer lists.
  Environments can hold secrets. DEL, C1 controls, U+2028 and U+2029 are escaped,
  and so are control characters in the user name that starts a line of the
  `sudo` format.
- **New records.** Sub-command accepts and rejects, in-session alerts, the exit
  of a resumed session, refused commands (`session refused by log server: ...`)
  and sessions that could not be sealed or completed
  (`session record not sealed: ...`, `session record incomplete: ...`).
- A later syslog message of a split record starts with `(command continued)`.
- **A destination that stops taking data is given up on.** An event that was not
  delivered is logged by the daemon at `ERROR` with its record and counted as
  `eventlog_write_failures`. A reload or shutdown gives a slow destination
  10 seconds for what is queued. Beyond 4 MiB of such records, the daemon log
  carries short lines with a SHA-256 of each record.
