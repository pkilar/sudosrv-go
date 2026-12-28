# Go Sudo I/O Log Server

[![CI][ci-badge]][ci] [![golangci-lint][golangci-lint-badge]][golangci-lint] [![Go Reference][pkg.go.dev-badge]][pkg.go.dev] [![License: Apache 2.0][license-badge]][license]

A standalone I/O log server for sudo, written in Go. It is an alternative to sudo's native `sudo_logsrvd` that speaks the same protocol, so it receives logs from sudo clients (version 1.9.0+). It does not have every `sudo_logsrvd` option and differs on purpose in places; [CONFORMANCE.md](docs/logsrvd-reference/CONFORMANCE.md) lists how.

Upgrading from an earlier release? Read [the upgrade notes](docs/upgrade-notes.md) first: some configurations that used to work are now refused.

The server stores what the sudo client sends about a command: who ran what, and, when I/O logging is on, its terminal input and output (password input is masked by default). It is meant for security auditing, forensic analysis, and troubleshooting.

## Features

- **Protocol Compatibility**: Implements the `sudo_logsrv.proto` protocol buffer specification used by sudo for remote logging. Strings are accepted as arbitrary bytes, as sudo sends them (a command argument or working directory need not be UTF-8): file names on disk and relayed messages keep the bytes, and text records name each invalid byte (see [Strings That Are Not UTF-8](#strings-that-are-not-utf-8)).
- **Dual-Mode Operation**:
  - **Local Storage Mode**: Saves I/O logs to the local filesystem in the format `sudoreplay` reads.
  - **Relay Mode**: Forwards logs to an upstream `sudo_logsrvd` or compatible server with **store-and-forward caching** and exponential backoff reconnection to handle network interruptions without data loss.
- **Escape Sequences**: Log paths can be built from the sudoers `%{...}` escapes and the common `strftime` conversions (`%{user}`, `%{seq}`, `%{epoch}`, `%{command}`, etc.).
- **Password Filtering**: Automatically masks password input in captured sessions (enabled by default).
- **Secure Communication**: Supports TLS for encrypting log streams in transit. Dual TCP/TLS listeners can run simultaneously.
- **Packaging**: Debian (`.deb`), RPM, and Arch Linux packages with systemd service units included.
- **Cross-Platform Binaries**: Stripped and statically linked binaries for `linux/amd64` and `linux/arm64`.
- **Configurable**: All settings managed through a `config.yaml` file.

## Getting Started

### Prerequisites

- Go 1.27+
- Protocol Buffer Compiler (`protoc`) 27.0 or newer, which the schema's edition 2023 syntax requires (`make build` regenerates the Go code; with an older `protoc`, build the committed code with `go build ./cmd/sudosrv`). `protoc-gen-go` is pinned in `go.mod` and needs no separate install.
- `make`

### Building

```bash
# Build for local architecture (auto-runs proto generation + go mod tidy)
make build

# Build stripped release binary
make build-release

# Cross-compile release binaries (linux-amd64 + linux-arm64)
make release-all

# Build statically linked binaries (CGO_ENABLED=0)
make release-static-all
```

### Running Tests

```bash
make test
```

### Running the Server

1. Copy `examples/config.yaml` to `config.yaml` and edit to suit your environment.
2. Run:

```bash
make run
```

Or specify a config file path:

```bash
make run CONFIG=/etc/sudosrv/config.yaml
```

### CLI Flags

```
-config=<path>       Path to configuration file (default: config.yaml)
-log-level=<level>   Log level: debug, info, warn, error (overrides the configured
                     level, across reloads too)
-version             Print version and exit
-help                Print usage and exit
-dry-run             Validate configuration and exit without starting
-validate            Validate configuration file
```

**Exit codes**: `0` success, `1` general failure, `2` configuration error, `3` server error

A panic while serving a client drops only that connection; the server keeps running. It is logged at ERROR
with its stack and the peer address, and counted as `connection_panics` in the periodic "Server metrics"
line. Any non-zero count is a bug worth reporting.

In local mode each rejected command is stored as a `log.json` in a new directory of its own under
`log_directory`, synced to disk. The file takes that name only once all of it
is written, so a failed write leaves no partial record. If it fails, the client is sent `error logging reject event`, the connection is
closed and `message_errors` is incremented.

In relay mode a rejected command, and an alert sent outside a session (such as for repeated wrong
passwords), are journalled to `relay_cache_directory`, synced to disk and forwarded upstream. See
[relay mode](#a-note-on-relay-mode-store-and-forward-only).

## Configuration

Example `config.yaml`:

```yaml
server:
  mode: "local"                    # "local" or "relay"
  listen_address: "127.0.0.1:30343" # plaintext, unauthenticated: keep on loopback
  # listen_address_tls: "0.0.0.0:30344" # what a network-facing listener should be
  # tls_cert_file: "/etc/sudosrv/server.crt"
  # tls_key_file: "/etc/sudosrv/server.key"
  # tls_check_peer: false         # require + verify client certificates (mutual TLS)
  # tls_cacert_file: "/etc/sudosrv/ca.pem"# CA bundle for them; required with tls_check_peer
  # tls_check_peer_system_roots: false # trust every system CA instead of a bundle
  # idle_timeout: 30m             # off by default; see note below
  # server_timeout: 30s           # write deadline, and time to the first Accept (default 30s)
  server_operational_log_level: "info"

# Settings for when server.mode is "local"
local_storage:
  log_directory: "/var/log/gosudo-io"
  # iolog_dir: "%{LIVEDIR}/%{user}"
  # iolog_file: "%{seq}"       # without %{seq}, %{rand} or XXXXXX, later sessions
  #                            # replace earlier ones
  # iolog_mode: 0600             # one knob; file and directory modes derive from it
  #                              # (0600 -> file 0600, dir 0700; 0640 -> 0640/0750)
  # dir_permissions / file_permissions are deprecated overrides, kept so existing
  # configs keep loading. Setting either warns at startup.
  # All three are octal, as in sudoers: 440, 0440 and 0o440 are the same mode.
  # Anything else, or a value above 0777, is refused. So is a mode that lets the
  # group write (sudo_logsrvd would accept it).
  # compress: false
  # fsync_on_commit: false       # see "What a commit point guarantees"
  # password_filter: true
  # passprompt_regex:            # REPLACES the built-in prompt set when present
  #   - "[Pp]assword[: ]*"

# sudo's event log: one audit line per command. Defaults to syslog/authpriv,
# as sudo_logsrvd does. Set log_type: "none" to turn it off.
# Sub-command accepts, rejects and alerts inside a session are logged too.
# After a restart the exit is logged with the user, host and command, taken from
# the stored session. If they cannot be read, the line says "incomplete record".
# Lines carry the command with its arguments. The json format also carries the
# run and submit environments, which may hold secrets: restrict who reads it.
# Over syslog, long sudo-format lines are split between characters, after a
# space where one fits, and each further message is marked "(command
# continued)"; removing each message's prefix and joining them gives the line
# (short of the space at a break if the syslog daemon trims trailing spaces).
# A json record is sent as one message, so raise your syslog daemon's maximum
# message size (rsyslog's default is 8 KiB) to keep large ones whole. Its keys
# come in a fixed order, what identifies the command (event, timestamp, tsid,
# users, host, command) first and runargv, runenv and submitenv last, so that a
# daemon that cuts a record cuts the client's lists. A message the syslog
# socket itself will not take, json or sudo format, is split until it does.
# A syslog daemon that is slow but still reading loses no event: they wait their
# turn. One that has taken nothing for 10 seconds counts as stopped: the event
# being sent and those waiting behind it are given up.
# A reload and a shutdown are bounded however the destination behaves. Events
# logged from then on go to the new one at once (during a shutdown they are
# reported instead),
# and the old one has 10 seconds for those already on their way to it; what it
# has not taken by then is given up, however busy it is. A reload can therefore
# put a new event ahead of an older one of another session; the events of one
# session keep their order. A write that cannot be interrupted, as to a logfile
# on a hung mount, is reported after one second more and may still arrive.
# An event the destination does not take is written, with its record, at ERROR
# in the daemon's own log, and counted in eventlog_write_failures on the
# periodic metrics line. A record, or a submitting user's name, of more than
# 64 KiB is cut there, followed by "[cut: N bytes in all]". What a cut takes is
# the end of what stands last: the command and its arguments in a sudo record,
# the argument and environment lists in a json one. Every other field stands
# ahead of them and is kept, unless a client has made one of those that long.
# While a destination is being replaced or closed, that reporting is bounded:
# - 4 MiB of records are repeated in full; each event after that gets a short
#   line with its time, submit user and host, tsid and command (256 bytes of
#   each), and record_bytes and record_sha256, the length and SHA-256 of the
#   record the full report would have carried (the "record" value, uncut), to
#   match a copy kept elsewhere;
# - it ends at most 5 seconds after those 11 (10 to drain, 1 for such a write),
#   and one last line says how many events were not reported at all. So a reload
#   or a shutdown takes at most 16 seconds for the event log, however slow the
#   destination and the daemon's log are; a slow daemon log can cost records.
# Delivery is reported at least once, not exactly once: an event can be both
# partly or wholly at the destination and in the daemon's log. That is so for a
# split syslog record of which only the first messages went (the report says how
# many), and for a write that did not return.
# THE DAEMON'S OWN LOG CAN THEREFORE HOLD WHAT THE EVENT LOG WOULD HAVE:
# commands with their arguments and, with log_format json, the environments,
# with any secrets in them. Its permissions matter as much as the event log's.
# The event log is not synced to disk (nor is sudo_logsrvd's): a crash of the
# host can lose the last events written.
# A record that could only be partly written to the logfile, as on a full disk,
# is reported like any other failure, and the next one starts on a line of its
# own. To see how the file ends, it is opened for reading as well where its
# permissions allow.
# The sudo format writes control characters, C1 (U+0080 to U+009F) and DEL
# included, as #ooo, and a semicolon in a value that would read as the " ; "
# between fields as #073. COMMAND is last and keeps its semicolons.
# The json format, and the daemon's own log, write DEL, the C1 controls, U+2028
# and U+2029 as JSON escapes, so that each record is one line to every reader;
# the values parse back unchanged.
# The logfile must be a regular file (not a FIFO or a device). One that another
# process keeps locked is written after 10 seconds without the lock.
# On shutdown the event log is closed last, once the connections have finished.
# Connections still running when the shutdown timeout expires are cut off as the
# process exits right afterwards: what they had yet to record, such as the exit
# of the command, is not recorded anywhere.
#eventlog:
#  log_type: "syslog"            # none | syslog | logfile
#  log_format: "sudo"            # sudo | json
#  log_exit: false

# Settings for when server.mode is "relay". server.mode is the only switch that
# enables relaying, so setting upstream_host while mode is "local" is rejected at
# startup rather than silently storing every session on this host.
# relay:
#   upstream_host: "127.0.0.1:30344"
#   use_tls: false
#   connect_timeout: 15s           # bounds the dial only
#   response_timeout: 30s          # how long the upstream may take to answer
#   relay_cache_directory: "/var/log/gosudo-relay-cache"
#   reconnect_attempts: -1         # -1 = infinite, 0 = only once, at the next start
#   require_upstream: false        # true = refuse commands when upstream is down
#   tls_cert_file: "/etc/sudosrv/relay.crt"# client cert presented upstream (inherits server's)
#   tls_key_file: "/etc/sudosrv/relay.key"# (inherits server's)
#   tls_cacert_file: "/etc/sudosrv/ca.pem"# CA used to verify the upstream (inherits server's)
#   max_reconnect_interval: 1m

# Optional read-only management API. Omit the block (or leave listen_address
# empty) to disable. See "Management API" below for endpoint details.
# api:
#   listen_address: "127.0.0.1:30345"
#   auth_token_file: "/etc/sudosrv/api.token" # see "Token" below
#   # tls_cert_file: "api.crt"
#   # tls_key_file:  "api.key"
```

### Listening on the network

The plaintext listener (`listen_address`) has neither encryption nor authentication:
whoever can reach it can submit session logs. The packaged configuration and the
examples therefore bind it to loopback. To accept logs from other hosts, use the TLS
listener with client certificate checking:

```yaml
server:
  listen_address_tls: "0.0.0.0:30344"
  tls_cert_file: "/etc/sudosrv/server.crt"
  tls_key_file: "/etc/sudosrv/server.key"
  tls_check_peer: true
  tls_cacert_file: "/etc/sudosrv/ca.pem"
```

The packaged file carries the same lines, commented out.

**Which listeners are opened.** `127.0.0.1:30343` is the default only for a file that
sets neither `listen_address` nor `listen_address_tls`. As soon as either key appears,
you get exactly what the file names: a file with only `listen_address_tls` has no
plaintext listener, and an empty value counts as setting the key.

With `tls_check_peer: true` a plaintext listener would let a client skip the
certificate check. The configuration is therefore **refused** (at startup, on SIGHUP
and by `-validate`/`-dry-run`) when that listener is not on loopback, meaning
anything other than a `127.0.0.0/8` address, `::1` or `localhost`. On loopback it is
allowed and reported with a warning, since any local user can use it.

**Upgrade note: `listen_address_tls` alone.** Such a configuration used to open the
loopback plaintext listener as well. It no longer does. If something on this host
relies on that port, for example a local `logsh` or `sudo` sending without `(tls)`,
add `listen_address: "127.0.0.1:30343"` explicitly. A SIGHUP applies the same rule
and closes the port; connections already open on it are not interrupted.

**Upgrading a package.** Earlier packages shipped `listen_address: "0.0.0.0:30343"`.
The deb, rpm and Arch packages replace a configuration file that was never edited, so
such an install listens on loopback only after the upgrade and remote sudo clients can
no longer connect. By default sudo refuses to run a command when it cannot reach its
log server, so change the configuration **before** upgrading: move the clients to TLS,
or edit `/etc/sudosrv/config.yaml` (a comment recording the decision is enough) so
that the package keeps your file. A file you have edited is never replaced.

### Configuration is parsed strictly

An unrecognised key anywhere in the config file is a **fatal load error**, not a warning.
`sudo_logsrvd` behaves the same way (`illegal key` aborts its parse), and the reason is
worth stating: a typo'd `iolog_dir` or `password_filter` that is silently ignored leaves
you running the default while believing you configured something else. On a log server
that is a silent auditing gap, so it fails at startup where you will see it.

The same applies to a `relay` block left with `mode: "local"` — rather than quietly
running local storage and never contacting the upstream, the load is rejected.

Values that cannot work safely are rejected too:

- **Paths** must be absolute, so that they do not depend on the directory the daemon was
  started from. `iolog_dir` may also start with `%{LIVEDIR}`.
- **Listen addresses** must be `host:port` (`:port` for all interfaces; the `*` that
  `sudo_logsrvd.conf` takes there is refused).
- **Durations** may not be negative. `server_timeout: 0` disables that timeout, and
  `idle_timeout` is off at `0` or below. `reconnect_attempts` may not be below `-1`.

Two things only draw a warning at startup: a plaintext listener that is not on loopback,
and a `log_directory` (or, in relay mode, `relay_cache_directory`) that is writable by
group or others or is not owned by the user the daemon runs as.

`-validate` and `-dry-run` also load the certificates, keys, CA bundles and API token,
check the event log settings, and check that the listen hosts resolve, that the event
logfile can be appended to or created, and that the relay cache directory can be used or
created. They bind no port and create or change no file, so what only a start can tell is
not covered, such as a port that is taken or an address this host does not have. Run them
as the service user (`sudo -u sudosrv sudosrv -validate -config /etc/sudosrv/config.yaml`),
so that file permissions and the ownership warning reflect what the daemon will see. A run
as root does not prove that the service user can write the paths, and `-validate` says so.
Nor does a run outside the systemd unit's sandbox show what the sandbox makes read-only.

### Mutual TLS

`tls_check_peer: true` makes a client certificate **mandatory** on the TLS listener: a
peer that presents none is rejected during the handshake, not merely recorded as
unverified. `tls_cacert_file` names the CA bundle those certificates are verified
against: name the CA that issues your sudo hosts' certificates.

**Upgrade note: the bundle is now required.** `tls_check_peer: true` without
`tls_cacert_file` is a configuration error. It used to verify against the platform
trust store, where any certificate a public CA has issued to anyone passes. If that is
really what you want, say so with `tls_check_peer_system_roots: true`; the setting has
no effect when a bundle is named. `sudo_logsrvd` uses the system store without being
asked.

**TLS 1.2 cipher suites.** Only forward-secret AEAD suites (GCM, CHACHA20-POLY1305) are
negotiated, whether or not `tls_ciphers_v12` is set; a list that names a CBC suite is
refused, and so is one that names a TLS 1.3 suite, since TLS 1.3 suites are not
configurable. This matters only with `tls_min_version: "1.2"`.

It is **off by default**, matching `sudo_logsrvd`, whose `tls_checkpeer` also defaults to
false. Turning it on rejects every client that is not already provisioned with a
certificate, so roll it out to clients first.

A named bundle that cannot be read, or that contains no certificates, is a **startup
error** rather than a fallback to the system store. That is deliberate: a typo in the
path would otherwise leave you trusting the entire public web PKI instead of the one CA
you meant, and nothing would look wrong.

#### Who sent a session

The submituser and submithost of a session are what the client claims. Beside
them the server records what it can see for itself: the client's address and,
with mutual TLS, the subject and subject alternative names (DNS, IP, email, URI)
of its verified certificate. A certificate with neither is recorded by its
SHA-256 fingerprint. `sudo_logsrvd` records neither the address of a restarting
client nor any certificate.

- **Local mode**: the `server_peer` object in `log.json`, also in the records of
  rejected commands. Each restart adds its own `server_peer` to its line in
  `events.jsonl`. Clients cannot send a value under that name, and
  `sudoreplay` ignores it.
- **Relay mode**: `<uuid>.peer.jsonl` in `relay_cache_directory`, one line for
  the client that opened the session and one for each restart. What is sent
  upstream does not change, so the upstream knows the session as the relay's.
  The file stays beside a parked journal and is removed once the journal is
  delivered; after that the daemon log is the only record of the client.
- **Daemon log**: every session, record and restart logs
  `Recorded client identity` at info level.

A session opened with a verified certificate can only be resumed by a client
whose certificate has the same subject and the same names, so a renewed
certificate still resumes it, and any two certificates that agree on all of
those count as the same client. A session opened without a certificate
(plaintext, or TLS without `tls_check_peer`) is not tied to its address, which a
client may legitimately change: it can be resumed from anywhere, and the new
client is recorded. Sessions stored by earlier releases carry no record and
behave the same way.

#### Matching submithost against the certificate

`server.tls_check_submithost: true` refuses any accept, including a sub-command
accept, whose `submithost` is not a DNS name or IP address among the subject
alternative names of the client's certificate (wildcards as in TLS; the common
name is not used). The client gets the error
`submithost does not match the client certificate` and the command is written to
the event log as an alert. It is off by default and needs `tls_check_peer`;
every accept over the plaintext listener is refused too.

Before turning it on:

- sudo sends the short host name unless sudoers sets `fqdn`, so certificates
  must list the name sudo actually sends.
- Turn it on only where sudo clients connect directly. A server receiving from
  a relay sees the relay's certificate and would refuse every session.
- Rejects and alerts are recorded whatever host they name.

#### The relay side

A relay talking to an upstream that requires client certificates needs to present one.
The three relay TLS keys each **inherit from the `[server]` section independently** when
unset, matching C's `TLS_RELAY_STR` behaviour:

```yaml
server:
  tls_cert_file: "/etc/sudosrv/host.crt"      # also used by the relay unless it overrides
  tls_key_file:  "/etc/sudosrv/host.key"
  tls_cacert_file: "/etc/sudosrv/ca.pem"
relay:
  tls_cacert_file: "/etc/sudosrv/upstream-ca.pem"   # only the CA differs; cert and key still inherit
```

Inheritance is per key, not all-or-nothing. Overriding just the CA above leaves the relay
still presenting `host.crt` — if it were all-or-nothing, that config would silently stop
presenting any certificate and every flush would fail at the upstream handshake while the
local cache grew.

### Reloading the configuration (SIGHUP)

A SIGHUP that arrives while the daemon is still starting is acted on once it has started.
A level given with `-log-level` is not replaced by the configured one.

Every SIGHUP reads the configuration file again and, when a TLS listener is configured,
the TLS certificate, key and CA bundle as well, whether or not their paths changed. So
rotating the CA bundle is: replace the file, then reload. A CA removed from the bundle
is refused from the next handshake on, including by clients trying to resume an earlier
TLS session. Connections that are already open are not dropped, even if their
certificate is no longer trusted; restart the daemon to close them.

A reload is all or nothing. If anything in it fails (the file does not load or validate,
a TLS file cannot be read or parsed, the event log cannot be opened, a new listen
address cannot be bound, the log level is unknown), the reload is rejected, the error is
logged and the whole previous configuration stays in force: listeners, TLS settings,
event log and log level. A change to `server.mode`, `server.max_connections`,
`api.listen_address`, the API token settings or the API certificate paths needs
a restart, and rejects the reload in the same way. The one thing a rejected reload still does is reopen the event
logfile in force, so that logrotate's reload keeps working while the file holds a
mistake. A logfile that only the rejected configuration names is not created.

In relay mode, `relay_cache_directory` cannot change at runtime: the reload logs a
`WARN` naming it and keeps the directory in use. A restart applies it, and does
not move the journals left in the old one. Other `relay` settings, such as
`upstream_host`, apply to sessions that start after the reload. Journals already
waiting for delivery, those found at startup included, keep the settings they had
until a restart, and a `WARN` names the keys that changed.
Replace a CA bundle atomically (write a new file, then rename it
into place): a bundle cut short after its first certificate still parses.

(A certificate and key renewed in place are also picked up without a signal, at the next
handshake. The CA bundle is read at startup and on SIGHUP only.)

### A note on `idle_timeout`

**It is off by default, and you should usually leave it off.**

`sudo_logsrvd` never disconnects an idle client — it arms its read event with no
timeout, because "client messages may happen at arbitrary times". `sudosrv`
matches that default.

The reason this matters more than a normal timeout knob: sudo's
`ignore_iolog_errors` defaults to **false**, so a client that loses its log
connection does not just stop logging — it **kills the command it is running**.
Set a finite `idle_timeout` and an interactive `sudo -s` left sitting at a prompt
past the deadline gets its shell SIGKILLed out from under the user. A larger
value only delays that; a root shell left open overnight still dies.

Any value `<= 0` (including omitting the key) disables the deadline. Set a
positive duration only if you accept the above and specifically need idle
connections reclaimed sooner than TCP keepalive does.

#### Connections that never start a session

Before a session starts there is nothing to protect, so there is a bound: a client has
`server_timeout` (default 30s), counted from the connection being accepted, to deliver
its first `AcceptMessage`, `RejectMessage` or `RestartMessage`. That includes the TLS
handshake and the hello. A client that has not is disconnected and its
`max_connections` slot freed, and the daemon logs `No Accept, Reject or Restart message
within server_timeout`. From that message on the connection has no read deadline, as
above. `server_timeout: 0` removes the bound. `sudo_logsrvd` has no such limit.

### A note on relay mode: store-and-forward only

Relay mode is **always store-and-forward**, and deliberately so. Every session is
journalled to `relay_cache_directory` as it happens and forwarded upstream only
after the client's `ExitMessage`. A rejected command, or an alert outside a
session, is a whole record by itself: it is journalled, synced and forwarded at
once, then retried, deleted or kept by the same rules as an event-only session
(below). If it cannot be journalled, the client is sent `error logging reject
event` or `error logging alert event`. There is no streaming mode and no knob to
select one.

Records go upstream as the client sent them, with one addition: an `ExitMessage`
with no `run_time` is sent with a zero one, which means the same and which
released `sudo_logsrvd` requires. The journal keeps the client's message.

`sudo_logsrvd` offers both: its default relay streams each message upstream as it
arrives, and `store_first = true` switches it to journal-then-forward. This
server implements C's `store_first` behaviour unconditionally. Two consequences
follow directly from that and are worth stating plainly:

- **No live upstream view.** The upstream never observes a session in progress,
  so real-time monitoring of a running command from the central host is not
  possible. Use the [management API](#management-api) against *this* server for
  a live view instead.
- **A client that dies without sending `ExitMessage` delays its record.** Its
  journal stays in the cache for a grace period, in which the client can still
  resume the session with a `RestartMessage`. After that the running daemon
  sends what the journal holds, and an I/O session is then parked as
  `*.log.incomplete` (below) once the upstream has confirmed it. The grace
  period is five times
  `max_reconnect_interval` and at least one minute: five minutes by default. A
  restart that arrives later is refused. A daemon that shuts down during the
  grace period sends the journal at its next start.

A third consequence is the `ServerHello` handshake. Because the upstream is not
dialled until the session ends, this server answers a client's `ClientHello`
immediately, from its own configuration. C's *streaming* relay instead defers the
downstream `ServerHello` until it has connected to the upstream and received the
upstream's `ServerHello`, so a client there can observe an upstream outage as a
delayed or absent greeting. Here it cannot — again matching C's `store_first`
timing, which sends the greeting up front for the same reason.

The journal is what the server's acknowledgements rest on:

- Each message is written to the journal before the server goes on, and a
  commit point is sent only after the journal and its directory entry have been
  fsynced. A stalled cache disk therefore stalls the client.
- A journal that cannot be opened or written refuses the command, or ends the
  session: nothing further is accepted for it, and nothing is acknowledged that
  is not on disk. Messages sent after the `ExitMessage` are refused.
- A journal has one owner at a time. A lock on the file keeps out a second
  daemon sharing the cache directory. A finished session waiting for the
  upstream keeps neither the file open nor the lock, so a long outage does not
  use up file descriptors; it locks the journal again for each delivery attempt
  and gives up if another process has meanwhile moved or removed it.

Journals are delivered at most eight at a time, so an outage, or the backlog
that follows it, does not open a connection per session. A finished session
queues its journal, which is sent at once while fewer than eight deliveries are
under way. No more than four of the eight are of unfinished sessions (below),
each of which keeps its place while it waits for commit points, so a burst of
abandoned sessions does not hold back finished ones; the rest of the burst waits
its turn. One that fails is queued again after an exponential backoff with
jitter, from about a second up to `max_reconnect_interval`, for as long as
`reconnect_attempts` allows. An upstream that is slow to answer therefore delays
the journals behind it; `journals_waiting` shows how many there are. Orphan
recovery at startup uses the same queue, so a journal that cannot be delivered
then is tried again while the daemon runs. A shutdown leaves what is queued in
the cache directory for the next start.

A `RestartMessage` resumes a session from its journal, and is refused when the
journal

- still has an owner: the old connection, which the server keeps until it
  notices it is gone, a delivery queued or under way, or another daemon;
- does not exist (it was delivered or parked, or the `log_id` is unknown);
- has had a failed write or fsync;
- is event-only, so there was never I/O to resume;
- already holds the `ExitMessage`, or cannot be parsed;
- is asked to resume at a `resume_point` that is missing, malformed, or beyond
  the elapsed time it holds.

A crash or a full disk can leave the last record of a journal torn, or a run of
zero bytes where blocks were never written. A restart cuts that off before
appending; the client resends from its `resume_point`. Damage with other data
behind it is left alone: the restart is refused, and delivery sends what
precedes it and keeps the file.

A torn last record cannot always be told from a damaged length prefix with whole
records behind it, so a restart first copies what it is about to cut to
`<journal>.cut<n>` (`<uuid>.log.cut1`, `.cut2`, ...) and syncs it, and refuses the
restart if that fails. A `WARN` names the copy and how many bytes it holds. The
relay never sends or removes these files: look for them, along with the parked
journals below, check them for records that did not reach the upstream, and
delete them yourself. The startup line counts the copies as `cut`.

A journal is deleted only once it has been read to its end and delivered. One
that cannot get that far is renamed and kept, and nothing retries or removes it.
No rename in the cache directory replaces a file. Where a name is taken, the
journal gets a numbered one (`<uuid>.2.log`, `<uuid>.2.log.rejected`), which is
delivered, counted or left alone as the name without the number would be. So the
cache directory needs a filesystem that has hard links or `RENAME_NOREPLACE`:
at startup, and with `-validate` and `-dry-run`, relay mode tries the rename
there once and refuses a directory that has neither. (The report-only modes skip
a directory that does not exist yet or that they may not write to.) Where only
hard links work, a journal is renamed by linking it and removing the old name.
If a crash in between leaves a parked journal with its `*.log` name as well,
the next start removes that name with a `WARN` and does not send it.

- `*.log.incomplete`: an I/O session with no `ExitMessage` whose records the
  upstream has confirmed (see below), or a journal with a
  damaged record: a length over the limit, content that does not parse, no
  message type, or an end inside it. The journal is read through before any of it
  is sent; the records before the damage are then sent upstream and the file is
  set aside, and a `WARN` gives the offset of the damage. Only a failure to read
  the file is retried.
- `*.log.rejected`: the upstream answered with an error or abort.
- `*.log.failed`: a write or fsync of the journal of an unfinished session
  failed on the relay (a full or failing disk). Acknowledged records may not be
  on disk, so the session cannot be resumed and nothing of it is sent upstream.
  If even the rename fails, an `ERROR` says so: restarts are refused until the
  daemon is restarted, and repair the disk before restarting it.

**Waiting for a commit point.** The relay waits for the upstream's commit point
for as long as the upstream is getting somewhere: a commit point later than any
before it, or (on Linux) more data acknowledged, starts `response_timeout` over.
A repeated or earlier commit point does not. A delivery that makes no progress
for that long fails, gives up its place among the eight and is retried behind the
journals that have not been tried. However it progresses, no wait for one commit
point lasts more than 5 minutes (or `response_timeout`, if that is longer), so
that an upstream that sends ever later commit points, none of them covering the
session, cannot keep its place for good. `logsh` waits for its server by the
same rules.

**Sending an unfinished I/O session.** Nothing sends a parked journal again, so
before an I/O session with no `ExitMessage` is parked the upstream has to show
that it has all of it. The relay sends the records, holds the last I/O record
until the upstream has sent no new commit point for 11 seconds, then waits for a
commit point that covers that record and for a clean close, as for an event-only
session (below). The pause is there for earlier releases of this server, which
send a commit point only as they store a record at least 10 seconds after the
previous one. A session with two or more I/O records takes about 30 seconds to
deliver, to this server or to `sudo_logsrvd`, and one with a single record about
20 to this server and 10 to `sudo_logsrvd`, occupying one of the eight
deliveries that can run at once.

If the upstream refuses the session the journal is parked as `*.log.rejected`.
If it makes no progress towards that commit point for `response_timeout` plus 20
seconds, does not close the connection, or resets it, the journal stays
`*.log` and is sent again from the start under the usual retry rules. Each
attempt is a new session to the upstream, so it can then hold more than one copy
of it, under different log IDs, some of them partial; the relay logs a `WARN`
with the number of times the journal has been sent. (`sudo_logsrvd` as a relay
never forwards a journal without an `ExitMessage`.)

**Deleting a finished journal.** The final commit point of an I/O session covers
its elapsed time, which its `ExitMessage` adds nothing to: a commit point sent
before the upstream stored the exit looks the same. So after it the relay also
waits for the upstream to close the connection, by the rules below. An error
there parks the journal as `*.log.rejected`; anything else but a clean close
keeps it for another attempt.

The upstream acknowledges nothing for an event-only session (one with I/O
logging off), a reject or an alert. After sending one the relay ends its side of
the connection and waits for the upstream to close it. The upstream gets
`response_timeout`, plus 100ms for each record sent, since it stores them one at
a time, and on Linux `response_timeout` again for as long as it goes on
acknowledging data. The whole wait ends after 5 minutes (or `response_timeout`,
if that is longer), so that an upstream that never closes cannot hold one of the
eight deliveries for longer; the journal is kept and sent again. Each time a journal is sent and not confirmed, a `WARN`
says how many times that has happened since the daemon started: a number that
keeps growing means the upstream is being sent the same records over and over.
The journal is deleted only if the close is clean and the upstream's TCP stack
had acknowledged everything sent to it (read from `TCP_INFO`, so on Linux; on
other systems the relay can only wait a second for a reset). A reset, a timeout,
an upstream that had ended its side before the last record was sent, one that
says it is shutting down or, over TLS, a close without `close_notify` keeps the
journal for another attempt, so the upstream can receive such a session twice. A
TLS terminator in front of the upstream that drops connections without
`close_notify` makes every such journal stay and be resent.

With `reconnect_attempts: -1`, the default, an upstream or a TLS-terminating
proxy that never closes cleanly receives a new copy of such a session on every
attempt, without end. If `times_sent` in the `WARN` keeps growing while the
upstream holds the session, fix the proxy so that it passes the upstream's
`close_notify` through, or point `upstream_host` at the server itself.

**When this server closes cleanly.** A relay or `logsh` sending to this server
takes its `close_notify` for the statement that the exchange is stored, and
anyone on the network path can end their stream after any record without holding
a key. The server therefore sends `close_notify` only after it has stored the
`ExitMessage`, a reject or an alert outside a session; after an error message
that says why it is closing, the shutdown one included; or when the client ended
the TLS session first. Every other connection, such as one whose stream simply
stopped, timed out or could not be read, is closed without it, and the sender
keeps its journal.

One limit remains, because the protocol has no acknowledgement for these
sessions: an upstream that receives a record and then fails or dies before
storing it, yet closes the connection normally, cannot be detected. Nor does the
TCP evidence reach past a TCP proxy or load balancer in front of the upstream:
it acknowledges on the upstream's behalf, so it then proves delivery to the
proxy only.

A server of this project that shuts down (a relay is another one's upstream)
tells every client whose exchange is unfinished `server shutting down` before it
closes the connection, and a relay treats that as a reason to try again. Sudo
treats the message as it does a lost connection. A relay built before this
message existed takes it for a refusal and parks the journal as
`*.log.rejected`, and an upgraded relay can forward bytes that are not UTF-8, which
a server of an earlier release cannot decode. So upgrade a relay and the servers
it forwards to together; where that cannot be done, upgrade the relay first.

Ahead of that message, a session with an I/O log gets one last `commit_point`,
after the session is closed (nothing is sent if that fails). Unlike that of
`sudo_logsrvd`, it never covers the last stored record: it is the end of the
last record before the stored time, and it is sent only if that is ahead of the
previous commit point. A commit point covers session time, which an exit does
not add to, so one for everything stored would tell a client that has already
sent its exit that the whole session is here, when the exit is not. Such a
client is told of less than it sent and takes the session as interrupted. One
that resumes it sends the last record again: a local session is cut at the
`resume_point` and holds the record once, while a relay appends to its journal,
which then holds it twice. No point is sent if the server has read the command's
exit and not stored it. Those sent while a session runs keep further behind: see
"What a commit point guarantees".

Before it exits, the server closes every session that is still open, so that a
compressed recording is complete and a relay's journal is on disk, and a relay
stops the deliveries of those sessions, which resume at the next start. It
waits, within the same shutdown timeout, for a delivery that was already under
way to stop, so that none is cut off while it sends or renames a journal. A peer
that has stopped reading is given one second to take the last message. What the
shutdown itself cuts off, such as a TLS handshake, is not counted as a failure.

**Watch for parked journals.** Each one is the only copy of a session that the
upstream does not have in full, and it takes an operator to deal with it. The
daemon logs a `WARN` with the file and the reason when it parks one, and another
at startup with the totals if the cache holds any. The
[management API](#management-api) reports the counts at `GET /api/v1/relay`,
with the number of journals still waiting to be delivered. A parked journal you
remove leaves the counts; one you add or rename by hand is seen at the next
start. The periodic "Server metrics" line of a relay carries the same counts
as `relay_journals_waiting`, `relay_journals_rejected`,
`relay_journals_incomplete`, `relay_journals_failed` and `relay_journals_cut`
(the `.cut<n>` copies a restart left, described above; the API calls it
`journals_cut`).

A panic while a journal is being forwarded does not stop the server. It is
logged at `ERROR` with its stack, that journal stays in the cache directory, and
orphan recovery retries it at the next start.

### A note on `require_upstream`

Because relay mode is store-and-forward, an upstream outage does not stop people
using sudo — but it does mean a privileged command can run before any log server
has seen it, which is fail-open with respect to auditing. This is the default.

`require_upstream: true` inverts that. The upstream must be reachable when the
session is accepted, or the command is refused, the user is told why and the
connection is closed; the event log gets an alert for it, not an accept. Use it
where policy requires an auditable path to exist before privileged execution, and
accept the consequence: while the upstream is down, sudo is down.

While the upstream is down, a reject or an alert outside a session is answered
with the same error, but it is journalled first and delivered when the upstream
returns: it reports something that has already happened. A client that sends it
again afterwards gives the upstream a second copy. If it cannot be journalled,
the client is told that it was not logged instead.

This mirrors the choice `sudo_logsrvd` makes with `store_first` — its default
relay streams upstream and refuses the command when the relay list is exhausted;
its `store_first` mode behaves like this server's default.

### Commands the server does not record

Every command the server answers with an error, whatever the cause (the
upstream check above, a full or unwritable disk, a message it will not accept),
leaves one `alert` record in the event log, with the command's fields and a
reason starting `session refused by log server: `. Watch for it: the command
may still have run. sudo sends the accept of a command without I/O logging and
does not wait for the answer, and by default it ignores log errors. The record
follows `alert_priority`, so `none` there drops it.

Inside a session, the event log gets a sub-command's accept or reject, an alert
or the exit only once the session has stored it, so it never claims a record the
server does not hold. What cannot be stored leaves an `alert` with the session's
log ID and the cause instead:

- A sub-command's reject, an alert or the exit: the reason starts `session
  refused by log server: ` and says what was lost, such as `exit status 1 not
  stored`. An exit is reported this way even with `log_exit: false`. A
  sub-command's accept is reported as a refused command, as above.
- Terminal I/O, a window size or a suspend: one alert per session, whose reason
  starts `session record incomplete: `. The transcript stops there.

In local mode, a session whose exit was stored but whose `timing` file could not
then be made read-only gets both its `exit` record and an alert whose reason
starts `session record not sealed: `. The client still gets an error.

In relay mode an exit, or a reject or alert outside a session (each a journal of
its own), can reach the journal and then fail to be sealed. The relay forwards
it all the same, so it gets its usual record in the event log, and one alert
with it that does not say `not stored`: after a failed close the alert's reason
starts `session record not sealed: `, and after a failed fsync `session record
may not be durable: `. The client gets an error.

### Messages the server refuses

Both modes apply the same checks before anything is stored, journalled or
acknowledged, so a relay accepts nothing that the server it delivers to would
refuse for its content. A refused message gets an error, the connection is
closed, and no part of the message is kept. These match `sudo_logsrvd`:

- an accept or reject needs `submit_time` and non-empty `submituser`,
  `submithost`, `runuser` and `command`; a reject also needs a reason;
- an alert needs `alert_time` and a reason, and, if it carries any info values,
  the same four;
- user, group and host names and paths have length limits, and `runuid` and
  `rungid` must be valid IDs;
- an exit needs a non-negative `exit_value`, and a signal of at most 10
  characters from `A-Z`, `0-9`, `+` and `-`;
- I/O, window size and suspend messages need a delay (I/O buffers also data),
  and are refused in a session that records no I/O;
- a delay, `run_time` or `resume_point` needs seconds of 0 or more and
  nanoseconds below one second, and a window size rows and columns from 0 to
  65535 (`sudo_logsrvd` has no upper bound). A session's elapsed time stops at
  the largest value it can hold instead of wrapping;
- an empty message is refused.

One check is this server's own: the accept that starts a session is refused if a
user, group, host or command name in it is `..`, which cannot be part of a log
path. A relay cannot know the upstream's `iolog_dir` template or the state of
its disk, so those can still make it refuse a journal (`*.log.rejected`).

### A note on relay TLS verification

When `use_tls` is on, the upstream's certificate chain **and** hostname are
verified on every dial. `sudo_logsrvd` does not do this: its `[relay]
tls_checkpeer` falls back to `[server] tls_checkpeer`, which defaults to off, so
stock C accepts any upstream that completes a handshake.

Being stricter than C is intentional — a relay forwards complete transcripts of
privileged sessions, and an unverified peer is an unauthenticated one. Go's
certificate must chain to the CA bundle named by `relay.tls_cacert_file`, or by
`server.tls_cacert_file`, which it inherits when unset; with a bundle named,
nothing else is trusted. So a server that names the CA of its *client*
certificates there needs `relay.tls_cacert_file` as well, if another CA issued
the upstream's certificate. With neither set, the system trust store is used
(where a private CA can be installed). If the upstream
uses a certificate that cannot be trusted either way,
`tls_skip_verify: true` reproduces C's posture; it is the only escape hatch and
the daemon logs a loud warning when it is set, at startup and on a SIGHUP that
reads it.

For TLS 1.2 (`tls_min_version: "1.2"`) the relay, like `logsh`, offers only the
forward-secret AEAD suites (AES-GCM and ChaCha20-Poly1305) that the server side
accepts, and no CBC suite. A `sudo_logsrvd` built against OpenSSL 1.1.1 or later
offers them.

With `use_tls` off and an `upstream_host` that is not `localhost` or a loopback
address, the daemon warns at startup and on reload: transcripts, passwords
included, cross the network unencrypted, and whoever answers can acknowledge
them. A plaintext connection also has no authentic close, so the rule that a
clean close means stored holds over TLS only: a plaintext upstream link is
trusted by definition, and anyone on it can make the relay delete a session the
upstream never received.

**The relay trusts its upstream.** A journal is deleted on the upstream's word:
its commit points, or a clean close, say a session is stored, and nothing in the
protocol lets the relay check that. An upstream that lies, is compromised, or is not the server
you meant to name can therefore make the relay delete the only copy of a
session. `sudo_logsrvd` as a relay trusts its upstream in the same way. Verified
TLS is what establishes which server is being trusted.

With `reconnect_attempts: 0` nothing is sent upstream while the daemon runs. A
finished session stays in the cache until orphan recovery at the next start
tries it once. The daemon warns of this at startup and on reload.

### Supported Escape Sequences

For `iolog_dir` and `iolog_file`:

| Category | Sequences |
|----------|-----------|
| User | `%{user}`, `%{uid}`, `%{group}`, `%{gid}` |
| RunAs | `%{runuser}`, `%{runuid}`, `%{rungroup}`, `%{rungid}` |
| Host/Command | `%{hostname}`, `%{command}`, `%{command_path}` |
| Time | `%{year}`, `%{month}`, `%{day}`, `%{hour}`, `%{minute}`, `%{second}`, `%{epoch}` |
| Generated | `%{seq}`, `%{rand}`, `%{LIVEDIR}`, `%%` |

### Numbered and Random Session Directories

A template with `%{seq}`, `%{rand}` or a trailing `XXXXXX` gives every session
a new directory. If the directory it names already exists, the server takes the
next number (or a new random value) instead of writing into it, and logs a
warning. After 1000 taken directories the session is refused; the counter keeps
its place, so later sessions carry on from there.

The counter is the file `seq` in `log_directory`: six base-36 digits and a
newline, as `sudo_logsrvd` writes it. A file that holds anything else, an empty
one included, is not read as zero: sessions that need a number are refused until
you write the last number used into it, or remove it to count from the start.
The 4-byte binary file of early releases is converted. The server does not
follow a symlink named `seq`, and locks the file the way `sudo_logsrvd` does
(`lockf`), so the two can share a log directory. A new `seq` is written under a temporary name
(`.seq-*`) and hard-linked into place, so it is never seen empty; a `.seq-*`
file left by a crash can be deleted. On a filesystem without hard links it is
created in place, and another server process using it at that instant may
refuse one session.

### Symbolic Links in the Log Tree

The server follows the symlinks you set up to reach the log tree, and none that
would lead a session somewhere else:

- `log_directory` itself may be a symlink, or lie behind one. For an
  `iolog_dir` outside `log_directory`, the same holds for the part written out
  before its first `%` escape.
- Below that, a symlink that points elsewhere inside the same tree is followed,
  if it is relative. An absolute one, or one that leads out of the tree, is
  refused and the command with it. To keep part of the tree on another volume,
  mount it there (a bind mount works) instead of linking to it.
- The session directory itself and every file in it (`timing`, `log`,
  `log.json`, `uuid`, `events.jsonl` and the streams) must not be a symlink.
  A file must be a regular file: a FIFO, socket or device in its place is
  refused. `log.json` and `events.jsonl` left in a re-used directory are
  replaced, not opened.
- A reject record's directory follows the same rules, and a record already in
  it is never replaced. The client is told `error logging reject event` when
  one is refused.

### Default Session Layout

When `iolog_dir` or `iolog_file` is unset, each session is stored in
`<log_directory>/aa/bb/cc/<session-uuid>/`, where `aa`, `bb` and `cc` are the
first three bytes of the UUID. That directory is always newly created: the
server refuses a session whose directory already exists rather than writing
into it. Reject records use the same layout, including the rule below for
directories left by earlier releases. `sudoreplay -d <log_directory> -l`
lists the sessions, and each is replayed by the `TSID` it prints.

Earlier releases stored these sessions in `<log_directory>/aa/bb/cc/` itself.
Those directories stay where they are and remain readable and restartable. A new
session is never placed inside one; if its three-byte prefix is already taken it
goes to `<log_directory>/aa/bb/<session-uuid>/`. Scripts that expire or collect
sessions by directory depth need to allow for both depths.

### Alerts, Sub-commands and Restarts

In local mode the alerts, sub-command accepts and rejects, and restarts of a
session are kept in `events.jsonl` in its directory, not in `log.json`: sudo's
parser accepts no list of objects there, so one such entry would stop
`sudoreplay` from listing or replaying the session. The file is created on the
first event, only ever appended to, and holds one JSON object per line. Every
object has a `type` (`alert`, `sub_command_accept`, `sub_command_reject` or
`restart`) and `received_at`, the server's clock in UTC; the other fields
describe the event. An event that cannot be written fails the message, and a
restart that cannot be recorded is refused. A restart cuts the transcript at the
resume point but never this file: the `restart` line marks where the session was
resumed, and records above it may describe what happened after the resume point.
sudo's clients do not send them again (`sudo_sendlog` resends only the I/O log);
a client that did would have them recorded twice.

Anything that read the `alerts`, `sub_commands` or `restarts` keys of
`log.json` has to read `events.jsonl` instead. Sessions recorded by earlier
releases keep those keys as they are, including after a restart, and
`sudoreplay` still cannot read them.

### Lists in Session Records

The lists a client sends about a command are written to `log.json` and
`events.jsonl` as JSON arrays, the number lists `rungids` and `submitgids`
included, and so are they in the `json` event log's accept and reject records.

### Messages That Are Refused

In both modes, an accept, reject or alert is answered with an error, and nothing
of it is stored or relayed, when:

- an info key appears twice, contains a NUL byte, or is longer than 255 bytes,
  or there are more than 1024 entries. The count is of what the client sent:
  no `runcwd` is derived for a list that is already full;
- the client sends a key the server writes itself: `alert_time`, `dumped_core`,
  `event_type`, `exit_value`, `expect_iobufs`, `iolog_file`, `iolog_offset`,
  `iolog_path`, `peeraddr`, `reason`, `received_at`, `run_time`,
  `server_compressed`, `server_log_id`, `server_peer`, `server_time`,
  `signal`, `submit_time`, `timestamp`, `type` or `uuid`;
- a string is over its length limit;
- `command`, `runuser`, `submituser` or `submithost` is missing, is not a
  string or is empty;
- `submit_time` or `alert_time` is negative or not normalised;
- an accept that starts an I/O session has no `runargv` list of at least one
  string. Released `sudo_logsrvd` 1.9.17p2 crashes on one.

### Info Entries That Are Not Recorded

As `sudo_logsrvd` does, the server takes a message with an entry it cannot use
and leaves that entry out of `log.json`, `events.jsonl`, the event log and the
management API, logging one warning with the keys:

- the entry has no value. `sudo_sendlog` sends `source` and `ttyname` this way
  for a stored log that names neither;
- a key sudo knows has another type: `columns`, `lines`, `runuid` and `rungid`
  are numbers; `runargv`, `runenv`, `runenv_override` and `submitenv` are string
  lists; `runchroot`, `runcwd`, `rungroup`, `source`, `submitcwd`, `submitgroup`
  and `ttyname` are strings;
- `lines` or `columns` is outside 1 to 2147483647 (`sudo_sendlog` sends 0 for a
  log that has no terminal size; an I/O session is then recorded as 24 by 80), or
  `runuid` or `rungid` is outside 0 to 4294967294.

Such an entry still counts as a use of its key, so a second one is refused. Any
other key may carry any value.

A relay applies the same rules, and journals and forwards a message exactly as
the client sent it: what becomes of an unusable entry is the upstream's
decision. A relay cannot promise what another version of the upstream accepts:
when upgrading, do the relays first, so that they stop taking what the upstream
now refuses.

### Strings That Are Not UTF-8

User names, commands, arguments, paths, environment entries and reasons are
bytes, and need not be UTF-8. A byte that is not part of valid UTF-8 is never
replaced or dropped:

| Where | How the byte `0xff` appears |
|---|---|
| `log.json` (reject records too), `events.jsonl`, the `json` event log, the management API, client strings in the daemon's own log | the four characters `\xff` (see below for the raw JSON) |
| the `sudo` format event log, the plain-text `log` file | octal, `#377` |
| `iolog_dir` / `iolog_file` path components | the byte itself, as `sudo_logsrvd` writes it |

Valid text is stored unchanged, backslashes included, so in the JSON forms a
client that sends the characters `\xff` cannot be told from one that sends the
byte; the `I/O` streams and the relay journal always keep the bytes as sent.
Should two field names differ only in this way, the second gets a `#2` suffix
rather than overwriting the first. A NUL byte, which no file name can hold,
becomes `_` in a path component, as `/` does.

A session's `log.json` and `events.jsonl` write every backslash in a string as
the six characters `\u005c`, which a JSON reader takes for a backslash.
`sudoreplay` 1.9.17p2 misreads the usual `\\` and then neither lists nor
replays the session. Search these files with a JSON tool, not for the raw text.
A session recorded before
this is rewritten only if it is restarted.

### What a commit point guarantees

A `commit_point` tells sudo that the recording up to that time is stored. By
default, in local mode, that means it has been handed to the operating system,
which is what `sudo_logsrvd` means by it: a crash of the daemon loses nothing
acknowledged, a crash or power failure of the host can. A relay always syncs its
journal before it acknowledges.

**When commit points are sent.** For a session with an I/O log a timer starts
with the first record, and every 10 seconds it sends the position the session had
reached at the tick before. A record is therefore acknowledged 10 to 20 seconds
after it was stored, never sooner, and an idle session gets its last commit point
too. The exit is answered at once, with a commit point that covers everything.
The delay matters because a commit point counts session time, to which an exit
adds nothing: sudo takes one that covers all it has sent, arriving after it has
sent the exit, as the end of the session, and keeps no copy. An exit sent right
behind its last record is read and stored long before a commit point can cover
that record. `sudo_logsrvd` runs the same timer without the extra interval, so
its commit point can cover what it stored a moment before. One limit is shared
with it: an exit that reaches the server more than 10 seconds behind its last
record, or a command that ends just as the commit point covering its last record
is on its way, can still be overtaken. A relay follows the same timer for its
clients.

With `local_storage.fsync_on_commit: true` the server syncs `timing` and every
stream file before it sends a commit point, along with the session's other files
and the directory entries that lead to them. If a sync fails, nothing more is
acknowledged and the connection ends with an error. The cost is several disk syncs when a session
starts, one for each open file every 10 seconds of activity and when it ends,
and more time for each of those commit points. It depends on the storage
honouring `fsync`.

### Storage Failures

Nothing is acknowledged unless it was stored. If a write, flush, sync, close or
permission change fails (a full disk, a quota, an I/O error), the client gets
an error instead of the `log_id` or `commit_point`, the connection is closed
and the daemon logs `Error processing message`. Sudo then terminates a command
that is still running unless `ignore_iolog_errors` is set.

A session that failed stays visibly incomplete: its `timing` file is left
writable and `log.json` has no `exit_value`, so it can be restarted once the
cause is fixed (compressed sessions cannot be restarted). The one exception is
a failure to make `timing` read-only: by then the whole session, exit included,
is on disk, so it counts as complete and a restart is refused, although
`timing` is still writable. The event log says so (see
[Commands the server does not record](#commands-the-server-does-not-record)
for the alerts).

With `fsync_on_commit`, the last directory sync comes after the exit has been
written to `log.json`. If only that fails, the client gets an error and no final
commit point, `timing` stays writable, and a restart is refused because
`log.json` records the exit.

### One Writer per Session, and Restarts

A session directory has exactly one writer at a time. The server holds an
exclusive lock on the session's `timing` file while it records, so a second
daemon, or `sudo_logsrvd` working on the same tree, is kept out as well.

This applies to new sessions too. If `iolog_dir`/`iolog_file` contain nothing
unique (`%{seq}`, `%{rand}`, `XXXXXX`), a command whose path resolves to the
directory of a command that is still running is refused, and sudo then does not
run it unless `ignore_iolog_errors` is set. Once the first session has ended its
directory is re-used as before, as `sudo_logsrvd` re-uses it, and **the later
session replaces the recording of the earlier one**. The server warns about such
templates each time it loads its configuration, `-validate` included. Put
`%{seq}`, `%{rand}` or a trailing `XXXXXX` in one of them unless that is what
you want.

A `RestartMessage` resumes only an interrupted session. It is refused when the
session

- still has a writer (after a network failure, until the server notices that
  the old connection is gone through TCP keepalive or `idle_timeout`);
- is complete: its `log.json` has an `exit_value`, or its `timing` file is
  read-only;
- is asked to resume at a `resume_point` that is missing, malformed, or not
  exactly on a record boundary of the stored `timing` file;
- was recorded compressed, even if `compress` has been turned off since.
  `log.json` says so in `server_compressed`; for a session recorded before
  that member was written, a stream file that begins with a gzip header is
  taken to be compressed. Turning `compress` on does not affect a session
  recorded without it: that one is resumed, and stays uncompressed;
- has a `log.json` that is not a single JSON object;
- has a stream file shorter than `timing` says it was at the resume point: data
  has been lost, and resuming would bury the damage under new output;
- was opened with a verified client certificate, and the client asking presents
  a different identity or none (see [Who sent a session](#who-sent-a-session),
  which applies to relay mode too).

Before the first resumed record is written, `timing` and the stream files are
cut at the resume point, so that nothing of an older, longer record is left
behind the new ones. What is cut off is kept beside each file as
`<name>.cut1`, `<name>.cut2` and so on (`timing.cut1`, `ttyout.cut1`), with the
`iolog_mode` permissions; delete them with the session. A restart that sends
no I/O cuts nothing. `sudo_logsrvd` overwrites in place instead.

With `password_filter` on, a restart first replays the stored terminal session
from the last line that was entered up to the resume point, so a password that is
re-sent after its prompt is masked as it was the first time. It reads only that
part of the terminal streams, and reads `timing` a line at a time, so a restart
takes no more memory for a long recording than for a short one. It searches at
most about 4 MiB of terminal traffic: if more than that followed the last
entered line, the server does not look for a prompt in it. It masks input until
the next newline, with a warning in the server log. It still recognises a prompt
split across the resume point: not knowing how much of the stored output was
part of it, it allows for every amount up to 128 bytes, and may mask a line that
the uninterrupted session would not have. If the stored streams are shorter than `timing` says, it masks
input until the next newline too. `sudo_logsrvd` starts a restarted session
with nothing armed.

A session is marked complete as `sudo_logsrvd` marks it: `timing` gets the
`iolog_mode` permissions without the write bits, `0400` with the default mode
and `0440` with `0640`.

A refused restart changes nothing on disk. The `log_id` is not a secret, and
anyone who holds it can still resume an interrupted session that was opened
without a client certificate, so restrict access to the event log and the
management API accordingly, or require client certificates.

## Management API

An optional read-only HTTP+JSON API exposes currently active sessions, and the
state of the relay cache, for operational visibility. The API is **disabled by default** — set
`api.listen_address` to enable it.

### Configuration

```yaml
api:
  listen_address: "127.0.0.1:30345"        # empty disables the API
  auth_token_file: "/etc/sudosrv/api.token" # preferred over inline auth_token
  # auth_token: "<at least 32 characters>"   # alternative; inline (discouraged)
  # tls_cert_file: "/etc/sudosrv/api.crt"# optional TLS for the listener
  # tls_key_file:  "/etc/sudosrv/api.key"
  # allow_plaintext_non_loopback: false     # see "Transport" below
  # expose_sensitive_fields: false          # paths, environment, storage UUID; see below
```

The bearer token is loaded once at startup; rotating it requires a restart.

### Token

Generate one with, for example,
`(umask 077; openssl rand -hex 32 > /etc/sudosrv/api.token)`. The server refuses to
start unless:

- the token, inline or in the file, is at least 32 characters long;
- `auth_token_file` is an absolute path to a regular file, not a symbolic link (directories
  on the way may be links);
- the file is owned by root or by the user the server runs as, and group and others have
  no access to it.

A secret mount that presents the file as a symbolic link has to be copied into place, or
the link's target named. Run `-validate` as the service user: run as root, it refuses a
token file that the service user owns.

### Transport

Without `tls_cert_file`/`tls_key_file` the API serves plaintext HTTP, and that is refused
unless `listen_address` is on loopback, since every request carries the token.
`allow_plaintext_non_loopback: true` accepts the exposure, with a warning at startup.
With TLS the floor is TLS 1.3. A certificate renewed in place is served from the next
handshake, and SIGHUP reads the files again; changing their paths needs a restart.

A request without a valid token, whatever its path or method, is answered 401, logged at
WARN with the peer's address (at most ten a minute), and its connection is closed with the
answer, whether or not it has sent the body it announced. Failed TLS handshakes are logged
at the same bounded rate.

#### Connections

Connections that have presented the token and those that have not are counted apart.

- **With the token:** at most 64. One more has its request answered 503 and is closed;
  none that holds a place loses it. A connection idle for 60 seconds is closed.
  **A holder of the token is trusted with the API's availability:** 64 connections kept
  busy, one request a minute each, lock every other client out.
- **Without it yet:** at most 1024, which includes every client's connection until its
  first request has been read, and it has 5 seconds to send that (with TLS, 5 seconds
  for the handshake and 5 more for the request). When all 1024 are
  taken, one chosen at random is closed for each new one. They cost up to that many file
  descriptors (the packaged unit allows 65536) and, at worst, about 70 MiB of memory
  (about 20 MiB when they send nothing).

The token is the only thing between anyone who can reach the listener, which on the
default loopback address is every local user, and the session list. **A peer without it
cannot read anything, but by opening connections fast enough it can make your requests
fail.** Nothing happens below about 200 new connections a second (100 with TLS), which
cannot fill the 1024 places. Once they are full, a request that arrives D seconds after its connection, while R
new connections a second arrive, succeeds with probability of about e^(-R×D/1024); try
again if it does not. Measured on one host, with peers that send nothing, as the share of
requests served (plaintext / TLS):

| New connections a second | request 20 ms after connecting | request 150 ms after connecting |
|---|---|---|
| 300 | 99% / 99% | 100% / 97% |
| 1,000 | 96% / 97% | 87% / 87% |
| 5,000 | 92% / 92% | 46% / 48% |
| 10,000 | 80% / 83% | 28% / 22% |
| 12,000 to 15,000 | 78% / 76% | 21% / 32% |

A request sent with its connection, as from the same host, succeeded at least 98% of the
time at every rate. Restrict access to the port, with a firewall rule matching the user
for loopback, where this matters.

### Endpoints

Every endpoint requires an `Authorization: Bearer <token>` header.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/sessions` | Summary list of active sessions, newest first. |
| GET | `/api/v1/sessions/{id}` | Metadata for one session, looked up by `session_id`. |
| GET | `/api/v1/relay` | Relay cache journals no session is writing: `journals_waiting` (still to be delivered), and `journals_rejected`, `journals_incomplete` and `journals_failed` (parked), and `journals_cut` (copies of what restarts cut from journals), see [relay mode](#a-note-on-relay-mode-store-and-forward-only). All zero in local mode. |

### Example

```bash
TOKEN=$(cat /etc/sudosrv/api.token)

# List active sessions
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:30345/api/v1/sessions

# Inspect one session
curl -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:30345/api/v1/sessions/3f9c1a7e5b0d4c2a9e8f6b1d7a4c0e52
```

`session_id` is the API's own name for a session: 32 random hex digits, given
when the session is registered. It is not the UUID the session is stored under
and nothing about the session can be computed from it. It changes when the daemon
restarts, and a resumed session gets a new one, so it does not find a session on
disk. For that, turn on `expose_sensitive_fields` (below), or look up the
`api_session_id` in the daemon log: its `Session registered` line carries the
`log_id`.

The detail response includes the client's `info` values, the command's
arguments among them, and a `live` block with running counters
(`messages_received`, `bytes_received`, `last_activity`) and, in relay mode,
`phase` (`writing`/`flushing`).

By default it leaves out the environment (`runenv`, `submitenv`,
`runenv_override` and any other `info` key containing `env`), the server's own
paths (`live.session_dir` and `live.cache_file`) and the UUID the session is
stored under. `api.expose_sensitive_fields: true` adds them, the last as
`storage_uuid` here and in the list, for every token holder and every host; like
the rest of `api` it is read at startup.

No response carries the `log_id`, which is what resumes a session, and earlier
releases' `server_log_id` field and lookup are gone. By default nothing in a
response leads to it either. With `expose_sensitive_fields` it does: in relay
mode, and in local mode without `iolog_dir`/`iolog_file`, the `log_id` can be
worked out from `storage_uuid`. Require client certificates
([Who sent a session](#who-sent-a-session)) to stop someone else resuming a
session.

Errors are returned as `{"error": "..."}` with `401` for missing or invalid
tokens and `404` for unknown session IDs.

## Packaging

```bash
make deb    # Debian package (requires dpkg-buildpackage)
make rpm    # RPM package
make arch   # Arch Linux package (requires makepkg)
```

To build for a distribution you are not running — RHEL 9, RHEL 10, Fedora —
without installing anything on the host:

```bash
make targets                  # list what can be built
make build-package-rhel9      # build in a clean RHEL 9 container
make lint-package-rhel9       # build, then lint the result
```

Packages are built natively: the container supplies the distribution and your
machine supplies the architecture. Building aarch64 packages requires an
aarch64 machine. See [docs/building-packages.md](docs/building-packages.md).

There are two packages. `sudosrv` has the server, its systemd unit, a logrotate
configuration and a configuration that listens on loopback only. `logsh` has the
recording login shell and the units that deliver its spooled journals. Release
targets and packages are built with `-trimpath`.

### What the packaged server is allowed to do

- `/etc/sudosrv/config.yaml` is installed `0640 root:sudosrv`, since it may hold
  `api.auth_token`, and logrotate creates the event log `0640 sudosrv:sudosrv`.
  An upgrade does not change the mode of a file you have edited; the package
  says so if such a file is world-readable.
- The service runs as `sudosrv` with no capabilities, `UMask=0027`, a read-only
  file system apart from `/var/log/sudosrv` and `/var/spool/sudosrv-cache`, only
  IPv4, IPv6 and UNIX sockets, and a system call filter.

A configuration that needs more gets a drop-in (`systemctl edit
sudosrv.service`) with these lines under `[Service]`:

| Configuration | Drop-in lines |
|---|---|
| Listen on a port below 1024 | `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `AmbientCapabilities=CAP_NET_BIND_SERVICE` |
| A listen address with a zone (`fe80::...%eth0`) | `RestrictAddressFamilies=AF_NETLINK` |
| Logs, the relay cache or the event logfile elsewhere | `ReadWritePaths=/that/directory` |

See [packaging/README.md](packaging/README.md#the-service-sandbox).

## logsh, the Recording Login Shell

`logsh` records interactive logins and sends them to a log server, this one or
`sudo_logsrvd`. It has its own configuration, `/etc/logsh/logsh.yaml`, and
man page, `logsh(8)`. See [the deployment guide](docs/logsh-deployment.md) and
[recording through `ForceCommand`](docs/logsh-forcecommand.md).

## Client Configuration (sudoers)

To configure a sudo client to send I/O logs to this server, edit `/etc/sudoers` using `visudo`:

```
# Enable I/O logging for all commands
Defaults log_input, log_output

# Send logs to your server instance
Defaults log_servers="your-server-hostname:30344(tls)"

# If using a self-signed or private CA for the server's TLS cert
Defaults log_server_cabundle=/etc/sudo/ca.pem
```

## Project Structure

```
cmd/sudosrv/         Server entry point — flag parsing, config, signal handling
cmd/logsh/           Recording login shell
cmd/wiredump/        Debugging tool that prints what a relay or logsh journal holds
internal/
  api/               Read-only management API
  eventlog/          sudo's event log (syslog or logfile)
  logshell/          Recording, spooling and delivery for logsh
  logsrvclient/      Client side of the protocol, used by the relay and logsh
  sessions/          Registry of the sessions in progress
  config/            YAML configuration with defaults
  connection/        Protocol state machine & rate limiting
  protocol/          Length-prefixed protobuf message marshaling
  server/            Dual TCP/TLS listener management
  storage/           sudoreplay-compatible local log storage
  relay/             Store-and-forward relay with reconnection
  metrics/           Atomic connection/session/error counters
pkg/sudosrv_proto/   Generated protobuf definitions
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.

[ci-badge]: https://github.com/pkilar/sudosrv-go/actions/workflows/makefile.yml/badge.svg
[ci]: https://github.com/pkilar/sudosrv-go/actions/workflows/makefile.yml
[golangci-lint-badge]: https://img.shields.io/github/check-runs/pkilar/sudosrv-go/main?nameFilter=lint&label=golangci-lint
[golangci-lint]: https://github.com/pkilar/sudosrv-go/actions/workflows/makefile.yml?query=branch%3Amain
[pkg.go.dev-badge]: https://pkg.go.dev/badge/github.com/pkilar/sudosrv-go.svg
[pkg.go.dev]: https://pkg.go.dev/github.com/pkilar/sudosrv-go
[license-badge]: https://img.shields.io/badge/License-Apache_2.0-blue.svg
[license]: LICENSE
