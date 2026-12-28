# sudosrv-go Threat Model

**Status:** living document. **Last full review:** 2026-12-27, against commit `92ccd23` (whole tree: `sudosrv`, `logsh`,
`wiredump`, packaging and CI). Every row in the register (section 7) carries a status; update the row in the same change
that fixes, accepts or re-opens the threat, and add a row when a new trust boundary or message type is introduced.

Findings marked **PoC** were reproduced with a test against the unmodified tree during the review. Findings marked
**reasoned** were established by reading the code and were not executed.

---

## 1. Purpose & scope

sudosrv-go stores the audit trail of privileged activity: sudo I/O transcripts and event records received over the
`sudo_logsrv.proto` protocol, and (through `logsh`) recordings of SSH and login-shell sessions. The value of the system
is that the record is **complete** (everything that ran is there), **intact** (nobody rewrote it), **attributable**
(it names the right person and host) and **reviewable** (the standard tools can replay it). This document asks, for
each component, who could break one of those four properties and what stops them.

In scope:

- `sudosrv` in both modes: local storage and store-and-forward relay, its listeners, TLS, reload and shutdown paths.
- The event log (syslog / logfile), the management API, configuration loading.
- `logsh` / `logsh-entry` (the recording login shell and sshd forced command) and its transport and journal.
- `wiredump`, the packaging (systemd unit, tmpfiles, logrotate, default config, installer script) and the CI workflow.

Out of scope:

- An attacker who is already **root on the log server**, or who runs code as the `sudosrv` service user. Either owns
  the store. Getting records off the client quickly, and off the relay to a central server, is what bounds that risk.
- The sudo client itself and the correctness of sudoers policy.
- The Rust migration (`docs/rust-migration/`): nothing is built yet. Its design should be checked against section 7,
  since most of the threats are properties of the protocol and the store, not of Go.

## 2. System overview & data flow

```
 recorded host                                             log server (central)
┌───────────────────────────────────────────────┐        ┌───────────────────────────────────────────┐
│ sudo ──────────────┐                          │        │ sudosrv (mode: local)                     │
│                    │ TB1                      │  TB1   │   listeners ─ connection.Handler          │
│ sshd ─ logsh ──────┤ loopback, plaintext      │ (m)TLS │      │ state machine, validation          │
│  (as the user)  TB7│                          │ ─────► │      ├─ storage.Session ─► log_directory  │ TB3
│                    ▼                          │  TB2   │      │    uuid, log, log.json, timing,    │
│      sudosrv (mode: relay, as root/sudosrv)   │        │      │    ttyin/ttyout/stdin/stdout/stderr│
│        journal: {cache}/{uuid}.log  ──────────┼───────►│      ├─ eventlog ─► syslog / logfile      │
│        parked: *.rejected *.incomplete        │        │      └─ sessions.Registry ─► API (TB4)    │
└───────────────────────────────────────────────┘        └───────────────────────────────────────────┘
```

1. A client (sudo, or logsh) connects and sends `ClientHello`, then `AcceptMessage` (or `RejectMessage` /
   `AlertMessage` / `RestartMessage`). All identity fields (`submituser`, `submithost`, `runuser`,
   `command`, timestamps) are **claims made by the client**.
2. The server answers with a `log_id` = `base64(16-byte UUID + relative path)`. I/O buffers follow; the server returns
   `commit_point` messages, which tell the client how much of the session it may consider safely stored.
3. **Local mode** writes a sudoreplay-compatible session directory through a pinned `os.Root`.
   **Relay mode** appends each message to a journal file and replays it to the upstream after `ExitMessage`.
4. Accept / reject / alert / exit events also go to the event log (one line per event).
5. The management API serves a live, read-only view of active sessions to holders of a bearer token.

## 3. Trust boundaries

| ID | Boundary | What crosses it | Authentication today |
|---|---|---|---|
| TB1 | Client → sudosrv listener | The whole protocol: identity claims, transcripts, `log_id` | None on the plaintext listener. TLS listener: server cert only, unless `tls_check_peer` (then: any cert under the CA). The certificate identity is **not** bound to the claims in the messages. |
| TB2 | Relay → upstream sudosrv | Journal replay, commit points | TLS with verification on by default; optional client cert. The upstream's commit point is trusted. |
| TB3 | sudosrv ↔ filesystem | Session directories, journals, `seq` file, event logfile | Unix permissions. Session files go through `os.Root`; `MkdirAll`, the `seq` file, reject records and journals are plain path operations. |
| TB4 | API client → management API | Session metadata incl. `server_log_id`, paths, argv | One static bearer token; optional TLS. |
| TB5 | Operator → daemon | Config file, SIGHUP, SIGTERM | Root / service owner. Mistakes here are in scope as "operator error". |
| TB6 | Recorded user ↔ logsh | Terminal bytes, environment, signals, the journal file | **None: logsh runs as the recorded user's own uid.** There is no privilege boundary between the subject and its recorder. |
| TB7 | logsh → loopback relay | A full client connection | None (plaintext, no peer credential check). Any local user can connect, or bind the port when the relay is down. |
| TB8 | sshd → `logsh-entry` | `SSH_USER_AUTH`, `SSH_ORIGINAL_COMMAND`, `SSH_CONNECTION` | Environment variables; certificate signatures are not re-verified. |
| TB9 | Build / CI / packages | Source, actions, toolchain, generated protobuf | Dependabot, govulncheck, protoc pinned by SHA-256; actions pinned by tag. |

### Actors

| ID | Actor | Typical goal |
|---|---|---|
| A1 | Network peer with no credentials (reaches a plaintext listener, or a TLS listener without `tls_check_peer`) | Crash the service, destroy or forge records |
| A2 | Client host: root on a machine that legitimately sends logs (holds a client cert if mTLS is on) | Forge records for other hosts/users, rewrite or hide its own |
| A3 | Recorded user: the person whose sudo or shell session is being recorded | Run something that is not recorded, or have it attributed to someone else |
| A4 | Local unprivileged user on the server or relay host | Reach the loopback listener, the spool, the log directory |
| A5 | Management API token holder (intended: read-only observer) | Turn read access into write access |
| A6 | Upstream server / network position between relay and upstream | Make the relay discard journals |
| A7 | Operator error (no malice): wrong mode value, partial config, reload at a bad time | n/a |
| A8 | Environment (no malice): disk full, crash, power loss, dropped connection, restart, upgrade | n/a |

A7 and A8 matter most in practice. Several of the worst findings need no attacker at all.

## 4. Assets

| Asset | Property that matters | Where |
|---|---|---|
| I/O transcripts | Integrity, completeness, replayability | `log_directory/…/{ttyin,ttyout,stdin,stdout,stderr,timing}` |
| Session metadata | Integrity, attribution | `log`, `log.json`, `uuid` |
| Reject and alert records | Completeness (a denied command is a security signal) | `log.json` under the UUID hierarchy; event log |
| Relay journals | Completeness until acknowledged by the upstream | `relay_cache_directory/*.log`, `*.rejected`, `*.incomplete` |
| Event log | Completeness, one-event-per-line integrity | syslog (`authpriv`) or logfile |
| `commit_point` | Truthfulness: the client discards or stops on the strength of it | wire |
| `log_id` | Today it is a **capability**: knowing it is enough to resume (and so write to) a session | wire, API, event log `TSID`, INFO logs |
| Service availability | sudo refuses commands when the log server is unavailable (or runs them unlogged with `ignore_iolog_errors`) | listeners |
| Secrets | TLS keys, API token, passwords typed into recorded sessions | config, `ttyin` (password filter) |
| logsh recording | Completeness and attribution of shell sessions | recorded hosts |

## 5. Methodology & severity bands

The review read every non-test Go file, the packaging and the CI workflow; traced each client-controlled field from
the wire to disk; and reproduced candidate findings with throwaway tests against the unmodified tree (no production
code was changed). `go vet`, `govulncheck` (clean) and `gosec` were run. Where the C `sudo_logsrvd` behaves the
same way, the row says **C parity**: that explains the behaviour, it does not make it safe.

Each threat has a **STRIDE** class (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service,
Elevation of privilege). "Repudiation" is used for every way a record ends up missing, unreplayable or unattributable.

| Severity | Meaning here | Action horizon |
|---|---|---|
| **Critical** | Acknowledged audit data is lost or the whole service stops; default or documented configuration; no credentials, or no attacker at all | Before the next deployment |
| **High** | Records lost, forged or rewritten, or recording bypassed, by a low-privilege actor (A2-A5) or by a common operational event | Current cycle |
| **Medium** | Needs an uncommon precondition, degrades specific records, or is a bounded denial of service | Next cycle |
| **Low** | Hardening, operator traps, documentation that promises more than the code does | Opportunistic |

ID prefixes: **CONN** protocol handler · **STOR** local store · **RLY** relay · **EVT** event log · **SRV** listeners, TLS,
reload, shutdown · **CFG** configuration · **API** management API · **LSH** logsh · **TOOL** wiredump · **PKG** packaging, CI,
documentation. (These are distinct from the conformance IDs in `docs/logsrvd-reference/` such as `IOLOG-049` or
`RELAY-042`.)

## 6. Executive summary

<!-- status:begin -->
71 threats were registered by the audit. Their state now: 63 fixed, 3 partly fixed, 0 open, 3 open by design
(these need a design change or a deployment control, not a patch) and 2 accepted for compatibility with the C
server. The Status column of the register in section 7 is current. The takeaways below and sections 8 and 9
describe the code as it was audited, so that each fix can be read against the fault it closes; the protections
that were checked and hold are listed in section 10.

| Severity | Registered | Fixed | Partly fixed | Open | Open (design) | Accepted |
|---|---|---|---|---|---|---|
| Critical | 2 | 2 | 0 | 0 | 0 | 0 |
| High | 23 | 21 | 0 | 0 | 2 | 0 |
| Medium | 28 | 26 | 1 | 0 | 1 | 0 |
| Low | 18 | 14 | 2 | 0 | 0 | 2 |
<!-- status:end -->

What an operator should take from the audit (as found; the Status column says what has changed since):

1. **One unauthenticated message stops the server** (`CONN-1`). An `AcceptMessage` whose session cannot be created
   (for example `submituser=".."`) leaves a typed-nil session behind; the connection's deferred cleanup dereferences
   it and nothing recovers the panic. Every in-flight session is cut. It also fires with no attacker: a full disk, or
   relay `require_upstream` while the upstream is down.
2. **Relay mode tells the client "stored" before anything is stored** (`RLY-1`), and keeps saying so after the
   journal writer has failed. With a full spool the client received the *final* commit point in roughly half of the
   trials while nothing was on disk. Shutdown also drops up to 1000 queued, already-acknowledged messages (`RLY-2`).
3. **`log_id` is a write capability that is handed out freely** (`STOR-1`, `RLY-3`, `API-1`). A
   `RestartMessage` naming a session that is still being written attaches a second writer, which can rewrite the
   transcript from the first byte. The id is in the "read-only" API, in the event log `TSID` field, and crosses the
   plaintext listener in the clear. Nothing ties a restart to the peer that created the session.
4. **Records overwrite each other silently** (`CONN-2`, `STOR-2`). Reject records, and all sessions when
   `iolog_dir`/`iolog_file` are empty, are filed under only 24 bits of a UUID and written with truncation.
5. **One alert makes a session invisible to sudoreplay** (`STOR-3`). The `alerts`, `sub_commands` and
   `restarts` arrays in `log.json` are rejected by sudo's parser, so the session neither replays nor lists.
6. **The audit line drops the arguments** (`EVT-1`): `sudo rm -rf /var/log/audit` is logged as `COMMAND=/bin/rm`.
7. **Client identity is a claim** (`CONN-8`). mTLS decides who may connect; it does not decide which host or user a
   connection may speak for. A single compromised client can write records for any host. This is inherited from the
   protocol and can only be narrowed, not removed, without a protocol extension.
8. **logsh records cooperative users well and hostile ones poorly.** It runs as the user it records (`LSH-6`); a
   shell without a terminal is not transcribed (`LSH-1`); a dropped SSH connection kills the recorder before it
   finalises (`LSH-2`). The existing docs say "accountability, not containment". Sections 7 and 10 make the
   limits specific so nobody deploys it expecting more.
9. **The packaged default is an open plaintext listener on every interface** (`PKG-1`). Until TLS with
   `tls_check_peer` is configured, actor A1 is "anyone who can route to port 30343".

## 7. Threat register (all 71)

Status: **Open** = defect, not fixed · **Open (design)** = follows from the architecture, needs a design change or a
deployment control · **Accepted (C parity)** = same as `sudo_logsrvd`, kept for compatibility, compensate by deployment.
**Fixed** = closed, with the test that reproduces it in the tree · **Partly fixed** = part of the threat is closed; a
later change in this series closes the rest, or the row says what remains.

### Protocol handler (CONN)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| CONN-1 | D,R | Failed session creation leaves a typed-nil session; deferred `Close` panics; no `recover`; the daemon exits | A1, A8 | **Critical** | Fixed | `internal/connection/handler.go:1026,1038,1081,1092`, `:192-210`; `internal/server/server.go:287-298` |
| CONN-2 | T,R | Reject records are filed under 24 bits of a random UUID and written with `os.WriteFile`: they overwrite each other (and, in the UUID layout, an accepted session's `log.json`); rejects are unlimited per connection | A1, none | **High** | Fixed | `handler.go:829-869`; `internal/storage/session.go:853-863` |
| CONN-3 | D,R | A non-UTF-8 byte in any string (argv, cwd: legal in POSIX paths) makes the Go protobuf decoder refuse a message the C server accepts: the command is refused, or runs unlogged under `ignore_iolog_errors` | A3 | **High** | Fixed | `pkg/sudosrv_proto/sudo_logsrv.proto` (proto3 `string` fields) |
| CONN-4 | R | Sub-command accept/reject and alerts sent inside a session never reach the event log; a session resumed by restart gets no exit event | A3, none | Medium | Fixed | `handler.go:473-491, 574-577` |
| CONN-5 | T | Winsize and suspend delays, and negative rows/cols, are not validated: one record yields a timing line sudoreplay cannot parse and everything after it is hidden; in relay mode it drives elapsed time backwards | A2, A3 | Medium | Fixed | `handler.go:410-430`; `storage/session.go:1557-1596` |
| CONN-6 | T,S | Duplicate info keys and unexpected value types bypass the length bounds (which cover only the values of 11 known keys: the number of entries and key lengths are limited only by the 2 MiB frame); the event line and `log.json` can disagree; a client can pre-seed server-owned keys such as `exit_value` | A2 | Medium | Fixed | `handler.go:971-1006`; `storage/session.go:1240-1260` |
| CONN-7 | D | A peer that connects and stays silent holds a connection slot forever (no deadline before the first message); 4 header bytes make the server allocate 2 MiB | A1 | Medium | Fixed | `server.go:264-282`; `internal/protocol/processor.go:181-193` |
| CONN-8 | S | No authenticated identity is bound to a record or to a restart: any accepted peer may claim any `submithost`/`submituser`; peer address and certificate subject are not stored with the session | A2 | Medium | Fixed · the record names the client; `tls_check_submithost` is opt-in | `handler.go:875-915, 996-1015` |
| CONN-9 | D,R | Context cancellation does not unblock a handler waiting in `Read`: shutdown always runs into the 30 s timeout and sessions are never `Close`d (compressed streams lose their gzip trailer) | A8 | Medium | Fixed | `handler.go:232-290`; `server.go:347-377` |

### Local store (STOR)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| STOR-1 | T,E | `RestartMessage` attaches a second writer to an active or unfinalised session and rewrites it from offset 0; `resume_point` is not validated (negative or missing means 0); no exclusivity, no peer binding; the second writer keeps its descriptors after finalisation and can erase `exit_value` | holder of `log_id`: A2, A5, syslog reader | **High** | Fixed | `storage/session.go:1841-2025` |
| STOR-2 | T,R | UUID-hierarchy layout (`iolog_dir` or `iolog_file` empty) keeps 24 bits of the UUID as the whole leaf: sessions truncate each other | none, A1 | **High** | Fixed | `storage/session.go:853-863` |
| STOR-3 | R | `alerts`, `sub_commands` and `restarts` are arrays of objects in `log.json`; sudo's parser rejects them, so the session neither replays nor lists in sudoreplay. One `AlertMessage` hides a session from review | A2, A3, none | **High** | Fixed | `storage/session.go:1612-1663, 2008-2017` |
| STOR-4 | D | Per-session metadata is unbounded and the whole `log.json` is rewritten and fsynced on every alert or sub-command (60 MiB of alerts caused 1.8 GiB of writes) | A1, A2 | **High** | Fixed · no per-session cap; growth is linear in what the client sends | `storage/session.go:1611-1665, 664-690` |
| STOR-5 | R | Write and close failures are swallowed: the client still gets `log_id` or the final `commit_point`, and `timing` is set read-only (so the log looks complete) although the exit status or sub-command is not on disk | A8 | Medium | Fixed | `storage/session.go:1616-1670, 2051-2070` |
| STOR-6 | T | Resume overwrites without truncating: stale half-lines stay in `timing` and replay stops there | A2, A8 | Medium | Fixed | `storage/session.go:1820-1837` |
| STOR-7 | I | Restart starts with a fresh password filter: a password re-sent after the prompt is stored in clear and overwrites the masked bytes | A2, A8 | Medium | Fixed | `storage/session.go:1999-2005` |
| STOR-8 | R | Integer-list info values (`rungids`, `submitgids`) are silently dropped from `log.json` | none | Medium | Fixed | `storage/session.go:1243-1257`; `internal/protocol/infomsg.go:27-37` |
| STOR-9 | T | The `%{seq}` counter restarts from zero on an empty or legacy 4-byte `seq` file, and the leaf is not created exclusively, so new sessions truncate old ones | A8 | Medium | Fixed | `storage/session.go:1043-1117` |
| STOR-10 | T | A template without `%{seq}`/`%{rand}`/`XXXXXX` lets one client overwrite another's completed session (re-used directories are truncated per file, `IOLOG-049`) | A2 | Low | Accepted (C parity) · warned at load | `storage/session.go:892-951, 380-448` |
| STOR-11 | T | A session directory that is itself a symlink is followed out of the log root (`MkdirAll` and `os.OpenRoot` resolve the leaf); `os.Root` follows symlinks that stay inside the session directory; the `seq` file is opened by path and follows symlinks; `flock` does not exclude C's `lockf` | A4 with write access to the log tree | Low | Fixed | `storage/session.go:157, 1019-1033` |
| STOR-12 | T | Restart checks the current `compress` setting, not the files; numbers above 2^53 change when `log.json` is reloaded; a `log.json` containing `null` panics; `timing` is finalised 0440 regardless of `iolog_mode` | A7, tamper | Low | Fixed | `storage/session.go:1002, 1903, 2017, 2065` |
| STOR-13 | R | No fsync of stream or timing data before a `commit_point`: a host crash can lose acknowledged data | A8 | Low | Accepted (C parity) · `fsync_on_commit`, off by default, closes it | `storage/session.go` (`writeIoEntry`) |

### Relay (RLY)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| RLY-1 | R,T | `commit_point` (including the final one) is returned as soon as a message is queued in memory; a journal write failure does not latch, so later messages are still acknowledged; nothing is fsynced before any commit | A8 | **Critical** | Fixed | `internal/relay/session.go:403-459, 620-661` |
| RLY-2 | R | Shutdown cancels the journal writer without draining: up to 1000 acknowledged messages (possibly the `ExitMessage`) are dropped, and the process does not wait for writers | A8 | **High** | Fixed | `relay/session.go:439-458`; `server.go:360-377` |
| RLY-3 | T,R | `RestartMessage` opens a second writer on a live or flushing journal (only `os.Stat`, then an `O_APPEND` open with `O_CREATE`): one session retires the file while the other keeps writing to the unlinked inode | holder of `log_id` | **High** | Fixed | `relay/session.go:259-298, 406` |
| RLY-4 | R | The relay neither journals nor forwards `RejectMessage` or a pre-session `AlertMessage`: the central server never learns of denied commands | none | **High** | Fixed | `handler.go:507-519, 819-822` |
| RLY-5 | R | The relay accepts and acknowledges records the store would refuse (no `submit_time`, bad suspend signal, winsize without delay); the upstream then refuses the journal and it is parked `*.rejected` with one log line | A2, A3 | **High** | Fixed | `handler.go:485`; `relay/session.go:369-371, 857-860` |
| RLY-6 | R | Event-only journals are deleted after the last write without reading the upstream's reply: an upstream error or crash loses the only copy | A6, A8 | **High** | Fixed | `relay/session.go:991-1050` |
| RLY-7 | R | A torn final record followed by a restart makes the journal undeliverable forever; a record cut exactly after its 4-byte length prefix reads as a clean end of file | A8 | **High** | Fixed | `relay/session.go:259-298, 972-983`; `internal/logsrvclient/framing.go:51-54` |
| RLY-8 | R | A session that ends without `ExitMessage` is not forwarded until the next daemon start and is then parked `*.incomplete`; no metric, API field or alert reports parked journals | A3, A8 | Medium | Fixed | `relay/session.go` (`run`, `flushFile`) |
| RLY-9 | D | One retrying flush goroutine per completed session with no cap during an upstream outage | A8 | Medium | Fixed | `relay/session.go:336-399` |
| RLY-10 | T | Relay restart trusts `resume_point`; orphan recovery races client restarts and can rename over a newer journal; reloading `upstream_host` or the cache directory is silently ineffective | A2, A7 | Low | Fixed | `relay/session.go:291-293, 736-749`; `server.go:206-213, 477-496` |
| RLY-11 | S,I | The upstream is trusted: a false commit point retires the journal; `tls_skip_verify` can be switched on by reload without the startup warning; plaintext to a remote upstream is accepted silently | A6, A7 | Low | Partly fixed · warned; the upstream's word is still taken, as in sudo_logsrvd | `internal/logsrvclient/client.go`; `cmd/sudosrv/main.go:242-246` |

### Event log (EVT)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| EVT-1 | R | The event carries only the command path: every argument is dropped (C appends `runargv[1..]`) | none | **High** | Fixed | `internal/eventlog/eventlog.go:55-68, 126`; `handler.go:996-1001` |
| EVT-2 | R | Shutdown closes the event log before connections drain; events in that window are dropped without error | A8 | Medium | Fixed | `server.go:354-365` |
| EVT-3 | R | Reconfiguring the sink (every SIGHUP, including logrotate's) races writers and drops events | A7, A8 | Medium | Fixed | `internal/eventlog/configure.go:167-177` |
| EVT-4 | T | Split syslog records carry no "(command continued)" marker: a user-chosen cwd of about 950 bytes produces a second message that reads as a separate audit record; the cut also splits UTF-8 sequences | A3 | Medium | Fixed | `internal/eventlog/sink.go:162-183` |
| EVT-5 | R,T | Write failures only warn, there is no fsync, an oversize datagram is dropped, `" ; "` inside a value reads as a field separator, and C1 control characters (U+0080 to U+009F) are not escaped | A3, A8 | Low | Partly fixed · the event log is still not synced to disk, as in sudo_logsrvd | `eventlog/sink.go:123-138, 209-226` |

### Listeners, TLS, reload, shutdown (SRV)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| SRV-1 | E | A TLS-only configuration keeps the default plaintext listener on `127.0.0.1:30343`, so local users bypass `tls_check_peer` | A4 | **High** | Fixed | `internal/config/config.go:384, 621-635`; `internal/server/listeners.go:38-43` |
| SRV-2 | E | SIGHUP compares TLS file *paths* only: a replaced CA bundle is not re-read, so a removed CA stays trusted and a new one is refused | holder of a cert from the old CA | **High** | Fixed | `internal/server/tlsparams.go:98-102` |
| SRV-3 | E | A reload that fails late is partly applied: TLS parameters and log level are already swapped, so `tls_check_peer` can be off while the log says the previous configuration was kept | A7 | Medium | Fixed | `server.go:402-461` |
| SRV-4 | D | The accept loop of a listener removed by reload spins forever on `net.ErrClosed` (about 864,000 error lines a day) | A7 | Medium | Fixed | `server.go:241-258` |
| SRV-5 | E | `tls_check_peer` with no CA bundle accepts any publicly issued client certificate; the cipher allow-list admits CBC-SHA1 suites | A1 | Low | Fixed | `internal/server/capool.go:29-31`; `config.go:53-84` |
| SRV-6 | D | A signal channel of capacity 1 can drop SIGTERM behind a queued SIGHUP; SIGHUP before `Start()` finishes kills the process | A7 | Low | Fixed | `server.go:311-312` |

### Configuration (CFG) and management API (API)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| CFG-1 | T | Unprefixed modes whose decimal value is 511 or less (`400`, `440`) are not reinterpreted as octal: `iolog_mode: 440` yields group-writable 0660 files; group-writable effective modes pass `Validate` | A7 | Medium | Fixed | `config.go:774-797, 828-851` |
| CFG-2 | T,D | `Validate` accepts relative spool and log paths, negative timeouts, a log directory under `/tmp` with no ownership check, and plaintext on a non-loopback address without a warning; `-validate` does not load keys, CA or event log | A7 | Low | Fixed | `config.go:617-724`; `cmd/sudosrv/main.go:127-149` |
| API-1 | I,E | The read-only API returns `server_log_id` (the restart capability of STOR-1/RLY-3), on-disk paths and the full info map (argv, environment) of every host's sessions to any token holder | A5 | Medium | Fixed | `internal/api/server.go:245-277, 313-334` |
| API-2 | R,S | Authentication failures are not logged; no minimum token length; plaintext HTTP is allowed off-loopback with a warning; the token file's owner is not checked and a symlinked token file is followed; no connection cap; the API certificate is not hot-reloaded | A1, A7 | Low | Fixed | `api/server.go:195-209`; `config.go:717-766` |

### logsh (LSH)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| LSH-1 | R | A shell with no terminal on stdin (`ssh -T host`, `ssh host bash`) is recorded as metadata only under the default settings: any number of commands, and the record names only the interpreter | A3 | **High** | Fixed | `internal/logshell/nonint.go:101-118`; `cmd/logsh/session.go:162-166` |
| LSH-2 | R | The interactive recorder handles no SIGHUP/SIGTERM/SIGINT/SIGQUIT: a dropped connection kills it before finalisation. Journal mode: the session is never delivered (left as `*.journal`, later judged corrupt). Stream mode: no exit record. Certificate-expiry enforcement dies with it | A3, A8 | **High** | Fixed | `internal/logshell/relay.go:106-265` |
| LSH-3 | R | The nested-session skip trusts `LOGSH_SESSION` from the environment and any ancestor whose process name looks like logsh; an outer logsh that itself records nothing also counts. Result: an unrecorded root shell with one INFO line | A3, A4 | **High** | Fixed | `internal/logshell/nested.go:88-162, 211-216` |
| LSH-4 | R | One failed or blocked write to the user's terminal ends output recording while the shell keeps running (`su - root >/dev/full`); the server holds a "successful" session with an empty transcript | A3 | **High** | Fixed | `logshell/relay.go:405-423`; `nonint.go:319-325` |
| LSH-5 | R | Recording errors after session start are discarded: a server or relay restart, or a full spool, leaves the shell running unrecorded until logout; `fail_closed` has no effect mid-session | A3, A8 | **High** | Fixed | `logshell/relay.go:383, 414, 444`; `sink.go:541-572` |
| LSH-6 | T,R | Recorder, journal and expiry enforcer run as the recorded uid: the user can replace the journal (a forged session is delivered as genuine), delete it, or kill, stop or ptrace the recorder; `PR_SET_DUMPABLE` is not cleared | A3 | **High** | Open (design) · partly hardened | `logshell/sink.go:258-320`; `expiry_session.go:125-187` |
| LSH-7 | S,T | The loopback relay port is plaintext and unauthenticated: any local user can submit sessions under any identity (forwarded upstream with the host's credentials), or bind the port while the relay is down and swallow other users' transcripts | A4 | **High** | Open (design) · documented | `internal/logshell/config.go:213-219`; `sink.go:150-166` |
| LSH-8 | R | The forced command is started through the account's `$SHELL -c`, so that shell's rc files (`~/.zshenv`; `~/.bashrc` on builds that source it under sshd) run first and can set `LOGSH_SESSION` or exec elsewhere. In login-shell mode `~/.ssh/rc` runs through logsh as a non-interactive command, so only its metadata is kept | A3 after one recorded edit | Medium | Open (design) · warned and documented; needs a deployment control | `cmd/logsh/entry.go:134-144`; `docs/logsh-forcecommand.md:24-26` |
| LSH-9 | R,D | Invalid UTF-8, or truncation in the middle of a multi-byte character, in argv/cwd/SSH command makes the `AcceptMessage` unmarshalable: the session is refused (`fail_closed`) or runs unrecorded at the user's choice (fail-open, break-glass) | A3 | Medium | Fixed | `internal/logshell/record.go:305-417` |
| LSH-10 | R | An empty or truncated config, a misspelled top-level key or a second YAML document is accepted and yields an empty `record_users`: nobody is recorded and nothing is logged | A7 | Medium | Fixed | `logshell/config.go:434-473` |
| LSH-11 | D | The break-glass marker is not honoured when the configuration fails to load, which is the case it is documented for | A7 | Medium | Fixed | `cmd/logsh/main.go:69, 90, 222` |
| LSH-12 | S | Attribution can be forged: `SUDO_USER` is believed when any ancestor is merely named `sudo`; `logsh-entry` accepts an unsigned, self-made certificate through `SSH_USER_AUTH`; `record_users` by name misses a second account with the same uid | A3, A4 | Medium | Fixed | `logshell/nested.go:80-84`; `record.go:221-240`; `authinfo.go:131-150` |
| LSH-13 | R | The ptrace command log can be evaded (`CLONE_UNTRACED`, backgrounding), is not run for unrecorded, skipped or break-glass sessions, lets `" ; "` forge fields, truncates the tail of long commands, and stops setuid programs (sudo, su) working | A3 | Medium | Partly fixed · evasion remains by design, see LSH-6 | `logshell/exectrace.go:140-349`; `cmdlog.go:158-249`; `cmd/logsh/session.go:123-148` |
| LSH-14 | R,D | Transport and spool: an event-only journal is deleted although the server replied with an error; `Connect` accepts an error reply as `ServerHello`; stream writes have no deadline (a stalled server freezes every recorded login); nothing shipped delivers `*.undelivered` or orphaned `*.journal` files; the spool directory's owner and mode are not checked; the expiry context cancels the final flush | A6, A8, A4 | Medium | Fixed | `logshell/sink.go:226-231, 258-271, 329-346, 397-403, 504-507`; `logsrvclient/client.go:150-157`; `renewal.go:600-636` |
| LSH-15 | D,T,I | `log_stdin` keeps the session (and its exit record) open until the client closes stdin; `SSL_CERT_FILE`/`SSL_CERT_DIR` from the user's environment reach the trust store; server error text is printed raw to the terminal; nothing is fsynced until logout | A3, A6 | Low | Fixed | `logshell/nonint.go:243-266`; `config.go:164-165`; `cmd/logsh/session.go:183` |

### Tools, packaging, CI, documentation (TOOL, PKG)

| ID | STRIDE | Threat | Actor | Sev | Status | Where |
|---|---|---|---|---|---|---|
| TOOL-1 | I | `wiredump -content=false` still prints a preview of any buffer that follows a delay of a second or more: typically a typed password | operator | Medium | Fixed | `cmd/wiredump/main.go:189-195` |
| TOOL-2 | T | wiredump prints client-controlled metadata raw (terminal escape sequences, forged rows); very large delays wrap to zero | A2, A3 | Low | Fixed | `cmd/wiredump/main.go:55-57, 109-142` |
| PKG-1 | E | The packaged configuration listens in plaintext on `0.0.0.0:30343` with TLS commented out: every network peer is a full client | A1 | **High** | Fixed | `packaging/config/sudosrv.yaml` |
| PKG-2 | E | The systemd unit lacks kernel, device, address-family and syscall restrictions and a umask, and grants an ambient `CAP_NET_BIND_SERVICE` the default ports do not need | daemon compromise | Low | Fixed | `packaging/systemd/sudosrv.service` |
| PKG-3 | I | logrotate recreates the event log with `create 644`; `/etc/sudosrv/config.yaml` is installed 0644 and may hold an inline `api.auth_token` | A4 | Low | Fixed | `packaging/logrotate/sudosrv.logrotate`; `packaging/rpm/sudosrv.spec` |
| PKG-4 | T,D | `logsh-install.sh` rewrites `/etc/passwd` in place with no lock and no atomic rename; uninstall misses accounts that use an alias path | A8 | Low | Fixed | `packaging/logsh/logsh-install.sh:112-145` |
| PKG-5 | T | CI actions are pinned by tag, not by commit SHA; release binaries are built without `-trimpath` | supply chain | Low | Fixed | `.github/workflows/makefile.yml`; `packaging/rpm/sudosrv.spec` |
| PKG-6 | R | Documentation promises more than the code does: sudoreplay tolerance of the extra `log.json` keys (`CONFORMANCE.md` IOLOG-023/047); "symlinks are refused at every path component" and the `idle_timeout`/rate-limit figures (`CLAUDE.md`); "full transcript" for a session with nothing requested and "no dotfile overrides it" (`logsh-forcecommand.md`); the command log "cannot be switched off" (`logsh-deployment.md`); routes described as confinement (`examples/logsh.yaml`); `/tmp/gosudo-io` with `0.0.0.0` (`examples/config.yaml`) | A7 | Low | Fixed | as listed |

## 8. Detailed findings: Critical & High

This section describes the system as it was audited; the Status column of section 7 says what has changed since.

### Protocol handler

#### `CONN-1`: one failed session creation stops the daemon

`handleAccept` assigns the factory result straight into `h.session`. On error the factories return a nil
`*storage.Session` (or `*relay.Session`) inside a non-nil interface. `Handle()`'s deferred cleanup tests
`h.session != nil`, calls `Close()` on the nil pointer and panics; the per-connection goroutine has no `recover`, so
the process exits. Triggers reproduced: `submituser=".."` (I/O and event-only), a user named `seq`, an event-only
accept without `submit_time`, and relay `require_upstream` with the upstream unreachable. Disk-full and permission
errors take the same path. **Mitigation:** assign to a local and set `h.session` only when `err == nil` (as
`handleRestart` already does); add a `recover` around each connection goroutine that logs, counts and closes only
that connection; test with the real factories (the mocks return an untyped nil and hide the bug).

#### `CONN-2` / `STOR-2`: records filed under 24 bits of a UUID overwrite each other

`UUIDHierarchyPath` builds `aa/bb/cc` from the first three bytes of the UUID and that is the whole leaf. Reject
records always use it and are written with `os.WriteFile`; sessions use it when `iolog_dir` or `iolog_file` is
empty and open every file with `O_TRUNC`. Measured: 30,000 rejects left 29,977 records; two sessions sharing a prefix
left the first with an empty transcript and the second's `uuid`. The birthday bound gives an even chance of a loss at
about 4,800 records, and a peer can send rejects without limit on one connection. Write errors are swallowed and
nothing is fsynced. **Mitigation:** put the full UUID in the path, create the leaf with an exclusive `Mkdir`, write
through the session `os.Root` with `O_EXCL` and fsync, and return the error to the client.

#### `CONN-3`: a non-UTF-8 byte makes a command unloggable

The schema is proto3, so the Go runtime validates every `string` field as UTF-8. sudo's C client does not, and file
names and arguments are arbitrary bytes. `sudo cat $'\xff'` therefore produces an `AcceptMessage` this server
rejects and the C server stores. sudo then refuses the command, or, where `ignore_iolog_errors` is set, runs it with
no record: the user chooses which commands are logged. **Mitigation:** decode without UTF-8 enforcement (an
editions-syntax schema with `features.utf8_validation = NONE` keeps the wire format) and escape invalid bytes where
values are written to JSON and to the event log.

### Local store

#### `STOR-1`: restart rewrites a session that is still being written

`NewRestartSession` checks that the path stays inside the log root, that the `uuid` file matches and that `timing`
is still owner-writable. It does not check whether another connection is writing the session, takes no lock, does not
compare the restart's peer with the creator's, and accepts a missing or negative `resume_point` as offset 0.
Reproduced: while the victim session was open, a second connection restarted it and replaced
`useradd -o -u 0 backdoor` with harmless text; it kept its descriptors after the victim finalised, and its stale copy
of `log.json` removed `exit_value`. The `log_id` needed is returned by the management API, written to the event
log as `TSID`, logged at INFO, and readable on the wire of a plaintext listener. **Mitigation:** hold an exclusive
lock on `timing` for the writer's lifetime (C uses `lockf`) plus an in-process registry of active sessions;
require `resume_point` to match a record boundary; record the creator's peer identity and require the same on
restart; stop publishing the full `log_id` where a session UUID is enough.

#### `STOR-3`: sessions with an alert, sub-command or restart do not replay

sudo's `log.json` parser accepts arrays of scalars only. The server appends `alerts`, `sub_commands` and
`restarts` as arrays of objects. With sudoreplay 1.9.17p2 such a session fails with "objects must consist of
name:value pairs" and is omitted from `sudoreplay -l`. The server advertises sub-command support, so sessions under
`intercept`/`log_subcmds` are affected in normal use, and a client can hide its own session by sending one alert.
**Mitigation:** keep these events out of `log.json` (an append-only sidecar file and the event log), and add a
sudoreplay round-trip test that runs when the binary is present.

#### `STOR-4`: unbounded metadata

Every alert and sub-command is appended to an in-memory map and the entire `log.json` is re-marshalled, written and
fsynced. Messages may be 2 MiB each. **Mitigation:** cap entries and total bytes per session and fail the connection
beyond the cap; the sidecar of STOR-3 removes the quadratic rewrite.

### Relay

#### `RLY-1`: acknowledged before stored

`HandleClientMessage` puts the message on a buffered channel and returns the commit point. The writer goroutine opens
the journal, writes and (only at exit) syncs later. If the writer fails it returns and cancels the session context;
the next send then sees two ready cases (channel has room, context done) and Go picks one at random, so roughly half
of the later messages are still accepted. With the journal on a full device the final commit point was sent in 25 of
40 trials. **Mitigation:** write in the handler's goroutine, or derive commit points only from an elapsed value the
writer publishes after a successful write and fsync; latch the first write error and fail every later call.

#### `RLY-2` / `RLY-3` / `RLY-7`: three more ways an acknowledged journal is lost

On cancel the writer returns without draining the channel (20 of 20 trials lost acknowledged messages). A restart only
`Stat`s the journal and opens it with `O_APPEND` and `O_CREATE`, so two sessions can own one file and the first to finish
unlinks it. A torn final record is never detected on resume, so what is appended afterwards is read as its payload.
**Mitigation:** stop admission then drain on shutdown and register writers with the server's WaitGroup; keep one owner
per journal UUID shared by sessions, restarts and orphan recovery; on resume truncate to the last whole record; make a
short payload `io.ErrUnexpectedEOF`; never retire a journal that did not parse to its end.

#### `RLY-4` / `RLY-5` / `RLY-6`: records that never reach the central server

Rejects and pre-session alerts are only logged locally in relay mode. Records the store would refuse are acknowledged
by the relay and refused later by the upstream, which parks the whole journal. Event-only journals are deleted without
reading what the upstream answered. **Mitigation:** journal rejects and alerts like event-only sessions; validate in
the relay exactly what the store validates, before acknowledging; after the last write half-close and read to EOF,
treating error, abort or reset as failure; expose a count of parked journals as a metric and in the API.

### Event log, listeners

#### `EVT-1`: arguments missing from the audit line

`handleAccept` copies only string values into the map the event is built from, and `runargv` is a string list.
**Mitigation:** carry `runargv` (and `runenv`/`submitenv` for JSON) in the event and render the command line with
C's escaping.

#### `SRV-1`: the plaintext default survives a TLS-only configuration

`defaultConfig` sets `listen_address: 127.0.0.1:30343`. A file that sets only `listen_address_tls` and
`tls_check_peer` leaves it in place and `Validate` accepts the result. **Mitigation:** apply the plaintext default
only when the file sets neither address; refuse, or loudly warn about, `tls_check_peer` alongside a plaintext listener.

#### `SRV-2`: CA rotation needs a restart, and nothing says so

Reload compares the TLS parameter struct, which holds paths. Replacing the bundle's contents is a no-op: after the
swap a client under the old CA still connected and one under the new CA was refused. **Mitigation:** rebuild the TLS
configuration on every reload, or include a digest of each file in the comparison.

#### `PKG-1`: open by default

See the register. **Mitigation:** ship `127.0.0.1` as the packaged plaintext address, and make TLS with
`tls_check_peer` the documented way to listen on a network.

### logsh

#### `LSH-1` to `LSH-5`: recording stops while the shell continues

These are defects, not design limits: each leaves a privileged shell running with no transcript and no alarm, and none
needs the user to tamper with anything. `LSH-1`: with `log_stdin/stdout/stderr` at their defaults a shell that reads
commands from a pipe is passed through. `LSH-2`: Go's default action for SIGHUP ends the recorder before
`rec.Exit` and the journal flush. `LSH-3`: the skip decision reads an environment variable and process names.
`LSH-4`: the output pump returns on a terminal write error before recording the chunk. `LSH-5`: send errors are
assigned to `_`. **Mitigation:** capture stdin/stdout/stderr whenever the target is a shell or interpreter with no
command (or refuse such sessions); handle hangup and termination signals by draining and finalising; skip nesting only
on proof that the ancestor records this terminal; record before writing to the user and keep draining after a
terminal error; surface the first sink error at once and end the session under `fail_closed`.

#### `LSH-6` / `LSH-7`: no boundary between the subject and the recorder

These follow from running as the recorded user and talking to an unauthenticated loopback port. They cannot be fixed
inside logsh. **Mitigation (design):** move the spool and the server connection into a daemon under another uid,
reached over a unix socket in a root-owned directory with `SO_PEERCRED`, and have the relay stamp `submituid` from
the peer credential. Until then: leave `journal_directory` empty for recorded users, set `PR_SET_DUMPABLE=0`, and
treat logsh records as evidence from a cooperative subject.

## 9. Medium & Low findings

This section describes the system as it was audited; the Status column of section 7 says what has changed since.

The register rows in section 7 are the complete statement of each Medium and Low threat. Notes on the ones whose fix
is not obvious from the row:

- **`CONN-5` / `STOR-6`.** Apply the existing `validTimeSpec` to every delay-bearing message and to
  `resume_point`; reject negative rows/cols; saturate the cumulative delay. On resume, truncate `timing` and the
  streams at the resume offsets (this deviates from C, which never truncates: record it in `CONFORMANCE.md`).
- **`CONN-7`.** Bound the time to the first Accept/Reject/Restart with `server_timeout`. Idle *sessions* must stay
  exempt (`ARCH-024`): a sudo session can be silent for hours. Read the payload into a growing buffer.
- **`CONN-8`.** Without a protocol change the server can still store the peer address and the verified certificate
  subject in `log.json` and the journal, and offer an optional rule that `submithost` must match a certificate
  name.
- **`CONN-9` / `EVT-2`.** `context.AfterFunc(ctx, func(){ conn.SetReadDeadline(time.Now()) })` per handler lets
  the deferred `Close` run; close the event log after the WaitGroup, not before.
- **`STOR-5`.** `finalize` should return an error and the handler should send `error` instead of the final
  `commit_point`, leaving `timing` writable so the session is visibly incomplete.
- **`STOR-7`.** Replay the stored `ttyout` tail through the filter on restart, or persist the armed flag.
- **`STOR-9` / `STOR-10`.** Create the leaf exclusively when the template contains a uniquifier and advance on
  `EEXIST`; warn at load when `iolog_file` has none.
- **`SRV-3`.** Build the TLS configuration, the event sink and the listeners first; commit only when all succeeded.
- **`CFG-1`.** Decode the YAML scalar text as octal for the mode keys, or require a leading `0`; warn on
  group-write.
- **`API-1`.** Once STOR-1 and RLY-3 are fixed the `log_id` is no longer a capability and this drops to Low.
  Until then, treat the API token as a credential that can modify logs.
- **`LSH-8`.** Ignore `LOGSH_SESSION` on the forced-command path; recommend a root shell that reads no user rc
  file before the forced command; correct the claim in `logsh-forcecommand.md`.
- **`LSH-13`.** Document the command log as best-effort and point to kernel audit as the control that cannot be
  switched off from the session.

## 10. Control posture: code-enforced vs deployment-enforced

### Protections that were checked and hold

| Protection | Enforced in | Regression test |
|---|---|---|
| Client values cannot traverse out of the log root: `/` neutralised in every escape, `..` rejected after expansion, expansion is single-pass | `storage/session.go` (`sanitizePathComponent`, `containsDotDot`, `expandIologTemplate`) | yes |
| Session files cannot be redirected outside the session directory after it is pinned (`os.Root`, `openat2(RESOLVE_BENEATH)` on Linux) | `storage/session.go` (`openSessionRoot`) | yes (`root_test.go`) |
| Restart cannot name a path outside the log root, a session with a different UUID, or a completed session | `storage.NewRestartSession` | yes |
| Frames are capped at 2 MiB before allocation on every reader (server, relay client, journal, wiredump) | `protocol/processor.go`, `logsrvclient/framing.go` | yes |
| Protocol ordering: no I/O before Accept, no Hello/Restart inside a session, nothing after Exit | `connection/handler.go` (`processMessage`) | yes |
| I/O buffer data and delays are validated for every stream type; the value-length limits on the known info keys and the uid/gid range checks apply to Accept, Reject and Alert, before a session and inside one | `connection/handler.go` | yes |
| One event is one line: control bytes are escaped in every sudo-format field; JSON goes through `encoding/json` | `eventlog` | yes |
| The plain-text `log` summary and `timing` cannot be forged with CR/LF or `:`; suspend signals are allow-listed | `storage/session.go` | yes |
| `log.json` is replaced atomically (temp file, fsync, rename inside the root) | `storage/session.go` (`updateLogJSON`) | yes |
| Each session gets a directory created exclusively; a sequence file that cannot be read as written is an error, never a restart from zero | `storage` | yes |
| One writer per session and per relay journal; `resume_point` must be well formed and held, and on a record boundary in local mode; a session opened with a client certificate resumes only under the same subject and names | `storage`, `relay`, `connection` | yes |
| Symlinks below the log root that are absolute or lead out of it are refused, for session and reject directories | `storage`, `connection` | yes |
| Session events go to `events.jsonl`, synced per record; a write, close or chmod failure fails the session | `storage` | yes |
| Local and relay mode validate messages with one function before anything is stored or acknowledged | `protocol` (`ValidateClientMessage`) | yes |
| A relay writes and syncs its journal before a commit point, and removes it only once the upstream has it and has closed cleanly (`close_notify` over TLS) | `relay`, `logsrvclient` | yes |
| This server sends `close_notify` only for an exchange it has stored or refused, or when the client ended the TLS session first | `connection`, `server` | yes |
| A panic in one connection or relay task is contained; a peer with no first Accept, Reject or Restart is dropped after `server_timeout` | `server`, `relay/recover.go` | yes |
| A reload takes effect completely or not at all, and re-reads the TLS files | `server` | yes |
| Events that cannot be delivered are reported in the daemon log and counted; a stalled destination cannot hold sessions, a reload or a shutdown without limit | `eventlog` | yes |
| Password prompts on `ttyout` mask `ttyin` to the next newline, across buffer boundaries and ANSI sequences | `storage/filter.go` | yes |
| TLS 1.3 by default, and only AEAD suites under 1.2; `tls_check_peer` requires and verifies a client certificate against a named CA bundle (system roots only if asked for) and refuses a plaintext listener off loopback; unreadable CA bundle is fatal; atomic swap on reload; a bad renewed key pair keeps the last good one | `server/tlsparams.go`, `certreload.go`, `capool.go` | yes |
| Relay → upstream TLS verification is on by default; EOF before the final commit is a failure; an interim commit point never retires a journal; parked journals are never deleted automatically | `logsrvclient/client.go`, `relay/session.go` | yes |
| Journal names use the full UUID; a restart `log_id` cannot name a file outside the cache directory | `relay/session.go` | yes |
| API: every request authenticated before routing, in constant time; token of at least 32 characters from a private, non-symlink file owned by root or the daemon; plaintext off loopback needs an explicit setting; connection caps with and without the token; random `session_id`, and no `log_id`, paths or environment by default; `no-store`, server timeouts | `api`, `config/apitoken.go` | yes |
| Config: unknown and duplicate YAML keys are errors; world-readable, world-writable and group-writable effective modes are refused; modes are read as octal; paths must be absolute | `config/config.go` | yes |
| logsh: config and its directory must be root-owned and not group/other-writable; unknown `argv[0]` is refused; the child inherits only fds 0-2; a session whose certificate opted into expiry enforcement and has expired is refused; journals are `O_EXCL` 0600 under a random name; break-glass marker must be a root-owned non-symlink | `logshell`, `cmd/logsh` | yes |
| logsh: an unreadable or ambiguous configuration refuses sessions; a certificate names a person only if a trusted CA signed it and it is valid; a spool another account could tamper with is not used; under `fail_closed` nothing passes once recording fails; the recorder is not dumpable and drops the user's Go runtime settings | `logshell`, `cmd/logsh` | yes |
| Packaged plaintext listener on loopback; configuration 0640 `root:sudosrv`; sandboxed unit with no capabilities; release builds with `-trimpath`; CI actions pinned by commit | `packaging/`, CI | listener only |
| No dependency with a known reachable vulnerability (govulncheck, 2026-12-27); protoc pinned by SHA-256; Dependabot for modules and actions | CI | n/a |

The "regression test" column reflects the suite after this review, which added tests for the rows that had none, and
after the fixes, which came with their own.

### What only the deployment can enforce

| Control | Why the code cannot | Threats it bounds |
|---|---|---|
| TLS with `tls_check_peer` and a private CA on every non-loopback listener; no plaintext listener off loopback | A plaintext listener off loopback without client checking, and TLS without client checking, are allowed; the first only draws a warning | every A1 row |
| Send SIGHUP after replacing a CA bundle | A renewed key pair is picked up by itself, the CA bundle at load and reload | SRV-2 |
| One client certificate per host, and network policy so a host can only reach its own relay | `submituser` and `submithost` remain the client's claim; `server_peer` records the certificate, and `tls_check_submithost` suits direct clients only | CONN-8, STOR-10 |
| Require client certificates, and treat read access to the event log and daemon log as able to resume an interrupted session opened without one | `log_id` is still a capability, and appears there | STOR-1, RLY-3 |
| Leave `api.expose_sensitive_fields` off unless the token holder may also write | With it, responses carry paths, environment and the storage UUID | API-1 |
| A unique `iolog_file` (`%{seq}`, `%{rand}` or `XXXXXX`) where `iolog_dir`/`iolog_file` are set | A template with nothing unique is allowed, as in `sudo_logsrvd`, and only warned about | STOR-10 |
| Monitor free space on the log and spool volumes, and watch the files, metrics and log lines of section 12 | Parked and kept journals are never retried or removed | RLY-1, RLY-5, RLY-8, STOR-5 |
| Reach the upstream without a proxy that acknowledges or closes on its behalf | The relay's evidence of delivery then ends at the proxy | RLY-6 |
| `local_storage.fsync_on_commit` where a commit point must mean stable storage | Off by default | RLY-1 |
| Ship syslog off-host; alert when a host that should be sending stops | The local copy is under the control of whoever compromises the host, and is not synced | all Repudiation rows |
| Log volume owned by the service user, mode 0700, not writable by others, not under `/tmp` | A directory writable by others is only warned about | STOR-11 |
| For logsh: `PermitUserRC no`, `ForceCommand` with a root-owned shell that reads no user file or login-shell mode, kernel audit for command-level evidence, `fail_closed: true`, a root-owned spool with the sticky bit if shared, the delivery timer enabled, TLS and a uid firewall rule on a loopback relay | The recorder runs as the recorded user | LSH-6, LSH-7, LSH-8, LSH-13 |
| `ignore_iolog_errors` off on sudo clients | Otherwise a command the server refuses, or whose log it loses, runs without its I/O log | CONN-1, CONN-3 |

## 11. Recommendations & roadmap

**P0: before the next deployment** (done)

1. `CONN-1`: nil-safe session assignment and a per-connection `recover`.
2. `RLY-1`, `RLY-2`: commit points only after a durable journal write; latch write errors; drain on shutdown.
3. `STOR-1`, `RLY-3`: one writer per session or journal; validate `resume_point`.
4. `CONN-2`, `STOR-2`: full-UUID paths, exclusive creation.
5. `STOR-3`: move alerts, sub-commands and restarts out of `log.json`.
6. `PKG-1`, `SRV-1`: no plaintext listener unless it was asked for.

**P1: current cycle** (done)

7. `EVT-1`, `CONN-3`, `CONN-4`: complete, decodable audit events.
8. `RLY-4` to `RLY-7`: relay parity with the store, and read the upstream's answer before deleting anything.
9. `STOR-4`, `CONN-5`, `CONN-7`: bound what a client can make the server hold or write.
10. `SRV-2`, `SRV-3`: reloads that take effect completely or not at all.
11. `LSH-1` to `LSH-5`: recording that does not stop while the shell runs.

**P2: next cycle** (done, except item 13, which stays a design item)

12. Remaining Medium rows; `CONN-8` identity binding (store peer identity, optional host-name rule).
13. `LSH-6`, `LSH-7`: a privileged recorder daemon with peer credentials. This is a design change; decide it
    together with the Rust migration scope, where `logsh` is currently deferred.

**P3: opportunistic.** (Done.) Low rows and the documentation corrections in `PKG-6`.

Each fix should land with the test that reproduces the threat, and the row's status should change in the same commit.

## 12. After the fixes: what changed and what remains

Sections 7 to 9 describe the threats as they were audited. The changes that fixed them state limits of their own; they
are collected here. None of them is closed by the fixes.

### Residual risks by component

**Protocol and transport**

- The protocol acknowledges nothing for an event-only session, a reject or an alert. A receiver that takes one, fails to
  store it and still closes normally cannot be detected.
- A clean close after the covering commit point is taken as "the exit is stored". `sudo_logsrvd` told to stop, and a
  server that crashes, do not say otherwise before they close; the exit is then lost.
- Commit points are now sent on a 10-second interval. As in `sudo_logsrvd`, an exit delayed in the network for more
  than an interval behind its last record can still be overtaken.
- The rule that a clean close means "stored" rests on `close_notify`, so it holds over TLS only.
- A client that resumes after a shutdown, or a sender that repeats a refused record, can leave a second copy.
- In the JSON outputs a backslash is not escaped, so a client that sends the characters `\xff` reads the same as one that
  sends the byte.

**Local store**

- By default a commit point means "handed to the operating system". `fsync_on_commit` changes that.
- With a template that names nothing unique, a later session replaces the recording of an earlier one.
- Symlinks that stay inside `log_directory` are followed, as is a symlinked `log_directory` or operator-written part of
  an outside `iolog_dir`.
- A release that locks `seq` with `flock` is not excluded by the new lock on the same log directory.
- When more than about 4 MiB of terminal traffic followed the last entered line, a restart masks input up to the next
  newline without looking for a prompt.

**Relay**

- Delivery is taken on the upstream's word, and the TCP evidence does not reach past a TCP proxy or load balancer.
- An unfinished session that the upstream does not confirm is sent again from the start, so the upstream can hold
  several partial copies. An upstream that never closes cleanly receives copy after copy, without end with
  `reconnect_attempts: -1`.
- An unfinished session hit by a failed write or fsync is kept and not sent, not even the records before the failure.
- Parked journals and cut-off ends are never retried or removed.

**Event log**

- It is not synced to disk, as in `sudo_logsrvd`.
- Events that arrive after the shutdown timeout are lost when the process exits.
- A reload or shutdown gives a slow destination one bounded wait; what is left goes to the daemon log, cut at 64 KiB
  each, and beyond 4 MiB as a digest only. A slow daemon log costs records, which are counted.
- Delivery is at least once: a record can be both at the destination and in the daemon's log. A reload can put a newer
  event of a session ahead of an older one.
- The daemon log's copy of an undelivered JSON event can hold run and submit environments.

**Listeners, configuration and management API**

- After its first Accept, Reject or Restart a connection has no read deadline unless `idle_timeout` sets one.
- A peer without the token that opens connections fast enough can still make an API client fail and retry.
- With `api.expose_sensitive_fields`, or from the event or daemon log, a `log_id` can be had; a session opened without a
  client certificate can be resumed by whoever holds it.

**logsh**

- The recorder, its journal and the expiry enforcer run as the recorded user. Clearing the dumpable flag raises the
  cost of tampering and is no boundary: that user can still kill or stop the recorder and replace its journal.
- The loopback relay port authenticates nobody. TLS on loopback and a uid firewall rule narrow that; `logsh` presents
  no client certificate.
- A forced command is started through the account's shell, which can read a file of the account's first. Whether a
  `bash` sources `~/.bashrc` under `sshd` cannot be detected, a `force-command` carried only by a certificate cannot be
  seen, and an account that may run `chsh` can undo the `/bin/sh` remedy.
- The command log is best-effort and a missing line proves nothing. With `command_log_setid: release` what `sudo`, `su`
  and other set-id programs run is not in it, and after a failed privileged exec commands run at once can be missed.
- `logsh` checks no certificate revocation, and cannot tell that a certificate is the one that authenticated the
  connection.
- Under `sudo` to an account other than root, `submituser` is that account.
- A journal left `.incomplete` by a killed recorder is never sent, one caught by a full spool may never be, and a
  passing fault on the server leaves a journal `.rejected` until someone has it sent again. A streamed session has no
  journal to send.

**Packaging**

- An upgrade does not change the mode of an edited configuration file or logrotate file, or repair an `/etc/shells`
  line that an earlier install joined.
- RPM and Arch installs do not enable `logsh-deliver.timer` on a stock host.
- On Arch, pacman removes the `logsh` package even when its removal script fails.

### What an operator should alert on

**Files**

| Where | Name | Meaning |
|---|---|---|
| Relay cache | `*.log.rejected` | The upstream answered with an error or abort |
| Relay cache | `*.log.incomplete` | No exit, or a damaged record |
| Relay cache | `*.log.failed` | A write or fsync of an unfinished session failed |
| Relay cache | `*.cut<n>` | What a restart cut off a journal |
| logsh spool | `*.rejected` | The server answered with an error |
| logsh spool | `*.incomplete` | No exit record, or a record with a gap |
| logsh spool | `*.indeterminate` | The server may or may not have the session |
| logsh spool | `*.corrupt` | The journal cannot be parsed |
| logsh spool | `*.undelivered` | Waiting for delivery; alert if one stays |

**Metrics** (the periodic "Server metrics" line): `relay_journals_waiting`, `relay_journals_rejected`,
`relay_journals_incomplete`, `relay_journals_failed`, `relay_journals_cut` (also at `GET /api/v1/relay`),
`eventlog_write_failures`, `connection_panics`, `background_panics`.

**Daemon log**

- `ERROR` "Event log: an event could not be delivered" and "Event log: an event could not be delivered; its record is not
  repeated". These carry the event, or its digest, and may be the only copy.
- `ERROR` "Event log: events that could not be delivered were not reported either, for lack of time" and "Event log:
  event arrived after the log was closed for shutdown and was not written to it".
- `ERROR` "Recovered from panic in connection handler; closing the connection" and "Recovered from panic in relay
  background task".
- `WARN` "Relay journal parked and will NOT be retried; the session did not reach the upstream", and at startup "Relay
  cache holds parked journals or cut-off ends that did not reach the upstream; nothing will retry them".
- A `WARN` whose `times_sent` keeps growing: the upstream is being sent the same records over and over.

**Event log alerts**, by the start of the reason: `session refused by log server: `, `session record not sealed: `,
`session record may not be durable: `, `session record incomplete: `. An exit whose reason is
`incomplete record: the session's accept could not be read` names no user or command.

**On recorded hosts** (syslog, and the delivery unit): "session record is incomplete and is not delivered; journal kept
at ", "session record may be incomplete and is not delivered; journal kept at ", a delivered record alerting
"recording failed, this record is incomplete", any use of the break-glass marker, and a failed
`logsh-deliver.service`.

### Design work that remains

- `LSH-6`: the recorder runs as the recorded user. A boundary needs a privileged recorder that identifies its peer.
- `LSH-7`: the loopback relay accepts any local user. It needs the same, or client authentication that the recorded
  user cannot borrow.
- `LSH-13`: a tracer without privilege cannot follow a process through a set-id exec. `command_log_setid` exists for
  that reason: it chooses between letting the program go and refusing it its privilege. Command-level evidence that does
  not depend on this needs kernel audit.

### Rows that a change narrows but does not close

The Status column says so in each of these rows; they are collected here because the change made is a warning, an
opt-in setting, or leaves one part as `sudo_logsrvd` has it.

- `LSH-8` (open, deployment control): a forced command still starts through the account's shell, and a shell that reads
  a file of the user's first can run something else in place of the recorder. `logsh -validate` warns for such accounts
  and the guide says what to deploy: login-shell mode, or a root-owned shell that reads no user file.
- `STOR-10` (accepted, C parity): a template with no `%{seq}`, `%{rand}` or `XXXXXX` still lets a later session
  replace an earlier one at the same path. The server warns each time it loads such a configuration.
- `STOR-13` (accepted, C parity): by default a commit point still means "handed to the operating system", so a host
  crash can lose acknowledged data. `local_storage.fsync_on_commit` closes it at the cost of a sync per commit point.
- `RLY-11` (partly fixed): unsafe relay settings are now warned about at startup and on reload, and TLS 1.2 is AEAD
  only, but a relay still deletes a journal on the upstream's word that it is stored.
- `EVT-5` (partly fixed): event records are whole, unambiguous and counted when undelivered, but the event log is still
  not synced to disk.
- `STOR-4` (fixed): events no longer cause `log.json` to be rewritten or held in memory. No per-session cap was added:
  `events.jsonl` grows with what the client sends, as the stream files do.
- `CONN-8` (fixed): the record names the client's address and verified certificate, and a restart is held to that
  certificate. What a client says of `submituser` and `submithost` is still its own claim unless
  `server.tls_check_submithost` is turned on.

## Appendix A: Assumptions & prerequisites

- The log server's root account and the service user are trusted. So are the operators who hold the configuration.
- The host clock on clients is not trusted: every timestamp in a record except file modification times is supplied by
  the client. The server stores no receive time of its own.
- The upstream of a relay is trusted to tell the truth about commit points.
- sudo clients are 1.9.0 or later and keep `ignore_iolog_errors` off wherever a missing record is unacceptable.
- A local-mode commit point means "handed to the operating system", not "on stable storage", as in `sudo_logsrvd`.
- logsh assumes a cooperative subject. It gives accountability against carelessness and after-the-fact review of honest
  sessions; it is not a control against a recorded user who intends to evade it.
- "C parity" rows are deliberate compatibility decisions recorded in `docs/logsrvd-reference/CONFORMANCE.md`; changing
  one means updating that file too.
