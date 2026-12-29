# sudo_logsrvd Reference & Conformance

This directory is a **specification of the reference implementation** — Todd Miller's
C `sudo_logsrvd` — written down in enough detail that this Go server can be checked
against it mechanically, repeatedly, and years from now.

It exists because `sudosrv` is a from-scratch reimplementation of a protocol whose only
real specification is the C source. The protobuf schema and the `sudo_logsrv.proto(5)`
man page describe the *messages*; they say almost nothing about the *behavior* —
when a `commit_point` is due, what clock it carries, what the timing-file markers mean,
how `%{seq}` expands. Those are the things that break real clients, and they only exist
in `logsrvd/*.c`.

## Provenance

Every document here is pinned to a specific sudo revision, recorded in its header:

| | |
|---|---|
| **Reference version** | sudo 1.9.18 |
| **Git revision** | `36f7128256a93571ec378daa5c209d6883036d31` (2026-07-19) |
| **`git describe`** | `TAG-1125-g36f712825` |
| **Source tree used** | `~/Devel/sudo` |
| **Verified against** | `sudosrv` — see `git log docs/logsrvd-reference/` |

If the header of an individual document disagrees with this table, that document is
stale — it was not refreshed in the last pass. Trust the per-document header.

## Layout

| File | Prefix | Reqs | Covers |
|---|---|--:|---|
| [`01-architecture.md`](01-architecture.md) | `ARCH-` | 45 | Daemon startup, event loop, connection lifecycle, shutdown |
| [`02-protocol.md`](02-protocol.md) | `PROTO-` | 54 | Wire framing, message semantics, state machine, `commit_point` |
| [`03-configuration.md`](03-configuration.md) | `CONF-` | 69 | Every `sudo_logsrvd.conf` setting, default, and validation rule |
| [`04-local-storage.md`](04-local-storage.md) | `IOLOG-` | 51 | On-disk I/O log format, escape expansion, sequence numbers |
| [`05-relay.md`](05-relay.md) | `RELAY-` | 54 | Relay mode, journalling, queue, retry policy |
| [`06-tls-and-security.md`](06-tls-and-security.md) | `TLS-` | 41 | TLS setup, peer verification, privilege posture |
| [`07-producer.md`](07-producer.md) | `PROD-` | 8 | Producer-side delay measurement and the replay contract |
| [`CONFORMANCE.md`](CONFORMANCE.md) | — | 322 | The matrix: requirement → Go location → verdict |
| [`conformance-data.json`](conformance-data.json) | — | 322 | The verdicts the matrix is rendered from |
| [`generate-conformance.py`](generate-conformance.py) | — | — | Renders `CONFORMANCE.md` from that data |

`CONFORMANCE.md` is **generated**, not hand-written. To re-grade a requirement, edit its
entry in `conformance-data.json` and re-run:

```bash
python3 docs/logsrvd-reference/generate-conformance.py
```

> **One-time data loss, recorded so nobody hunts for it.** The verdict data originally
> lived in a session scratchpad rather than in the repository, so once that session expired
> the matrix could no longer be regenerated. `conformance-data.json` was reconstructed from
> the last rendered table, which means **185 of the 312 notes survive only in their clipped
> form** (they end in `…`). The verdicts, severities and Go locations are intact; only the
> tail of some prose is gone. Rows re-graded since then carry full text again.

A Go location written as `file.go (Symbol, …)` names declarations, which do not move when
lines are added above them. A location with line numbers was right when its row was last
graded and may have drifted since.

## Where conformance stands

All 320 requirements were re-verified against the current tree and every non-`MATCH`
verdict independently challenged. Two requirements have since been appended (`PROTO-054`,
`CONF-069`), for 322 in total: **139 `MATCH`**, 45 `INTENTIONAL`, 63 `PARTIAL`,
32 `DIVERGENT`, 28 `ABSENT`, 15 `NA`.

**Nothing is graded `medium`, `high` or `breaking`.** Every requirement that named a defect
has been closed. What remains is `low` (125) or `informational` (43), and the largest
single movement has been from `PARTIAL`/`ABSENT` into `INTENTIONAL` — divergences that are
now deliberate and have their reasons recorded in the code they describe.

Two structural facts bound everything else:

- **The protobuf schema is field-for-field identical.** All 16 messages and 55 fields
  match the C `log_server.proto` in name, number, type, label, and `oneof` membership,
  with no extras on either side. The file itself differs: it orders the messages
  differently and is written as edition 2023, so that string fields are not checked for
  UTF-8. The wire format is that of proto3.
- **Framing and the timing-file markers match exactly:** a 4-byte big-endian length
  prefix, a 2 MiB ceiling (C `logsrv_util.h:36`, Go `MaxMessageSize` in `processor.go`), and
  `IO_EVENT_*` 0–7 including the legacy `TTYOUT_1_8_7 = 6`.

`PARTIAL` at 63 is the largest non-`MATCH` bucket, and that is expected rather than
alarming: most are a supported main path plus an unimplemented option or edge case. Read
the severity, not the verdict.

## Upstream deltas reviewed since the pinned revision

The provenance table above is the revision the documents were **derived** against, and it
stays there until a full re-derivation pass happens. This section records targeted reviews
of upstream changes made since then, so the gap is visible rather than silent.

### `36f712825` → `d58e85d86` (2026-07-19 → 2026-11-16)

91 upstream commits, of which 22 touch `logsrvd/`, `lib/iolog/`, `lib/eventlog/` or the
protocol documentation. Each was read and checked against this server. Four were ported:

| Upstream | What | Landed as |
|---|---|---|
| `e6f482a8d` | `submituser` was not control-char escaped in the syslog/logfile prefix — a newline in it forges a second audit record | `CONF-069` (new) |
| `dd3e52b14` | `%{...}` values were re-read by the `strftime` pass, so a client-chosen `submituser` of `%H` became the hour | `IOLOG-006` (text + verdict) |
| `5e3b8b04a` | `AcceptMessage`/`RejectMessage`/`AlertMessage` info values gained documented length and ID bounds | `PROTO-054` (new) |
| `2642dc5d2`, `ce87ba7f0` | timing-file byte counts could be negative or overflow the per-stream sum, sending a resume seek into the middle of a stored transcript | `IOLOG-006`-adjacent hardening in `computeResumeOffsetsAt` |

Four more changed requirement *text* without changing this server's behaviour, because
they fixed C-side bugs this implementation never had:

| Upstream | Requirement | Effect here |
|---|---|---|
| `bcecbce99` | `IOLOG-041` | C moved password-filter state out of a process-global handle into the per-connection closure — the model used here from the start |
| `fcc315fa7` | `PROTO-022` | `handle_restart()` now returns false and the caller schedules the error; observable behaviour unchanged |
| `1633d1178` | `TLS-028` | the relay ex_data type confusion is fixed upstream; no analogue here, which has no custom verify callback |
| `8fe928fb9`, `d58e85d86` | `TLS-017` | C now forward-confirms the PTR name before trusting it; `tls_checkhost` is unimplemented here, so this is a prerequisite if it is ever added |

The remaining 14 are C-only artifacts with no behavioural counterpart: `-Wconversion` and
`-Wsign-compare` casts (`513e27f74`, `ca07f7407`), use-after-free and missing-comma fixes
(`5a9c1302a`, `39b5af01a`), buffer-shift underflow in a helper that only exists in the C
fix (`265e10a74`), and fixes to `iolog_copy`/`journal_restart`/`iolog_rewrite` paths whose
Go equivalents either do not copy or already append (`075229d0e`, `c47546f09`,
`1e5c89de0`, `5c4fb4cc6`).

Porting `dd3e52b14` also closed a pre-existing divergence of this server's own. The
`%{...}` pass used `strings.Replacer`, which matches its patterns anywhere in the subject
and so read the second `%` of a literal `%%` as the start of an escape: with
`iolog_file = "%%{user}"` and a client named `alice`, the Replacer produced `%alice`, and
the `strftime` pass then read `%a` as the abbreviated weekday and emitted `Thulice`.
`expandIologTemplate` replaces it with a single left-to-right scan modelled directly on
C's loop, which cannot re-read what it has written. See `IOLOG-006`.

### `d58e85d86` → `d3470740f` (2026-11-16 → 2026-12-28)

53 upstream commits, of which 10 touch `logsrvd/`, `lib/iolog/`, `lib/eventlog/` or the
protocol documentation. Each was read and checked against this server. **None needed
porting.** Every behaviour upstream added in this range was already here, most of it since
the security fixes of December 2026, and each is pinned by a test:

| Upstream | What C does now | Here | Requirement | Pinned by |
|---|---|---|---|---|
| `2ad8a3551` | refuses a negative `rows`, `cols` or `exit_value`, which sudo cannot read back | `validateWinsize`, `validateExit` | `PROTO-028`, `PROTO-040` (text) | `TestOutOfRangeDelaysAndSizesWriteNothing`, `TestInvalidMessagesAreRefusedAlikeAndNeverStored` |
| `d8e07dd6a` | documents that an alert may arrive before any accept | accepted and logged before a session | `PROTO-041` (text) | `TestPreSessionAlertMessage` |
| `7a5f9c1d0` | an alert outside a session finishes the exchange, as a reject does | `Handler.finished` | `ARCH-037`, `PROTO-041` (title + text) | `TestLoneRejectOrAlertCompletesTheExchange` |
| `8f971e171` | refuses an alert in `FINISHED` | `dispatchMessage` | `ARCH-036`, `PROTO-041` (text) | `TestLoneRejectOrAlertCompletesTheExchange` |
| `7a5f9c1d0` | with `store_first`, finishes and relays the journal of a lone reject or alert instead of losing it | `forwardRecord` | `RELAY-050` (title + text; `INTENTIONAL` → `MATCH`) | `TestRelayForwardsRejectsAndAlerts` |
| `63745aa5f` | fills the event log of a resumed session from its stored info file, so its exit event names the command | `recallAccept` | `IOLOG-047` (text) | `TestEventsOfAResumedSessionKeepItsIdentity` |

Five more fix faults of the C daemon that have no counterpart here:

| Upstream | C fault | Why there is nothing to port |
|---|---|---|
| `7d1eeddb4` | an alert's event log was kept as the connection's, so an Accept after it logged no I/O and a second one crashed the daemon | a pre-session alert builds its record from its own info values and touches no session state; nothing may follow it either (`PROTO-041`) |
| `0620bf232` | an unreachable relay host, or a shutdown during the relay connect, crashed the daemon on event pointers not yet allocated | no such pointers: an unreachable upstream leaves the journal queued, or with `require_upstream` refuses the session (`TestRelayJournalsRecordBeforeReturningWithUpstreamDown`, `TestRequireUpstreamRejectsWhenUnreachable`) |
| `8ca2fba5d` | `new_logline()` reported success with nothing written to its buffer | the event line is a Go string: one without fields is empty, not a buffer that was never allocated |
| `1600300b7` | `iolog_copy()` left its error string unset for a truncated I/O log | a restart here rewrites no stream; one that holds fewer bytes than the timing file records before the resume point is refused by name (`TestRestartOverAShortStreamIsRefused`) |
| `d6437a020` | a `const` warning with OpenSSL 4 in `hostcheck.c` | C build only |

Two of the C faults were recorded in these documents as things not to reproduce, and the
text now says they are fixed: the `relay_shutdown()` crash noted under *Shutdown* in
[`05-relay.md`](05-relay.md), and the loss of rejects and alerts that `RELAY-050` was
written to describe.

The remaining 43 commits are outside the daemon: the sudoers parser and its LDAP, SSSD and
LDIF back ends, `cvtsudoers`, `glob`, sudo's own event loop and exec code, `sudo_noexec`,
the build and CI. Those that touch code with a counterpart in this repository were checked
too:

- `24f016b49`, `3d19f16a6` (`sudoreplay`): a search expression in parentheses is now
  evaluated on its own, and a transcript shorter than its timing file is reported as
  "premature EOF". Both change the reader. What this server writes is unchanged.
- `c16149f15` (`exec_pty`): sudo now restores the user's terminal on exit even when it
  is not the foreground process group. `logsh` never made the restore conditional.
- `de57233fd`, `bf299392a`, `cc856f0fc` (`lib/util/term.c`): `sudo_term_raw()` no longer
  skips a terminal that already looks raw. `MakeRaw` in `internal/logshell` has no such
  shortcut.
- `b61bd4c88`, `eb36e7382` (`sudo_noexec`): its seccomp filter now knows the compat
  system call ABIs. `logsh` installs no seccomp filter. It learns of an exec from the
  kernel's exec event, which every ABI raises.

## Requirement IDs are a contract

Each numbered requirement (`PROTO-014`, `IOLOG-032`, …) is a **stable identifier**.
`CONFORMANCE.md`, commit messages, issues, and code comments all reference them.

When refreshing:

- **Never renumber.** A given ID means the same behavior forever.
- **Never reuse.** If a behavior disappears upstream, mark the requirement
  `_(retired in sudo X.Y.Z)_` and leave the ID in place. Do not hand its number to
  something else.
- **Append** new behaviors at the end of that document's sequence.
- If a behavior *changes* upstream, update the requirement text in place and note the
  change — the ID still identifies "the thing sudo does here", which is what
  `CONFORMANCE.md` needs to point at.

## Refreshing against a new sudo release

```bash
# 1. Update the reference tree and record exactly what you are pinning to.
cd ~/Devel/sudo
git fetch --tags && git checkout SUDO_1_9_XX
git log -1 --format='%H %ad' --date=short
git describe --tags

# 2. What actually changed in the daemon since the pinned revision?
git diff --stat <OLD_SHA>..HEAD -- logsrvd/ lib/logsrv/ lib/iolog/ lib/eventlog/ \
    docs/sudo_logsrvd.conf.man.in docs/sudo_logsrvd.man.in docs/sudo_logsrv.proto.man.in
```

Step 2 is the whole point of pinning. An empty diff for a subsystem means that
document is still correct and needs only a header bump — no re-reading required.
Only re-analyze the subsystems whose files actually moved.

```bash
# 3. Confirm the protobuf schema itself has not drifted.
diff -w <(grep -vE '^\s*(//|/\*|\*)' ~/Devel/sudo/lib/logsrv/log_server.proto) \
        <(grep -vE '^\s*(//|/\*|\*)' pkg/sudosrv_proto/sudo_logsrv.proto)
```

The output is never empty: the two files order their messages differently, and the Go
copy is an edition 2023 file (see above). Compare each message's fields. A difference in
them is a schema change and takes priority over everything else — it means updating the
`.proto` and regenerating `sudo_logsrv.pb.go` (`make proto`) before any behavioral
comparison is meaningful.

Then, per changed subsystem: re-read the C, update that document's requirements and its
header, and re-verify the affected rows of `CONFORMANCE.md`.

## Verdict vocabulary

`CONFORMANCE.md` uses exactly these:

| Verdict | Meaning |
|---|---|
| `MATCH` | Observable behavior is equivalent. Implementation shape may differ freely. |
| `PARTIAL` | Mostly equivalent, with a real gap in a specific case. |
| `DIVERGENT` | Different observable behavior. Not deliberate — a bug or an unimplemented detail. |
| `ABSENT` | Not implemented at all. |
| `INTENTIONAL` | Deliberately different, with the reason recorded in the repo (comment, config option, or test). |
| `NA` | No meaning for a Go implementation and no external contract. |

The distinction that matters is `DIVERGENT` vs `INTENTIONAL`: a deviation is only
`INTENTIONAL` if the *repository* says so somewhere a future reader will find it. "It
seemed reasonable" is `DIVERGENT`.

## Scope boundary

Documents [`01`](01-architecture.md)–[`06`](06-tls-and-security.md) describe
**`sudo_logsrvd`, the server**. Client behavior (`plugins/sudoers/log_client.c`,
`logsrvd/sendlog.c`) appears there only where it constrains the server — most importantly
what the client blocks on during teardown.

[`07`](07-producer.md) is the one deliberate exception, and it was added late. `sudosrv`
grew a **producer**: `logsh`, the recording login shell, occupies the role C fills with
`plugins/sudoers/iolog.c`, deciding what delay each I/O record carries before anything is
written or transmitted. The server-only corpus cannot constrain that. [IOLOG-032](04-local-storage.md)
requires only that the server transcribe the client's `delay` unmodified — it presupposes a
correct delay and never says what correct means — so a producer could stamp delays one
record out of step, violate no requirement here, and still produce recordings that replay
wrong. `PROD-` closes that hole. It specifies sudo's producer side only to the extent that
`sudosrv` reimplements it; the rest of the client remains out of scope.

None of these documents specify `sudosrv`'s own additions (the management API, the YAML
config format, the password filter), which have no C counterpart and are documented in the
top-level `README.md`.
