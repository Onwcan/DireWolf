# M6.3 -- formal closeout: approval at A1, fatigue and revocation, the orderly stop

**Status (2026-12-02):** this is the closeout package. M6.3, M6.3.1 and
M6.3.2 are implemented. Their focused hosted security evidence is verified at
`c04121c`. [ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md),
[ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md)
and [ADR-0083](adr/0083-the-authoritys-orderly-stop.md) are accepted.
**M6.3's formal closure is pending** two conditions (§14):

1. a hosted run in which every job passes -- CI #238's macOS `make test` was
   never acquired by a runner;
2. the independent review of M6.3.2's authority change that CONTRIBUTING.md
   requires.

M6.4 has not started.

## 1. Scope and governing records

M6.3 is approval's first production path, in three parts.

- **M6.3:** the approver endpoint's `list`, `show` and `decide`, and the
  trusted client `direwolf approve`. A sandboxed `process.exec` under an
  `exact_action` rule, with no injected credential, is approvable at A1 and
  spent once.
- **M6.3.1:** a per-run request rate; the `REPETITION` fault that ends a run
  on a binding's third explicit denial; and the grantor's revocation.
- **M6.3.2:** the authority's orderly stop.

| record | status | governs |
|---|---|---|
| [ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md) | accepted 2026-12-01 | the endpoint's operations and the client; OD-1, OD-2, OD-5 to OD-8 as written; OD-3 and OD-4 answered and replaced by ADR-0082 |
| [ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md) | accepted 2026-12-01 | the rate, the `REPETITION` fault (store schema 16), `approver.revoke` by the grantor; OD-1 to OD-9 |
| [ADR-0083](adr/0083-the-authoritys-orderly-stop.md) | accepted 2026-12-02 | the orderly stop; OD-1 to OD-6 (§8) |

They build on ADR-0064 (the ending gate), ADR-0067 (the approver endpoint's
identity boundary), ADR-0077 (one local channel; an approver uid is a
principal), ADR-0078 (A1 and A2), ADR-0079 (the binding) and ADR-0080 (the
registry). ADR-0083 also builds on ADR-0041, ADR-0049 and ADR-0052 §8.

Not in M6.3: any A2 class, standing grants (M6.4), budgets (M6.5), host
execution (M6.6).

## 2. Revisions

| revision | what |
|---|---|
| `acfc9c0` | M6.3: the approver endpoint's operations and the trusted client |
| `481a970` | M6.3's production check, corrected (the client's wrapped lines joined) |
| `2a3543c` | M6.3.1: fatigue and revocation |
| `cc917f6` | RUSTSEC-2026-0620 recorded as a reviewed advisory exception |
| `01c373b` | the merge of PR #36 (uv 0.13.10, one file) |
| `c04121c` | M6.3.2: the orderly stop; ADR-0081 and ADR-0082 accepted |

`c04121c` is `cc917f6` plus M6.3.2's delivered change, byte for byte, plus
PR #36's one file.

## 3. M6.3 -- the production approval

Hosted in CI #231 at `481a970`, in CI #237 at `01c373b`, and again in CI #238
at `c04121c`.

| property | named hosted cases (CI #238) | level |
|---|---|---|
| an endpoint of its own; the approver is the kernel's uid, a runtime never one | `approver-operations`: 11 cases across four identities -- `cross-uid-runtime-cannot-list`, `-show`, `-decide`; the other uid's three; `cross-uid-runtime-descriptor-refused`; `cross-uid-approver-lists`; `cross-uid-approver-reaches-the-registry`; `cross-uid-approver-descriptor-not-trusted`; `cross-uid-runtime-no-approver-operation-on-dwkp` | genuine OS identities |
| no self-approval; only the configured set | `self-approval-refused`, `unknown-approver-refused`, `removed-approver-refused`; `approver-outside-the-set-never-spent`, `no-approver-set-no-decision` | component; registry route tests |
| list, show, decide | `list-waiting-only-read-only`, `list-excludes-ended-run`, `show-canonical-binding`, `decision-a1-recorded`; `endpoint-list-show-decide` | component; end-to-end fake broker |
| the request id as the challenge; the binding hash echoed | `decision-binding-mismatch-refused` | component |
| replay and expiry | `replayed-approval-refused`, `replayed-denial-refused`, `decision-after-expiry-refused`, `decision-after-run-end-refused`; `replay-and-another-run`, `expiry-exact-and-durable` | component; registry route tests |
| one decision among racing ones | `concurrent-decisions-one-recorded`; `concurrent-endpoint-decisions-one`, `lost-answer-read-back` | component; end-to-end fake broker |
| the trusted client's rendering and typed decision | `approver-lists-and-shows-canonical`, `approver-decides-a1-through-the-client` | real OCI, the released binaries |
| a production A1 approval, spent once, with its intent | `require-approval-denied-and-requested`, `approved-launch-spent-once-real-oci`, `exhausted-approval-not-reused-real-oci`, `changed-action-not-approved-real-oci`, `audit-chain-intact`; `endpoint-approval-spent-once`; `granted-spent-once-with-its-intent`, `single-use-100-contenders` | real OCI, two identities; end-to-end fake broker; registry route tests |
| every A2 class still refused | `a2-file-operations-not-requested`, `a2-credential-launch-not-requested` | registry route tests |

The real-OCI cases are 7 (`approver-production`, `sandbox workload`). The
registry's 22 endpoint cases are component 15 and end-to-end fake broker 7.
The registry's own 34 cases and its 56 real-process crash cases ran in
`authority boundary`.

## 4. M6.3.1 -- fatigue and revocation

| property | named hosted cases (CI #238) |
|---|---|
| at most 16 requests per run in any rolling 60 s, whatever they bind | `rate-distinct-bindings-bounded`, `rate-window-boundary-exact`, `rate-same-instant-counted`, `rate-expired-requests-still-count`, `rate-answered-requests-still-count`, `rate-clock-rollback`, `rate-concurrent-handles-bounded`, `rate-independent-runs`; production `rate-limit-across-bindings` |
| the pending bounds kept | `rate-pending-bounds-preserved`, `pending-bound-per-run`, `request-window-bounded` |
| only committed explicit denials counted | `repetition-threshold-is-three-denials`, `repetition-two-denials-run-active`, `repetition-replay-not-counted`, `repetition-non-decisions-not-counted`, `repetition-different-bindings-not-counted`, `fatigue-expiry-not-counted` |
| the third ends the run under the ending gate, durably | `repetition-third-denial-ends-run`, `repetition-ending-section-required`, `repetition-fault-audited-once`, `repetition-restart-keeps-the-fault`, `repetition-restart-fabricates-nothing`, `repetition-database-refuses`; production `repetition-ends-the-run` |
| the run's environment ended; later effects refused; other runs untouched | `repetition-environment-ended`, `repetition-later-effects-refused`, `repetition-unrelated-run-isolated`; production `repetition-environment-destroyed`, `repetition-later-effects-refused`, `unrelated-run-continues` |
| the grantor alone revokes | `revoke-other-approver-refused`, `revoke-removed-approver-refused`, `revoke-echo-mismatch-refused`; 9 revocation-identity cases across four identities (`cross-uid-runtime-cannot-revoke`, `cross-uid-other-cannot-revoke`, `cross-uid-authority-cannot-revoke`, ...); production `revoke-by-another-approver-refused`, `revoke-by-grantor-through-the-client` |
| revocation against consumption; no resurrection; spent uses stand | `revoke-consumption-wins`, `revoke-revocation-wins`, `revoke-many-spenders-contended`, `revoke-concurrent-revocations-one`, `revoke-grant-replay-refused`, `revoke-restart`, `revoke-committed-use-preserved`, `revoke-after-partial-spend` |
| audit provenance | `revoke-audit-provenance` (component and production), `hardening-audit-chain-intact` |

`approval-hardening-evidence`: 57 cases in 22 tests (component 54,
end-to-end fake broker 3). The production hardening ran in `sandbox
workload`: 11 cases across three identities. Three of them launch through a
real OCI environment. Eight are real production denials in which nothing
ran. Not all eleven executed a container.

## 5. M6.3.2 -- the orderly stop

CI #238, `authority boundary`: `orderly stop: 36 cases in 14 + 6 tests, each
once (component 21, in-process 6, real-process 9; stops complete 31,
incomplete 3, killed 1, poisoned 1)`. Each case below is named once, at the
level and with the stop the evidence contract (`scripts/dw.py`) requires.
Each outcome is the one its line reported.

| case | level | stop | hosted outcome |
|---|---|---|---|
| `unwritten-record-not-complete` | component | incomplete | `not-complete` |
| `event-after-audit-cutoff-refused` | component | complete | `late-1` |
| `queue-full-stop-completes` | component | complete | `68-of-68` |
| `blocked-producer-released` | component | complete | `4-of-4` |
| `poison-during-drain-fail-closed` | component | poisoned | `stopped-at-once` |
| `event-after-finish-not-complete` | component | incomplete | `unwritten-1` |
| `queued-event-written` | component | complete | `1-of-1` |
| `no-suppression-no-final-count` | component | complete | `0` |
| `held-worker-queued-event-written` | component | complete | `1-of-1` |
| `cutoff-refuses-approver-request` | component | complete | `none` |
| `cutoff-refuses-harness-work` | component | complete | `not-run` |
| `event-behind-authority-work-written` | component | complete | `1-of-1` |
| `job-in-hand-completes` | component | complete | `committed` |
| `multiple-queued-events` | component | complete | `77-of-77` |
| `rate-limit-holds-during-drain` | component | complete | `32-per-class` |
| `final-count-per-pending-class` | component | complete | `2` |
| `no-double-count` | component | complete | `each-once` |
| `cutoff-refuses-dispatch` | component | complete | `STOPPED` |
| `cutoff-refuses-holder` | component | complete | `none` |
| `parked-launch-dropped-unknown` | component | complete | `UNKNOWN-never-rerun` |
| `deadline-expired-reported-incomplete` | component | incomplete | `worker-unfinished` |
| `approver-refusals-written-at-stop` | in-process | complete | `40-of-40` |
| `approver-endpoint-quiescent` | in-process | complete | `not-listening` |
| `runtime-violations-each-accounted` | in-process | complete | `25-accounted` |
| `runtime-socket-removed` | in-process | complete | `removed` |
| `stop-with-non-reading-peer-bounded` | in-process | complete | `4ms` |
| `stop-with-partial-frame-bounded` | in-process | complete | `4ms` |
| `sigint-exit-0` | real-process | complete | `exit-0` |
| `sigkill-not-drained` | real-process | killed | `no-final-count` |
| `sigterm-exit-0` | real-process | complete | `exit-0` |
| `sigterm-queued-records-written` | real-process | complete | `64-written` |
| `sigterm-final-counts-both-endpoints` | real-process | complete | `2-final` |
| `sigterm-sockets-removed` | real-process | complete | `removed` |
| `sigterm-chain-verified` | real-process | complete | `verified` |
| `restart-after-orderly-stop` | real-process | complete | `served-and-stopped` |
| `sigterm-under-backpressure-bounded` | real-process | complete | `20ms` |

The negative outcomes are each a case that passed:

- three incomplete stops, each reported incomplete, never complete;
- one killed process (`SIGKILL`), which drains nothing;
- one poisoned store, which drains nothing and is never complete.

A complete healthy stop is not abrupt termination, and a poisoned stop is not
a drain. A parked launch is either settled before `Finish` or left `UNKNOWN`
at the next start. An event sent after the audit cut-off is outside the drain
guarantee.

The same job ran the four transport stress tests, with
`response-backpressure` contained. This includes the corrected backpressure
test, which asserts that another peer is served while a non-reading one still
holds its connection. PR #34's original timeout has no established root cause
([M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md)
§13-§14). At the baseline, no reproduction failed: 65 of 65 runs under CPU
restriction and 15 of 15 under emulated slow storage. So the test was made
causal rather than the cause fixed. Local runs of the corrected test, before
commit:

- 20 of 20 alone;
- 10 of 10 for the full stress binary on four CPUs;
- 6 of 6 with every disk sync delayed (emulated slow storage).

## 6. The hosted run and its provenance

[CI #238](https://github.com/Onwcan/DireWolf/actions/runs/46887149984), run
46887149984, at `c04121c85c4e9977a3abeb2a8b41339ef68f8856`, push. It ran in
two attempts with the same result: 33 jobs, of which 31 succeeded, the macOS
`make test` was cancelled, and the aggregate `CI` failed.

| job | attempt-1 id | listed in attempt 2 as | result |
|---|---|---|---|
| `authority boundary` | 143481187389 | 143514791306 (byte-identical log) | success: §3-§5; the `authority-security` eval 5 passed, 0 pending |
| `sandbox workload` | 143481187274 | 143514881859 | success: §3's 7 and §4's 11 production cases |
| `dependencies` | 143481187437 | 143514791554 | success: both workspaces "advisories ok, bans ok, licenses ok, sources ok"; pip-audit "No known vulnerabilities found" |
| `release build` | 143481187285 | 143514864150 | success: "approval registry separation: 7 release artifacts, no test-only seam" |
| `M5 gate` | 143496531518 | 143514795297 | success: inventory COMPLETE, 14 bundles of run 46887149984 attempt 1 at `c04121c85c4e`, 675 of 675 cases judged again; acceptance READY. It also lists two pending evals: not run, and not passes |
| `tests (make test) (macos-latest)` | 143481187453 | 143514788847 | **cancelled**, no step run |
| `CI` (the aggregate) | 143496702503 | 143524754064 | **failure**: not every required job succeeded |

**What the records establish about macOS.** GitHub's own annotation on both
attempts says the job "was not acquired by Runner of type hosted even after
multiple attempts". It adds a notice of capacity constraints on macOS arm64
runners. This agrees with the report of runner congestion. No test ran, so
there is no macOS result at `c04121c`, neither a pass nor a failure. The
evidence jobs in the attempt-2 listing are attempt 1's executions, carried
over, not re-runs. CodeQL's
[Push #52](https://github.com/Onwcan/DireWolf/actions/runs/46887148771) at
`c04121c`: 4 of 4 (Rust, JavaScript/TypeScript, Python, Actions). A clean
scan is not a security audit.

**Why the macOS run matters here.** M6.3.2's code is gated in three ways:
`cfg(unix)` for the server, `target_os = "linux"` for the signal thread and
the stop's route and process tests, and `cfg(test)` for the test helpers. On
macOS, `make test` builds the Unix-but-not-Linux side of those gates and
runs the worker's unit tests, among them the deadline's and the rate
limiter's. Windows, which passed in CI #238, builds neither. macOS last
passed at `01c373b` (CI #237, attempt 2), before M6.3.2.

## 7. Local validation and earlier mutation evidence

**This closeout (2026-12-02).** Run locally (WSL2 Linux, rustc 1.98.1) in
an isolated copy of `c04121c`:

- `fmt-check`, `lint`, `typecheck`, `schema-check`, `docs`, `arch` and
  `adr-history`: exit 0.
- `security`: exit 0. Both workspaces "advisories ok, bans ok, licenses
  ok, sources ok" (RUSTSEC-2026-0620 the reviewed exception); pip-audit
  clean.
- `make test`: cargo 1,899 passed, 0 failed, 132 ignored; pytest 2,290
  passed, 18 skipped.
- `make authority-shutdown-evidence`: the same 36 cases (component 21,
  in-process 6, real-process 9).

Against `c04121c`, 15 files differ: documentation, the ADR index and
manifest, and one record test. No production source, lockfile, CI file
or policy file differs. No mutation campaign was re-run, because no
production source changed and the record test's new assertions read
documents, not code.

Not run here:

- `eval-check`: nothing it judges changed, and CI runs it;
- the identity and real-OCI halves: hosted only, §3-§6.

**Earlier, as recorded and not re-run here.** M6.3.2's final tree, local
(its report, §21):

- cargo 1,899 passed, 0 failed, 132 ignored;
- pytest 2,289 passed, 18 skipped;
- shutdown evidence 36 cases.

Its mutation campaigns, each in a copy of its own, every source file restored
after:

| campaign | result | tree |
|---|---|---|
| M6.3.2 | 28 of 28 | the final tree |
| M6.3 | 37 of 37 | the final tree |
| M6.3.1 | 29 of 29 | the tree before M6.3.2's last two test-only `cfg(test)` attributes |
| F-18 | 13 of 13 | the tree before M6.3.2's last two test-only `cfg(test)` attributes |

That is 107 mutants killed across four campaigns, each counted once.

M6.2's 54 were last run during M6.3.1. They were not re-run for M6.3.2: none
of their mutants is in a file M6.3.2 changed.

## 8. ADR-0083 -- accepted

Accepted 2026-12-02 on the owner's authorization, OD-1 to OD-6 as written, at
`c04121c`:

| OD | decision | accepted |
|---|---|---|
| OD-1 | `SIGTERM` and `SIGINT` blocked before the first server thread, taken by one `sigwait` thread, no handler; `nix`'s `signal` feature (with the `process` it needs) in `server/signals.rs` alone, TX043, TX075, TX076; `forbid(unsafe_code)` kept; no remote stop | yes |
| OD-2 | no new authority work after the request; the job in hand ends as it would have; parked work may settle; both accept loops end before the audit gate closes; every admitted event queued and accounted for; a later event outside the drain guarantee | yes |
| OD-3 | the rate limit unchanged (32 per class per 60 s) while draining; one `transport.audit_suppressed`, `window: final`, per class that withheld records; never zero, never twice | yes |
| OD-4 | thirty seconds, counted from the request; a stop not done in time is incomplete | yes, with ADR-0083 §12's limits |
| OD-5 | exit 0 complete, 5 incomplete, 4 poisoned even during a stop; 1, 2, 3 unchanged; `SIGKILL` unchanged | yes |
| OD-6 | hosted evidence before acceptance | yes, CI #238's 36 named cases (§5) |

**The review behind it.** The committed code was read against ADR-0083
§1-§11:

- the cut-off is checked as the worker takes each job
  (`server/worker.rs`, `Worker::run`);
- a sender counts itself into the audit gate before it reads `closed`, both
  sides sequentially consistent (`AuditGate::enter`, `close`);
- `Finish` is queued only once the gate has closed and emptied (`settle`);
- the final counts are handed out once (`RateLimiter::finish`);
- `StopReport::complete` requires every step and nothing unwritten;
- `main.rs` maps the outcomes to 0, 5 and 4.

No material discrepancy was found. **One limit is stated, not changed.** The
thirty seconds bound the stop's own waits and its verdict. How soon the stop's
steps can begin depends on the job in hand. An accept loop, or a wake-up
connection to one, can be held behind that job, and that delay is bounded by
the job's own deadlines (ADR-0083 §12). The stop is still reported incomplete
if it runs past the deadline. No hard real-time bound on the process's exit
is claimed, under any external blocking.

## 9. ADR integrity and amendments

- **Count:** 84 records (0000-0083): 68 accepted, 12 Proposed (0051,
  0060-0061, 0065-0066, 0068-0074), 4 superseded.
- **Digests:** `docs/adr/accepted.sha256` gains one line, ADR-0083's. Its 71
  earlier lines, ADR-0081's and ADR-0082's among them, are byte for byte
  unchanged; 72 in all.
- **Bodies:** no earlier accepted body changes.
- **Amendments, in the index:**
  - ADR-0041 §11 (the final count, `window: final`), §12 (`SIGTERM` and
    `SIGINT`, exit codes 0 and 5) and its "no graceful shutdown" limitation,
    amended by ADR-0083;
  - ADR-0049, which gives the authority's `nix` its `signal` feature, in
    `server/signals.rs` alone, by ADR-0083.
- **Unchanged:** ADR-0052 §8's parked launches and ADR-0064's ending gate.
- **ADR-0081 and ADR-0082:** accepted 2026-12-01, as recorded by `c04121c`.
  They are not reopened here.

## 10. CI status, exactly

Every executed technical job passed: 31 of 31. The macOS `make test` did not
run. The run's aggregate is a failure. This closeout's own commit runs CI
again. Its production code is `c04121c`'s, so a green run there, macOS
included, meets §14's first condition.

## 11. Independent review

CONTRIBUTING.md's rule for security-sensitive changes says a change to
`crates/dwkd-authority/` "requires a reviewer other than the author". The
review status of M6.3.2's change:

- `c04121c` was pushed to `main` by the repository owner, with no pull
  request and no review recorded.
- The only review so far is M6.3.2's context-separated model review: six
  findings, four fixed, two documented
  ([M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md)
  §18). That is not a human review by someone other than the author.

The owner's acceptance of ADR-0083 is an architectural decision, not this
review. **Independent review: pending.** Its package is §16.

## 12. Limitations kept

- A1 is an authenticated, dedicated principal, not a proven human presence.
  A2 is unavailable, and ADR-0078's A2 floor stands: host execution,
  `secret.use`, `fs.delete` and a standing grant's creation are denied.
- The positive approval scope is a sandboxed `process.exec` under an eligible
  `exact_action` rule with no injected credential.
- Revocation is the grantor's alone.
- The request rate is per run, not global.
- An expired approval has no suspension or resumption of its run.
- No exactly-once external execution is claimed.
- During a stop:
  - a queued, not-admitted authority request is refused;
  - work admitted before the cut-off settles under its existing contract;
  - unsettled parked work is `UNKNOWN` at the next start;
  - an event after the audit cut-off is outside the drain guarantee.
- `SIGKILL` and power loss drain nothing held in memory. A poisoned store
  drains nothing.
- The thirty seconds bound the stop's steps, not the process's exit, under any
  external blocking (§8).
- Connection threads may outlive an in-process stop's report by their idle
  deadline.
- PR #34's original timeout has no established root cause. A non-reading
  peer's durable heartbeats can slow every peer, in order, on slow storage
  until its write deadline ends it. No global latency or fairness bound is
  claimed.
- RUSTSEC-2026-0620's permanent remediation is upstream (§13).

## 13. RUSTSEC-2026-0620

The reviewed exception stands, unchanged:

- both `deny.toml` and `fuzz/deny.toml` carry the entry with its reason;
- `unused-ignored-advisory = "deny"` is set in both;
- `tests/architecture/test_quality_gates.py` lists the reviewed ids;
- CONTRIBUTING.md has its "Advisory exceptions" record.

The affected `curve25519-dalek` 4.1.3 is still in the graph: no release of
`age` accepts the fixed one. This is a reviewed exception, not a fix. Its
removal is tracked in
[issue #37](https://github.com/Onwcan/DireWolf/issues/37) (open).

## 14. The closeout gate

| condition | state |
|---|---|
| M6.3, M6.3.1, M6.3.2 implemented | done |
| their focused hosted evidence, every case named | done (§3-§5) |
| ADR-0081, ADR-0082, ADR-0083 accepted, digests recorded | done (ADR-0083 by this closeout) |
| the records brought to the closed state together | this closeout, once committed |
| a hosted run with every job passed, macOS `make test` included | **pending**: CI #238's macOS job never ran |
| an independent review of M6.3.2's authority change, recorded | **pending** |
| this closeout's own CI | pending the owner's commit and push |

The package is complete. The closure is pending the two conditions marked.
No implementation work remains for M6.3.

## 15. M6.4's entry

**M6.4 -- standing grants** is next. It starts once §14's pending conditions
hold. Its entry:

- M6.3 formally closed;
- M6.4's own ADR (a grant across a policy change), not yet written;
- ADR-0078 kept: creating a standing grant needs A2. A2 is not available in
  M6, so a grant's creation stays refused. M6.4 adds no A1 shortcut to it.

M6.4 may build the grant's record, lifecycle, matching, policy and refusals,
as the plan's §5 sets out. Its own decisions are its ADR's, not this
closeout's. Nothing of M6.4 is started.

## 16. Independent review package

For a reviewer other than the author.

**Revision.** `c04121c85c4e9977a3abeb2a8b41339ef68f8856` (parent `01c373b`).
The change to review is `git diff cc917f6 c04121c`, less
`.github/actions/setup/uv-requirements.txt` (PR #36).

**Production files.**

| file | what changed |
|---|---|
| `crates/dwkd-authority/src/server/worker.rs` | `Shutdown` (the request time, `deadline`); `AuditGate`; the cut-off in `Worker::run`; `Job::Finish` and `Worker::finish`; the bounded `WorkerThread::wait` |
| `crates/dwkd-authority/src/server/mod.rs` | `settle`, `joined`, `StopReport`, `STOP_DEADLINE`; `run`'s order (the mask, the signal thread, the DWKP socket closed as its loop returns); `log` that cannot panic; `Served::halt` |
| `crates/dwkd-authority/src/server/signals.rs` (new) | `block`, `on_stop`: the mask and the one `sigwait` thread |
| `crates/dwkd-authority/src/state/transport.rs` | `RateLimiter::finish`; the final count's `window: final` |
| `crates/dwkd-authority/src/main.rs` | exit codes 0 and 5 |
| `crates/dwkd-authority/Cargo.toml` | `nix` gains `signal` (no new crate; `Cargo.lock` unchanged) |

The rules are `architecture.toml`'s TX043, TX054, TX070, TX075 and TX076.
The tests are `server/stop_tests.rs`, `state/workload_route_tests.rs`,
`tests/transport_shutdown.rs` and `tests/transport_stress.rs`. The evidence
and mutations are in `scripts/dw.py`, and the CI wiring in
`.github/workflows/ci.yml`.

**Contracts.**

- ADR-0083, the decision under review;
- ADR-0041 §9-§12;
- ADR-0049;
- ADR-0052 §8;
- ADR-0064;
- ADR-0067 and ADR-0081, the approver endpoint.

**The order to check.**

1. Request the stop.
2. Wake and join each accept loop; each closes its socket as it ends.
3. Close the audit gate: a sender is counted before it looks, and the stop
   waits for the count.
4. Queue `Finish` behind every admitted event.
5. Wait for the worker, bounded.
6. Settle the report.

**Signal boundaries.**

- Both signals are blocked before the first server thread.
- One `sigwait` thread asks for the stop, logs, wakes the loops, and does
  nothing else.
- There is no handler, and no `unsafe` code.
- TX076 keeps that file from the store, the audit, the worker, any lock, and
  any of `nix` beyond the signal mask.

**Bounds.**

- 30 s from the request;
- at most 64 queued jobs, each transport event at most two records;
- one final count per class;
- the queue, the connection limits and the rate limit unchanged.

**Limitations:** §12. **Evidence:** §5 and
[M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md).

**Questions for the reviewer.**

1. Is a job taken after the request ever begun? Check that every job but
   `Audit` is refused once `stopping()`. Check that a parked launch's
   collection starts no new effect.
2. The gate's ordering: can an event be admitted after `close` returned, or a
   sender's count be lost or doubled if its send fails or the worker has
   gone?
3. Can a wake-up `connect` in `settle` or the signal thread block for longer
   than the job in hand? Consider a full backlog, a loop that has just ended,
   and a listener closing.
4. Does any thread start before `signals::block()`, so that it could take a
   `SIGTERM` with its default action? DireWolf's own `start` spawns none;
   check the dependencies.
5. Can a worker that is past the deadline, held in a store write, leave the
   store worse than any crash would?
6. Does every reader of the audit log accept `window: final` on
   `transport.audit_suppressed`?
7. The `cfg` gates for macOS: CI has not run them (§6).

**Provenance.** The change was written in an AI-assisted session and
committed by the repository's owner. Its only review so far is the model
review above.

## Final status

```
BASELINE REVISION: c04121c85c4e9977a3abeb2a8b41339ef68f8856
BASELINE BRANCH: main

CI #238 EXECUTED TECHNICAL JOBS: PASS (31 of 31)
CI #238 MACOS MAKE TEST: NOT RUN (cancelled; never acquired by a hosted runner, both attempts)
CI #238 AGGREGATE CONCLUSION: FAILURE (the macOS job alone)
CODEQL PUSH #52: PASS (4 of 4)

M6.3 PRODUCTION APPROVAL: HOSTED VERIFIED
M6.3.1 APPROVAL FATIGUE DEFENSE: HOSTED VERIFIED
M6.3.1 REVOCATION INTEGRATION: HOSTED VERIFIED
M6.3.2 SHUTDOWN EVIDENCE: HOSTED VERIFIED

ORDERLY STOP EVIDENCE: 36/36
COMPONENT SHUTDOWN EVIDENCE: 21/21
IN-PROCESS SHUTDOWN EVIDENCE: 6/6
REAL-PROCESS SHUTDOWN EVIDENCE: 9/9
TRANSPORT STRESS: 4 of 4 hosted (response-backpressure contained)
BACKPRESSURE ORIGINAL ROOT CAUSE: NOT ESTABLISHED
APPROVAL HARDENING EVIDENCE: 57 cases in 22 tests (component 54, end-to-end fake broker 3)
REGISTRY CRASH EVIDENCE: 56 real-process cases
PRODUCTION OCI EVIDENCE: 7 approval cases (real OCI); 11 hardening cases (3 real OCI, 8 real production, nothing run)

ADR-0081: ACCEPTED
ADR-0082: ACCEPTED

ADR-0083: ACCEPTED
ADR-0083 OD-1: ACCEPTED
ADR-0083 OD-2: ACCEPTED
ADR-0083 OD-3: ACCEPTED
ADR-0083 OD-4: ACCEPTED
ADR-0083 OD-5: ACCEPTED
ADR-0083 OD-6: ACCEPTED

ADR TOTAL: 84
ADR ACCEPTED: 68
ADR PROPOSED: 12
ADR SUPERSEDED: 4
ACCEPTED DIGEST ENTRIES: 72
NEW ACCEPTED DIGESTS: 1 (0083)
PREVIOUS ACCEPTED DIGESTS: PRESERVED (71)
ADR HISTORY AND LINKS: PASS

PRODUCTION IMPLEMENTATION: UNCHANGED (c04121c's)
STORE SCHEMA: 16
DEPENDENCY BASELINE: PRESERVED
PROTOCOL BOUNDARIES: PRESERVED
ARCHITECTURE BOUNDARIES: PASS
A2 FAIL-CLOSED ENFORCEMENT: PRESERVED

RUSTSEC-2026-0620: REVIEWED EXCEPTION PRESERVED
PERMANENT REMEDIATION: TRACKED IN ISSUE #37

INDEPENDENT HUMAN REVIEW: PENDING
REVIEW PACKAGE: READY
FULL LOCAL VALIDATION: PASS (every gate above; eval-check and the hosted-only halves not run here)
M6.3 ENGINEERING IMPLEMENTATION: COMPLETE
M6.3 FOCUSED HOSTED SECURITY EVIDENCE: VERIFIED
M6.3 FORMAL CLOSEOUT PACKAGE: COMPLETE
M6.3 FORMAL CLOSEOUT: PENDING
REMAINING CLOSEOUT CONDITIONS: a hosted run with every job passed, macOS make test included; the independent review of M6.3.2's authority change, recorded
CLOSEOUT COMMIT HOSTED CI: PENDING

NEXT ENGINEERING TASK: M6.4 STANDING GRANTS
READY FOR M6.4: PENDING FORMAL GATES
M6.4 IMPLEMENTATION STARTED: NO

RUNTIME SELF-APPROVAL ENABLED: NO
UNAUTHORIZED REVOCATION ENABLED: NO
A2 PRESENCE FACTOR ENABLED: NO
STANDING GRANTS ENABLED: NO
HOST-LOCAL EXECUTION ENABLED: NO
```

## Follow-up, 2026-12-03: CI #239

This closeout was committed as `229b33a`. Its CI #239,
[run 47094414833](https://github.com/Onwcan/DireWolf/actions/runs/47094414833)
at `229b33a`, attempt 1:

- **The macOS `make test` ran and passed** (job 144211456826): cargo 1,123
  passed, 0 failed, 8 ignored; pytest 2,242 passed, 66 skipped. It is the
  first macOS run of M6.3.2's code, since `229b33a`'s production code is
  `c04121c`'s. §6's gap is closed.
- **30 of 33 jobs passed.** `sandbox registry evidence` (job 144211456934)
  failed before any case ran. Its download of the pinned Node.js archive from
  nodejs.org failed on a TLS handshake that timed out (`<urlopen error
  _ssl.c:1063: The handshake operation timed out>`), and the harness made one
  attempt. The M5 gate, which judges that job's bundle, was skipped, and the
  aggregate failed. No DireWolf code failed: the probe and relay built, and
  the runtime answered.
- **The correction is in the harness** (`scripts/dw.py`, `_fetch_verified`).
  A failure of the network is tried again: at most three attempts, 5 s and
  15 s apart, each attempt from nothing and checked whole against its pin.
  The following still fail at once:
  - a refusal: the scheme, a host, a redirect, the size, the digest;
  - a certificate that does not verify;
  - any HTTP status but 408, 429 and 5xx;
  - a local error.
- **Its evidence, local.** A real TLS handshake that times out, reproduced
  against 127.0.0.1, raises what CI #239's did, and is tried again. The 21
  new tests fail against the previous `dw.py`. No production code changes.

The closure now waits for:

1. a hosted run in which every job passes -- this correction's own CI run;
2. the independent review of M6.3.2's authority change (§11, §16),
   recorded.

```
CI #239 MACOS MAKE TEST: PASS (229b33a; production code c04121c's)
CI #239 SANDBOX REGISTRY EVIDENCE: FAILURE (one TLS handshake to nodejs.org timed out; one attempt made)
CI #239 AGGREGATE CONCLUSION: FAILURE (that job, and the M5 gate skipped behind it)
REGISTRY ARCHIVE DOWNLOAD: CORRECTED (bounded retry of network failures; refusals never retried)
INDEPENDENT HUMAN REVIEW: PENDING
M6.3 FORMAL CLOSEOUT: PENDING (a hosted run with every job passed; the independent review)
M6.4 IMPLEMENTATION STARTED: NO
```

## Follow-up, 2026-12-04: CI #240

The registry correction was committed as `c0c6cf5`. Its CI #240,
[run 47327350042](https://github.com/Onwcan/DireWolf/actions/runs/47327350042)
at `c0c6cf5`, attempt 1:

- **31 of 33 jobs passed.** `sandbox registry evidence` passed: every pinned
  download succeeded at its first attempt. The M5 gate passed too, and so
  did every evidence job.
- **The macOS `make test` failed** (job 145021811387). Two of the approver
  client's 54 unit tests failed at the same line (`tests.rs:205`), where the
  test endpoint binds its socket: "File exists". The two tests were
  `a_decided_request_is_shown_and_not_offered` and
  `an_ended_or_ungranted_approval_is_not_offered_for_revocation`.
  `make test` stops at the first failing binary, so no other macOS test ran.
  CI #239's macOS run, on the same production code, passed.
- **The cause is in the test.** The test endpoint named its directory by
  process id and wall-clock time. macOS's clock counts microseconds, so
  tests started together on the runner's threads read the same time and
  shared one directory, and the second bind found the first's socket. The
  client was not at fault.
- **Reproduced, local.** The tests ran with the Linux clock rounded to whole
  microseconds (an `LD_PRELOAD` shim), 40 runs each:
  - the committed tests failed 25 of 40 runs on 3 threads and 19 of 40 on
    24, every failure on an existing path;
  - the corrected tests failed none, on either thread count, nor on the
    nanosecond clock.
- **The correction, test only** (`crates/direwolf-cli/src/approve/tests.rs`):
  - a count no other endpoint of the process shares is added to the name;
  - the directory is made with `create_dir`, never adopted;
  - a new test shows that two endpoints made at the same instant never
    share one.
- **Not changed:** four other test helpers name a directory the same way
  (`dwkd-authority`'s approver tests and `secret_evidence.rs`, and
  `dwkd-broker`'s listener tests and `permission_model.rs`). All four are
  compiled for Linux only, whose clock counts nanoseconds.

The closure waits for:

1. this correction's CI run, with every job passed;
2. the independent review of M6.3.2's authority change (§11, §16),
   recorded.

```
CI #240 SANDBOX REGISTRY EVIDENCE: PASS
CI #240 MACOS MAKE TEST: FAILURE (two approver-client tests shared a directory on macOS's microsecond clock)
CI #240 AGGREGATE CONCLUSION: FAILURE (that job alone)
TEST ENDPOINT DIRECTORY NAMES: CORRECTED (a per-process count; create_dir)
INDEPENDENT HUMAN REVIEW: PENDING
M6.3 FORMAL CLOSEOUT: PENDING (a hosted run with every job passed; the independent review)
M6.4 IMPLEMENTATION STARTED: NO
```

## Follow-up, 2026-12-05: CI #241

The test correction was committed as `c54351b`. Its CI #241,
[run 47513226418](https://github.com/Onwcan/DireWolf/actions/runs/47513226418)
at `c54351b`, attempt 1, passed 30 of 33 jobs. Two failed, both because of
that correction:

- **macOS `make test`** (job 145652986254). 12 of the approver client's 13
  endpoint tests failed where the test endpoint binds its socket: "path must
  be shorter than SUN_LEN". A socket's path must fit `sun_path`, 104 bytes on
  macOS, and macOS's temporary directory alone is 49 bytes. Adding a count
  to the pid and the whole time in decimal made the name too long. The name
  before it had fitted by about a byte. The correction's local runs were on
  Linux, whose temporary directory is short.
- **`authority boundary`** (job 145652986330).
  `approver-operations-evidence` requires the trusted client's suite
  (`approve::`) to run exactly 20 tests. The correction's new test made it
  21, every one passing, and the count refused the suite. The job's later
  steps did not run:
  - approval hardening;
  - the orderly stop;
  - the write probe;
  - the registry and its crash evidence;
  - the `authority-security` eval.

**The corrections:**

- The test endpoint's name is short: `dwa-{pid}-{count}-{time}`, where the
  time is its low 32 bits in hex. That is at most 48 bytes with the socket's
  file name, so 97 under macOS's temporary directory. The helper's test now
  also shows that the longest name there can be fits macOS's `sun_path`.
- The suite's count is 21, with the helper's test named among its reasons.

**Reproduced locally**, on Linux, with a temporary directory as long as
macOS's relative to `sun_path`: 53 bytes, since Linux's `sun_path` is 108.

- The committed tests failed 5 of 5 runs, each on "SUN_LEN".
- The corrected tests failed 0 of 5. With the clock in whole microseconds as
  well, they failed 0 of 40 on 3 threads and 0 of 40 on 24.
- The client suite runs 21 tests.

The closure waits for:

1. this correction's CI run, with every job passed;
2. the independent review of M6.3.2's authority change (§11, §16),
   recorded.

```
CI #241 MACOS MAKE TEST: FAILURE (the test endpoint's socket path past macOS's sun_path)
CI #241 AUTHORITY BOUNDARY: FAILURE (the client suite's pinned count, 20, against 21 passing; later steps skipped)
CI #241 AGGREGATE CONCLUSION: FAILURE
TEST ENDPOINT NAMES: CORRECTED (unique per process, and short enough for macOS)
TRUSTED CLIENT SUITE COUNT: 21
INDEPENDENT HUMAN REVIEW: PENDING
M6.3 FORMAL CLOSEOUT: PENDING (a hosted run with every job passed; the independent review)
M6.4 IMPLEMENTATION STARTED: NO
```
