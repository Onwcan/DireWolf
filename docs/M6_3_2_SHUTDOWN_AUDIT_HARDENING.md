# M6.3.2 -- the authority's orderly stop, transport audit drained, and M6.3's closeout prepared

**Status:** built and reviewed locally 2026-12-01 (WSL2, Linux); not
committed; hosted evidence pending. The record is
[ADR-0083](adr/0083-the-authoritys-orderly-stop.md) (Proposed). The same
change records the owner's acceptance of
[ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md)
and [ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md)
on their own, already hosted evidence (§20).

A stop the operator asks for -- `SIGTERM` or `SIGINT` to `serve`, or the
evidence harness's `Served::stop` -- now begins no authority work after it is
asked, and loses no transport record the server had already queued: each is
written or counted under the same rate limit, and each window's remaining
count is written once, marked `window: final`. It is bounded at 30 seconds or
reported incomplete, and a poisoned store still stops at once and drains
nothing.

## 1. Baseline

| | |
|---|---|
| checkout | `C:\Users\Kullanici\Desktop\DireWolf\DireWolf`, `main`, HEAD `cc917f6cb61da23e5840188a44843a8e9b32afeb` (`fix(deps): record RUSTSEC-2026-0620 as a reviewed advisory exception`); clean: nothing modified, staged or untracked; no stash; one worktree |
| remote `main` | `01c373b03e0d0dbcdad68965286fe5c6c11edda5` = `cc917f6` + the merge of PR #36 (`bea3ead`, uv 0.13.9 -> 0.13.10), which changes `.github/actions/setup/uv-requirements.txt` alone. Not fetched (no fetch is made here): this change is built on `cc917f6`, touches no file PR #36 does, and applies to `01c373b` unchanged |
| CI #237 | [run 46668349455](https://github.com/Onwcan/DireWolf/actions/runs/46668349455) at `01c373b`, attempt 2: 33 of 33. Attempt 1: the macOS `make test` job cancelled and the aggregate failed; attempt 2 re-ran those. Its evidence jobs are attempt 1's, carried into attempt 2's listing unchanged: `authority boundary` (job 142716368139), `sandbox workload` (142716368810), `M5 gate` (142733380322) |
| Push #51 | [run 46668349059](https://github.com/Onwcan/DireWolf/actions/runs/46668349059), CodeQL, attempt 1, 4 of 4 |
| `authority boundary` | approver identities 11 cases, four identities; revocation identities 9 cases, four identities; approver operations 22 registry cases (component 15, end-to-end-fake-broker 7); approval hardening 57 cases in 22 tests (component 54, end-to-end-fake-broker 3); registry 34 cases; real-process crash 56 cases |
| `sandbox workload` | M6.3's production approval, 7 cases, real OCI, two identities; M6.3.1's production hardening, 11 cases -- 3 real OCI, 8 real production where nothing ran -- three identities |
| `dependencies` | both workspaces "advisories ok, bans ok, licenses ok, sources ok"; RUSTSEC-2026-0620 a reviewed exception |
| `M5 gate` | inventory COMPLETE, 14 bundles of run 46668349455 attempt 1; 675 of 675 cases judged; acceptance READY |
| ADRs | 83 records: 65 accepted, 14 Proposed, 4 superseded; `accepted.sha256` 69 entries |

The M6.3.1 report's local evidence (§25 there) stands: cargo 1,868 passed,
132 ignored; pytest 2,272 passed, 18 skipped; mutations 29/29, 37/37, 13/13,
54/54 (133 meaningful, 4 named equivalents) -- local, not hosted.

## 2. The limitation M6.3.1 recorded

M6.3.1 §23: a connection queues its transport refusal on the worker before it
answers; the test harness that stopped the worker right after reading an
answer could lose the record. The harness was corrected by hand (one job
behind everything sent, then the stop); the report recorded that the server's
own stop, `Served::halt`, kept the same order, and left it unchanged.

## 3. The stop paths, as they were

- **`serve` (production)** had no stop but a poisoned store (ADR-0041 §12:
  "No graceful `SIGTERM` is claimed"). `SIGTERM` had its default action: the
  process ended where it stood, its socket left behind, whatever the worker's
  queue and the rate limiter held lost.
- **`Served::halt` (the evidence harness)**: set the stop flag, connect to wake
  the accept loop, queue one `operate` job, join the accept loop and the
  worker. The worker checked the flag at the end of each iteration and
  returned -- with the rest of its queue still queued. A job queued after the
  flag was set did not guarantee the worker would reach it.
- **`server::testing::Endpoint` (route tests)**: M6.3.1's hand-settled order.
- **The worker**: one thread, a bounded queue of 64; a poisoned store set the
  same flag with a reason, and the worker returned the same way.

## 4. The loss, reproduced

At the baseline, in a throwaway copy (never delivered):

- **Deterministic, in the crate:** the worker held in a job by a barrier; a
  transport event queued behind it; the baseline's stop order run (flag, a job
  behind everything, join); the barrier released. The event was lost in **5
  rounds of 5** -- the worker finished the job in hand, saw the flag and
  returned.
- **The released binary:** `serve`, forty protocol violations (each queued
  before its connection closed), then `SIGTERM`: the process ended **by signal
  15**, its socket left behind, **32 of 40** violations written and **no
  count** of the 8 the rate limit had withheld.

With this change the first scenario writes the event (the component case
`held-worker-queued-event-written`), and the second exits 0 with 32 records,
a final count of 8 and both sockets removed (`sigterm-*`, §16).

## 5. The lifecycle and its order

`settle` (`server/mod.rs`) is the one stop, for `serve`, `Served` and the test
endpoint and worker:

1. **ask for the stop** -- the authority cut-off (§6);
2. **wake each accept loop and join it** -- no connection is accepted after;
3. **close the audit gate** -- the audit cut-off (§7);
4. **queue `Finish`** -- behind every admitted transport event;
5. **wait for the worker's report** -- its authority dropped, the store closed;
6. **remove the sockets** (`serve`; in the harness the accept thread does).

States: serving -> stopping (1) -> draining (3-5) -> stopped. A poisoned store
is not one of them (§10). No step waits on a lock a waiting thread holds; every
wait is bounded by one deadline (§15).

## 6. The authority cut-off

Once the flag is set, every job the worker takes that is not a transport event
is refused unbegun: no holder minted (`Connect`), a request answered `Stopped`
(`Dispatch`), an approver request answered `None` (`Approver`), the harness's
work not run (`Operate`). The job in hand is not interrupted and ends as it
would have -- committed or not, answered or not, a sandboxed launch parked as
before.

The boundaries are distinct: a **connection accepted** is the accept loop's
and ends with it; a **frame decoded** decides nothing; a **job queued** has done
nothing; an **operation admitted** is a job the worker took before the flag;
only an admitted one can **commit** or **start an effect**. A queued, not
admitted request is closed unanswered -- DWKP's existing outcome for a lost
answer, which an idempotent retry resolves; an approver reads a decision back
with `approver.show`.

Evidence (`component`): `cutoff-refuses-dispatch`, `cutoff-refuses-approver-request`,
`cutoff-refuses-holder`, `cutoff-refuses-harness-work`, `job-in-hand-completes`.

## 7. The audit cut-off

`WorkerHandle::audit` passes an `AuditGate`: a sender counts itself in
(`in_flight`, SeqCst) and then reads `closed`; the stop stores `closed` and then
waits for `in_flight` to reach zero. Either the sender saw the gate closed and
queued nothing -- counted as `late` -- or it is counted until its event is
queued. When the gate has closed, every event it admitted is in the queue and
none follows. The stop closes it only after both accept loops have ended, so
each loop's last refusal is inside the cut-off. Connection threads are not
waited for: an event they send later is refused and counted, never recorded.

Evidence: `event-after-audit-cutoff-refused` (the worker held, the gate
observed closed, an event sent: refused, `late_events` 1, never written);
`blocked-producer-released` and `queue-full-stop-completes` (the queue full
behind a held worker, four senders blocked inside the gate; the gate closes,
waits for them, the worker drains: 68 of 68 accounted, none late); the record
test `test_a_sender_is_counted_before_it_looks` pins the order.

## 8. The drain guarantee

**The event set:** every `TransportEvent` sent through the worker handle and
admitted by the audit gate before it closed -- `transport.peer_refused`,
`transport.connection_refused`, `transport.protocol_violation`,
`approver.peer_refused`, `approver.peer_authenticated`,
`approver.request_refused`. **The guarantee, on a complete stop:** each is
either written -- the first 32 of its class in its window -- or counted in
exactly one `transport.audit_suppressed` record, under the same rate limiter
as while serving; none written twice, none re-recorded because the stop
began; nothing raw beyond the fixed field sets. Records go through the
authority's one audit writer and outbox (`record_transport_event`), `fsync`ed
as every record is. **Distinguished:** an event *generated* (a connection or
an accept loop decided to record it), *accepted by the queue* (the gate
admitted it), *suppressed* (counted), *durable* (written), *refused after the
cut-off* (late, counted in the stop's report and stderr line, never recorded).
An event that could not be written is never relabelled as suppressed: it makes
the stop incomplete (`unwritten`).

Evidence: `queued-event-written`, `multiple-queued-events` (77 events of three
classes: 32 + 32 + 3 written, counts 8 and 2), `rate-limit-holds-during-drain`,
`no-double-count`, `event-behind-authority-work-written`,
`runtime-violations-each-accounted` (sixty concurrent peers, the stop begun
among them: every answered violation written, counted or late -- exactly one).

## 9. Suppression accounting

`RateLimiter::finish` hands out, once, each class's withheld count for its
current window: none for a class that withheld nothing (never a zero record);
cleared as it is handed out; the window's allowance left spent, so no record is
admitted by it. The worker asks `due` first, so a window that ended before the
stop is counted as an ordinary window's count, never again as final. The final
record is `transport.audit_suppressed` with `class`, `count` and
`window: final`; an ordinary one keeps `class` and `count` only.

Evidence (unit): no suppression; one; many; several classes; a window ending
just before the stop; a final partial window; a count already written; a
repeated `finish`; the allowance unchanged after it. (`component`):
`no-suppression-no-final-count`, `final-count-per-pending-class`; the record
`m6_3_2_a_final_count_is_the_suppression_record_marked_final`.

## 10. A poisoned store

The worker checks after every job and after its collections: poisoned, it
returns at once -- nothing more recorded, decided or drained -- before or
during a stop. A record that fails while draining poisons the store as it
always would; the stop is not complete and `serve` exits 4. Nothing in the
transport layer repairs, rewrites or invents a record. Evidence:
`poison-during-drain-fail-closed` (the store poisoned by a crash hook at the
first drained record: the worker stops at once, the second never attempted, no
record written; the next start opens the store as it was and the chain
verifies). Restart recovery is the existing contract.

## 11. Parked workloads

Unchanged (ADR-0052 §8). A launch parked at the stop is collected while the
worker runs and dropped when it returns; never waited for, never started
again, no approval use refunded or rewritten. Evidence:
`parked-launch-dropped-unknown` (a fake broker's workload still running; the
stop returns in well under its bound, `abandoned_launches` 1, the connection
reads "stopped"; after a restart the workload is `UNKNOWN`, its environment
`DESTROYED:WORKLOAD_INTERRUPTED`, `workload.start` asked once). The existing
crash, revocation and repetition evidence (M6.2.1's 56 cases, M6.3.1's
restart cases) covers a committed use, a revoked approval's history, a
`REPETITION` run and a restart, and is unchanged and green (§21).

## 12. Both endpoints

The DWKP and approver accept loops are woken and joined by the same stop; the
approver endpoint keeps every boundary it had -- the kernel's judgement before
a byte, one request per connection, its bounds and deadlines, the closed
vocabulary. An approver request the worker takes after the stop is answered
`None`: nothing decided, the connection closed, `approver.show` reads back
anything recorded before. Decisions, denials, the repetition fault and
revocations are written in the registry's own transaction before their answer
and never depend on the drain. Evidence: `approver-refusals-written-at-stop`
(40 refusals: 32 written, a final count of 8), `approver-endpoint-quiescent`,
`sigterm-final-counts-both-endpoints`, `sigterm-sockets-removed`.

## 13. PR #34's transport failure

[PR #34](https://github.com/Onwcan/DireWolf/pull/34) (a Python build-tool
requirement, `uv-build`; closed, not merged) ran CI #234
([run 46651547171](https://github.com/Onwcan/DireWolf/actions/runs/46651547171),
at `9454026`, its only attempt). `authority boundary`
([job 142656795219](https://github.com/Onwcan/DireWolf/actions/runs/46651547171/job/142656795219))
failed in `transport_stress`: `linux::a_peer_that_never_reads_loses_its_connection_and_blocks_no_one`
panicked at `transport_support/mod.rs:345:22`, "expected a message, got
TimedOut" -- one answer awaited for `PROMPT` (10 s) did not come; 3 passed, 1
failed. The panic came 12.05 s into the binary, which took **16.10 s**; in
the green CI #237 the same binary took **6.18 s**, its storm test **16.1 s**
there against **1.9 s**. The runner was slow across the binary, and only the
flooded server's exchange crossed its bound. No newer attempt exists.

## 14. Reproduction and findings

All at the baseline, in throwaway copies:

| what | runs | result |
|---|---|---|
| the backpressure test alone, 24 CPUs | 10 | 10 passed |
| the stress binary on 4 CPUs (`taskset -c 0-3`) | 15 | 15 passed |
| on 2 CPUs | 15 | 15 passed |
| on 1 CPU, the binary | 15 | 15 passed |
| on 1 CPU, the test alone | 10 | 10 passed |
| every `fsync`/`fdatasync` delayed 0, 2, 10, 30, 100 ms (an `LD_PRELOAD` shim forwarded to the server), worker traced | 15 | 15 passed |

The trace shows the mechanism: the worker is first-in-first-out, and the
independent peer waits behind **one** queued heartbeat per call -- at 30 ms a
sync, its connect waited 22.9 ms, its lease 121 ms (one heartbeat and its own
three syncs), and the flood's next heartbeat waited behind it. Its exchange
cost grows about four syncs' worth whatever their latency (9 ms at 0, 17 ms
at 2 ms, 58 ms at 10 ms, 155 ms at 30 ms, 415 ms at 100 ms), while the flood
lasts about 170 durable commits plus the 5-second write deadline. CPU
scarcity, a starving queue and slow storage up to 100 ms a sync do not
reproduce the failure. **The hosted run's cause is not established**: the
evidence points at the runner's degraded storage (each heartbeat of the flood
is a durable commit, and every server on the runner was slow), but no
server-side trace of that run exists, and none of the reproductions failed.

**Correction (test only; no production change):** the test's latency bound was
a wall-clock proxy for the property ADR-0041 §9 states -- "a peer that stops
reading loses its connection and blocks no one else". It now asserts the
property itself: the server cuts the flood off by its write deadline (the
flood's own write bounded at the unchanged 60 s, so a server that never cut it
off fails instead of hanging), and another peer is served -- handshake and
lease -- **while the flood still holds its connection**, which a worker that
served the flood first could not do. The other peer's answers are awaited for
a multiple of what an unloaded exchange costs on the same server just before
the flood (20x, never below the old 3 s, never above the flood's bound). After
the correction: the test 20 of 20 alone, the stress binary 10 of 10 on 4 CPUs,
and 6 of 6 under the slow-storage shim at 0, 100 and 250 ms a sync (52 s at
250 ms, inside its bound). The mutants that weaken the protection -- the write
deadline raised to an hour (S20), connections served one at a time (S21) --
are killed (§18).

## 15. Bounds

- **The stop:** `STOP_DEADLINE`, 30 s from the request to the worker's end; the
  job in hand, at most 64 queued jobs (each transport event at most two
  records, all else refused unbegun) and one count per class. Measured: 4 ms
  in process with a non-reading peer, a partial frame and a silent peer; 20 ms
  for `serve` under `SIGTERM` with the same three. A stop past its deadline is
  reported incomplete and returns at the deadline
  (`deadline-expired-reported-incomplete`: 200 ms deadline, worker held 4 s,
  `settle` back in under 2 s).
- **Unchanged:** the queue (64), the connection limits (32 DWKP, 4 approver),
  frame and request bounds, read and write deadlines, the rate limit (32 per
  class per 60 s), record sizes. No buffer was added; the drain admits no
  record the rate limit would not.
- **A hostile peer** cannot hold the stop open: the accept loops end first,
  the gate refuses later events, authority work is refused, and connections
  are never waited for.

## 16. Real-production evidence

`tests/transport_shutdown.rs`, the released `dwkd-authority serve`:

- `sigterm-exit-0`, `sigterm-queued-records-written`,
  `sigterm-final-counts-both-endpoints`, `sigterm-sockets-removed`,
  `sigterm-chain-verified`: forty violations at the DWKP socket and forty
  refusals at the approver socket, every one queued before the signal; exit 0
  in under the bound; "SIGTERM: stopping in order" and "stopped serving on
  request: complete" on stderr; 32 of each written and one final count of 8
  for each class; both socket files gone; `verify_audit_log` and
  `verify_audit_against_store` pass.
- `restart-after-orderly-stop`: the same state directory served again and
  stopped again, exit 0, the chain still verifying.
- `sigint-exit-0`: `SIGINT` the same.
- `sigterm-under-backpressure-bounded`: a non-reading flood, a partial frame
  and a silent peer; exit 0 in 20 ms.

These run locally and in CI's `authority boundary`
(`make authority-shutdown-evidence`). No test-only stop control exists in any
release artifact: the stop is the signal and `Served::stop`, which is the
evidence harness's door (TX054).

## 17. Crash-recovery boundaries

`sigkill-not-drained`: forty violations, then `SIGKILL`. The socket stays; at
most 32 records written; **no final count** -- what was only in memory is
lost -- and the next start recovers, the chain verifying. Neither `SIGKILL`
nor a power loss drains anything; no physical power-loss durability is claimed
beyond the store's own. M6.2.1's 56 real-process crash cases are unchanged and
pass (§21).

## 18. Review and mutations

**Mutations** (`make authority-shutdown-mutations`, on the final tree, a copy
of its own, 579 source files byte-identical after): **28 of 28 killed**, none
equivalent -- 19 by the authority's unit, component and route tests, 1 by the
binary's own test, 3 by the real-process suite, 2 by the stress suite, 3 by
the record tests. (A first round, before the review's fixes, killed 27 of 27,
its 565 files restored.)

| | the guard weakened | failing tests (`m6_3_2_` omitted) |
|---|---|---|
| S01 | the worker returns at the stop, its queue undrained (the old order) | 8, among them `an_event_queued_behind_the_job_in_hand_survives_the_stop`, `every_queued_event_is_written_or_counted_once_under_the_same_limit` |
| S02 | authority work still begun after the stop | `authority_work_taken_after_the_stop_is_refused_unbegun`, `the_job_in_hand_..._ends_as_it_would_have` |
| S03 | transport events refused at the authority cut-off too | 9, among them `an_event_queued_before_the_stop_is_written_...` |
| S04 | the final counts never written | `every_queued_event_...`, `a_full_queue_and_blocked_producers_...`, `the_approver_endpoints_last_refusal_...` |
| S05 | a final count not cleared, so handed out twice | `a_partial_window_is_counted_once_and_final` |
| S06 | the rate limit lifted while draining | `every_queued_event_...` and 2 more |
| S07 | a final count for a class that withheld nothing | `nothing_withheld_is_no_final_count` and 5 more |
| S08 | a final count not marked final | `a_final_count_is_the_suppression_record_marked_final` and 3 more |
| S09 | the gate admits after closing | `the_audit_gate_admits_until_closed_...`, `an_event_after_the_audit_cutoff_...` |
| S10 | closing the gate does not wait for senders in it | `the_audit_gate_admits_until_closed_and_counts_what_it_refuses` |
| S11 | `Finish` queued before the gate closes | `a_full_queue_and_blocked_producers_do_not_stop_the_stop` |
| S12 | the stop does not wake the accept loops | `the_approver_endpoints_last_refusal_is_written_by_the_stop` |
| S13 | the runtime endpoint's loop ignores the stop | all 5 of `transport_shutdown`'s stops |
| S14 | the approver endpoint's loop ignores the stop | `the_approver_endpoints_last_refusal_is_written_by_the_stop` |
| S15 | a poisoned store drains on | `a_poisoned_store_stops_the_drain_at_once_and_is_never_complete` |
| S16 | a stop with an unwritten record reported complete | `a_stop_is_complete_only_if_every_step_was_done_and_nothing_failed` |
| S17 | the stop waits past its deadline | `a_stop_past_its_deadline_is_reported_incomplete` |
| S18 | the stop waits for every parked launch | `a_launch_parked_at_the_stop_is_dropped_unknown_and_never_run_again` |
| S19 | the runtime socket left behind | `sigterm_stops_serve_in_order_...`, `sigint_stops_serve_in_order_too` |
| S20 | the write deadline raised to an hour (PR #34) | `a_peer_that_never_reads_loses_its_connection_and_blocks_no_one` |
| S21 | connections served one at a time (PR #34) | `a_peer_that_never_reads_loses_its_connection_and_blocks_no_one` and the other 3 stress tests |
| S22 | the signal thread never asks the server to stop | `sigterm_...`, `sigint_...`, `sigterm_under_backpressure_...` |
| S23 | `SIGTERM` not blocked | `the_operator_stop_is_sigterm_and_sigint_alone` |
| S24 | an incomplete stop exits 0 | `only_a_complete_stop_exits_zero` (the binary's own test) |
| S25 | a sender looks at the gate before it is counted | the record test `test_a_sender_is_counted_before_it_looks` |
| S26 | the evidence parser takes a mislabelled stop | the record test `test_the_parser_refuses_every_false_report` |
| S27 | the evidence parser takes a suite that ran no test | the record test `test_the_parser_refuses_every_false_report` |
| S28 | the stop's deadline counted from when it was reached, not asked for (the review's F1) | `the_stops_deadline_counts_from_the_first_request` |

The campaigns of M6.3.1 (29), M6.3 (37) and F-18 (13) test code this change
does not touch except the worker's stop and the test endpoint's stop; they
are re-run (§21). M6.2's 54 are not: none of its mutants is in a file this
change touches (`state/approvals.rs`, `state/workload.rs`, `state/schema.rs`,
`state/mod.rs`, `lib.rs` and two record tests), and the route tests that
kill them only gained a helper and two M6.3.2 tests; its evidence suites
pass on the final tree (§21).

**Review.** A context-separated adversarial review (another model context
given the patch, the mirror and the baseline, read-only; not an independent
human review, which CONTRIBUTING.md still asks for, §24) reported six
findings. Each was checked against the code; five changed it:

- **F1, the stop in `serve` not bounded as claimed (fixed).** The deadline
  was taken when the main thread -- the DWKP accept loop -- reached the stop,
  not at the request; the stop's wake-up connection went to the DWKP socket
  after its only acceptor had returned, with the listener still open, so a
  backlog filled by any local uid could block that connection, and the
  worker's own wake-up after its report, without a bound; and the worker's
  thread was joined without one. Now: the deadline counts from the first
  request (`Shutdown::deadline`; mutant S28); in `serve` the DWKP socket
  closes as its loop returns, so no wake-up ever goes to a socket nobody
  accepts on (each loop's socket closes as it ends, in `serve` and the
  harness alike); the worker's thread is joined only if it ends by the
  deadline.
- **F2, the signal thread could lose the stop (fixed).** It logged with
  `eprintln!` before asking for the stop; a broken stderr would panic it,
  having consumed `SIGTERM`, the signals still blocked. Now it asks for the
  stop first, `log` writes without ever panicking, and the line is written
  before the loops are woken.
- **F3, late events counted only while the stop runs (documented).** An
  event refused after the report is made is counted nowhere; ADR-0083 §4 and
  §12 and the module's "Stopping" now say so. Neither kind is ever admitted,
  recorded or counted against completeness.
- **F4, a flaky equality in the in-process accounting test (fixed).** A
  connection still ending after the report made `written + counted + late`
  fall short of the answered peers, and the first ten peers to finish could
  all be refused for want of a slot. The stop now begins after ten peers were
  answered, and the test asserts the bound that holds -- the three never
  exceed what was answered, and the ten are written or counted.
- **F5, the rules' reach (fixed).** All the signal thread does is now in
  `server/signals.rs` under TX076, which also confines it to `nix`'s signal
  mask (`nix::sys::signal`), not the process control its feature brings in;
  a fixture line shows the refusal.
- **F6, the cut-off's wording (documented).** A launch parked before the
  request is still collected, its outcome recorded, while the worker runs;
  ADR-0083 §3 says "no new operation admitted", not "no authority work".

The review found the gate's ordering, `Finish`'s position, the blocked
producers, the rate limiter's accounting, the fail-closed paths, the
signals' masking, the repeated stops, the parked-launch test, the parser and
the stress test's correction sound.

## 19. The architectural record

M6.3.2 is not a narrow correction under ADR-0041: it handles `SIGTERM`, which
ADR-0041 §12 explicitly does not; adds exit codes 0 and 5; adds a field to a
transport record; and enables a `nix` feature TX043 names "a decision, not a
convenience". **ADR-0083 is Proposed** and would amend ADR-0041 §11, §12 and
its explicit limitation, and ADR-0049; no accepted body is changed. The rules:
TX043 exempts `server/signals.rs` alone; **TX075** keeps every signal mask,
wait or handler in either daemon to that file; **TX076** keeps that file from
naming the store, audit, worker or any lock, and from any of `nix` but its
signal mask -- each with violation fixtures (`server/signal_elsewhere.rs`, a
fixture `server/signals.rs`). Two rules name the worker's stop tests
(`server/stop_tests.rs`, `cfg(test)`) as an exempt file, each with its
reason: TX054 (they hold the worker in a job of their own through `operate`)
and TX070 (they queue an approver's request to show it refused after the
stop). TX063 keeps no exemption -- F-18's tripwire holds it to the whole
server -- so the tests that need a holder's or a request's job, made from a
fixture subject, are route tests in the state layer, through the test
worker's queueing helpers. TX006, TX010, TX061, TX062, TX065-TX074 are
unchanged and pass. No new dependency; the lockfiles are unchanged; `nix`'s
`signal` feature is code the workspace already links.

## 20. ADR-0081 and ADR-0082 accepted

On the owner's explicit authorization, recorded 2026-12-01, after re-reading
both records and finding them the decision package that was presented:

**ADR-0081** -- OD-1 accepted as written, its vocabulary as ADR-0082 extends it
(`approver.revoke`); OD-2 accepted; **OD-3 answered** by ADR-0082's OD-1 to
OD-3 and **OD-4 answered** by ADR-0082's OD-4 and OD-5 -- neither accepted as
written, both kept as history, so no contradictory "no repetition fault" or
"no revocation" stands; OD-5, OD-6, OD-7 accepted; OD-8 accepted on CI #231's
and CI #237's named cases. The governing contract: ADR-0081 §1-§12 and
§15-§17, with `approver.revoke` added, and fatigue and revocation as ADR-0082
decides them.

**ADR-0082** -- OD-1 (16 requests per run per rolling 60 s on the registry's
clock, every recorded request counted, constants with no override), OD-2 (the
third committed explicit denial of one binding in a run ends it `REAPED` with a
`run_fault`, environment destroyed as a release's, expiry never counted, no
suspension), OD-3 (every `DENY` and revocation enters ADR-0064's ending section
first), OD-4 (the grantor alone, `NOT_REVOCABLE` on a repeat), OD-5 (protocol 1,
`approver.revoke` added, ADR-0067 §7 amended by one attenuating operation),
OD-6 (`revoke <code>` on a terminal), OD-7 (store schema 16 as built; no
migration for the acceptance), OD-8 (the audit as §11), OD-9 (hosted evidence:
57 hardening cases, 9 revocation-identity cases, 11 production cases, 56
real-process crash cases, at `2a3543c` in run 46311279185 and at `01c373b` in
CI #237) -- each accepted as written.

**Integrity:** 84 records (0000-0083): 67 accepted, 13 Proposed (0051,
0060-0061, 0065-0066, 0068-0074, 0083), 4 superseded. `dwcheck adr --record`
added exactly two digests (0081, 0082); the 69 earlier entries are byte for
byte unchanged (71 in all); ADR-0083's is not recorded. Relationships in the
index: ADR-0039's schema 16 by 0082; ADR-0067 §3 amended by 0081 and §7 by
0082; ADR-0080 refined by 0081 (§3, §4) and 0082 (§3, §8); ADR-0081 refined by
0082. Status-pinning tests now pin the acceptance
(`test_adr_0081_is_accepted_...`, `test_adr_0082_is_accepted_...`), every
earlier assertion kept or strengthened. Code comments that name either record
"Proposed" are history, as ADR-0080's were at its acceptance. The records
brought to the acceptance: the ADR index, README, the M6 plan, the roadmap,
the pre-M6 ledger, APPROVALS, OPERATIONS, RELIABILITY and THREAT_MODEL;
M6_3_IMPLEMENTATION and M6_3_1_APPROVAL_HARDENING each gain a dated
follow-up, their earlier sections kept as delivered.

## 21. Local validation

On the final tree, in an isolated copy of the checkout: WSL2 Linux (kernel
6.18.58.1), rustc and cargo 1.98.1, uv 0.12.5, cargo-deny 0.20.2, 24 CPUs,
one user. Hosted evidence has not run.

| command | exit | result |
|---|---|---|
| `make fmt-check` | 0 | |
| `make lint` | 0 | clippy (`-D warnings`, the workspace's targets) and ruff clean |
| `make typecheck` | 0 | |
| `make schema-check` | 0 | |
| `make docs` | 0 | links and citations |
| `make arch` | 0 | TX075 and TX076 among the rules; TX043's, TX054's and TX070's exemptions as §19 |
| `make adr-history` | 0 | the accepted records against their history; ADR-0081 and ADR-0082 newly accepted |
| `make security` | 0 | both workspaces "advisories ok, bans ok, licenses ok, sources ok" (RUSTSEC-2026-0620 the reviewed exception); pip-audit "No known vulnerabilities found"; the action pins |
| `make test` | 0 | cargo 1,899 passed, 0 failed, 132 ignored (the hosted-only and privileged tests); pytest 2,289 passed, 18 skipped |
| `make eval-check` | 0 | 23 passed, 0 failed, 1 skipped (not exercised here), 780 s; gate ok against the baseline |
| `make authority-shutdown-evidence` | 0 | 36 cases in 14 + 6 tests, each once: component 21, in-process 6, real-process 9; stops complete 31, incomplete 3, killed 1, poisoned 1 |
| `make approval-hardening-evidence` | 0 | 57 cases in 22 tests, each once |
| `make approval-registry-evidence` | 0 | 34 cases, each once |
| `make approval-registry-crash-evidence` | 0 | 56 cases, each a real process killed at its window and recovered by another |
| `make approval-registry-separation` | 0 | 7 release artifacts, no test-only seam |
| `make authority-transport-evidence` | 2 | every same-uid suite passed -- `transport_approver` 6 (3 ignored: the identity tests), `transport_hostile` 11, `transport_server` 17, `transport_stress` 4 -- and the measured authority closure; the cross-uid half NOT EXERCISED: no second identity here (hosted `authority boundary`) |
| `make approver-operations-evidence` | 2 | the local half: protocol 10, endpoint 9, 22 registry cases (component 15, end-to-end-fake-broker 7); the four-identity half NOT EXERCISED (hosted) |
| the mutation campaigns | 0 each | on the final tree, each in a copy of its own: M6.3.2 28 of 28, M6.3 37 of 37 (its M37, the test endpoint compiled into every build, could not compile once the worker's test helpers were `cfg(test)`; those helpers' callers now are too, and M37 is killed by its record test); on the tree before those two attributes: M6.3.1 29 of 29, F-18 13 of 13; each campaign's 579 source files byte-identical after; M6.2's 54 not re-run (§18) |

The stress suite, repeated after the correction (§14): the backpressure test
20 of 20 alone, the binary 10 of 10 on 4 CPUs, 6 of 6 under emulated slow
storage. Not run here: the identity halves above and
`approver-production-evidence` (four identities, real OCI): hosted only.

## 22. Hosted evidence pending

Only the owner's commit and push run it: `make authority-shutdown-evidence`
in `authority boundary` (36 cases in 14 + 6 tests), the corrected
`transport_stress` in `make authority-transport-evidence`, and every existing
job. Until then M6.3.2's hosted evidence is pending.

## 23. Limitations

- A1 is an authenticated principal, not proven human presence; A2 stays
  unavailable; revocation is the grantor's alone; the request rate is per
  run; no suspension or resumption after an expiry.
- `SIGKILL` and power loss drain nothing held in memory.
- A poisoned store stops fail-closed and drains nothing.
- No exactly-once external execution.
- A queued authority request is refused at a stop, not finished.
- Connection threads may outlive the in-process harness's stop by their idle
  deadline; in `serve` the process exit ends them.
- A non-reading peer's heartbeats are durable commits until its write deadline
  ends it; on slow storage that load delays every peer, in order (§14).
- PR #34's hosted cause is not established.
- Hosted only: the signals' delivery on a hosted runner, until this change's
  CI.

## 24. M6.3's formal closeout

1. The owner commits and pushes this change.
2. Its CI run: `authority-shutdown-evidence`, the corrected stress test and
   every existing job green.
3. No new owner decision is needed for the closeout; ADR-0083's acceptance is
   the owner's, separately.
4. An independent review of the authority change, as CONTRIBUTING.md asks of
   security-sensitive changes.
5. The records -- this report, M6_3_IMPLEMENTATION, M6_3_1, the plan, the
   roadmap -- brought to the closed state together.

M6.4 has not started.

## Final status

```
M6.3 BASELINE HOSTED EVIDENCE: VERIFIED (CI #231 at 481a970; CI #237 at 01c373b)
M6.3.1 HOSTED EVIDENCE: VERIFIED (CI run 46311279185 at 2a3543c; CI #237 at 01c373b)
APPROVAL FATIGUE DEFENSE: PASS
REVOCATION INTEGRATION: PASS

SHUTDOWN ROOT CAUSE: VERIFIED (baseline: lost 5 of 5; SIGTERM killed serve, 8 withheld never counted)
HEALTHY GRACEFUL SHUTDOWN: PASS (local; hosted pending)
PRODUCTION SHUTDOWN PATH: PASS (local, the released serve under SIGTERM and SIGINT; hosted pending)
RUNTIME ENDPOINT QUIESCENCE: PASS
APPROVER ENDPOINT QUIESCENCE: PASS
ORDINARY AUTHORITY ADMISSION CUTOFF: PASS (parked launches admitted before it still settle, §6)
AUDIT ADMISSION CUTOFF: PASS
ELIGIBLE TRANSPORT AUDIT DRAIN: PASS
FINAL SUPPRESSION ACCOUNTING: PASS
NO DUPLICATE AUDIT RECORDS: PASS
AUDIT CHAIN INTEGRITY: PASS
BOUNDED SHUTDOWN COMPLETION: PASS (30 s from the request, or reported incomplete)
QUEUE-FULL SHUTDOWN: PASS
BLOCKED-PRODUCER SHUTDOWN: PASS
NON-READING-PEER SHUTDOWN: PASS
POISONED-STORE FAIL-CLOSED BEHAVIOR: PASS
PARKED WORKLOAD SEMANTICS: PRESERVED

PR34 TRANSPORT FAILURE: INVESTIGATED
BACKPRESSURE ROOT CAUSE: NOT ESTABLISHED (no starvation; the hosted runner degraded; no reproduction failed)
BACKPRESSURE REGRESSION EVIDENCE: the test made causal; 20/20 alone, 10/10 binary on 4 CPUs, 6/6 at 0-250 ms a sync
INDEPENDENT PEER RESPONSIVENESS: PASS
REPEATED TRANSPORT STRESS: 65/65 baseline under CPU restriction, 15/15 under slow syncs; 36/36 after the correction

REAL-PRODUCTION SHUTDOWN EVIDENCE: local PASS (9 real-process cases); hosted pending
ABRUPT TERMINATION AUDIT DRAIN GUARANTEE: NOT CLAIMED
EXISTING 56-CASE CRASH EVIDENCE: PRESERVED (56 cases, local)
EXISTING APPROVAL HARDENING EVIDENCE: PRESERVED (57 cases in 22 tests, local)
ATOMIC CONSUMPTION: PRESERVED
A2 FAIL-CLOSED ENFORCEMENT: PASS
PRODUCTION TEST-SEAM SEPARATION: PASS (7 release artifacts, no test-only seam)
ARCHITECTURE BOUNDARIES: PASS
DEPENDENCY SECURITY: PASS (make security; no manifest change but nix's feature, no lockfile change)
RUSTSEC-2026-0620: REVIEWED EXCEPTION PRESERVED
UPSTREAM PERMANENT REMEDIATION: PENDING

MUTATION CAMPAIGN: PASS (M6.3.2 28/28, M6.3 37/37, M6.3.1 29/29, F-18 13/13; M6.2's 54 not re-run, no mutant in a changed file)
MUTATION RESTORATION: VERIFIED (579 source files byte-identical after each campaign)
INDEPENDENT REVIEW: a context-separated model review, six findings, F1/F2/F4/F5 fixed, F3/F6 documented; an independent human review still required
FULL LOCAL VALIDATION: PASS (every gate of §21; the identity halves NOT EXERCISED here, hosted only)

ADR-0081: ACCEPTED
ADR-0081 OD-1: ACCEPTED (its vocabulary as ADR-0082 extends it)
ADR-0081 OD-2: ACCEPTED
ADR-0081 OD-3: ANSWERED BY ADR-0082
ADR-0081 OD-4: ANSWERED BY ADR-0082
ADR-0081 OD-5: ACCEPTED
ADR-0081 OD-6: ACCEPTED
ADR-0081 OD-7: ACCEPTED
ADR-0081 OD-8: ACCEPTED

ADR-0082: ACCEPTED
ADR-0082 OD-1 THROUGH OD-9: ACCEPTED, each as written
NEW SHUTDOWN ADR: PROPOSED (ADR-0083)
NEW ACCEPTED DIGESTS: 2 (0081, 0082)
PREVIOUS ACCEPTED DIGESTS: PRESERVED (69 unchanged; 71 in all)
ADR HISTORY AND LINKS: PASS
ACCEPTANCE RECORDS: READY

M6.3.2 LOCAL IMPLEMENTATION: COMPLETE
M6.3.2 HOSTED EVIDENCE: PENDING
M6.3 FORMAL CLOSEOUT: PENDING HOSTED VERIFICATION
READY FOR M6.4: NO
M6.4 IMPLEMENTATION STARTED: NO

RUNTIME SELF-APPROVAL ENABLED: NO
UNAUTHORIZED REVOCATION ENABLED: NO
A2 PRESENCE FACTOR ENABLED: NO
STANDING GRANTS ENABLED: NO
HOST-LOCAL EXECUTION ENABLED: NO

WORKING-TREE DELIVERY: COMPLETE (unstaged onto cc917f6)
COMMIT CREATED: NO
PUSH PERFORMED: NO
BRANCH CREATED OR SWITCHED: NO
```

## Follow-up, 2026-12-02: committed, hosted-verified, ADR-0083 accepted

The sections above, the final status among them, are M6.3.2 as it was
delivered on 2026-12-01; this one records what has happened since.

- **Committed** as `c04121c` (parent `01c373b`): this change byte for byte,
  beside PR #36's one file.
- **Hosted:** CI #238 (run 46887149984) at `c04121c`.
  - `authority boundary`: `make authority-shutdown-evidence`, 36 cases in
    14 + 6 tests, each once -- component 21, in-process 6, real-process 9;
    stops complete 31, incomplete 3, killed 1, poisoned 1 -- every case of
    §6-§17 named. The same job ran the four transport stress tests, the
    corrected backpressure test among them (`response-backpressure`
    contained).
  - 31 of 33 jobs passed. The macOS `make test` was never acquired by a
    hosted runner, in either attempt, and did not run; the aggregate failed
    for that alone.
  - CodeQL, Push #52 (run 46887148771): 4 of 4.
- **PR #34's root cause** stays not established; the corrected test passed
  hosted.
- **ADR-0083 accepted 2026-12-02**, OD-1 to OD-6 as written, on the owner's
  authorization; its digest is recorded.
- **§24's closeout:**
  - item 1 is done;
  - item 2 is done for every evidence job, but not for the macOS
    `make test`, which never ran;
  - item 3 needs nothing more, ADR-0083 being accepted;
  - item 4, the independent review, is pending;
  - item 5 is [M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md).

```
M6.3.2 HOSTED EVIDENCE: VERIFIED (CI #238 at c04121c: 36 cases in authority boundary)
CI #238 MACOS MAKE TEST: NOT RUN (never acquired by a hosted runner)
ADR-0083: ACCEPTED (OD-1 to OD-6, 2026-12-02)
BACKPRESSURE ROOT CAUSE: NOT ESTABLISHED
INDEPENDENT HUMAN REVIEW: PENDING
M6.3 FORMAL CLOSEOUT: PENDING (a hosted run with every job passed; the independent review)
READY FOR M6.4: NO
```

## Follow-up, 2026-12-05: every job passed, and M6.3 closed

The closeout's corrections, each in the harness or a test, ran through CI
#239 to CI #241 ([M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md)). None
changed production code. CI #242 (run 47521301876) at `4a938a8`, whose
production code is `c04121c`'s, passed every job, 33 of 33.

- **macOS `make test` passed**, as it did in CI #239. This change's
  Unix-but-not-Linux side has now run on macOS twice.
- **`authority boundary`:** `orderly stop: 36 cases in 14 + 6 tests, each
  once (component 21, in-process 6, real-process 9; stops complete 31,
  incomplete 3, killed 1, poisoned 1)`. The four transport stress tests
  passed, with `response-backpressure` contained.

§24's items now stand as follows:

- items 1, 2, 3 and 5 are done;
- item 4, the independent review, is deferred by the sole maintainer's
  decision and has not been performed. The model review of §18 is not a
  human one. CONTRIBUTING.md's rule is unchanged and exempts no later
  change.

The limits are unchanged:

- the thirty seconds bound the stop's steps and its verdict, not the
  process's exit under any external blocking;
- `SIGKILL` and power loss drain nothing held in memory;
- PR #34's root cause is not established.

```
M6.3.2 IMPLEMENTATION: COMPLETE
M6.3.2 HOSTED EVIDENCE: VERIFIED (CI #238 at c04121c; again in CI #242 at 4a938a8, every job passed)
SHUTDOWN AND TRANSPORT AUDIT HARDENING: PASS
MACOS MAKE TEST: PASS (CI #239, CI #242)
BACKPRESSURE ROOT CAUSE: NOT ESTABLISHED
INDEPENDENT HUMAN REVIEW: DEFERRED BY SOLE-MAINTAINER DECISION; NOT PERFORMED
M6.3 FORMAL CLOSEOUT: CLOSED BY OWNER DECISION; INDEPENDENT REVIEW DEFERRED
M6.4 HANDOFF: READY (M6.4 starts after the closeout records' commit and CI)
M6.4 IMPLEMENTATION STARTED: NO
```
