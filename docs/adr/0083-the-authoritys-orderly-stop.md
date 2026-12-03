# ADR-0083: The authority's orderly stop -- `SIGTERM` and `SIGINT` taken by one thread, no authority work begun after the request, every queued transport record written or counted, the windows' last counts written once, within a bound

**Status:** Accepted · **Date:** 2026-12-02 (proposed 2026-12-01 for M6.3.2; committed as `c04121c`; hosted-verified by CI #238 (run 46887149984) at `c04121c` -- `make authority-shutdown-evidence` in `authority boundary`, 36 named cases, each once: component 21, in-process 6, real-process 9; stops complete 31, incomplete 3, killed 1, poisoned 1 -- that run's aggregate failing only because its macOS `make test` was never acquired by a hosted runner; accepted 2026-12-02 on the owner's authorization, OD-1 to OD-6 as written) · **Builds on:** [ADR-0041](0041-m3e-authenticated-dwkp-transport.md) (§9 the bounds, §10 the one worker, §11 the transport audit and its rate limit, §12 the command line and exit codes), [ADR-0049](0049-peer-credentials-read-soundly-through-nix.md) (`nix` in the authority, by file), [ADR-0052](0052-m5d-sandboxed-process-exec.md) §8 (a parked launch the server drops is `UNKNOWN` at the next start), [ADR-0064](0064-f02-authority-endings-serialised-with-decided-effects.md) (the gate every end of authority passes), [ADR-0067](0067-f18-approver-endpoint-identity-boundary.md) and [ADR-0081](0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md) (the approver endpoint) · **Amends:** [ADR-0041](0041-m3e-authenticated-dwkp-transport.md) §11 (`transport.audit_suppressed` gains `window: final` for the count the stop writes), §12 (`SIGTERM` and `SIGINT` stop `serve` in order; exit codes 0 and 5) and its explicit limitation "No graceful shutdown"; [ADR-0049](0049-peer-credentials-read-soundly-through-nix.md) (the authority enables `nix`'s `signal` feature, in `server/signals.rs` alone) · **Leaves unchanged:** DWKP, the approver protocol (version 1), the private broker protocol, store schema 16, the audit chain's format, the rate limit's numbers (32 records per class per 60 s), `SIGKILL`, every accepted decision

> **A stop the operator asks for begins no authority work after it is asked,
> and loses no transport record the server had already queued.** The worker
> refuses every job it takes after the request, except a transport event;
> once both accept loops have ended, a gate closes the transport audit so
> that every event it admitted is in the queue and none follows; the worker's
> last job sits behind all of them, writes or counts each under the same rate
> limit, writes each window's remaining count once, marked `final`, and
> returns. All of it within thirty seconds, or the stop says it was not
> complete. A poisoned store drains nothing; `SIGKILL` and a power loss lose
> what was only in memory, as they always did.

## Context

ADR-0041 §12 gave `serve` no signal handling: "`SIGTERM` or `SIGKILL` ends the
process where it stands ... No graceful `SIGTERM` is claimed." The only way
the server stopped of itself was a poisoned store. The evidence harness's
in-process server had a stop of its own (`Served::stop`): set the stop flag,
wake the accept loop, queue one job, join. The worker checked the flag at the
end of each job and returned -- with whatever else was queued still queued.

M6.3.1's validation found the consequence (its report, §23): a connection
queues its transport record on the worker before it answers, so a test that
read its answer and then stopped the server could lose the record. The test
harness was corrected; the report recorded that the server's own stop kept
the same order, and that transport records, rate-limited and summarised by
design, are not a complete log.

M6.3.2 reproduced both, at the baseline `cc917f6`:

- with the worker held in a job, a transport event queued behind it and the
  baseline's stop asked for, the event was lost in five rounds of five;
- the released `serve`, sent `SIGTERM` after forty protocol violations, ended
  by the signal (no exit status), left its socket, had written 32 records and
  no count of the eight its rate limit had withheld -- they were lost.

Neither loss reaches an approval: a decision, a denial, a repetition fault or
a revocation is written in the registry's own transaction before it is
answered, and needs no drain. But a transport record already queued is
evidence the server had decided to keep, and a deployment's ordinary stop is
`SIGTERM`.

## Decision

### 1. One stop, four states

| state | entered when | what the worker does |
|---|---|---|
| serving | start | everything, as before |
| stopping | the stop is asked for (`SIGTERM`, `SIGINT`, `Served::stop`) | takes each job from the queue: a transport event is recorded; anything else is refused unbegun |
| draining | both accept loops have ended and the audit gate has closed | the same, until it takes `Finish`; then the final counts |
| stopped | the worker returns | -- |

A poisoned store is not one of these: the worker returns at once, records and
decides nothing more, and drains nothing (§8).

### 2. What is admitted, at which boundary

A **connection accepted** is the kernel's and the accept loop's: it ends with
the loop. A **frame decoded** is the connection thread's: it decides nothing.
A **job queued** is a request waiting for the worker: it has done nothing. An
**authority operation is admitted** when the worker takes its job from the
queue before the stop was asked for -- minting a holder, dispatching a decoded
request, answering an approver, the harness's own work. Only an admitted
operation can **commit** a transaction or **start an effect**, and it ends as
it would have: committed or not, answered or not, a sandboxed launch parked
as before. The stop promises nothing about a job that was queued and not
taken: it is refused, its connection closed unanswered, as when the server
stops -- which is DWKP's and the approver protocol's existing outcome for a
lost answer (a retry is idempotent; an approver reads a decision back with
`approver.show`).

### 3. The authority cut-off

`Shutdown::request_stop` sets one flag. From then on the worker refuses every
job it takes that is not a transport event: a holder is not minted, a request
is answered `Stopped`, an approver request `None`, the harness's work does not
run. The job in hand when the flag was set is not interrupted. Nothing new is
admitted through the drain: a transport event changes no authority state.
**What the cut-off does not stop** is the settlement of what was admitted
before it: a sandboxed launch parked before the request is still collected
while the worker runs (§9), and collecting one records its outcome -- its
egress, its settlement, the checks its run's end requires -- as it would
have; it starts no effect. Whether such a launch is answered or left
`UNKNOWN` depends on whether its outcome is due before the worker reaches
`Finish`.

### 4. The audit cut-off

A transport event is sent through an **audit gate**. A sender counts itself in
(`in_flight`) and then looks at the gate; the stop closes the gate and then
waits for the count to reach zero. Both sides are sequentially consistent, so
a sender either saw the gate closed and queued nothing, or is counted until
its event is in the queue. When the gate has closed, every event it admitted
is queued and none follows; an event refused at it is counted (`late_events`)
and never recorded. The stop closes the gate only after both accept loops have
ended, so each loop's last refusal is inside the cut-off. Connection threads
are not waited for (§7): an event they send after the gate closed is refused
and counted in the stop's report while the stop runs; one sent after the
report is made -- a connection still ending -- is refused and counted nowhere.
Neither is ever recorded, and neither makes the stop incomplete: neither was
admitted.

### 5. The last job, and the last counts

After the gate has closed the stop queues `Finish`, which is therefore behind
every admitted event. Every event ahead of it is admitted to the same rate
limiter as while serving -- 32 records per class per window, the rest counted
-- so a drain can never write more than serving could. Reaching `Finish`, the
worker writes the count of any window that has ended (as it always does), then
one **final count** for each class whose current window withheld records --
none for a class that withheld nothing, never a zero. A final count is
`transport.audit_suppressed` with the same `class` and `count` and one more
field, `window: final`; it is cleared as it is written, and what the window
already wrote stays spent, so it admits no further record and is never
written twice. Anything behind `Finish` can only be authority work, refused; a
transport event found there would mean the gate failed, and makes the stop
incomplete.

### 6. The order, and its bound

`settle`, the one stop for `serve` and for the evidence harness:

1. ask for the stop (the authority cut-off);
2. wake each accept loop still running with a connection and join it; each
   loop's socket closes -- and is removed -- as the loop ends;
3. close the audit gate (the audit cut-off);
4. queue `Finish`;
5. wait for the worker's report -- the authority dropped, the store closed.

No step waits on a lock a waiting thread holds: a sender blocked on a full
queue waits on the worker, and the worker serves on -- refusing authority
work, recording transport events -- until `Finish`. No wake-up connection is
ever made to a socket whose accept loop has ended: in `serve` the main thread
is the DWKP loop, and its socket closes the moment the loop returns, so
neither a peer nor the stop can wait in a backlog nobody will accept from.
Every wait is bounded by one deadline, **`STOP_DEADLINE` = 30 s counted from
the request** -- the instant the stop was first asked for, not when the main
thread reached it: the work it bounds is
the job in hand (one transaction, or a broker exchange with its own
deadlines), at most 64 queued jobs (each transport event at most two records,
all else refused unbegun) and one count per class -- well under a second on a
healthy disk; thirty seconds is that work at a hundred times a healthy disk's
sync latency, and stays below a service manager's usual 90-second stop
timeout. A stop is **complete** only if every step finished in time and no
record failed; otherwise it is reported incomplete, never as complete.

### 7. What the stop does not wait for

Connection threads, which may sit in a read for their idle deadline: once the
worker is stopping a connection's next call is refused, and when the process
exits they end with it. Parked launches (§9). A second signal.

### 8. A poisoned store

The worker returns as soon as the store is poisoned -- at any point, before or
during a stop -- and records and decides nothing more. A record that fails
during the drain poisons the store as it always would; the stop is then not
complete, and `serve` exits 4, not 0. Nothing in the transport layer repairs or
rewrites the store, or writes evidence for events it could not record. The
next start recovers as it always has.

### 9. Parked launches

Unchanged (ADR-0052 §8). A launch the worker holds parked is collected while
the worker still runs, and dropped when it returns: its connection reads the
server as stopped, it is `UNKNOWN` at the next start and its environment is
destroyed then. The stop never waits for one, never starts one again, never
refunds an approval's use or rewrites a committed one.

### 10. The operator's stop: `SIGTERM` and `SIGINT`

`serve` blocks both signals in its one thread before it starts its first
server thread, so every thread inherits the mask and neither signal can
interrupt one, nor end the process, while it serves. One thread takes a
pending signal with `sigwait` -- as ordinary code; there is **no signal
handler** -- asks the server to stop, says so with a write that cannot panic,
and wakes the accept loops, and does nothing else; all of it is in
`server/signals.rs` (TX076: it names no store, audit, worker or lock, and of
`nix` only the signal mask). It takes one
signal and ends; a second stays pending and changes nothing, because the stop
is bounded. A start interrupted before the mask is set ends as it always did.
`SIGKILL` is unchanged. Linux only, as the server is.

`nix`'s `signal` feature (with the `process` it needs) is enabled for this,
in `server/signals.rs` alone (TX043's exemption, TX075). It is code, not a
crate: the workspace's sandbox probe already enables it, the lockfile and the
authority's measured crate closure are unchanged, and the crate keeps
`forbid(unsafe_code)`.

### 11. Exit codes

| | status |
|---|---|
| stopped on request, complete | **0** |
| stopped on request, not complete | **5** |
| the store poisoned -- even during a requested stop | 4 (unchanged) |
| usage, unsupported platform, did not start | 2, 3, 1 (unchanged) |

### 12. What is not promised

- A transport event sent after the audit gate closed: never recorded;
  counted in the stop's report and its stderr line if it came while the stop
  ran, counted nowhere if a connection sent it after the report was made.
- A stop reached late: the deadline counts from the request, so a main thread
  held in its accept loop -- its last refusal waiting on a full queue behind
  a long job in hand -- leaves the rest of the stop less time, and the stop
  is reported incomplete if it runs out. Only a job in hand that never ends
  could keep the accept loop from returning at all; every job's own deadlines
  bound that.
- `SIGKILL`, a crash, a power loss: whatever was only in memory -- queued
  events, withheld counts -- is lost; the store recovers as after any crash.
  No physical power-loss durability is claimed beyond the store's own.
- A queued authority request: refused, not finished (§2).
- Exactly-once external execution: not claimed, as before.

## Consequences

- An operator's `SIGTERM` writes what the server had queued, says what it did,
  removes both sockets and exits 0 -- or 5, never 0, when it could not.
- The evidence harness, the in-crate approver endpoint and `serve` stop in one
  order; M6.3.1's hand-settled harness is replaced by the server's own stop.
- The audit chain gains no new kind; a reader tells a stop's count by
  `window: final`.

## Residuals

- A non-reading peer's pipelined heartbeats are each a durable commit until its
  socket fills and its write deadline ends it; on slow storage that load slows
  every peer, first-in-first-out (M6.3.2's PR #34 investigation).
- A connection's thread may outlive the stop's report by its idle deadline in
  the in-process harness; in `serve` the process exit ends it.
- Hosted evidence only for the operating system's signal delivery on hosted
  runners; local evidence otherwise.

## Alternatives considered

- **A signal handler setting a flag (self-pipe).** Rejected: a handler needs
  `unsafe` code the workspace forbids, and runs inside whatever the
  interrupted thread was doing.
- **`signalfd`.** Equivalent, with more surface; `sigwait` on one thread is the
  smallest safe mechanism.
- **A stop operation on a socket.** Rejected: a privileged protocol operation
  and remote administration, neither of which DireWolf has or wants.
- **Finishing every queued authority request.** Rejected: a request queued but
  not taken has done nothing, and its outcome on a stop is already "closed
  unanswered"; finishing them would let a peer keep a stop open.
- **Waiting for every connection thread.** Rejected: unbounded (idle
  deadlines); the gate makes it unnecessary.
- **A sentinel job alone.** Rejected: producers could queue after it.
- **A second signal escalating to an immediate exit.** Rejected: the stop is
  bounded, and `SIGKILL` is the operator's immediate exit.

## Owner decisions

- **OD-1** The operator's stop as §10: `SIGTERM` and `SIGINT`, blocked before
  the first server thread, taken by one `sigwait` thread, no handler; `nix`'s
  `signal` feature in `server/signals.rs` alone (TX043, TX075, TX076).
  **Accepted 2026-12-02.**
- **OD-2** The two cut-offs as §2-§4: authority work refused once the stop is
  asked for, the job in hand finished; the transport audit closed after both
  accept loops have ended, every admitted event queued and accounted for.
  **Accepted 2026-12-02.**
- **OD-3** The final count as §5: one `transport.audit_suppressed`, `window:
  final`, per class that withheld records; the rate limit unchanged while
  draining. **Accepted 2026-12-02.**
- **OD-4** The bound as §6: thirty seconds; a stop not done in time is
  incomplete. **Accepted 2026-12-02**, with §12's limits on when the stop's
  steps can begin.
- **OD-5** Exit codes 0 and 5 as §11; 4 for a poisoned store, even during a
  stop. **Accepted 2026-12-02.**
- **OD-6** Hosted evidence before acceptance: `make authority-shutdown-evidence`
  in `authority boundary`, every case named, at its level, with its stop.
  **Accepted 2026-12-02, on CI #238's 36 named cases.**

## Evidence

Local, 2026-12-01 (WSL2, Linux): see
[M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](../M6_3_2_SHUTDOWN_AUDIT_HARDENING.md).

Hosted: CI #238 ([run 46887149984](https://github.com/Onwcan/DireWolf/actions/runs/46887149984))
at `c04121c`, `authority boundary` (attempt 1, job 143481187389; listed again
in attempt 2 as job 143514791306, the same log): `orderly stop: 36 cases in
14 + 6 tests, each once (component 21, in-process 6, real-process 9; stops
complete 31, incomplete 3, killed 1, poisoned 1)`. Every case is named once;
the three incomplete stops, the one killed and the one poisoned are the cases
that show a stop is never reported complete when it was not. The same job ran
the four transport stress tests (`response-backpressure` contained). The run's
aggregate did not pass: its macOS `make test` was not acquired by a hosted
runner in either attempt and never ran; every other job passed.

Acceptance, 2026-12-02, on the owner's authorization, after the committed code
was read against §1-§11: the cut-off is checked as the worker takes each job;
a sender is counted before it looks at the gate, both sides sequentially
consistent; `Finish` is queued only once the gate has closed and emptied; the
final counts are handed out once; a stop is complete only with every step
done and nothing unwritten; the exit codes are §11's. The thirty seconds bound
the stop's own waits and its verdict. How soon its steps can begin -- an
accept loop, or a wake-up connection to one, held behind the job in hand -- is
bounded by that job's own deadlines (§12), not by the stop's. No unconditional
bound on the process's exit is claimed. The closeout is
[M6_3_FORMAL_CLOSEOUT.md](../M6_3_FORMAL_CLOSEOUT.md).

## Revisit if

- A deployment needs a stop that finishes queued authority requests.
- A transport class needs a record of every event, not a rate-limited one.
- The server gains a platform other than Linux.
- A signal other than `SIGTERM` or `SIGINT` must stop the server, or a
  second signal must mean something.
