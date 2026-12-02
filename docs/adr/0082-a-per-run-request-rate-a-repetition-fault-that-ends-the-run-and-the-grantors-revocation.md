# ADR-0082: Approval fatigue and revocation -- a per-run request rate, a repetition fault that ends the run, and the grantor's revocation at the approver endpoint

**Status:** Accepted · **Date:** 2026-12-01 (proposed 2026-11-29 for M6.3.1; committed as `2a3543c`, whose CI run 46311279185 passed every job but `dependencies` -- RUSTSEC-2026-0620, published during the validation and a reviewed exception since `cc917f6` -- and the aggregate that requires it, this record's evidence complete there: approval hardening, 57 cases in 22 tests; the revocation identities, 9 cases across four identities; the production hardening, 11 cases (3 real OCI, 8 real production, nothing run); the real-process crash matrix, 56 cases; the same cases again in CI #237 (run 46668349455, attempt 2, 33 of 33 at `01c373b`; its evidence jobs those of attempt 1); accepted 2026-12-01, OD-1 to OD-9 as written) · **Builds on:** [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) (the registry, its request lifecycle, its bounds and its clock), [ADR-0081](0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md) (the approver endpoint's operations and the trusted client), [ADR-0064](0064-f02-authority-endings-serialised-with-decided-effects.md) (the gate every end of authority passes), [ADR-0067](0067-f18-approver-endpoint-identity-boundary.md) §7 (the endpoint's closed vocabulary), [ADR-0077](0077-the-approval-channel-is-the-approver-endpoint-and-an-approver-uid-is-a-principal-not-a-person.md) and [ADR-0078](0078-approval-assurance-which-classes-need-a2-and-the-presence-factor.md) (A1 and A2, as written) · **Amends:** [ADR-0067](0067-f18-approver-endpoint-identity-boundary.md) §7 (the vocabulary gains one operation, `approver.revoke`, an attenuation only); [ADR-0039](0039-durable-authority-state.md) (store schema 16) · **Refines:** [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) §3 (a request is also bounded by its run's rate; a binding's third denial ends its run) and §8 (an approval's end by its grantor); [ADR-0081](0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md) §1, §13 and §14, answering its OD-3 and OD-4 · **Leaves unchanged:** DWKP and every runtime operation, the private broker protocol, the binding, ADR-0078's classes, the approver protocol's version (1) and every message it already had, every accepted decision

> **A run may record at most sixteen approval requests in any sixty
> seconds, whatever they bind; a binding an approver has explicitly denied
> three times in a run ends that run, as an end of authority under ADR-0064;
> and the approver who granted an approval may revoke it at the approver
> endpoint, and nobody else can.** The first two answer the fatigue an agent
> could cause by asking until someone clicks yes; the third gives the
> registry's existing revocation its first production caller. None of the
> three can create, restore or widen authority.

## Context

M6.3 (ADR-0081, accepted 2026-12-01; committed `acfc9c0`, hosted-verified at
`481a970`, CI #231) built the approver endpoint's list, show and decide and
the first production A1 approval. Two requirements stayed incomplete:

- **Approval fatigue -- partial.** APPROVALS.md §8 asks for a rate limit per
  run and for repeated explicit denials of the same action to "escalate to a
  `REPETITION` fault and terminate the run". ADR-0081 §14 built the
  non-punitive half (three denials of one binding and it is not asked again)
  and left the fault, a new end of authority, to OD-3. ADR-0080's bounds --
  16 waiting requests per run, 1024 per store, one per binding -- bound what
  waits at once, not how fast a run asks: a request expired or answered frees
  its place, so an agent varying its argv could ask without end.
- **Revocation -- blocked.** `Authority::revoke_approval` exists, at
  ADR-0064's gate, with no production caller; ADR-0081 §13 kept the endpoint
  to ADR-0067 §7's closed vocabulary and left the choice to OD-4.

## Decision

### 1. Two mechanisms, kept apart

| | bounds | counts | ends |
|---|---|---|---|
| **request rate** (§2) | how fast one run asks, across all its bindings | every request record the run committed in the window, whatever became of it | nothing: the launch is denied as before |
| **repetition** (§4) | one binding asked again after explicit refusals | committed `DENIED` requests of that binding in that run | the run, at the third |

Neither is a punishment counter over unrelated outcomes, neither is kept by
the runtime, the model, the CLI or a client's clock, and neither creates an
approval: both only refuse or end.

### 2. The per-run request rate

**A run records at most `MAX_REQUESTS_PER_WINDOW` = 16 approval requests in
any rolling `REQUEST_RATE_WINDOW_MS` = 60 000 ms of the registry's clock.**
A request recorded at instant `t` counts at every instant `now` with
`t <= now < t + 60 000`. The count is of request rows of the run -- `PENDING`,
`GRANTED`, `DENIED` and `EXPIRED` alike -- so an answer, however fast, and an
expiry free nothing: the allowance comes back only as time passes.

**Counted:** a request this run committed. **Not counted:** a launch that
reuses the run's pending request for its binding (deduplicated, nothing
recorded), a replay answered from its record, a launch refused before a
request would be made (another decision, an A2 class, a missing
environment, the pending bounds, the rate itself), a malformed operation, a
transaction that did not commit.

**Atomic.** The check is made in the request's own transaction, after the
stale requests of the run are ended and the binding's pending request is
looked for, and before the insert: `BEGIN IMMEDIATE` serialises every
writer, so two launches on two handles can never both see room for the
sixteenth. The order in `request` is: expire the run's stale requests;
the pending request for this binding (`Pending`); the binding's denials
(`Declined`, kept as a second line behind §4); **the rate (`Limited`)**;
the pending bounds (`Exhausted`); the insert.

**The clock.** The registry's clock is the authority's, never below its
committed high-water mark (ADR-0080 §6). Every request is recorded at that
clock and raises the mark, so `now` is never below any counted request's
instant: the host clock moving back cannot shrink the window or enlarge the
allowance, and a host clock that stalls below the mark keeps the window
where it was -- longer refusal, never more requests. A change of the host
clock that happens and reverses entirely between two committed observations
is not seen, and is not claimed.

**Bounded.** One static statement counts at most sixteen rows on a new index
`approval_request(run_id, requested_ms)` (schema 16, §8): its cost does not
grow with a run's history.

**What it answers, and what it does not.** A refused request is
`Requested::Limited`: the launch is denied exactly as before --
`REQUIRE_APPROVAL`, the same DWKP answer, its own audit record -- and nothing
is recorded or audited for the refusal itself, so the limiter amplifies
nothing. The bound is per run: a runtime that admits more runs gets more
allowances, bounded by what admission, leases and the store's 1024 waiting
requests already bound. The rate makes no claim about pressure across runs
or principals beyond those.

**Why these values.** Sixteen is the run's pending bound, so a run can fill
its waiting allowance at most once a minute; a review takes seconds to
minutes, so a legitimate run rarely needs sixteen distinct reviews in a
minute, and an agent can show an approver no more. Both are constants of the
authority: no configuration, flag, variable, policy key or protocol member
selects, raises, disables or resets them. Changing one takes an ADR and a
release.

### 3. What counts as an explicit denial

A committed `DENIED` request: an authenticated approver's `approver.decide`
with `DENY`, recorded by the registry (ADR-0081 §8). Never: a request's or an
approval's expiry, an unattended window, a closed client, an empty line, a
cancelled review, an invalid confirmation, a wrong request id or binding
hash, an unknown approver, an unauthorised peer, a malformed frame, a
replayed or a rejected duplicate decision, a rate or pending-bound refusal, a
policy or capability denial, an A2 refusal, or a run ending for any other
reason. A decision that did not commit counts nothing; a decision answered
`NOT_PENDING` counts nothing again.

### 4. The repetition fault

**The decision that records the third `DENIED` request of one binding in one
run ends that run, in the same transaction.** The first two denials are
ordinary denials; no fourth request of that binding can exist, because the
run that would ask is no longer active (and the database refuses a request
of a run that is not, ADR-0080). Different bindings never add up: a run
whose three unrelated actions were each denied once is not ended (§1 bounds
their rate).

In that transaction, in order: the run is ended `REAPED` -- the authority's
own end of a run, beside a lease's end and an ownership's revocation;
`RELEASED` stays the holder's -- at the decision's instant; the request is
recorded `DENIED`, audited `approval.denied`; a **`run_fault`** row records
the fault (§8): `REPETITION`, the run, the binding hash, the count (3), the
deciding request and the instant; `run.faulted` is audited with the
requester, the approver, the channel, the rule, the policy revision, the
binding hash and the count; and the run's live environment is recorded
`DESTROYING`, as a release records it. After the commit, its destruction is
performed exactly as a release's (ADR-0052 §8: at most one broker exchange
now, the rest by reclamation or the next start). A workload still running in
it ends with it and is settled `UNKNOWN` or as collected, never run again.

The approver's answer is unchanged: `approver.decided {outcome: DENIED}`.
The run's other pending requests are ended `RUN_ENDED` by the next decision
or listing that meets them, as a release leaves them (ADR-0080).

**There is no suspension.** The store's runs are `ACTIVE`, `RELEASED` or
`REAPED`; ARCHITECTURE.md's `FAILED` and `SUSPENDED` are the runtime's
future lifecycle, not the authority's. An expired request therefore leaves
its run `ACTIVE` -- never ended, never faulted -- and asking again records a
new request inside the rate window. APPROVALS.md §8's "suspends the run for
later resumption" is the runtime's; the authority's guarantee is the one the
threat needs: an expiry never ends or faults a run.

**Isolation.** Only the run: not its session, lease, workspace or principal,
not another run of the same principal, not another principal's, and no
history is deleted.

### 5. Ordering: an end of authority under ADR-0064

A repetition fault and a revocation each end authority, so each passes
ADR-0064's gate. **`serve_approver` enters the ending section before the
transaction of every `DENY` decision and every revocation** -- before any
SQLite transaction, never inside one, never nested -- and the transaction
reads every condition again: the approver still in the set, the request
pending, its window, its run active, the denial count, the approval's state.
A grant, a listing and a showing enter no section. The fault and the
revocation each take the held section as a witness (`Section::is_ending`);
without it they are an invariant failure and nothing is written.

- **Effect wins:** an effect already in its section is decided, performed
  and recorded first; its use stays consumed and its intent linked; the
  ending commits after it.
- **Ending wins:** once the ending commits, every effect decided after it
  sees the run ended or the approval revoked: no use, no intent on that
  authority, nothing reaches the broker.

The production server's one worker never waits at the gate (ADR-0064); the
contention is across handles onto one store.

**The database holds the outcome too** (schema 16): a binding's third
`DENIED` request cannot be recorded while its run is `ACTIVE`, and a
`run_fault` row cannot exist without its three denials, its deciding request
`DENIED` and its run `REAPED` at the fault's instant. A committed third
denial with the run's authority still usable is a state the store refuses.

### 6. Revocation: `approver.revoke`, by the grantor

```text
approver.revoke {request_id, approval_id, binding_sha256}
  → approver.revoked {request_id, approval_id, uses, max_uses}
  → approver.refused {code}
```

The target is the approval a request's grant recorded -- one request, one
approval, ever (ADR-0081 §9) -- named by the request's id and echoing the
approval's id and the binding hash the client was shown, as a decision
echoes its binding. **Who may revoke: the approver who granted it**, as the
kernel reported them for this connection, still in the operator's set at the
moment of the revocation. The runtime, the broker, the authority's uid and
an unrelated uid never reach the operation (the endpoint closes them unread,
ADR-0067); another approver who knows the ids is refused `NOT_GRANTOR`. No
field names a revoker, a level or anything else: the revoker is the kernel's
uid. An approval id is an identifier, not a credential.

Why the grantor alone: an approval is its grantor's statement, and
withdrawing one's own statement is attenuation. Ending another approver's
approval would be an administrative permission over a peer, which this
endpoint does not have; an operator who must stop an approval regardless can
end its run (`ReleaseRun`), revoke the requester's ownership, or restart the
authority -- every approval is fenced by its run's tenure. An approver
removed from the set cannot revoke its grants, and needs not: removing one
takes a restart, and a restart reaps every run.

No A2 is needed to remove an A1 approval: revocation removes authority.

### 7. The revocation's state machine

In one transaction, after ADR-0064's ending section is entered (§5): the
request known, its stored binding hashing to its digest (else a store
fault), the echoed hash equal to it (`BINDING_MISMATCH`); the request
granted (`NOT_GRANTED`); the echoed approval id equal to its approval's
(`APPROVAL_MISMATCH`); the revoker its grantor (`NOT_GRANTOR`); the approval
`OPEN` (`NOT_REVOCABLE` for `EXHAUSTED`, `EXPIRED` and `REVOKED`); inside
its life -- an approval found past it is ended `EXPIRED` and refused
`NOT_REVOCABLE`. Then it is ended `REVOKED`, `ended_reason =
'REVOKED_BY_GRANTOR'` -- the row's own `approver` is therefore who revoked
it -- and audited `approval.revoked`.

- **Once.** A second revocation is `NOT_REVOCABLE`: one successful
  transition, ever. A lost answer is read back with `approver.show`
  (`REVOKED`); a retry cannot revoke twice.
- **Nothing refunded or revived.** `uses` is the count of its use rows
  (schema 15's trigger); revocation changes neither it, `max_uses`,
  `not_after_ms` nor the binding; an ended approval never becomes `OPEN`
  (`approval_ends_once`); the original grant replayed is `NOT_PENDING`.
  Committed uses and the intents they name stand.
- **An approval fenced by its run's end or a restart** is still `OPEN` in
  its row and can be revoked: that makes its unusability permanent in its
  own record. It was unspendable already.

### 8. Store schema 16

- `run_fault (run_id PRIMARY KEY, fault = 'REPETITION', binding_sha256,
  denials = 3, request_id UNIQUE, faulted_ms)`: never updated or deleted; an
  insert needs the run `REAPED` at `faulted_ms`, the request `DENIED` and of
  that run and binding, and exactly `denials` such requests. One per run: at
  most one terminal fault transition.
- A trigger: a request of a binding already denied twice in its run cannot
  become `DENIED` while its run is `ACTIVE`.
- Indexes `approval_request(run_id, requested_ms)` (the rate) and
  `approval_request(run_id, binding_sha256, state)` (the denials).

**The migration grants nothing**: no table gains a row; a store migrated
from 15 keeps every request, approval and use as it was; schema 15's
meaning is unchanged. The migration is transactional, as every one is: a
crash leaves 15 or 16, never part of either.

### 9. The approver protocol: version 1, one operation added

`approver.revoke` and `approver.revoked` join version 1, with four refusal
codes -- `NOT_GRANTED`, `APPROVAL_MISMATCH`, `NOT_GRANTOR`, `NOT_REVOCABLE`
-- that only a revocation is answered with. Every existing message keeps its
bytes (the golden vectors are unchanged) and its meaning. An authority
older than this refuses `approver.revoke` `MALFORMED_REQUEST` and revokes
nothing; a client older than this never sends it and never receives the new
response or codes. The version is not raised: a raise would refuse every
older client's list, show and decide for no change in what they mean.
Every bound stays: authentication before a byte is read, one request per
connection, 1024 bytes, four connections, five-second deadlines, strict
decoding, closed vocabularies, no caller-supplied approver or level.

### 10. The trusted client

`direwolf approve revoke --socket <PATH> <REQUEST_ID>` needs a terminal;
shows the request and its approval as `show` does; offers revocation only
for an `OPEN` approval of a verified request; says what a revocation does --
no further use of this approval, uses already spent stand; and reads one
line: `revoke <first eight characters of the approval id>` revokes; anything
else -- `approve <code>`, `deny`, an empty line, the end of input, a failed
read, the wait (at most five minutes) -- revokes nothing. A refusal is
reported as one; a lost answer as an unknown outcome, read back with
`show`. As for a decision (ADR-0081 §12), the interaction proves nothing
about who typed: any process running as the approver uid can speak the
protocol.

### 11. Audit

- `run.faulted` (new): run, requester, `fault: REPETITION`, binding hash,
  denials, the deciding request, approver, channel, rule, policy revision.
- `approval.revoked` from the endpoint: approval, request, run, binding
  hash, requester, the grantor, the revoker, channel, assurance, rule,
  policy revision, uses, `max_uses`, `reason: REVOKED_BY_GRANTOR`. The
  test seam's record is unchanged.
- `approver.request_refused` names `approver.revoke` as its operation for a
  refused revocation, in its rate-limited class. A refused revocation is
  never recorded as one.
- Nothing records a binding's members, a command, a raw frame, a terminal
  sequence, a caller's reason or a secret.

## Consequences

- An agent can show an approver at most sixteen requests a minute per run,
  and a binding refused three times ends the run that asked; an operator
  who walks away loses nothing, since an expiry ends and counts nothing.
- An approver can withdraw an approval they gave before it is spent, at the
  same endpoint, under the same identity check and the same gate.
- Store schema 16: a store opened by this build cannot be opened by an
  earlier one.
- The approver protocol's vocabulary is four operations: ADR-0067 §7's
  list is amended by one attenuating operation.

## Residuals

- **A uid is the approver** (ADR-0077): any process of a grantor's uid can
  revoke its grants, as it can decide.
- **The rate is per run**: cross-run pressure is bounded only by admission,
  leases and the store's 1024 waiting requests.
- **No suspension**: the runtime's resumption after an expiry is the
  runtime's lifecycle, not built here; the authority never ends a run for an
  expiry.
- **Grantor only**: no approver can end another's approval; the operator's
  remedies are the run's end, the ownership's revocation and a restart.
- **Hosted only**: genuine multi-identity revocation refusals and the
  production revocation and fatigue through a real OCI environment cannot
  run on a one-user machine.

## Alternatives considered

- **A rate over waiting requests only** (ADR-0080's bounds). Rejected: an
  answered or expired request frees its place at once, so a run varying its
  argv is never slowed.
- **A configurable rate.** Rejected: a value the operator can raise without
  bound is a value an incident can be told to raise; a constant changes by
  ADR.
- **Counting denials across bindings.** Rejected: three unrelated refusals
  are not repetition, and ending a run for them punishes ordinary review; the
  rate bounds cross-binding pressure.
- **A new run state `FAULTED`.** Rejected: SQLite cannot change the run
  table's check without rebuilding the table every other table references;
  `REAPED` plus a fault record is the shape ownership revocation already
  uses (`ownership_revocation_run`).
- **Ending the run after the denial commits, in a second transaction.**
  Rejected: between them a launch could spend an approval of the run that
  was meant to end -- the window ADR-0064 closes.
- **Revocation by any approver.** Rejected for now (§6): a cross-principal
  administrative permission, an explicit decision if it is wanted.
- **An offline revocation against a stopped authority, or none until M6.4.**
  Rejected: a stopped authority has already fenced every approval by its
  restart; the case that matters is a running one.
- **Approver protocol version 2.** Rejected (§9).

## Owner decisions

- **OD-1** The request rate as §2: 16 per run per rolling 60 s on the
  registry's clock, every recorded request counted whatever its state,
  constants with no override. **Accepted 2026-12-01.**
- **OD-2** The repetition fault as §3-§4: the third committed explicit
  denial of one binding in one run ends the run `REAPED` with a `run_fault`
  record, its environment destroyed as a release's; expiry never counts; no
  suspension. **Accepted 2026-12-01.**
- **OD-3** The ordering as §5: every `DENY` and every revocation enters
  ADR-0064's ending section before its transaction; the fault and the
  revocation require it. **Accepted 2026-12-01.**
- **OD-4** Revocation by the grantor alone, as §6-§7, `NOT_REVOCABLE` on a
  repeat. **Accepted 2026-12-01.**
- **OD-5** The protocol as §9: version 1, `approver.revoke` added, existing
  messages unchanged; ADR-0067 §7's vocabulary amended by one attenuating
  operation. **Accepted 2026-12-01.**
- **OD-6** The client as §10: `revoke <code>` on a terminal, nothing else.
  **Accepted 2026-12-01.**
- **OD-7** Store schema 16 as §8. **Accepted 2026-12-01**, as built and
  verified; the acceptance adds no migration.
- **OD-8** The audit as §11. **Accepted 2026-12-01.**
- **OD-9** Hosted evidence before acceptance: the revocation identities in
  `authority boundary` and the production revocation and fatigue in
  `sandbox workload`, each case named. **Accepted 2026-12-01, on CI run
  46311279185's and CI #237's named cases.**

These answer ADR-0081's OD-3 (fatigue) and OD-4 (revocation); that record's
OD-1, OD-2 and OD-5 to OD-8 are unchanged by this one.

## Evidence

Local, 2026-11-29 (WSL2, Linux): see
[M6_3_1_APPROVAL_HARDENING.md](../M6_3_1_APPROVAL_HARDENING.md). Hosted, at
`2a3543c` (CI run 46311279185) and again at `01c373b` (CI #237, run
46668349455, attempt 2; its evidence jobs those of attempt 1): approval
hardening, 57 cases in 22 tests (component 54, end-to-end-fake-broker 3);
the revocation identities, 9 cases across four genuine identities; the
production hardening, 11 cases -- 3 through a real OCI environment, 8 in the
released serve, broker and trusted client where nothing ran -- across three
identities; the real-process crash matrix, 56 cases. Accepted 2026-12-01 by
the owner, OD-1 to OD-9 as written
([M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](../M6_3_2_SHUTDOWN_AUDIT_HARDENING.md)
§20).
