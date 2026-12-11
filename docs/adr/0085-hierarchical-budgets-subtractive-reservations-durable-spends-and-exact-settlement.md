# ADR-0085: Hierarchical budgets -- typed resource units, subtractive reservations, durable spends, exact settlement and no authority amplification

**Status:** Accepted · **Date:** 2026-12-07 (proposed for M6.5, built on `3bf50ab` and committed as `82de598`; revised 2026-12-10 for M6.5.1, built on `33b1be1` and committed as `b5a571a`; hosted-verified by CI #260 (run 48831410927) at `0bf010f`, whose only change after `b5a571a` is three `pyproject.toml` build requirements -- 33 of 33 jobs, its macOS `make test` run in the second attempt after the first's was cancelled unexecuted, the other jobs' evidence the first attempt's; `make test` on Linux, macOS and Windows; in `authority boundary`, 50 budget cases in 39 tests (component 7, end-to-end with a fake broker 19, isolated positive 11, multi-handle concurrency 5, property 1, structural 7), 40 DWKP refusals in two tests and 25 real-process crash cases; in `sandbox egress`, the five real-OCI `ledger-*` cases; in `release build`, seven artifacts with no budget seam; accepted 2026-12-11 on the owner's authorization, OD-1 to OD-14 as revised; no production child budget exists) · **Builds on:** [ADR-0013](0013-subagent-isolation.md) (a subagent is a run with its own budget reservation; budgets are subtractive), [ADR-0039](0039-durable-authority-state.md) (durable, fenced, audited state), [ADR-0048](0048-m5b-proxy-only-topology-and-connect-proxy.md) (`PROXY_ONLY`: the broker's CONNECT proxy and its socket byte budgets), [ADR-0050](0050-m5c-kernel-performed-net-http-ssrf-redirects-and-credential-egress.md) (`net.http`'s per-run budget, charged at each hop's intent), [ADR-0052](0052-m5d-sandboxed-process-exec.md) (the workload budget, OD-8: launches and wall-clock seconds, each workload charged its whole bound; each stream's bound), [ADR-0064](0064-f02-authority-endings-serialised-with-decided-effects.md) (authority endings serialised with decided effects), [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) (a use written with its effect's intent, in one transaction), [ADR-0036](0036-m3-authority-operations-and-the-capability-wire-form.md) (which DWKP operations exist) · **Amends:** [ADR-0039](0039-durable-authority-state.md) (store schemas 18 and 19) · **Refines:** [ADR-0013](0013-subagent-isolation.md) point 4 (what "subtractive" and "unused portions return" mean, exactly, as a ledger) · **Leaves unchanged:** DWKP and every runtime operation, the private broker protocol, the approver protocol, `AdmitRun`'s contract (no parent field), every route's own ceiling (`net.http`'s `NetBudget`, the workload budget, the `PROXY_ONLY` socket budgets and tunnel bounds, each workload's stream limit), approvals, standing grants, the orderly stop, the dependency set

> **Every admitted run gets one root budget, allocated once from the
> operator's configuration in its admission's transaction; every
> `net.http` hop, every sandboxed workload and every `PROXY_ONLY`
> environment is charged to it in its intent's transaction, at the bound
> its intent records, and never refunded.** A workload is charged its
> launch, its whole wall-clock bound and the capture capacity its two
> streams were authorised; a `PROXY_ONLY` environment is charged the whole
> upload and download allowance its broker proxy is delegated. The root is
> a second ceiling beside each route's own, never a replacement for it.
> Below a root, a child budget is reserved out of its parent's available
> balance and settled back exactly once, returning only what was never
> spent -- but no production path creates a child: no route spawns a child
> agent before the agent loop, so the hierarchy runs only in the
> authority's test builds, on the shipped schema and arithmetic. The
> runtime can neither mint, refill, reserve, settle nor report a budget:
> no DWKP operation names one.

## Context

ADR-0013 point 4 decides that budgets are subtractive: a child's
reservation comes out of the parent's remaining budget and unused portions
return on completion, so ten children cannot each receive the parent's
budget. The M6 plan's M6.5 row asks for that ledger: reservations from a
parent's remaining allocation, durable spends, settlement returning no more
than the unspent reservation, checked arithmetic, concurrency and crash
recovery, existing route bounds retained as consumers, and a record of the
units.

Five facts about the system as built constrain the design:

1. **Two routes already account resources, each with its own ceiling.**
   `net.http` (ADR-0050) charges each hop -- every redirect included -- at
   its intent against a per-run `NetBudget` (100 requests, 8 MiB out, 64 MiB
   in, 16 origins by default), computed from the durable `net_hop` rows.
   Sandboxed workloads (ADR-0052 OD-8) charge each launch its whole
   wall-clock bound against a per-run `WorkloadBudget` (100 workloads, 3 600
   s by default), computed from the durable `workload` rows. Both charge
   before anything is dispatched and refund nothing.
2. **No producer of a parent-child run exists.** `AdmitRun` has no parent
   field (ADR-0039); no route spawns or delegates to a child agent; that is
   the agent loop's, after M7. A ledger that only children could exercise
   would be an unused library; a production path that creates children
   would invent a protocol no record describes.
3. **No trusted producer of tokens or money exists.** Model and provider
   egress is M7's; a runtime-reported token count or cost is a claim, not a
   measurement.
4. **The `PROXY_ONLY` byte budgets live at the broker's socket** (ADR-0048):
   the tunnel carries at most the environment's remaining budget and closes
   past it. The authority sees no per-byte event and decides no tunnel byte
   -- but it does decide, in an intent it records before the broker is
   asked, how much each environment's proxy is delegated: the broker builds
   the proxy's two budgets once, when the environment is prepared, from
   exactly the grant the authority sends, spends them and never refills
   them (a broker restart reopens no proxy: the environment's next
   measurement fails and it is destroyed).
5. **Every ending of authority is serialised with decided effects**
   (ADR-0064): an effect already decided holds the gate; an ending waits.
   A start reaps every run an earlier incarnation left active.

A sixth fact shaped the revision (M6.5.1): **a workload's output capture
is bounded per stream.** The broker keeps the first `stream_limit` bytes of
stdout and of stderr each -- counting, but never keeping, the rest -- and
`stream_limit` is the request's bound narrowed by policy's
`max_output_bytes=N` obligation to at most `N / 2` per stream, recorded with
the workload's intent and sent to the broker as recorded.

## Decision

### 1. Dimensions and units

A budget is a vector over a closed set of eight dimensions, each its own
unit, never converted into another:

| Dimension | Unit | Producer | Charged |
|---|---|---|---|
| `net_requests` | hops | the authority's `net.http` route | 1 per hop, every redirect included |
| `net_bytes_out` | bytes | the same | the hop's request-byte bound, as its intent recorded it |
| `net_bytes_in` | bytes | the same | the hop's response-byte bound, as its intent recorded it |
| `workload_launches` | launches | the authority's workload route | 1 per launch |
| `workload_seconds` | seconds | the same | the launch's whole wall-clock bound |
| `process_output_bytes` | bytes of capture capacity | the same | twice the launch's final per-stream bound, as its intent recorded it |
| `proxy_bytes_out` | bytes of upload allowance | the authority's environment preparation | the whole upload allowance the environment's proxy is delegated |
| `proxy_bytes_in` | bytes of download allowance | the same | the whole download allowance the environment's proxy is delegated |

An unknown dimension is unrepresentable: `Dimension` is a closed enum, its
text form is parsed against the eight, and the schema refuses any other
value in a `CHECK`. No dimension is fungible with another: a hop's bytes
never pay for a launch, and the authority's `net.http` bytes and a
`PROXY_ONLY` tunnel's bytes are separate dimensions, so neither route's
budget changes and neither pays for the other -- which also means there is
no single combined network-byte cap across the two routes. One combined
capture dimension, not one per stream: both streams' bounds are the same
`stream_limit`, so their sum is one additive charge. Origins
(`NetBudget::origins`) and tunnel counts are sets or concurrency bounds, not
quantities, and stay their routes' own ceilings; tool calls, tokens and
money are not dimensions (§9, §18).

A charge is a bound, never a measurement. `process_output_bytes` counts
the capture capacity authorised -- what the broker may keep -- not what the
process produced, observed, kept, delivered or redacted; a process may write
more than it is charged, and the broker counts and discards it.
`proxy_bytes_*` count the allowance delegated to an environment, not bytes
that crossed it.

### 2. Numeric representation and hard bounds

Every amount is a non-negative integer of at most `MAX_BUDGET_UNITS` =
2^62 - 1 (`Units`, a `u64` newtype whose constructor refuses more). Stored
amounts are SQLite `INTEGER`s with `CHECK`s at the same bound. Because every
count on a line is at most its allocation and every sum the triggers take is
at most a parent's allocation, no expression the schema evaluates exceeds
2^63 - 1, so none is promoted to a floating-point value. A configured amount
past the bound is recorded at the bound -- a narrowing, never a widening;
an operator's stated run budget past it is refused at the start. In Rust,
additions and subtractions on units and vectors are checked (`checked_add`,
`checked_sub`) and refuse rather than wrap or saturate; a vector operation
is all-or-nothing across its eight dimensions. A workload's capture charge
is at most 2 x 131 072 bytes and an environment's allowance at most 16 GiB
each way, both far inside the bound. No floating-point value is used
anywhere in the ledger.

### 3. Root allocation authority

A run's root budget is allocated **once, by its admission, in its
admission's transaction**, from the operator's configuration the authority
holds:

- the three network dimensions from the server's `NetBudget`;
- the two workload dimensions from the attached sandbox configuration's
  `WorkloadBudget` (OD-8's defaults where no sandbox is attached at
  admission);
- `process_output_bytes` from `[budget] output_bytes` in the operator's
  sandbox file, or -- unstated -- `workloads x 262 144`: every workload the
  run's budget allows, each at the most both its streams can be authorised,
  so the default never refuses a launch the workload count would allow;
- `proxy_bytes_out` and `proxy_bytes_in` from `[budget]
  proxy_upload_bytes` and `proxy_download_bytes` (a `PROXY_ONLY`
  configuration only), or -- unstated -- 8 (the route's environments per
  run) times `[egress] max_upload_bytes` and `max_download_bytes`, so the
  default never refuses an environment the route's own count would allow.
  A `NO_NETWORK` configuration, or no sandbox at admission, allocates zero:
  a sandbox attached later gives an admitted run no proxy authority.

Nothing the runtime sends enters the amount; the stated keys are plain
decimal integers of at most 2^62 - 1, a proxy key in a configuration with no
egress refuses the whole file, and an unknown key refuses it too. The node
is the domain-separated hash (`direwolf.budget.node.v1`) of its run, an
empty parent and an empty key; the database holds one root per run (a
unique index), refuses a root inserted other than with its run's admission
(the run `ACTIVE`, the node's creation time its admission's), and refuses a
node allocated under any contract but this build's (`contract` 19). An
admission's replay returns the run it admitted and allocates nothing. The
audit names the provenance -- `operator-configuration` -- the contract, and
which amounts were derived rather than stated.

### 4. Reservation identity and parent-child binding

A child is reserved from an `OPEN` parent by a key unique under that parent
(1 to 128 bytes); its identity is the hash of its run, its parent and its
key. Its root, run and depth are its parent's (depth + 1); it can never be
re-parented, moved to another run or tree, or made a root -- the node's
identity columns are immutable. A reservation covers every dimension at
once, the new three included: a parent short in any one is refused whole.
A replay of a key with the same amount returns the same child and reserves
nothing; with another amount it is refused (`KeyReused`). The tree is
bounded: depth at most 3 below the root, at most 8 open children per node,
at most 64 nodes per root -- each bound a Rust constant and the same number
in the schema's trigger. Cycles are impossible: a parent exists before its
child, and identity never changes.

### 5. Conservation

Each node holds one line per dimension, with four counts:

- **A** (`allocated`) -- the amount it was given; immutable.
- **S** (`spent`) -- the sum of its own spend records.
- **C** (`delegated`) -- the sum of its `OPEN` children's allocations.
- **T** (`consumed`) -- the sum of its `SETTLED` children's S + T.

Its available balance is **F = A - S - C - T**, never stored, never below
zero: the schema's `CHECK`s hold S <= A, C <= A - S and T <= A - S - C by
subtraction, so none can overflow. For every root and every dimension,

> A_root = Σ F over the open nodes of its tree + Σ S over all its nodes.

A settled node's descendants are all settled, so its spending is counted
once, in its ancestors' T. S, C and T are kept by triggers from the records
-- a spend adds its amount to S; a child's insertion and settlement
recompute the parent's C and T -- and a direct write of any of them that
the records do not give is refused. An environment's allowance is one more
irreversible spend: the root's S, never capacity left available at the root
beside the broker's counters -- the broker holds delegated, bounded
capacity; the ledger records that it left the root.

The start recounts every line from its records, requires every node to hold
all eight dimensions, and -- since a ledger whose sums agree can still miss
a charge -- checks the charges against the effects: every spend names a
record of its node's run (a workload, a hop, an environment) at exactly
that record's bound; every workload, hop and `PROXY_ONLY` environment of a
run with a budget carries every spend its contract requires; a node
allocated before schema 19 holds its new dimensions at zero. A difference
stops the start: nothing is repaired, enlarged or synthesised.

### 6. Spend semantics

A spend is a durable, immutable record of one effect and one dimension,
from one of three sources, each spending only its own dimensions:

| Source | Names | Dimensions | Hop |
|---|---|---|---|
| `NET_HOP` | the hop's invocation | `net_*` | 1 to 6 |
| `WORKLOAD` | the workload's invocation | `workload_launches`, `workload_seconds`, `process_output_bytes` | 0 |
| `PROXY_ENVIRONMENT` | the environment (no invocation) | `proxy_bytes_out`, `proxy_bytes_in` | 0 |

It is written **in its effect's intent's transaction, after the intent's
row**, on the run's root: the database refuses a spend on a node that is
not `OPEN`, on a run that is not `ACTIVE`, or on no open intent of that run
(a `net_hop` in `INTENT`, a `workload` in `LAUNCHING`, a `PROXY_ONLY`
`environment` in `PREPARING`) -- and, since schema 19, refuses one whose
amount is not exactly that intent's recorded bound: a launch 1, its
`wall_clock_s`, `2 * stream_limit`; a hop's request 1, its `charge_out`, its
`charge_in`; an environment's recorded upload and download allowance. An
intent's existence never admits an arbitrary amount. A zero spend is not
recorded; a second spend for the same effect and dimension is refused (one
per intent, hop and dimension, or per environment and dimension); a spend
that would overdraw a line is refused by its `CHECK`. A spend is never
updated, deleted or refunded.

### 7. Settlement semantics

A child settles once, `OPEN` to `SETTLED`, irreversibly, and only after
every child of its own has settled. Settlement returns **A - S - T** of the
child -- exactly what was never spent below it -- to its parent's
available balance: the parent's C falls by the child's A and its T rises by
the child's S + T, so the parent gains at most what it reserved. A root
never settles: it has no parent to return to. Nothing reopens a settled
node, and nothing changes its lines afterwards. Capture capacity and
allowances charged below a child stay consumed after its settlement, as
every spend does.

### 8. Unknown outcomes and conservative charging

Every charge is taken at intent, before dispatch, at the bound the intent
recorded: a hop's request and response bounds; a workload's launch, whole
wall-clock bound and both streams' final capture bound; an environment's
whole delegated allowance. An effect whose outcome is `FAILED`, `UNKNOWN`,
interrupted by a crash or ended early keeps its whole charge -- a workload
that printed nothing, one stream or a truncated stream; an environment the
broker refused, whose answer never came, that was destroyed, or whose
tunnels moved nothing -- and nothing is measured back, refunded or
re-dispatched. The broker's traffic counters are audit telemetry, never an
instruction to restore capacity. A refundable measured scheme needs a
trusted measurement the authority does not have and is not built; the
conservative over-charge is deliberate.

A preparation or launch refused before its intent's transaction commits
leaves no charge: the charge and the intent are one transaction.

### 9. Time and rollover

A budget is a finite lifetime balance of its run. It has no window, no
rollover and no clock: no day, restart or clock change refills it. A daily
or principal-wide quota would be a trusted allocation of a new period's
capacity -- a new root policy, not a settlement -- and is not decided here.
A standing grant's daily use count (ADR-0084) is not a budget window.

### 10. Current route integration

| Route | The route's own ceiling (kept) | The ledger |
|---|---|---|
| `net.http` | `NetBudget`, from `net_hop` rows | asked before resolution (both must fit); charged per hop in the hop's intent transaction |
| `process.exec` in a sandbox | `WorkloadBudget`, from `workload` rows; each stream's bound | asked in the launch's decision at the final policy-narrowed stream bound, before any approval or grant is settled or spent; charged -- launch, wall clock, capture capacity -- in the launch's intent transaction |
| `PROXY_ONLY` environment preparation | the broker's socket byte budgets, the tunnel count, destination grants, the IP guard, SNI, F-17's per-workload decisions | asked before the environment's intent is recorded; the whole allowance charged in the preparation's intent transaction, before the broker is asked; an environment the root cannot fund is never recorded or prepared |
| `PROXY_ONLY` tunnels | the broker's socket byte budgets | not per tunnel: the authority decides no tunnel byte; each environment's allowance is charged once, at its preparation |
| filesystem tools, `secret.use`, host `process.exec` | none of quantity | not integrated: no resource dimension is defined |

The ledger is **an independent second ceiling**: a request the route's
budget allows is refused (`BUDGET_EXHAUSTED`) when the root -- or, in test
builds, a child holding the root's balance -- cannot cover it, and a
request the ledger allows is still refused by the route's own budget. The
refusal is the route's existing one, before anything is resolved, launched
or recorded; a launch whose environment the root cannot fund is refused
`BUDGET_EXHAUSTED`, never prepared in another topology. A funded
environment is not an authorised destination and a funded tunnel is not an
approved network effect: no budget check turns a denied egress decision
into an allowed one. The grant the broker receives is the one the
preparation recorded and charged -- the same value, sent once -- and a
workload starting in it delegates no new allowance.

### 11. Admission and authority-ending integration

The root is written in the admission's transaction; a failed admission
leaves none. Every ending of a run's authority -- release, lease end or
takeover, revocation, reaping, the repetition fault, a start's reaping --
moves the run out of `ACTIVE`, and from then on the database refuses every
spend and reservation on its budget: a preparation racing its run's
release is either charged before the ending or refused and charged
nothing. The ending neither returns committed spends, nor releases the
remaining balance to anyone, nor re-creates a root: the lines stay as they
were, the record of what the run consumed. An environment's cleanup or
destruction returns nothing. An open child of an ended run may still be
settled -- accounting completes, authority does not resume -- and settlement
returns only unspent capacity to a parent that can no longer spend it.
Charges are taken inside the routes' existing transactions, under
ADR-0064's gate, so no new lock order exists; no new in-run concurrency is
created, and the orderly stop (ADR-0083) admits no new preparation or
launch after its cutoff.

The lifecycle vocabulary is the smallest that fits: a node is `OPEN` or
`SETTLED`. "No longer usable" is the run's state, not the node's, so a
`REVOKED` or `CLOSING` node state would duplicate the run's and could
disagree with it.

### 12. Store schemas 18 and 19, and migration

Schema 18 adds `budget_node`, `budget_line` and `budget_spend`, their
`CHECK`s, unique keys and triggers: nothing deleted, identity and
allocations immutable, lines opened empty and only with their node, counts
equal to their records, a child reserved only from an open parent of its
tree within its bounds, a settlement once and after its children, a spend
only on its open intent. The migration from 17 creates the tables and
allocates nothing: a run admitted before schema 18 has no root, so a charge
on it is refused (the route refuses `BUDGET_EXHAUSTED`, the ledger's
`charge` fails closed), and every such run is reaped by the same start
anyway. Existing `net_hop` and `workload` rows keep counting against their
routes' own budgets; nothing is charged retroactively.

Schema 19 (M6.5.1):

- the environment records the allowance its proxy is delegated
  (`egress_upload_bytes`, `egress_download_bytes`): required for every
  `PROXY_ONLY` environment inserted from now on, absent for `NO_NETWORK`,
  immutable;
- a node records the contract it was allocated under (`contract`): 18 for
  every node an older store held, 19 for every node allocated from now on,
  immutable;
- `budget_line` and `budget_spend` are rebuilt with the eight dimensions,
  the third source and the spend's environment, by copying every row out,
  recreating both tables, copying every row back before any trigger exists,
  then recreating their triggers; every older node gets a line of each new
  dimension allocated **zero**;
- the spend trigger compares each amount with its intent's recorded bound.

The migration is one transaction: forward only, a later version refused, a
failure leaving the store as it was. It creates no capacity: an older run
keeps exactly its rows, gains zero of each new dimension, and is reaped by
the start that migrates it; no historical capture or proxy use is
reconstructed -- schema 18 never recorded any -- and an older `PROXY_ONLY`
environment keeps no recorded allowance and owes no charge.

### 13. Restart and crash recovery

Every window -- before a root, a spend, a child or a settlement is
written, before and after its commit, before a charged workload is
dispatched, before and after an environment's allowance is charged, after
its intent commits and before the broker is asked, after the broker
answered and before the outcome is recorded, and each migration's -- recovers
to the state its transaction reached: nothing half-written, nothing
re-minted, nothing refunded, nothing prepared or launched again. The start
verifies the ledger against its records and its effects before serving.

### 14. Audit provenance

Four records, each in the transaction it describes: `budget.allocated`
(node, run, origin `ADMISSION`, provenance `operator-configuration`, the
contract, the eight amounts, which amounts were derived), `budget.spent`
(node, run, source, its invocation or environment, hop, the charge, and its
basis: `intent-bounds` for a hop, `intent-bounds-and-authorised-capture-capacity`
for a workload, `delegated-allowance` for an environment -- never a measured
quantity), and -- in test builds only -- `budget.reserved` and
`budget.settled` (the child, its parent, root, run, the amounts reserved,
returned and consumed). No record carries output, a payload or a secret.

### 15. Protocol: deliberately absent

No DWKP operation allocates, reserves, settles, refunds or reports a
budget, and no member of any request asserts an amount, a parent, a spend,
a refund, a usage, a token count, a cost, a capture capacity, a proxy
allowance, what either was charged, or a top-up: each is undecodable before
the state layer. A runtime still asks a stream bound and an effect, as
before -- a request, narrowed by policy and charged from the authority's
own record. The runtime cannot mint or refill authority over resources. The
private broker protocol is unchanged: the grant it already carried is the
allowance charged.

### 16. Architecture boundaries

- **TX081** -- only the ledger writes `budget_node`, `budget_line` and
  `budget_spend` (`state/budget.rs`, the schema's triggers, and the tests'
  raw writes the tables must refuse).
- **TX082** -- the hierarchy (`reserve_child_budget`,
  `settle_child_budget`, `charge_budget_node`, `BudgetRefused`) is named
  only by the ledger and its tests; each is `#[cfg(test)]`, and the release
  scan finds none of them in a shipped artifact.
- **TX083** -- only the admission and the three intents -- a hop's, a
  workload's, a `PROXY_ONLY` environment's preparation -- reach the
  ledger's allocation, charge and ceiling.
- **TX084** -- only the preparation records an environment's allowance;
  only the schema and the ledger's start check read it.

### 17. Required security evidence

Each case once, at its level: the units, vector, capture and allowance
charges and the run budgets' configuration (component); the root at
admission and its replay, the routes' charges -- a workload's capture at
its policy-narrowed bound, an environment's allowance before its
preparation is sent and as the broker is told it -- their exhaustion, their
independence, their outcomes, reuse, recreation and `NO_NETWORK` (end to end
on a real authority and store, a fake broker); reservations, replay,
nested settlement, terminal settlement, the bounds, the hierarchy as a
ceiling for each route and an approval not spent on a budget refusal
(isolated positive, test builds); the database's own refusals and a spend
at anything but its bound; generated sequences over all eight dimensions
against an independent model (property); the last unit under contention,
a spend racing a settlement, racing preparations and a preparation racing
its run's release (separate handles); a restart that refills nothing, a
forged count or a missing charge that stops the start, both migrations
(structural); real-process crash windows; the real-OCI ledger cases through
the released broker; the runtime's DWKP door; release separation; a
mutation review.

### 18. Future integration

The agent loop's child runs will reserve from their parent's node by the
same reservation and settle by the same settlement, once a production
producer and its protocol are decided by their own record. M7's model
egress will need dimensions for input tokens, output tokens and a
fixed-scale amount of one named currency (integer minor units; no
conversion; no floating point), reserved at a conservative ceiling before
dispatch and settled only from a trusted, bounded usage report. Neither is
decided here. Adding a dimension is a schema change of the same kind as
schema 19's: older nodes allocated zero of it.

## Consequences

- A run cannot consume more of any integrated dimension than its root
  holds, whatever its routes' own ceilings say, and no number of children
  can hold more than their parent had.
- Every committed charge survives every crash, restart, ending and
  settlement; a forged count or a missing charge stops the authority rather
  than being repaired.
- With default configuration the root equals the routes' own budgets --
  and the new dimensions' defaults are derived so as never to refuse what
  the routes' counts allow -- so production behaviour is unchanged until an
  operator states a tighter run budget or a child holds part of a root; the
  gain is the durable, verified, audited record, the operator's new run
  ceilings and the hierarchy's tested foundation.
- A launch whose environment the root cannot fund is refused
  `BUDGET_EXHAUSTED` rather than `ENVIRONMENT_UNAVAILABLE`.
- An admission writes two audit records instead of one; a `PROXY_ONLY`
  preparation one more (`budget.spent`).

## Residuals

- **No production child.** The hierarchy is exercised only in test builds;
  ADR-0013's subagent budgets are not live until the agent loop.
- **No per-tunnel mediation.** The authority charges each environment's
  allowance once; within it, the broker's socket budgets remain the only
  per-byte control.
- **No combined network cap.** `net.http` bytes and `PROXY_ONLY` bytes are
  separate dimensions; no one number bounds both.
- **No tool-call, token or money dimension.**
- **Conservative over-charge.** A hop charged its bounds, a workload its
  whole wall clock and both streams' capacity, an environment its whole
  allowance -- each consumes more of the ledger than it used.
- **Host `process.exec` is not integrated.** No production path enables it.
- **One root per run, from configuration.** No principal-wide or daily
  allocation exists.

## Alternatives considered

- **Replace the routes' budgets with the ledger.** Rejected: the routes'
  budgets are accepted contracts with hosted evidence; a second ceiling adds
  a guard without weakening one.
- **A production child protocol now (`AdmitRun` with a parent).** Rejected:
  no producer exists, and the contract would be decided without one.
- **Measured, refundable charges** -- of output by bytes printed, of an
  environment by bytes tunnelled. Rejected: no trusted measurement exists;
  a refund on an unproven count is a self-minting path.
- **Reusing `net_bytes_*` for `PROXY_ONLY`.** Rejected: it would change
  `NetBudget`'s accepted meaning and let one route's traffic exhaust the
  other's.
- **One capture dimension per stream.** Rejected: both streams share one
  bound; two dimensions would double the configuration for no separate
  ceiling.
- **Per-tunnel authority mediation.** Rejected here: the authority is not
  on the tunnel's path; charging the delegated allowance up front is honest
  about what it decides.
- **Stored available balances.** Rejected: a stored F can drift; F derived
  from four counts the triggers keep equal to their records cannot.
- **`REVOKED`/`CLOSING` node states.** Rejected: they duplicate the run's
  state and could disagree with it (§11).
- **Saturating arithmetic.** Rejected: saturation silently changes an
  amount; a refusal does not.

## Revision history

**Original (M6.5, 2026-12-07).** Five dimensions; two sources (`NET_HOP`,
`WORKLOAD`); schema 18; `PROXY_ONLY` bytes and process output recorded as
residuals ("not integrated", "not a dimension"); OD-12 recommended deciding
`PROXY_ONLY` separately. Its evidence -- 26 cases in 21 tests, 28 DWKP
cases, 16 crash windows, a 56-mutant review -- was run against schema 18
and is recorded in [M6_5_IMPLEMENTATION.md](../M6_5_IMPLEMENTATION.md) as it
was.

**Revision 1 (M6.5.1, 2026-12-10).** Scope: the two residuals named above,
and nothing else -- not tool calls, tokens, money, principal-wide or daily
allocations, a production child or per-tunnel mediation. Revised: OD-1
(eight dimensions), OD-2 (the new charges' bounds), OD-3 (the new
dimensions' trusted sources and defaults), OD-4 (reservations across the
eight), OD-5 (the start's check of required charges), OD-6 (the third
source; a spend only at its intent's bound), OD-8 (no refund of capture
capacity or allowance), OD-11 (schema 19), OD-12 (the two integrations),
OD-13 (the new claims refused), OD-14 (TX083 widened, TX084, the new
evidence). Unchanged: OD-7, OD-9, OD-10. Compatibility: the store migrates
to 19 forward only; a launch past its run's capture capacity, or one whose
environment the run cannot fund, is refused `BUDGET_EXHAUSTED`; the derived
defaults refuse nothing the routes' counts allow; DWKP and the private
broker protocol are unchanged. Its evidence -- against schema 19 -- is in
[M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](../M6_5_1_RESOURCE_BUDGET_INTEGRATION.md).

**Acceptance (2026-12-11).** OD-1 to OD-14 accepted as revised, after the
hosted evidence of the revised contract passed (CI #260 at `0bf010f`, its
production sources `b5a571a`'s). No decision was altered in accepting it;
the contract text above is the one built, revised and verified. The record
of the acceptance and its evidence is
[M6_5_FORMAL_CLOSEOUT.md](../M6_5_FORMAL_CLOSEOUT.md).

## Owner decisions

Each was proposed with the answer "accept". The owner accepted all fourteen
on 2026-12-11, as revised for M6.5.1, after the hosted evidence below
passed -- and with them the revision's package as
[M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](../M6_5_1_RESOURCE_BUDGET_INTEGRATION.md)
states it: A, the eight dimensions (OD-1, OD-2); B, capture capacity (OD-8,
OD-12); C, the `PROXY_ONLY` allowance (OD-6, OD-8, OD-12); D, the
independent ceilings (OD-12); E, no refunds (OD-6 to OD-8); F, the
migration (OD-11); G, the operator's configuration (OD-2, OD-3); H, the
protocols (OD-13); I, the evidence (OD-14).

### OD-1: Budget dimensions and units

**Exact contract.** Eight closed dimensions -- `net_requests` (hops),
`net_bytes_out`, `net_bytes_in` (bytes), `workload_launches` (launches),
`workload_seconds` (seconds), `process_output_bytes` (bytes of capture
capacity), `proxy_bytes_out`, `proxy_bytes_in` (bytes of delegated
allowance) -- each its own unit, none convertible (§1). Revised in M6.5.1
from the original five. **Alternatives considered.** A single abstract
"cost" unit; one capture dimension per stream; the proxy charged to
`net_bytes_*`; tool-call, token and money dimensions now. **Security
rationale.** A closed set has no dimension a caller can name into
existence; no conversion means no exchange-rate path to amplify one
resource with another; separate proxy dimensions keep `NetBudget`'s
meaning. **Compatibility impact.** None on any protocol; schema 19's `CHECK`
lists the eight; no combined network cap exists. **Implementation
location.** `state/budget.rs` (`Dimension`), schemas 18 and 19.
**Supporting evidence.** `vector-closed-dimensions`, `database-refusals`,
`schema-bounds-are-the-ledgers`, `process-output-charge-bounds`,
`proxy-allowance-charge-bounds`. **Remaining limitations.** No tool-call,
token or money dimension; no combined network cap. **Recommended owner
decision.** Accept the eight. **Accepted 2026-12-11.**

### OD-2: Numeric representation and checked arithmetic

**Exact contract.** Non-negative integers at most 2^62 - 1, checked in
Rust, the same bound in SQL `CHECK`s; configured amounts past it recorded
at it, stated run budgets past it refused; vector operations
all-or-nothing across eight dimensions; a workload's capture charge at most
2 x 131 072 bytes and an allowance at most 16 GiB each way; no floating
point (§2). **Alternatives considered.** Full `u64`; saturating arithmetic;
decimals. **Security rationale.** The bound keeps every schema expression
within SQLite's integer range, so no comparison is made on a promoted real;
a refusal never silently changes an amount. **Compatibility impact.** None.
**Implementation location.** `Units`, `PerDimension`, `Vector`,
`workload_charge`, `proxy_allowance_charge` in `state/budget.rs`;
`with_run_resources` in `sandbox.rs`; the schemas. **Supporting evidence.**
`units-bounds-checked`, `database-refusals` (an amount of 2^62 refused),
`process-output-charge-bounds`, `proxy-allowance-charge-bounds`,
`run-resources-configured-or-derived`, `property-conservation`. **Remaining
limitations.** None known. **Recommended owner decision.** Accept. **Accepted 2026-12-11.**

### OD-3: Trusted root allocation

**Exact contract.** One root per run, allocated by its admission in its
admission's transaction from the operator's `NetBudget`, workload budget
and -- M6.5.1 -- `[budget] output_bytes`, `proxy_upload_bytes`,
`proxy_download_bytes`, or their derived defaults (`workloads x 262 144`;
8 x each environment's allowance; zero for `NO_NETWORK` or no sandbox at
admission); provenance `operator-configuration`, the contract and the
derived amounts audited; a replay allocates nothing; the database refuses
a root other than its admission's and a node under another contract (§3).
**Alternatives considered.** A runtime-requested amount; a root created
lazily at first spend; a per-principal pool; a fixed constant for the new
dimensions. **Security rationale.** The only producer of authority over
resources is the operator's configuration; nothing the runtime sends, no
later attachment and no broker report can mint it; the derived defaults are
bounded by the routes' own counts. **Compatibility impact.** An admission
writes one more audit record (`budget.allocated`); existing sandbox files
are valid unchanged; three optional keys. **Implementation location.**
`state/admission.rs` (`persist`), `budget::root_allocation`,
`budget::allocate_root`, `sandbox/operator.rs`, the `budget_root_admitted`
and `budget_node_contract` triggers. **Supporting evidence.**
`root-allocated-at-admission`, `admission-replay-allocates-nothing`,
`root-allocation-from-configuration`, `run-resources-configured-or-derived`,
`no-network-no-proxy-authority`, the `allocate-*` crash cases.
**Remaining limitations.** A sandbox attached after admission changes
nothing of the root. **Recommended owner decision.** Accept, with the
derived defaults. **Accepted 2026-12-11.**

### OD-4: Parent-child reservation and topology

**Exact contract.** A child reserved from an open parent's available
balance, all eight dimensions at once, by a key unique under its parent;
its identity hashed from run, parent and key; immutable binding; depth <= 3,
open children <= 8, nodes per root <= 64; same-amount replay returns the
child, another amount is refused (§4). **Alternatives considered.**
Unbounded fan-out; caller-chosen child ids. **Security rationale.** A
reservation subtracts before it exists, so fan-out cannot amplify, in any
dimension; bounds keep the ledger's own cost finite. **Compatibility
impact.** None: no production producer. **Implementation location.**
`reserve_child_budget` (`#[cfg(test)]`), the `budget_child_reserved` and
`budget_line_reserved` triggers. **Supporting evidence.**
`reservation-subtractive`, `reservation-replay`, `topology-bounds`,
`concurrent-last-unit`, `concurrent-last-new-dimension-unit`,
`mixed-dimension-reservation`, `output-hierarchy-ceiling`,
`proxy-hierarchy-ceiling`. **Remaining limitations.** Test builds only.
**Recommended owner decision.** Accept the contract; the production
producer is a later record's. **Accepted 2026-12-11.**

### OD-5: Conservation invariant and journal model

**Exact contract.** Per line A, S, C, T with F = A - S - C - T >= 0;
S, C and T equal to their records, kept by triggers; A_root = Σ F(open) +
Σ S(all), for all eight dimensions; an environment's allowance an
irreversible spend; the start's verification of counts, of eight lines per
node, and -- M6.5.1 -- of every required charge at its effect's bound (§5).
**Alternatives considered.** Stored available balances; an append-only
journal with no counts; a sums-only check. **Security rationale.** Counts
checked against records at every write and every start cannot drift
silently, and a charge missing from a consistent ledger is found too.
**Compatibility impact.** A start refuses to serve a ledger whose counts or
charges differ from its records. **Implementation location.** The schemas;
`budget::verify` in `begin_incarnation`. **Supporting evidence.**
`property-conservation` (64 generated sequences over eight dimensions
against an independent model), `forged-count-fails-start`,
`uncharged-effect-fails-start`, `database-refusals`. **Remaining
limitations.** A forged store stops the authority; repair is an operator's
restore. **Recommended owner decision.** Accept. **Accepted 2026-12-11.**

### OD-6: Durable spend and intent linkage

**Exact contract.** A spend per effect and dimension, from one of three
sources -- `NET_HOP`, `WORKLOAD`, `PROXY_ENVIRONMENT` (keyed by its
environment, with no invocation) -- written in its intent's transaction
after the intent's row, on an open node of an active run and an open intent
of that run, at exactly that intent's recorded bound; one per effect and
dimension; immutable; never refunded (§6). **Alternatives considered.**
Charging at outcome; a separate transaction; an environment's charge keyed
by a minted invocation. **Security rationale.** Neither the intent nor its
charge commits without the other, so no effect runs uncharged, no charge
exists without its effect's record, and no direct write can charge an
arbitrary amount. **Compatibility impact.** None on the routes' answers.
**Implementation location.** `budget::charge`, `net_http/ledger.rs`
(`record_hop`), `workload.rs` (`record_intent`), `environment.rs`
(`begin_prepare`), the `budget_spend_on_its_intent` trigger. **Supporting
evidence.** `net-hop-charged-at-intent`, `workload-charged-at-intent`,
`workload-replay-charged-once`, `spend-at-its-intents-bound`,
`proxy-allowance-charged-at-preparation`, the `charge-*` and `proxy-*` crash
cases. **Remaining limitations.** None known. **Recommended owner
decision.** Accept. **Accepted 2026-12-11.**

### OD-7: Settlement and terminal transitions

**Exact contract.** `OPEN` to `SETTLED`, once, after every own child;
returns exactly A - S - T to the parent; a root never settles; nothing
reopens (§7, §11). Unchanged by M6.5.1. **Alternatives considered.**
`REVOKED` and `CLOSING` states; settlement with live children. **Security
rationale.** A settled node cannot return capacity twice or after its
descendants spend it. **Compatibility impact.** None. **Implementation
location.** `settle_child_budget` (`#[cfg(test)]`), the
`budget_node_settles_once` and `budget_node_settled` triggers. **Supporting
evidence.** `nested-settlement`, `settlement-terminal`, `spend-settle-race`,
`mixed-dimension-reservation`, the `settle-*` crash cases. **Remaining
limitations.** Test builds only. **Recommended owner decision.** Accept. **Accepted 2026-12-11.**

### OD-8: Unknown outcomes and conservative charging

**Exact contract.** Charged at intent at the intent's bounds -- capture
capacity at both streams' final bound, an environment's whole delegated
allowance -- and kept whatever the outcome: empty or truncated output,
failure, `UNKNOWN`, destruction, a broker report of less traffic, a restart
(§8). **Alternatives considered.** Refunds on `FAILED`; measured
settlement of output or tunnel bytes. **Security rationale.** An uncertain
effect may have consumed its whole bound; a refund would mint capacity on
an unproven claim. **Compatibility impact.** None: the routes already
charged so. **Implementation location.** The charge points (OD-6).
**Supporting evidence.** `unknown-outcome-keeps-charge`,
`charge-before-dispatch`, `output-charge-kept-every-outcome`,
`proxy-failure-keeps-charge`, `proxy-recreation-no-refill`, the `proxy-*`
crash cases. **Remaining limitations.** Over-charge for effects that used
less. **Recommended owner decision.** Accept. **Accepted 2026-12-11.**

### OD-9: Time, rollover and future monetary semantics

**Exact contract.** A finite lifetime balance per run; no window, no
rollover, no clock; tokens and money only as future dimensions with a
trusted producer, a named currency in integer minor units and no
conversion (§9, §18). Unchanged by M6.5.1. **Alternatives considered.**
Daily quotas now. **Security rationale.** No clock change or restart can
refill a balance; no untrusted usage report is ever a charge.
**Compatibility impact.** None. **Implementation location.** None (no
window exists). **Supporting evidence.** `restart-refills-nothing`.
**Remaining limitations.** No principal-wide or daily allocation.
**Recommended owner decision.** Accept. **Accepted 2026-12-11.**

### OD-10: Authority-ending and lifecycle

**Exact contract.** An ended run's budget refuses every spend and
reservation; nothing is returned, released or re-created; an open child
may still settle; charges stay under ADR-0064's gate (§11). Unchanged by
M6.5.1, whose preparation charge takes the same gate. **Alternatives
considered.** Settling every node at the run's end; releasing a revoked
run's balance. **Security rationale.** An ending that returned or released
capacity would be an amplification path; one that blocked accounting would
lose consumption. **Compatibility impact.** None on the endings themselves.
**Implementation location.** The spend and reservation triggers
(`r.state = 'ACTIVE'`). **Supporting evidence.** `restart-refills-nothing`,
`database-refusals` (a spend on an ended run), `settlement-terminal`,
`preparation-racing-release`. **Remaining limitations.** None known.
**Recommended owner decision.** Accept. **Accepted 2026-12-11.**

### OD-11: Schema and legacy migration

**Exact contract.** Schema 18 as §12, allocating nothing; schema 19 as
§12 -- the environment's allowance, the node's contract, the rebuilt line
and spend tables, every older node's new lines allocated zero -- one
transaction, forward only, charging nothing retroactively and
reconstructing no historical use. **Alternatives considered.**
Back-filling roots or new-dimension allocations for existing runs; `ALTER`
in place (SQLite cannot change a `CHECK`); renaming rebuilt tables.
**Security rationale.** A back-filled allocation would mint authority for a
run that had already consumed some. **Compatibility impact.** A store
migrates forward only; the downgrade is not supported. **Implementation
location.** `state/schema.rs` (`SCHEMA_V18`, `SCHEMA_V19`). **Supporting
evidence.** `migration-allocates-nothing`,
`schema-19-migration-preserves-history`, the `migration-*` and
`migration-19-*` crash cases,
`version_18_migrates_a_version_17_store_and_allocates_nothing`,
`version_19_migrates_a_version_18_store_and_allocates_nothing`.
**Remaining limitations.** None known. **Recommended owner decision.**
Accept. **Accepted 2026-12-11.**

### OD-12: Current production route integration

**Exact contract.** `net.http`, sandboxed workloads -- with their capture
capacity at the final policy-narrowed bound -- and `PROXY_ONLY` environment
preparation -- with its whole allowance before the broker is asked --
asked and charged as §10; the routes' own ceilings and every egress control
kept; a launch whose environment the root cannot fund refused
`BUDGET_EXHAUSTED`; filesystem tools, `secret.use` and host `process.exec`
not integrated. **Alternatives considered.** Per-tunnel authorisation;
charging at each workload's start; measured settlement of tunnel bytes.
**Security rationale.** Only routes with an intent the authority records can
be charged honestly; the allowance the broker is delegated is exactly what
was charged, so no environment holds capacity its run never paid for; a
funded environment is never an authorised destination. **Compatibility
impact.** A request either ceiling refuses is refused with the route's
existing refusal. **Implementation location.** `net_http/ledger.rs`,
`workload.rs`, `environment.rs`, `workload_route.rs`. **Supporting
evidence.** `route-ceiling-independent`, `output-ceiling-independent`,
`output-charged-at-policy-narrowed-bound`,
`output-exhaustion-refuses-launch`,
`output-approval-not-spent-on-refusal`,
`proxy-allowance-charged-at-preparation`,
`authority-broker-allowance-consistent`,
`proxy-environment-reuse-charged-once`,
`proxy-exhaustion-refuses-preparation`, `no-network-no-proxy-authority`,
the real-OCI `ledger-*` cases, `workload-hierarchy-ceiling`,
`net-hierarchy-ceiling`, `approval-budget-integrity`. **Remaining
limitations.** As the residuals. **Recommended owner decision.** Accept
both integrations. **Accepted 2026-12-11.**

### OD-13: Runtime protocol and test-only hierarchy boundary

**Exact contract.** No DWKP budget operation or claim -- the new
dimensions' capacity, allowances, charges and top-ups included; the
hierarchy `#[cfg(test)]`, named by tests alone, absent from release
artifacts; the private broker protocol unchanged (§15, §16).
**Alternatives considered.** A runtime-visible remaining-budget query.
**Security rationale.** The runtime is untrusted; nothing it sends can
mint, refill or report usage. **Compatibility impact.** None.
**Implementation location.** `dwk-proto` (unchanged), `state/budget.rs`,
TX082. **Supporting evidence.** The 40 DWKP cases; the release separation
scan. **Remaining limitations.** None known. **Recommended owner
decision.** Accept. **Accepted 2026-12-11.**

### OD-14: Audit, architecture and evidence requirements

**Exact contract.** The four audit records with their provenance, contract
and basis (§14); TX081 to TX084; the evidence of §17 in CI
(`budget-ledger-evidence`, `budget-ledger-crash-evidence`,
`budget-ledger-separation`, the real-OCI `ledger-*` cases in
`sandbox-egress-evidence`) and the local mutation review. **Alternatives
considered.** No separate budget audit. **Security rationale.** Every
allocation and spend is attributable and chained; each guard is shown to be
needed. **Compatibility impact.** Two audit records per admission; one per
`PROXY_ONLY` preparation. **Implementation location.** `state/audit.rs`,
`architecture.toml`, `scripts/dw.py`, the CI workflow. **Supporting
evidence.** The evidence tasks and the mutation review
([M6_5_IMPLEMENTATION.md](../M6_5_IMPLEMENTATION.md),
[M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](../M6_5_1_RESOURCE_BUDGET_INTEGRATION.md)).
**Remaining limitations.** The mutation review is local. **Recommended
owner decision.** Accept once the hosted evidence passes. **Accepted 2026-12-11.**

## Evidence

Local evidence and its counts are in
[M6_5_IMPLEMENTATION.md](../M6_5_IMPLEMENTATION.md) (schema 18, as run) and
[M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](../M6_5_1_RESOURCE_BUDGET_INTEGRATION.md)
(schema 19). Hosted evidence of the revised contract passed on CI #260
(run 48831410927) at `0bf010f`, whose production sources are `b5a571a`'s:
`make budget-ledger-evidence` and `make budget-ledger-crash-evidence` in
the authority boundary job, `make budget-ledger-separation` in the release
build job, `make sandbox-egress-evidence` with its five `ledger-*` cases,
and `make test` on Linux, macOS and Windows -- 33 of 33 jobs, the macOS
`make test` in the run's second attempt, the rest in its first. CI #259 at
`b5a571a` ran every job but the macOS `make test`, cancelled unexecuted.
The record is [M6_5_FORMAL_CLOSEOUT.md](../M6_5_FORMAL_CLOSEOUT.md).

## Revisit if

- A production producer of child runs is designed (the agent loop).
- M7 brings a trusted producer of token or provider-cost usage.
- `PROXY_ONLY` gains a per-tunnel, authority-visible accounting boundary.
- A principal-wide or daily allocation, or one combined network cap, is
  wanted.
