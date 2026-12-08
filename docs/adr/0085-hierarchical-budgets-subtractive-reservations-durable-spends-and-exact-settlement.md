# ADR-0085: Hierarchical budgets -- typed resource units, subtractive reservations, durable spends, exact settlement and no authority amplification

**Status:** Proposed · **Date:** 2026-12-07 (proposed for M6.5; built locally on `3bf50ab`, hosted evidence pending; its decisions are the owner's, OD-1 to OD-14 below) · **Builds on:** [ADR-0013](0013-subagent-isolation.md) (a subagent is a run with its own budget reservation; budgets are subtractive), [ADR-0039](0039-durable-authority-state.md) (durable, fenced, audited state), [ADR-0050](0050-m5c-kernel-performed-net-http-ssrf-redirects-and-credential-egress.md) (`net.http`'s per-run budget, charged at each hop's intent), [ADR-0052](0052-m5d-sandboxed-process-exec.md) (the workload budget, OD-8: launches and wall-clock seconds, each workload charged its whole bound), [ADR-0064](0064-f02-authority-endings-serialised-with-decided-effects.md) (authority endings serialised with decided effects), [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) (a use written with its effect's intent, in one transaction), [ADR-0036](0036-m3-authority-operations-and-the-capability-wire-form.md) (which DWKP operations exist) · **Amends:** [ADR-0039](0039-durable-authority-state.md) (store schema 18) · **Refines:** [ADR-0013](0013-subagent-isolation.md) point 4 (what "subtractive" and "unused portions return" mean, exactly, as a ledger) · **Leaves unchanged:** DWKP and every runtime operation, the private broker protocol, the approver protocol, `AdmitRun`'s contract (no parent field), every route's own ceiling (`net.http`'s `NetBudget`, the workload budget, the `PROXY_ONLY` socket budgets, each workload's stream limit), approvals, standing grants, the orderly stop, the dependency set

> **Every admitted run gets one root budget, allocated once from the
> operator's configuration in its admission's transaction; every
> `net.http` hop and every sandboxed workload is charged to it in its
> intent's transaction, at the bound its intent was charged, and never
> refunded.** The root is a second ceiling beside each route's own, never a
> replacement for it. Below a root, a child budget is reserved out of its
> parent's available balance and settled back exactly once, returning only
> what was never spent -- but no production path creates a child: no route
> spawns a child agent before the agent loop, so the hierarchy runs only in
> the authority's test builds, on the shipped schema and arithmetic. The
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
   past it. The authority sees no per-byte event and decides no tunnel byte.
5. **Every ending of authority is serialised with decided effects**
   (ADR-0064): an effect already decided holds the gate; an ending waits.
   A start reaps every run an earlier incarnation left active.

## Decision

### 1. Dimensions and units

A budget is a vector over a closed set of five dimensions, each its own
unit, never converted into another:

| Dimension | Unit | Producer | Charged |
|---|---|---|---|
| `net_requests` | hops | the authority's `net.http` route | 1 per hop, every redirect included |
| `net_bytes_out` | bytes | the same | the hop's request-byte bound, as its intent recorded it |
| `net_bytes_in` | bytes | the same | the hop's response-byte bound, as its intent recorded it |
| `workload_launches` | launches | the authority's workload route | 1 per launch |
| `workload_seconds` | seconds | the same | the launch's whole wall-clock bound |

An unknown dimension is unrepresentable: `Dimension` is a closed enum, its
text form is parsed against the five, and schema 18 refuses any other value
in a `CHECK`. No dimension is fungible with another: a hop's bytes never pay
for a launch. Origins (`NetBudget::origins`) are a set, not a quantity, and
stay the route's own ceiling; tool calls, tokens, money and process output
are not dimensions in M6.5 (§9, §10, §18).

### 2. Numeric representation and hard bounds

Every amount is a non-negative integer of at most `MAX_BUDGET_UNITS` =
2^62 - 1 (`Units`, a `u64` newtype whose constructor refuses more). Stored
amounts are SQLite `INTEGER`s with `CHECK`s at the same bound. Because every
count on a line is at most its allocation and every sum the triggers take is
at most a parent's allocation, no expression the schema evaluates exceeds
2^63 - 1, so none is promoted to a floating-point value. A configured amount
past the bound is recorded at the bound -- a narrowing, never a widening.
In Rust, additions and subtractions on units and vectors are checked
(`checked_add`, `checked_sub`) and refuse rather than wrap or saturate; a
vector operation is all-or-nothing across its five dimensions. No
floating-point value is used anywhere in the ledger.

### 3. Root allocation authority

A run's root budget is allocated **once, by its admission, in its
admission's transaction**, from the operator's configuration the authority
holds: the server's `NetBudget` for the three network dimensions and the
attached sandbox configuration's `WorkloadBudget` (its defaults where no
sandbox is attached at admission) for the two workload dimensions. Nothing
the runtime sends enters the amount. The node is the domain-separated hash
(`direwolf.budget.node.v1`) of its run, an empty parent and an empty key;
the database holds one root per run (a unique index) and refuses a root
inserted other than with its run's admission (the run `ACTIVE`, the node's
creation time its admission's). An admission's replay returns the run it
admitted and allocates nothing. The audit names the provenance:
`operator-configuration`.

### 4. Reservation identity and parent-child binding

A child is reserved from an `OPEN` parent by a key unique under that parent
(1 to 128 bytes); its identity is the hash of its run, its parent and its
key. Its root, run and depth are its parent's (depth + 1); it can never be
re-parented, moved to another run or tree, or made a root -- the node's
identity columns are immutable. A replay of a key with the same amount
returns the same child and reserves nothing; with another amount it is
refused (`KeyReused`). The tree is bounded: depth at most 3 below the root,
at most 8 open children per node, at most 64 nodes per root -- each bound a
Rust constant and the same number in schema 18's trigger. Cycles are
impossible: a parent exists before its child, and identity never changes.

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
the records do not give is refused. The start recounts every line from its
records and refuses to serve if any differs or a node lacks a dimension.

### 6. Spend semantics

A spend is a durable, immutable record keyed by its effect: `(source,
invocation, hop, dimension)`, where the source is `NET_HOP` (hop 1 to 6) or
`WORKLOAD` (hop 0), each source spending only its own dimensions. It is
written **in its effect's intent's transaction, after the intent's row**,
on the run's root: the database refuses a spend on a node that is not
`OPEN`, on a run that is not `ACTIVE`, or on no open intent of that run (a
`net_hop` in `INTENT`, a `workload` in `LAUNCHING`). A zero spend is not
recorded; a second spend for the same effect and dimension is refused by
the key; a spend that would overdraw a line is refused by its `CHECK`. A
spend is never updated, deleted or refunded.

### 7. Settlement semantics

A child settles once, `OPEN` to `SETTLED`, irreversibly, and only after
every child of its own has settled. Settlement returns **A - S - T** of the
child -- exactly what was never spent below it -- to its parent's
available balance: the parent's C falls by the child's A and its T rises by
the child's S + T, so the parent gains at most what it reserved. A root
never settles: it has no parent to return to. Nothing reopens a settled
node, and nothing changes its lines afterwards.

### 8. Unknown outcomes and conservative charging

Every charge is taken at intent, before dispatch, at the bound the intent
recorded: a hop's request and response bounds, a workload's whole
wall-clock bound. An effect whose outcome is `FAILED`, `UNKNOWN`,
interrupted by a crash or ended early keeps its whole charge; nothing is
measured back, nothing refunded, nothing re-dispatched. A refundable
measured scheme needs a trusted measurement the authority does not have
and is not built.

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
| `process.exec` in a sandbox | `WorkloadBudget`, from `workload` rows | asked in the launch's decision, before any approval or grant is settled or spent; charged in the launch's intent transaction |
| `PROXY_ONLY` tunnels | the broker's socket byte budgets | not integrated: the authority decides no tunnel byte |
| process output streams | each workload's stream limit | not a dimension: the stream bound is per launch, not a run's resource |
| filesystem tools, `secret.use` | none of quantity | not integrated: no resource dimension is defined |

The ledger is **an independent second ceiling**: a request the route's
budget allows is refused (`BUDGET_EXHAUSTED`) when the root -- or, in test
builds, a child holding the root's balance -- cannot cover it, and a
request the ledger allows is still refused by the route's own budget. The
refusal is the route's existing one, before anything is resolved, launched
or recorded.

### 11. Admission and authority-ending integration

The root is written in the admission's transaction; a failed admission
leaves none. Every ending of a run's authority -- release, lease end or
takeover, revocation, reaping, the repetition fault, a start's reaping --
moves the run out of `ACTIVE`, and from then on the database refuses every
spend and reservation on its budget. The ending neither returns committed
spends, nor releases the remaining balance to anyone, nor re-creates a
root: the lines stay as they were, the record of what the run consumed. An
open child of an ended run may still be settled -- accounting completes,
authority does not resume -- and settlement returns only unspent capacity
to a parent that can no longer spend it. Charges are taken inside the
routes' existing transactions, under ADR-0064's gate, so no new lock order
exists; no new in-run concurrency is created.

The lifecycle vocabulary is the smallest that fits: a node is `OPEN` or
`SETTLED`. "No longer usable" is the run's state, not the node's, so a
`REVOKED` or `CLOSING` node state would duplicate the run's and could
disagree with it.

### 12. Store schema 18 and migration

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

### 13. Restart and crash recovery

Every window -- before a root, a spend, a child or a settlement is
written, before and after its commit, before a charged workload is
dispatched, and the migration's -- recovers to the state its transaction
reached: nothing half-written, nothing re-minted, nothing refunded. The
start verifies the ledger against its records before serving.

### 14. Audit provenance

Four records, each in the transaction it describes: `budget.allocated`
(node, run, origin `ADMISSION`, provenance `operator-configuration`, the
five amounts), `budget.spent` (node, run, source, invocation, hop, the
charge), and -- in test builds only -- `budget.reserved` and
`budget.settled` (the child, its parent, root, run, the amounts reserved,
returned and consumed).

### 15. Protocol: deliberately absent

No DWKP operation allocates, reserves, settles, refunds or reports a
budget, and no member of any request asserts an amount, a parent, a spend,
a refund, a usage, a token count or a cost: each is undecodable before the
state layer. The runtime cannot mint or refill authority over resources.

### 16. Architecture boundaries

- **TX081** -- only the ledger writes `budget_node`, `budget_line` and
  `budget_spend` (`state/budget.rs`, schema 18's triggers, and the route
  tests' raw writes the tables must refuse).
- **TX082** -- the hierarchy (`reserve_child_budget`,
  `settle_child_budget`, `charge_budget_node`, `BudgetRefused`) is named
  only by the ledger and its tests; each is `#[cfg(test)]`, and the release
  scan finds none of them in a shipped artifact.
- **TX083** -- only the admission and the two routes reach the ledger's
  allocation, charge and ceiling.

### 17. Required security evidence

Each case once, at its level: the units and vector (component); the root at
admission and its replay, the routes' charges, their independence and
unknown outcomes (end to end on a real authority and store, a fake broker);
reservations, replay, nested settlement, terminal settlement, the bounds,
the hierarchy as a ceiling for each route and an approval not spent on a
budget refusal (isolated positive, test builds); the database's own
refusals; generated sequences against an independent model (property);
the last unit under contention and a spend racing a settlement (separate
handles); a restart that refills nothing, a forged count that stops the
start, a migration that allocates nothing (structural); real-process crash
windows; the runtime's DWKP door; release separation; a mutation review.

### 18. Future integration

The agent loop's child runs will reserve from their parent's node by the
same reservation and settle by the same settlement, once a production
producer and its protocol are decided by their own record. M7's model
egress will need dimensions for input tokens, output tokens and a
fixed-scale amount of one named currency (integer minor units; no
conversion; no floating point), reserved at a conservative ceiling before
dispatch and settled only from a trusted, bounded usage report. Neither is
decided here.

## Consequences

- A run cannot consume more of any integrated dimension than its root
  holds, whatever its routes' own ceilings say, and no number of children
  can hold more than their parent had.
- Every committed charge survives every crash, restart, ending and
  settlement; a forged count stops the authority rather than being
  repaired.
- With default configuration the root equals the routes' own budgets, so
  production behaviour is unchanged until a child holds part of a root;
  the gain today is the durable, verified, audited record and the
  hierarchy's tested foundation.
- An admission writes two audit records instead of one.

## Residuals

- **No production child.** The hierarchy is exercised only in test builds;
  ADR-0013's subagent budgets are not live until the agent loop.
- **`PROXY_ONLY` bytes are not in the ledger.** The broker's socket
  budgets remain the only control; per-tunnel mediation stays a documented
  residual.
- **No tool-call, token, money or output-byte dimension.**
- **Conservative over-charge.** A hop charged its bounds and a workload its
  whole wall clock consume more of the ledger than they used.
- **One root per run, from configuration.** No principal-wide or daily
  allocation exists.

## Alternatives considered

- **Replace the routes' budgets with the ledger.** Rejected: the routes'
  budgets are accepted contracts with hosted evidence; a second ceiling adds
  a guard without weakening one.
- **A production child protocol now (`AdmitRun` with a parent).** Rejected:
  no producer exists, and the contract would be decided without one.
- **Measured, refundable charges.** Rejected: no trusted measurement exists;
  a refund on an unproven count is a self-minting path.
- **Stored available balances.** Rejected: a stored F can drift; F derived
  from four counts the triggers keep equal to their records cannot.
- **`REVOKED`/`CLOSING` node states.** Rejected: they duplicate the run's
  state and could disagree with it (§11).
- **Saturating arithmetic.** Rejected: saturation silently changes an
  amount; a refusal does not.

## Owner decisions

Each is Proposed. Acceptance requires the hosted evidence below and the
owner's explicit authorisation.

### OD-1: Budget dimensions and units

**Exact contract.** Five closed dimensions -- `net_requests` (hops),
`net_bytes_out`, `net_bytes_in` (bytes), `workload_launches` (launches),
`workload_seconds` (seconds) -- each its own unit, none convertible (§1).
**Alternatives considered.** A single abstract "cost" unit; tool-call,
token and money dimensions now. **Security rationale.** A closed set has no
dimension a caller can name into existence; no conversion means no
exchange-rate path to amplify one resource with another.
**Compatibility impact.** None on any protocol; schema 18's `CHECK` lists
the five. **Implementation location.** `state/budget.rs` (`Dimension`),
schema 18. **Supporting evidence.** `vector-closed-dimensions`,
`database-refusals`, `schema-bounds-are-the-ledgers`. **Remaining
limitations.** No tool-call, token, money or output dimension.
**Recommended owner decision.** Accept.

### OD-2: Numeric representation and checked arithmetic

**Exact contract.** Non-negative integers at most 2^62 - 1, checked in
Rust, the same bound in SQL `CHECK`s; configured amounts past it recorded
at it; vector operations all-or-nothing; no floating point (§2).
**Alternatives considered.** Full `u64`; saturating arithmetic; decimals.
**Security rationale.** The bound keeps every schema expression within
SQLite's integer range, so no comparison is made on a promoted real; a
refusal never silently changes an amount. **Compatibility impact.** None.
**Implementation location.** `Units`, `PerDimension`, `Vector` in
`state/budget.rs`; schema 18. **Supporting evidence.**
`units-bounds-checked`, `database-refusals` (an amount of 2^62 refused),
`property-conservation`. **Remaining limitations.** None known.
**Recommended owner decision.** Accept.

### OD-3: Trusted root allocation

**Exact contract.** One root per run, allocated by its admission in its
admission's transaction from the operator's `NetBudget` and workload
budget, provenance `operator-configuration`; a replay allocates nothing;
the database refuses a root other than its admission's (§3).
**Alternatives considered.** A runtime-requested amount; a root created
lazily at first spend; a per-principal pool. **Security rationale.** The
only producer of authority over resources is the operator's configuration;
nothing the runtime sends can mint it. **Compatibility impact.** An
admission writes one more audit record (`budget.allocated`).
**Implementation location.** `state/admission.rs` (`persist`),
`budget::allocate_root`, the `budget_root_admitted` trigger.
**Supporting evidence.** `root-allocated-at-admission`,
`admission-replay-allocates-nothing`, `root-allocation-from-configuration`,
the `allocate-*` crash cases. **Remaining limitations.** A sandbox
attached after admission does not change the root's workload amounts; the
route's own budget still applies. **Recommended owner decision.** Accept.

### OD-4: Parent-child reservation and topology

**Exact contract.** A child reserved from an open parent's available
balance, all five dimensions at once, by a key unique under its parent; its
identity hashed from run, parent and key; immutable binding; depth <= 3,
open children <= 8, nodes per root <= 64; same-amount replay returns the
child, another amount is refused (§4). **Alternatives considered.**
Unbounded fan-out; caller-chosen child ids. **Security rationale.** A
reservation subtracts before it exists, so fan-out cannot amplify; bounds
keep the ledger's own cost finite. **Compatibility impact.** None: no
production producer. **Implementation location.** `reserve_child_budget`
(`#[cfg(test)]`), the `budget_child_reserved` and `budget_line_reserved`
triggers. **Supporting evidence.** `reservation-subtractive`,
`reservation-replay`, `topology-bounds`, `concurrent-last-unit`.
**Remaining limitations.** Test builds only. **Recommended owner
decision.** Accept the contract; the production producer is a later
record's.

### OD-5: Conservation invariant and journal model

**Exact contract.** Per line A, S, C, T with F = A - S - C - T >= 0;
S, C and T equal to their records, kept by triggers; the start's
verification; A_root = Σ F(open) + Σ S(all) (§5). **Alternatives
considered.** Stored available balances; an append-only journal with no
counts. **Security rationale.** Counts checked against records at every
write and every start cannot drift silently. **Compatibility impact.** A
start refuses to serve a ledger whose counts differ from its records.
**Implementation location.** Schema 18; `budget::verify` in
`begin_incarnation`. **Supporting evidence.** `property-conservation` (48
generated sequences against an independent model),
`forged-count-fails-start`, `database-refusals`. **Remaining
limitations.** A forged store stops the authority; repair is an operator's
restore. **Recommended owner decision.** Accept.

### OD-6: Durable spend and intent linkage

**Exact contract.** A spend per effect and dimension, keyed by its effect,
written in its intent's transaction after the intent's row, on an open node
of an active run and an open intent of that run; immutable; never refunded
(§6). **Alternatives considered.** Charging at outcome; a separate
transaction. **Security rationale.** Neither the intent nor its charge
commits without the other, so no effect runs uncharged and no charge
exists without its effect's record. **Compatibility impact.** None on the
routes' answers. **Implementation location.** `budget::charge`,
`net_http/ledger.rs` (`record_hop`), `workload.rs` (`record_intent`), the
`budget_spend_on_its_intent` trigger. **Supporting evidence.**
`net-hop-charged-at-intent`, `workload-charged-at-intent`,
`workload-replay-charged-once`, the `charge-*` crash cases.
**Remaining limitations.** None known. **Recommended owner decision.**
Accept.

### OD-7: Settlement and terminal transitions

**Exact contract.** `OPEN` to `SETTLED`, once, after every own child;
returns exactly A - S - T to the parent; a root never settles; nothing
reopens (§7, §11). **Alternatives considered.** `REVOKED` and `CLOSING`
states; settlement with live children. **Security rationale.** A settled
node cannot return capacity twice or after its descendants spend it.
**Compatibility impact.** None. **Implementation location.**
`settle_child_budget` (`#[cfg(test)]`), the `budget_node_settles_once` and
`budget_node_settled` triggers. **Supporting evidence.**
`nested-settlement`, `settlement-terminal`, `spend-settle-race`, the
`settle-*` crash cases. **Remaining limitations.** Test builds only.
**Recommended owner decision.** Accept.

### OD-8: Unknown outcomes and conservative charging

**Exact contract.** Charged at intent at the intent's bounds; kept whatever
the outcome (§8). **Alternatives considered.** Refunds on `FAILED`;
measured settlement. **Security rationale.** An uncertain effect may have
consumed its whole bound; a refund would mint capacity on an unproven
claim. **Compatibility impact.** None: the routes already charged so.
**Implementation location.** The charge points (OD-6). **Supporting
evidence.** `unknown-outcome-keeps-charge`, `charge-before-dispatch`.
**Remaining limitations.** Over-charge for effects that used less.
**Recommended owner decision.** Accept.

### OD-9: Time, rollover and future monetary semantics

**Exact contract.** A finite lifetime balance per run; no window, no
rollover, no clock; tokens and money only as future dimensions with a
trusted producer, a named currency in integer minor units and no
conversion (§9, §18). **Alternatives considered.** Daily quotas now.
**Security rationale.** No clock change or restart can refill a balance; no
untrusted usage report is ever a charge. **Compatibility impact.** None.
**Implementation location.** None (no window exists). **Supporting
evidence.** `restart-refills-nothing`. **Remaining limitations.** No
principal-wide or daily allocation. **Recommended owner decision.** Accept.

### OD-10: Authority-ending and lifecycle

**Exact contract.** An ended run's budget refuses every spend and
reservation; nothing is returned, released or re-created; an open child
may still settle; charges stay under ADR-0064's gate (§11).
**Alternatives considered.** Settling every node at the run's end;
releasing a revoked run's balance. **Security rationale.** An ending that
returned or released capacity would be an amplification path; one that
blocked accounting would lose consumption. **Compatibility impact.** None
on the endings themselves. **Implementation location.** The spend and
reservation triggers (`r.state = 'ACTIVE'`). **Supporting evidence.**
`restart-refills-nothing`, `database-refusals` (a spend on an ended run),
`settlement-terminal`. **Remaining limitations.** None known.
**Recommended owner decision.** Accept.

### OD-11: Schema and legacy migration

**Exact contract.** Schema 18 as §12; the migration allocates nothing and
charges nothing retroactively. **Alternatives considered.** Back-filling
roots for existing runs. **Security rationale.** A back-filled root would
mint a full budget for a run that had already consumed some.
**Compatibility impact.** A store migrates forward only; the downgrade is
not supported. **Implementation location.** `state/schema.rs`
(`SCHEMA_V18`, migration 18). **Supporting evidence.**
`migration-allocates-nothing`, the `migration-*` crash cases,
`version_18_migrates_a_version_17_store_and_allocates_nothing`.
**Remaining limitations.** None known. **Recommended owner decision.**
Accept.

### OD-12: Current production route integration

**Exact contract.** `net.http` and sandboxed workloads asked and charged
as §10; the routes' own ceilings kept; `PROXY_ONLY`, process streams,
filesystem tools and `secret.use` not integrated. **Alternatives
considered.** Option A for `PROXY_ONLY` (charging an environment's
allowance up front); per-tunnel authorisation. **Security rationale.** Only
routes with an intent the authority records can be charged honestly; a
claim of per-byte control the broker does not give the authority would be
false. **Compatibility impact.** A request either ceiling refuses is
refused with the route's existing refusal. **Implementation location.**
`net_http/ledger.rs`, `workload.rs`. **Supporting evidence.**
`route-ceiling-independent`, `workload-hierarchy-ceiling`,
`net-hierarchy-ceiling`, `approval-budget-integrity`. **Remaining
limitations.** As the residuals. **Recommended owner decision.** Accept;
decide `PROXY_ONLY` integration separately.

### OD-13: Runtime protocol and test-only hierarchy boundary

**Exact contract.** No DWKP budget operation or claim; the hierarchy
`#[cfg(test)]`, named by tests alone, absent from release artifacts
(§15, §16). **Alternatives considered.** A runtime-visible remaining-budget
query. **Security rationale.** The runtime is untrusted; nothing it sends
can mint, refill or report usage. **Compatibility impact.** None.
**Implementation location.** `dwk-proto` (unchanged), `state/budget.rs`,
TX082. **Supporting evidence.** The 28 DWKP cases; the release separation
scan. **Remaining limitations.** None known. **Recommended owner
decision.** Accept.

### OD-14: Audit, architecture and evidence requirements

**Exact contract.** The four audit records (§14); TX081 to TX083; the
evidence of §17 in CI (`budget-ledger-evidence`,
`budget-ledger-crash-evidence`, `budget-ledger-separation`) and the local
mutation review. **Alternatives considered.** No separate budget audit.
**Security rationale.** Every allocation and spend is attributable and
chained; each guard is shown to be needed. **Compatibility impact.** Two
audit records per admission. **Implementation location.** `state/audit.rs`,
`architecture.toml`, `scripts/dw.py`, the CI workflow. **Supporting
evidence.** The evidence tasks and the mutation review
([M6_5_IMPLEMENTATION.md](../M6_5_IMPLEMENTATION.md)). **Remaining
limitations.** The mutation review is local. **Recommended owner
decision.** Accept once the hosted evidence passes.

## Evidence

Local evidence and its counts are in
[M6_5_IMPLEMENTATION.md](../M6_5_IMPLEMENTATION.md). Hosted evidence --
`make budget-ledger-evidence` and `make budget-ledger-crash-evidence` in
the authority boundary job, `make budget-ledger-separation` in the release
build job, and `make test` on three platforms -- is pending the owner's
commit.

## Revisit if

- A production producer of child runs is designed (the agent loop).
- M7 brings a trusted producer of token or provider-cost usage.
- `PROXY_ONLY` gains an authority-visible accounting boundary.
- A principal-wide or daily allocation is wanted.
