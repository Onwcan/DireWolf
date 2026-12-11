# M6.5 -- the hierarchical budget ledger: implementation report

**Record:** [ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md)
(**Proposed**). **Plan row:** [M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md)
M6.5. **Built on:** `3bf50ab` (M6.4 closed, ADR-0084 accepted). **Store
schema:** 18. **Hosted evidence:** pending the commit.

M6.5 builds a kernel-owned, durable budget ledger. Every admitted run gets
one root budget, allocated from the operator's configuration in its
admission's transaction; every `net.http` hop and every sandboxed workload
is charged to it in its intent's transaction and never refunded; the root
is a second ceiling beside each route's own. Child budgets -- subtractive
reservations and exact settlement -- are built on the same schema and
arithmetic but run only in the authority's test builds, because no
production producer of a child run exists before the agent loop.

## 1. Verified entry baseline

- Checkout `C:\Users\Kullanici\Desktop\DireWolf\DireWolf`, branch `main`,
  `HEAD` = `origin/main` = `3bf50ab95bc58f53fd0561cc869637b2e4cfb912`
  (`docs(adr): accept ADR-0084 and close M6.4`), a clean tree, no stash,
  nothing staged.
- CI #246 (run 47708085415, `9bf1710`): 33/33 jobs `success`; CodeQL push
  #60: success.
- CI #247 (run 47716927637, `3bf50ab`): 33/33 jobs `success`; CodeQL push
  #61: success.
- Open code-scanning alerts: 70 (none dismissed); RUSTSEC-2026-0620's
  reviewed exception unchanged, its permanent remediation tracked in issue
  #37 (open).
- 85 records (0000-0084): 69 accepted, 12 Proposed, 4 superseded; 73
  accepted and historical digests.

## 2. Final M6.4 hosted closeout reconciliation

M6.4's two closing commits -- `9bf1710` (the five stale workload mutation
anchors restored) and `3bf50ab` (ADR-0084 accepted and the formal closeout)
-- each passed every hosted job: CI #246 and CI #247, 33/33 each, and CodeQL
#60 and #61. The closeout recorded its own commit's hosted CI as pending;
[M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md) now carries a dated
follow-up recording both runs, the record above it unchanged.

## 3. Exact M6.5 scope

Built: the ledger's types and arithmetic; trusted root allocation at
admission; durable spends from the two routes that record an intent
(`net.http` and sandboxed workloads), each an independent second ceiling;
the hierarchy's reservation, settlement and node charge (test builds);
schema 18 and its migration; the start's verification; audit; the
runtime's refusal; real-process crash recovery; property, concurrency and
adversarial tests; architecture rules; release separation; a mutation
review. Not built: a production producer of child runs, a DWKP budget
operation, token, money, tool-call or output-byte dimensions, `PROXY_ONLY`
ledger integration, daily or principal-wide allocations, M6.6.

## 4. ADR-0085 decision package

ADR-0085 is Proposed. Its decisions, OD-1 to OD-14, each give the exact
contract, alternatives, security rationale, compatibility impact,
implementation location, evidence, limitations and a recommended decision:
dimensions and units; numeric representation; trusted root allocation;
reservation and topology; conservation and the journal; durable spends and
intent linkage; settlement and terminal states; unknown outcomes; time and
future money; authority ending; schema and migration; current route
integration; the protocol and test-only boundary; audit, architecture and
evidence. Acceptance needs this change's hosted evidence and the owner's
explicit authorisation.

## 5. Budget dimensions and units

Five, closed, each its own unit: `net_requests` (hops), `net_bytes_out`
and `net_bytes_in` (bytes), `workload_launches` (launches),
`workload_seconds` (seconds of a launch's wall-clock bound). An unknown
dimension cannot be parsed and is refused by schema 18's `CHECK`; no
dimension converts into another (`vector-closed-dimensions`,
`database-refusals`).

## 6. Numeric representation

`Units` is a `u64` at most 2^62 - 1 (`MAX_BUDGET_UNITS`); `Vector` holds
one per dimension, built only through constructors that refuse a duplicate
dimension or a value past the bound. Additions and subtractions are
checked and refuse; vector operations are all-or-nothing. Schema 18 bounds
every stored amount the same way, so no `CHECK` or trigger expression
exceeds SQLite's integer range. A configured amount past the bound is
recorded at the bound. No floating point (`units-bounds-checked`,
`schema-bounds-are-the-ledgers`).

## 7. Root allocation provenance

`persist` (the admission's transaction) calls `budget::allocate_root` with
`root_allocation(NetBudget, WorkloadBudget)`: the server's configured
`net.http` budget and the attached sandbox's workload budget (its defaults
when none is attached). One root per run (a unique index); the
`budget_root_admitted` trigger refuses a root whose run is not `ACTIVE` or
whose creation time is not its admission's. The `budget.allocated` record
names provenance `operator-configuration`. An admission's replay allocates
nothing (`root-allocated-at-admission`,
`admission-replay-allocates-nothing`, `root-allocation-from-configuration`).

## 8. Conservation equations

Per node and dimension: A (allocated, immutable), S (own spends), C (open
children's allocations), T (settled children's S + T); available F = A - S
- C - T >= 0, derived, never stored. The schema's `CHECK`s hold S <= A, C <=
A - S, T <= A - S - C. Per root and dimension, A_root = Σ F(open nodes) + Σ
S(all nodes). Triggers keep S, C and T equal to their records and refuse
any other write; the start recounts every line (`verify`) and refuses to
serve on a difference. The property test checks the per-line equation, the
root equation and every count against an independent model after every
step (`property-conservation`).

## 9. Reservation lifecycle

`reserve_child_budget` (test builds): the parent must exist and be `OPEN`;
a replayed key is answered (§11); the depth, fan-out and tree bounds must
hold; the parent's available balance must cover the amount in every
dimension. Then one node and five lines are written; the trigger recounts
the parent's C, and the parent's `CHECK`s refuse an overdraw even if the
Rust check were absent (`reservation-subtractive`, `topology-bounds`,
`concurrent-last-unit`).

## 10. Parent-child identity

A child's id is the domain-separated hash (`direwolf.budget.node.v1`) of
its run, its parent and its key; its root, run and depth are its parent's
(+1 depth). Identity columns are immutable; a child of another tree or run,
one more than one level down, or one under a parent that is not open is
refused by the database (`database-refusals`, `topology-bounds`).

## 11. Replay protection

`UNIQUE (parent_id, reservation_key)`: the same key with the same amount
returns the same child and writes nothing; with another amount it is
refused (`KeyReused`). An admission's replay allocates nothing. A spend's
key is its effect: `(source, invocation, hop, dimension)`, so an effect is
charged once (`reservation-replay`, `workload-replay-charged-once`).

## 12. Durable spend semantics

One immutable `budget_spend` row per nonzero dimension of a charge; never
updated or deleted; never refunded; added to its line's S by a trigger; an
overdraw refused by the line's `CHECK` (`database-refusals`).

## 13. Effect-intent linkage

A spend is written in its effect's intent transaction, after the intent's
row: `record_hop` after the `net_hop` row (state `INTENT`),
`record_intent` after the `workload` row (state `LAUNCHING`). The
`budget_spend_on_its_intent` trigger refuses a spend whose intent is not
open for the node's run, or whose node is not open, or whose run is not
active. Neither commits without the other (`net-hop-charged-at-intent`,
`workload-charged-at-intent`, the `charge-*` crash cases).

## 14. Exact settlement

`settle_child_budget` (test builds): a root never settles; a node settles
once, `OPEN` to `SETTLED`, after all its own children. It returns A - S - T
(C is zero by then) to its parent: the parent's C falls by the child's A,
its T rises by the child's S + T (`nested-settlement`,
`settlement-terminal`, `spend-settle-race`).

## 15. Nested settlement

A grandchild's spending reaches the root through each ancestor's T as each
settles; a node cannot settle while a child is open (Rust and trigger); a
settled node's descendants are all settled, so nothing is counted twice and
nothing escapes (`nested-settlement`).

## 16. Unknown-outcome accounting

Charges are taken at intent at their bounds, before dispatch. An outcome
of `FAILED`, `UNKNOWN`, an interruption or a crash changes nothing; nothing
is refunded or re-dispatched (`unknown-outcome-keeps-charge`, the
`charge-before-dispatch` crash case).

## 17. Authority-ending integration

Every ending moves the run out of `ACTIVE`; the spend and reservation
triggers then refuse. Lines are left as they were: nothing returned,
released or re-created. An open child of an ended run may still settle.
The charges are inside the routes' existing transactions, under ADR-0064's
gate; no new lock order and no new in-run concurrency
(`database-refusals`: a spend refused on an open intent of a run whose end
alone changed, and a charge refused after a real release;
`restart-refills-nothing`).

## 18. Schema and migration

Schema 18 adds `budget_node`, `budget_line` and `budget_spend` with their
`CHECK`s, keys, indexes and triggers (ADR-0085 §12). Migration 17 to 18
creates them and allocates nothing; a failed migration rolls back whole
(`version_18_migrates_a_version_17_store_and_allocates_nothing`,
`migration-allocates-nothing`, the `migration-*` crash cases).

## 19. Legacy consumption preservation

Existing `net_hop` and `workload` rows keep counting against their routes'
own budgets, unchanged. A run admitted before schema 18 has no root: the
routes refuse it (`BUDGET_EXHAUSTED`), the ledger's charge fails closed,
and the start that migrated the store reaps it anyway. Nothing is charged
or allocated retroactively.

## 20. Restart recovery

A start reaps every run an earlier incarnation left `ACTIVE`, then
verifies every line against its records. A restart re-mints nothing and
returns nothing (`restart-refills-nothing`); a count the records do not
give -- `spent`, `delegated`, `consumed`, or a missing line, each written
past the triggers with the trigger put back byte-identical -- stops the
start at the ledger's own verification (`forged-count-fails-start`).

## 21. Existing route-limit preservation

`NetBudget` (requests, bytes out, bytes in, origins) and the workload
budget (launches, seconds) are still computed from their rows and still
refuse on their own: a run whose route allows one launch and 500 s is
refused a 600 s launch though its root holds 3 600 s, and its second
launch though its root has 99 (`route-ceiling-independent`). Both
ceilings must fit; the refusal is the route's existing one.

## 22. Production `net.http` integration

**PRODUCTION INTEGRATED.** `assess` asks the root whether the hop's charge
fits before resolution; `record_hop` charges one request, the hop's
request-byte bound and its response-byte bound in the hop's intent
transaction -- each redirect a hop of its own. End to end with the fake
broker: a request and its redirect charge two hops, three dimensions each,
never refunded (`net-hop-charged-at-intent`); a child holding the root's
remaining requests refuses the next request before anything is resolved,
and its settlement lets it run (`net-hierarchy-ceiling`, test builds).

## 23. Production workload integration

**PRODUCTION INTEGRATED.** `decide` asks the root whether one launch and
its wall-clock bound fit, before any approval or grant is settled, asked or
spent; `record_intent` charges them in the launch's intent transaction
(`workload-charged-at-intent`, `workload-replay-charged-once`,
`unknown-outcome-keeps-charge`, `approval-budget-integrity`,
`workload-hierarchy-ceiling`).

## 24. Process-stream accounting scope

Each workload's stdout and stderr are bounded by its validated stream limit
(the broker's capture bound); bytes past it are not retained. That bound is
per launch, not a run's resource, and delivered bytes are not every byte a
process produced. M6.5 adds no output-byte dimension and no measured
refund; host-local execution stays unavailable (ADR-0078).

## 25. `PROXY_ONLY` accounting scope

**NOT INTEGRATED.** The tunnel's byte budgets are enforced by the broker
at the socket (ADR-0048); the authority decides no tunnel byte and receives
no per-byte report. Option A (charge an environment's allowance before
exposure) needs an allowance the authority owns; option B needs bounded,
validated broker counters at a settlement boundary; option C is a new
protocol. None is built; the broker's budgets are unchanged; per-tunnel
mediation stays a residual.

## 26. Other effect-route inventory

The coverage matrix. Classifications: PRODUCTION INTEGRATED, COMPONENT FOUNDATION, TEST-ONLY INTEGRATED, FUTURE PRODUCER REQUIRED, NOT EXERCISED, UNSUPPORTED (a route with no resource quantity the ledger can charge). The ledger's own arithmetic, reservation and settlement are the COMPONENT FOUNDATION every row stands on.

| Route | Existing limit | Trusted accounting producer | New budget dimension | Reservation or charge point | Effect-intent linkage | Settlement rule | Crash behaviour | Actual evidence level | Remaining limitations | Classification |
|---|---|---|---|---|---|---|---|---|---|---|
| `net.http` | `NetBudget` per run | the authority (hop intent bounds) | `net_requests`, `net_bytes_out`, `net_bytes_in` | asked in `assess`; charged in `record_hop` | same transaction, after the `net_hop` row | never refunded | intent and charge commit together or not at all | end-to-end-fake-broker; isolated-positive (child ceiling) | origins stay the route's; over-charge at bounds | PRODUCTION INTEGRATED |
| `process.exec` (sandboxed workload) | workload budget per run | the authority (launch's wall-clock bound) | `workload_launches`, `workload_seconds` | asked in `decide`; charged in `record_intent` | same transaction, after the `workload` row | never refunded | 16 real-process windows recovered | end-to-end-fake-broker; real-process crash | whole bound charged | PRODUCTION INTEGRATED |
| process output streams | per-launch stream limit | the broker's capture bound | none | -- | -- | -- | -- | NOT EXERCISED | no output-byte dimension; no trusted per-byte measurement | FUTURE PRODUCER REQUIRED |
| `PROXY_ONLY` tunnel bytes | broker socket budgets | the broker, at the socket | none | -- | -- | -- | -- | NOT EXERCISED | per-tunnel mediation residual; no authority-visible accounting boundary | FUTURE PRODUCER REQUIRED |
| `fs.read` | none of quantity | -- | none | -- | -- | -- | -- | NOT EXERCISED | no tool-call dimension | UNSUPPORTED |
| `fs.write` | none of quantity | -- | none | -- | -- | -- | -- | NOT EXERCISED | no tool-call dimension | UNSUPPORTED |
| `fs.patch` | none of quantity | -- | none | -- | -- | -- | -- | NOT EXERCISED | no tool-call dimension (likewise `fs.list`, `fs.stat`, `fs.move`, `fs.delete`) | UNSUPPORTED |
| `secret.use` | none of quantity | -- | none | -- | -- | -- | -- | NOT EXERCISED | no resource dimension | UNSUPPORTED |
| host `process.exec` | approval floor (ADR-0078) | -- | none | -- | -- | -- | -- | NOT EXERCISED | host execution unavailable | UNSUPPORTED |
| `model.call` | none (no producer before M7) | none | none (tokens, money: future) | -- | -- | -- | -- | NOT EXERCISED | M7 | FUTURE PRODUCER REQUIRED |
| child agents | none (no producer before the agent loop) | the ledger's hierarchy | all five, by reservation | `reserve_child_budget` (test builds) | a child's spends through the same journal | settlement returns A - S - T | 6 real-process windows (reserve, settle) | isolated-positive | no production producer | TEST-ONLY INTEGRATED |

No route is counted twice: a hop is one hop whether or not it is a
redirect, a launch one launch.

## 27. Future token and money integration

M7's model egress will need `input_tokens`, `output_tokens` and an amount
of one named currency in integer minor units, with no conversion and no
floating point, reserved at a conservative ceiling before dispatch and
settled only from a trusted, bounded usage report -- never from a
runtime-submitted count, an unverified response, an imagined price or a
user's billing metadata. Not built; the ledger's dimensions are a closed
enum and schema `CHECK`, so adding them is an additive schema change of its
own record.

## 28. Concurrency evidence

Separate handles on one store, real SQLite transactions: 100 threads race
for one last unit of a pool -- exactly one child is reserved, 99 refused
`Insufficient`, the pool and root lines exact (`concurrent-last-unit`); a
spend races its child's settlement, 8 rounds -- either the spend commits
and the settlement returns the rest, or the settlement commits and the
spend is refused, never both and never neither
(`spend-settle-race`). Spends against an ending run are serialised by the
existing gate and refused by the database (§17).

## 29. Property-based evidence

`m6_5_conservation_holds_for_every_generated_sequence`: 48 generated
sequences (a deterministic ChaCha seed) of reservations (any parent),
replays, settlements and spends against an independent model; after every
step each line's four counts, its available balance, the per-root equation
and each outcome (accepted or refused, and why) agree with the model. No
counterexample (`property-conservation`).

## 30. Real-process crash evidence

`make budget-ledger-crash-evidence`: each case's child killed with SIGKILL
at its window by the supervisor, the files it left read raw and recovered
by another process; the audit chain verified each time. Result: budget
ledger crash evidence: 16 cases, each a real process killed at its window
by this supervisor and recovered by another.

| Case | Window | Durable |
|---|---|---|
| `allocate-before-root` | Q | no |
| `allocate-before-commit` | B | no |
| `allocate-after-commit` | C | yes |
| `charge-before-spend` | R | no |
| `charge-before-commit` | B | no |
| `charge-after-commit` | C | yes |
| `charge-before-dispatch` | q | yes |
| `reserve-before-child` | S | no |
| `reserve-before-commit` | B | no |
| `reserve-after-commit` | C | yes |
| `settle-before-end` | T | no |
| `settle-before-commit` | B | no |
| `settle-after-commit` | C | yes |
| `migration-before-transaction` | y | no |
| `migration-before-commit` | H | no |
| `migration-after-commit` | I | yes |

These are process kills, not power loss: the store's durability under a
lost write cache is SQLite's, as before.

## 31. Adversarial findings

Found and corrected while building, before delivery:

- **An admission now commits two audit records.** The audit-window crash
  test expected one; it now expects the root's allocation and the
  admission, each exactly once, in every window.
- **Older-store tests could not downgrade.** Tests that rebuild a schema-13,
  -14 or -16 store dropped tables a budget trigger names; they drop the
  budget tables first.
- **A forged count was caught by the wrong guard.** The first forged-count
  test dropped a trigger to write past it, and the schema-shape check
  refused the start before the ledger's verification ran. Each forgery now
  puts its trigger back byte-identical and the test requires the ledger's
  own refusal.
- **An ended run's refusal was not isolated.** The database test now
  refuses a spend on an open intent whose run's end alone changed.
- **A claim larger than DWKP's integer domain** is refused earlier, as out
  of domain; the wire test's budget claim uses the largest decodable
  integer.
- **Three "shipped build" mutants could not compile** (the hierarchy's
  entry points need test-only items): the compiler is that guard; the
  review mutates the items that do compile un-gated (§33).
- **The open-children settlement guard was not isolated** (found by the
  mutation review's S09): the raw settlement its test wrote was refused by
  an unrelated `CHECK` first. The test now writes a valid settlement, with
  a control (§33).
- **The ledger hid the workload route's own seconds ceiling** (found by
  re-running the existing workload campaign, §33). Where a run's root is
  allocated from the same workload budget as its route -- as in the
  real-OCI test that killed this mutant at M6.4 -- the ledger refuses the
  same launch with the same `BUDGET_EXHAUSTED`, so weakening the route's
  seconds check changed no answer, and `the run's wall-clock seconds are
  not charged` survived. `m6_5_the_routes_own_ceiling_still_holds` had
  separated the launch count alone; it now also requires a 600 s launch
  refused by a route allowing 500 s while the root holds 3 600 s. The
  route's check was always present; the change is to the test.
- **One mutant was not a valid mutant.** B09 replaced a checked
  subtraction with `unwrap_or` inside a `const fn`, which does not
  compile; a compile error is not a kill. It is now the same weakening as
  a `match`, and every one of the 56 mutants was compiled (library and
  every test target) before the campaign ran.

No production defect outside the new code was found.

**Found by validation, outside M6.5:** `make security` now fails on
three advisories published after CI #247 -- RUSTSEC-2026-0649 (`RawValue`
deserialised from a `Map` skips validation), RUSTSEC-2026-0650 (a `Value`
parsed from untrusted input can overflow the stack) and RUSTSEC-2026-0659
(a `bool` map key's deserialisation error can carry non-UTF-8 text) --
all in `serde_json` 1.0.151, all fixed by 1.0.157. `Cargo.lock` is
`3bf50ab`'s, unchanged, and the baseline fails the same check with the
same three (§35). M6.5 upgrades no
dependency; the remediation is a separate, `Cargo.lock`-only change.

## 32. Architecture boundaries

- **TX081** -- only the ledger writes the `budget_*` tables.
- **TX082** -- the hierarchy is named only by the ledger and its tests.
- **TX083** -- only the admission and the two routes reach the
  allocation, the charge and the ceiling.

Each has a violation fixture caught at its exact lines in
`tests/architecture/test_boundaries.py`. The budget route tests join
TX068 to TX070's exemptions, as the grant route tests did, for the one test
that approves a launch to show a budget refusal spends no approval.

## 33. Mutation results

`make budget-ledger-mutations` (local, Linux, 2026-12-08): 56 mutants,
each one guard weakened -- the root's allocation and the routes' charges,
the units and the vector, the node's identity, the reservation's and the
settlement's checks, the start's verification, the routes' ceilings, the
admission's root, the audit, and schema 18's checks and triggers. All 56
were compiled first (library and every test target); a compile error is
not a kill.

- **Full run:** 55 killed -- 52 by named failing tests of the ledger's,
  schema's and routes' suites (`budget-authority`), 3 by the record test
  (`budget-record`) -- and one survivor; every file restored
  byte-identically, checked by digest.
- **The survivor, S09** (the trigger's refusal of a settlement while a
  child is open): its test wrote a settlement time that the
  `settled_ms >= created_ms` `CHECK` refuses first, so the trigger itself
  was never isolated. The test now writes a valid time, and a control
  shows the same statement succeeds once the child has settled (rolled
  back).
- **Re-run on the final tree:** S09 killed by
  `m6_5_settlement_is_once_after_children_and_terminal`; B16 and S10, the
  other settlement mutants, killed again. The final tree differs from the
  full run's only in that test.

Result: **56 of 56 meaningful mutants killed.**

Equivalent mutants (not counted as kills): E1, the root trigger's
admission-instant check -- no code path adds a root to an `ACTIVE` run
other than its admission; E2, the Rust check that a dimension is its
effect's -- the schema's `CHECK` refuses the same spend in the same
transaction.

Existing campaigns: every anchor of every campaign in `scripts/dw.py`
matches its file exactly once (716 anchors). Re-run, because their
routes changed:

- **`net.http`** (`make net-http-mutations`): `make net-http-evidence`
  clean on the unmutated tree first, then **10 of 10 killed** -- among
  them `no hop is debited from the run's budget` -- and the copy restored.
- **Sandboxed workloads** (`make sandbox-workload-mutations`, 53 mutants,
  real OCI evidence, run alone with M6.4's watchdog for the known F-02
  interleave hang): the unmutated tree clean first (both unit suites and
  `make sandbox-workload-evidence`), then **53 of 53 killed**. Mutants 1
  to 17 and 19 to 23 were killed on the tree before finding 9 (§31),
  which differs from the delivered tree only in `budget_route_tests.rs`;
  there mutant 25 (`the run's wall-clock seconds are not charged`)
  survived and the campaign stopped, as it should. Mutants 18 and 24 to
  53 were then run on the delivered tree: 25 killed by
  `m6_5_the_routes_own_ceiling_still_holds`, 46 by the real-OCI evidence
  as at M6.4. Two kills were not counted and were re-run alone, because
  their only failure was the broker's
  `launches_leave_no_descriptor_or_thread_behind` -- a count of pidfds
  and supervision threads that can fail on its own -- and the mutated
  authority code is not in the broker binary: 18 was then killed by
  `only_a_ready_environment_at_container_isolation_runs_a_workload`, 29
  by `only_a_clean_completion_or_an_unrelated_refusal_keeps_the_environment`.
  The watchdog ended the authority suite once, after 904 s under mutant
  21, which 164 tests had already reported failing. Every mutated file
  was restored and digest-checked; no container was left behind.

Not re-run: the approval registry, approval hardening, standing-grant,
orderly-shutdown, authority-concurrency and F-18 identity campaigns -- the
code they guard is unchanged and their anchors all match; their suites pass
in `make test`. Their recorded results are not claimed as fresh.

## 34. Production/test separation

`make budget-ledger-separation`: budget ledger separation: 7 release
artifacts, no test-only seam. The scan's control is the unit-test build,
where every trace (`reserve_child_budget`, `settle_child_budget`,
`charge_budget_node`, `BudgetRefused`, both crash children) is found; the
release daemon must show the node's identity domain and the ledger's
refusal of an unbudgeted charge.

## 35. Full validation

Run locally in WSL2 (Ubuntu 26.04, x86_64) on the delivered tree,
2026-12-08:

| Gate | Result |
|---|---|
| `make fmt-check` | pass |
| `make lint` (clippy `-D warnings`, ruff) | pass |
| `make typecheck` (mypy `--strict`) | pass |
| `make schema-check` | pass |
| `make docs` | pass |
| `make arch` | pass (TX081 to TX083 included) |
| `make adr-history` | pass |
| `make eval-check` | pass: 23 passed, 1 skipped, 1 not exercised here |
| `make test` | pass: Cargo 1 973 passed, 0 failed, 137 ignored, in 81 test binaries; pytest 2 394 passed, 18 skipped |
| `make security` | **fails**: RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 in `serde_json` 1.0.151 (§31), as on the unchanged baseline; `pip-audit` and the action pins pass |
| `make budget-ledger-evidence` | pass |
| `make budget-ledger-crash-evidence` | pass, 16/16 |
| `make budget-ledger-separation` | pass, 7 release artifacts |

The same `cargo deny` advisory check run on the unchanged baseline
(`3bf50ab`) fails on the same two advisories: the failure is the
dependency set's, not this change's. `Cargo.lock` and `uv.lock` are
unchanged. RUSTSEC-2026-0620's reviewed exception is unchanged.

## 36. Remaining limitations

- No production child-run producer; the hierarchy is test builds only.
- `PROXY_ONLY` bytes, process output, tool calls, tokens and money are not
  ledger dimensions.
- Charges are conservative: bounds, not measurements.
- One root per run from configuration; no principal-wide or daily
  allocation.
- A forged ledger stops the authority; recovery is an operator's restore.
- The mutation review is local.

## 37. Review status

The security review in this report is the implementer's own. **The
independent human review of M6.5 has not been performed.** The sole
maintainer's variances recorded for M6.3 and M6.4 do not extend to M6.5;
the global review policy is unchanged.

## 38. Owner decisions

ADR-0085 OD-1 to OD-14 (Proposed), each with a recommended decision; and
separately: whether and how to integrate `PROXY_ONLY` bytes (OD-12), and
when the agent loop's child producer is designed (§18 of the record).

## 39. Required hosted evidence

On the commit: `make budget-ledger-evidence` and
`make budget-ledger-crash-evidence` in the authority boundary job,
`make budget-ledger-separation` in the release build job, `make test` on
Linux, macOS and Windows, and every existing job still green.

## 40. Formal-closeout prerequisites

The commit's hosted CI green; ADR-0085 accepted by the owner on that
evidence; the independent review performed or a recorded owner decision;
then M6.5's formal closeout. M6.6 does not start before.

## Follow-up, 2026-12-10: M6.5.1

This report is M6.5's, as built and as its evidence ran, against schema 18:
its counts above are that evidence's and are not rewritten. M6.5 is
committed as `82de598`; its hosted evidence passed on CI #257 at `33b1be1`
(33 of 33). M6.5.1 closed the two residuals recorded in §24 and §25 in the
same ledger -- a workload's capture capacity and a `PROXY_ONLY`
environment's delegated allowance, schema 19, eight dimensions -- under
ADR-0085 revised, still Proposed. Its account and its evidence, against
schema 19, are
[M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](M6_5_1_RESOURCE_BUDGET_INTEGRATION.md).

## Follow-up, 2026-12-11: committed, verified, accepted, closed

M6.5.1 is committed as `b5a571a`; CI #260 at `0bf010f`, whose only change
after it is three `pyproject.toml` build requirements, passed 33 of 33
jobs (its macOS `make test` in the run's second attempt). ADR-0085 was
accepted on 2026-12-11, OD-1 to OD-14 as revised, and M6.5 -- this report's
ledger and M6.5.1's integrations -- is closed by the sole maintainer's
decision, with the independent review of `82de598` and `b5a571a` not
performed. The record is [M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md).
This report's sections and counts above are M6.5's, as run, unchanged.

## The evidence lines

- budget ledger: 26 cases in 21 tests, each once (component 4, end-to-end-fake-broker 7, isolated-positive 8, multi-handle-concurrency 2, property 1, structural 4)
- budget DWKP: 1 test, 28 cases contained -- four operations
  (`budget-allocate-operation`, `budget-reserve-operation`,
  `budget-settle-operation`, `budget-refund-operation`) and twelve claims,
  each in the envelope and in the payload: `remaining_budget`,
  `budget_limit`, `parent_budget_id`, `child_allocation`, `spent`,
  `refund_amount`, `settled`, `usage_verified`, `token_count`,
  `actual_cost`, `reset_budget`, `unlimited_budget`.

The 26 cases by level: component -- `units-bounds-checked`,
`vector-closed-dimensions`, `root-allocation-from-configuration`,
`database-refusals`; structural -- `schema-bounds-are-the-ledgers`,
`restart-refills-nothing`, `forged-count-fails-start`,
`migration-allocates-nothing`; property -- `property-conservation`;
multi-handle-concurrency -- `concurrent-last-unit`, `spend-settle-race`;
end-to-end-fake-broker -- `root-allocated-at-admission`,
`admission-replay-allocates-nothing`, `workload-charged-at-intent`,
`workload-replay-charged-once`, `route-ceiling-independent`,
`unknown-outcome-keeps-charge`, `net-hop-charged-at-intent`;
isolated-positive -- `workload-hierarchy-ceiling`,
`approval-budget-integrity`, `reservation-subtractive`,
`reservation-replay`, `nested-settlement`, `settlement-terminal`,
`topology-bounds`, `net-hierarchy-ceiling`. **None of the isolated-positive
cases is production evidence of a child budget.**

## Final status

```text
BASELINE REVISION: 3bf50ab95bc58f53fd0561cc869637b2e4cfb912
BASELINE BRANCH: main

CI #246 ENTRY EVIDENCE: VERIFIED
CI #247 ENTRY EVIDENCE: VERIFIED
CODEQL PUSH #60: SUCCESS
CODEQL PUSH #61: SUCCESS

M6.4 FORMAL CLOSEOUT: PRESERVED
ADR-0084: ACCEPTED
ADR-0085: PROPOSED

TYPED BUDGET DIMENSIONS: PASS
BUDGET UNIT CONTRACT: FIVE CLOSED DIMENSIONS, NON-NEGATIVE INTEGERS AT MOST 2^62 - 1
CHECKED ARITHMETIC: PASS
OVERFLOW REFUSAL: PASS
UNDERFLOW REFUSAL: PASS
SQLITE INTEGER BOUNDARY: PASS
MULTI-DIMENSION ATOMICITY: PASS

TRUSTED ROOT ALLOCATION: PASS
ROOT ALLOCATION NON-FORGEABILITY: PASS
ADMISSION REPLAY NON-MINTING: PASS
RUNTIME BUDGET SELF-MINTING: DISABLED
PARENT IDENTITY VALIDATION: PASS
PRINCIPAL ISOLATION: PASS
HIERARCHY TOPOLOGY: PASS
CYCLE REFUSAL: PASS
SUBTRACTIVE RESERVATION: PASS
NESTED RESERVATION: PASS
FAN-OUT NON-AMPLIFICATION: PASS
ROOT CONSERVATION: PASS
PER-DIMENSION CONSERVATION: PASS

DURABLE SPEND: PASS
DUPLICATE SPEND DEFENSE: PASS
EFFECT-INTENT ATOMICITY: PASS
APPROVAL-BUDGET TRANSACTION INTEGRITY: PASS
NO DISPATCH WITHOUT REQUIRED BUDGET: PASS
NO COMMITTED SPEND REFUND: PASS

EXACT SETTLEMENT: PASS
NESTED SETTLEMENT: PASS
DUPLICATE SETTLEMENT DEFENSE: PASS
LIVE DESCENDANT ACCOUNTING: PASS
RETURN AT MOST RESERVED: PASS
UNKNOWN OUTCOME ACCOUNTING: PASS
TERMINAL NON-RESURRECTION: PASS
AUTHORITY-ENDING ORDERING: PASS

STORE SCHEMA: 18
STORE MIGRATION: PASS
LEGACY SPEND PRESERVATION: PASS
NO MIGRATION REFILL: PASS
RESTART CONSERVATION: PASS
REAL-PROCESS BUDGET CRASH EVIDENCE: 16/16
AUDIT CHAIN INTEGRITY: PASS
AUDIT PROVENANCE: PASS

CONCURRENT RESERVATIONS: PASS
CONCURRENT SPENDING: PASS
RESERVATION VS SETTLEMENT: PASS
SPEND VS AUTHORITY ENDING: PASS
PROPERTY-BASED CONSERVATION: 48/48 SEQUENCES, NO COUNTEREXAMPLE

PRODUCTION ROOT BUDGET ENFORCEMENT: PRODUCTION INTEGRATED (EVERY ADMITTED RUN)
NET_HTTP BUDGET INTEGRATION: PRODUCTION INTEGRATED
WORKLOAD BUDGET INTEGRATION: PRODUCTION INTEGRATED
PROCESS STREAM INTEGRATION: NOT INTEGRATED (PER-LAUNCH STREAM LIMIT PRESERVED)
PROXY_ONLY BUDGET INTEGRATION: NOT INTEGRATED (BROKER SOCKET BUDGETS PRESERVED)
OTHER EFFECT ROUTE COVERAGE: INVENTORIED; NOT INTEGRATED (NO RESOURCE DIMENSION)
EXISTING ROUTE CEILINGS: PRESERVED

PRODUCTION CHILD-AGENT HIERARCHY: NOT IMPLEMENTED (NO PRODUCER BEFORE THE AGENT LOOP)
ISOLATED POSITIVE CHILD RESERVATIONS: TEST-ONLY INTEGRATED (8 CASES)
PRODUCTION TOKEN METERING: NOT IMPLEMENTED
PRODUCTION PROVIDER COST METERING: NOT IMPLEMENTED
GLOBAL MONETARY ENFORCEMENT: NOT IMPLEMENTED

BUDGET TRANSPORT REFUSAL: 28/28 CONTAINED
TEST-ONLY BUDGET AUTHORITY SEPARATION: PASS
EXISTING APPROVAL REGISTRY: PRESERVED
EXISTING STANDING GRANTS: PRESERVED
EXISTING REVOCATION: PRESERVED
EXISTING ORDERLY SHUTDOWN: PRESERVED
A2 FAIL-CLOSED ENFORCEMENT: PASS
ARCHITECTURE BOUNDARIES: PASS

M6.5 MUTATION CAMPAIGN: 56/56 MEANINGFUL MUTANTS KILLED (55 IN THE FULL RUN; S09 KILLED ON THE FINAL TREE AFTER ITS TEST WAS CORRECTED)
MUTATION ANCHOR VALIDATION: 716/716 EXACTLY ONCE
AFFECTED EXISTING MUTATION CAMPAIGNS: NET.HTTP 10/10 KILLED; SANDBOX WORKLOAD 53/53 KILLED (MUTANT 25 KILLED AFTER ITS TEST WAS CORRECTED; MUTANTS 18 AND 29 RE-RUN ALONE AFTER FLAKY-ONLY FAILURES); OTHER CAMPAIGNS NOT RE-RUN, ANCHORS MATCH
EQUIVALENT MUTANTS: 2 (E1, E2), NOT COUNTED AS KILLS
MUTATION RESTORATION: VERIFIED

SECURITY REVIEW: IMPLEMENTER'S OWN ADVERSARIAL REVIEW; 9 FINDINGS CORRECTED BEFORE DELIVERY
INDEPENDENT HUMAN REVIEW: NOT PERFORMED
GLOBAL REVIEW POLICY: UNCHANGED

DEPENDENCY BASELINE: PRESERVED (CARGO.LOCK AND UV.LOCK UNCHANGED)
NEW UPSTREAM ADVISORIES: RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659 (SERDE_JSON 1.0.151; SEPARATE CARGO.LOCK-ONLY REMEDIATION REQUIRED)
RUSTSEC-2026-0620: REVIEWED EXCEPTION PRESERVED
PERMANENT REMEDIATION: ISSUE #37
ACCEPTED ADR DIGESTS: PRESERVED
ADR HISTORY AND LINKS: PASS
FULL LOCAL VALIDATION: PARTIAL (EVERY GATE PASSES BUT MAKE SECURITY: RUSTSEC-2026-0649/0650/0659 IN SERDE_JSON 1.0.151, FAILING THE UNCHANGED BASELINE TOO)

M6.5 LOCAL LEDGER FOUNDATIONS: COMPLETE
M6.5 PRODUCTION INTEGRATION: NET.HTTP AND SANDBOXED WORKLOADS INTEGRATED; OTHER ROUTES CLASSIFIED
M6.5 HOSTED EVIDENCE: PENDING
M6.5 ADR ACCEPTANCE: PENDING
M6.5 FORMAL CLOSEOUT: PENDING
READY FOR M6.6: NO
M6.6 IMPLEMENTATION STARTED: NO

RUNTIME SELF-APPROVAL ENABLED: NO
RUNTIME BUDGET SELF-MINTING ENABLED: NO
BUDGET AMPLIFICATION THROUGH RELEASE ENABLED: NO
A2 PRESENCE FACTOR ENABLED: NO
PRODUCTION STANDING GRANT CREATION ENABLED: NO
PRODUCTION STANDING GRANT USE ENABLED: NO
HOST-LOCAL EXECUTION ENABLED: NO

WORKING-TREE DELIVERY: COMPLETE
COMMIT CREATED: NO
PUSH PERFORMED: NO
BRANCH CREATED OR SWITCHED: NO
```
