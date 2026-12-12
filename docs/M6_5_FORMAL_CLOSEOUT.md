# M6.5 -- formal closeout: hierarchical budgets

**Status (2026-12-11): closed by the sole maintainer's decision, with no
independent review performed.** M6.5 -- the hierarchical budget ledger --
and M6.5.1 -- its process-output and `PROXY_ONLY` integrations -- are
implemented and hosted-verified, and close together as one milestone:

- `82de598` built the ledger (schema 18, five dimensions);
- `b5a571a` extended it (schema 19, eight dimensions);
- CI #260 at `0bf010f`, whose only change after `b5a571a` is three
  `pyproject.toml` build requirements, passed every job, 33 of 33, on Linux,
  Windows and macOS -- its macOS `make test` in the run's second attempt;
- CodeQL's Push #67 (`b5a571a`) and #68 (`0bf010f`) passed 4 of 4 each.

[ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md)
is accepted, OD-1 to OD-14 as revised.

**No production child budget exists.** Every admitted run's root budget is
allocated from the operator's configuration and charged by `net.http`,
sandboxed workloads (their capture capacity included) and `PROXY_ONLY`
environments (their delegated allowance); a child's reservation and
settlement run in the authority's test builds alone, because no production
producer of a child run exists before the agent loop. No token, money or
tool-call dimension exists, and no per-tunnel mediation.

CONTRIBUTING.md requires an independent review of `82de598`'s and
`b5a571a`'s authority changes. **That review has not been performed** (§26,
§27). M6.6 is next and has not started.

## 1. Verified baseline

| | |
|---|---|
| checkout | `C:\Users\Kullanici\Desktop\DireWolf\DireWolf`, branch `main` |
| `HEAD` = `origin/main` | `0bf010f86f658216ec1856d7152a39e809fb393f` (`Merge pull request #39`) |
| working tree | clean, nothing staged, no stash |

| revision | what |
|---|---|
| `3bf50ab95bc58f53fd0561cc869637b2e4cfb912` | ADR-0084 accepted, M6.4 closed |
| `82de5980492b5acd78e8c15f908fe6d11ae33582` | M6.5: the hierarchical budget ledger |
| `c99c22ebe79ee5a6eca40172b44d6dc378178a95` | `serde_json` 1.0.157 and the yanked crates replaced |
| `76ebf68f445b6fa1dd7fbbe3434bf7f2481284bb` | the broker's launch leak test in a process of its own |
| `5b7f383e3b8eb9127d12a8826f930f6d52df1a57` | uv 0.13.10 to 0.13.13 in `.github/actions/setup` |
| `33b1be13180c1649b3aae79c86200f0eb80be76b` | merge of PR #40 (`5b7f383`) |
| `b5a571af5340bcd6efdfff683228bf8561bb0bb8` | M6.5.1: process-output and `PROXY_ONLY` budgets |
| `056eb90d2e5d8d2a3560aea8fc564c11c1400e7b` | the `uv-build` requirement updated |
| `0bf010f86f658216ec1856d7152a39e809fb393f` | merge of PR #39 (`056eb90`) |

`b5a571a` is byte for byte the tree M6.5.1's report delivered (45 files).
`b5a571a..0bf010f` changes `evals/pyproject.toml`, `runtime/pyproject.toml`
and `tools/dwcheck/pyproject.toml`, one line each -- their `uv-build`
requirement; no authority, broker, sandbox, protocol, schema, ledger, lock
or CI file. CI #260's evidence is therefore `b5a571a`'s production code's.

## 2. The M6.5 implementation

`82de598` built the ledger
([M6_5_IMPLEMENTATION.md](M6_5_IMPLEMENTATION.md)): store schema 18; one root
budget per admitted run, allocated once from configuration in its
admission's transaction; every `net.http` hop and sandboxed workload charged
in its intent's transaction, never refunded, a second ceiling beside each
route's own; five closed dimensions in checked integers; subtractive
reservations and exact settlement in test builds only; no DWKP budget
operation. Its local evidence -- 26 cases in 21 tests, 28 DWKP cases, 16
crash windows, 56 of 56 mutants -- was schema 18's and stays recorded as run.
Its own CI, #252, failed only `dependencies` (§4); CI #257 at `33b1be1`
passed 33 of 33.

## 3. The M6.5.1 resource integrations

`b5a571a` closed the two residuals M6.5 recorded
([M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](M6_5_1_RESOURCE_BUDGET_INTEGRATION.md)):
a workload is charged the capture capacity of both its streams -- twice the
final, policy-narrowed `stream_limit` -- with its intent; a `PROXY_ONLY`
environment is charged the whole upload and download allowance its proxy is
delegated, with its preparation's intent, before the broker is asked. Store
schema 19 adds the three dimensions without giving an older run any of them;
a spend is accepted only at exactly its intent's recorded bound; the start
refuses a ledger in which an effect lacks a required charge. While
validating, it also moved the approval registry's and standing grants'
crash evidence to schema 19 (hosted gates outside `make test`, which still
pinned 18) and gave the ledger's many-contender tests the registry's lock
wait. Its production changes are the ledger and its producers and
consumers: the schema, admission, the workload route, environment
preparation and the operator's sandbox file.

## 4. The separate dependency remediation

CI #252 at `82de598` failed only `dependencies`: RUSTSEC-2026-0649, -0650
and -0659 in `serde_json` 1.0.151, published after CI #247. `c99c22e`
changed `Cargo.lock` and `fuzz/Cargo.lock` alone -- `serde_json` 1.0.157,
and the yanked `serde` 1.0.230 and `pin-project-lite` 0.2.19 replaced.
Nothing of M6.5 depended on it. The dependency gate has passed since.

## 5. The broker leak-test isolation

`76ebf68` runs the broker's `launches_leave_no_descriptor_or_thread_behind`
in a process of its own, because other tests' pipes and pidfds in the same
process could change its process-wide count. The assertion is unchanged.
M6.5.1's mutation review counted no mutant killed by that test alone.

## 6. PR #40 and PR #39

Two dependency updates, each its own pull request, neither part of M6.5:

- PR #40 (`5b7f383`, merged as `33b1be1`): uv 0.13.10 to 0.13.13 in the CI
  setup action's pinned requirements.
- PR #39 (`056eb90`, merged as `0bf010f`): the `uv-build` build-system
  requirement of the three Python projects. `uv.lock` is unchanged by it.

## 7. Hosted CI: #259 and #260

| run | revision | attempt | result |
|---|---|---|---|
| CI #259 (48825186165) | `b5a571a` | 1 | 31 jobs `success`; macOS `make test` cancelled before any step ran; the aggregate `CI` job `failure` |
| CI #260 (48831410927) | `0bf010f` | 1 | the same: 31 `success`, macOS `make test` cancelled before any step ran, `CI` `failure` |
| CI #260 | `0bf010f` | 2 | **33 of 33 `success`**: macOS `make test` ran 18:21:43 to 18:29:23 UTC; the aggregate `CI` job succeeded |

CI #260's second attempt re-ran the two jobs that had not passed; the other
31 jobs are attempt 1's, executed once (started 17:00 UTC) and carried into
attempt 2 -- their evidence is attempt 1's and is recorded so (§17's bundles
say "attempt 1"). The two cancellations are attributed by the owner to
runner capacity; GitHub's records show only that the job never started a
step. No CI requirement changed: macOS stays required, nothing is optional,
no job continues on error, the aggregate is unchanged, and no macOS
exception exists.

## 8. CodeQL

| run | revision | Rust | Python | JavaScript/TypeScript | Actions |
|---|---|---|---|---|---|
| Push #67 (48825185174) | `b5a571a` | success | success | success | success |
| Push #68 (48831410170) | `0bf010f` | success | success | success | success |

A successful analysis is not an empty alert list (§25).

## 9. Platform tests

| platform | job | Rust (81 result records each) | Python |
|---|---|---|---|
| Linux | CI #260 attempt 1 | 1 993 passed, 0 failed, 138 ignored | 2 405 passed, 20 skipped |
| Windows | CI #260 attempt 1 | 1 100 passed, 0 failed, 8 ignored | 2 343 passed, 82 skipped |
| macOS | CI #260 attempt 2 | 1 163 passed, 0 failed, 8 ignored | 2 359 passed, 66 skipped |

Ignored and skipped tests are not passes: the ignored ones are those
their own tasks run (real OCI, crash children, other identities), the
skipped ones tests that do not apply to the platform. M6.5.1's local run (an isolated copy with no
`.git`) failed only the history-anchor test; Linux's 2 405 include it, and
`make adr-history` passed in the `boundaries` job: the committed revision
meets the requirement the copy could not exercise. The local record stays
as it was.

## 10. Budget ledger evidence

`authority boundary` (attempt 1):

> budget ledger: 50 cases in 39 tests, each once (component 7, end-to-end-fake-broker 19, isolated-positive 11, multi-handle-concurrency 5, property 1, structural 7)

| level | M6.5 (schema 18) | M6.5.1 | total |
|---|---:|---:|---:|
| component | 4 | 3 | 7 |
| end-to-end, fake broker | 7 | 12 | 19 |
| isolated positive | 8 | 3 | 11 |
| multi-handle concurrency | 2 | 3 | 5 |
| property | 1 | 0 | 1 |
| structural | 4 | 3 | 7 |
| | **26** | **24** | **50** |

M6.5.1's 24: component -- `process-output-charge-bounds`,
`proxy-allowance-charge-bounds`, `run-resources-configured-or-derived`;
structural -- `spend-at-its-intents-bound`, `uncharged-effect-fails-start`,
`schema-19-migration-preserves-history`; multi-handle concurrency --
`concurrent-last-new-dimension-unit`, `concurrent-preparations-charge-once`,
`preparation-racing-release`; end to end with a fake broker --
`output-charged-at-policy-narrowed-bound`,
`output-exhaustion-refuses-launch`, `output-ceiling-independent`,
`output-charge-kept-every-outcome`, `output-approval-not-spent-on-refusal`,
`proxy-allowance-charged-at-preparation`,
`authority-broker-allowance-consistent`,
`proxy-environment-reuse-charged-once`, `proxy-failure-keeps-charge`,
`proxy-recreation-no-refill`, `proxy-exhaustion-refuses-preparation`,
`no-network-no-proxy-authority`; isolated positive --
`output-hierarchy-ceiling`, `proxy-hierarchy-ceiling`,
`mixed-dimension-reservation`.

The task's parser takes each case once, at its level, in exactly the 39
tests, and refuses a missing, repeated, unknown or relabelled case and a
zero-test run. A fake-broker case is the real authority and store with a
broker that records what it is sent -- not a container. A structural case
is a database or start-up assertion. **The 11 isolated-positive cases are
test-build cases; none is evidence of a production child budget.**

## 11. The runtime's refusal

> budget DWKP: 2 tests, 40 cases contained

Two tests on the production server: M6.5's -- four budget operations and
twelve claims, each claim in the envelope and in the payload, 28 cases --
and M6.5.1's -- six claims (`process_output_budget`,
`proxy_upload_allowance`, `proxy_download_allowance`, `output_charged`,
`proxy_bytes_charged`, `environment_budget_top_up`), 12 cases -- each
undecodable before the state layer, each refusal audited. The split is the
transport audit's designed rate limit (32 records of a class per 60-second
window, the rest counted in one `transport.audit_suppressed` record), which
40 refusals on one server would exceed; the limit is unchanged.

## 12. Real-process crash evidence

> budget ledger crash evidence: 25 cases, each a real process killed at its window by this supervisor and recovered by another

M6.5's 16 windows (allocation, charge, reservation, settlement, the
schema-18 migration) and M6.5.1's nine: `proxy-before-spend` (R),
`proxy-before-commit` (B) -- no environment, no spend; `proxy-after-commit`
(C), `proxy-before-dispatch` (h), `proxy-after-broker` (i) -- both spends
kept, no usable environment, nothing prepared again;
`migration-19-before-transaction` (y), `-after-schema` (z),
`-before-commit` (H) -- the store at 18 until the recovering start migrates
it; `migration-19-after-commit` (I) -- at 19, every older row kept. Each
case is a child killed with SIGKILL at its window and recovered by another
process, the audit chain verified: intent and charge commit together or not
at all; no partial allowance, duplicate charge, refund, remint or
redispatch. These are process kills, not power loss.

## 13. The real-OCI ledger cases

`sandbox egress` (attempt 1): 138 cases at `real-oci` and 19 `in-process`,
among them the five `ledger-*` cases, each `real-oci`, enforced by
`authority-ledger`:

| case | outcome | what it shows |
|---|---|---|
| `ledger-allowance-charged-with-the-intent` | `1048576-each-way-as-delegated` | the environment's recorded allowance, the intent's audit and the root's spends agree, each way |
| `ledger-workload-uses-the-charged-environment` | `200-allowance-charged-once` | a real workload reaches its destination through the charged environment, which is charged no second allowance |
| `ledger-workload-capture-charged-at-its-bound` | `both-streams-at-the-recorded-bound` | the workload's capture charge is twice its recorded stream bound, not what it printed |
| `ledger-new-environment-charged-anew` | `2097152-none-refunded` | a destroyed environment keeps its charge; its successor is charged anew |
| `ledger-exhausted-preparation-creates-nothing` | `BUDGET_EXHAUSTED-no-record-no-container` | a production refusal on a real runtime: no environment record and no container -- nothing was executed |

The fifth case is a refusal; it launched nothing.

## 14. Approval and standing-grant regressions

Unchanged by M6.5 and passed at `0bf010f` (attempt 1):

| evidence | result |
|---|---|
| approval registry | 34 cases, each once |
| approval registry crash recovery | 56 real-process cases, at schema 19 |
| approval hardening | 57 cases in 22 tests (component 54, end to end with a fake broker 3) |
| approver operations | 22 registry cases (component 15, end to end with a fake broker 7) |
| approver identities | 11 cases, four identities; revocation identities 9 cases, four identities; approver evidence 6 cases, three identities; cross-uid 7 cases |
| standing grants | 36 cases in 37 tests (component 19, end to end with a fake broker 13, isolated positive 2, structural 2) |
| standing-grant DWKP | 24 cases contained |
| standing-grant identities | 13 cases, four identities |
| standing-grant crash recovery | 20 real-process cases, at schema 19 |
| production approval (`sandbox workload`) | 7 cases, real OCI, the released serve, broker and trusted client, two identities |
| production hardening | 11 cases (3 real OCI, 8 real production with nothing run), three identities |
| authority-security evals | 5 passed, none pending |

No standing grant can be created or spent in a shipped build, and no A2
exists; none of these cases says otherwise.

## 15. Orderly shutdown

> orderly stop: 36 cases in 14 + 6 tests, each once (component 21, in-process 6, real-process 9; stops complete 31, incomplete 3, killed 1, poisoned 1)

Unchanged; the stop admits no preparation or launch after its cutoff, and
the ledger's charges are taken inside the routes' existing transactions.

## 16. Release artifact separation

`release build` (attempt 1):

> approval registry separation: 7 release artifacts, no test-only seam
> standing grant separation: 7 release artifacts, no test-only seam
> budget ledger separation: 7 release artifacts, no test-only seam

The budget scan reads the seven release artifacts for every test-only trace
of the ledger -- the hierarchy's reservation, settlement and node charge,
`BudgetRefused`, the crash children -- and finds the daemon's production
literals (the node's identity domain, the unbudgeted-charge refusal, the
delegated-allowance basis, the start's refusal of an uncharged workload).
No arbitrary root issuer, corruption hook or crash control is in a shipped
artifact. The scanners are unchanged.

## 17. The integrated M5 gate

`M5 gate` (attempt 1):

> M5 gate: inventory verdict: COMPLETE: 14 bundles of run 48831410927 attempt 1 at 0bf010f86f65, each from its job on a GitHub-hosted runner, judged again
> attributed inventory: 680 of 680 cases judged again; not yet required: none (0 cases)
> M5e acceptance verdict: READY

The 680 are the 675 attributed before M6.5.1 and its five real-OCI ledger
cases. The gate's bundled M5 eval verdicts were 4 passed; its own
`direwolf_evals check` of the `m5e-gate` and `pending-kernel` suites gave 2
passed and 2 pending (`pending-kernel/approval-binding-drift`,
`pending-kernel/model-egress-privacy`, which needs M7). Pending is not
passed. The gate is unchanged.

## 18. Mutation evidence

Recorded in M6.5.1's report §28, local, 2026-12-11, and not re-run here:
this closeout changes documents, ADR metadata and status tests only, and no
file any campaign mutates. Every anchor was validated again on its tree:
752 anchors, each in its file exactly once.

| campaign | meaningful mutants killed |
|---|---:|
| budget ledger | 92 of 92 |
| `net.http` | 10 of 10 |
| sandbox workload (real OCI) | 53 of 53 |
| approval registry | 54 of 54 |
| authority concurrency | 20 of 20 |
| authority shutdown | 28 of 28 |
| sandbox release (real OCI) | 14 of 14 |
| | **271 of 271** |

Qualifications, kept:

- The budget campaign's full run killed 90; M11 and M13 survived as test
  gaps (another constraint refused first) and were killed after their test
  isolated them, in a re-run of 16 affected mutants on the final tree. Not
  every mutant ran in one uninterrupted campaign on one byte-identical tree:
  the campaigns ran on frozen copies that differed from the delivered tree
  only in tests, the task runner, the rule file and the report.
- One concurrency run was interrupted by the hang-up of its session; its
  left mutant was restored, its copy proved equal to its freeze, and the
  campaign re-run from the start. None of the interrupted results counts.
- Three equivalent mutants are documented, not counted (E1, E2 and E3 --
  M6.5's S22).
- 752 anchors, each exactly once; 21 other campaigns not re-run, no changed
  line within eight lines of any of their anchors.
- M6.5's 56 of 56 is predecessor evidence at schema 18; it is not added to
  the 92.

## 19. The owner's decisions A to I

The package of M6.5.1's report, accepted by the owner on 2026-12-11 as
stated there; nothing in it was changed in accepting it:

| | decision | accepted contract |
|---|---|---|
| A | dimensions | eight closed dimensions, each its own unit, no conversion; one combined capture dimension; `net.http` and proxy bytes separate; no tool-call, token, money, daily or principal-wide budget; no combined network cap |
| B | output accounting | twice the final, policy-narrowed `stream_limit`, from the recorded bound; fit checked before any approval or grant is settled or spent; charged with the workload's intent, before dispatch; each stream's bound kept; never refunded; capacity, not output |
| C | `PROXY_ONLY` accounting | the whole upload and download allowance, charged in the environment's `PREPARING` transaction before the broker is asked, bound to that environment and run; the broker sent the grant recorded and charged; reuse delegates nothing new; a new environment needs a new charge; exhaustion refuses the preparation; no partial debit, free recreation or destruction refund; environment-level, no per-tunnel mediation |
| D | independent ceilings | the ledger is a further ceiling; `NetBudget`, the workload budget, stream bounds, socket budgets, tunnel limits, grants, the operator's egress, the IP guard and server name, F-17, F-01, capability, policy and approval gates all stand; a budget authorises nothing |
| E | no refunds | committed charges kept after empty or truncated output, failure, `UNKNOWN`, broker disconnect, destruction, restart, an ending or a lower usage report; a refusal that commits nothing charges nothing; settlement returns only reserved, never-spent capacity |
| F | migration | 17 to 18 allocates nothing; 18 to 19 adds the three dimensions and the bound linkage; older nodes contract 18 with zero new allocations; history kept, nothing invented; older `PROXY_ONLY` environments stay without an allowance; transactional, forward only, a later schema refused |
| G | configuration | `[budget] output_bytes`, `proxy_upload_bytes`, `proxy_download_bytes`; defaults `workloads x 262 144` and 8 times each direction's grant; zero proxy capacity for `NO_NETWORK` or no sandbox at admission, no later top-up; past 2^62 - 1, an unknown key, or a proxy key without egress refuses the file; existing files valid |
| H | protocols | DWKP, the private broker protocol and the approver protocol unchanged; no runtime budget operation, usage report, parent choice, top-up or refund; strict decoding |
| I | evidence | 50 cases in 39 tests; 40 DWKP cases in two tests; 25 crash cases; seven release artifacts; the five real-OCI ledger cases; property, concurrency and the local mutation review; `make test` on three platforms; the CI aggregate -- **all met** (§7-§18) |

## 20. ADR-0085 accepted

Accepted 2026-12-11 on the owner's authorization, OD-1 to OD-14 as revised,
after CI #260's evidence and a reading of `b5a571a`'s code against
ADR-0085 §1-§18 -- the bounds (`MAX_BUDGET_UNITS` = 2^62 - 1, a capture
charge at most 2 x 131 072, depth 3, eight open children, 64 nodes per
root, contract 19), the three spend sources, the four audit kinds, the
derived defaults and the refusals. No discrepancy was found and no decision
was altered.

| | accepted contract | checked against |
|---|---|---|
| OD-1 | eight closed dimensions and units; no fungibility; no combined network cap | `vector-closed-dimensions`, `schema-bounds-are-the-ledgers`, the two charge-bounds cases |
| OD-2 | non-negative integers at most 2^62 - 1, checked, the same bound in SQL; no floating point; vectors all or nothing; configured amounts narrowed only where stated; a stated run budget past the bound refused | `units-bounds-checked`, `database-refusals`, `run-resources-configured-or-derived` |
| OD-3 | one root per run, in its admission's transaction, from the operator's configuration; a replay allocates nothing; no runtime amount, no top-up; contract 19; G's defaults | `root-allocated-at-admission`, `admission-replay-allocates-nothing`, `root-allocation-from-configuration`, `no-network-no-proxy-authority` |
| OD-4 | subtractive, immutable identity, a key unique under its parent, same-amount replay, changed-amount refusal, all eight at once, depth 3, 8 open children, 64 nodes; no production producer | `reservation-subtractive`, `reservation-replay`, `topology-bounds`, `mixed-dimension-reservation` (test builds) |
| OD-5 | F = A - S - C - T >= 0 per line; A_root = Σ F(open) + Σ S(all) per dimension; S, C, T from their records; F never stored; the start checks eight lines, counts, bound linkage and required charges; no repair | `property-conservation`, `forged-count-fails-start`, `uncharged-effect-fails-start` |
| OD-6 | three sources, each its own dimensions; each charge on its run's open intent at exactly its bound; one per effect and dimension; zero not recorded; immutable; atomic with its intent | `net-hop-charged-at-intent`, `workload-charged-at-intent`, `spend-at-its-intents-bound`, `proxy-allowance-charged-at-preparation`, the crash cases |
| OD-7 | `OPEN` to `SETTLED` once, after every child; returns A - S - T; a root never settles; nothing reopens | `nested-settlement`, `settlement-terminal`, `spend-settle-race` (test builds) |
| OD-8 | the whole committed charge kept, whatever the outcome, for hops, workloads, capture and allowances | `unknown-outcome-keeps-charge`, `output-charge-kept-every-outcome`, `proxy-failure-keeps-charge`, `proxy-recreation-no-refill` |
| OD-9 | a finite lifetime balance per run; no rollover or refill; no daily or principal-wide pool; tokens and money later, with trusted producers | `restart-refills-nothing` |
| OD-10 | an ended run takes no spend or reservation; endings refill nothing; ADR-0064's ordering | `database-refusals` (an ended run), `preparation-racing-release` |
| OD-11 | schemas 18 and 19 as built; history kept; zero new authority for older nodes; nothing fabricated | `migration-allocates-nothing`, `schema-19-migration-preserves-history`, the migration crash cases |
| OD-12 | production: `net.http` hops, workload launches and seconds, capture capacity, `PROXY_ONLY` allowances; route ceilings kept; filesystem, `secret.use` and host execution not integrated; no per-tunnel mediation | `route-ceiling-independent`, `output-ceiling-independent`, the `output-*` and `proxy-*` cases, the five real-OCI cases |
| OD-13 | no runtime budget operation or usage claim; the hierarchy test-only; release separation; every protocol unchanged | the 40 DWKP cases; the separation scan |
| OD-14 | `budget.allocated`, `budget.spent`, `budget.reserved`, `budget.settled`, each with its provenance and basis, reservations and settlements from test builds only; TX081 to TX084; the evidence of §10-§16 | the evidence tasks; `make arch` |

## 21. ADR inventory and digests

| | before | after |
|---|---:|---:|
| records (0000-0085) | 86 | 86 |
| Accepted | 69 | **70** |
| Proposed | 13 | **12** (0051, 0060-0061, 0065-0066, 0068-0074) |
| Superseded | 4 | 4 (0001, 0002, 0007, 0057) |
| `accepted.sha256` entries | 73 | **74** |

`dwcheck adr --record` added one line, ADR-0085's. The 73 earlier entries
are byte for byte as they were; no accepted ADR's body changed; no digest was
regenerated to hide a change. The index records ADR-0085's effects on
others, none of whose bodies changed: ADR-0039, store schemas 18 and 19;
ADR-0013 point 4, refined -- "subtractive" and "unused portions return" made
exact as a ledger. ADR-0048, ADR-0050, ADR-0052 and ADR-0064 are built on,
not amended: the proxy's socket budgets, `NetBudget`, the workload budget and
its stream bounds, and the ending gate keep their contracts. No other
Proposed ADR was accepted; no record 0086 exists.

## 22. The conservation contract

For each node and each of the eight dimensions, A (allocated, immutable),
S (its own spends), C (its open children's allocations) and T (its settled
children's S + T), kept equal to their records by the store's triggers;
the available balance F = A - S - C - T is derived, never stored, never
below zero. For each root and dimension, A_root = Σ F over the open nodes
+ Σ S over all nodes. A start that finds a count not equal to its records,
a node without its eight lines, a spend not at its record's bound, or an
effect without its required charge refuses to serve; nothing is repaired or
enlarged.

## 23. Production route coverage

| resource | state |
|---|---|
| `net.http` requests, outbound and inbound bytes | production integrated; `NetBudget` kept |
| workload launches, wall-clock seconds | production integrated; the workload budget kept |
| process-output capture capacity | production integrated; each stream's bound kept |
| `PROXY_ONLY` upload and download allowances | production integrated, per environment; the broker's socket budgets kept |
| distinct origins, tunnel counts | independent ceilings, not quantities |
| filesystem operations, `secret.use` | not integrated: no dimension |
| model tokens, provider cost | future producer required (M7) |
| child-agent reservations | test-only; future producer required (the agent loop) |

## 24. The migrations, reconciled

Schema 17 to 18 (`82de598`) created the ledger's tables and allocated
nothing: a run admitted before 18 has no root and is reaped by the start
that migrates it. Schema 18 to 19 (`b5a571a`) added the three dimensions,
the third source, the environment's allowance and a node's contract: every
older node keeps contract 18 and gets zero of each new dimension; no
historical capture or proxy use is reconstructed; an older `PROXY_ONLY`
environment keeps no recorded allowance and owes no charge; the start asks
of an older node only what its contract owed. Both are one transaction,
forward only; a later version is refused. Schema 19 is current; 17 and 18
are history.

## 25. Dependencies and code scanning

- `make security` passed at `0bf010f`: both Cargo workspaces "advisories
  ok, bans ok, licenses ok, sources ok"; `pip-audit` "No known
  vulnerabilities found"; every action pin verified.
- RUSTSEC-2026-0620 remains a reviewed exception, not fixed upstream: the
  affected `curve25519-dalek` 4.1.3 is still in the graph through `age`.
  Both deny files keep it with its justification and removal criteria, and
  `unused-ignored-advisory = "deny"`; its removal is tracked in
  [issue #37](https://github.com/Onwcan/DireWolf/issues/37). The passing
  gate is not a fix.
- `Cargo.lock`, `fuzz/Cargo.lock`, `uv.lock` and both deny files are
  unchanged by M6.5.1 and by this closeout.
- **86 code-scanning alerts are open, none dismissed**: 55
  `rust/cleartext-logging`, 22 `rust/cleartext-storage-database`, 8
  `py/clear-text-logging-sensitive-data`, 1
  `py/clear-text-storage-sensitive-data`. 71 are in test files; 15 are
  elsewhere and older than M6.5 (`scripts/dw.py`, the broker's `main.rs`
  and peer harness, the authority's `server/mod.rs`). M6.5's analysis
  opened #78 to #85 and M6.5.1's #86 to #93, all in the test-only
  `budget_route_tests.rs`, `budget_resource_tests.rs` and
  `tests/sandbox_lifecycle.rs`, flagging generated test identifiers written
  to a test log or store. None is triaged one by one by this record.

## 26. Review status

CONTRIBUTING.md's rule is unchanged: a change to `crates/dwkd-authority/`,
`crates/dwkd-broker/` or `crates/dwk-proto/` requires a reviewer other than
its author. SECURITY.md says the same. The facts:

- `82de598` and `b5a571a` changed the authority and were committed to
  `main` with no review by another person recorded.
- Their review is the implementer's own, AI-assisted and adversarial: M6.5's
  report §31 and M6.5.1's report §29, with the findings each corrected
  before its commit and the attacks reviewed with no defect found. **That is
  not an independent human review.**
- The repository has one maintainer.

## 27. The sole maintainer's decision

**The decision (2026-12-11).** The sole maintainer directs that M6.5 closes
now and that milestone engineering continues, with the independent human
review deferred, not performed. It covers:

- the authority implementation at
  `82de5980492b5acd78e8c15f908fe6d11ae33582` (M6.5) and
  `b5a571af5340bcd6efdfff683228bf8561bb0bb8` (M6.5.1);
- this closeout package, and the decision to close M6.5.

It is not:

- a review, by the maintainer, the implementer or the AI-assisted process;
- an extension of M6.3's or M6.4's variance, which named `c04121c` and
  `ef82273` alone;
- an exemption for any later change: M6.6, M6.7 and every later change to
  the authority, the broker, the protocol or a dependency of authority code
  still need a reviewer other than the author;
- a CI evidence exception: every technical requirement stands and was met
  (§7-§18);
- a change to CONTRIBUTING.md, SECURITY.md, CI or any repository setting.
  None is changed.

**Compliance: not met.** For `82de598` and `b5a571a` the rule's requirement
stands and is unmet; the closure is a recorded variance for those revisions.
What would meet it: a reviewer other than the author reviews both authority
changes, with this closeout, the two reports and ADR-0085, and the review is
recorded -- when a qualified reviewer is available, and before any claim of
stronger assurance or of production readiness.

## 28. Limitations kept

The closure is not universal resource metering:

- no production producer of a child budget and no hierarchical subagent
  execution; the hierarchy is test builds only;
- no tool-call, filesystem-quantity, `secret.use`-quantity, token or money
  dimension; no daily or principal-wide pool; no combined `net.http` and
  `PROXY_ONLY` byte cap;
- no per-tunnel authority mediation: an environment's allowance, not its
  traffic, is charged;
- capture capacity, not every byte a process produced; bounds, not
  measurements; no refund of unused committed capacity;
- no proxy authority from a sandbox attached after admission; no
  migration-created authority; no automatic repair of an inconsistent
  ledger;
- no A2 presence factor; no production standing-grant creation or use; no
  positive broad-scope approval consumption; no host-local execution;
- RUSTSEC-2026-0620's exception (§25); the 86 open alerts (§25); the
  independent review (§26-§27);
- F-05, F-12, F-17's and the pre-M6 ledger's other residuals, and M5e.2's
  issue-tracked partial completion, unchanged.

These are scope and architecture, not failed evidence.

## 29. M6.5's closure

| condition | state |
|---|---|
| M6.5 and M6.5.1 implemented | done: `82de598`, `b5a571a` |
| a hosted run with every job passed, at their production code | **done**: CI #260, 33 of 33, at `0bf010f` (macOS in attempt 2) |
| the named hosted evidence (§10-§17) | done |
| ADR-0085 decided, its digest recorded | **done**: accepted, OD-1 to OD-14 as revised; 74 digests |
| the dependency gate | passing (§25) |
| the mutation review | 271 of 271 meaningful mutants, local, with §18's qualifications |
| an independent review, recorded | **not performed**; the sole maintainer's decision (§27) |
| this closeout's own CI | pending its commit and push |

**M6.5 is closed by the sole maintainer's decision.** Its engineering --
M6.5 and M6.5.1 -- is complete and its hosted technical evidence verified;
its governance compliance is not met (§27). M6 itself is not complete.

## 30. M6.6's entry: host execution under approval

**M6.6 is the next engineering task.** It starts after this closeout is
committed and its CI passes, on the owner's authorization. Nothing of it is
started here.

The plan's scope ([M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md),
"M6.6 -- host execution under approval"): the host floor (ADR-0045) wired
to approvals, with the executable's and environment's identity checked at
use; tests that `DENY` without `--allow-host-execution`, without an
approval, with an A1 approval, and on any binary or environment drift; no
sandbox-to-host escalation; `process-broker` evidence. Its exit is **wired
and shown to deny**: host execution is not enabled, and M6 does not call it
complete.

What it inherits, unchanged:

- ADR-0078's floor: every host-environment action is an A2 class; A2 needs
  a verified presence factor; M6 builds none; A1 is never recorded or
  accepted as A2.
- No budget, standing grant, operator setting or approval enables a host
  launch, and no positive host launch is made merely to obtain a test.
- The ledger does not charge host `process.exec`, and no production path
  enables it.

If its decisions need a record, it is a new Proposed ADR, expected to be the
next one; none is written here.

## Final status

```
BASELINE REVISION: 0bf010f86f658216ec1856d7152a39e809fb393f
BASELINE BRANCH: main

M6.5 IMPLEMENTATION REVISION: 82de598
M6.5.1 IMPLEMENTATION REVISION: b5a571a
PR #39 MERGE: VERIFIED (3 PYPROJECT.TOML LINES)
PRODUCTION SOURCE IDENTITY: 0bf010f's production sources are b5a571a's

CI #259: FAILURE (31 SUCCESS; MACOS MAKE TEST CANCELLED UNEXECUTED)
CI #260: SUCCESS (33/33)
CI #260 ATTEMPT: 2 (MACOS MAKE TEST AND THE AGGREGATE; 31 JOBS FROM ATTEMPT 1)
CODEQL PUSH #67: SUCCESS (4/4)
CODEQL PUSH #68: SUCCESS (4/4)

LINUX MAKE TEST: PASS (1993 RUST, 2405 PYTHON)
WINDOWS MAKE TEST: PASS (1100 RUST, 2343 PYTHON)
MACOS MAKE TEST: PASS (1163 RUST, 2359 PYTHON; ATTEMPT 2)
CI REQUIREMENTS: UNCHANGED
MACOS EXCEPTION CREATED: NO

DEPENDENCY SECURITY: PASS
M5 INTEGRATED GATE: READY
M5 ATTRIBUTED INVENTORY: 680/680 (ATTEMPT 1)
M5 EVALS: 2 PASSED, 2 PENDING

BUDGET LEDGER EVIDENCE: 50/50
BUDGET DWKP REFUSAL: 40/40
REAL-PROCESS BUDGET CRASH: 25/25
REAL-OCI LEDGER EVIDENCE: 5/5
BUDGET RELEASE SEPARATION: 7/7

TOTAL MEANINGFUL MUTATION KILLS: 271/271 HISTORICAL

STORE SCHEMA: 19
BUDGET DIMENSIONS: EIGHT CLOSED

ADR-0085: ACCEPTED (OD-1 TO OD-14, AS REVISED)
ACCEPTED DIGEST ENTRIES: 74 (1 NEW; 73 PRESERVED)

INDEPENDENT HUMAN REVIEW: DEFERRED; NOT PERFORMED
SOLE-MAINTAINER DECISION: M6.5 CLOSED; VARIANCE FOR 82de598 AND b5a571a ONLY
GOVERNANCE COMPLIANCE: NOT MET
GLOBAL REVIEW POLICY: UNCHANGED

M6.5 ENGINEERING IMPLEMENTATION: COMPLETE
M6.5.1 ENGINEERING IMPLEMENTATION: COMPLETE
M6.5 FULL HOSTED TECHNICAL VERIFICATION: VERIFIED (CI #260)
M6.5 FORMAL CLOSEOUT: CLOSED BY SOLE-MAINTAINER DECISION; INDEPENDENT REVIEW NOT PERFORMED
M6.5.2 CREATED: NO
FINAL CLOSEOUT COMMIT HOSTED CI: PENDING

PRODUCTION CHILD-AGENT AUTHORITY ENABLED: NO
COMMITTED CHARGE REFUNDS ENABLED: NO
A2 PRESENCE FACTOR ENABLED: NO
PRODUCTION STANDING GRANT CREATION ENABLED: NO
HOST-LOCAL EXECUTION ENABLED: NO

NEXT ENGINEERING TASK: M6.6 HOST EXECUTION UNDER APPROVAL
M6.6 IMPLEMENTATION STARTED: NO
```

## Follow-up, 2026-12-12: the closeout commit's hosted CI

The final status above was written before its own commit's runs; it is kept
as written. The closeout was committed as `161fec2`, and its runs read
afterwards:

- **CI #261** ([run 48897371862](https://github.com/Onwcan/DireWolf/actions/runs/48897371862))
  on `161fec2`: 33 of 33 jobs succeeded in the first attempt, `make test` on
  Linux, macOS and Windows among them; the `process-broker` job reported its
  137 process cases and six cross-UID cases.
- **CodeQL Push #69** ([run 48897370933](https://github.com/Onwcan/DireWolf/actions/runs/48897370933)):
  4 of 4.

The line "final closeout commit hosted CI: pending" is therefore satisfied
by CI #261. Code scanning then showed 86 open alerts, none dismissed. M6.5's
closure and its variance are unchanged by this follow-up. M6.6 began after
it, on `161fec2` ([M6_6_IMPLEMENTATION.md](M6_6_IMPLEMENTATION.md)).
