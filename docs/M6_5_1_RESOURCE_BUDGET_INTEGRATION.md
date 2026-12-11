# M6.5.1 -- resource budget integration: process output and `PROXY_ONLY` allowances in the ledger

**Record:** [ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md)
(**Proposed**, revision 1). **Plan row:** [M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md)
M6.5. **Built on:** `33b1be1` (M6.5 committed as `82de598`, hosted-verified
by CI #257). **Store schema:** 19. **Hosted evidence:** pending the commit.

M6.5 left two resources outside its ledger: the output a sandboxed workload
is allowed to have captured, and the bytes a `PROXY_ONLY` environment's
proxy may carry. M6.5.1 brings both into the same ledger, as three more
closed dimensions. A workload is charged, with its intent, the capture
capacity both its streams were authorised at their final policy-narrowed
bound. A `PROXY_ONLY` environment is charged, with its preparation's
intent and before the broker is asked, the whole upload and download
allowance its proxy is delegated. Each charge is a bound, not a measurement,
and none is ever refunded. Store schema 19 adds the dimensions without
giving any older run capacity in them; the start checks that every effect
carries its required charge. The routes' own ceilings and every egress
control are unchanged. This is environment-level allowance accounting,
not per-tunnel mediation, and capture-capacity accounting, not a meter of
every byte a process writes.

## 1. Verified baseline

- Checkout `C:\Users\Kullanici\Desktop\DireWolf\DireWolf`, branch `main`,
  `HEAD` = `origin/main` = `33b1be13180c1649b3aae79c86200f0eb80be76b`
  (`Merge pull request #40 …`, uv 0.13.13), a clean tree, no stash, nothing
  staged.
- History since M6.4's closeout: `82de598` (M6.5), `c99c22e` (the
  dependency remediation), `5b7f383` (uv 0.13.13), `76ebf68` (the broker
  leak-test correction), `33b1be1` (the merge).
- 86 records (0000-0085): 69 accepted, 13 Proposed, 4 superseded; 73
  accepted and historical digests; ADR-0084 accepted; ADR-0085 Proposed.
- PR #39 (uv-build) open and not merged; not modified here. 78 open
  code-scanning alerts, none dismissed. RUSTSEC-2026-0620's reviewed
  exception unchanged, its permanent remediation tracked in issue #37.

## 2. Hosted CI #257

CI #257 (run 48587434904, attempt 1, at `33b1be1`): 33 of 33 jobs
`success` -- `make test` on Linux, macOS and Windows, the authority boundary
job with `make budget-ledger-evidence` and `make budget-ledger-crash-evidence`,
the release build job with `make budget-ledger-separation`, the sandbox
jobs and `dependencies`. CodeQL push #66 (run 48587441289): 4 of 4. It is
M6.5's hosted evidence: the M6.5 contract at schema 18, five dimensions.
CI #256 (run 48581943164, at `76ebf68`) failed only because its macOS
`make test` was cancelled; #257 superseded it.

## 3. Separate dependency remediation

M6.5's own CI (#252 at `82de598`) failed only `dependencies`:
RUSTSEC-2026-0649, -0650 and -0659 in `serde_json` 1.0.151. `c99c22e`
changed `Cargo.lock` and `fuzz/Cargo.lock` alone -- `serde_json` 1.0.157,
and the yanked `serde` 1.0.230 and `pin-project-lite` 0.2.19 replaced -- and
is preserved here byte-for-byte. M6.5.1 upgrades nothing: `Cargo.lock`,
`fuzz/Cargo.lock`, `uv.lock` and both `deny.toml` files are unchanged.

## 4. Broker leak-test correction

`76ebf68` moved the broker's launch leak test -- a count of descriptors and
supervision threads -- into a process of its own, because other tests'
threads in the same process could change the count. The correction and its
assertion are preserved unchanged. No mutant in this report is counted as
killed by that test alone (§28).

## 5. Original M6.5 residuals

M6.5's report recorded process output as a per-launch stream bound with no
ledger dimension (its §24) and `PROXY_ONLY` bytes as **NOT INTEGRATED**,
enforced only at the broker's socket (its §25). Those two residuals are
this change's whole scope. Not in scope and not built: tool-call, token or
money dimensions; per-tunnel mediation; a production child run; daily or
principal-wide allocations; M6.6.

## 6. New resource dimensions

| Dimension | Unit | Source | Per effect |
|---|---|---|---|
| `process_output_bytes` | bytes of capture capacity | `WORKLOAD` | `2 * stream_limit`, at most 262 144 |
| `proxy_bytes_out` | bytes of upload allowance | `PROXY_ENVIRONMENT` | the environment's delegated `max_upload_bytes` |
| `proxy_bytes_in` | bytes of download allowance | `PROXY_ENVIRONMENT` | the environment's delegated `max_download_bytes` |

With M6.5's five, the ledger has eight closed dimensions: the Rust enum and
the schema's `CHECK` list the same eight; no other name parses or stores.
None converts into another; `PROXY_ONLY` bytes are not `net.http` bytes.
`PROXY_ENVIRONMENT` is a third spend source, keyed by its environment, with
no invocation and hop 0; each source spends only its own dimensions.

## 7. Trusted root allocation

A run's root is still allocated once, by its admission, in its admission's
transaction, from configuration the authority holds
(`budget::root_allocation`): the three `net.http` dimensions from
`NetBudget`, the two workload dimensions from the sandbox configuration's
workload budget, and now `process_output_bytes`, `proxy_bytes_out` and
`proxy_bytes_in` from the sandbox file's `[budget]`, stated or derived
(§8). A run admitted with no sandbox attached, or with a `NO_NETWORK` one,
gets zero of both proxy dimensions; attaching a sandbox later changes no
admitted root. The node records `contract` 19, and the database refuses a
node allocated under any other contract. `budget.allocated` names the
provenance (`operator-configuration`), the contract, the eight amounts and
which were derived. Nothing the runtime sends enters an amount.

## 8. Operator configuration and defaults

Three optional keys in the sandbox file's `[budget]`, each a byte count:

| Key | Unstated | Refused |
|---|---|---|
| `output_bytes` | `workloads x 262 144` | past 2^62 - 1 (`RUN_BUDGET`) |
| `proxy_upload_bytes` | `8 x [egress] max_upload_bytes` | past the bound; in a file with no `[egress]` (`PROXY_BUDGET_WITHOUT_EGRESS`) |
| `proxy_download_bytes` | `8 x [egress] max_download_bytes` | the same |

8 is the workload route's environments per run. The derived defaults are
chosen so that no launch or environment the routes' own counts allow is
refused: with default configuration, behaviour is unchanged. A stated value
is the run's ceiling, `0` included. An existing sandbox file is valid
unchanged. [OPERATIONS.md](OPERATIONS.md) documents the keys.

## 9. Process-output bound semantics

The broker keeps at most `stream_limit` bytes of stdout and at most
`stream_limit` of stderr, independently; what a process writes past that is
counted and discarded. The capacity authorised is therefore
`2 * stream_limit`, and that is the charge. It is **not** the output a
process produced, observed, kept, delivered or redacted: a workload that
prints nothing, one stream, or more than its bound is charged the same. The
amount is the workload row's own `stream_limit`, the value the broker is
sent, so the charge and the capture bound cannot disagree; the schema
refuses any other amount (§11). `stream_limit` is at most 131 072
(`StreamLimit::MAX`, a compile-time assertion beside the constant), so a
charge is at most 262 144.

## 10. Policy narrowing

A runtime asks a stream bound; the policy's obligations may narrow it
(`max_output_bytes=N` leaves at most `N / 2` per stream). The fit is checked
and the charge taken at the **final** bound, after narrowing, from the
authority's `plan.stream_limit` -- never the requested one
(`output-charged-at-policy-narrowed-bound`: the default request charged
262 144; a request of 1 000 per stream, 2 000; the default request under a
rule's `max_output_bytes=64`, recorded and sent as 32 per stream and
charged 64; a request of 10, already narrower than that rule, 20; each time
the broker was sent the bound the ledger charged for). A narrowing
obligation is also a smaller charge.

## 11. Atomic workload charge

`workload::decide` checks that the root covers the launch's whole vector --
one launch, its wall clock, its capture capacity -- before any approval or
standing grant is settled, asked for or spent. `workload::record_intent`
writes the workload row and its three spends in one transaction; neither
commits without the other. The database's spend trigger accepts a
`WORKLOAD` spend only on that run's `LAUNCHING` workload and only at
exactly its bound: 1 launch, `wall_clock_s` seconds, `2 * stream_limit`
bytes. Exhaustion is cumulative across the run
(`output-exhaustion-refuses-launch`): with 4 064 bytes of capture capacity,
two launches at 1 000 per stream run; the default request and one of 33
per stream are refused `BUDGET_EXHAUSTED` with no intent, nothing started
and nothing charged; a policy-narrowed launch of exactly the 64 bytes left
runs; then even a 1-byte request is refused.

## 12. Approval transaction integrity

A launch whose policy requires an A1 approval and whose capture capacity
the root cannot cover is refused `BUDGET_EXHAUSTED` before the approval is
consumed: no `approval_use`, the approval still `OPEN`, no intent, no
spend. On a run whose root can cover it, the approved launch runs and its
approval use, its intent and its three spends are one commit
(`output-approval-not-spent-on-refusal`, through the production approver
endpoint; M6.5's `approval-budget-integrity` still passes).

## 13. `PROXY_ONLY` allowance semantics

The broker builds an environment's proxy once, at its preparation, with an
upload and a download budget taken from the grant it is sent
(`egress::tunnel::Context::new`); every tunnel of that environment spends
from those two counters, which are never refilled, and a broker restart
does not reopen the proxy (the environment fails re-measurement and is
destroyed). The grant is therefore the most the environment can carry each
way, across all its tunnels and workloads. That allowance is what is
charged -- delegated capacity, not bytes moved. The authority still decides
no tunnel byte.

## 14. Environment-preparation charge

`environment::begin_prepare`, for a `PROXY_ONLY` configuration:

1. computes the allowance from the configuration's egress grant;
2. refuses the preparation (`BUDGET_EXHAUSTED`) if the run's root cannot
   cover both directions -- before any environment row, container or broker
   request exists;
3. inserts the `PREPARING` environment with `egress_upload_bytes` and
   `egress_download_bytes`, and charges both to the root, in one
   transaction;
4. only after that commit asks the broker.

The trigger accepts a `PROXY_ENVIRONMENT` spend only on that run's
`PREPARING` `PROXY_ONLY` environment, at exactly its recorded amount, once
per environment and dimension. The public route answers a launch whose
environment the root cannot fund `BUDGET_EXHAUSTED`, not
`ENVIRONMENT_UNAVAILABLE`, and never prepares it in another topology
(`proxy-exhaustion-refuses-preparation`).

## 15. Authority-to-broker allowance consistency

The grant sent to the broker is the one value the preparation recorded and
charged: `egress_upload_bytes` and `egress_download_bytes` are written from
it, the spends are those columns, and the same grant is sent once. The
fake-broker case reads the grant the broker received and requires it equal
to the recorded and charged allowance, with unequal directions
(`authority-broker-allowance-consistent`); the real-OCI case requires the
intent's audit (`egress_max_upload_bytes`, `egress_max_download_bytes`),
the stored columns and the root's spends to agree
(`ledger-allowance-charged-with-the-intent`). The columns are immutable
once written (`environment_allowance_fixed`), and only the preparation
writes them (TX084).

## 16. Existing environment reuse

A workload started in a `READY` environment delegates no allowance and is
charged none: the environment's allowance was charged once, at its
preparation (`proxy-environment-reuse-charged-once`: three workloads in one
environment, one pair of proxy spends; `ledger-workload-uses-the-charged-environment`:
on a real runtime, a workload reaches its destination through the charged
environment and the root's proxy spends do not change). Its capture
capacity is charged as any workload's
(`ledger-workload-capture-charged-at-its-bound`).

## 17. Environment recreation and non-refill

Destroying an environment returns nothing. A new environment is a new
record with a new identity and is charged its whole allowance anew; the
old charge stays (`proxy-recreation-no-refill`;
`ledger-new-environment-charged-anew`: two environments, 2 MiB charged
each way, 2 MiB still charged after both are destroyed). When the root can
fund no further environment, the next preparation is refused before any
record or container exists (`ledger-exhausted-preparation-creates-nothing`,
on a real runtime). No path re-uses a charge across environments: the
spend names its environment, and one spend per environment and dimension
is a unique index.

## 18. Conservative failure accounting

Every charge is taken at intent and kept whatever follows: a workload that
completed, failed, timed out, was refused by the broker, produced nothing,
or was left `UNKNOWN` by a restart (`output-charge-kept-every-outcome`,
eight outcomes); an environment the broker refused, whose answer never
came, that ended `UNKNOWN`, failed re-measurement or was destroyed
(`proxy-failure-keeps-charge`). The broker's traffic counters are audit
telemetry and are never an instruction to restore capacity. A preparation
or launch refused before its intent's transaction commits leaves no
charge, because the charge and the intent are one transaction.

## 19. Independent route ceilings

The ledger is a second ceiling; nothing else changed. The workload route's
launch count and seconds, each stream's bound, the environment count per
run, and every egress control -- the broker's socket budgets, the tunnel
limit, grants, the IP guard, server-name agreement, F-17's per-workload
decisions, F-01's taint and exposure -- decide as before. Each ceiling
refuses alone (`output-ceiling-independent`): a stream bound past 131 072
is not a request the protocol decodes, though the ledger would fund it, and
the ledger refuses requests the stream ceiling allows (§11);
`route-ceiling-independent` (M6.5) holds the route's own launch count and
seconds against a root with room to spare. A funded environment is not
an authorised destination, and no budget check turns a denied egress
decision into an allowed one.

## 20. Store migration

Schema 19 is one transaction from 18, forward only:

- `environment` gains `egress_upload_bytes` and `egress_download_bytes`
  (`NULL` unless `PROXY_ONLY`; required for every `PROXY_ONLY` row inserted
  from now on; immutable);
- `budget_node` gains `contract` (18 for every node the store held, 19 for
  every node allocated from now on; immutable);
- `budget_line` and `budget_spend` are rebuilt with the eight dimensions,
  the third source and the spend's environment: every row copied out,
  the tables recreated, every row copied back before any trigger exists,
  then the triggers recreated -- no table renamed;
- every older node gets a line of each new dimension allocated **zero**;
- the spend trigger compares each amount with its intent's recorded bound.

A failure at any step leaves the store at 18
(`version_19_migrates_a_version_18_store_and_allocates_nothing`, with a
failing step rolled back); a store from a later version is refused.

## 21. Legacy allocation preservation

A schema-18 store's every node, line and spend is kept byte-for-byte in
value: allocations, counts and spends unchanged, `contract` 18. No older
run gains capacity in a new dimension, no historical capture or proxy use is
reconstructed -- schema 18 never recorded any -- and an older `PROXY_ONLY`
environment keeps no recorded allowance and owes no charge. An older
node's new lines are allocated zero, so no spend or reservation in a new
dimension fits it; no node can be allocated under contract 18 any more; and
the start refuses an older node whose new lines are not zero
(`schema-19-migration-preserves-history`). Every run the migrating start
finds active is reaped by that same start, as before.

## 22. Conservation

Per line, A = S + C + T + F with F >= 0, for all eight dimensions; per
root, A_root = Σ F(open nodes) + Σ S(all nodes). The triggers keep S, C and
T equal to their records; a vector operation is all-or-nothing across the
eight. The start now checks, beyond the sums: eight lines per node; every
spend names a record of its node's run at exactly that record's bound; each
workload of a run with a budget carries its three spends (two under
contract 18); each hop `1 + (charge_out > 0) + (charge_in > 0)`; each
`PROXY_ONLY` environment of a contract-19 root its two; a contract-18
node's new lines are zero. A ledger whose sums agree but which lacks a
charge stops the start (`uncharged-effect-fails-start`, five forgeries).

## 23. Concurrency

Separate handles on one store, real SQLite transactions:

- `concurrent-last-new-dimension-unit`: for each new dimension, 32
  handles race for its last unit; exactly one reserves it.
- `concurrent-preparations-charge-once`: two handles prepare the same
  run's environment at once, 8 rounds: one intent and one allowance; the
  other is refused before anything is charged.
- `preparation-racing-release`: a preparation racing its run's release is
  either charged before the ending or refused and charged nothing; nothing
  is charged on an ended run.

No new lock order exists: the preparation's charge takes ADR-0064's gate,
as the other charges do.

## 24. Crash recovery

`make budget-ledger-crash-evidence`: each case a real process killed with
SIGKILL at its window by the supervisor, the files it left read raw and
recovered by another process, the audit chain verified each time --
**25 cases** (M6.5's 16 unchanged, 9 new):

| Case | Window | Durable | Recovered |
|---|---|---|---|
| `proxy-before-spend` | R | no | no environment, no spend |
| `proxy-before-commit` | B | no | no environment, no spend |
| `proxy-after-commit` | C | yes | both spends kept; no usable environment; nothing prepared again |
| `proxy-before-dispatch` | h | yes | both spends kept; no usable environment; nothing prepared again |
| `proxy-after-broker` | i | yes | both spends kept; no usable environment; nothing prepared again |
| `migration-19-before-transaction` | y | no | at 18 until the recovering start migrates it |
| `migration-19-after-schema` | z | no | at 18 until the recovering start migrates it |
| `migration-19-before-commit` | H | no | at 18 until the recovering start migrates it |
| `migration-19-after-commit` | I | yes | at 19, every older row kept |

The `charge-*` cases now recover a workload's three spends, its capture
capacity among them. Nothing half-written, re-minted, refunded, prepared or
launched again. These are process kills, not power loss.

## 25. Production evidence

Separately classified:

- **Released binary:** `make budget-ledger-separation` -- 7 release
  artifacts, no test-only seam; the daemon carries the new refusals'
  literals (`delegated-allowance`; the start's refusal of an uncharged
  workload). The runtime's door: `budget DWKP: 2 tests, 40 cases contained`
  -- M6.5's 28, and six new claims (`process_output_budget`,
  `proxy_upload_allowance`, `proxy_download_allowance`, `output_charged`,
  `proxy_bytes_charged`, `environment_budget_top_up`), each in the envelope
  and in the payload, refused by the production server before the state
  layer.
- **Real OCI** (`make sandbox-egress-evidence`, the released broker, a real
  runtime, the real authority; level `real-oci`, mechanism
  `authority-ledger`): `ledger-allowance-charged-with-the-intent`,
  `ledger-workload-uses-the-charged-environment`,
  `ledger-workload-capture-charged-at-its-bound`,
  `ledger-new-environment-charged-anew`,
  `ledger-exhausted-preparation-creates-nothing`. Local result on the
  final tree (2026-12-11): all five passed -- `make sandbox-egress-evidence`
  exit 0, 138 real-OCI and 19 in-process cases; the capture case found the
  workload's charge equal to twice its recorded stream bound and far above
  the one line it printed. `make sandbox-workload-evidence` exit 0, 152
  cases (114 real-OCI, 38 DWKP end to end). No container was left behind.
- **End to end, fake broker** (the real authority and store, the production
  routes, a broker that records what it is sent): twelve new cases -- five
  `output-*`, five `proxy-*`, `authority-broker-allowance-consistent` and
  `no-network-no-proxy-authority`. These are not OCI evidence and are not
  labelled so.
- **Isolated positive** (test builds): `output-hierarchy-ceiling`,
  `proxy-hierarchy-ceiling`, `mixed-dimension-reservation` -- a child
  holding capture capacity or proxy allowance as a ceiling. **None is
  production evidence of a child budget.**

A configured allowance is never reported as measured usage: every spend's
audit names its basis (`intent-bounds`,
`intent-bounds-and-authorised-capture-capacity`, `delegated-allowance`).

## 26. Property evidence

`m6_5_conservation_holds_for_every_generated_sequence` now generates 64
sequences (a deterministic ChaCha seed) over all eight dimensions on a
`PROXY_ONLY` fixture, with three more step kinds -- a workload charged its
capture capacity, an environment prepared and charged its allowance, and a
recharge attempt on an already charged environment -- beside reservations,
replays, settlements and spends, checked after every step against an
independent model: each line's four counts, its available balance, the
per-root equation and each outcome. No counterexample
(`property-conservation`).

## 27. Architecture enforcement

- **TX081** -- only the ledger writes the `budget_*` tables; new violation
  fixtures: a capture refund in the authority, an allowance refund from
  the broker's egress.
- **TX082** -- unchanged: the hierarchy is named only by the ledger and its
  tests.
- **TX083** -- widened: only the admission and the three intents -- a
  hop's, a workload's, a `PROXY_ONLY` environment's preparation -- reach the
  allocation, the charge and the ceiling (`proxy_allowance_charge` added).
- **TX084** (new) -- only the preparation records an environment's
  allowance (`egress_upload_bytes`, `egress_download_bytes`); only the
  schema and the ledger's start check read it. Its fixture: an environment
  top-up.

Each fixture is caught at its exact lines in
`tests/architecture/test_boundaries.py`.

## 28. Mutation evidence

Local, WSL2 (Ubuntu 26.04, x86_64), 2026-12-11. Every campaign ran on a
disposable copy of the frozen tree with a target of its own; each mutated
file was restored and digest-checked by the runner, and each copy's whole
source was compared byte for byte with its freeze afterwards. A compile
error, a missing anchor, a timeout or a failure only of the broker's launch
leak test (`launches_leave_no_descriptor_or_thread_behind`, isolated by
`76ebf68` and unchanged) is not a kill; every kill below is attributed to
the named tests that failed.

**Anchors.** Every mutant of every campaign in `scripts/dw.py` matches its
file exactly once: 752 anchors (M6.5 recorded 716; M6.5.1 adds the budget
campaign's 36, and retargets the anchors schema 19 moved).

**The budget ledger campaign** (`make budget-ledger-mutations`): 92
mutants -- B01 to B27, R01 to R07 and S01 to S21 from M6.5 (S01, S12 to
S15 and S17 to S21 retargeted to schema 19, R04 and R07 to the new
charges), and 37 new: P01 to P06 (capture capacity), X01 to X12 (the
environment's allowance, the broker's grant, the run budgets'
configuration), V01 to V06 (the start's check of required charges), M01 to
M13 (schema 19's migration and its spend trigger). The baseline passed
first.

- **Full run** (freeze 1, 3 h 05 min): 90 killed -- 87 by named failing
  tests of the ledger's, schema's and routes' suites (`budget-authority`),
  3 by the record test (`budget-record`: B23 to B25, a shipped build's
  hierarchy) -- and two survivors.
- **The survivors were test gaps, not missing guards.** M11 (the spend
  trigger's `PREPARING` condition removed) and M13 (its run linkage
  removed) each had a test case, but the per-environment unique index
  refused that case's spend first, so the trigger's own condition was
  never isolated -- the shape of M6.5's S09. The test now asks the
  never-charged environment, once `READY`, for exactly the spend it
  accepted while `PREPARING`, and asks another run's budget for the
  environment's spend before any spend of it exists (§29).
- **Re-run on the final tree** (freeze 2): the 16 mutants whose kills
  involved that test -- R06, S18, P06, X06, X08, X12, M03 to M08 and M10
  to M13 -- through the same review, baseline first: **16 of 16 killed**,
  M11 and M13 among them, every file restored.

Result: **92 of 92 meaningful mutants killed.** Equivalent mutants, not
counted: E1 (the root trigger's admission-instant check -- no code path
adds a root to an `ACTIVE` run other than its admission) and E2 (the Rust
check that a dimension is its effect's -- the schema refuses the same
spend in the same transaction), as at M6.5; and E3, M6.5's S22 (the spend
`CHECK`'s dimension list per source): schema 19's trigger compares the
amount only with the source's own dimensions' bounds, so any other
dimension's comparison is `NULL` and the same spend is refused by the
same statement -- the `CHECK` is a second refusal of it.

**Campaigns re-run because their guarded code or its tests changed:**

| Campaign | Mutants | Tree | Result |
|---|---|---|---|
| `net-http-mutations` | 10 | freeze 1 | 10 of 10 killed -- `no hop is debited from the run's budget` by `budgets_are_charged_before_sending_never_refilled_and_survive_a_restart` |
| `sandbox-workload-mutations` (real OCI) | 53 | freeze 1 | 53 of 53 killed; mutant 21's authority suite hung (F-02's known interleave hang) and was ended by the watchdog after 958 s, 172 named tests having already failed |
| `approval-registry-mutations` | 54 | freeze 3 | 54 of 54 killed, baseline passing; its first attempt stopped BLOCKED at the baseline, which found the crash evidence gap of §29 |
| `authority-concurrency-mutations` | 20 | freeze 1 | 20 of 20 killed, baseline passing -- among them C6, an environment's preparation held inside a launch's section, by 22 tests; one gate mutant's authority suite hung and was ended by the watchdog after 951 s, judged from its named failures |
| `authority-shutdown-mutations` | 28 | freeze 1 | 28 of 28 killed, baseline passing: 19 by the authority's worker, signal and route tests, 1 by the binary's own exit-status tests, 3 by the real process under its signals (`transport_shutdown`), 2 by the stress suite (`transport_stress`), 3 by the record tests (S25 to S27, each by a named test) |
| `sandbox-release-mutations` (real OCI) | 14 | freeze 1 | 14 of 14 killed, each by named route tests |

The freezes differ only in tests, the task runner, the rule file and this
report: freeze 2 in the strengthened spend test; freeze 3 in the crash
evidences' schema pins and old stores (§29) and TX084's exemptions;
freeze 4, the delivered tree, in the two many-contender tests' lock wait.
None of those changes can turn a kill into a survival: each adds a
refusal a test checks, or removes a spurious failure, and no mutant was
killed by the changed contention tests alone.

**Not re-run**, their guarded code unchanged: agent, approval binding,
approval hardening, approver, approver operations, D11, egress allowlist,
egress policy, hygiene, identity, neighbour, ownership, policy anchors,
posture, proxy peer, resolver, secret sandbox, standing grant, taint and
workspace. For each, no line M6.5.1 changed lies within eight lines of any
of its anchors, and every anchor matches the baseline's file unchanged;
their suites pass in `make test`. Their recorded results are not claimed as
fresh.

**One run was interrupted by the operator of the campaigns.** Stopping
lane A's task loop ended its WSL session, and the hang-up killed the
concurrency campaign during its fifth mutant (G5), leaving that mutant in
the disposable copy's `state/gate.rs`. The file was restored from the
frozen tree (its digest the baseline's), the copy was proved equal to its
freeze again, and the campaign was re-run from the start; none of its
interrupted results is counted.

## 29. Security-review findings

The review is the implementer's own, adversarial, against the priorities
listed for this change. Each disposition names its evidence.

**Findings: weaknesses of M6.5's ledger, corrected before delivery:**

- **A spend's amount was not tied to its intent (M6.5).** Schema 18's
  trigger required an open intent but accepted any amount within the line,
  so a direct store write could record a charge unrelated to the effect.
  Schema 19's trigger requires exactly the intent's recorded bound, for
  every source and dimension -- a hop's `charge_out` and `charge_in`
  included (`spend-at-its-intents-bound`). Before: reproduced by mutants
  M08, M09, M10 and M12, under which the off-by-one amounts are
  accepted.
- **A ledger whose sums agreed could lack a charge (M6.5).** The start
  recounted lines from spends, so an effect with no spend at all passed.
  The start now checks every effect's required charges (§22;
  `uncharged-effect-fails-start`). Before: reproduced by V02 to V05, under
  which each forgery starts.
**Test arrangements, not defects:**

- **The runtime's door is two tests on two servers.** The transport
  audit writes at most 32 records of a class per 60-second window and then
  counts the rest in one `transport.audit_suppressed` record (the server
  worker's designed rate limit, unchanged); M6.5's 28 refusals and the 12
  new ones would exceed it on one server, so the six new claims are a second test,
  `a_runtime_cannot_claim_capture_capacity_or_a_proxy_allowance_on_the_wire`,
  on a server of its own, and every one of the 40 cases is audited. The
  limit is not a defect and was not raised.
- **Raw intents at arbitrary amounts.** Once the trigger compared amounts,
  M6.5's database test charged amounts no intent bound; it now charges each
  intent at its bound, and a forged intent left `LAUNCHING` across a
  restart is ended first, so that the reaper's refusal does not mask the
  ledger's.
- **The ownership tests' version-13 store.** Three tests in
  `tests/state_ownership.rs` built a version-13 store by dropping later
  tables but kept schema 19's two `environment` columns, so its migration
  failed (`duplicate column name: egress_upload_bytes`, reproduced: 15
  passed, 3 failed). No version-13 store had them: the fixture now drops
  the two columns and their two triggers, as the budget tests' downgrade
  does, and all 18 pass, each migrating to 19. The migration itself is
  unchanged.
- **The approval registry's and the standing grants' crash evidence.**
  Both are hosted gates outside `make test`, and both still read schema 18:
  their recovery children and the task runner pinned it, and their
  migration cases built schema-14 and schema-16 stores that kept schema
  19's two `environment` columns. The approval registry campaign's
  unmutated baseline found it -- the review stopped BLOCKED, no mutant
  judged -- before any hosted run did. The pins are 19 and the builders
  drop the two columns and their triggers; `make
  approval-registry-crash-evidence` passes 56 cases and `make
  standing-grant-crash-evidence` 20.
- **The ledger's many-contender tests and the store's busy timeout.**
  Under the mutation campaigns' load, M6.5's 100-contender test failed:
  some contenders waited past the store's five-second busy timeout and were
  answered `Busy` -- the store's fail-closed answer, nothing written --
  rather than refused for the budget. Each reservation now writes eight
  lines instead of five, which makes that likelier. The test, and M6.5.1's
  32-contender test, now give each handle the two-minute wait the approval
  registry's contention tests already use, so every contender is decided
  and the assertion -- one reservation, every other contender refused
  `Insufficient` -- is unchanged. No mutant was killed by either test alone.

**Dispositions, no defect found:**

| Priority | Disposition and evidence |
|---|---|
| output bypass by repeated launches | cumulative per root (§11); `output-exhaustion-refuses-launch`; P05 |
| stdout/stderr multiplication | `2 * stream_limit` in Rust and in the trigger; `process-output-charge-bounds`; P02, M08 |
| requested vs policy-narrowed bound | `plan.stream_limit` (§10); P03, P04 |
| arithmetic overflow | the charge is at most 262 144 by a compile-time assertion; stated budgets bounded at 2^62 - 1 and refused past it; X11 |
| committed charge vs capture allowance | the trigger reads the row's `stream_limit`, the value the broker is sent (§9) |
| authority/broker allowance mismatch | one grant recorded, charged and sent (§15); X06, X07 |
| recreation minting capacity | a new environment charged anew (§17); X01, M07 |
| allowance reuse across environments | the spend names its environment, unique per dimension; M07, M13 |
| refund after destruction, failure or `UNKNOWN` | no path writes a negative or deletes a spend; S19, S20; TX081 fixtures; §18 |
| an unfundable environment reported as unavailable | a budget refusal at preparation is `BUDGET_EXHAUSTED`, not `ENVIRONMENT_UNAVAILABLE` (§14); `proxy-exhaustion-refuses-preparation`; X09 |
| broker telemetry as authority | the broker reports no budget; TX081's broker fixture |
| cross-run attribution | the trigger requires the environment's run to be the node's; M13 |
| partial upload/download transaction | both spends and the row in one transaction; `proxy-before-commit`; X02, X03 |
| intent and charge separation | one transaction for each source; the crash windows (§24) |
| missing charge despite consistent totals | finding above |
| migration-created authority | zero lines for older nodes; M01, V06; `schema-19-migration-preserves-history` |
| old-run reactivation | the migrating start reaps every active run; no node allocated under contract 18 any more; M03, M04 |
| ending-gate races | `preparation-racing-release`; S17 |
| budget overriding route ceilings | §19; P05, X09 |
| approval spent before resource authorisation | §12; P05 |
| production test-seam leakage | §25's separation scan; B23 to B25 |

No production defect outside the new code was found. **This is not an
independent review** (§30).

## 30. Remaining limitations

- No per-tunnel mediation: the allowance is charged once per environment;
  within it, the broker's socket budgets are the only per-byte control.
- Charges are bounds: a workload is charged its whole capture capacity and
  an environment its whole allowance, however little either used.
- No combined network cap across `net.http` and `PROXY_ONLY`.
- No tool-call, token or money dimension; no production child run; no
  principal-wide or daily allocation.
- A sandbox attached after a run's admission gives that run no proxy
  authority; a migrated run has none in the new dimensions.
- A forged ledger stops the authority; recovery is an operator's restore.
- The mutation review is local.
- **Review:** the review in §29 is the implementer's own. **The
  independent human review of M6.5 and M6.5.1 has not been performed.** The
  sole maintainer's variances recorded for M6.3 and M6.4 do not extend to
  this change; CONTRIBUTING.md's and SECURITY.md's review rules are
  unchanged.

## 31. Revised ADR-0085 decisions

ADR-0085 remains **Proposed**; its revision history records what changed
and why. Revised: OD-1 (eight dimensions), OD-2 (the new charges' bounds),
OD-3 (the new dimensions' trusted sources and defaults), OD-4 (reservations
across the eight), OD-5 (the start's check of required charges), OD-6 (the
third source; a spend only at its intent's bound), OD-8 (no refund of
capture capacity or allowance), OD-11 (schema 19), OD-12 (the two
integrations), OD-13 (the new claims refused), OD-14 (TX083 widened, TX084,
the new evidence). Unchanged: OD-7, OD-9, OD-10. No new record was needed:
the extension fits ADR-0085's contract, and the inventory is unchanged --
86 records, 69 accepted, 13 Proposed, 4 superseded, 73 digests, none added.
The package the owner is asked to decide is below (§A to §I).

## 32. Actual local validation

Run locally in WSL2 (Ubuntu 26.04, x86_64), 2026-12-11, on the delivered
tree unless a row says otherwise; every task CI runs was run, or is listed
as not exercised with its reason. Nothing not exercised is counted as a
pass.

| Gate | Result |
|---|---|
| `make fmt-check`, `make lint`, `make typecheck`, `make schema-check`, `make docs` | pass |
| `make arch` | pass (TX081 to TX084 among the rules) |
| `make security` | pass: `cargo deny` advisories, bans, licenses and sources ok in both configurations; `pip-audit` no known vulnerability; every action pin verified |
| `make test` | Rust: 81 test binaries, 1 993 passed, 0 failed, 138 ignored (the real-OCI and crash-child tests their tasks run). pytest: 2 404 passed, 1 failed, 20 skipped -- the failure is `test_the_history_anchor_actually_covers_this_repositorys_adrs`, which reads the repository's history and fails the same way on the unchanged baseline copy, which has no `.git` either |
| `make eval-check` | pass: 23 passed, 0 failed, 1 skipped; 1 not exercised here (a second operating-system identity). An earlier run during the mutation campaigns failed `m5b-sandbox-egress/proxy-only-egress` on its hygiene check alone -- a container another campaign held at that moment; every case passed, and the re-run with nothing else on the runtime passed |
| `make adr-history` | not exercised in a scratch copy: it reads the repository's history, and no copy has `.git` |
| `make budget-ledger-evidence` | pass: 50 cases in 39 tests; 40 DWKP cases in 2 tests |
| `make budget-ledger-crash-evidence` | pass: 25 of 25 |
| `make budget-ledger-separation` | pass: 7 release artifacts, no test-only seam |
| `make approval-registry-crash-evidence` | pass: 56 of 56 (after §29's correction) |
| `make standing-grant-crash-evidence` | pass: 20 of 20 (after §29's correction) |
| `make approval-registry-evidence`, `make standing-grant-evidence` | pass: 34 registry cases; 24 standing-grant DWKP cases |
| `make approval-hardening-evidence`, `make approval-registry-separation`, `make standing-grant-separation`, `make authority-shutdown-evidence`, `make net-http-evidence`, `make filesystem-canonicalization-evidence`, `make namespace-evidence` | pass (freeze 3; the delivered tree differs only in two contention tests and this report) |
| `make sandbox-foundation-evidence` | pass: 109 real-OCI and 20 in-process cases |
| `make sandbox-egress-evidence` | pass: 138 real-OCI (the five `ledger-*` among them) and 19 in-process cases |
| `make sandbox-workload-evidence` | pass: 114 real-OCI and 38 DWKP end-to-end cases |
| `make sandbox-release-evidence`, `make sandbox-secret-evidence` | pass: 107 release cases; 33 real-OCI, 19 DWKP end-to-end and 40 fake-broker secret cases |
| `make approver-operations-evidence`, `make approver-production-evidence`, `make authority-transport-evidence`, `make authority-write-probe`, `make process-broker-evidence`, `make broker-fs-read-evidence`, `make secret-broker-evidence`, `make d11-hardening-evidence`, `make proxy-peer-evidence` | **not exercised here**: each needs other operating-system identities (`sudo -n -u`) or a privileged host; the same-identity suites each runs first passed. Hosted jobs only |
| `make sandbox-restart-evidence`, `make sandbox-capacity-evidence`, `make sandbox-hygiene-evidence`, `make sandbox-proxy-weakened-evidence`, `make sandbox-registry-evidence`, `make m5e-evidence-bundle`, `make m5e-gate-check` | **not exercised here**: each refuses to run outside its hosted job by design |

No container or network was left behind. `Cargo.lock`, `fuzz/Cargo.lock`,
`uv.lock` and both `deny.toml` files are unchanged, as is RUSTSEC-2026-0620's
reviewed exception (issue #37).

## 33. Required hosted verification

On the owner's commit, in the existing jobs: `make test` on Linux, macOS
and Windows; `make budget-ledger-evidence` (50 cases in 39 tests, 40 DWKP
cases) and `make budget-ledger-crash-evidence` (25 cases) in the authority
boundary job; `make budget-ledger-separation` in the release build job;
`make sandbox-egress-evidence` with the five `ledger-*` cases;
`make sandbox-workload-evidence`; every other job green. No gate is made
optional; nothing was triggered from here.

## 34. Formal-closeout prerequisites

1. The owner commits this change; its CI is green, every job.
2. The owner accepts ADR-0085's revised decisions on that evidence, by the
   repository's procedure (`dwcheck adr --record`), adding exactly its
   digest and preserving the 73.
3. The independent review performed, or the owner's recorded decision on
   it for this change alone.
4. M6.5's formal closeout. M6.6 does not start before.

## Follow-up, 2026-12-11: committed, hosted-verified, accepted

This report is kept as written; its pending items were pending when it was
written. Since then:

- The change is committed as `b5a571a`, byte for byte the delivered tree.
  CI #259 at `b5a571a` ran every job but the macOS `make test`, cancelled
  unexecuted. CI #260 at `0bf010f` -- `b5a571a` and three `pyproject.toml`
  build requirements -- passed 33 of 33 jobs: the macOS `make test` in its
  second attempt, every other job in its first. §33's hosted requirements
  are met: 50 budget cases in 39 tests, 40 DWKP cases, 25 crash cases, seven
  release artifacts, the five `ledger-*` cases on a real runtime, and
  `make test` on Linux, macOS and Windows.
- The history-anchor test and `make adr-history`, which §32 could not run in
  a copy without `.git`, passed in the hosted jobs at `0bf010f`.
- ADR-0085 was accepted on 2026-12-11, OD-1 to OD-14 as revised and the
  package A to I below as stated, and M6.5 is closed by the sole
  maintainer's decision; the independent review was not performed
  ([M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md)).

## Route coverage matrix

Classifications: PRODUCTION INTEGRATED, INDEPENDENT CEILING PRESERVED,
COMPONENT FOUNDATION, TEST-ONLY INTEGRATED, FUTURE PRODUCER REQUIRED, NOT
EXERCISED, UNSUPPORTED. The ledger's own arithmetic, reservation and
settlement are the COMPONENT FOUNDATION every row stands on. The proxy rows
are environment-level allowance accounting, not per-tunnel mediation; the
capture row is capacity, not every byte a process generates.

| Resource | Trusted producer | Dimension | Charge point | Intent linkage | Failure | Recovery | Evidence | Classification |
|---|---|---|---|---|---|---|---|---|
| `net.http` requests | the authority's hop intent | `net_requests` | `record_hop` | the `net_hop` row's transaction | kept | kept; `charge-*` | end-to-end-fake-broker | PRODUCTION INTEGRATED; `NetBudget` INDEPENDENT CEILING PRESERVED |
| `net.http` outbound bytes | the hop's `charge_out` | `net_bytes_out` | `record_hop` | the same | kept | kept | end-to-end-fake-broker; `spend-at-its-intents-bound` | PRODUCTION INTEGRATED |
| `net.http` inbound bytes | the hop's `charge_in` | `net_bytes_in` | `record_hop` | the same | kept | kept | the same | PRODUCTION INTEGRATED |
| workload launches | the workload intent | `workload_launches` | `record_intent` | the `workload` row's transaction | kept | kept; `charge-*` | end-to-end-fake-broker; real-OCI workload evidence | PRODUCTION INTEGRATED; the route's count INDEPENDENT CEILING PRESERVED |
| workload seconds | the intent's `wall_clock_s` | `workload_seconds` | `record_intent` | the same | kept | kept | the same | PRODUCTION INTEGRATED |
| process output capture capacity | the intent's final `stream_limit` | `process_output_bytes` | `record_intent` | the same | kept whatever the outcome | kept; `charge-*` | end-to-end-fake-broker; real-OCI `ledger-workload-capture-charged-at-its-bound` | PRODUCTION INTEGRATED; each stream's bound INDEPENDENT CEILING PRESERVED |
| `PROXY_ONLY` upload allowance | the preparation's recorded grant | `proxy_bytes_out` | `begin_prepare` | the `PREPARING` environment row's transaction, before the broker is asked | kept on refusal, failure, `UNKNOWN`, destruction | kept; `proxy-*` | end-to-end-fake-broker; real-OCI `ledger-*` | PRODUCTION INTEGRATED; the broker's socket budget INDEPENDENT CEILING PRESERVED |
| `PROXY_ONLY` download allowance | the same | `proxy_bytes_in` | `begin_prepare` | the same | the same | the same | the same | PRODUCTION INTEGRATED; the broker's socket budget INDEPENDENT CEILING PRESERVED |
| distinct-origin ceilings | -- | none (a set, not a quantity) | -- | -- | -- | -- | `net.http` evidence | INDEPENDENT CEILING PRESERVED |
| tunnel-count ceilings | -- | none (a concurrency bound) | -- | -- | -- | -- | egress evidence | INDEPENDENT CEILING PRESERVED |
| filesystem operations | -- | none | -- | -- | -- | -- | NOT EXERCISED | UNSUPPORTED |
| secret operations | -- | none | -- | -- | -- | -- | NOT EXERCISED | UNSUPPORTED |
| model input tokens | none before M7 | none | -- | -- | -- | -- | NOT EXERCISED | FUTURE PRODUCER REQUIRED |
| model output tokens | none before M7 | none | -- | -- | -- | -- | NOT EXERCISED | FUTURE PRODUCER REQUIRED |
| provider cost | none before M7 | none | -- | -- | -- | -- | NOT EXERCISED | FUTURE PRODUCER REQUIRED |
| production child-agent reservations | none before the agent loop | all eight, by reservation (test builds) | `reserve_child_budget` | a child's spends through the same journal | settlement returns A - S - T | `reserve-*`, `settle-*` | isolated-positive | TEST-ONLY INTEGRATED; FUTURE PRODUCER REQUIRED |

## ADR-0085 owner decision package

Each item is Proposed. The request to build these integrations is not an
acceptance of this package; acceptance follows the hosted evidence.

**A. Additional dimensions.** *Original:* five dimensions (OD-1). *Revised
contract:* eight closed dimensions; `process_output_bytes`,
`proxy_bytes_out`, `proxy_bytes_in` added, each its own unit.
*Alternatives:* one capture dimension per stream; charging `PROXY_ONLY` to
`net_bytes_*`; a combined network dimension. *Rationale:* both streams share
one bound, so one additive dimension suffices; separate proxy dimensions
keep `NetBudget`'s accepted meaning and stop one route's traffic exhausting
the other. *Compatibility:* schema 19; no protocol change. *Location:*
`state/budget.rs` (`Dimension`), `SCHEMA_V19`. *Local evidence:*
`vector-closed-dimensions`, `process-output-charge-bounds`,
`proxy-allowance-charge-bounds`, `schema-bounds-are-the-ledgers`.
*Hosted:* `budget-ledger-evidence`. *Limitations:* no combined network
cap; no token or money dimension. *Recommended:* accept eight.

**B. Output accounting.** *Original:* output a per-launch bound outside
the ledger (OD-12). *Revised contract:* `2 * stream_limit`, the final
policy-narrowed bound, charged with the intent and checked before any
approval is spent; cumulative; never refunded. *Alternatives:* measured
output with a refund; stdout only; the requested bound. *Rationale:* the
authority holds no trusted measurement; the capacity is what it
authorised; the final bound is what the broker enforces. *Compatibility:*
derived default refuses nothing the route's count allows. *Location:*
`budget::workload_charge`, `workload::decide`, `workload::record_intent`,
the spend trigger. *Local evidence:* the five `output-*` end-to-end cases,
`output-hierarchy-ceiling`, `ledger-workload-capture-charged-at-its-bound`,
P01 to P06. *Hosted:* `budget-ledger-evidence`,
`sandbox-egress-evidence`. *Limitations:* over-charges a workload that
printed less. *Recommended:* accept.

**C. Proxy accounting.** *Original:* not integrated; deciding it
separately recommended (OD-12). *Revised contract:* each `PROXY_ONLY`
environment's whole upload and download allowance charged in its
preparation's intent transaction, before the broker is asked; an
environment the root cannot fund never recorded or prepared; reuse charges
nothing more; recreation charges anew. *Alternatives:* per-tunnel
mediation; settlement from broker counters; a new broker protocol.
*Rationale:* the allowance is exactly what the broker can let through
(§13); charging it up front needs no trusted measurement and no protocol.
*Compatibility:* one more audit record per preparation; a launch whose
environment cannot be funded is refused `BUDGET_EXHAUSTED`. *Location:*
`environment::begin_prepare`, `workload_route.rs`, the
`environment_allowance_*` triggers. *Local evidence:* the five `proxy-*`
end-to-end cases and `authority-broker-allowance-consistent`, the `proxy-*` crash
cases, the real-OCI `ledger-*` cases, X01 to X12. *Hosted:* as B.
*Limitations:* §30's first two items. *Recommended:* accept.

**D. Independent ceilings.** *Revised contract:* the ledger is a second
ceiling; the routes' counts, stream bounds, the broker's socket budgets,
the tunnel limit, grants, the guard, server-name agreement, F-17 and F-01
are unchanged. *Alternatives:* replacing the routes' budgets with the
ledger. *Rationale:* those are accepted contracts with hosted evidence; a
second ceiling adds a guard without removing one; a budget is never an
authorisation. *Compatibility:* none. *Location:* unchanged code.
*Local evidence:* `route-ceiling-independent`,
`output-ceiling-independent`, the egress and workload evidence.
*Hosted:* the same. *Limitations:* none known. *Recommended:* accept.

**E. No refunds.** *Original:* OD-8 for hops and launches. *Revised
contract:* capture capacity and allowances, too, kept after any outcome,
destruction, uncertainty, restart or broker report. *Alternatives:*
refunds on `FAILED`; settlement from counters. *Rationale:* an uncertain
effect may have used its whole bound; a refund on an unproven count is a
self-minting path. *Compatibility:* none. *Location:* the absence of any
refund path; S19, S20; TX081. *Local evidence:*
`output-charge-kept-every-outcome`, `proxy-failure-keeps-charge`,
`proxy-recreation-no-refill`, the crash cases. *Hosted:* as B.
*Limitations:* conservative over-charge. *Recommended:* accept.

**F. Migration.** *Original:* schema 18 from 17, allocating nothing
(OD-11). *Revised contract:* schema 19 from 18 in one transaction, forward
only; older nodes `contract` 18 with zero new lines; no history
reconstructed; triggers recreated after the rows are restored.
*Alternatives:* back-filling allocations; `ALTER` in place; renaming
rebuilt tables. *Rationale:* a back-filled allocation would mint authority
for a run that had already consumed some. *Compatibility:* downgrade not
supported. *Location:* `SCHEMA_V19`. *Local evidence:*
`schema-19-migration-preserves-history`, the `migration-19-*` crash cases,
`version_19_migrates_a_version_18_store_and_allocates_nothing`, M01 to M04.
*Hosted:* `budget-ledger-crash-evidence`. *Limitations:* none known.
*Recommended:* accept.

**G. Configuration.** *Revised contract:* `[budget] output_bytes`,
`proxy_upload_bytes`, `proxy_download_bytes` from the operator's sandbox
file; derived defaults `workloads x 262 144` and `8 x` each direction's
grant; zero for `NO_NETWORK` or no sandbox at admission; past the bound, or
a proxy key without egress, refuses the file. *Alternatives:* fixed
constants; runtime-requested amounts; per-principal pools. *Rationale:*
the operator's configuration is the only producer of authority over
resources; derived defaults are bounded by the routes' own counts.
*Compatibility:* existing files valid unchanged. *Location:*
`sandbox.rs` (`RunResources`, `with_run_resources`),
`sandbox/operator.rs`, `budget::root_allocation`. *Local evidence:*
`run-resources-configured-or-derived`, `no-network-no-proxy-authority`,
X08, X10 to X12, P06. *Hosted:* `budget-ledger-evidence`.
*Limitations:* a sandbox attached after admission gives no proxy
authority. *Recommended:* accept, with the derived defaults.

**H. Protocol.** *Revised contract:* DWKP unchanged -- no operation, and
no member naming capture capacity, an allowance, a charge or a top-up,
decodes; the private broker protocol unchanged -- the grant it already
carried is the allowance charged. *Alternatives:* a runtime-visible budget
query; a broker usage report. *Rationale:* the runtime is untrusted; the
broker's counters are not a trusted settlement boundary. *Compatibility:*
none. *Location:* `dwk-proto` and the broker protocol, unchanged. *Local
evidence:* `budget DWKP: 2 tests, 40 cases contained`. *Hosted:*
`budget-ledger-evidence`. *Limitations:* none known. *Recommended:*
accept.

**I. Evidence.** *Revised contract:* the hosted inventory -- 50 cases in
39 tests (24 new), 40 DWKP cases (12 new), 25 crash cases (9 new), 7
release artifacts, the five real-OCI `ledger-*` cases -- each required,
none optional; the parsers refuse missing, duplicate, unknown or malformed
cases, zero-test runs, a skipped required case and a case labelled above
its level. *Alternatives:* local evidence alone. *Rationale:* acceptance
on hosted evidence, as for every earlier record. *Compatibility:* the
existing jobs, no new job. *Location:* `scripts/dw.py`, the CI workflow
(unchanged). *Local evidence:* §32. *Hosted:* pending the commit.
*Limitations:* the mutation review is local. *Recommended:* accept once the
hosted evidence passes.

## The evidence lines

- budget ledger: 50 cases in 39 tests, each once (component 7, end-to-end-fake-broker 19, isolated-positive 11, multi-handle-concurrency 5, property 1, structural 7)
- budget DWKP: 2 tests, 40 cases contained
- budget ledger crash evidence: 25 cases, each a real process killed at its window by this supervisor and recovered by another
- budget ledger separation: 7 release artifacts, no test-only seam

The 24 new cases by level: component -- `process-output-charge-bounds`,
`proxy-allowance-charge-bounds`, `run-resources-configured-or-derived`;
structural -- `spend-at-its-intents-bound`, `uncharged-effect-fails-start`,
`schema-19-migration-preserves-history`; multi-handle-concurrency --
`concurrent-last-new-dimension-unit`, `concurrent-preparations-charge-once`,
`preparation-racing-release`; end-to-end-fake-broker --
`output-charged-at-policy-narrowed-bound`,
`output-exhaustion-refuses-launch`, `output-ceiling-independent`,
`output-charge-kept-every-outcome`, `output-approval-not-spent-on-refusal`,
`proxy-allowance-charged-at-preparation`,
`authority-broker-allowance-consistent`,
`proxy-environment-reuse-charged-once`, `proxy-failure-keeps-charge`,
`proxy-recreation-no-refill`, `proxy-exhaustion-refuses-preparation`,
`no-network-no-proxy-authority`; isolated-positive --
`output-hierarchy-ceiling`, `proxy-hierarchy-ceiling`,
`mixed-dimension-reservation`.

## Final status

```text
BASELINE REVISION: 33b1be13180c1649b3aae79c86200f0eb80be76b
BASELINE BRANCH: main

CI #257 ENTRY EVIDENCE: VERIFIED
CODEQL PUSH #66 ENTRY EVIDENCE: VERIFIED

SERDE_JSON REMEDIATION: PRESERVED
YANKED CRATE REMEDIATION: PRESERVED
BROKER LEAK-TEST ISOLATION: PRESERVED
UV 0.13.13 BASELINE: PRESERVED
PR #39: NOT MODIFIED

ADR-0084: ACCEPTED
ADR-0085: REVISED PROPOSED
ADR-0085 OWNER DECISION PACKAGE: COMPLETE (A TO I; OD-1 TO OD-14 REVISED OR CONFIRMED), AWAITING THE OWNER
PREVIOUS ACCEPTED ADR DIGESTS: PRESERVED

BUDGET DIMENSIONS: EIGHT CLOSED (NET_REQUESTS, NET_BYTES_OUT, NET_BYTES_IN, WORKLOAD_LAUNCHES, WORKLOAD_SECONDS, PROCESS_OUTPUT_BYTES, PROXY_BYTES_OUT, PROXY_BYTES_IN)
TRUSTED ROOT ALLOCATION: PASS
NEW DIMENSION CONFIGURATION: [BUDGET] OUTPUT_BYTES, PROXY_UPLOAD_BYTES, PROXY_DOWNLOAD_BYTES; DERIVED DEFAULTS; ZERO PROXY AUTHORITY WITHOUT EGRESS
CHECKED ARITHMETIC: PASS
MULTI-DIMENSION ATOMICITY: PASS

PROCESS STREAM LEDGER INTEGRATION: PRODUCTION INTEGRATED (SANDBOXED WORKLOADS)
PROCESS OUTPUT ACCOUNTING UNIT: BYTES OF CAPTURE CAPACITY, 2 X THE FINAL STREAM BOUND, NOT BYTES PRODUCED
FINAL POLICY-NARROWED BOUND: PASS
STDOUT STDERR ACCOUNTING: PASS
CUMULATIVE OUTPUT EXHAUSTION: PASS
OUTPUT INTENT ATOMICITY: PASS
APPROVAL NOT SPENT ON BUDGET REFUSAL: PASS
NO OUTPUT CHARGE REFUND: PASS

PROXY_ONLY LEDGER INTEGRATION: PRODUCTION INTEGRATED (ENVIRONMENT-LEVEL ALLOWANCE, CHARGED AT PREPARATION)
PROXY UPLOAD DIMENSION: PROXY_BYTES_OUT, THE DELEGATED UPLOAD ALLOWANCE
PROXY DOWNLOAD DIMENSION: PROXY_BYTES_IN, THE DELEGATED DOWNLOAD ALLOWANCE
ENVIRONMENT PREPARATION CHARGE: PASS
ENVIRONMENT CHARGE ATOMICITY: PASS
AUTHORITY BROKER ALLOWANCE CONSISTENCY: PASS
EXISTING ENVIRONMENT REUSE: PASS
DUPLICATE PREPARATION DEFENSE: PASS
ENVIRONMENT RECREATION NON-REFILL: PASS
PROXY BUDGET EXHAUSTION: PASS
NO_NETWORK NON-AUTHORITY: PASS
NO DESTROY REFUND: PASS
NO UNKNOWN PREPARATION REFUND: PASS

EXISTING NET_HTTP INTEGRATION: PRESERVED
EXISTING WORKLOAD INTEGRATION: PRESERVED
PROCESS STREAM CEILINGS: PRESERVED
BROKER SOCKET CEILINGS: PRESERVED
EGRESS POLICY AND CAPABILITIES: PRESERVED
TAINT AND EXPOSURE: PRESERVED

STORE SCHEMA: 19
SCHEMA MIGRATION: PASS
HISTORICAL LEDGER PRESERVATION: PASS
LEGACY ROOT NON-MINTING: PASS
STARTUP LEDGER VERIFICATION: PASS
REQUIRED INTENT LINKAGE: PASS

ROOT CONSERVATION: PASS
PER-DIMENSION CONSERVATION: PASS
NESTED RESERVATION: PASS
EXACT CHILD SETTLEMENT: PASS
CONCURRENCY: PASS (LAST UNIT OF EACH NEW DIMENSION, RACING PREPARATIONS, PREPARATION VS RELEASE)
PROPERTY EVIDENCE: 64/64 GENERATED SEQUENCES OVER EIGHT DIMENSIONS, NO COUNTEREXAMPLE
NEW REAL-PROCESS CRASH EVIDENCE: 9 NEW CASES (5 PROXY, 4 MIGRATION-19); 25/25 RECOVERED
EXISTING BUDGET CRASH EVIDENCE: PRESERVED
AUDIT CHAIN INTEGRITY: PASS

ACTUAL OCI PROCESS OUTPUT EVIDENCE: PASS (LEDGER-WORKLOAD-CAPTURE-CHARGED-AT-ITS-BOUND, REAL RUNTIME)
ACTUAL OCI PROXY EVIDENCE: PASS (4 LEDGER-* ALLOWANCE CASES, REAL RUNTIME)
RELEASED-BINARY REFUSAL EVIDENCE: 7 RELEASE ARTIFACTS, NO TEST-ONLY SEAM
FAKE-BROKER EVIDENCE: 12 NEW END-TO-END CASES, LABELLED AS SUCH
RUNTIME BUDGET TRANSPORT REFUSAL: 40/40 CONTAINED (2 TESTS ON 2 SERVERS)

EXISTING APPROVAL REGISTRY: PRESERVED
EXISTING STANDING GRANTS: PRESERVED
EXISTING REVOCATION: PRESERVED
EXISTING ORDERLY SHUTDOWN: PRESERVED
A2 FAIL-CLOSED ENFORCEMENT: PASS

ARCHITECTURE BOUNDARIES: PASS (TX081 TO TX084)
RELEASE ARTIFACT SEPARATION: PASS
NEW MUTATION CAMPAIGN: 92/92 MEANINGFUL MUTANTS KILLED (90 IN THE FULL RUN; M11 AND M13 AFTER THEIR TEST WAS ISOLATED, RE-RUN WITH 14 MORE ON THE FINAL TREE)
AFFECTED EXISTING MUTATION CAMPAIGNS: 179/179 KILLED (NET.HTTP 10, SANDBOX WORKLOAD 53, APPROVAL REGISTRY 54, AUTHORITY CONCURRENCY 20, AUTHORITY SHUTDOWN 28, SANDBOX RELEASE 14); 21 OTHERS NOT RE-RUN, NO CHANGED LINE NEAR THEIR ANCHORS
MUTATION ANCHOR VALIDATION: 752/752 EXACTLY ONCE
MUTATION RESTORATION: VERIFIED (EVERY FILE DIGEST-CHECKED BY ITS RUNNER; EVERY COPY BYTE-IDENTICAL TO ITS FREEZE AFTERWARDS; ONE INTERRUPTED RUN'S LEFT MUTANT RESTORED AND RE-PROVED BEFORE ITS FULL RE-RUN)

RUNTIME BUDGET SELF-MINTING: DISABLED
PROCESS OUTPUT ACTUAL-USAGE REFUNDS: DISABLED
PROXY ALLOWANCE REFUNDS: DISABLED
PER-TUNNEL AUTHORITY MEDIATION: NOT INTRODUCED
PRODUCTION CHILD-AGENT AUTHORITY: NOT INTRODUCED
PROVIDER TOKEN METERING: NOT IMPLEMENTED
PROVIDER COST METERING: NOT IMPLEMENTED

RUSTSEC-2026-0620: REVIEWED EXCEPTION PRESERVED
PERMANENT REMEDIATION: ISSUE #37
DEPENDENCY BASELINE: PRESERVED

INDEPENDENT HUMAN REVIEW: NOT PERFORMED (THE IMPLEMENTER'S OWN ADVERSARIAL REVIEW ONLY)
GLOBAL REVIEW POLICY: UNCHANGED
FULL LOCAL VALIDATION: PASS FOR EVERY GATE THIS HOST CAN RUN; NOT EXERCISED HERE: ADR-HISTORY AND THE HISTORY-ANCHOR TEST (NO .GIT IN A COPY), 9 IDENTITY-BOUND AND 7 HOSTED-ONLY EVIDENCE TASKS

M6.5.1 LOCAL IMPLEMENTATION: COMPLETE
M6.5.1 HOSTED VERIFICATION: PENDING
ADR-0085 FINAL ACCEPTANCE: PENDING
M6.5 FORMAL CLOSEOUT: PENDING
READY FOR M6.6: NO
M6.6 IMPLEMENTATION STARTED: NO

WORKING-TREE DELIVERY: COMPLETE (UNSTAGED, UNCOMMITTED)
COMMIT CREATED: NO
PUSH PERFORMED: NO
BRANCH CREATED OR SWITCHED: NO
```
