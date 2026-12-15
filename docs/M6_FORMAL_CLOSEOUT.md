# M6 formal closeout: approvals and budgets

**Status (2026-12-13): PREPARED -- M6 is not closed.** This is the
milestone's consolidated closeout package. M6.0 to M6.6 are complete, each
closed in its own scope; M6.7, the adversarial verification, is built locally
on `188ff75` and not committed. Three conditions remain, in order, and none
is met by this record:

1. **M6.7's hosted run.** The commit carrying M6.7 must pass every required
   CI job and every CodeQL analysis job, and `make m6-gate-check` on that
   run's logs must report `HOSTED EVIDENCE COMPLETE` (§16).
2. **The independent-review status recorded** as it then is (§17).
3. **The owner's explicit decision to close M6**, scoped as the owner
   decides.

A short follow-up reconciles the hosted result into this record when those
hold. Until then: **M6 HOSTED VERIFICATION OF M6.7: PENDING. M6 FINAL OWNER
CLOSURE: PENDING.**

The engineering behind it: [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) (the report),
[M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md) (the acceptance matrix),
[M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md) (the alert triage).

## 1. Verified entry baseline

`188ff758f99fbc92f1f1719a0da8de4acb249d64` on `main`, equal to `origin/main`:
`docs(adr): accept ADR-0086 and close M6.6`. CI #263
([run 49126085724](https://github.com/Onwcan/DireWolf/actions/runs/49126085724)): attempt 1, completed, success, 33 of 33 jobs, none
failed, cancelled or skipped; Linux, Windows and macOS `make test` passed.
CodeQL Push #71 ([run 49126085708](https://github.com/Onwcan/DireWolf/actions/runs/49126085708)): attempt 1, 4 of 4 analyses. No macOS
exception exists. `1a05681..188ff75` touches 26 documentation, ADR-manifest
and architecture-test files and no production source.

## 2. Engineering history

| phase | revision | what | record |
|---|---|---|---|
| M6.0 | `5520ab8`, `6475172` | the plan and its decisions; the approver channel and principal (ADR-0063, ADR-0067, ADR-0077) and the assurance policy (ADR-0078) accepted | [M6_0_DECISION_PACKAGE.md](M6_0_DECISION_PACKAGE.md) |
| M6.1 | `b87f2d4` | the canonical approval binding v1 | [M6_1_IMPLEMENTATION.md](M6_1_IMPLEMENTATION.md) |
| M6.2 | `b8414fd` | the approval registry, schema 15; atomic use with the intent | [M6_2_IMPLEMENTATION.md](M6_2_IMPLEMENTATION.md) |
| M6.2.1 | `f81b898` | real-process crash evidence, binding drift, release separation | [M6_2_1_SECURITY_EVIDENCE.md](M6_2_1_SECURITY_EVIDENCE.md) |
| M6.3 | `acfc9c0`, `481a970` | the approver endpoint's operations and `direwolf approve` | [M6_3_IMPLEMENTATION.md](M6_3_IMPLEMENTATION.md) |
| M6.3.1 | `2a3543c` | the per-run request rate, the repetition fault, the grantor's revocation; schema 16 | [M6_3_1_APPROVAL_HARDENING.md](M6_3_1_APPROVAL_HARDENING.md) |
| M6.3.2 | `c04121c` | the authority's orderly stop | [M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md) |
| M6.3 closed | `52270e5` | by the sole maintainer's decision, review not performed | [M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md) |
| M6.4 | `ef82273`; closed `9bf1710`, `3bf50ab` | standing grants, schema 17; no creation without A2 | [M6_4_IMPLEMENTATION.md](M6_4_IMPLEMENTATION.md), [M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md) |
| M6.5 | `82de598` | the hierarchical budget ledger, schema 18 | [M6_5_IMPLEMENTATION.md](M6_5_IMPLEMENTATION.md) |
| M6.5.1 | `b5a571a`; closed `161fec2` | capture and `PROXY_ONLY` budgets, schema 19, eight dimensions | [M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](M6_5_1_RESOURCE_BUDGET_INTEGRATION.md), [M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md) |
| M6.6 | `1a05681`; closed `188ff75` | the host execution approval boundary, wired and shown to deny | [M6_6_IMPLEMENTATION.md](M6_6_IMPLEMENTATION.md), [M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md) |
| M6.7 | not committed | adversarial verification, this package | [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) |

## 3. Applicable accepted records

M6's own records are all accepted: [ADR-0062](adr/0062-taint-follows-delivered-content.md),
[ADR-0063](adr/0063-principal-ownership-of-sessions-workspaces-and-profiles.md),
[ADR-0064](adr/0064-f02-authority-endings-serialised-with-decided-effects.md),
[ADR-0067](adr/0067-f18-approver-endpoint-identity-boundary.md),
[ADR-0076](adr/0076-isr2-01-audit-level-full-is-not-kept-on-a-net-http-hop.md),
[ADR-0077](adr/0077-the-approval-channel-is-the-approver-endpoint-and-an-approver-uid-is-a-principal-not-a-person.md),
[ADR-0078](adr/0078-approval-assurance-which-classes-need-a2-and-the-presence-factor.md),
[ADR-0079](adr/0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md),
[ADR-0080](adr/0080-the-approval-registry-durable-requests-and-atomic-consumption.md),
[ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md),
[ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md),
[ADR-0083](adr/0083-the-authoritys-orderly-stop.md),
[ADR-0084](adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md),
[ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md) and
[ADR-0086](adr/0086-host-execution-under-approval-mandatory-a2-exact-identity-and-the-landlock-boundary.md), with the earlier
records they rest on (ADR-0045, ADR-0048, ADR-0050, ADR-0052). Two related
records stay **Proposed** and are not accepted by M6's completion: ADR-0051
(external agents, M29) and ADR-0070 (its OD-D, Landlock, reviewed and
unresolved; ADR-0086 OD-8 defers it). M6.7 needs no new record: it changes no
contract. Inventory unchanged: 87 records, 71 accepted, 12 Proposed, 4
superseded, 75 digests, every one preserved.

## 4. The twelve invariants

Each invariant's row in [M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md) gives its contract,
production source, threat, named evidence and level, hosted provenance,
mutation detectors and limitation. In short:

| # | invariant | verdict |
|---|---|---|
| 1 | the runtime is never an approver | VERIFIED (hosted, CI #263) |
| 2 | the approved action is immutable | VERIFIED at CI #263; M6.7's preview case hosted PENDING |
| 3 | an approval is not transferable | VERIFIED at CI #263; M6.7's cross-run and hierarchy cases hosted PENDING |
| 4 | single use is transactional | VERIFIED at CI #263; M6.7's joint charge and replay cases hosted PENDING |
| 5 | revocation is authoritative | VERIFIED at CI #263; M6.7's ending cases hosted PENDING |
| 6 | obligations are enforceable | VERIFIED (hosted, CI #263) |
| 7 | displayed content cannot make authority | VERIFIED at CI #263; M6.7's prose test hosted PENDING |
| 8 | unattended stays `DENY` | VERIFIED at CI #263; M6.7's repetition-ending case hosted PENDING |
| 9 | standing grants never widen | VERIFIED at CI #263 (positive paths isolated positive); M6.7's grant cases hosted PENDING |
| 10 | budgets subtract | VERIFIED at CI #263; M6.7's cases hosted PENDING |
| 11 | host-local execution stays disabled | VERIFIED (hosted, CI #263) |
| 12 | assurance is never overstated | VERIFIED (hosted, CI #263) |

## 5. The eight approval properties

| property | verdict | as realised |
|---|---|---|
| P1 no forever | VERIFIED (hosted) | every approval's life is its rule's mandatory TTL, at most 24 h; a grant at most 90 days |
| P2 single-use default | VERIFIED (hosted) | no default exists: an unstated use count is a load error; 1 to 1000; never widened |
| P3 burn atomicity | VERIFIED (hosted) | one of 100 contenders; k of k; 56 real-process crash cases |
| P4 binding sensitivity | VERIFIED (hosted) | every member of binding v1 load-bearing; golden vectors |
| P5 non-transferability | VERIFIED at CI #263; M6.7 case hosted PENDING | `agent` is profile@revision, `requester` the uid; run, session, epoch, incarnation and policy revision checked |
| P6 drift denial | VERIFIED (hosted) | drift recorded; executable drift on the real route; file and address-set drift at the binding |
| P7 unattended safety | VERIFIED (hosted) | the shipped postcondition; no shipped grant |
| P8 expiry monotonic | VERIFIED (hosted) | the approval clock never falls |

## 6. ROADMAP acceptance

ROADMAP M6: "every property test in APPROVALS.md §10; burn is atomic under
concurrency; prompts contain no model-authored text in the authoritative
region", its six deliverables and its adversarial list (replay,
substitution, file/DNS/binary drift, parent-child laundering, environment
swap, fatigue spam, fan-out amplification, an external agent's approval
claims) each have a row in the matrix: 17 rows. All are VERIFIED at CI #263
for their existing evidence; the rows that M6.7 adds evidence to (replay,
substitution, laundering, fan-out, the prompt region, the properties as a
whole through P5) wait for M6.7's hosted run.

## 7. Adversarial findings

The review read, for each area, the production source and its tests:
runtime self-approval (`server/approver.rs`, `server/peer.rs`, DWKP decoders);
approval substitution and stale authority (`state/approvals.rs` `opened`,
`passes`, `consider`); confused deputy and cross-principal laundering
(ownership, the approver set, the requester check); host and sandbox
confusion (`state/process.rs` `host_floor`, the binding's environment
profile); assurance inflation (`required`/`available`, the audit's
`assurance_required`); display (`direwolf-cli` `approve/render.rs`);
fatigue (the rate and the fault); replay (keys, request ids, restarts);
grant widening and policy rollback (`state/grants.rs`, the fence); budget
amplification and exact-bound spend (`state/budget.rs`, its triggers, the
routes' charges); atomicity (`workload.rs` `intent_recorded`,
`record_intent`); migration and crash resurrection (`state/schema.rs`, the
crash campaigns); shutdown (ADR-0083's cut-offs); test-authority leakage (the
separation scans); sensitive logging (the triage); the evidence parsers
(`scripts/dw.py`); the dependency baseline.

- **No production defect was found.**
- **One test-harness defect** (§8).
- **Residuals recorded, not defects:** fatigue is per run (a runtime with
  many runs asks for up to 16 approvals a minute in each, within the
  store-wide pending bound); an approval follows its environment profile, not
  an environment instance (ADR-0079 as intended).

## 8. Corrected defects

F-02's interleavings waited for ever when an operation never reached the
point their hook acts at (their `recv()` blocked on a sender the hook still
held); M6.6's first host campaign was stopped by it. `Meantime::answer`
makes the wait causal and bounded: an absent answer is a named failure. Seven
interleavings use it; no assertion changed; a structural test refuses a
blocking receive beside a `Meantime`. Test-only; no production change.

## 9. Combined approval, budget and lifecycle evidence

The nine cross-boundary cases and the approval crash evidence's joint charge
([M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) §2.1, §2.2): one approved launch is one use, one intent
and its exact charge, committed together in every crash window at the
real-process level; a budget refusal spends no approval or grant; a budget
hierarchy is no approval; two runs never share an approval or a root; a
preview writes nothing; an ending, a revocation and a restart neither spend
nor refund.

## 10. F-02 concurrency re-verification

Re-run on M6.7's final tree: **20 of 20 killed**, its own 20-mutant inventory, F-02's host release test among the detectors and not skipped, the baseline first, every file restored; an earlier run stopped by a machine restart after 15 is not counted. The detector is bounded since M6.7 (§8): M6.7's campaign shows M6.6's H02 killed by name by it (B1). Per-mutant table: [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) §4.

## 11. Mutation evidence

Executed by M6.7: F-02 20 of 20 killed; M6.7's own campaign 5 of 5 killed (X01 another run's approval, X02 a revoked approval, X03 another run's root, X04 a preview's request, B1 H02 against the bounded F-02 test). Equivalent mutants: none in M6.7's campaigns; M6.6's E1 stays documented. Every other campaign's kills are historical records of their revisions, not re-run, never summed into a count of unique mutants. Anchors: 772, each exactly once.

## 12. Code-scanning triage

86 open, 0 dismissed, 7 fixed, read 2026-12-13; each of the 86 reviewed on
its own flow ([M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md)): 36 synthetic test data, 37 a public
identifier (a run id) in a test, 9 a tooling value of the task runner, 4 an
operational value in a production build (#43, #45, #64 uids; #52 a secret's
delivery mode label, never its value). **No alert is a confirmed defect; none
is resolved; none was dismissed.** Each stays open, a candidate for a
reviewed dismissal the owner may make.

## 13. Dependencies

`make security`: cargo-deny on both workspaces (`Cargo.lock`, `fuzz/Cargo.lock`) -- advisories, bans, licenses, sources ok; pip-audit on the locked Python requirements -- no known vulnerabilities; every action pin matches its upstream release. **No dependency, lockfile, deny file, uv or uv-build pin, or action pin changed.** RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 through `age`) stays a reviewed exception in both deny files, its unused-exception check enabled; a passing gate is not its upstream remediation, which is [issue #37](https://github.com/Onwcan/DireWolf/issues/37). No new advisory appeared.

## 14. Local validation

Every command of [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) §5 was run on M6.7's final tree. Every local result matches CI #263's hosted counts, with M6.7's additions on top. NOT EXERCISED locally, and required hosted: the genuine-identity halves of `approver-operations-evidence`, `process-broker-evidence` and `secret-broker-evidence`, `approver-production-evidence` and the authority-security eval's peer-credential check (no passwordless sudo); the casefold filesystem cases; Windows and macOS `make test`.

## 15. Hosted evidence provenance

Every reference that existed at `188ff75` is verified in CI #263's logs,
read-only: `authority boundary` (job 151118050779), `process broker`
(151118051068), `sandbox workload` (151118051391), `sandbox egress`
(151118051140), `release build` (151118051454), `tests (make test)
(ubuntu-latest)` (151118051365); the M5 gate (151128512766): READY, 14
bundles, 680 of 680, its pending-kernel suite 2 passed and 2 pending (pending
is not passed). `make m6-gate-check` on those logs reports BLOCKED on
M6.7's own references alone.

## 16. Pending hosted verification

M6.7's commit must pass CI with 33 of 33 jobs and CodeQL with 4 of 4, and on
its job logs `make m6-gate-check` (`DW_M6_GATE_LOGS`, `DW_M6_GATE_REVISION`)
must report `HOSTED EVIDENCE COMPLETE`: the nine `M6X-EVIDENCE` cases, the
crash evidence's `charges` and `launched`, `trusted client: 28 tests` and the
prose test passed by name, with every existing reference again.

## 17. Independent-review status

The project has one maintainer. The recorded variances stand as recorded,
each for its revisions alone: `acfc9c0`, `2a3543c`, `c04121c` (M6.3,
review deferred, not performed), `ef82273` (M6.4), `82de598` and `b5a571a`
(M6.5), `1a05681` (M6.6). **None covers M6.7.** M6.7's review is the
implementer's, AI-assisted; **no independent human review of M6.7 has been
performed**, and none is recorded for the M6 revisions listed above. CONTRIBUTING.md's rule is unchanged;
**governance compliance: not met.** M6.7 changes no production source; its
review package is its test, harness, CI and documentation changes
(M6_7_IMPLEMENTATION.md §6). Whether to close M6 with this status, and with
what scope, is the owner's decision.

## 18. Remaining residuals

Kept, not resolved: RUSTSEC-2026-0620 (a reviewed exception;
[issue #37](https://github.com/Onwcan/DireWolf/issues/37)); F-05's per-environment identity (partially completed); F-12's
artifact capture (refused until M8); F-17's and F-18's contracts as accepted;
the casefold filesystem evidence (not exercised by any available kernel);
the shared kernel and domain fronting (accepted residuals); per-tunnel
mediation and protocol 13 (deferred); Landlock (ADR-0086 OD-8 option (b));
the broker's trust in the authority's decision and the hash-to-exec
interval; the facts outside binding v1; per-run fatigue; ISR2-07, repository
governance (branch protection not verified here; settings were not read);
the review limitations of §17.

## 19. What M6 delivers, and what it does not

M6 delivers: the canonical approval binding; the durable registry with atomic
use; the trusted local approver channel and client; revocation and fatigue
enforcement; the orderly stop; the standing-grant registry with its positive
authority in test builds only; the eight-dimension hierarchical ledger and
production accounting of the supported network, workload, capture and proxy
bounds; and the host execution approval boundary, wired and shown to deny.

Still unavailable or deferred: verified A2 presence; positive A2 production
approval; positive host approval consumption and production host-local
execution; Landlock enforcement; a production local environment; production
standing-grant creation and use; positive ordinary broad-scope approval
consumption, and file and network approvals; a production child-agent
hierarchy; general tool-call accounting; provider token and monetary
accounting; daily or principal-wide budget pools; host process ledger
integration; per-tunnel authority mediation; native Windows and macOS host
process backends. **Completing M6 completes its accepted scoped engineering
milestone, not these capabilities.**

## 20. M6's closure prerequisites

1. M6.7 committed and pushed by the owner.
2. Its CI 33 of 33 and its CodeQL 4 of 4, read from the runs.
3. `make m6-gate-check` on its job logs: `HOSTED EVIDENCE COMPLETE`.
4. This record's follow-up: the hosted result reconciled, the review status
   restated.
5. The owner's explicit, scoped decision to close M6.

## 21. M3.5's entry

M3.5 -- the vertical slice -- follows M6 and has not started. The ROADMAP
names one tool (`fs.read`), one profile, one approval, end to end (CLI →
runtime → kernel → sandbox), with kernel round-trip latency p50 and p99 for
side-effecting and non-side-effecting calls, cold start, and the approval
count of one pinned realistic task, published.

What M6 makes available to it: the approval registry and the trusted client,
approvable **at A1 for a sandboxed `process.exec` under `exact_action`**; the
budget ledger's root per run; the host floor's denial.

**An entry decision M3.5 must make (not made here):** `fs.read` has no
positive approval route -- the registry approves the sandboxed
`process.exec` alone (ADR-0080) -- and `fs.read` runs through the brokered
filesystem path, not in a sandbox. The slice's "one approval" therefore
needs either a sandboxed `process.exec` as its approved step, or a new,
reviewed record for a file approval route before the slice. No stand-in
approval is built for M3.5, and no filesystem approval route is built here.

The milestone order stays M6 → M3.5 → M7 → M8 → M9.

## Final status

```
BASELINE REVISION: 188ff758f99fbc92f1f1719a0da8de4acb249d64
M6.0 TO M6.6: COMPLETE, EACH CLOSED IN ITS SCOPE
M6.7 LOCAL ENGINEERING: COMPLETE
M6.7 HOSTED VERIFICATION: PENDING
M6 FINAL ARCHITECTURAL ACCEPTANCE: M6'S OWN RECORDS ACCEPTED; ADR-0051 AND ADR-0070 PROPOSED, OUTSIDE IT
M6 FORMAL CLOSEOUT PACKAGE: PREPARED
M6 FINAL OWNER CLOSURE: PENDING
FULL M6 MILESTONE CLOSED: NO
INDEPENDENT HUMAN REVIEW: NOT PERFORMED
GOVERNANCE COMPLIANCE: NOT MET
PRODUCTION SOURCE CHANGED BY M6.7: NO
A2 PRESENCE FACTOR ENABLED: NO
PRODUCTION HOST EXECUTION ENABLED: NO
LANDLOCK IMPLEMENTED: NO
PRODUCTION STANDING GRANTS ENABLED: NO
PRODUCTION CHILD-AGENT AUTHORITY ENABLED: NO
CODE-SCANNING ALERTS DISMISSED: ZERO
M6 FULL PRODUCT CAPABILITY CLAIM: NOT MADE
NEXT MILESTONE: M3.5 VERTICAL SLICE
M3.5 IMPLEMENTATION STARTED: NO
```
