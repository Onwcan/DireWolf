# M6 formal closeout: approvals and budgets

**Status (2026-12-16): CLOSED within its accepted engineering scope.** M6.0
to M6.7 are complete. M6.7 -- the adversarial verification -- was committed
as `d7ed87a`; CI #267 ([run 49603195776](https://github.com/Onwcan/DireWolf/actions/runs/49603195776), attempt 1) passed 33 of
33 jobs and CodeQL Push #73 ([run 49603192959](https://github.com/Onwcan/DireWolf/actions/runs/49603192959)) 4 of 4 at it, and
`make m6-gate-check` on that run's genuine job logs reports **`HOSTED
EVIDENCE COMPLETE`** (§16). The closure is the sole maintainer's decision of
2026-12-16 to close M6 within its accepted engineering scope once its
technical prerequisites hold; every one holds (§21).

Kept apart, and not resolved by the closure:

- **Independent human review: not performed** -- of M6.7 or of any M6
  revision. The closure decision does not waive it, and this record
  creates no variance for `d7ed87a`. **Governance compliance: not met**; it
  stays an open item (§17).
- **This closeout change itself** has no hosted run until it is committed
  and pushed (§21).
- **What M6 does not deliver** stays undelivered (§20): verified A2
  presence, positive host execution, Landlock, production standing grants,
  file and network approvals and the rest.

*As of 2026-12-13 (prepared):* this package was written with M6.7 built
locally on `188ff75` and not committed; M6.7's hosted run, the review status
and the owner's decision were pending, and M6 was not closed.

The engineering behind it: [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) (the report),
[M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md) (the acceptance matrix),
[M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md) (the alert triage). M3.5's entry is
[M3_5_PREPARATION_HANDOFF.md](M3_5_PREPARATION_HANDOFF.md).

## 1. Scope and closure classification

M6 is the approvals-and-budgets milestone of [ROADMAP.md](ROADMAP.md): the binding hash; an
approval registry with scopes, expiry and single-use burn; standing grants
with the 90-day cap and `require_untainted_run`; kernel-rendered approval
prompts; a hierarchical subtractive budget ledger; unattended degradation to
`DENY`. Under ADR-0078 its approvals are A1 approvals of the sandboxed
`process.exec` under `exact_action`; every A2 class -- host execution,
`secret.use`, `fs.delete`, a standing grant's creation -- denies, because no
presence factor exists, and M6.6's exit is a host boundary wired and shown
to deny.

| classification | state |
|---|---|
| technical acceptance (the accepted scope built and verified) | met |
| hosted evidence (M6.7's revision) | met: CI #267 33/33, CodeQL #73 4/4, gate `HOSTED EVIDENCE COMPLETE` |
| architectural acceptance (M6's records) | met: every M6 record accepted; ADR-0051 and ADR-0070 Proposed, outside it |
| independent human review | not performed |
| governance compliance | not met |
| owner-scoped formal closure | made, 2026-12-16, within the accepted engineering scope |
| this closeout change's own hosted run | pending its commit and push |

## 2. Verified revisions

| revision | what | hosted |
|---|---|---|
| `188ff75` | M6.6's closeout; M6.7's entry | CI #263, 33/33; CodeQL #71, 4/4 |
| `d7ed87a` | **M6.7**: test, harness, gate, CI step and records; no production source | **CI #267 (run 49603195776), attempt 1, 33/33; CodeQL #73 (run 49603192959), 4/4** |
| `c5944c5` | Dependabot #43: `ruff` 0.17.6 → 0.17.7 (`uv.lock`, root `pyproject.toml`); `uv_build` ≥ 0.13.15 in three `pyproject.toml` | CI #268 cancelled by the next push (22 jobs succeeded, 10 cancelled, the aggregate failed on the cancellations; no job failed on its own); CodeQL #74, 4 of 4 |
| `6582a11` (current `main`) | Dependabot #45: the CI `uv` pin 0.13.13 → 0.13.15 (`.github/actions/setup`) | CI #269 ([run 49852139294](https://github.com/Onwcan/DireWolf/actions/runs/49852139294)): **failed** -- 31 of 33 jobs succeeded; macOS `make test` was never acquired by a hosted runner ("not acquired ... even after multiple attempts", no step ran) and was cancelled, and the aggregate failed on it. CodeQL #75, 4 of 4. The gate on CI #269's own seven logs: `HOSTED EVIDENCE COMPLETE` at `6582a11` (§16) |

`d7ed87a` is byte-identical, file for file, to the tree M6.7 validated.
`d7ed87a..6582a11` changes six files, all Python tooling and its lock: no
Rust, no authority, broker, protocol or policy source, so it does not touch
the evidence M6.7's run established. Evidence of different revisions is not
combined: M6's closure rests on CI #267 at `d7ed87a`; CI #269 is recorded for
`6582a11` on its own, and its one unexecuted job -- macOS `make test`, a runner
capacity cancellation, not a test failure -- leaves current `main` without a
green aggregate until that job is re-run (§21).

## 3. Engineering history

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
| M6.7 | `d7ed87a`; closed by this record | adversarial verification, the acceptance gate, the alert triage | [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) |

Each earlier phase's closure was re-read against the code and CI #267's logs
(§4 to §6): every one still holds, and none needed reopening.

## 4. Applicable accepted records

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
records stay **Proposed** and are not accepted by M6's closure: ADR-0051
(external agents, M29) and ADR-0070 (its OD-D, Landlock, reviewed and
unresolved; ADR-0086 OD-8 defers it). No new record: neither M6.7 nor this
closeout changes a contract. Inventory, recomputed 2026-12-16: 87 records, 71
accepted, 12 Proposed, 4 superseded, 75 digests -- every one preserved;
`docs/adr/accepted.sha256` was last changed by `188ff75`.

One historical discrepancy, recorded and not an ADR change: ADR-0036 §9
(accepted, M3) expected M6 to add `REQUIRE_APPROVAL` to DWKP's decision effect
with a schema bump. M6 did not: DWKP's `DecisionEffect` stays `ALLOW | DENY`, a
launch needing an approval is denied `APPROVAL_REQUIRED`, and the approval is
asked for and decided on the approver endpoint (ADR-0080, ADR-0081, both
accepted later). DWKP's schema was not bumped by M6. [POLICY.md](POLICY.md) now says so.

## 5. The twelve invariants

Each invariant's row in [M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md) gives its contract,
production source, threat, named evidence and level, hosted provenance,
mutation detectors and limitation. All twelve are **VERIFIED (hosted, CI
#267)**:

| # | invariant | verdict | level of its strongest evidence |
|---|---|---|---|
| 1 | the runtime is never an approver | VERIFIED | genuine identities (four), released server |
| 2 | the approved action is immutable | VERIFIED | real OCI production, real broker, component |
| 3 | an approval is not transferable | VERIFIED | end-to-end fake broker, component |
| 4 | single use is transactional | VERIFIED | real-process crash (56, with the joint charge), real OCI production |
| 5 | revocation is authoritative | VERIFIED | genuine identities, real production |
| 6 | obligations are enforceable | VERIFIED | end-to-end fake broker, component |
| 7 | displayed content cannot make authority | VERIFIED | real OCI production (the trusted client), component |
| 8 | unattended stays `DENY` | VERIFIED | released production, real production |
| 9 | standing grants never widen | VERIFIED; positive paths isolated positive | real-process crash, release separation |
| 10 | budgets subtract | VERIFIED; child budgets isolated positive | real OCI, real-process crash, release separation |
| 11 | host-local execution stays disabled | VERIFIED | released production (12 refusals, zero broker contacts), genuine identities |
| 12 | assurance is never overstated | VERIFIED | released production, component |

## 6. The eight approval properties

| property | verdict | as realised |
|---|---|---|
| P1 no forever | VERIFIED (hosted) | every approval's life is its rule's mandatory TTL, at most 24 h; a grant at most 90 days |
| P2 single-use default | VERIFIED (hosted) | no default exists: an unstated use count is a load error; 1 to 1000; never widened |
| P3 burn atomicity | VERIFIED (hosted) | one of 100 contenders; k of k; 56 real-process crash cases |
| P4 binding sensitivity | VERIFIED (hosted) | every member of binding v1 load-bearing; golden vectors |
| P5 non-transferability | VERIFIED (hosted) | `agent` is profile@revision, `requester` the uid; run, session, epoch, incarnation and policy revision checked |
| P6 drift denial | VERIFIED (hosted) | drift recorded; executable drift on the real route; file and address-set drift at the binding and the production resolver |
| P7 unattended safety | VERIFIED (hosted) | the shipped postcondition; no shipped grant |
| P8 expiry monotonic | VERIFIED (hosted) | the approval clock never falls |

## 7. ROADMAP acceptance

ROADMAP M6's acceptance -- "every property test in APPROVALS.md §10; burn is
atomic under concurrency; prompts contain no model-authored text in the
authoritative region" -- its six deliverables and its adversarial list
(replay, substitution, file/DNS/binary drift, parent-child laundering,
environment swap, fatigue spam, fan-out amplification, an external agent's
approval claims) have 17 rows in the matrix. **All 17 are VERIFIED at CI
#267.** Parent-child laundering is shown within the hierarchy M6 has --
profiles, runs and test-build child budgets -- since no production child run
exists; DNS drift is shown at the binding, since no network approval exists.

## 8. Security audit findings

The final audit (2026-12-16) re-read the authority-boundary claims against
the code and CI #267's logs: the binding's thirteen members
(`state/binding.rs`); the spend guards (`state/approvals.rs` `opened`,
`passes`, `consider`); the approver endpoint's kernel peer check before any
read and its bounded, deadline-limited request (`server/approver.rs`); the
absence of any `serve` option that lets an approver share an identity (the
four such flags are refused as unknown, `server/config.rs`); the assurance
classifier and its one availability decision (`required`, `available`: A1
only); the test-build gating of every positive seam (`grant_match`, the
budget hierarchy, the exact-launch fixture, the approver set's attachment);
the decision seam compiled but uncalled in a shipped build; the separation
scans. Areas earlier reviews covered were not reopened beyond these checks.

| finding | severity | in M6's scope | action |
|---|---|---|---|
| README's milestone table still showed M6 as "next" and M3.5 as "planned, after M6"; its badge and status line said M1-M5; I6's row called M6.7 "built locally, its hosted run pending"; "What does not exist yet" listed approvals and budgets as M6's | documentation, low | yes | corrected; I6 stays PARTIAL |
| ROADMAP, M6_IMPLEMENTATION_PLAN, APPROVALS and the M6.7 records described M6.7 as uncommitted and its hosted run as pending; the roadmap's build order still started at M6 | documentation, low | yes | dated follow-ups; history kept |
| SECURITY.md's default table called approvals PLANNED (M6) and unattended denial "in effect"; OPERATIONS.md said there are no approvals or budgets, omitted `approve` and `grant` from `direwolf`'s row, and listed M6 as planned | documentation, low | yes | corrected to the built scope |
| POLICY.md said M6 adds `REQUIRE_APPROVAL` to the wire (§4's ADR-0036 note); CAPABILITIES.md and SECRETS.md tied `secret.use` to M6's approvals; SANDBOX.md deferred the `local` environment to M6; THREAT_MODEL.md's host row said only "approvals are M6's" and its reuse row named an `agent_id` binding v1 does not have | documentation and historical discrepancy, low | yes | dated as-built notes; accepted ADRs unchanged |
| code comments that still say "until M6" or "before M6" (`policy/approval.rs`, `secret/select.rs`, `secret/metadata.rs`, `dwkd-broker` `main.rs`, `sandbox/environment.rs`, `dwk-proto`'s `scalar.rs` and its registry's consumer strings, which generate DWKP_OPERATIONS.md) | documentation, informational | yes | not changed: this record changes no source; most stay literally true (no build has the capability after M6 either); listed for a later source change |
| RUSTSEC-2026-0620's exception says no `age` release accepts a fixed `curve25519-dalek`; `age` 0.13.0 (published 2026-12-01) requires `curve25519-dalek` `^5`, and 5.1.0 is published | dependency residual, low (the reachability argument is the exception's basis and is not changed by it) | no: issue #37's migration | recorded (§13); the deny files are unchanged |
| three new code-scanning alerts (#94-#96) in M6.7's own trusted-display test | informational | yes | triaged: non-sensitive synthetic test data (§12) |
| per-run, not principal-wide, fatigue bound | residual (ADR-0082 as accepted) | no | recorded (§18) |

**No production defect and no in-scope critical, high or medium finding.**

## 9. Corrected defects

In M6.7 (`d7ed87a`): F-02's interleavings waited for ever when an operation
never reached the point their hook acts at; `Meantime::answer` made the wait
causal and bounded, and a structural test refuses a blocking receive beside
a `Meantime`. Test-only. In this closeout: the documentation corrections of
§8. No production change in either.

## 10. Cross-boundary evidence

The nine cross-boundary cases and the approval crash evidence's joint charge
([M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) §2.1, §2.2), each in CI #267's `authority boundary` log
(job 152751858559): one approved launch is one use, one intent and its exact
charge, committed together in every crash window at the real-process level;
a budget refusal spends no approval or grant; a budget hierarchy is no
approval; two runs never share an approval or a root; a preview writes
nothing; an ending, a revocation and a restart neither spend nor refund.

## 11. Mutation evidence

Executed by M6.7 on its final tree (2026-12-14): F-02's concurrency campaign
**20 of 20 killed** (G1 to G5, E1 to E8, C1 to C7; F-02's host release test
among the detectors, not skipped); M6.7's own campaign **5 of 5 killed** (X01
another run's approval, X02 a revoked approval, X03 another run's root, X04 a
preview's request, B1 M6.6's H02 against the bounded F-02 test). An earlier
F-02 run stopped by a machine restart after 15 is not counted. Every file was
restored byte-identically; every kill is a named failing test.

**Re-run by this audit, 2026-12-16,** on `6582a11` (its Rust source
identical to `d7ed87a`), each in a fresh copy with its own build target:
M6.7's campaign **5 of 5 killed** (X01 to X04, B1), and F-02's campaign
**20 of 20 killed** (G1 to G5, E1 to E8, C1 to C7), F-02's host release test
passing in the baseline and so a live detector. Every mutated file was
restored byte-identically (25 of 25 checks); the records are archived with
the logs, outside the repository.

Every other campaign's kills are historical records of their revisions -- the
binding's, the registry's, the approver operations', hardening's, the stop's,
standing grants', the ledger's, the host floor's -- not re-run, because no
production source has changed since they ran; they are never summed into a
count of unique mutants. Equivalent mutants: none in M6.7's campaigns; M6.6's
E1 stays documented. Anchors: 772 across 30 tables, each in its file exactly
once.

## 12. Code-scanning triage

Read 2026-12-16, read-only: **89 open, 0 dismissed, 7 fixed.** The 86 triaged
on 2026-12-13 are unchanged in rule and file (five task-runner sinks moved
eight lines with M6.7's edits to `scripts/dw.py`); their classes stand: 36
synthetic test data, 37 a public identifier (a run id) in a test, 9 a tooling
value of the task runner, 4 an operational value in a production build (#43,
#45, #64 uids; #52 a secret's delivery-mode label, never its value). Three are
new, opened by M6.7's analysis at `d7ed87a`: #94, #95, #96
(`rust/cleartext-logging`, `crates/direwolf-cli/src/approve/render.rs` 565,
568, 572), the assertion messages of M6.7's prose-imitation test printing the
synthetic rendered record -- **non-sensitive: synthetic test data**, test
builds only. **No alert is a confirmed defect; none is resolved; none was
dismissed.** ([M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md), its follow-up.)

## 13. Dependencies and supply chain

`make security` at `6582a11` (2026-12-16, locally): exit 0 -- `cargo deny` on
both workspaces (advisories, bans, licenses, sources ok), the Python audit (no
known vulnerabilities) and the action-pin check; the `dependencies` job passed hosted in CI #267 and
CI #269. Since M6.7, Dependabot #43 and #45 changed only Python tooling
(`ruff` 0.17.7, `uv_build` ≥ 0.13.15, the CI `uv` 0.13.15); no Rust
dependency changed. RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 through
`age` 0.11.5) stays a reviewed exception in both deny files, its unused-exception
check enabled; a passing gate is not its remediation, which is
[issue #37](https://github.com/Onwcan/DireWolf/issues/37), still open. Its stated reason -- that no `age` release accepts a fixed
`curve25519-dalek` -- has not been true since `age` 0.13.0 (2026-12-01), which
requires `curve25519-dalek` `^5` and `x25519-dalek` `^3`; 5.1.0 is published.
The migration is issue #37's work, not M6's: Dependabot's open PR #44 carries
`age` 0.13.0 bundled with fourteen other updates, `rusqlite` 0.44, `nix` 0.32
and `getrandom` 0.4 among them, and its CI fails (27 failing checks when
read); it was neither merged nor changed here, and the deny files are
unchanged.

## 14. Local validation

On `6582a11` -- M6.7's Rust source unchanged -- in a WSL2 Ubuntu copy of the
revision (`git archive`), byte-identical to it, 2026-12-16:

| task | result |
|---|---|
| `fmt-check`, `lint`, `typecheck`, `schema-check`, `docs`, `arch`, `security` | exit 0 each |
| `cargo test --workspace --no-fail-fast` | 81 binaries: 2009 passed, 0 failed, 138 ignored |
| release build | exit 0 |
| `pytest` (whole suite) | 2469 passed, 20 skipped, 1 failed: the history anchor, which needs `.git` and a `git archive` has none -- run against the checkout's history, read-only, with this change applied (below) |
| approval registry, crash, separation; approver operations; hardening; shutdown; standing grant, crash, separation; budget ledger, crash, separation; `m6-adversarial-evidence`; `authority-state-evidence`; `filesystem-canonicalization-evidence` | exit 0 each |
| `authority-transport-evidence`, `broker-fs-read-evidence`, `filesystem-operations-evidence`, `process-broker-evidence`, `secret-broker-evidence` | every same-identity suite passed; exit 1 on the three-identity halves, NOT EXERCISED (no second OS user locally) |
| `approver-production-evidence` | NOT EXERCISED (needs `DW_APPROVER_AS` and real OCI) |
| `eval-check` | 20 passed, 0 failed, 0 pending; 4 NOT EXERCISED here: `peer-credential-check` (a second identity) and three real-OCI evals (Docker was not running) |
| the gate's local judgement (`gen_local`) | 24 of 37 VERIFIED LOCALLY; 13 NOT EXERCISED LOCALLY (the identity halves and real OCI); the M6.7 suite VERIFIED |

The real-OCI tasks were not run on 2026-12-16 (Docker Desktop not running);
they last passed locally on 2026-12-14 on the same Rust source, and hosted in
CI #267 and CI #269. NOT EXERCISED is never counted as passed.

This change, on its final tree (the same copy with this change applied):
`fmt-check`, `lint`, `typecheck`, `schema-check`, `docs` and `arch` exit 0;
`pytest` 2469 passed, 20 skipped, 1 failed -- the same history anchor, for
the same reason; the history tests (`test_boundaries.py`,
`test_ci_adr_history.py`) then run on the same tree against the checkout's
own history at `6582a11`, read-only (`GIT_DIR`, `GIT_OPTIONAL_LOCKS=0`): 238
passed, none skipped. No Rust changes, so the Rust results above stand.

## 15. Hosted evidence provenance

CI #267 (run 49603195776, attempt 1, `d7ed87a`, push to `main`): 33 of 33
jobs succeeded, Linux, Windows and macOS `make test` among them, the M5 gate
too. The gate read seven job logs, each downloaded unmodified through the API
and checked against its job's name and the checkout's revision:

| job | id |
|---|---|
| authority boundary | 152751858559 |
| process broker | 152751858977 |
| sandbox workload | 152751858883 |
| sandbox egress | 152751857587 |
| release build | 152751857796 |
| tests (make test) (ubuntu-latest) | 152751858675 |
| canonical filesystem | 152751858285 |

CodeQL Push #73 (run 49603192959): Rust, Python, JavaScript/TypeScript and
GitHub Actions, 4 of 4. A successful analysis is not an empty alert list
(§12).

## 16. The M6 acceptance gate

```
DW_M6_GATE_LOGS=<the seven logs> \
DW_M6_GATE_REVISION=d7ed87a4e21cb35a5b8926de0fdf396fb6ed0978 \
make m6-gate-check
```

Exit 0. **`M6 acceptance gate at d7ed87a4e21cb35a5b8926de0fdf396fb6ed0978:
HOSTED EVIDENCE COMPLETE`.** 37 of 37 requirements VERIFIED (I1 to I12, P1 to
P8, 17 ROADMAP rows), 213 references, none missing or duplicated; the M6.7
suite VERIFIED whole (its nine cases, each at its level with its invariants
and outcome); the crash evidence's `charges` and `launched` present; `trusted
client: 28 tests`; the prose-imitation test passed by name; 10 scope
exclusions listed, never counted. The same logs under another revision are
refused (exit 2: "checked out ['d7ed87a…'], not 6582a11…"). The report
(`target/m6-7-evidence/gate.json`) is archived outside the repository with
the logs and their digests.

**Current `main`, judged separately.** The same gate on CI #269's own seven
job logs (authority boundary 153614359415, process broker 153614359554,
sandbox workload 153614360488, sandbox egress 153614359727, release build
153614359792, `make test` on Linux 153614359602, canonical filesystem
153614359768), each of which succeeded, with
`DW_M6_GATE_REVISION=6582a11e3f4d83bfb4f3013593e6c0d702753a34`: exit 0,
`HOSTED EVIDENCE COMPLETE` at `6582a11`, 37 of 37, the M6.7 suite VERIFIED.
It is evidence that the Python tooling updates broke none of M6's hosted
evidence; it is not a green CI #269, whose macOS job never ran.

## 17. Independent review and governance

The project has one maintainer. The variances recorded for earlier phases
stand as recorded, each for its revisions alone: `acfc9c0`, `2a3543c`,
`c04121c` (M6.3, review deferred, not performed), `ef82273` (M6.4),
`82de598` and `b5a571a` (M6.5), `1a05681` (M6.6). **None covers M6.7, and this
closure adds none:** the decision of 2026-12-16 closes M6's engineering
scope and states that it does not waive the independent-review
requirement. M6.7's and this closeout's review is the implementer's,
AI-assisted; **no independent human review of any M6 revision has been
performed.** CONTRIBUTING.md's rule is unchanged; **governance compliance:
not met** -- an open item, to be closed by a reviewer other than the author
reviewing the M6 authority changes and recording it.

Repository settings, read 2026-12-16 through the API: no rulesets; `main`
is not protected (ISR2-07 stays open); private vulnerability reporting is
enabled.

## 18. Remaining residuals

Columns: the residual; its source and reference; its status; what it means
for security; its scope classification (*in M6, closed by denial* -- inside
M6's accepted scope and enforced as a refusal; *deferred* -- a capability M6
does not deliver; *accepted residual* -- recorded in an accepted record;
*open item* -- unresolved, owned elsewhere); whether it blocks M6's closure;
whether it constrains M3.5; and where its future is decided, where already
established.

| residual | source, reference | status | security implication | scope | blocks M6 | constrains M3.5 | future |
|---|---|---|---|---|---|---|---|
| verified A2 presence | ADR-0078 OD-3 | not built | every A2 class (host, `secret.use`, `fs.delete`, a grant's creation) denies | in M6, closed by denial | no | yes: no A2 step | a presence factor's ADR |
| positive production A2 approvals | ADR-0078 | unavailable | none granted; nothing to abuse | in M6, closed by denial | no | yes | after the factor |
| production host-local execution | ADR-0086, ADR-0052 OD-7 | denied by design; boundary wired | no host launch; 12 released refusals, zero broker contacts | in M6, closed by denial | no | yes: no host step | after A2 and confinement |
| Landlock enforcement | ADR-0086 OD-8 (b); ADR-0070 OD-D (Proposed) | deferred, not implemented | needed before any host enablement | deferred | no | no | a reviewed confinement decision |
| production standing-grant creation and use | ADR-0084 | refused in every build; positive paths in test builds only | no grant exists to widen | in M6, closed by denial | no | yes: no grant in the slice | after A2 |
| file and network approval consumption | ADR-0080 | not implemented: the sandboxed `process.exec` alone | such an effect under `REQUIRE_APPROVAL` is denied | deferred | no | **yes: the `fs.read` mismatch** | M3.5's D1, or a later record |
| positive broad-scope approval routes | ADR-0080 | refused | `exact_action` only | deferred | no | no | -- |
| production child-agent hierarchy | ADR-0085 §5 | test builds only | no production producer of a child run | deferred | no | no | M14 |
| general tool-call accounting | ADR-0085 | not in the ledger | tool calls bounded by routes, not by a budget | deferred | no | measurement only | M7 and later |
| provider-token and monetary budgets | ADR-0085 | not built | no model egress exists to meter | deferred | no | no | M7 |
| principal-wide and daily pools | ADR-0085 | not built | budgets are per run | deferred | no | no | -- |
| host process ledger integration | ADR-0086 | not built | no host launch to charge | deferred | no | no | with host execution |
| native Windows and macOS host backends | ADR-0052; SANDBOX.md | none; `serve` refuses off Linux | no native containment claimed | deferred | no | yes: Linux results only | -- |
| per-tunnel authority mediation | ADR-0085 | deferred | a tunnel is charged its allowance, not mediated per request | deferred | no | no | -- |
| shared kernel; domain fronting | accepted residuals (THREAT_MODEL) | not closed | a container is not a VM; a fronted request inside TLS is not visible to the proxy | accepted residual | no | no | -- |
| per-environment user namespace | F-05, ADR-0069 (Proposed) | partially completed: every environment shares uid 10001 | concurrent environments share a host uid; their separation is the container's namespaces and their own workspaces | open item | no | no | upstream runtimes |
| casefold filesystem evidence | M4a | not exercised by any available kernel | the casefold cases are untested where it matters | open item | no | no | the hosted plan |
| broker trust; the hash-to-exec interval | ADR-0045, ADR-0086 | accepted | the broker trusts the authority's decision; the executable's identity holds between hash and exec within ADR-0045's stated contract | accepted residual | no | no | -- |
| facts checked outside binding v1 | ADR-0079 | checked at the spend, not hashed | the working directory's identity, policy revision, tenure, stream limit and `BASE` environment are compared apart | accepted residual | no | no | binding v2, before positive host approval |
| per-run, not principal-wide, fatigue | ADR-0082 | accepted | many runs can each ask, within the store-wide pending bound | accepted residual | no | no | the agent loop |
| artifact capture | F-12 | refused until storage exists | `require_artifact_capture` refuses | deferred | no | no | M8 |
| protocol 13 (D6 of F-03) | F-03 | deferred | the broker's posture is not in the authority's record | deferred | no | no | -- |
| operator provisioning only in-process | `OperatorBootstrap` | no shipped command | profiles and workspaces are the operator's tooling's | deferred | no | **yes: M3.5's D6** | M3.5's D6, or M17 |
| repository governance | ISR2-07 | no rulesets; `main` unprotected | a push to `main` needs no review | open item | no | no | the owner |
| RUSTSEC-2026-0620 | [issue #37](https://github.com/Onwcan/DireWolf/issues/37); both deny files | reviewed exception; `age` 0.13.0 accepts a fixed `curve25519-dalek`; migration pending | reachability argued in the exception; its stated reason is stale (§13) | open item | no | no | issue #37 |
| independent human review | CONTRIBUTING.md | not performed for any M6 revision | the authority changes were reviewed only by their implementer, AI-assisted | open item | no (recorded, not waived) | no | a qualified reviewer |

No deferred capability is counted as implemented on the strength of M6's
closure, and no unresolved issue is reclassified here as an accepted residual: every
*accepted residual* row names the accepted record that accepts it.

## 19. What M6 delivers

The canonical approval binding (v1, thirteen members); the durable registry
with atomic use in the effect's own transaction; the trusted local approver
channel and client; revocation and fatigue enforcement; the orderly stop; the
standing-grant registry, its positive authority in test builds only; the
eight-dimension hierarchical ledger and production accounting of the
supported network, workload, capture and proxy bounds; the host execution
approval boundary, wired and shown to deny. Store schema 19, private broker
protocol 12, approver protocol 1, approval binding v1; DWKP unchanged by M6.

## 20. What M6 does not deliver

Verified A2 presence; positive A2 production approval; positive host approval
consumption and production host-local execution; Landlock enforcement; a
production local environment; production standing-grant creation and use;
positive ordinary broad-scope approval consumption, and file and network
approvals; a production child-agent hierarchy; general tool-call accounting;
provider token and monetary accounting; daily or principal-wide budget pools;
host process ledger integration; per-tunnel authority mediation; native
Windows and macOS host process backends. **Closing M6 closes its accepted
scoped engineering milestone, not these capabilities.**

## 21. Closure prerequisites

| prerequisite (as prepared 2026-12-13) | state |
|---|---|
| 1. M6.7 committed and pushed | met: `d7ed87a` |
| 2. its CI 33 of 33 and its CodeQL 4 of 4, read from the runs | met: CI #267, CodeQL #73 |
| 3. `make m6-gate-check` on its job logs: `HOSTED EVIDENCE COMPLETE` | met (§16) |
| 4. this record's follow-up: the hosted result reconciled, the review status restated | met by this change |
| 5. the owner's explicit, scoped decision to close M6 | met: the sole maintainer's decision of 2026-12-16 |
| independent human review | **not met**; not waived; open (§17) |
| this closeout change's own CI | **pending** its commit and push |
| current `main` (`6582a11`) green | **not met**: CI #269's macOS `make test` was never acquired by a runner; a re-run of that job, or the next push's CI, decides it |

## 22. M3.5's entry

M3.5 -- the vertical slice and risk-retirement milestone -- is next. It has
not started. Its preparation is [M3_5_PREPARATION_HANDOFF.md](M3_5_PREPARATION_HANDOFF.md) (the entry
state), [M3_5_DECISION_PACKAGE.md](M3_5_DECISION_PACKAGE.md) (the open decisions) and
[M3_5_IMPLEMENTATION_PLAN.md](M3_5_IMPLEMENTATION_PLAN.md) (the proposed phases, the pinned task, the
measurement method and the security plan).

What M6 makes available to it: the approval registry and the trusted client,
approvable **at A1 for a sandboxed `process.exec` under `exact_action`**; a
root budget per run; the host floor's denial.

**The entry decision M3.5 must make (open):** `fs.read` has no positive
approval route -- the registry approves the sandboxed `process.exec` alone
(ADR-0080), and its use is recorded against a workload's intent -- and
`fs.read` runs through the brokered filesystem path, not in a sandbox. The
decision package compares the options and recommends one; no stand-in
approval is built, and no filesystem approval route is built here. A second
entry gap: profiles, workspaces and their principals are installed only
through the in-process `OperatorBootstrap`, so the slice's provisioning is
also an open decision (D6).

The milestone order stays M6 → M3.5 → M7 → M8 → M9.

## Final status

```
M6 IMPLEMENTATION: COMPLETE (M6.0 TO M6.7)
M6.7 REVISION: d7ed87a4e21cb35a5b8926de0fdf396fb6ed0978
M6.7 LOCAL ENGINEERING: COMPLETE
PRODUCTION SOURCE CHANGED BY M6.7: NO
M6.7 HOSTED VERIFICATION: COMPLETE (CI #267 33/33, CODEQL #73 4/4)
M6 ACCEPTANCE GATE: HOSTED EVIDENCE COMPLETE (37/37)
CURRENT MAIN (6582a11): CI #269 FAILED (MACOS MAKE TEST NEVER ACQUIRED A RUNNER; 31/33); CODEQL #75 4/4; GATE ON ITS LOGS HOSTED EVIDENCE COMPLETE
M6 ARCHITECTURAL ACCEPTANCE: M6'S OWN RECORDS ACCEPTED; ADR-0051 AND ADR-0070 PROPOSED, OUTSIDE IT
M6 SECURITY REVIEW: COMPLETE (IMPLEMENTER, AI-ASSISTED); NO PRODUCTION DEFECT
INDEPENDENT HUMAN REVIEW: NOT PERFORMED
GOVERNANCE COMPLIANCE: NOT MET
M6 OWNER-SCOPED CLOSURE: CLOSED WITHIN THE ACCEPTED ENGINEERING SCOPE (2026-12-16)
M6 FORMAL CLOSEOUT: COMPLETE; THIS CHANGE'S CI PENDING
FULL M6 MILESTONE CLOSED: YES, WITHIN ITS ACCEPTED SCOPE
A2 PRESENCE FACTOR ENABLED: NO
PRODUCTION HOST EXECUTION ENABLED: NO
LANDLOCK IMPLEMENTED: NO
PRODUCTION STANDING GRANTS ENABLED: NO
PRODUCTION CHILD-AGENT AUTHORITY ENABLED: NO
CODE-SCANNING ALERTS DISMISSED: ZERO
M6 FULL PRODUCT CAPABILITY CLAIM: NOT MADE
NEXT MILESTONE: M3.5 VERTICAL SLICE
M3.5 PREPARATION: COMPLETE; ITS ENTRY DECISIONS OPEN (D1, D6)
M3.5 IMPLEMENTATION STARTED: NO
```
