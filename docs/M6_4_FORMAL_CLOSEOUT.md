# M6.4 -- formal closeout: standing grants

**Status (2026-12-06): closed by the sole maintainer's decision, with no
independent review performed.** M6.4 -- the standing grant's record, its
bounded predicate, its life and limits, the activation fence, the grantor's
revocation, an approver's listing and the use written with its launch's
intent -- is implemented and hosted-verified:

- `ef82273` built it;
- CI #245 at `07d3005`, whose only change after `ef82273` is `uv.lock`,
  passed every job, 33 of 33, on Linux, Windows and macOS;
- CodeQL's Push #59 passed 4 of 4.

[ADR-0084](adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md)
is accepted, OD-1 to OD-12 as written.

**No standing grant can be created or spent in any shipped build.** Creating
one is an A2 act (ADR-0078), and M6 has no presence factor. The positive
path -- creation, matching, use -- exists only in the authority's test
builds, through a presence fixture compiled into them alone, and every
positive case below is a test-build case. Standing grants are not available
to operators.

CONTRIBUTING.md requires an independent review of `ef82273`'s authority
change. **That review has not been performed** (§14). M6.5 is next and has
not started.

## 1. Verified baseline

| | |
|---|---|
| repository | `Onwcan/DireWolf`, branch `main` |
| baseline revision | `07d30050037f856cacc66b3edc223de4b662d9a8` (`build(deps): upgrade filelock to 4.3.3 for pip-audit advisories`), equal to `origin/main` |
| its parent | `ef82273bbff7bbeff75a491ecacc01f106ad695b` (`feat(authority): implement M6.4 standing-grant foundations`) |
| before M6.4 | `52270e57df363abf723de575db6742a23b859473` (M6.3's final closeout) |
| `ef82273..07d3005` | one file, `uv.lock`: 3 insertions, 3 deletions (`filelock` 4.2.4 to 4.3.3) |

Read on 2026-12-06 with read-only Git and the GitHub API. Nothing was
fetched, pulled or changed.

## 2. The M6.4 implementation revision

`ef82273` is M6.4: schema 17 (`standing_grant`, `standing_grant_use`),
`state/grants.rs` (the shipped half: the record's types and bounds, the
fence, the grantor's revocation, the listing, and the stubs that make a
shipped build consider no grant), `state/grant_match.rs` (the positive half,
`#[cfg(test)]`), the policy cover (`StandingGrantState::Covered`, its
constructor test-only), approver protocol 1's `grant.list`, `grant.revoke`
and refusal-only `grant.create`, the trusted client's `direwolf grant`, five
audit kinds, TX077 to TX080, and four `make` tasks:
`standing-grant-evidence`, `-crash-evidence`, `-separation` and
`-mutations`. The report is [M6_4_IMPLEMENTATION.md](M6_4_IMPLEMENTATION.md).

## 3. The separate `filelock` remediation

M6.4's local validation recorded `make security` failing on `pip-audit`'s 30
advisories against `filelock` 4.2.4, a Python development dependency, the
same at the entry baseline `52270e5` (M6_4_IMPLEMENTATION.md §31, §32).
That failure stands in the record as it happened. `07d3005` is a separate
change: `uv.lock` alone, `filelock` 4.3.3. CI #245's `dependencies` job
(146117262897) reports, for both Cargo workspaces, `advisories ok, bans ok,
licenses ok, sources ok`, and for Python `No known vulnerabilities found`.
The blocker M6.4's report named is resolved in the current baseline. That is
one dependency gate passing, not every security risk resolved (§15).

## 4. Hosted CI and CodeQL

| run | revision | result |
|---|---|---|
| CI #244 ([run 47659372565](https://github.com/Onwcan/DireWolf/actions/runs/47659372565)) | `ef82273` | **cancelled**: 29 jobs passed; `dependencies` failed on `filelock` 4.2.4's advisories; `sandbox hygiene evidence`, `evals` and the M5 gate were cancelled when `07d3005` was pushed. Not this closeout's evidence |
| CodeQL Push #58 ([run 47659372577](https://github.com/Onwcan/DireWolf/actions/runs/47659372577)) | `ef82273` | 4 of 4 analysis jobs |
| **CI #245** ([run 47660644807](https://github.com/Onwcan/DireWolf/actions/runs/47660644807)) | `07d3005` | **33 of 33 jobs passed**, attempt 1; none failed, cancelled or skipped |
| **CodeQL Push #59** ([run 47660644700](https://github.com/Onwcan/DireWolf/actions/runs/47660644700)) | `07d3005` | **4 of 4** analysis jobs (Rust, Python, JavaScript/TypeScript, GitHub Actions), attempt 1 |

`make test`, read from each job's log; an ignored or skipped test is not
counted as passing:

| platform | job | cargo | pytest |
|---|---|---|---|
| Linux | [146117262708](https://github.com/Onwcan/DireWolf/actions/runs/47660644807/job/146117262708) | 81 suites: 1 950 passed, 0 failed, 135 ignored | 2 340 passed, 20 skipped |
| macOS | [146117262734](https://github.com/Onwcan/DireWolf/actions/runs/47660644807/job/146117262734) | 81 suites: 1 154 passed, 0 failed, 8 ignored | 2 294 passed, 66 skipped |
| Windows | [146117262761](https://github.com/Onwcan/DireWolf/actions/runs/47660644807/job/146117262761) | 81 suites: 1 091 passed, 0 failed, 8 ignored | 2 278 passed, 82 skipped |

The Linux job's 135 ignored tests are the ones other jobs run with the
identities, the runtime or the child processes they need; macOS and Windows
build fewer tests (the authority's state and transport suites are Linux's).

The M5 gate (job 146125020609): `inventory verdict: COMPLETE: 14 bundles of
run 47660644807 attempt 1 at 07d30050037f, each from its job on a
GitHub-hosted runner, judged again`; `M5e acceptance verdict: READY`. Its
`pending-kernel` suite: 2 passed, 2 pending (`approval-binding-drift`,
`model-egress-privacy`) -- "not run, and not a pass", as the gate says.

**Code scanning.** A job that succeeds is not a scan without alerts. Read on
2026-12-06 (read-only), `main` has **70 open code-scanning alerts**, none
dismissed:

| rule | open |
|---|---:|
| `rust/cleartext-logging` | 51 |
| `rust/cleartext-storage-database` | 10 |
| `py/clear-text-logging-sensitive-data` | 8 |
| `py/clear-text-storage-sensitive-data` | 1 |

Six are new since M6.3's closeout: #72 to #77, opened 2026-12-06 by Push #58
at `ef82273`, three of each Rust rule, all in
`crates/dwkd-authority/src/state/grant_route_tests.rs` -- a test module
compiled only under `cfg(test)` -- where a test formats ids made with
`from_uuid` into raw SQL statements it runs against a test store. They are
not triaged one by one; this closeout changes no alert.

## 5. Standing-grant evidence

`make standing-grant-evidence` in `authority boundary`
([job 146117262791](https://github.com/Onwcan/DireWolf/actions/runs/47660644807/job/146117262791)):

> `standing grants: 36 cases in 37 tests, each once (component 19, end-to-end-fake-broker 13, isolated-positive 2, structural 2)`

The task requires each named case exactly once, at its level, from exactly
the suite's 37 tests (`GRANT_EVIDENCE_CASES`, `GRANT_EVIDENCE_TESTS` in
`scripts/dw.py`):

| level | cases | what it is |
|---|---:|---|
| component | 19 | a unit of the registry, the predicate, the evaluator or the schema, on its own |
| end-to-end with a fake broker | 13 | the authority's real route, registry, intent and use transaction, in a test build, with a fake broker; no workload runs |
| isolated positive | 2 | a positive step in isolation: the creation's provenance, the endpoint refusing creation and listing only an approver's own |
| structural | 2 | a property of the build: an unverified stored row is never honoured; every unattended `REQUIRE_APPROVAL` is `DENY` without a grant |

Component: `phase-one-grant-free`, `egress-ceiling-preserved`,
`credential-use-membership`, `daily-window`, `environment-bound`,
`host-and-methods-membership`, `ninety-day-cap`,
`path-set-identity-membership`, `predicate-canonical-domain`,
`exec-exact-vector-membership`, `exec-shape-bounded`,
`taint-and-origin-conditions`, `creatable-kinds`, `use-limits-checked`,
`cover-only-its-action-and-rule`, `provisional-phase-one`,
`revocation-section-and-life`, `database-sequence-day-and-one-authority`,
`database-refusals`. End-to-end with a fake broker: `exact-vectors-only`,
`taint-condition`, `principal-profile-isolation`, `expiry-boundary`,
`use-with-intent-until-total`, `ordinary-a1-approval-preserved`,
`revocation-use-race`, `policy-activation-fence`, `daily-and-total-limits`,
`concurrent-total`, `grantor-revocation`, `no-composite-authority`,
`unattended-denied-without-grant`. Isolated positive: `creation-provenance`,
`endpoint-create-refused-list-own`. Structural:
`unattended-denial-without-grant`, `stored-a2-label-not-evidence`.

**None of these is production evidence of a standing grant.** The positive
cases create and spend grants through the test-only presence fixture, which
is not a presence factor and no A2 ceremony; the fake-broker cases exercise
the authority's own route without running a workload. `path_set`,
`host_and_methods` and `credential_use` are evidenced as component
foundations, not as grant routes.

## 6. Identities and the DWKP refusal

Same job:

> `standing grant identities: 1 test, 13 cases contained, four identities`

Four OS identities -- the authority (the runner), a runtime
(`DW_PEER_AS`), the approver (`DW_APPROVER_AS`) and another uid
(`DW_OTHER_AS`) -- against the authority's production binary
(`target/debug/dwkd-authority`: a debug-profile build with no `cfg(test)`
code, so no presence fixture and no grant match):

| identity | cases |
|---|---|
| runtime | `cross-uid-runtime-cannot-grant-create`; `cross-uid-runtime-cannot-grant-list`; `cross-uid-runtime-cannot-grant-revoke`; `cross-uid-runtime-grant-descriptor-refused`; `cross-uid-runtime-no-grant-operation-on-dwkp` |
| another uid | `cross-uid-other-cannot-grant-create`; `cross-uid-other-cannot-grant-list`; `cross-uid-other-cannot-grant-revoke` |
| the approver | `cross-uid-approver-grant-create-refused-a1`; `cross-uid-approver-grant-claims-refused`; `cross-uid-approver-lists-no-grant`; `cross-uid-approver-unknown-grant-revocation-refused` |
| the trusted client | `cross-uid-client-grant-create-refused` |

> `standing grant DWKP: 1 test, 24 cases contained`

The runtime's DWKP socket refuses every grant operation and every grant
claim, as undecodable, before the state layer: `grant-create-operation`,
`grant-revoke-operation`, `grant-list-operation`,
`approver-grant-create-operation`, `approverp-grant-create-on-dwkp`,
`approverp-grant-list-on-dwkp`, and each of `standing_grant`, `grant_id`,
`grant_cover`, `assurance`, `verified_presence`, `presence`, `beneficiary`,
`remembered_approval` and `permission_mode` claimed in the envelope and in
the payload (18). Every case is contained and audited.

These are the production refusals: no identity creates a grant, an
approver lists none (none exists), an unknown revocation is refused, and a
runtime cannot name a grant at all.

## 7. Real-process crash evidence

Same job:

> `standing grant crash evidence: 20 cases, each a real process killed at its window by this supervisor and recovered by another`

Each case is a real authority process, built for tests, killed by `SIGKILL`
at its window; another process opens the files it left. Every audit chain
verifies after recovery. `left` is the grant's state on disk after the kill,
`after` once recovery has run; `intents` and `uses` are what is durable.

| case | point | durable | grants | intents | uses | left | after | schema |
|---|---|---|---:|---:|---:|---|---|---:|
| `create-before-insert` | M | no | 0 | 0 | 0 | none | none | 17 |
| `create-before-commit` | B | no | 0 | 0 | 0 | none | none | 17 |
| `create-after-commit` | C | yes | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `create-mid-audit-record` | D | yes | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `create-audit-synced-not-marked` | F | yes | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `use-after-intent-before-use` | N | no | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `use-before-commit` | B | no | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `use-after-commit` | C | yes | 1 | 1 | 1 | OPEN | OPEN | 17 |
| `use-mid-audit-record` | D | yes | 1 | 1 | 1 | OPEN | OPEN | 17 |
| `use-before-dispatch` | q | yes | 1 | 1 | 1 | OPEN | OPEN | 17 |
| `revoke-before-end` | O | no | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `revoke-before-commit` | B | no | 1 | 0 | 0 | OPEN | OPEN | 17 |
| `revoke-after-commit` | C | yes | 1 | 0 | 0 | REVOKED | REVOKED | 17 |
| `revoke-answer-lost` | G | yes | 1 | 0 | 0 | REVOKED | REVOKED | 17 |
| `fence-before-end` | P | no | 1 | 0 | 0 | OPEN | POLICY_INVALIDATED | 17 |
| `fence-before-commit` | B | no | 1 | 0 | 0 | OPEN | POLICY_INVALIDATED | 17 |
| `fence-after-commit` | C | yes | 1 | 0 | 0 | POLICY_INVALIDATED | POLICY_INVALIDATED | 17 |
| `migration-before-transaction` | y | no | 0 | 0 | 0 | none | none | 16 |
| `migration-before-commit` | H | no | 0 | 0 | 0 | none | none | 16 |
| `migration-after-commit` | I | yes | 0 | 0 | 0 | none | none | 17 |

What it shows: an intent and its use commit together or not at all (none
without the other, in either order); a use that committed stands, never
refunded or written twice; a revocation that committed holds after a lost
answer; a fence the kill interrupted runs again at the next start under the
other activation and ends the grant; a migration interrupted before its
commit leaves a schema-16 store with no grant table, and after it a
schema-17 store with empty grant tables -- the migration grants nothing.

These are process kills, not power loss: nothing here shows what a lost
write cache or a torn page would leave. The positive cases (a creation, a
use) are test-build cases through the presence fixture, like §5's.

## 8. Release artifact separation

`release build` ([job 146117262898](https://github.com/Onwcan/DireWolf/actions/runs/47660644807/job/146117262898)):

> `standing grant separation: 7 release artifacts, no test-only seam`

None of the twelve standing-grant test-only traces is in any of the seven
release artifacts: `direwolf`, `dwk-sandbox-probe`, `dwk-sandbox-relay`,
`dwkd-authority`, `dwkd-broker`, `libdwkd_authority.rlib` and `protogen`.
The scan counts only what it can see: it fails if an artifact is missing or
unreadable, and its positive control -- the same traces found in a test
build -- holds. M6.2.1's `approval registry separation: 7 release artifacts,
no test-only seam` (13 traces) passed in the same job.

## 9. Preserved approval, revocation and shutdown evidence

`authority boundary`, CI #245, unchanged by M6.4:

| suite | hosted line |
|---|---|
| approver operations | 22 registry cases, each once (component 15, end-to-end-fake-broker 7) |
| approver identities | 1 test, 11 cases contained, four identities |
| approver revocation identities | 1 test, 9 cases contained, four identities |
| approval hardening | 57 cases in 22 tests, each once (component 54, end-to-end-fake-broker 3) |
| approval registry | 34 cases, each once |
| approval registry crash | 56 cases, each a real process killed at its window and recovered by another -- at schema 17 |
| orderly stop | 36 cases in 14 + 6 tests, each once (component 21, in-process 6, real-process 9; stops complete 31, incomplete 3, killed 1, poisoned 1) |
| transport stress | `response-backpressure` contained |
| approver protocol, endpoint, trusted client | 12, 9 and 27 tests |

The orderly stop's three incomplete stops, the one killed and the one
poisoned are evidence that a stop is never reported complete when it was
not; each is a passing case.

`sandbox workload` ([job 146117263000](https://github.com/Onwcan/DireWolf/actions/runs/47660644807/job/146117263000)):

- `approver production: 7 cases, real OCI, the released serve, broker and
  trusted client, two identities` -- the A1 lifecycle: listed, decided,
  spent once in a real container, not reused, not stretched to a changed
  action, the audit chain intact;
- `approval hardening production: 11 cases (3 real OCI, 8 real production,
  nothing run), the released serve, broker and trusted client, three
  identities`. Three of the eleven run a container; eight are refusals and
  records with nothing run.

No case in either is a standing grant.

## 10. Historical mutation evidence

Recorded in [M6_4_IMPLEMENTATION.md](M6_4_IMPLEMENTATION.md) §30, on the
trees named there; none of them was re-run for this closeout except where
stated.

| campaign | result | tree |
|---|---|---|
| M6.4 standing grants | 65 of 65 meaningful mutants killed; 5 equivalent mutants documented (E1-E5) and not run | M6.4's final tree, 2026-12-06 13:22Z-13:42Z |
| F-18 approver identity | 13 of 13 | the M6.4 tree before §29's findings 10 and 11 |
| M6.1 binding | 43 of 43 | the same |
| M6.2 approval registry | 54 of 54 | the same |
| M6.3 approver operations | 37 of 37 | the same |
| M6.3.1 approval hardening | 29 of 29 | the same |
| M6.3.2 orderly stop | 28 of 28 | the same |

The six earlier campaigns are 204 kills, each mutant counted once. They ran
before findings 10 and 11, which changed a visibility (`#[cfg(test)]`) and a
declaration order and no behaviour; their anchors still match the final
tree.

The M6.4 campaign was run again for this closeout, whose changes include
the test file that holds two of its detectors: 2026-12-06 20:01Z-20:38Z, in
an isolated copy of `07d3005` with this closeout, `make
standing-grant-mutations`, baseline passed, **65 of 65 killed** (the
authority's tests 55, the record tests 4, the protocol's suite 4, the
trusted client's 2), every mutated file restored and checked (65 of 65), no
production file left changed. The other six campaigns were not re-run: none
of the files they mutate changes, and the tests they judge by change only in
comments.

## 11. Workload mutation maintenance

M6.4's report (§32) recorded five `WORKLOAD_MUTATIONS` anchors in
`scripts/dw.py` that matched nothing already at `52270e5`, so
`make sandbox-workload-mutations` refused to start. They were not surviving
mutants and not kills; the campaign simply could not run. Each was traced to
the change that moved its text, and re-anchored onto the same property in
the current source. No production file changed.

| mutant | stale since | the property now | the new anchor |
|---|---|---|---|
| the capability gate is not consulted | M6.2 (`b8414fd`): policy's requirement may be met by an approval, `(policy_satisfied() \|\| approved())` | a launch runs only with its capability | `workload_permits` without `capability_satisfied()`, policy and approval kept |
| policy is not consulted | the same | a launch runs only if policy allows it or an approval answers it | `workload_permits` without `(policy_satisfied() \|\| approved())`: no policy and no approval |
| the broker ignores the hygiene launch | M5e.5 (`7df0840`): a `match` maps each launch to its profile | a `HYGIENE` launch is run through the hygiene profile | `WorkloadLaunch::Hygiene => LAUNCH_DIRECT` |
| the launcher sets none of the obligation's variables | M5e.5 (`7df0840`): the launcher sets the variables its profile names (`Variables::set`) | the launcher sets the hygiene variables | `variables.set().into_iter().take(0)` |
| a tool without real-tool evidence keeps the obligation | M5 (`523dc9a`): `npm` left the list when ADR-0054 gave it a profile | `npx`, `pnpm`, `yarn`, `bun` and `cargo` are not kept | `UNEVIDENCED` emptied, from its current list |

`tests/architecture/test_mutation_anchors.py` now reads every campaign's
table (27 tables, 660 anchors) and fails when an anchor is not in its file
exactly once, so a moved anchor fails `make test` rather than a later
campaign. It also holds the five mutants to their violations.

**The campaign, 2026-12-06, local (WSL2, Linux, Docker Desktop's engine
29.9.3), in an isolated copy of `07d3005` with the repaired table:**

- Clean baseline, 15:40Z-15:51Z: the build, the broker's suite (284
  passed), the authority's guard suites and `make sandbox-workload-evidence`
  against real OCI environments, all exit 0.
- Every one of the 53 anchors matched exactly once (660 across all tables).
- **53 of 53 killed**, 15:51Z-19:59Z (14 885 s): 42 by a unit suite and 11
  by the real-OCI evidence. Every mutant compiled; none was killed by a
  compile error, a missing anchor or a NOT EXERCISED case; no mutant
  survived; no equivalent mutant was found.
- Each kill was attributed from the log to the tests that failed under it,
  and each failing test checks the property its mutant weakens (the table
  below). The five re-anchored mutants were killed by
  `od9_a_host_resolved_grant_covers_no_image_executable` (a launch it
  expects refused `NO_CAPABILITY` reached the broker); 82 approval, grant
  and hardening route tests that expect a `REQUIRE_APPROVAL` launch to wait
  for its approval; `a_hygiene_launch_runs_the_trusted_probe_as_the_launcher_and_adds_no_option`
  (the plan said `direct`); the real-OCI
  `the_trusted_launcher_keeps_workspace_exec_hygiene_with_the_real_tools`
  (the workload saw only `HOME`, `HOSTNAME` and `PATH`); and
  `a_tool_without_real_tool_evidence_is_not_kept`.
- Two kills need a note. "a busy environment takes a second launch": the
  launch then reached the store, whose `UNIQUE` constraint on
  `workload.environment_id` refused it, and three named concurrency tests
  failed on that error instead of a busy answer -- a kill by defence in
  depth. "a workload is decided as a host action": 152 named tests failed;
  two F-02 interleave tests (`f02_a_lease_release_waits_for_a_decided_workload_start`,
  `f02_a_revocation_waits_for_a_decided_start_and_withholds_what_it_produced`)
  then blocked, because the launch never reached `WorkloadAfterIntent`,
  and their channel's sender lives in the hook that never ran
  (`state/interleave.rs`; libtest has no per-test timeout). A watchdog
  ended that test binary after 913 s. The kill rests on the 152 failures,
  not on the timeout; the hang is a property of those two tests' harness,
  not of the authority.
- Restoration: every mutated file was restored byte for byte and checked
  by its SHA-256 (53 restorations over 13 files); afterwards the copy
  differed from the baseline in `scripts/dw.py` alone, the repaired table;
  no container was left behind.
- No production security defect was found.

| # | mutant | file | killed by | failing tests (first) |
|---|---|---|---|---|
| 1 | a daemon may have the workload's uid | `dwkd-broker/src/posture.rs` | unit suite | `what_the_start_refuses_is_said_as_refused_never_as_reduced`, `no_daemon_may_have_an_environment_identity` (+1) |
| 2 | a daemon may have the relay's uid | `dwkd-broker/src/posture.rs` | unit suite | `no_daemon_may_have_an_environment_identity`, `the_broker_serves_only_a_deployment_it_can_vouch_for_or_one_acknowledged` |
| 3 | Yama's ptrace_scope 0 counts as a closed startup window | `dwkd-broker/src/posture.rs` | unit suite | `an_acknowledgement_is_reduced_even_where_the_host_is_safe_now`, `what_the_start_refuses_is_said_as_refused_never_as_reduced` (+4) |
| 4 | a binary its own uid owns counts as execute-only | `dwkd-broker/src/posture.rs` | unit suite | `an_image_its_uid_cannot_read_starts_its_worker_closed_to_that_uid`, `the_startup_window_is_closed_by_yama_or_an_execute_only_binary_and_nothing_else` |
| 5 | the broker serves with its startup window open | `dwkd-broker/src/main.rs` | unit suite | `the_broker_serves_only_a_deployment_it_can_vouch_for_or_one_acknowledged` |
| 6 | a record without its pids limit passes the resource judgement | `dwkd-broker/src/sandbox/inspect.rs` | unit suite | `every_hard_rule_is_refused_in_proxy_only_and_host_uts_in_both_topologies`, `every_resource_limit_is_required_in_proxy_only_missing_or_mismatched` (+4) |
| 7 | a workload runs as root | `dwkd-broker/src/sandbox/workload_plan.rs` | unit suite | `a_workload_runs_as_the_environment_user_in_the_workspace_with_exactly_its_arguments`, `reap_is_the_trusted_probe_as_the_environment_user_and_nothing_else` (+2) |
| 8 | a workload runs outside the workspace | `dwkd-broker/src/sandbox/workload_plan.rs` | unit suite | `a_workload_runs_as_the_environment_user_in_the_workspace_with_exactly_its_arguments`, `an_argument_that_spells_a_flag_or_a_value_stays_the_programs` (+1) |
| 9 | the executable's bytes are not proved | `dwkd-broker/src/sandbox/oci.rs` | real-OCI evidence | `only_the_pinned_bytes_run` |
| 10 | a drifted environment is worked in | `dwkd-broker/src/sandbox/oci.rs` | real-OCI evidence | `a_workload_runs_only_in_the_clean_recorded_environment` |
| 11 | the output bound is not the workload's | `dwkd-broker/src/sandbox/oci.rs` | real-OCI evidence | `output_and_the_wall_clock_are_bounded_and_a_timed_out_workload_is_ended` |
| 12 | the wall clock is not the workload's | `dwkd-broker/src/sandbox/oci.rs` | real-OCI evidence | `output_and_the_wall_clock_are_bounded_and_a_timed_out_workload_is_ended` |
| 13 | an exit the runtime client also uses is believed | `dwkd-broker/src/sandbox/oci.rs` | unit suite | `a_workload_exit_the_client_also_uses_is_not_believed` |
| 14 | reap signals nothing | `dwk-sandbox-probe/src/linux.rs` | real-OCI evidence | `a_process_tree_is_ended_whatever_it_did_to_leave`, `a_running_workload_holds_no_connection_and_its_environment_takes_no_second` (+2) |
| 15 | the environment's init reaps no orphan | `dwk-sandbox-probe/src/linux.rs` | real-OCI evidence | `a_process_tree_is_ended_whatever_it_did_to_leave`, `an_agent_shaped_workload_is_contained_and_ended` (+1) |
| 16 | a survivor reap names is a clean residue | `dwkd-broker/src/sandbox/oci.rs` | unit suite | `a_residue_is_clean_only_when_reap_exited_zero_and_names_no_survivor` |
| 17 | a workload runs below container isolation | `dwkd-authority/src/state/workload.rs` | unit suite | `a_workload_runs_only_at_container_isolation_or_above`, `only_a_ready_environment_at_container_isolation_runs_a_workload` |
| 18 | a workload runs in an environment that is not READY | `dwkd-authority/src/state/workload.rs` | unit suite | `only_a_ready_environment_at_container_isolation_runs_a_workload`, `a_preparation_past_its_deadline_is_unknown_refused_and_never_on_the_host` |
| 19 | the capability gate is not consulted **(re-anchored)** | `dwkd-authority/src/state/workload.rs` | unit suite | `od9_a_concrete_grant_means_the_manifests_executable_in_the_runs_image`, `od9_a_host_resolved_grant_covers_no_image_executable` (+1) |
| 20 | policy is not consulted **(re-anchored)** | `dwkd-authority/src/state/workload.rs` | unit suite | `m6_2_1_a_lease_taken_over_after_it_expired_leaves_the_approval_unspent`, `m6_2_1_a_matching_hash_alone_is_never_authority_and_the_schema_is_fixed` (+80) |
| 21 | a workload is decided as a host action | `dwkd-authority/src/state/workload.rs` | unit suite | `a_crash_in_every_window_of_the_public_route_is_never_run_again`, `a_preparation_past_its_deadline_is_unknown_refused_and_never_on_the_host` (+150) |
| 22 | an obligation the authority cannot keep is accepted | `dwkd-authority/src/state/workload.rs` | real-OCI evidence | `every_gate_refuses_before_anything_runs` |
| 23 | the output obligation does not bound the streams | `dwkd-authority/src/state/workload.rs` | unit suite | `nothing_the_call_says_moves_the_launch_and_its_bounds_only_narrow`, `the_shipped_packs_sandbox_rules_run_with_hygiene_kept_or_deny_honestly` |
| 24 | the run's workload count is not charged | `dwkd-authority/src/state/workload.rs` | real-OCI evidence | `the_budget_is_charged_at_the_intent_and_never_refunded` |
| 25 | the run's wall-clock seconds are not charged | `dwkd-authority/src/state/workload.rs` | real-OCI evidence | `the_budget_is_charged_at_the_intent_and_never_refunded` |
| 26 | a repeated key runs the workload again | `dwkd-authority/src/state/workload.rs` | real-OCI evidence | `a_workload_is_decided_recorded_run_in_its_environment_and_never_run_twice` |
| 27 | an uncertain ending keeps its environment | `dwkd-authority/src/state/workload.rs` | unit suite | `only_a_clean_completion_or_an_unrelated_refusal_keeps_the_environment`, `an_uncertain_collection_is_unknown_and_costs_the_environment` (+3) |
| 28 | an unobservable residue keeps its environment | `dwkd-authority/src/state/workload.rs` | unit suite | `only_a_clean_completion_or_an_unrelated_refusal_keeps_the_environment` |
| 29 | an environment the broker found drifted is kept | `dwkd-authority/src/state/workload.rs` | unit suite | `only_a_clean_completion_or_an_unrelated_refusal_keeps_the_environment`, `a_run_that_never_began_or_a_refused_start_fails_and_runs_nothing` (+1) |
| 30 | an interrupted workload keeps its environment | `dwkd-authority/src/state/workload.rs` | unit suite | `a_crash_in_every_window_of_the_public_route_is_never_run_again`, `f17_a_restart_settles_an_interrupted_workload_uncertainly` (+2) |
| 31 | an interrupted workload is not ended UNKNOWN | `dwkd-authority/src/state/workload.rs` | unit suite | `a_crash_in_every_window_of_the_public_route_is_never_run_again`, `m6_2_a_crash_in_every_window_of_a_spend_leaves_both_or_neither_and_spends_once` (+4) |
| 32 | a sandboxed launch is decided by the host floor | `dwkd-authority/src/state/workload_route.rs` | unit suite | `a_preview_decides_where_it_would_run_and_runs_or_prepares_nothing` |
| 33 | a denied launch prepares an environment | `dwkd-authority/src/state/workload.rs` | unit suite | `the_authority_prepares_the_environment_a_permitted_launch_needs_and_nothing_falls_back` |
| 34 | a run prepares environments without bound | `dwkd-authority/src/state/workload.rs` | unit suite | `an_environment_that_cannot_be_prepared_refuses_and_its_attempts_are_bounded` |
| 35 | a run bound to another image runs in this one | `dwkd-authority/src/state/workload.rs` | unit suite | `od9_a_run_bound_to_another_image_or_manifest_runs_nothing` |
| 36 | an environment that can never run again is never reclaimed | `dwkd-authority/src/state/workload_route.rs` | unit suite | `a_preparation_past_its_deadline_is_unknown_refused_and_never_on_the_host`, `an_ended_runs_environment_is_reclaimed_and_live_environments_are_bounded` (+3) |
| 37 | live environments are unbounded across runs | `dwkd-authority/src/state/workload_route.rs` | unit suite | `an_ended_runs_environment_is_reclaimed_and_live_environments_are_bounded` |
| 38 | a busy environment takes a second launch | `dwkd-authority/src/state/workload.rs` | unit suite | `m6_2_concurrent_contenders_never_spend_more_than_k_uses`, `m6_4_concurrent_launches_never_spend_past_a_grants_total` (+1) |
| 39 | a key another tool bound is not refused for a launch | `dwkd-authority/src/state/workload_route.rs` | unit suite | `a_crash_in_every_window_of_the_public_route_is_never_run_again`, `one_key_names_one_invocation_across_every_tool_and_a_launch_is_never_run_twice` (+6) |
| 40 | a launch's key is not refused for another tool | `dwkd-authority/src/state/tool.rs` | unit suite | `one_key_names_one_invocation_across_every_tool_and_a_launch_is_never_run_twice` |
| 41 | a running sandboxed launch holds the authority's worker | `dwkd-authority/src/state/workload_route.rs` | unit suite | `a_sandboxed_exec_is_started_parked_collected_and_says_where_and_how_it_ran`, `f02_a_lease_release_waits_for_a_decided_workload_start` (+28) |
| 42 | a second workload shares an environment | `dwkd-broker/src/sandbox/supervisor.rs` | unit suite | `one_unended_workload_per_environment_and_one_start_per_invocation` |
| 43 | the supervisor's table is unbounded | `dwkd-broker/src/sandbox/supervisor.rs` | unit suite | `a_full_table_evicts_its_oldest_ended_workload_and_otherwise_refuses`, `a_table_of_uncollected_endings_refuses_a_start_until_one_is_collected` (+1) |
| 44 | another generation's collection is believed | `dwkd-broker/src/sandbox/supervisor.rs` | unit suite | `another_generation_or_an_unknown_workload_is_indeterminate` |
| 45 | the broker ignores the hygiene launch **(re-anchored)** | `dwkd-broker/src/sandbox/workload_plan.rs` | unit suite | `a_hygiene_launch_runs_the_trusted_probe_as_the_launcher_and_adds_no_option` |
| 46 | the launcher sets none of the obligation's variables **(re-anchored)** | `dwk-sandbox-probe/src/launch.rs` | real-OCI evidence | `the_trusted_launcher_keeps_workspace_exec_hygiene_with_the_real_tools` |
| 47 | an invocation that undoes the obligation keeps it | `dwkd-authority/src/state/workload.rs` | unit suite | `the_shipped_packs_sandbox_rules_run_with_hygiene_kept_or_deny_honestly`, `workspace_exec_hygiene_is_kept_by_the_trusted_launcher_or_denied` |
| 48 | git's configuration overrides are not refused | `dwkd-authority/src/resource/exec/hygiene.rs` | unit suite | `git_is_kept_unless_its_command_line_configures_it`, `workspace_exec_hygiene_is_kept_by_the_trusted_launcher_or_denied` |
| 49 | pytest's cache is not turned off | `dwkd-authority/src/resource/exec/hygiene.rs` | unit suite | `pytest_gets_its_cache_disabled_unless_the_invocation_loads_it`, `workspace_exec_hygiene_is_kept_by_the_trusted_launcher_or_denied` |
| 50 | a tool without real-tool evidence keeps the obligation **(re-anchored)** | `dwkd-authority/src/resource/exec/hygiene.rs` | unit suite | `a_tool_without_real_tool_evidence_is_not_kept`, `a_wrapper_or_runner_of_an_unevidenced_tool_is_not_kept` (+3) |
| 51 | a wrapper or runner of an unevidenced tool keeps the obligation | `dwkd-authority/src/resource/exec/hygiene.rs` | unit suite | `a_runner_naming_npm_or_pip_is_refused`, `a_wrapper_or_runner_of_an_unevidenced_tool_is_not_kept` (+1) |
| 52 | an unknown member of the operator's file is accepted | `dwkd-authority/src/sandbox/operator.rs` | unit suite | `anything_unknown_mistyped_or_missing_refuses_the_whole_file`, `every_workspace_is_stated_bounded_or_the_evidence_harnesses_never_both` |
| 53 | the operator's file may write its version in another base | `dwkd-authority/src/sandbox/operator.rs` | unit suite | `anything_unknown_mistyped_or_missing_refuses_the_whole_file` |

## 12. ADR-0084 accepted

Accepted 2026-12-06 on the owner's authorization, OD-1 to OD-12 as written,
after CI #245's evidence (§4-§8) and a reading of the committed code against
ADR-0084 §1-§17. No decision was altered in accepting it.

| | accepted contract | checked against |
|---|---|---|
| OD-1 | a separate `standing_grant` record, and `standing_grant_use`, bound to the beneficiary principal, agent profile and revision, workspace, rule and policy activation; an authenticated grantor never the beneficiary (a `CHECK`); no `AgentId`; no approval, request, use or `ALLOW` ever turned into a grant | schema 17; TX077; `principal-profile-isolation` |
| OD-2 | `direwolf.standing_grant.predicate.v1`, RFC 8785, SHA-256, at most 16 384 bytes; `executable_and_argv` the one kind the creation foundation takes; `path_set`, `host_and_methods`, `credential_use` component foundations only; `path_subtree` refused; `exact_action` never a grant; no production creation | `predicate-canonical-domain`, `creatable-kinds`, the three membership cases |
| OD-3 | no policy field and no runtime value supplies an argv allowlist; at most 8 exact vectors of at most 16 `ArgvToken`s; whole-vector equality, order and count kept; no wildcard, shell or token-set composition; the ordinary approval binding unchanged; broad-scope approval consumption still unavailable | `exec-exact-vector-membership` (11 near misses), `exact-vectors-only` (6), `exec-shape-bounded` |
| OD-4 | 7 776 000 000 ms, mandatory; the registry's clock and its committed high-water mark; the UTC day from it; total 1..=10 000, daily 1..=1 000, daily ≤ total, zero refused; at most 10 000 uses in a grant's life with no total (`seq`); no refund; checked arithmetic; no extension or resurrection | `ninety-day-cap`, `use-limits-checked`, `daily-window`, `daily-and-total-limits`, `expiry-boundary` |
| OD-5 | `max_taint` `NONE` by default, `LOCAL_UNVERIFIED` only when chosen, `EXTERNAL_UNTRUSTED` unrepresentable; the run's stored taint; `interactive_only` on the stored origin, which no production path makes interactive; unknown or missing conditions fail closed | `taint-and-origin-conditions`, `taint-condition` |
| OD-6 | Option A: a grant binds its activation and revision; any change of revision, mode, flag or ceiling activates a new id and ends every open grant of another activation `POLICY_INVALIDATED` in that transaction; each use checks its activation itself; A to B to A never resurrects; a restart with the same policy keeps its activation. Options B and C rejected | `policy-activation-fence` (A-B-A), the fence's crash cases |
| OD-7 | phase one grant-free; a cover names its action and primary rule; its constructor test-only; a grant answers only the applicable `REQUIRE_APPROVAL` and overrides no other denial; no shipped build can construct grant presence; the unattended denial intact | `phase-one-grant-free`, `cover-only-its-action-and-rule`, `egress-ceiling-preserved`, `unattended-denied-without-grant`; TX078 |
| OD-8 | the grantor alone, authenticated and still configured, the predicate digest echoed, inside ADR-0064's ending section; `OPEN`, `EXHAUSTED`, `EXPIRED`, `REVOKED`, `POLICY_INVALIDATED`, each end once; no administrative revoker; no refund | `grantor-revocation`, `revocation-use-race`, `revocation-section-and-life`; the revocation crash cases |
| OD-9 | schema 17; immutable security fields; a use committed with its intent; one authority per invocation (an approval use and a grant use never on one intent); ordinary approvals unchanged; the migration grants nothing | `database-refusals`, `database-sequence-day-and-one-authority`, `ordinary-a1-approval-preserved`, `use-with-intent-until-total`; the migration crash cases |
| OD-10 | approver protocol 1; `grant.list` (the approver's own, at most 16, and their total); `grant.revoke` with its confirmation; `grant.create` with no payload, always `ASSURANCE_UNAVAILABLE`; the endpoint's existing bounds; no DWKP or private-protocol change | `endpoint-create-refused-list-own`; the 13 identity cases; the 24 DWKP refusals |
| OD-11 | `grant.created`, `grant.used`, `grant.revoked`, `grant.expired`, `grant.policy_invalidated`, with ADR-0084 §16's fields; no secret, argument, predicate text, raw frame or untrusted prose; a match is not a use; a refused creation is not `grant.created` | the audit assertions of the route tests; every crash case's chain verified |
| OD-12 | production unavailability and its evidence: three-platform tests, the grant evidence, the DWKP refusals, the identities, the crash recovery, the separation scan, the approval and OCI regressions -- all passed (§4-§9); the A2 floor kept; no positive production creation or use | this closeout |

The acceptance review found no discrepancy. It records two readings rather
than changing them: a grant the fence finds already past its life ends
`EXPIRED`, not `POLICY_INVALIDATED` (ADR-0084 §9's end for a grant observed
past its life; terminal either way); and revoking a grant that is not `OPEN`
answers `NOT_REVOCABLE`, one of §13's reused codes.

## 13. ADR inventory and digests

| | before | after |
|---|---:|---:|
| records (0000-0084) | 85 | 85 |
| Accepted | 68 | **69** |
| Proposed | 13 | **12** (0051, 0060-0061, 0065-0066, 0068-0074) |
| Superseded | 4 | 4 (0001, 0002, 0007, 0057) |
| `accepted.sha256` entries | 72 | **73** |

`dwcheck adr --record` added one line, ADR-0084's. The 72 earlier entries are
byte for byte as they were; no accepted ADR's body changed; no digest was
regenerated to hide a change. `dwcheck adr` and the history check
(`make adr-history`) pass. The index records what ADR-0084 changed in
others, none of whose bodies changed:

- ADR-0039: store schema 17, the standing grants;
- ADR-0067 §7: the approver vocabulary gains `grant.list`, `grant.revoke`
  and a refusal-only `grant.create`;
- ADR-0038: `StandingGrantState`'s second variant, read in phase two only;
- ADR-0079 OD-4: `executable_and_argv`'s argument source for a grant is the
  grant's own exact vectors, with no policy field; the binding's member is
  unchanged;
- ADR-0080: its clock and its use-with-intent discipline, shared by the
  grants' own tables.

ADR-0078 is unchanged: a standing grant's creation is A2, and M6 has no
presence factor. No other Proposed ADR was accepted. No record 0085 exists.

Comments written with M6.4 in its sources, `scripts/dw.py`, the `Makefile`,
CI and `architecture.toml` still call ADR-0084 Proposed. This closeout
changes no production source, CI file or rules file, and its one change to
`scripts/dw.py` is §11's maintenance alone, so those comments are corrected
with the next change to each file, not here.

## 14. Review status and the sole maintainer's decision

CONTRIBUTING.md's rule is unchanged: a change to `crates/dwkd-authority/`,
`crates/dwkd-broker/` or `crates/dwk-proto/` requires a reviewer other than
its author. SECURITY.md says the same.

The facts:

- `ef82273` changed the authority and the protocol crate and was pushed to
  `main` with no pull request and no review by another person recorded.
- Its review is M6_4_IMPLEMENTATION.md §29: the implementer's own,
  AI-assisted, with twelve findings found and corrected before the commit
  (among them: a grant with no total passing 10 000 uses; M6.2.1's crash
  recovery pinned to schema 16; SQL built with `format!`; F-18's record test
  passing with two variants; four schema-17 guards no test isolated;
  `policy::provisional` exported from the evaluator) and a list of attacks
  reviewed with no defect found. **That is not an independent human review.**
- The repository has one maintainer. No independent reviewer is available.

**The decision (2026-12-06).** The sole maintainer directs that M6.4 closes
now and that milestone engineering continues, rather than waiting for a
reviewer who is not available. It covers:

- the authority implementation at
  `ef82273bbff7bbeff75a491ecacc01f106ad695b`, as M6_4_IMPLEMENTATION.md
  describes it;
- the decision to close M6.4.

It is not:

- a review. **The independent human review of `ef82273` has not been
  performed**, and none is recorded;
- an independent review by the maintainer or by the implementer, and the
  AI-assisted review is not counted as one;
- an extension of M6.3's deferral, which named `c04121c` alone;
- an exemption for any later change. M6.5 and every later change to the
  authority, the broker, the protocol or a dependency of authority code
  still need a reviewer other than the author;
- a change to CONTRIBUTING.md, SECURITY.md, CI's security gates or any
  repository setting. None is changed.

**Compliance: not met.** For `ef82273` the rule's requirement stands and is
unmet; the closure is a recorded variance for that revision. What would meet
it: a reviewer other than the author reviews `ef82273`'s authority change,
with this closeout, the report and ADR-0084, and the review is recorded --
when a qualified reviewer is available, and before any claim of stronger
assurance or of production readiness.

## 15. Limitations kept

- **No A2.** No presence factor exists; no production grant is created or
  spent; every positive grant case is a test-build case.
- `path_set`, `host_and_methods` and `credential_use` are component
  foundations; `path_subtree` has none and is refused.
- No producer makes a run's origin interactive, so `interactive_only`
  applies to no run that exists.
- No agent loop: parent and child agents do not exist, and their isolation
  is not evidenced through one. A grant binds a principal and a profile
  revision.
- A1 authenticates a principal, not a human's presence.
- No ordinary broad-scope approval is consumed; host execution is disabled.
- No exactly-once external execution: a workload whose ending is uncertain
  is `UNKNOWN` and its environment destroyed, not retried.
- Root, and anyone who can write the store directly, is outside the threat
  model; the triggers and the missing verifier make such a row unusable in a
  shipped build, not impossible to write.
- A wall clock moved back and forward again entirely between two committed
  observations is not detected; no bound grows from it.
- ADR-0083's shutdown limitations stand: the stop's 30 seconds bound its own
  steps, not when the process exits.
- PR #34's original timeout has no established root cause.
- RUSTSEC-2026-0620 is a reviewed exception, not fixed upstream: the
  affected `curve25519-dalek` 4.1.3 is still in the graph through `age`.
  Both deny files keep it with its justification and removal criteria, and
  `unused-ignored-advisory = "deny"`. Its removal is tracked in
  [issue #37](https://github.com/Onwcan/DireWolf/issues/37), open. The
  `filelock` remediation (§3) is unrelated to it.
- 70 open code-scanning alerts, six of them new (§4), none triaged one by
  one by this closeout.
- The independent review of `ef82273` (§14).
- F-05, F-12 and the other residuals of the pre-M6 ledger, and M5e.2's
  partial completion, unchanged.

## 16. M6.4's closure

| condition | state |
|---|---|
| M6.4 implemented | done: `ef82273` |
| a hosted run with every job passed, at M6.4's production code | **done**: CI #245, 33 of 33, at `07d3005` |
| the named hosted evidence (§5-§9) | done |
| ADR-0084 decided, its digest recorded | **done**: accepted, OD-1 to OD-12; 73 digests |
| the dependency gate | passing since `07d3005` (§3) |
| the workload campaign's stale anchors | **repaired**: five anchors re-anchored; the campaign ran, 53 of 53 killed (§11) |
| an independent review of `ef82273`, recorded | **not performed**; the sole maintainer's decision (§14) |
| this closeout's own CI | pending its commit and push |

**M6.4 is closed by the sole maintainer's decision.** Its engineering is
complete and its hosted technical evidence verified; its governance
compliance is not met (§14). The closure makes no standing grant usable.

## 17. M6.5's entry: hierarchical budgets

**M6.5 -- the hierarchical budget ledger -- is the next engineering task.**
It starts after this closeout is committed and its CI passes. Nothing of it
is started here: no ADR for it, no table, no code.

The M6 plan's scope ([M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md),
"M6.5 -- hierarchical budgets"):

- **A subtractive ledger.** A child's reservation is taken from its parent's
  remaining budget and only from it; a child never holds more than its
  parent reserved for it, and fan-out mints nothing: the sum of a parent's
  children's reservations never exceeds what the parent had.
- **Durable spends and settlement.** A spend is recorded durably against a
  reservation; settlement returns the unspent part to the parent and never
  more than was reserved. Nothing grows on release.
- **Checked arithmetic.** Overflow and underflow refuse; no saturating or
  wrapping arithmetic in a balance.
- **Concurrency.** Concurrent reservations against one parent never
  overdraw it (the store's transaction, as the approval registry's).
- **Crash recovery.** A kill mid-reservation and mid-settlement leaves the
  ledger either before or after the step, never half -- the real-process
  crash discipline of M6.2.1 and M6.4.
- **Existing bounds as consumers.** `NetBudget` (`state/net_http`), the
  process stream limits and `PROXY_ONLY`'s byte budgets stay what they are;
  the ledger is what they will draw from, not a replacement for them.
- **Its own ADR.** Budget units and accounting decisions belong to a new
  Proposed ADR, expected to be the next record, 0085, written with M6.5
  and accepted only on its own hosted evidence.

Not M6.5: production token-consumption or provider-cost producers, which do
not exist before M7; a standing grant's use counters, which are a grant's
limits and not a budget; any change to M6.4's grants.

## Final status

```
BASELINE REVISION: 07d30050037f856cacc66b3edc223de4b662d9a8
BASELINE BRANCH: main
M6.4 IMPLEMENTATION REVISION: ef82273bbff7bbeff75a491ecacc01f106ad695b

CI #245: PASS (33/33)
CODEQL PUSH #59: PASS (4/4 ANALYSIS JOBS)
OPEN CODE-SCANNING ALERTS: 70 (6 NEW, TEST-ONLY MODULE; NONE DISMISSED)
LINUX MAKE TEST: PASS
WINDOWS MAKE TEST: PASS
MACOS MAKE TEST: PASS

FILELOCK REMEDIATION: VERIFIED (07d3005)
DEPENDENCY SECURITY: PASS (CI #245)
M5 INTEGRATED GATE: READY

STANDING GRANT EVIDENCE: 36/36
POSITIVE PRODUCTION STANDING-GRANT EVIDENCE: NONE (NOT POSSIBLE WITHOUT A2)
GRANT DWKP REFUSAL: 24/24
GRANT IDENTITY EVIDENCE: 13/13
REAL-PROCESS GRANT CRASH EVIDENCE: 20/20
GRANT RELEASE SEPARATION: 7/7

ADR-0084: ACCEPTED (OD-1 TO OD-12)
ACCEPTED DIGEST ENTRIES: 73 (1 NEW; 72 PRESERVED)

INDEPENDENT HUMAN REVIEW: NOT PERFORMED
SOLE-MAINTAINER DECISION: M6.4 CLOSED; VARIANCE FOR ef82273 ONLY
GOVERNANCE COMPLIANCE: NOT MET
GLOBAL REVIEW POLICY: UNCHANGED

M6.4 ENGINEERING IMPLEMENTATION: COMPLETE
M6.4 HOSTED TECHNICAL EVIDENCE: VERIFIED
M6.4 FORMAL CLOSEOUT: CLOSED BY SOLE-MAINTAINER DECISION; INDEPENDENT REVIEW NOT PERFORMED
FINAL CLOSEOUT COMMIT HOSTED CI: PENDING

PRODUCTION STANDING GRANT CREATION: DISABLED
PRODUCTION STANDING GRANT CONSUMPTION: DISABLED
A2 PRESENCE FACTOR ENABLED: NO
HOST-LOCAL EXECUTION ENABLED: NO
HIERARCHICAL BUDGET LEDGER IMPLEMENTED: NO

NEXT ENGINEERING TASK: M6.5 HIERARCHICAL BUDGETS
M6.5 HANDOFF: READY
M6.5 IMPLEMENTATION STARTED: NO
```

## Follow-up, 2026-12-07: the closeout's hosted CI

The record above is kept as written; its `FINAL CLOSEOUT COMMIT HOSTED CI:
PENDING` was true when it was written. Both closing commits have since
passed every hosted job:

| Commit | What it changed | CI | CodeQL |
|---|---|---|---|
| `9bf1710` | the five stale workload mutation anchors restored (53/53) | CI #246, run 47708085415: 33/33 `success` | CodeQL #60: `success` (4/4) |
| `3bf50ab` | ADR-0084 accepted; this closeout | CI #247, run 47716927637: 33/33 `success` | CodeQL #61: `success` (4/4) |

Open code-scanning alerts after both: 70, none dismissed. Nothing in the
closeout's classifications changes: M6.4 stays closed by the sole
maintainer's decision, its independent review not performed. The next
record, M6.5's budget ledger, is
[ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md)
(Proposed), reported in [M6_5_IMPLEMENTATION.md](M6_5_IMPLEMENTATION.md).
