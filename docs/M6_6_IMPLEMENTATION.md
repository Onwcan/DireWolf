# M6.6 implementation: host execution under approval

**Status (2026-12-12): implemented locally on `161fec2`, not committed.**
The host `process.exec` floor now asks ADR-0078's shared classifier for the
level a launch needs and one availability decision whether that level can be
verified; every host launch needs A2 and nothing verifies A2, so every
production host launch is denied. Record:
[ADR-0086](adr/0086-host-execution-under-approval-mandatory-a2-exact-identity-and-the-landlock-boundary.md)
(Proposed). Hosted evidence, the owner's decision on ADR-0086 and M6.6's
formal closeout are pending.

**The host execution approval boundary is implemented, wired and shown to
deny without verified A2 presence.** Host execution is not enabled; M6 does
not call it complete; Landlock is not implemented.

## 1. Verified entry baseline

- Checkout `C:/Users/Kullanici/Desktop/DireWolf/DireWolf`, branch `main`,
  HEAD `161fec282c2253e868feb2a9106bf5b1ca9c9865` = `origin/main`; working
  tree clean, nothing staged, no stash.
- `161fec2` is M6.5's formal closeout (22 files over `0bf010f`).
- Hashes at entry: `docs/adr/accepted.sha256` 74 entries; `Cargo.lock`,
  `fuzz/Cargo.lock`, `uv.lock`, `deny.toml` and `fuzz/deny.toml` as
  committed -- each unchanged by this change.
- 86 ADRs (0000-0085): 70 accepted, 4 superseded, 12 Proposed.
- Store schema 19, DWKP as committed, private broker protocol 12, approver
  protocol 1, approval binding v1.

## 2. M6.5 final CI #261 and CodeQL Push #69 reconciliation

The closeout commit's own hosted runs, read after it was committed:

- **CI #261** (run 48897371862) on `161fec2`: 33 of 33 jobs succeeded, in
  the first attempt, `make test` on Linux, macOS and Windows included; the
  `process-broker` job reported 137 process cases and the six cross-UID
  cases.
- **CodeQL Push #69** (run 48897370933): 4 of 4.
- Code scanning at entry: 86 open alerts, 0 dismissed, 7 fixed. No alert is
  dismissed by this change.

`M6_5_FORMAL_CLOSEOUT.md` gains a dated follow-up recording both; its final
status, written before them, is kept as written.

## 3. Exact M6.6 exit contract

The M6 plan's row: the host floor (ADR-0045) wired to approvals, with
executable and environment identity at use; denied without the opt-in,
without an approval, with an A1 approval, under binary or environment drift,
and with no sandbox-to-host escalation; hosted evidence in `process-broker`.
Exit, under ADR-0078 §3: **wired and shown to deny; host execution is not
enabled; M6 does not call host execution complete.** The alternate exit with
M6.3b does not apply: no presence factor exists.

## 4. Original M4d host floor

ADR-0045 §2: a host `process.exec` runs only with the operator's opt-in
(`HOST_EXECUTION_DISABLED` otherwise) and a per-invocation approval
(`APPROVAL_REQUIRED` otherwise). In `state/process.rs`:

```text
opt-in absent             -> Floor::HostExecutionDisabled
opt-in present, approved() -> Floor::Passed
otherwise                 -> Floor::ApprovalRequired
```

## 5. Actual old approval stand-in

`approved()` answered `false` under `#[cfg(not(test))]` and read a
thread-local `TEST_APPROVAL` under `#[cfg(test)]`; `with_test_approval`
(Linux unit tests) set it, ran the closure and cleared it. Every launch
inside the closure passed the floor, whatever its executable or argv; a
panic inside the closure skipped the clear. It was the floor's only
production logic for its second condition: a constant that consulted no
classifier, approval, assurance or identity. 27 call sites used it: 26 in
`state/process/tests.rs`, one in `state/secret_use/tests.rs`; each now names
the one launch it authorises.

## 6. Shared A2 assurance integration

- `approvals::available(level)` (new, beside the classifier): A1 `true`,
  A2 `false` -- ADR-0078 OD-3, no presence factor.
- `process::host_floor(action, active)` (new): the opt-in first; then
  `approvals::available(approvals::required(action, false))` -- the
  classifier ADR-0078 §1 accepted, unchanged. A host action is A2, so the
  floor is `Floor::AssuranceUnavailable` (new variant).
  `Floor::ApprovalRequired` is now the answer for a verifiable level without
  an approval; no build reaches it.
- `approved()`, `TEST_APPROVAL` and `with_test_approval` are deleted.
- `consider()` (the sandboxed A1 path) and `grant_match` are unchanged; the
  host route calls neither.

## 7. Operator opt-in

Read from the active authority's flags (`--allow-host-execution`, the
activation's `security.allow_host_execution`), decided before the assurance
question, necessary and never an approval. Evidence: released
`released-opted-out`; fake broker `production-floor-opted-out`, and the
fixture case showing the opt-in decided before any test authorisation
(`m6-6-fixture-below-the-gates`).

## 8. Policy and capability precedence

`permits()` = capability ∧ policy (obligations kept) ∧ floor
∈ {`NotApplicable`, `Passed`}. The reason order is ADR-0045 §3's: an
unevaluable input, the opt-in, policy (`DENIED_BY_RULE`, `DEFAULT_DENY`),
the capability, the obligations, then the approval. A permissive host
`ALLOW` reaches the floor and is denied there (`released-opted-in`,
`released-host-a2-unavailable`); a host `REQUIRE_APPROVAL` is denied with no
request (`released-require-approval-asks-nothing`); a host `DENY`, a missing
capability and an unenforceable obligation keep their own reasons
(`policy-deny`, `no-capability`, `network-deny-obligation`); the shipped
profiles each deny for their own reason (`shipped-*`); the fixture cannot
pass a launch policy denies (`m6-6-fixture-below-the-gates`).

## 9. Host approval consideration

None, by construction: the host route asks for, reads and spends no
approval at any level, because its level is A2 and A2 is unavailable. No
host request is recorded -- so no request exists that an approver could
satisfy at A1 -- and stored approvals are ignored: an OPEN approval at A1
and one labelled A2 on requests of the same run, written raw, stay OPEN with
no use after two host launches (`m6-6-stored-a1-approval`,
`m6-6-stored-a2-label`). A genuine A1 approval decided on the registry's
approver path for a sandboxed launch leaves the corresponding host launch at
`ASSURANCE_UNAVAILABLE`, unspent, and is then spent by its own sandboxed
launch (`m6-6-genuine-a1-approval-not-host`). TX087 keeps the registry, the
grant matcher and the ledger out of the host route's module.

## 10. Canonical action identity

Every process verb's canonical action is `CanonicalAction::new(capability,
Environment::Host)`; the classifier reads that environment. A host launch's
candidate binding is ADR-0079's binding v1, unchanged (ADR-0086 §7):

| fact | in the binding | checked at use by |
|---|---|---|
| verb | `verb` | -- |
| executable path and SHA-256 | `resource_identity` | the resolver, afresh per invocation; the broker's re-proof |
| argv, in order | `canonical_args` | the plan's argv digest |
| workspace and root identity | `workspace` | the pinned root |
| environment `host` | `environment_profile` | -- |
| kept obligations | `obligations` | the obligation keeper |
| agent profile and revision, requester, taint, privacy, scope | their members | -- |
| working directory `(device, inode)` | **not encoded** | its descriptor's re-proof (ADR-0045 §9) |
| policy revision, lease tenure | **not encoded** | the launch's transaction |
| stream limit | **not encoded** | derived from the kept obligations |
| `BASE` environment | **not encoded** | fixed by the protocol |
| credentials | `credential_handles` (empty) | a host launch injects none |

No route builds a host binding (no host request exists). The component test
`m6_6_a_host_candidate_binds_its_executable_its_bytes_and_its_argv_in_order`
shows the candidate is its inputs alone and differs for other bytes at the
path, another path, another argv order or count, and never claims a sandbox.

## 11. Executable and cwd identity

Unchanged from ADR-0045: the executable resolved from an absolute host path
in a trusted directory and hashed; the working directory beneath the pinned
root by `(device, inode)`; both recorded in the plan's audit
(`executable_sha256`, `executable_device`, `executable_inode`, `cwd_device`,
`cwd_inode`) and re-proved by the broker through their descriptors.

## 12. Effective environment profile

`ExecEnvironment::Base`, built from nothing by the broker (ADR-0045 §10);
the canonical environment `Host`; the binding's `{"kind":"host"}`. No
sandbox assurance level is claimed for the host, and no runtime-supplied
variable reaches a target.

## 13. Drift and substitution defenses

| substitution | boundary | evidence |
|---|---|---|
| executable bytes changed before authorisation | binding; fixture | binding test (fill 7 → 8); `m6-6-executable-drift` |
| another executable, same bytes | binding; fixture | binding test (another path); `m6-6-fixture-exact-executable` |
| argv order, count, content | binding; fixture | binding test; `m6-6-fixture-exact-argv` |
| a pinned grant's executable changed | capability gate | `changed-hash` (`NO_CAPABILITY`) |
| a preview's hash reused | invocation re-resolves | `preview-hash-drift` |
| path replaced after hand-off | descriptor-bound exec | `R1`-`R9`, `path-replaced-after-handoff`, cross-UID `path-replaced-after-handoff-cross-uid` |
| working directory replaced | descriptor re-proof | `R7-cwd-path-replaced`, `cwd-identity-mismatch`, `R9-cwd-descriptor-substituted` |
| host vs sandbox environment | binding member; route separation | binding tests; `m6-6-genuine-a1-approval-not-host` |
| taint level | binding member | `every_taint_level_is_its_own_binding` |
| scope | binding member | `every_scope_kind_is_its_own_binding` |
| policy revision, tenure, session, requester | the launch's transaction; binding's requester | ADR-0080's registry evidence (`drift-detected`, `another-connection-refused`, `lease-takeover-refused`) for the shared machinery |

The downstream identity guards are not claimed as proven by the production
denial: the floor denies first. Each is evidenced at its own level (§28's
table of levels).

## 14. Descriptor-bound broker handoff

Unchanged: two descriptors (executable, working directory), re-proved by the
broker for mode, kind, `(st_dev, st_ino)`, ownership, set-id, size, ELF and
SHA-256, executed by `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` through
the one launch helper (TX021-TX023), with no shell, no PATH search, no
`/proc/self/fd` and no re-resolution. Private protocol 12 carries no
approval or assurance field.

## 15. Approval and intent requirements

A host denial commits its audit record only: no `process_invocation`
intent, no `tool_process` `LAUNCHING` row, no `process_idempotency` key, no
`approval_request`, no `approval_use`, no `standing_grant_use`, no
`budget_spend`, no broker contact (`m6-6-denial-leaves-nothing`, and the
released cases' row counts). The future requirement -- an authorised host
launch spends its exact verified approval in its intent's transaction -- is
stated in ADR-0086 §10 and not built.

## 16. Sandbox-to-host refusal

The host route (`process.exec` v3) and the sandboxed route (v5, ADR-0052)
are separate operations, plans and records; neither falls back to the
other. A failed preparation, an unknown environment or a broker failure on
the sandboxed route refuses that launch (ADR-0052's refusals, unchanged) and
never reaches the host route (TX088 keeps the sandboxed route's modules from
naming it); a sandboxed launch's approval names its sandbox in the binding and is never read by the host route
(`m6-6-genuine-a1-approval-not-host`); a runtime cannot claim an assurance
level (`runtime-assurance-claim-refused`: the strict decoder refuses a
member the schema does not name). The broker's internal OCI management is
not subject to the host floor and keeps its own paths.

## 17. Process status, kill and trusted cleanup

Unchanged: `process.status` and `process.kill` name only a process a launch
recorded -- production records none (`released-status-kill-no-process`);
foreign run, stale generation and invented handles are refused
(`wrong-run-status`, `wrong-run-kill`, `R10`, `R11`, `stale-generation`).
The broker's supervision, process-group kill and restart orphan cleanup ask
for no approval.

## 18. Ownership and authority ending

Unchanged: the floor is decided inside ADR-0064's effect gate and the plan's
transaction; no gate is held across a human interaction. F-02's release
test (`f02_a_run_release_waits_for_a_decided_host_launch`) passes through
the new fixture.

## 19. Shutdown and recovery

Unchanged: ADR-0083's orderly stop and its 36 cases are untouched. A host
denial creates no durable work to drain or replay: both released daemons
restarted on the same store decide the same request afresh, under the same
key, with no rows (`released-restart-replay-denied`). The crash campaign's
windows (E1-E8, K1-K6, S1-S3) pass through the fixture.

## 20. Landlock assessment and actual status

**Not implemented (Option B).** Blocker: no Landlock interface in the
locked `rustix` 1.1.6 or `nix` 0.31.3; `unsafe` forbidden workspace-wide; no
Landlock crate locked. Candidate, evaluated without adding it: `landlock`
0.4.8 (MIT or Apache-2.0, published by the Landlock project; its manifest
read from the registry's metadata, nothing added to the workspace), whose
dependencies -- read against the current lockfile, not resolved by Cargo --
would add `enumflags2`, `enumflags2_derive`, `thiserror` 2.x and
`thiserror-impl` 2.x to the broker's closure (its `libc` requirement is met
by the locked 0.2.189), and which wraps the system calls in its own
`unsafe`. Observed locally, not relied on: the WSL2 kernel 6.18.58.1
answers ABI 7 to `landlock_create_ruleset`'s version query
(`/sys/kernel/security/lsm` is not mounted there); that is a kernel
feature, not an installed ruleset. No hosted runner was measured. No ruleset
was installed, no confined target ran, and no Landlock evidence exists or is
claimed; the evidence parser refuses any line that claims it. The intended
contract and its tests are ADR-0086 §14; the decision is OD-8. ADR-0070
OD-D: reviewed, **not resolved**; ADR-0070 stays Proposed.

## 21. Schema and protocol compatibility

Store schema 19, DWKP (every `ProcessDecisionReason` value), private
protocol 12, approver protocol 1 and the binding v1 are unchanged. The audit
record of a process decision gains `assurance_required` for a launch, and
`host_floor` gains the value `ASSURANCE_UNAVAILABLE`; no schema enumerates
either, and the hash chain is unchanged.

## 22. Released production denial evidence

`crates/dwkd-authority/tests/process_production.rs`, the released
`dwkd-authority` and `dwkd-broker`, three tests (production-floor suite):

| case | outcome | broker contacts |
|---|---|---|
| released-opted-out | `HOST_EXECUTION_DISABLED` | 0 |
| released-opted-in | `APPROVAL_REQUIRED` | 0 |
| released-preview | `APPROVAL_REQUIRED-no-rows` | 0 |
| released-status-kill-no-process | `UNKNOWN_PROCESS` | 0 |
| shipped-balanced / -power / -safe | each profile's own denial | 0 |
| released-host-a2-unavailable | `APPROVAL_REQUIRED:ASSURANCE_UNAVAILABLE:A2` | 0 |
| released-require-approval-asks-nothing | `APPROVAL_REQUIRED:no-request:approver-attached` | 0 |
| released-budget-authorises-nothing | `root-held:zero-spend` | 0 |
| runtime-assurance-claim-refused | `strict-decoder-refuses` (component) | 0 |
| released-restart-replay-denied | `APPROVAL_REQUIRED:no-rows` | 0 |

The evidence parser now pins every production-floor case's outcome and its
zero broker contacts, and refuses a case reported twice or in no inventory.

## 23. Actual broker process evidence

The real broker module and launch helper (`src/process/tests.rs`) and the
real broker binary over its socket (`tests/private_protocol.rs`) are
unchanged and keep their cases. They prove the broker's machinery -- re-proof,
races, output, kill, table, descriptors, crash points, restart -- not a
public authorised host launch, which does not exist.
`make process-broker-evidence`, locally (WSL2, 2026-12-12): every suite
ran; **154 cases reported** -- the 137 of CI #261, the F-01 case the suite
already printed, and 16 of M6.6 (11 fake-broker, 5 released) -- each once,
each pinned outcome matching, no case outside the inventory; then the task
exits 1, as it must here: **NOT EXERCISED**, the three-identity half (no
`DW_BROKER_AS` or `DW_PEER_AS` user locally). Hosted CI runs both halves.

## 24. Cross-identity evidence

Unchanged and required in hosted CI: `tests/process_foreign.rs`'s six cases
across the authority, broker and runtime uids. **NOT EXERCISED locally**:
the WSL environment has no second and third local users the harness can
switch to without a password. No new cross-identity case is added: the host
floor is decided in the authority before any broker contact, and the
existing cases already show the runtime uid cannot launch, observe or kill
through the private channel.

## 25. Crash evidence

The fake-broker crash campaign (E1-E8, K1-K6, S1-S3) is unchanged and runs
through the exact-launch fixture (an isolated post-floor fixture, labelled
so). The real broker binary's crash points
(`crash-process_before_helper` and three more) are unchanged. No M6.6 crash
window is added: a host denial writes one audit record in the plan's
transaction and no other durable state, and the restart case (§19) shows
nothing of it survives as authority. No production positive-A2 crash window
exists to test.

## 26. Architecture and release separation

- **TX085** a passed floor and the exact-launch fixture are named only by
  `state/process.rs` and its tests; **TX086** only the host floor asks
  `approvals::available`; **TX087** the host route's module names no
  approval request or use, standing grant, budget spend, grant match or
  registry decision; **TX088** the sandboxed route's modules (`workload.rs`,
  `workload_route.rs`, `workload_ops.rs`, `workload_egress.rs`,
  `environment.rs`) name nothing of the host process route. Each fires on
  its violation fixture (`host_pass.rs`, `assurance_shortcut.rs`,
  `process.rs`, `workload_route.rs`) and not on the repository.
- TX062 and TX068 exempt `state/process/tests.rs` for its raw approval rows,
  stated in their exemption comments.
- `make approval-registry-separation` now looks for
  `with_authorized_launch` and `AUTHORIZED_LAUNCH` in place of M4d's two
  names: found in the unit-test build, absent from every release artifact.
  Locally (exit 0): all 13 traces found in the unit-test executable first,
  then none of them in any of the 7 release artifacts (`direwolf`,
  `dwk-sandbox-probe`, `dwk-sandbox-relay`, `dwkd-authority`, `dwkd-broker`,
  `libdwkd_authority.rlib`, `protogen`).

## 27. Security review findings

An AI-assisted adversarial review of this change, by its author; **not an
independent human review.** Reviewed: runtime self-approval, A1-to-A2
escalation, stored-label forgery, opt-in and permissive-policy bypass,
environment substitution and host/sandbox confusion, approval reuse across
environments, executable, working-directory, environment and argv drift,
stale tenure, replay, unauthorised intent, the private channel and the
helper, descriptor roles, broker environment inheritance, budget and grant
laundering, shutdown and recovery, test-only authority leakage, Landlock
claims.

- **R-1 (retired code, test builds only, low).** M4d's `with_test_approval`
  cleared its flag after its closure returned, with no guard: a panic inside
  the closure left every later launch on that thread approved. Found by
  reading; fixed by its replacement, whose scope guard clears the fixture on
  return and on panic -- regression test `m6_6_the_test_fixture_passes_one_
  exact_launch_and_nothing_else` (the panic case) and mutant H14.
- **R-2 (retired code, test builds only, low).** The same stand-in approved
  every launch in its closure, not one: a test could pass the floor for an
  executable or argv it never meant to authorise. Fixed by the exact-launch
  fixture; H10-H12 show each of its comparisons is load-bearing.
- **R-3 (evidence, low).** The process evidence parser accepted a case
  reported twice, a case in no inventory and any outcome text: a line could
  have claimed a launch or an A2 decision. It now refuses each, pins the
  outcome of every production-floor and host-floor case, and refuses any
  Landlock claim; `f01-host-launch-marks-and-reads-external`, printed since
  F-01 but in no inventory, joins it.

No finding against the production floor: every opted-in host launch was
already denied, and remains denied for the reason the approval architecture
gives. Residual trust assumptions (the broker trusts the authority; the
hash-to-exec interval; ADR-0045 §11) are unchanged and not described as
solved.

## 28. Mutation results

Run locally (WSL2, 2026-12-12) in two lanes, each on its own frozen copy of
the change and its own build directory, under the task runner's judge: a
named failing test is the only kill; a compile error, a timeout, no test run
or an infrastructure error never is; every file is restored and its SHA-256
checked after each mutant.

**The host-execution campaign** (`make host-execution-mutations`, new): 15
mutants, **15 KILLED** -- H01-H14 by named host-floor tests (the process,
credential-launch, classifier and genuine-A1 tests), H15 (the fixture
compiled into every Linux build) by the record test; baseline PASS; every
file restored. One equivalent is recorded, E1 (`permits()` accepting
`Floor::ApprovalRequired`, a floor no build produces). The first attempt
was stopped at H02: F-02's release test waits for a host launch the mutant
stopped, which would have held the stage to its 45-minute limit -- a
TIMEOUT, never a kill. That copy was discarded as contaminated; the stage
now skips that one test (the concurrency campaign's detector) and the
campaign was rerun from a fresh copy. The rerun is the record.

**Affected campaigns** -- every mutant anchored in a file M6.6 changed
(`state/process.rs`, `state/approvals.rs`), rerun on the change:

| campaign | mutants rerun | result | killed by |
|---|---|---|---|
| taint (F-01), `process.rs` TM17, TM18 | 2 | 2 KILLED | the authority's unit tests; baseline incl. the real-OCI `sandbox-egress-evidence` PASS |
| standing grants, `approvals.rs` G31, G32 | 2 | 2 KILLED | grant tests |
| approval registry, `approvals.rs` | 38 | 38 KILLED | 37 named registry tests, 1 record test |
| approver operations, `approvals.rs` | 13 | 13 KILLED | approver tests |
| approval hardening, `approvals.rs` | 22 | 22 KILLED | hardening tests |

**92 meaningful kills this change; 0 survived, 0 timeout, 0 compile error;
every restoration verified.** Not rerun: the campaigns with no anchor in a
changed file (budget ledger, sandbox workload, authority concurrency and
shutdown, sandbox release, `net.http`, the others). The tests M6.6 changed
outside its own are the fixture conversions, each passing at baseline and
exercising the same path after the floor. M6.5.1's 271 kills are historical
results, not rerun here. **Anchors:** 767 (752 + the host campaign's 15),
each in its file exactly once (`test_mutation_anchors.py`).

Evidence levels, so that no guard is claimed proven by a stronger upstream
denial:

| property | level | evidence |
|---|---|---|
| the production floor | released daemons | §22 |
| classification and availability | component, fake broker | `m6-6-host-launch-needs-a2`; H02-H04 |
| stored labels and A1 approvals not authority | fake broker, registry fixture | §9; TX087 |
| binding identity | component | §10's binding test |
| fixture exactness and scope | fake broker (test builds) | H10-H15 |
| durable order, handoff, crash windows | isolated post-floor fixture | ADR-0045 evidence D |
| descriptor re-proof, supervision | real broker | evidence C |
| fixture separation | release artifacts | §26 |
| ownership of the decision, no fallback | structural | TX085-TX088 |

## 29. Full validation

Local, WSL2 (Ubuntu 26.04, kernel 6.18.58.1-microsoft-standard-WSL2,
`x86_64`), 2026-12-12, in an ext4 copy of `161fec2` plus this change, through
the task runner (`python scripts/dw.py <task>`, which `make <task>` calls):

| command | exit | result |
|---|---|---|
| `make fmt-check` | 0 | |
| `make lint` | 0 | clippy `-D warnings` on every target, ruff |
| `make typecheck` | 0 | mypy `--strict` (the first run found one variable reused across two types in the new record test; fixed and rerun) |
| `make schema-check` | 0 | generated schemas and bindings unchanged |
| `make docs` | 0 | links and ADR citations |
| `make arch` | 0 | every boundary rule, TX085-TX088 included |
| `make security` | 0 | cargo-deny (both deny files, RUSTSEC-2026-0620's reviewed exception unchanged), pip-audit, action pins |
| `make eval-check` | 0 | gate ok: 23 passed, 0 failed, 1 not exercised (`authority-security/peer-credential-check`, needs a second identity). A first run beside a mutation lane's real-OCI stage failed two `PROXY_ONLY` evals on container hygiene ("the evidence left 1 container behind"); rerun alone, it passed |
| `make test` | 1 | cargo: 81 suites, 1 999 passed, 0 failed (138 ignored: the real-OCI, identity and crash-child tests their own tasks run); pytest: 2 425 passed, 2 failed -- the history-anchor test, which needs a Git checkout the WSL copy is not, and this report's placeholder test before this section was written. Both rerun as below |
| `make process-broker-evidence` | 1 | 154 cases reported, pinned outcomes matching; then NOT EXERCISED: the three-identity half (§23, §24) |
| `make approval-registry-separation` | 0 | release build of the workspace; 13 traces in the unit-test build, none in 7 release artifacts |
| `make approval-registry-evidence` | 0 | 34 cases, each once |
| `make approval-registry-crash-evidence` | 0 | 56 real-process crash cases, each killed at its window and recovered by another process |
| `make approval-hardening-evidence` | 0 | 57 cases in 22 tests |
| `make standing-grant-evidence` | 0 | 36 cases in 37 tests; 24 DWKP refusals |
| `make budget-ledger-evidence` | 0 | 50 cases in 39 tests; 40 DWKP refusals |
| `make authority-shutdown-evidence` | 0 | 36 orderly-stop cases |
| the taint campaign's baseline (`sandbox-egress-evidence`, real OCI) | 0 | the real-OCI egress regression on the M6.6 code |
| `make host-execution-mutations` and the affected campaigns | 0 | §28 |

After this section was written: the whole pytest suite rerun on the final
tree, and the history-anchor test and `make adr-history` run read-only
against the owner's checkout after delivery (the delivery record says so).
**NOT EXERCISED locally**, required in hosted CI: the process
three-identity half, the eval peer-credential check, the cross-identity
approver and grant suites, `make test` on macOS and Windows.

## 30. Remaining limitations

- Host execution is not enabled and cannot be: no presence factor exists.
- Landlock is not implemented (OD-8); a host launch, if a later decision
  enabled one first, would run without it.
- The broker trusts the authenticated authority's decision; it does not
  verify approvals and would not verify a future presence factor.
- The working directory, policy revision, tenure and stream limit are
  checked at use but not encoded in the binding (OD-3).
- No new public reason names the assurance; the audit does.
- Cross-identity evidence is hosted-only.
- Windows and macOS have no host process backend; their `make test` jobs
  compile and refuse, and claim nothing more.
- Inherited: RUSTSEC-2026-0620's reviewed exception (issue #37); F-05's
  identity limitation; F-12's artifact capture (M8); the shared kernel and
  per-tunnel mediation residuals; protocol 13 deferred; M5e.2 partially
  completed.

## 31. Owner decisions

ADR-0086 OD-1 to OD-10 -- the host assurance boundary, the opt-in, host
approval identity, drift, the legacy stand-in, registry and intent
integration, sandbox isolation, Landlock, protocol/schema/audit, evidence
and release separation -- each with its contract, alternatives, rationale,
compatibility, location, evidence, limitation and recommendation. None is
decided; the record is Proposed. ADR-0070 is not accepted.

## 32. Required hosted verification

The change's first CI run must pass, as every run must, 33 jobs; for M6.6 in
particular:

- `process-broker`: `make process-broker-evidence` -- every case of the
  enlarged inventory, its pinned outcomes, the six cross-UID cases;
- `release build`: `make approval-registry-separation` with the fixture's
  traces;
- `make test` on Linux, macOS and Windows; `make arch` with TX085-TX088.

## 33. Formal-closeout prerequisites

The owner's commit; the hosted run above, read and recorded; the owner's
decision on ADR-0086 (and, separately, ADR-0070's OD-D, which this change
does not resolve); the review provenance recorded as it is. M6.7 does not
start before M6.6's closeout.

## Follow-up, 2026-12-13: committed, hosted-verified, accepted, closed

M6.6 is committed as `1a05681`, byte for byte the 43 files this report
delivered. CI #262 (run 49041797792) at `1a05681` passed 33 of 33 jobs in its
first attempt, and CodeQL Push #70 passed 4 of 4. What this report recorded as
NOT EXERCISED locally ran there: the process three-identity half (six
cross-UID cases; authority uid 1001, broker 999, runtime 65534), the eval
peer-credential check (`evals`: 24 passed, none not exercised), the
cross-identity approver and grant suites (11, 9 and 13 cases across four
identities), and `make test` on macOS and Windows. `process broker` reported
the 154 cases of §23 at their pinned outcomes, the 12 production-floor refusals
each with zero broker contacts; `release build` found no test-only trace in
seven release artifacts. ADR-0086 was accepted on 2026-12-13, OD-1 to OD-10,
OD-8 as its option (b) -- Landlock deferred, not implemented -- and M6.6 is
closed by the sole maintainer's decision, with the independent review of
`1a05681` not performed. The record is
[M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md). This report's sections and
counts above are M6.6's local evidence, as run, unchanged: its local NOT
EXERCISED classifications stay true of that run.
