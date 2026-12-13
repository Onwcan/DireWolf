# M6.6 -- formal closeout: host execution under approval

**Status (2026-12-13): closed by the sole maintainer's decision, with no
independent review performed.** M6.6 -- the host `process.exec` floor wired
to ADR-0078's assurance decision -- is implemented, committed and
hosted-verified:

- `1a05681` built it on `161fec2` (43 files, byte for byte the tree its
  report delivered);
- CI #262 at `1a05681` passed every job, 33 of 33, in its first attempt, on
  Linux, Windows and macOS;
- CodeQL Push #70 at `1a05681` passed 4 of 4.

[ADR-0086](adr/0086-host-execution-under-approval-mandatory-a2-exact-identity-and-the-landlock-boundary.md)
is accepted, OD-1 to OD-10, OD-8 as its option (b).

**M6.6's engineering exit is wired and shown to deny. Host execution is not
enabled.** A host launch needs a verified approval at A2 and no build can
verify A2, so the released public route launches nothing on the host; no
presence factor exists, no host approval can be requested or spent, and
Landlock is not implemented. The full Secure Host-Local Execution
capability is not complete, and M6.6's closure does not claim it.

CONTRIBUTING.md requires an independent review of `1a05681`'s authority
change. **That review has not been performed** (§27). M6.7 is next and has
not started.

## 1. Verified baseline

| | |
|---|---|
| checkout | `C:\Users\Kullanici\Desktop\DireWolf\DireWolf`, branch `main` |
| `HEAD` = `origin/main` | `1a056810653b31a5f7a9dfeec06b43d5bf6b3214` (`feat(authority): enforce the M6.6 host execution approval boundary`) |
| working tree | clean, nothing staged, no stash |

| revision | what |
|---|---|
| `3bf50ab95bc58f53fd0561cc869637b2e4cfb912` | ADR-0084 accepted, M6.4 closed |
| `82de5980492b5acd78e8c15f908fe6d11ae33582` | M6.5: the hierarchical budget ledger |
| `b5a571af5340bcd6efdfff683228bf8561bb0bb8` | M6.5.1: process-output and `PROXY_ONLY` budgets |
| `0bf010f86f658216ec1856d7152a39e809fb393f` | merge of PR #39 |
| `161fec282c2253e868feb2a9106bf5b1ca9c9865` | ADR-0085 accepted, M6.5 closed |
| `1a056810653b31a5f7a9dfeec06b43d5bf6b3214` | M6.6: the host execution approval boundary |

Each of the 43 files `161fec2..1a05681` changes has the same Git blob as
the tree M6.6's report validated; nothing else changed between them. CI
#262's evidence is therefore the evidence of the code that report describes.
This closeout changes no production source: no file under `crates/`,
`scripts/`, `schemas/`, `policy/`, `runtime/` or `.github/`, no lockfile and
no deny file differs from `1a05681`.

## 2. M6.5's closure and the hosted baseline

M6.5 and M6.5.1 were closed on 2026-12-11 by the sole maintainer's decision
([M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md)), ADR-0085 accepted.
That closeout's own commit, `161fec2`, passed CI #261 (run 48897371862, 33
of 33 in its first attempt) and CodeQL Push #69 (4 of 4), recorded in its
follow-up. `161fec2` is the baseline M6.6 was built on, and its 137 process
cases and six cross-UID cases are the baseline §6 compares against. Nothing
of M6.5's closure, ledger or variance changes here.

## 3. M6.6's accepted engineering scope

The plan's M6.6 row ([M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md),
"M6.6 -- host execution under approval"): the ADR-0045 floor wired to
approvals, with executable and environment identity at use, and ADR-0070
OD-D's confinement decision. Its exit, under accepted ADR-0078 §3: **wired
and shown to deny**; no A2 presence factor exists in M6, host execution
stays disabled, and M6 does not call the host capability complete.

| required condition | result | where |
|---|---|---|
| without the operator's opt-in: `DENY` | `HOST_EXECUTION_DISABLED` | §8 `released-opted-out`, `shipped-balanced` |
| without the required approval: `DENY` | `APPROVAL_REQUIRED` on the wire, `ASSURANCE_UNAVAILABLE` on record | §8 `released-opted-in`, `released-host-a2-unavailable` |
| with an A1 approval: `DENY` | refused, the approval unspent | §6 `m6-6-genuine-a1-approval-not-host`, `m6-6-stored-a1-approval` |
| binary drift: `DENY` | another binding; new bytes refused | §13 |
| environment drift: `DENY` | another binding; no cross-environment reuse | §13, §17 |
| no sandbox-to-host escalation | none; TX088 | §17 |

No positive production A2 approval was manufactured; no direct-broker test
is read as an authorized public host launch; Landlock is not implemented.

## 4. Hosted CI: #262 and CodeQL Push #70

| run | revision | attempt | result |
|---|---|---|---|
| CI #262 ([49041797792](https://github.com/Onwcan/DireWolf/actions/runs/49041797792)) | `1a05681` | 1 | **33 of 33 `success`**, none failed, cancelled or skipped; created 2026-12-12 23:44:27 UTC, completed 2026-12-13 00:06:26 UTC |
| CodeQL Push #70 ([49041796718](https://github.com/Onwcan/DireWolf/actions/runs/49041796718)) | `1a05681` | 1 | 4 of 4 `success`: Rust, Python, JavaScript/TypeScript, Actions |

Every job of CI #262 ran once, in attempt 1: no re-run, no job carried from
another attempt. No CI requirement changed; macOS stays required; no macOS
exception exists. A successful analysis is not an empty alert list (§23).

## 5. Platform tests

| platform | job | Rust (81 result records each) | Python |
|---|---|---|---|
| Linux | [150849724563](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724563) | 1 999 passed, 0 failed, 138 ignored | 2 429 passed, 20 skipped |
| Windows | [150849724619](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724619) | 1 101 passed, 0 failed, 8 ignored | 2 367 passed, 82 skipped |
| macOS | [150849724444](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724444) | 1 164 passed, 0 failed, 8 ignored | 2 383 passed, 66 skipped |

Successful executions: Rust 4 264, Python 7 179, 11 443 in all -- test
executions across three platforms, not 11 443 distinct tests. Ignored and
skipped tests are not passes: the ignored ones are those their own tasks run
(real OCI, crash children, other identities), the skipped ones tests that
do not apply to the platform.

The Linux job is the process backend's platform. The Windows and macOS jobs
show the workspace compiles and its tests pass there, and **establish no
native host process backend on either**: off Linux the process route
compiles and refuses, and claims nothing more. The M6.6 report's local run was WSL2;
its history-anchor test failed only for want of `.git` in the copy, and
passed on Linux here (`make adr-history` in `boundaries` too).

## 6. Process evidence: 154 primary cases

`process broker` ([150849724400](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724400)):

> process-execution evidence: 154 cases reported

`161fec2`'s baseline was 137. M6.6 adds 17: the F-01 case
`f01-host-launch-marks-and-reads-external`, now printed; eleven
`authority-process` cases; five `production-floor` cases. The task's parser
takes each case once at its pinned outcome, and refuses a duplicate, an
unknown case, a mismatched pinned outcome, a production-floor case with a
broker contact, and any claim of Landlock.

| suite | cases | evidence level |
|---|---:|---|
| `production-floor` | 12 | released daemons: real production refusal, zero broker contacts (§8) |
| `authority-process` | 64 | the authority's state machine and store with a fake broker; among them isolated post-floor machinery (the fixture, §11) and 17 injected crash windows (`crash-E1` to `-E8`, `-K1` to `-K6`, `-S1` to `-S3`) |
| `broker-process` | 51 | the real broker executing real targets: descriptor re-proof, races R1-R9 and R12, environment, limits, output, supervision, the process table |
| `broker-private-protocol` | 15 | the real broker over its private protocol, four real crash points (`crash-process_*`) among them |
| `argv-classifier` | 7 | component |
| `hygiene-override` | 3 | real processes showing what workspace hygiene cannot stop |
| `process-frame` | 2 | component: frame bounds |
| | **154** | |

M6.6's sixteen cases besides F-01's, with their pinned outcomes:

| case | outcome | level |
|---|---|---|
| `m6-6-host-launch-needs-a2` | `ASSURANCE_UNAVAILABLE` | fake broker |
| `m6-6-preview-is-no-approval` | `ASSURANCE_UNAVAILABLE-no-rows` | fake broker |
| `m6-6-denial-leaves-nothing` | `zero-broker-zero-rows` | fake broker |
| `m6-6-stored-a1-approval` | `ignored-unspent` | fake broker |
| `m6-6-stored-a2-label` | `ignored-unspent` | fake broker |
| `m6-6-fixture-exact-argv` | `other-argv-ASSURANCE_UNAVAILABLE` | isolated post-floor |
| `m6-6-fixture-exact-executable` | `other-executable-ASSURANCE_UNAVAILABLE` | isolated post-floor |
| `m6-6-fixture-scoped` | `cleared-on-return-and-panic` | isolated post-floor |
| `m6-6-executable-drift` | `new-bytes-ASSURANCE_UNAVAILABLE` | isolated post-floor |
| `m6-6-fixture-below-the-gates` | `opt-in-and-policy-first` | isolated post-floor |
| `m6-6-genuine-a1-approval-not-host` | `host-ASSURANCE_UNAVAILABLE-a1-unspent-then-spent-in-sandbox` | fake broker, the real approver path |
| `released-host-a2-unavailable` | `APPROVAL_REQUIRED:ASSURANCE_UNAVAILABLE:A2` | released production |
| `released-require-approval-asks-nothing` | `APPROVAL_REQUIRED:no-request:approver-attached` | released production |
| `released-budget-authorises-nothing` | `root-held:zero-spend` | released production |
| `runtime-assurance-claim-refused` | `strict-decoder-refuses` | released production |
| `released-restart-replay-denied` | `APPROVAL_REQUIRED:no-rows` | released production |

**Not every process case is a released production execution.** The
production-floor cases are refusals; the broker's executions are its own
suites run against the broker directly, not launches authorized through
the public host route.

## 7. Cross-UID evidence

The same job, after the 154:

> process-execution evidence: 6 cases reported

| case | outcome |
|---|---|
| `broker-uid-cannot-name-the-executable` | `EACCES` |
| `descriptor-bound-exec-cross-uid` | `checked-object-executed` |
| `path-replaced-after-handoff-cross-uid` | `replacement-not-executed` |
| `runtime-uid-cannot-launch` | `0-bytes-read` |
| `runtime-uid-cannot-status-or-kill` | `0-bytes-read` |
| `runtime-uid-helper-does-nothing` | `exit-2` |

Three real identities on the runner: the authority uid 1001, the broker uid
999 (`dwbroker`), the runtime uid 65534 (`nobody`). With §6's 154 the job
reported 160 cases across its two evidence suites. M6.6's report classified
these six as **NOT EXERCISED locally**, for want of other identities in
WSL2; that local record stays as written. CI #262 supplies them. They show
descriptor-bound execution and identity isolation, not production host
approval.

## 8. Released production-floor refusals

The released `dwkd-authority` and `dwkd-broker`, the shipped packs and the
operator's flags, each case asserting zero broker connections:

| case | outcome | `broker_contacts` |
|---|---|---:|
| `released-opted-out` | `HOST_EXECUTION_DISABLED` | 0 |
| `released-host-a2-unavailable` | `APPROVAL_REQUIRED:ASSURANCE_UNAVAILABLE:A2` | 0 |
| `released-budget-authorises-nothing` | `root-held:zero-spend` | 0 |
| `runtime-assurance-claim-refused` | `strict-decoder-refuses` | 0 |
| `shipped-balanced` | `HOST_EXECUTION_DISABLED:deny-host-exec-unless-opted-in` | 0 |
| `released-restart-replay-denied` | `APPROVAL_REQUIRED:no-rows` | 0 |
| `shipped-power` | `DENIED_BY_RULE:deny-approval-needed-when-unattended` | 0 |
| `released-opted-in` | `APPROVAL_REQUIRED` | 0 |
| `released-preview` | `APPROVAL_REQUIRED-no-rows` | 0 |
| `released-status-kill-no-process` | `UNKNOWN_PROCESS` | 0 |
| `shipped-safe` | `DENIED_BY_RULE:deny-all-execution` | 0 |
| `released-require-approval-asks-nothing` | `APPROVAL_REQUIRED:no-request:approver-attached` | 0 |

Each marker is the one `tests/process_production.rs` prints after its
assertions, and the parser pins each outcome. **No production host launch
occurred**: this is a real production refusal, not a positive host
execution.

## 9. Required assurance and refusal audit provenance

Three facts, kept apart:

- the **wire reason**: `ProcessDecisionReason` is unchanged (DWKP v3) -- an
  opted-out launch `HOST_EXECUTION_DISABLED`, an opted-in one
  `APPROVAL_REQUIRED`, earlier hard denials as before;
- the **audit floor**: `tool.denied` and `tool.previewed` name `host_floor`
  -- `HOST_EXECUTION_DISABLED`, `ASSURANCE_UNAVAILABLE`,
  `APPROVAL_REQUIRED`, `PASSED` or `NOT_APPLICABLE`;
- the **required assurance**: `assurance_required` for a launch, from
  `approvals::required` -- `A2`, the level asked for.

`released-host-a2-unavailable` reads all three from the released daemon:
`APPROVAL_REQUIRED` on the wire, `ASSURANCE_UNAVAILABLE` and `A2` on
record. **`assurance_required: A2` is never A2 provided**: verified presence
is unavailable, and nothing records a level verified. A public
assurance-unavailable reason remains a protocol decision of its own.

## 10. The legacy approval stand-in removed

M4d's `TEST_APPROVAL` thread-local, `with_test_approval` and the production
`approved()` constant are gone from `state/process.rs`
(`test_the_floor_asks_the_shared_classifier_and_the_availability_decision`).
The old stand-in approved every launch inside it and stayed set after a
panic; the floor was correct only because a constant answered `false`. The
floor now asks `approvals::required(action, false)` and
`approvals::available(level)`, the latter's one caller (TX086).

## 11. The exact-launch test fixture

`process::authorized::with_authorized_launch`, as built and accepted (OD-5):

- `#[cfg(all(test, target_os = "linux"))]`: the authority's Linux unit-test
  builds alone -- no feature, variable or flag; not linked into an
  integration test, which links the library built without `cfg(test)`;
- one canonical executable path, the SHA-256 of its bytes when installed,
  one ordered argv;
- cleared when its scope ends, by return or panic (`m6-6-fixture-scoped`);
- able to lift only a floor the real decision stopped at
  `ASSURANCE_UNAVAILABLE` -- never the opt-in's refusal, never a policy or
  capability denial (`m6-6-fixture-below-the-gates`);
- named by the process tests and the credential-launch test alone (TX085).

It models a test decision; **it is not an A2 producer** and verifies
nothing. It lets the durable machinery after the floor run against a fake
broker. Legitimate executions still exist outside the public route -- these
isolated fake-broker tests, and the broker's own suites, which execute real
targets from a checked descriptor -- and the security claim is about the
released public host authorization route alone.

## 12. The canonical host-candidate binding

A host launch's candidate binding is ADR-0079's thirteen-member binding v1,
unchanged: `resource_identity` the canonical executable path and its
SHA-256; `canonical_args` the argv in order; `environment_profile`
`{"kind":"host"}`; `workspace` the run's workspace and its root's identity;
`agent` (profile and revision), `requester`, `scope`, `taint_level`,
`privacy_class` and the kept `obligations`, and the other members ADR-0079
defines. The binding test
(`m6_6_a_host_candidate_binds_its_executable_its_bytes_and_its_argv_in_order`)
shows a different binding for other bytes at the same path, another path
with the same bytes, and the same arguments reordered or one fewer.

Checked outside the encoding, and **not** cryptographically bound: the
working directory's `(device, inode)` (re-proved through its descriptor),
the policy revision and the lease tenure (re-read in the launch's
transaction), the effective stream limit (from the kept obligations), the
fixed `BASE` environment (the protocol's). No production host binding is
built for an actionable request, because the route can neither request nor
spend A2. Whether a binding v2 is needed is reviewed before any positive
host approval can be spent (OD-3); none is built.

## 13. Executable and environment drift

Two boundaries (OD-4):

- **Before authorization**: changed bytes or path give another binding; a
  changed argv gives another binding; host and sandbox profiles differ, so
  neither context's approval is the other's; a preview caches nothing --
  each invocation resolves and hashes afresh (`preview-hash-drift`:
  `invocation-rehashes`; `changed-hash`: `NO_CAPABILITY`); in the fixture,
  new bytes at its path are another executable
  (`m6-6-executable-drift`).
- **After descriptor hand-off**: a **path** replaced, renamed or deleted
  substitutes nothing -- the checked object runs (`R1`, `R2`, `R3`,
  `path-replaced-after-handoff`, and across identities
  `path-replaced-after-handoff-cross-uid`); the checked object's **bytes**
  changed in place or truncated before the broker's re-proof are refused
  (`R4`, `R5`: `DIGEST_MISMATCH-zero-exec`); a mode change is refused (`R6`:
  `EXECUTABLE_UNTRUSTED-zero-exec`); a substituted descriptor is refused
  (`R8`, `R9`: `IDENTITY_MISMATCH-zero-exec`); the working directory's
  descriptor checks stand (`R7`, `cwd-replaced-after-handoff`).

Replacing a pathname and modifying a file's bytes are different events and
are recorded so. The residual trust in a principal able to modify a trusted
executable's bytes in the final interval between the broker's re-proof and
the exec is unchanged; nothing here claims protection against a malicious
trusted authority or root.

## 14. Descriptor-bound execution preserved

ADR-0045 §9 unchanged: exactly two descriptors, re-proved through the
descriptor to be executed (identity, mode, ownership, size, ELF, SHA-256),
executed by `execveat(fd, "", ..., AT_EMPTY_PATH)`; the environment built
from nothing (`env-built-from-nothing`, `environment-not-inherited`);
limits, descriptor hygiene and `no_new_privs`; generations
(`R12-broker-generation-stale`); supervision, process-group kill and the
bounded table. All in §6's 51 broker cases and 15 private-protocol cases,
and across identities in §7.

## 15. Approval, grant and budget non-authority

A refused production host launch, as built and accepted (OD-6):

| | result | evidence |
|---|---|---|
| reads a spendable approval | no; stored A1 and A2-labelled rows ignored | `m6-6-stored-a1-approval`, `m6-6-stored-a2-label`; TX087 |
| creates an actionable host approval request | no, even with a host `REQUIRE_APPROVAL` policy and an approver attached | `released-require-approval-asks-nothing` |
| consumes an ordinary approval | no; a genuine A1 approval stays unspent, then is spent by its own sandboxed launch | `m6-6-genuine-a1-approval-not-host` |
| consumes a standing grant | no; none is creatable without A2 (ADR-0084) | TX087; the standing-grant evidence (§19) |
| creates a host budget spend | no; a held root budget is charged nothing | `released-budget-authorises-nothing` |
| creates a launch intent or `LAUNCHING` row | no | `m6-6-denial-leaves-nothing`, `released-restart-replay-denied` |
| dispatches a host launch | no; zero broker contacts | §8 |

The denial's audit record commits; nothing else does. A future positive
host launch must spend its exact approval in the same transaction as its
effect intent; **that path is not implemented** and the approval-use schema
is unchanged.

## 16. Preview authorizes nothing

`released-preview` (`APPROVAL_REQUIRED-no-rows`, zero broker contacts) and
`m6-6-preview-is-no-approval` (`ASSURANCE_UNAVAILABLE-no-rows`): a preview
records nothing spendable and is never an approval; the invocation after it
resolves and hashes again (`preview-hash-drift`).

## 17. No sandbox-to-host fallback

The host route (`process.exec` v3) and the sandboxed route (v5) are separate
plans; neither falls back to the other, and a failed or unknown environment
never becomes the host. TX088 refuses any sandboxed-route module that names
the host route; the genuine-A1 case shows a sandbox's approval is not read
by the host route. The broker's internal OCI operations keep their own
authorization paths; trusted teardown and reaping need no approval and
create no launch authority (OD-7).

## 18. Authority endings, cleanup and recovery

Unchanged: the floor is decided inside ADR-0064's effect gate; run release,
ownership revocation, lease end or takeover, a policy activation change, a
new incarnation and the orderly stop's cutoff end authority as before; no
gate is held across a human interaction. `released-restart-replay-denied`
restarts both released daemons and replays the same request: denied again,
nothing written. The broker's restart orphan cleanup
(`broker-restart-orphans`), generations and the authority's crash windows
(§6) passed. M6.6 added no durable state, so no new crash window exists.

## 19. M6 regression evidence

`authority boundary` ([150849724134](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724134)),
unchanged by M6.6 and passed at `1a05681`:

| evidence | result |
|---|---|
| budget ledger | 50 cases in 39 tests (component 7, end-to-end with a fake broker 19, isolated positive 11, multi-handle concurrency 5, property 1, structural 7) |
| budget DWKP | 40 cases in two tests |
| budget real-process crash | 25 cases |
| approval registry | 34 cases, each once |
| approval registry real-process crash | 56 cases |
| approval hardening | 57 cases in 22 tests (component 54, end to end with a fake broker 3) |
| approver operations | 22 registry cases (component 15, end to end with a fake broker 7) |
| approver identities | 11 cases, four identities; revocation identities 9 cases, four identities; approver evidence 6 cases, three identities; cross-uid transport 7 cases |
| standing grants | 36 cases in 37 tests (component 19, end to end with a fake broker 13, isolated positive 2, structural 2); 24 DWKP cases |
| standing-grant identities | 13 cases, four identities |
| standing-grant real-process crash | 20 cases |
| orderly stop | 36 cases in 14 + 6 tests (component 21, in-process 6, real-process 9) |
| authority-security evals | 5 passed, 0 pending, 0 skipped, 0 not exercised |

`sandbox egress` ([150849724140](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724140)):
138 `real-oci` and 19 `in-process` cases, the five real-OCI `ledger-*`
cases among them. `sandbox workload`
([150849724379](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724379)):
152 cases (DWKP end to end 38, real OCI 114); production approval 7 cases
(real OCI, two identities); production hardening 11 cases (3 real OCI, 8
real production with nothing run, three identities). `evals`
([150849724034](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724034)):
24 passed, 0 not exercised -- `authority-security/peer-credential-check`
among them, the case M6.6's local run could not exercise.

None of these shows a production standing-grant creation, a positive host
approval consumption or an A2.

## 20. Release artifact separation

`release build` ([150849724369](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724369)):

> approval registry separation: 7 release artifacts, no test-only seam
> standing grant separation: 7 release artifacts, no test-only seam
> budget ledger separation: 7 release artifacts, no test-only seam

The approval scan names 13 test-only traces -- the fixture's
`with_authorized_launch` and `AUTHORIZED_LAUNCH` among them, M4d's
`with_test_approval` no longer -- and printed, for each of `direwolf`,
`dwk-sandbox-probe`, `dwk-sandbox-relay`, `dwkd-authority`, `dwkd-broker`,
`libdwkd_authority.rlib` and `protogen`, "none of 13 test-only traces". Its
positive control is the unit-test build: the scan refuses to count unless
that build holds every trace, so the hosted pass means it did; the hosted
log prints the release side, not a per-trace count of the control. M6.6's
local run counted 13 of 13 in the unit-test build. The fixture is reachable
through no production feature, request, variable or flag.

## 21. Dependencies and the integrated M5 gate

`dependencies` ([150849724399](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150849724399)):
both Cargo workspaces "advisories ok, bans ok, licenses ok, sources ok";
`pip-audit` "No known vulnerabilities found". RUSTSEC-2026-0620 remains a
reviewed exception, not fixed upstream (`curve25519-dalek` 4.1.3 through
`age`), kept in both deny files with `unused-ignored-advisory = "deny"`; its
removal is tracked in [issue #37](https://github.com/Onwcan/DireWolf/issues/37),
and the passing gate is not a fix. `Cargo.lock`, `fuzz/Cargo.lock`,
`uv.lock`, the `uv` and `uv-build` requirements, the allowlists, the action
pins and both deny files are unchanged by M6.6 and by this closeout.

`M5 gate` ([150856091220](https://github.com/Onwcan/DireWolf/actions/runs/49041797792/job/150856091220)):

> M5 gate: inventory verdict: COMPLETE: 14 bundles of run 49041797792 attempt 1 at 1a056810653b, each from its job on a GitHub-hosted runner, judged again
> attributed inventory: 680 of 680 cases judged again; not yet required: none (0 cases)
> M5e acceptance verdict: READY

The M5 inventory stays 680: the process evidence is not one of its
bundles. The gate's own `direwolf_evals check` of the `m5e-gate` and
`pending-kernel` suites gave 2 passed and 2 pending; pending is not passed.
The gate is unchanged.

## 22. Mutation evidence

Recorded in M6.6's report §28, local, 2026-12-12, and not re-run here: this
closeout changes documents, ADR metadata and status tests only.

| campaign | meaningful mutants killed |
|---|---:|
| host execution | 15 of 15 |
| approval registry | 38 of 38 |
| approval hardening | 22 of 22 |
| approver operations | 13 of 13 |
| taint | 2 of 2 |
| standing grants | 2 of 2 |
| | **92 of 92** |

The five affected campaigns ran the 77 of their mutants anchored in a file
M6.6 changed (approval registry, approval hardening, approver operations and
standing grants in `approvals.rs`; taint in `process.rs`). Zero
survivors, zero compile failures or timeouts counted, every file restored
and digest-checked.

Qualifications, kept:

- The first host campaign was interrupted at H02: F-02's release test,
  `state::process::tests::f02_a_run_release_waits_for_a_decided_host_launch`,
  waits for a host launch the mutant stops at the floor, and would have run
  to the stage's limit -- a TIMEOUT, never a kill. That run is not a
  successful campaign; its copy was discarded. The host stage now skips that
  one test (`--skip` in `_host_execution_stages`), and the completed re-run
  is the reported evidence. The F-02 test itself is unchanged and is still
  the concurrency campaign's detector (its `authority-unit` stage runs the
  whole library); it passed in `make test` and in `process broker` on CI
  #262. The concurrency campaign was not re-run on M6.6's code: that
  re-verification is M6.7's (§30).
- One equivalent mutant is documented, not counted: E1 (`permits()`
  accepting `Floor::ApprovalRequired`, which no build produces).
- **Anchors: 767**, each in its file exactly once across the 29 campaign
  tables, validated again on this closeout's tree.
- **The H15 record detector** -- the fixture compiled into every Linux build
  rather than Linux unit-test builds -- was applied again on this
  closeout's tree: the record test failed on it, and the file was restored
  to its digest.
- M6.5.1's 271 kills are predecessor evidence, not re-run in M6.6 and not
  added to the 92.

## 23. Code scanning

Read 2026-12-13 through the API, read-only: **86 open, 0 dismissed, 7
fixed** -- unchanged since M6.5's closeout. Every open alert's most recent
instance is at `1a05681`; **M6.6's analysis opened none**: the newest alert
is #93, created 2026-12-11 by M6.5.1's analysis. CodeQL rates all 86 at
security severity high: 55 `rust/cleartext-logging` (L), 22
`rust/cleartext-storage-database` (S), 8
`py/clear-text-logging-sensitive-data` (pL), 1
`py/clear-text-storage-sensitive-data` (pS).

By file (71 in test files, by path; 15 outside them):

| file | alerts |
|---|---|
| `crates/dwkd-authority/src/server/approver_tests.rs` | #67 L |
| `crates/dwkd-authority/src/server/mod.rs` | #43 L |
| `crates/dwkd-authority/src/state/approval_route_tests.rs` | #65 S, #66 L |
| `crates/dwkd-authority/src/state/budget_resource_tests.rs` | #86 S, #87 S, #88 S, #89 S, #91 L, #92 L |
| `crates/dwkd-authority/src/state/budget_route_tests.rs` | #78 S, #79 S, #80 S, #81 S, #82 S, #83 S, #84 S, #85 L, #90 S |
| `crates/dwkd-authority/src/state/grant_route_tests.rs` | #72 S, #73 S, #74 S, #75 L, #76 L, #77 L |
| `crates/dwkd-authority/src/state/hardening_route_tests.rs` | #68 S, #69 S, #70 L, #71 L |
| `crates/dwkd-authority/src/state/lookup_tests.rs` | #18 L |
| `crates/dwkd-authority/src/state/net_http/tests.rs` | #19 L |
| `crates/dwkd-authority/src/state/process/tests.rs` | #17 S, #20 L |
| `crates/dwkd-authority/src/state/secret_use/tests.rs` | #21 L |
| `crates/dwkd-authority/src/state/workload_route_tests.rs` | #14 S, #15 S, #22 L |
| `crates/dwkd-authority/tests/broker_foreign.rs` | #49 L |
| `crates/dwkd-authority/tests/process_foreign.rs` | #44 L, #50 L |
| `crates/dwkd-authority/tests/sandbox_agent.rs` | #23 L, #40 L |
| `crates/dwkd-authority/tests/sandbox_lifecycle.rs` | #24 L, #93 L |
| `crates/dwkd-authority/tests/sandbox_secret.rs` | #16 S |
| `crates/dwkd-authority/tests/sandbox_workload.rs` | #26 L, #27 L |
| `crates/dwkd-authority/tests/state_ownership.rs` | #25 L, #41 L, #42 L |
| `crates/dwkd-authority/tests/state_support/mod.rs` | #28 L |
| `crates/dwkd-authority/tests/transport_approver.rs` | #54 L, #55 L, #57 L |
| `crates/dwkd-authority/tests/transport_foreign.rs` | #51 L |
| `crates/dwkd-broker/src/egress/tests.rs` | #59 L |
| `crates/dwkd-broker/src/exchange/tests.rs` | #29 L, #30 L, #31 L, #32 L, #33 L, #34 L, #35 L |
| `crates/dwkd-broker/src/main.rs` | #45 L, #52 L, #64 L |
| `crates/dwkd-broker/src/peer/harness.rs` | #58 L, #60 L |
| `crates/dwkd-broker/src/process/tests.rs` | #46 L, #47 L |
| `crates/dwkd-broker/src/sandbox/identity_tests.rs` | #62 L |
| `crates/dwkd-broker/tests/sandbox_egress.rs` | #38 L |
| `crates/dwkd-broker/tests/sandbox_foundation.rs` | #63 L |
| `crates/dwkd-broker/tests/sandbox_secret.rs` | #36 L, #37 L |
| `crates/dwkd-broker/tests/sandbox_workload.rs` | #39 L, #48 L |
| `scripts/dw.py` | #1 pS, #2 pL, #3 pL, #4 pL, #5 pL, #6 pL, #7 pL, #8 pL, #9 pL |

Classification, as far as the record supports it:

- **Previously reviewed one by one:** none of the 86. Earlier closeouts
  recorded the categories and locations, not a triage of each.
- **New from M6.6:** none. #17, #20 (`state/process/tests.rs`) and #65, #66
  (`approval_route_tests.rs`) are older alerts in files M6.6 edited; their
  instances moved with the code.
- **Outside test files, by path (15):** `scripts/dw.py` (#1 to #9, the task
  runner, not shipped), the broker's `main.rs` (#45, #52, #64) and
  `peer/harness.rs` (#58, #60), the authority's `server/mod.rs` (#43), all
  from 2026-11-15 to 2026-11-20. None was assessed for exploitability here.
- **In test files (71):** a test path is not by itself evidence that an
  alert is harmless; none is classified a false positive.

No alert was dismissed, and none is called verified harmless. The triage of
every open alert is part of M6.7 (§30).

## 24. The owner's decisions OD-1 to OD-10

Accepted 2026-12-13 on the owner's authorization, after CI #262's evidence
and a reading of `1a05681`'s code against ADR-0086 §1-§17: `host_floor`
(the opt-in first, then `approvals::available(approvals::required(action,
false))`), `approvals::available` (`A1` alone), the floor applied to
`process.exec` alone (status and kill `NOT_APPLICABLE`), the fixture's
`cfg`, exactness and scope, the audit fields, TX085-TX088. No contradiction
was found and no decision was altered. The summary, §1, §5 and §9 of the
record were worded more exactly where they read wider than the code: the
released public route launches nothing on the host (tests and the broker's
own suites do execute); the classification adds no approval requirement to
status, kill or any other route; a path replaced and bytes changed in place
are different events.

| | accepted contract | checked against |
|---|---|---|
| OD-1 | the shared `approvals::required` and the one `approvals::available`; every host launch A2; A2 unavailable in M6; policy cannot lower the floor; no second classifier, no production A2 constructor, no A1 for A2; no new requirement for status, kill or other routes | §6, §8; `host_floor`; TX086; H02-H06 |
| OD-2 | `--allow-host-execution` necessary, never an approval, never implied by a shipped profile; decided first; policy `ALLOW` cannot satisfy the floor | `released-opted-out`, `shipped-balanced`, `released-opted-in`; H01, H07, H13 |
| OD-3 | binding v1 and its 13 members; the host candidate's executable path and SHA-256, ordered argv, `host` profile and the other members; cwd identity, policy revision, tenure, stream limit and `BASE` checked outside the encoding; no actionable host binding today; binding v2 reviewed before any positive host approval can be spent | §12; the binding test |
| OD-4 | drift at two boundaries; a fresh resolution and hash per invocation; path replacement distinct from byte modification; the residual trust in the final hash-to-exec interval kept | §13 |
| OD-5 | the blanket stand-in removed; the exact-launch fixture, Linux unit-test builds alone, one path, digest and argv, cleared on return or panic, below the opt-in, policy and capability; not an A2 producer | §10, §11, §20; TX085; H10-H15 |
| OD-6 | no spendable approval read, no host request, no approval, grant or budget consumed, no intent, `LAUNCHING` row or dispatch after a refusal; the audit commits; a future enablement spends atomically with its intent, not built | §15; TX087 |
| OD-7 | the two routes distinct; no fallback; unknown preparation never the host; no cross-environment reuse; internal OCI paths and trusted teardown kept | §17; TX088 |
| OD-8 | option (b): Landlock deferred, not implemented, no dependency added | §25 |
| OD-9 | store schema 19, DWKP, private protocol 12, approver protocol 1, binding v1, the shipped packs, the flags and the dependency set unchanged; the wire's refusals kept; `host_floor` and `assurance_required` on record, the latter never a level provided; no schema 20, no protocol 13 | §9 |
| OD-10 | the hosted evidence: 154 process cases, six cross-UID cases, twelve production-floor refusals, pinned outcomes, the fixture's tests, the violation fixtures, the mutation record, seven release artifacts, three platforms -- **all met** on CI #262 | §4-§8, §20, §22 |

## 25. OD-8: Landlock, option B

**LANDLOCK: DEFERRED; NOT IMPLEMENTED. ADR-0070 OD-D: REVIEWED;
UNRESOLVED.**

What the record evaluated: the `landlock` crate 0.4.8 (MIT or Apache-2.0),
which names `enumflags2` 0.7, `libc` 0.2.186 and `thiserror` 2.0 in its
manifest; read against the current lockfile it would add about five crates
(`landlock`, `enumflags2`, `enumflags2_derive`, `thiserror` 2.x,
`thiserror-impl` 2.x -- a second `thiserror` major family), and it wraps the
system calls in its own `unsafe`. **These observations came from manifest
inspection, not a Cargo resolution or a dependency audit.** The locked
`rustix` 1.1.6 and `nix` 0.31.3 expose no safe Landlock interface, and the
workspace forbids new `unsafe`.

The local WSL2 kernel (6.18.58.1) answered Landlock ABI 7 to the version
query. That is feature detection only: no ruleset was installed, no
confined target executed, no enforcement verified, and no hosted runner
measured.

The owner accepted deferral, **not unconfined host execution**. Before any
decision enables a production host launch:

1. a dedicated, reviewed confinement decision;
2. review and approval of the required dependency or another safe
   mechanism;
3. its exact resolved dependency closure and security checks;
4. an explicit Landlock rights and ABI contract;
5. enforcement at the broker's launch boundary;
6. no silent fallback to unconfined execution;
7. real confined-target tests;
8. hosted enforcement evidence;
9. a separate owner decision enabling the host capability.

ADR-0086 §14's ruleset is a contract for that future work, not a built
property. Landlock would not block all networking or make the host a
sandbox. ADR-0070 is not accepted as a whole, and its OD-D is not resolved.
No dependency is authorized by this closeout.

## 26. ADR-0086 accepted; inventory and digests

| | before | after |
|---|---:|---:|
| records (0000-0086) | 87 | 87 |
| Accepted | 70 | **71** |
| Proposed | 13 | **12** (0051, 0060-0061, 0065-0066, 0068-0074) |
| Superseded | 4 | 4 (0001, 0002, 0007, 0057) |
| `accepted.sha256` entries | 74 | **75** |

`dwcheck adr --record` rewrote the manifest from the records on disk and
added one line, ADR-0086's, after the 74 earlier entries, which are byte
for byte as they were; no accepted ADR's body changed and no digest was
regenerated to hide a change. ADR-0086's status line, its acceptance notes
on each decision and its evidence section record the acceptance. The index
records ADR-0086 as refining ADR-0045 §§2 and 23 -- a refinement, not a
supersession -- and building on ADR-0078, ADR-0079, ADR-0080, ADR-0084,
ADR-0085, ADR-0064, ADR-0083 and the Proposed ADR-0070; ADR-0045's row no
longer says "(Proposed)". No other Proposed record was accepted, and no
record 0087 exists.

## 27. Review provenance and governance

CONTRIBUTING.md's rule is unchanged: a change to `crates/dwkd-authority/`,
`crates/dwkd-broker/` or `crates/dwk-proto/` requires a reviewer other than
its author; SECURITY.md says the same. The facts:

- `1a05681` changed the authority and was committed to `main` with no
  review by another person recorded.
- Its review is the implementer's own, AI-assisted and adversarial (M6.6's
  report §27: R-1 to R-3, each corrected before the commit). **That is not
  an independent human review.**
- The repository has one maintainer.

**The decision (2026-12-13).** The sole maintainer directs that M6.6 closes
now, with the independent human review deferred, not performed. It covers:

- the authority implementation at
  `1a056810653b31a5f7a9dfeec06b43d5bf6b3214`;
- this acceptance and closeout package.

It is not:

- a review, by the maintainer, the implementer or the AI-assisted process;
- an extension of M6.3's, M6.4's or M6.5's variance, which named their own
  revisions alone;
- an exemption for any later change: M6.7 and every later change to the
  authority, the broker, the protocol or a dependency of authority code
  still need a reviewer other than the author;
- a CI evidence exception: every technical requirement stands and was met
  (§4-§22);
- a change to CONTRIBUTING.md, SECURITY.md, CI or any repository setting.
  None is changed.

**Compliance: not met.** For `1a05681` the rule's requirement stands and is
unmet; the closure is a recorded variance for that revision. What would
meet it: a reviewer other than the author reviews the authority change, with
this closeout, the report and ADR-0086, and the review is recorded -- when a
qualified reviewer is available, and before any claim of stronger assurance
or production readiness. The review package -- the report, the record, the
evidence and this closeout -- is kept.

## 28. Limitations kept

M6.6's closure does not deliver every future host capability. Still
unavailable:

- an A2 presence factor;
- production host-local execution;
- positive host approval consumption;
- Landlock confinement;
- production local-environment execution;
- production standing-grant creation and consumption;
- positive ordinary broad-scope approvals;
- native Windows or macOS host process execution;
- host process budget integration.

The future sequence, each step its own decision:

1. a separate, reviewed A2 presence-factor contract;
2. real trusted presence verification;
3. the exact host approval binding reassessed, binding v2 if needed;
4. host approval consumption atomic with the effect intent;
5. a reviewed Landlock dependency and enforcement decision (§25);
6. the confinement built, with hosted evidence;
7. an explicit decision enabling the host capability;
8. positive and adversarial production evidence.

Their scheduling is a later owner decision; none is assigned to M7 or any
other milestone here. An A2 factor alone would not enable host execution:
the opt-in, identity, policy, capability, confinement and exact
consumption requirements all still apply.

Also kept: the broker trusts the authenticated authority's decision and
verifies no approval; RUSTSEC-2026-0620's exception (§21); the 86 open
alerts (§23); the independent review (§27); F-05's identity limitation;
F-12's artifact capture (M8); F-17's and F-18's contracts; the casefold
evidence qualifications; the shared-kernel and per-tunnel mediation
residuals; protocol 13 deferred; M5e.2's issue-tracked partial completion.
These are scope and architecture, not failed evidence.

## 29. M6.6's closure

| condition | state |
|---|---|
| M6.6 implemented | done: `1a05681` |
| a hosted run with every job passed, at its code | **done**: CI #262, 33 of 33, attempt 1 |
| the named hosted evidence (§5-§21) | done |
| ADR-0086 decided, its digest recorded | **done**: accepted, OD-1 to OD-10, OD-8 option (b); 75 digests |
| the dependency gate | passing (§21) |
| the mutation review | 92 of 92 meaningful mutants, local, with §22's qualifications |
| an independent review, recorded | **not performed**; the sole maintainer's decision (§27) |
| this closeout's own CI | pending its commit and push |

**M6.6 is closed by the sole maintainer's decision.** Its engineering exit
-- wired and shown to deny -- is complete and its hosted technical evidence
verified; its governance compliance is not met (§27). No M6.6.1 is created.
M6 itself is not complete.

## 30. M6.7's entry: adversarial verification

**M6.7 is the next engineering task.** It starts after this closeout is
committed and its CI passes, on the owner's authorization. Nothing of it is
started here.

The plan's scope ([M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md),
"M6.7 -- adversarial verification and closeout"): replay and substitution;
file, DNS, executable and environment drift; revocation and crash recovery;
parent-child laundering within the hierarchy M6 has (profiles and runs);
standing-grant widening; budget amplification; approval fatigue; an agent's
self-approval; every ROADMAP M6 acceptance item mapped to a hosted evidence
line; every NOT EXERCISED case listed and never counted; a final review; the
owner's closure.

### The twelve invariants

Levels: *released* (the shipped daemons), *real OCI*, *real process* (a real
broker or a real crash), *identities* (separate OS users), *fake broker*
(the real authority and store, a recording broker), *component*,
*structural* (database, start-up or source rules), *isolated positive* (a
test-build-only path).

| # | invariant | accepted contract | production source | current tests and hosted evidence | level | M6.7 must verify |
|---|---|---|---|---|---|---|
| 1 | the runtime is never an approver | ADR-0067 §4, ADR-0077 §4, ADR-0081 | `server/approver.rs`, `server/peer.rs`, `dwk-proto` | `transport_approver`: approver evidence 6 cases, three identities; approver identities 11, four identities (`authority boundary`) | identities | an agent's self-approval end to end; genuine runtime-identity refusal on every approver operation |
| 2 | the approved action is immutable | ADR-0079, ADR-0080 | `state/binding.rs`, `state/approvals.rs` | binding tests; approval registry 34 cases; the host-candidate binding test | component, fake broker | file, DNS, executable and environment drift on every approvable route; the facts outside binding v1 (§12) |
| 3 | an approval is not transferable | ADR-0079, ADR-0080 | `state/approvals.rs` | registry cases (other run, principal, resource); `m6-6-genuine-a1-approval-not-host` | fake broker | substitution across runs, sessions and environments; A1-to-A2 laundering; parent-child laundering among profiles and runs |
| 4 | single use is transactional | ADR-0080, ADR-0064 | `state/approvals.rs`, `state/gate.rs`, `state/crash.rs` | approval registry crash 56 real-process cases; registry concurrency in `make test` | real process | concurrent spenders under every ending; migration and crash recovery at schema 19 |
| 5 | revocation is authoritative | ADR-0082, ADR-0084 (activation fence), ADR-0064 | `server/approver.rs`, `state/approvals.rs`, `state/grants.rs` | hardening 57 cases; revocation identities 9, four identities | fake broker, identities | revocation racing a spend; revocation across restart and crash recovery |
| 6 | obligations are enforceable | ADR-0076, ADR-0045 | each route's keeper (`state/process.rs`, `state/workload.rs`, `state/net_http/plan.rs`, ...) | `network-deny-obligation`, `workspace-exec-hygiene-obligation` (`OBLIGATION_UNENFORCEABLE`), `max-output-bytes-1024`; workload obligations (real OCI) | fake broker, real OCI | each kept obligation enforced in each environment; none reported kept that is not |
| 7 | displayed content cannot make authority | ADR-0081 | `crates/direwolf-cli/src/approve`, `server/approver.rs` | trusted client 27 tests; approver protocol 12 tests | component | adversarial display content (escapes, look-alikes, agent prose) against the trusted client |
| 8 | unattended stays `DENY` | ADR-0078, APPROVALS.md §8 | `policy/` packs, `state/approvals.rs` | `shipped-power` (`deny-approval-needed-when-unattended`); fatigue cases in the hardening evidence, expiry in the registry's | released, fake broker | unattended across every route; expiry distinct from denial; fatigue enforcement |
| 9 | standing grants never widen | ADR-0084 | `state/grants.rs`, `state/grant_match.rs` | 36 cases (isolated positive 2), 24 DWKP, 13 identities, 20 crash | isolated positive, structural, identities | widening attempts; test-only grant authority kept out of release (separation) |
| 10 | budgets subtract | ADR-0085 | `state/budget.rs` | 50 cases (isolated positive 11), 40 DWKP, 25 crash, five real-OCI `ledger-*` | real OCI, real process, isolated positive | amplification; exact-bound spend integrity; test-only child budgets kept out of release |
| 11 | host-local execution stays disabled | ADR-0045, ADR-0078, ADR-0086 | `state/process.rs` (`host_floor`), `state/approvals.rs` (`available`) | 12 production-floor refusals; 16 M6.6 cases; six cross-UID; TX085-TX088 | released, fake broker, identities | F-02's concurrency campaign on M6.6's code; environment-identity substitution; A1-to-A2 laundering; the fixture's release separation |
| 12 | assurance is never overstated | ADR-0078, ADR-0086 §13, ADR-0069 | `state/approvals.rs`, `state/process.rs` (audit), the broker's sandbox identity | `runtime-assurance-claim-refused`; `assurance_required` on record; `landlock_is_never_counted_as_confinement`; the parser's refusal of a Landlock claim | released, component | every audit field and report against overstatement; NOT EXERCISED never counted |

Residual risks M6.7 inherits: the broker trusts the authority's decision;
the trusted hash-to-exec interval; facts outside binding v1; Landlock
absent; test-build-only positive paths (grants, child budgets, the
fixture) proven by separation scans, not by production use; the 86 open
alerts; the review not performed.

### Specific follow-ups

- **F-02 concurrency**: re-run the concurrency campaign on M6.6's code; the
  host stage's `--skip` stays disclosed, and the F-02 test stays the
  concurrency campaign's detector.
- End-to-end interactions across approvals, ownership, taint and budget
  spending in one run.
- Environment-identity substitution between host and sandbox profiles.
- A1-to-A2 laundering through any route, record or decoder.
- Genuine runtime-identity refusal on every approver operation.
- Approval-fatigue enforcement (the per-run rate and the third denial).
- Test-only standing-grant and child-budget authority: separation in every
  release artifact.
- Exact-bound spend integrity across the ledger's three sources.
- Migration and crash recovery at schema 19.
- Release separation across every authority fixture (approval, grant,
  budget, the exact-launch fixture).
- The triage of all 86 open code-scanning alerts, none dismissed without a
  recorded reason.
- The current dependency and advisory status, RUSTSEC-2026-0620 included.

Scope is kept: no production child hierarchy is built to test laundering,
no A2 is built to obtain a positive host case, and M6.7's campaign is not
run here.

## Final status

```
BASELINE REVISION: 1a056810653b31a5f7a9dfeec06b43d5bf6b3214
BASELINE BRANCH: main

M6.5 FINAL CLOSEOUT: PRESERVED
M6.6 IMPLEMENTATION REVISION: 1a05681
PRODUCTION SOURCE IDENTITY: 1a05681's, unchanged by this closeout

CI #262: SUCCESS
CI #262 ATTEMPT: 1
CI REQUIRED JOBS: 33/33
CODEQL PUSH #70: 4/4

LINUX RUST: 1999 PASSED
LINUX PYTHON: 2429 PASSED
WINDOWS RUST: 1101 PASSED
WINDOWS PYTHON: 2367 PASSED
MACOS RUST: 1164 PASSED
MACOS PYTHON: 2383 PASSED
CI REQUIREMENTS: UNCHANGED
MACOS EXCEPTION CREATED: NO

PROCESS EVIDENCE: 154/154
CROSS-UID EVIDENCE: 6/6
RELEASED PRODUCTION HOST DENIAL: 12/12
PRODUCTION HOST BROKER CONTACTS: ZERO
RELEASE ARTIFACT SEPARATION: 7/7

SHARED A2 CLASSIFIER: VERIFIED
OPERATOR OPT-IN: PRESERVED
POLICY ALLOW NON-BYPASS: PRESERVED
A1 HOST APPROVAL: DENIED
STORED ASSURANCE LABEL AS AUTHORITY: REFUSED
HOST APPROVAL REQUEST CREATION: UNAVAILABLE
HOST APPROVAL CONSUMPTION: NOT IMPLEMENTED
RUNTIME SELF-APPROVAL: DISABLED

EXACT-LAUNCH TEST FIXTURE: TEST-ONLY
LEGACY BLANKET APPROVAL STAND-IN: REMOVED
EXECUTABLE IDENTITY: VERIFIED
ENVIRONMENT IDENTITY: VERIFIED
DESCRIPTOR RE-PROOF: PRESERVED
SANDBOX TO HOST ESCALATION: REFUSED
HOST PREVIEW NON-AUTHORITY: PRESERVED

BUDGET LEDGER: 50/50
BUDGET DWKP: 40/40
BUDGET REAL-PROCESS CRASH: 25/25
APPROVAL REGISTRY CRASH: 56/56
STANDING GRANT CRASH: 20/20
ORDERLY SHUTDOWN: 36/36
AUTHORITY SECURITY EVAL: 5/5
DEPENDENCY SECURITY: PASS
M5 INTEGRATED GATE: READY
M5 EVIDENCE BUNDLES: 14
M5 ATTRIBUTED INVENTORY: 680/680
M5 EVALS: 2 PASSED, 2 PENDING

HOST EXECUTION MUTATIONS: 15/15 HISTORICAL
AFFECTED MUTATIONS: 77/77 HISTORICAL
TOTAL M6.6 MUTATION KILLS: 92/92 HISTORICAL
EQUIVALENT MUTANTS: 1 DOCUMENTED
MUTATION ANCHORS: 767, EACH EXACTLY ONCE
F-02 CONCURRENCY DETECTOR: PRESERVED
F-02 FINAL RE-VERIFICATION: M6.7 HANDOFF

ADR-0086: ACCEPTED (OD-1 TO OD-10; OD-8 OPTION B)
ACCEPTED DIGEST ENTRIES: 75 (1 NEW; 74 PRESERVED)
LANDLOCK: DEFERRED; NOT IMPLEMENTED
ADR-0070 OD-D: UNRESOLVED
STORE SCHEMA: 19
PRIVATE BROKER PROTOCOL: 12
APPROVER PROTOCOL: 1
APPROVAL BINDING: V1

INDEPENDENT HUMAN REVIEW: DEFERRED; NOT PERFORMED
SOLE-MAINTAINER DECISION: M6.6 CLOSED; VARIANCE FOR 1a05681 ONLY
GOVERNANCE COMPLIANCE: NOT MET
GLOBAL REVIEW POLICY: UNCHANGED

A2 PRESENCE FACTOR ENABLED: NO
PRODUCTION HOST EXECUTION ENABLED: NO
PRODUCTION LOCAL ENVIRONMENT ENABLED: NO
PRODUCTION STANDING GRANT CREATION ENABLED: NO
PRODUCTION STANDING GRANT USE ENABLED: NO
POSITIVE HOST APPROVAL CONSUMPTION: NOT IMPLEMENTED
SECURE HOST-LOCAL EXECUTION FULL PRODUCT CAPABILITY: NOT COMPLETE

M6.6 HOST APPROVAL BOUNDARY: WIRED AND SHOWN TO DENY
M6.6 HOSTED VERIFICATION: COMPLETE
M6.6 FORMAL ENGINEERING CLOSEOUT: CLOSED BY SOLE-MAINTAINER DECISION; INDEPENDENT REVIEW NOT PERFORMED
M6.6.1 CREATED: NO
CLOSEOUT COMMIT HOSTED CI: PENDING

M6.7 IMPLEMENTATION STARTED: NO
FULL M6 MILESTONE CLOSED: NO
NEXT ENGINEERING TASK: M6.7 ADVERSARIAL VERIFICATION AND CLOSEOUT
```
