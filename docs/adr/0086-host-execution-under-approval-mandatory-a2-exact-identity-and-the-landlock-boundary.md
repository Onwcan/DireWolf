# ADR-0086: Host execution under approval -- mandatory A2 assurance, exact executable and environment identity, fail-closed launch authority and the Landlock boundary

**Status:** Accepted · **Date:** 2026-12-12 (built for M6.6 on `161fec2` and committed as `1a05681`; local evidence in [M6_6_IMPLEMENTATION](../M6_6_IMPLEMENTATION.md); hosted-verified by CI #262 (run 49041797792) at `1a05681` -- 33 of 33 jobs in its first attempt, `make test` on Linux, macOS and Windows; in `process broker`, 154 process cases, the 12 released production-floor refusals among them, each with zero broker contacts, and six cross-UID cases across three identities; in `release build`, seven artifacts with no test-only seam; CodeQL Push #70, 4 of 4; accepted 2026-12-13 on the owner's authorization, OD-1 to OD-10, OD-8 as its option (b); no host launch is enabled and Landlock is not implemented) · **Builds on:** [ADR-0045](0045-m4d-process-execution-broker.md) (the host floor, the launch contract, descriptor-bound execution), [ADR-0078](0078-approval-assurance-which-classes-need-a2-and-the-presence-factor.md) (host execution is A2; A2 classes stay `DENY` until a verified presence factor exists; M6 does not enable host execution), [ADR-0079](0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md) (the binding v1: an executable by path and SHA-256, the argv in order, the environment), [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) (a use spent in its effect's intent transaction), [ADR-0084](0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md) (no standing grant is created without A2), [ADR-0085](0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md) (host `process.exec` is no ledger consumer), [ADR-0064](0064-f02-authority-endings-serialised-with-decided-effects.md) (endings serialised with decided effects), [ADR-0083](0083-the-authoritys-orderly-stop.md) (the orderly stop), [ADR-0070](0070-adr-0069-decisions-host-vantage-required-lsm-and-what-stays-deferred.md) (Proposed; its OD-D kept Landlock with host execution) · **Refines:** ADR-0045 §2 and §23 (what the floor's second condition is, now that approvals exist) · **Leaves unchanged:** DWKP and every runtime operation (`ProcessDecisionReason` included), private broker protocol 12, approver protocol 1, the approval binding v1, store schema 19, the shipped packs, every flag, the dependency set, ADR-0078's accepted decisions

> **A host `process.exec` passes the floor only with the operator's opt-in
> and a verified approval of that exact launch at A2 -- and since no build
> can verify A2, the released public route launches nothing on the host.**
> The floor asks
> ADR-0078's one classifier for the level the launch needs (every host
> action is A2) and one availability decision whether that level can be
> verified (A2: never, for want of a presence factor). Neither policy, a
> stored label, an A1 approval, a standing grant, a budget, a preview nor a
> flag changes that answer. A denial leaves no request, intent, `LAUNCHING`
> row, approval use, grant use, charge or broker contact. M4d's test-only
> blanket stand-in is replaced by a test-build fixture bound to one
> executable, its bytes and one argv. Landlock is **not implemented**: it
> needs a reviewed dependency, and OD-8 defers it to a decision of its own,
> required before any decision that enables a host launch. Isolated tests
> still execute processes -- the broker's own suites run real targets from
> a checked descriptor, and the authority's Linux unit tests pass the floor
> through the fixture against a fake broker -- and neither is the public
> authorization route or an approval.

## Context

ADR-0045 put a floor in front of every host launch: the operator's opt-in,
then a per-invocation approval -- "so that no production build launches
anything before M6". Its production code expressed the second condition as
a function answering `false` in every non-test build, and its unit tests
passed the floor through a thread-local that approved **every** launch the
test made. M6 has since built approvals: ADR-0078 classifies host execution
as A2 and keeps every A2 class `DENY` until a presence factor exists;
ADR-0079 defines what an approval binds; ADR-0080 records requests and
spends uses atomically with their effect's intent, for sandboxed A1 launches
alone. The host floor never consulted any of it: it was correct because it
was a constant, not because it asked the approval architecture anything.

The M6 plan's M6.6 row asks for the floor "wired to approvals, with
executable and environment identity at use", and its exit under ADR-0078 §3:
**wired and shown to deny; host execution is not enabled.** ADR-0070 OD-D
deferred Landlock to this host execution.

Facts that constrain the decision:

1. **The classifier exists.** `approvals::required` returns A2 for
   `Environment::Host` (any verb), `secret.use`, `fs.delete` and a
   credential-bearing launch; every process verb's canonical action is
   `Environment::Host`.
2. **No presence factor exists**, and ADR-0078 OD-3 keeps it out of M6.
3. **The registry is sandbox-only.** `approvals::consider` returns nothing
   unless the action needs A1, its scope is `exact_action` and a measured
   sandbox exists; a request is never recorded for an A2 class.
4. **The wire's reasons are closed.** `ProcessDecisionReason` (DWKP v3) has
   `HOST_EXECUTION_DISABLED` and `APPROVAL_REQUIRED`; ADR-0078 §2 allows the
   existing denial until the route names an assurance reason.
5. **Landlock cannot be installed with the locked dependencies.** Neither
   `rustix` 1.1.6 nor `nix` 0.31.3 exposes the Landlock system calls; the
   workspace forbids `unsafe`; no Landlock crate is in either lockfile.

## Decision

### 1. The shared host assurance classification

The host floor asks `approvals::required(action, false)` for the level the
launch needs -- the classifier ADR-0078 §1 accepted, unchanged, and no other.
A second classifier anywhere is refused structurally (TX086). Every host
action is A2; a policy may only raise a level, never lower it. The floor
applies to `process.exec` alone: `process.status` and `process.kill` act
on a process the authority launched and need no approval (ADR-0045), and
the classification adds no approval requirement to them or to any other
route.

### 2. Operator opt-in

The opt-in (`--allow-host-execution`, the activation's
`security.allow_host_execution`) is decided first and is necessary, never
sufficient: without it the floor is `HOST_EXECUTION_DISABLED` whatever the
policy, the capability, an approval, a budget, the profile or the
executable. It is never an approval, has no default of true, and no shipped
profile implies it.

### 3. Policy `ALLOW` and the floor

The floor is independent of policy: a host `process.exec` that policy
allows outright is still denied at the floor. A launch is permitted only
when the capability gate, the policy gate (with every obligation kept) and
the floor all pass. A denial's reason keeps ADR-0045 §3's order -- an
unevaluable input, the opt-in, policy, the capability, the obligations, the
approval -- so a hard policy denial is never reported as an approval
question.

### 4. The exact per-invocation approval

The floor's second condition is now: **a verified approval of this exact
launch, at the level the classifier gives.** "Exact" means ADR-0079's
binding of the host candidate (§7). There is no scope wider than one
invocation for a host launch, and no standing grant covers one (ADR-0084
§12: none is created without A2).

### 5. Verified presence is unavailable

`approvals::available(level)` is the one decision whether a level can be
verified: A1 by the approver endpoint, **A2 never**. The host floor is its
one caller (TX086). With the opt-in present the floor is therefore
`ASSURANCE_UNAVAILABLE` for every host launch, in every build -- only §6's
fixture, in Linux unit-test builds, lifts that answer after the floor, for
one named launch -- and nothing is asked of an approver, no approval or standing grant is read or spent, no
budget is charged, no intent is recorded. No constructor makes A2 from a
uid, a password, a flag, a variable, a row, a label, a command-line option,
a test switch, a budget or a grant. A stored approval -- labelled A1 or A2
-- is a row, not a verified factor, and the host route reads none (TX087).

`Floor::ApprovalRequired` remains the floor's answer for a level that could
be verified without an approval; no build reaches it today, and the
mutation review records that as an equivalent (E1).

### 6. The M4d test stand-in

M4d's `TEST_APPROVAL`, `with_test_approval` and the production `approved()`
constant are **removed**. The authority's Linux unit-test builds carry one
fixture instead, `process::authorized::with_authorized_launch`: a stand-in
for a verified A2 approval of **one** launch -- one executable by its
canonical path and the SHA-256 of its bytes when the fixture is installed,
and one argv in order -- cleared when its scope ends by return or panic,
and able to pass only a launch the real floor stopped at
`ASSURANCE_UNAVAILABLE` (never one the opt-in stopped, never one policy or
the capability denied). It is `#[cfg(all(test, target_os = "linux"))]`, has
no feature, variable or flag, is named by the process tests alone (TX085)
and is absent from every release artifact (the separation scan). It proves
the durable machinery after the floor, against a fake broker; it proves
nothing about approvals.

### 7. Canonical executable binding

A host launch's candidate binding is ADR-0079's thirteen-member binding v1,
unchanged: `resource_identity` the executable by canonical path and SHA-256;
`canonical_args` the checked argv in order; `environment_profile`
`{"kind":"host"}`; `workspace` the run's workspace and its root's identity;
`agent`, `requester`, `taint_level`, `privacy_class`, `scope` and the kept
`obligations` as for every binding. Facts the binding does **not** encode
are named so and checked elsewhere: the working directory's `(device,
inode)` (re-proved through its descriptor, ADR-0045 §9), the policy
revision and the lease tenure (re-read in the launch's transaction), the
effective stream limit (from the kept obligations) and the `BASE`
environment (fixed by the protocol). No route builds a host binding today:
a binding is built only for a request, and no host request is recorded
(§5). No member or schema version is added.

### 8. Environment identity

Four things are kept apart: the canonical action's `Environment::Host`
(what the classifier reads); the process's `ExecEnvironment::Base` (the
environment the broker builds from nothing, ADR-0045 §10); the binding's
`environment_profile` (`host`, never a sandbox's measured assurance); and a
sandbox's identity, which a host action never claims. The host environment
is authority-owned and carries no container or VM isolation claim. No
runtime-supplied variable reaches a target.

### 9. Drift, at its two boundaries

- **Before authorisation:** an approval of identity A is not an approval of
  identity B. The binding differs for other bytes at the same path, another
  path with the same bytes, or the same arguments in another order or
  count; the test fixture likewise passes only its own path, bytes and argv,
  and new bytes at its path after installation are another executable.
  Every invocation resolves and hashes its executable afresh: a preview's
  hash is never reused.
- **After hand-off:** the broker executes only the descriptor the authority
  checked, re-proved (identity, mode, ownership, size, ELF, SHA-256) and run
  by `execveat(fd, "", ..., AT_EMPTY_PATH)` (ADR-0045 §9, races R1-R9).
  Two events are kept apart. A **path** replaced, renamed or deleted after
  the hand-off substitutes nothing: the descriptor, not the name, is
  executed, and the checked object runs. The checked object's **bytes**
  changed in place, or its mode changed, before the broker's re-proof are
  refused by that re-proof (`DIGEST_MISMATCH`, `EXECUTABLE_UNTRUSTED`), and
  nothing runs. The residual trust in a principal able to modify a trusted
  executable's bytes in the final interval between the re-proof and the
  exec is unchanged, and nothing here is a claim against a malicious
  trusted authority or root.

### 10. Approval and intent atomicity

Today a host denial commits only its audit record. When a verified A2
producer exists, an authorised host launch must spend its exact approval in
the same transaction as its intent, every guard read again there, as
ADR-0080 does for a sandboxed launch -- a requirement on the future
enablement, not a path built now. No positive host consumption exists, and
the approval-use schema is unchanged.

### 11. No sandbox-to-host escalation

The host route (`process.exec` v3) and the sandboxed route (`process.exec`
v5, ADR-0052) are separate operations with separate plans; neither falls
back to the other, a failed or unknown environment never becomes the host,
and an approval decided for a sandboxed launch -- whose binding names the
sandbox -- is never read by the host route (§5). The broker's internal OCI
management keeps its own authorisation paths and is not subject to the host
floor.

### 12. Authority endings and cleanup

Unchanged: the floor is decided inside the existing ADR-0064 effect gate and
transaction; no gate is held across a human interaction (none exists); run
release, ownership revocation, lease release or takeover, a policy
activation change, a new incarnation and the orderly stop's cutoff end
authority as before. The trusted teardown of a process -- the broker's
supervision, process-group kill and restart orphan cleanup -- never asks
for an approval, and no cleanup path launches anything.

### 13. Refusal and audit vocabulary

The wire is unchanged: an opted-out launch is `HOST_EXECUTION_DISABLED`, an
opted-in one `APPROVAL_REQUIRED`. The decision's audit record (`tool.denied`
or `tool.previewed`) names the floor -- `host_floor`
`HOST_EXECUTION_DISABLED`, `ASSURANCE_UNAVAILABLE`, `APPROVAL_REQUIRED`,
`PASSED` or `NOT_APPLICABLE` -- and, for a launch, `assurance_required` from
the classifier (`A2`): the level asked for, never a level verified. A new
public reason (`APPROVAL_ASSURANCE_UNAVAILABLE`, ADR-0078 §2) is left to a
protocol change of its own.

### 14. Landlock

**Not implemented** (Option B). The blocker is exact: the locked `rustix`
1.1.6 and `nix` 0.31.3 have no Landlock interface, `unsafe` is forbidden
workspace-wide, and the evaluated candidate -- the `landlock` crate (0.4.8,
MIT or Apache-2.0, published by the Landlock project) -- names `enumflags2`
0.7, `libc` 0.2.186 and `thiserror` 2.0 in its manifest: read against the
current lockfile (not resolved by Cargo), it would add `landlock`,
`enumflags2`, `enumflags2_derive`, `thiserror` 2.x and `thiserror-impl` 2.x
to the broker's closure, beside the locked `thiserror` 1.0.69 (its `libc`
requirement is met by the locked 0.2.189), and it wraps the system calls in
its own `unsafe`. That is a
dependency decision (OD-8), not incidental work. The contract it would
implement, when decided:

- **where:** the broker's launch helper, after `no_new_privs` and the
  descriptor re-audit, before `execveat`; never the authority, never the
  OCI path or the exchange worker;
- **what:** the workspace root read-write as the run's workspace setting
  allows, the toolchain read-only (the executable's own directory chain
  and the dynamic loader's), nothing else; from ABI 4, no TCP bind or
  connect; from ABI 6, scoped signals and abstract sockets;
- **how it fails:** the ABI detected first; a required right the kernel
  cannot enforce refuses the launch (`UNSUPPORTED`), never an unconfined
  fallback; a ruleset that does not install refuses the launch;
- **what it is not:** an approval, a presence factor, a replacement for the
  broker, capabilities, seccomp or a sandbox, or a container isolation claim;
- **evidence it would need:** a real confined target in an isolated test,
  refused each forbidden access, per ABI the runner offers, hosted.

Observed, not relied on: the local WSL2 kernel (6.18.58.1) answers
Landlock ABI 7 to `landlock_create_ruleset`'s version query; that is a
kernel feature, not a ruleset installed, and no hosted runner was measured.
ADR-0070 OD-D is reviewed here and **not resolved**; ADR-0070 is not
accepted by this record.

### 15. Architecture boundaries

Four rules join the boundary set: **TX085** -- a passed floor and the
exact-launch fixture are named only by the process module and its tests;
**TX086** -- only the host floor asks whether an assurance is available;
**TX087** -- the host route's module names no approval request, use,
standing grant, budget spend, grant match or registry decision; **TX088** -- the sandboxed route's modules (its plan,
operations, egress and the environment it prepares) name nothing of the host
process route. TX020 (the
authority runs nothing), TX021-TX023 (the launch helper alone executes),
TX062/TX068 (approval writes), TX077-TX084 and RS006 stand; no dependency
and no `unsafe` is added.

### 16. Required evidence

- **Production floor (released daemons):** opted out; opted in under host
  `ALLOW` (`ASSURANCE_UNAVAILABLE`, `A2` on record); a host
  `REQUIRE_APPROVAL` policy with an approver endpoint attached (no request);
  preview; replay after a restart of both daemons; a held budget charged
  nothing; the shipped profiles; status and kill of an invented process --
  each with zero broker connections and no process rows.
- **Fake broker (authority state machine):** the classifier and the
  availability decision reached; stored A1 and A2-labelled approvals ignored
  and unspent; a genuine A1 approval decided on the approver path refused
  for the host launch and then spent by its own sandboxed launch; the
  fixture's exactness, scope and place below the gates; executable drift.
- **Component:** the host candidate's binding differs per executable, bytes
  and argv order; a runtime's assurance claim is refused by the strict
  decoder.
- **Real broker and three identities:** ADR-0045's evidence, preserved.
- **Structural and release:** TX085-TX088 with violation fixtures; the
  separation scan finds the fixture in the unit-test build and in no release
  artifact.
- **Mutation:** the host floor's campaign (H01-H15), every mutant killed by
  a named test or the record test.

### 17. Production exclusions

No presence factor; no host launch; no production local environment; no
A1 host approval; no standing-grant creation or use; no host `process.exec`
budget consumer; no positive host approval consumption; no protocol 13, no
schema 20, no binding v2; no native Windows or macOS execution; no Landlock.

## Consequences

- The host floor's denial is now the approval architecture's answer: when a
  presence factor is built, `approvals::available` is where A2 becomes
  verifiable, and the floor follows without a second decision point.
- The process tests that exercise the machinery after the floor name the
  exact launch they authorise; a test that launched something it did not
  name would now be denied.
- An operator's audit record says why a host launch was denied: opt-in or
  assurance, and the level asked.

## Residuals

- Host execution stays unavailable until a presence factor is built and a
  decision enables it; a deployment that needs it waits.
- The broker trusts the authenticated authority's decision; it does not
  verify an approval, and would not verify a future presence factor.
- The trusted-executable hash-to-exec interval and §11 of ADR-0045 (what the
  host cannot enforce) are unchanged.
- Landlock is unbuilt; a host launch, when enabled, would run without it
  unless OD-8 is decided first.

## Alternatives considered

- **Keep the constant.** Rejected: a floor that is correct only because it
  answers `false` would stay correct after a presence factor existed -- or
  stop being correct the day someone changed it -- without the approval
  architecture ever being asked.
- **Route the host launch through `approvals::consider`.** Rejected: it is
  the sandboxed A1 path; forcing a host action through it would mean
  pretending it is sandboxed or teaching it A2 on a label.
- **A1 host approval as an interim.** Rejected by ADR-0078 and not offered.
- **A new wire reason now.** Deferred: the audit names the floor and the
  level; a closed DWKP enum changes only with a protocol version.
- **Landlock through raw system calls.** Rejected: `unsafe` is forbidden.
- **Add the `landlock` crate now.** Not done: a new dependency needs the
  reviewed decision RS006's process requires (OD-8).

## Owner decisions

Each was proposed with a recommendation. The owner accepted all ten on
2026-12-13, after the hosted evidence of §16 passed on CI #262 at
`1a05681`: OD-1 to OD-7, OD-9 and OD-10 as recommended, and OD-8 as its
option (b). No decision was altered in accepting them. The summary, §1, §5
and §9 were worded more exactly where they read wider than the code: the
released public route, not every build, launches nothing on the host; the
floor covers `process.exec`, not status or kill; a path replaced and bytes
changed in place are different events. The record of the acceptance and
its evidence is [M6_6_FORMAL_CLOSEOUT.md](../M6_6_FORMAL_CLOSEOUT.md).

- **OD-1 host assurance boundary.** *Contract:* §1 and §5 -- the floor asks
  `approvals::required` and `approvals::available`; A2 is never available
  in M6. *Alternatives:* a host-specific classifier; the constant.
  *Rationale:* one decision point that a future factor changes once.
  *Compatibility:* no wire, schema or protocol change. *Location:*
  `state/approvals.rs`, `state/process.rs` (`host_floor`). *Evidence:* the
  production and fake-broker cases of §16; H02-H06. *Limitation:*
  `ApprovalRequired` unreachable (E1). **Recommended: accept.** **Accepted
  2026-12-13.**
- **OD-2 operator opt-in.** *Contract:* §2 -- decided first, necessary,
  never an approval. *Alternatives:* deriving it from a profile. *Location:*
  `host_floor`, `reason()`. *Evidence:* released opted-out cases; H01, H07,
  H13. **Recommended: accept.** **Accepted 2026-12-13.**
- **OD-3 host approval identity.** *Contract:* §7 -- ADR-0079 v1 unchanged,
  with the use-time facts it does not encode named and checked where they
  are. *Alternatives:* a binding v2 adding the working directory and stream
  limit. *Compatibility:* none now; v2 would be a future decision.
  *Evidence:* the host-candidate binding test. **Recommended: accept, with
  binding v2 revisited when a host approval can be spent.** **Accepted
  2026-12-13:** binding v1 unchanged; whether a binding v2 is needed is
  reviewed before any positive host approval can be spent; none is built.
- **OD-4 executable and environment drift.** *Contract:* §9's two
  boundaries. *Evidence:* binding differences, the fixture's drift case,
  `changed-hash`, `preview-hash-drift`, races R1-R9, the cross-identity
  path-replacement case. **Recommended: accept.** **Accepted 2026-12-13.**
- **OD-5 legacy test authorization.** *Contract:* §6 -- removed and replaced
  by the exact-launch fixture. *Evidence:* TX085, the separation scan,
  H10-H15, `test_m6_6_host_execution.py`. **Recommended: accept.**
  **Accepted 2026-12-13.**
- **OD-6 registry and intent integration.** *Contract:* §5 and §10 -- no
  host request, read or use today; a future enablement spends its approval
  in its intent's transaction. *Evidence:* stored-approval and genuine-A1
  cases, TX087. **Recommended: accept.** **Accepted 2026-12-13.**
- **OD-7 sandbox isolation.** *Contract:* §11. *Evidence:* the genuine-A1
  case, the binding's environment member, the route separation and
  ADR-0052's refusals. **Recommended: accept.** **Accepted 2026-12-13.**
- **OD-8 Landlock.** *Contract:* §14. *Options:* (a) authorise the review
  and introduction of `landlock` 0.4.8 (about five new crates, its own `unsafe`) for
  the broker's launch helper, as a separate change with its own evidence,
  before any host enablement; (b) keep Landlock deferred until host
  execution is enabled, and decide it then; (c) write a minimal reviewed
  in-tree wrapper, which needs an exception to the workspace's `unsafe`
  prohibition -- not recommended. **Recommended: (b), with (a) required
  before any decision that enables a host launch.** **Accepted
  2026-12-13: option (b).** Landlock is deferred and not implemented; no
  dependency is added, and the dependency observations above are a
  reading of the crate's manifest against the lockfile, not a Cargo
  resolution or an audit. The deferral is not unconfined host execution:
  before any decision enables a production host launch, it requires a
  dedicated, reviewed confinement decision; review and approval of the
  dependency or another safe mechanism; its exact resolved dependency
  closure and security checks; an explicit Landlock rights and ABI
  contract; enforcement at the broker's launch boundary; no silent
  fallback to unconfined execution; real confined-target tests; hosted
  enforcement evidence; and a separate owner decision enabling the host
  capability. ADR-0070 stays Proposed and its OD-D unresolved.
- **OD-9 protocol, schema and audit.** *Contract:* §13 and the status line's
  "leaves unchanged". *Alternatives:* a DWKP reason now; schema 20 to store
  an unavailable A2. **Recommended: accept.** **Accepted 2026-12-13.**
- **OD-10 evidence and release separation.** *Contract:* §16, required in
  hosted CI by the existing `process-broker` job (`make
  process-broker-evidence`) and `release build` job (`make
  approval-registry-separation`). **Recommended: accept once the first
  hosted run shows it.** **Accepted 2026-12-13:** CI #262 showed it.

## Evidence

Local, on `161fec2` plus this change: see
[M6_6_IMPLEMENTATION](../M6_6_IMPLEMENTATION.md) for the commands, counts
and classifications, as run -- its three-identity half not exercised
locally. Hosted, on CI #262 (run 49041797792) at `1a05681`, its first
attempt: 33 of 33 jobs; `make process-broker-evidence` reported 154
process cases, the 12 released production-floor refusals among them, each
with zero broker contacts, and six cross-UID cases (authority uid 1001,
broker 999, runtime 65534); `make approval-registry-separation` found no
test-only trace in the seven release artifacts; `make test` passed on
Linux, macOS and Windows; CodeQL Push #70 passed 4 of 4. The record is
[M6_6_FORMAL_CLOSEOUT.md](../M6_6_FORMAL_CLOSEOUT.md).

## Revisit if

A presence factor is built; a decision would enable a host launch (OD-8
first); DWKP gains an assurance reason; binding v2 is proposed; or a
platform other than Linux gains a host process backend.
