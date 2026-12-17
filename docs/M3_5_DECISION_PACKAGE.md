# M3.5 decision package: the vertical slice's scope and its open decisions

**Status (2026-12-16): prepared; every decision below is open and the
owner's.** Nothing here is accepted, no record is added, and no part of M3.5
is implemented. The entry state is [M3_5_PREPARATION_HANDOFF.md](M3_5_PREPARATION_HANDOFF.md); the
proposed phases, pinned task, measurement method and security plan are
[M3_5_IMPLEMENTATION_PLAN.md](M3_5_IMPLEMENTATION_PLAN.md).

## 1. The contract as written

[ROADMAP.md](ROADMAP.md), M3.5: "One tool (`fs.read`), one profile, one approval, end to
end: CLI → runtime → kernel → sandbox. **Acceptance:** published
measurements of kernel round-trip latency (p50/p99, side-effecting and not),
cold start, and the approval count for one pinned realistic task." Its one
approval is M6's, measured against the real approval registry, not a
stand-in built for the slice. The milestone exists to find out whether the
product is viable, and changes the design if p99 or approval frequency is far
outside target.

## 2. The mismatch, as the code stands

| part of the contract | as built (2026-12-16) |
|---|---|
| `fs.read` | brokered (M4b, ADR-0043): the authority resolves the path beneath an operator-bound workspace, both gates decide, the broker reads by descriptor; **it does not run in a sandbox** |
| one approval | M6's registry approves **a sandboxed `process.exec` under `exact_action`, at A1** (ADR-0080, ADR-0081); a file operation under `REQUIRE_APPROVAL` asks for nothing and is denied |
| an approval's use | recorded in the effect's own transaction against a **workload's** intent: `approval_use.invocation_id` references `workload(invocation_id)` (schema 19) |
| → sandbox | the sandbox runs `process.exec` workloads only (M5d, ADR-0052) |
| one profile | profiles, workspaces and their principals are installed only by the in-process `OperatorBootstrap`; no shipped command provisions them |
| CLI | `direwolf` has `doctor`, `models`, `approve`, `grant`; no task command (`agent_command_surface_is_absent` keeps `run`, `chat`, `agent`, `memory`, `policy` and `init` refused) |
| runtime | DWKP's wire and message codecs, with no networking and no I/O; its module note defers the kernel client that owns the socket to its own milestone -- no client yet |
| side-effecting measurement | `fs.read` is a read: it has no side effect to measure |

The contract as written cannot be met without a decision: one tool,
`fs.read`, gives neither an approval, nor a sandbox step, nor a
side-effecting call. The mismatch is not resolved here by a stand-in
approval, a test-only authority or a diagram that shows a path the code does
not have.

## 3. D1 -- the approved step

### Option A -- `fs.read` plus the existing approval route

The slice reads with `fs.read`; its one approved, sandboxed step is a
narrowly scoped `process.exec` under `exact_action` at A1.

- **Advantages:** every contract it exercises is accepted and
  hosted-verified (M5d, M6); it measures the real registry, the trusted
  client and a real OCI launch; no record, schema or protocol change; a
  side-effecting measurement exists.
- **Disadvantages:** two tools, not one -- the literal "one tool" changes;
  the approval sits on the process step, not on the read.
- **Security:** unchanged contracts; the approval binds the executable's
  identity, its argv, the environment profile and the rest of binding v1;
  the host floor still denies.
- **Architecture:** none; integration only.
- **Required changes:** the roadmap's wording (the owner's); a driver, a
  runtime client, a fixture, a policy and a harness.
- **Dependencies:** D2, D3, D6.
- **Relative complexity:** low to medium.
- **Evidence:** the M6 suites as they stand, plus the slice's end-to-end,
  security and measurement cases.
- **Acceptance:** met with the wording amended to "one read tool and one
  approved sandboxed step".

### Option B -- a genuine `fs.read` approval route

`fs.read` stays the only tool and becomes approvable.

- **Advantages:** the literal "one tool".
- **Disadvantages:** a new authority surface built before the slice has
  measured whether the design is viable -- the opposite of risk retirement;
  still no sandbox step and no side-effecting call; M3.5 grows by a phase the
  size of M6.2 with M6.2.1.
- **Required record:** a new ADR amending ADR-0080's route scope (Proposed,
  then accepted, before any code).
- **Binding:** binding v1 already encodes `BoundResource::file`,
  `path_set` and `path_subtree` (ADR-0079); the route would bind the file's
  identity (device and inode, as binding v1 encodes it; inode reuse after a
  replacement is the ADR's to answer) and the read's arguments, and would keep A1 for reads (ADR-0078 puts no read at
  A2).
- **Drift:** at the spend, the resolver re-opens the path and compares the
  identity bound at the request; a replaced, renamed or re-linked file is
  drift, refused and recorded.
- **Transaction and consumption:** a read has no workload intent; the use
  must be recorded in the read's own decision transaction, and
  `approval_use.invocation_id` must be able to name a tool invocation, not
  only a workload -- a store migration to schema 20.
- **Broker:** unchanged; the broker still acts only on the authority's
  single-use authorisation.
- **Replay and revocation:** the registry's single use and the grantor's
  revocation apply unchanged; both need new route-level evidence.
- **Sandbox:** none; the roadmap's "→ sandbox" remains unmet without a
  second tool.
- **Evidence:** registry, drift, replay, revocation and real-process crash
  cases for the new route; release separation unchanged; a mutation
  campaign over the new spend.
- **Dependencies:** the new ADR; then D2, D3, D6.
- **Relative complexity:** high.
- **Acceptance:** "one tool" met; "→ sandbox" and the side-effecting
  measurement still not met.

### Option C -- one pinned task, measured in stages (recommended)

The same pinned task has two measured stages: a **brokered stage** (`fs.read`,
non-side-effecting, no approval) and an **approved, sandboxed stage** (one
`process.exec` under `exact_action`, approved at A1 through `direwolf
approve`, run in a measured OCI environment). The roadmap's wording is
amended to say so.

- **Advantages:** the measurements the roadmap asks for -- side-effecting
  and not -- exist only this way; only accepted, hosted-verified contracts;
  the approval count is the real registry's; it measures the boundary a user
  meets in M9's loop: read, then act under approval.
- **Disadvantages:** a roadmap amendment; "one tool" becomes "one pinned
  task, two stages".
- **Security:** as Option A; each stage keeps its own boundary (the
  broker's descriptor for the read, the measured environment for the
  launch).
- **Architecture:** none; integration only.
- **Required changes:** as Option A, with the stages measured and reported
  apart.
- **Dependencies:** D2, D3, D4, D6.
- **Relative complexity:** low to medium.
- **Evidence:** as Option A, with each stage's measurements and security
  cases kept apart.
- **Acceptance:** every acceptance item met with the wording amended: the
  approval count, both latency classes, cold start, CLI → runtime → kernel
  → sandbox.

**Recommendation: Option C.** The roadmap's acceptance already needs a
side-effecting measurement and a sandbox step, which `fs.read` cannot give;
Option C supplies both without new authority, and keeps the question M3.5
exists to answer -- is the mediated path fast and quiet enough -- separate
from building a new approval surface. Option B stays available as its own
reviewed change if M3.5's results argue that reads need approvals.

**Decision required:** the owner chooses A, B or C, and approves the roadmap
wording that follows.

## 4. D2 -- the runtime leg

The runtime holds codecs, not a client.

- **D2-a (recommended):** a minimal DWKP client in the Python runtime
  package -- handshake, lease, admission, invocation, preview, release and no
  more; no agent loop, no model -- so the measured path includes the
  runtime's own serialisation and transport, as "runtime" requires.
- **D2-b:** the Rust test client (`tests/runtime_support`) as the slice's
  client. It measures the kernel alone and leaves the runtime leg
  unmeasured.

## 5. D3 -- the CLI leg

- **(a) (recommended):** a `direwolf slice run <task>` command, documented as
  M3.5's measurement driver and nothing else, named in the CLI's surface
  tests and README's command list, with `run`, `chat` and `agent` still
  refused.
- **(b):** no CLI change: a `make` target drives the runtime client, and the
  slice is "task driver → runtime → kernel → sandbox" -- smaller, and honest
  about omitting the CLI leg.

## 6. D4 -- thresholds

[PRODUCT_SPEC.md](PRODUCT_SPEC.md) §9 states targets; none exists for the approval count.

| measure | existing target | proposed GO | INVESTIGATE | REDESIGN |
|---|---|---|---|---|
| kernel round trip, non-side-effecting (`fs.read`, preview) | p99 < 5 ms | p99 ≤ 5 ms | 5-10 ms | > 10 ms |
| kernel round trip, side-effecting (the launch's decision and intent, human time excluded) | p99 15-40 ms | p99 ≤ 40 ms | 40-80 ms | > 80 ms |
| cold start, warm kernel daemon | < 400 ms | ≤ 400 ms | 400-800 ms | > 800 ms |
| cold start, cold | 1-2 s | ≤ 2 s | 2-4 s | > 4 s |
| approvals for the pinned task | none | **proposed: 1** (its one approved step) | 2 | > 2, or any approval the task did not need |

The INVESTIGATE and REDESIGN bands, and the approval-count target, are
proposals (doubling the stated target before INVESTIGATE becomes REDESIGN),
not accepted targets. Whatever is chosen, a result outside GO is reported as
measured, never averaged away, excluded or improved by weakening a check.

## 7. D5 -- platform and publication

Linux only (the daemons serve on Linux; the sandbox is OCI on Linux); no
Windows or macOS result is claimed. Results are published as a dated record
beside [BENCHMARKS.md](BENCHMARKS.md), with the raw samples, the revision and the environment.

## 8. D6 -- provisioning the slice

The pinned task needs a profile, a workspace with its root, a session
binding and their principals in `kernel.db`, and only the in-process
`OperatorBootstrap` installs them.

- **D6-a (recommended):** the slice's harness provisions through
  `OperatorBootstrap` before the daemons start -- as every hosted end-to-end
  suite does -- documented as operator set-up, audited, and outside every
  measured interval. No new product surface.
- **D6-b:** a reviewed operator command (for example a `dwkd-authority`
  provisioning subcommand reading a declarative file). Product surface ahead
  of M17; it would need its own record.

## 9. Out of every option

No stand-in approval, mock authority decision, hard-coded allow, test-only
standing grant or unauthenticated call in the measured path; no host
execution; no A2 step; no model provider (M7), event store (M8) or agent loop
(M9); no second registry, policy engine or sandbox.

## 10. Decisions requiring the owner

| id | decision | recommendation |
|---|---|---|
| D1 | the approved step: A, B or C, and the roadmap wording | C |
| D2 | the runtime leg | D2-a |
| D3 | the CLI leg | (a) |
| D4 | thresholds and bands; the approval-count target | §6, provisional |
| D5 | Linux-only results, published as a dated record | yes |
| D6 | provisioning the slice's profile, workspace and principals | D6-a |

**Future records.** Option B needs an ADR amending ADR-0080 before any code;
D3(a) and D6-b change the command surface and would each be recorded.
None exists now; each would be written Proposed and accepted by the owner
before its implementation.

**Unresolved, with no recommendation:** whether the approved launch runs
under a shipped pack or a slice policy file (a pack keeps the measurement
honest about defaults; a file keeps it reproducible); whether M3.5 also
publishes CI-runner results beside a pinned workstation's; which executable
the approved step runs (it must be manifest-pinned in the sandbox image and
need no network).
