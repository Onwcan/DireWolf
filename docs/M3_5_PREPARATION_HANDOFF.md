# M3.5 preparation handoff: the vertical slice

**Status (2026-12-16): M3.5 is next and has not started.** Its preparation is
complete; its implementation entry is **blocked on the owner's decisions** in
[M3_5_DECISION_PACKAGE.md](M3_5_DECISION_PACKAGE.md) -- above all D1, because the roadmap's "one tool
(`fs.read`), one approval" cannot be met by the code M6 left, and D6, because
nothing shipped provisions the profile and workspace a slice needs. The
proposed phases, pinned task, measurement method and security plan are
[M3_5_IMPLEMENTATION_PLAN.md](M3_5_IMPLEMENTATION_PLAN.md). The milestone order stays M6 → M3.5 → M7 →
M8 → M9.

## A. Verified entry state

| | |
|---|---|
| Revision | `6582a11` on `main`: two Dependabot merges after M6.7's `d7ed87a`, Python tooling only |
| M6 | closed within its accepted engineering scope (2026-12-16) on CI #267 and the gate's `HOSTED EVIDENCE COMPLETE` ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md)); independent human review not performed; governance compliance not met |
| Current `main` CI | CI #269 at `6582a11`: 31 of 33 jobs succeeded; macOS `make test` was never acquired by a runner, so the aggregate failed; the M6 gate on its logs reports `HOSTED EVIDENCE COMPLETE` |
| Store and protocols | store schema 19; DWKP as M3 to M5 left it (M6 added no wire value); private broker protocol 12; approver protocol 1; approval binding v1 |
| Records | 87: 71 accepted, 12 Proposed, 4 superseded; 75 digests |

## B. The path, and its real process boundaries

```
 process (OS user)                    conceptual parts inside it
 ---------------------------------    --------------------------------------
 CLI / task driver   (uid R)  ─┐      M3.5's own driver (D3)
 runtime client      (uid R)  ─┤      DWKP codecs exist; a socket client does not (D2)
                               │ Unix socket, SO_PEERCRED: the peer uid is the principal
 dwkd-authority serve (uid A) ─┤      admission · policy · capabilities · approval
                               │      registry · budget ledger · audit -- one process
                               │ private broker protocol 12, single-use authorisations
 dwkd-broker serve   (uid B)  ─┤      fs.read by descriptor · OCI supervisor · proxy
                               │ OCI runtime
 measured environment         ─┘      workload uid 10001, relay 10002, oci-strict

 direwolf approve    (uid P)  ── approver socket, approver protocol 1 ── dwkd-authority
```

Five real process boundaries: the runtime and CLI process, the authority, the
broker, the container, and the approver's client. The authority's parts --
admission, policy, capability, registry, ledger, audit -- are one process and
one store, `kernel.db`; they are boundaries in the code, not between
processes. uid P is never uid R or uid A (`serve` refuses it), so the approved
step always involves two users at least.

## C. Component inventory

Each entry: what exists, its interface, how ready it is, what it lacks for
the slice, the decision it needs, the boundary it holds and the evidence
behind it.

**1. CLI -- the real entry point.** `crates/direwolf-cli` (`direwolf`):
`--version`, `doctor`, `models`, `approve` (list, show, review, revoke),
`grant` (list, revoke; creation refused). *Interface:* the approver socket
for `approve` and `grant`. *Readiness:* `approve` is production and
hosted-verified (M6.3, ADR-0081). *Limits:* no task command;
`agent_command_surface_is_absent` keeps `run`, `chat`, `agent`, `memory`,
`policy` and `init` refused. *Missing:* a driver for the task (D3).
*Boundary:* the trusted client renders the authority's record escaped and
whole, and decides only on a typed `approve <code>` or `deny`. *Evidence:*
`make approver-operations-evidence`; `make approver-production-evidence`
(real OCI, hosted).

**2. Runtime.** `runtime/src/direwolf`: `wire/` (frames, envelopes, errors),
`proto/` (generated DWKP, DWCP and event types). *Interface:* Python codecs
over `bytes`; no networking, no I/O. *Readiness:* parity codecs, checked
against the shared vectors in `tests/protocol/vectors`. *Limits:* its module
note defers the client that owns the socket to its own milestone; no runtime
entry point exists. *Missing:* a client for handshake, lease, admission,
invocation, preview and release (D2). *Boundary:* none -- the runtime is
untrusted by design; its strictness only fails malformed messages early.
*Evidence:* the protocol vector tests in `make test`. Precedent: the hosted
evidence drives the released daemons with a Rust DWKP client
(`crates/dwkd-authority/tests/runtime_support`).

**3. DWKP transport, authentication and principal mapping.** `dwkd-authority
serve --socket --allow-uid` (ADR-0041, ADR-0063). *Interface:* DWKP
operations Handshake, Heartbeat, AcquireLease, ReleaseLease, AdmitRun,
ReleaseRun, ToolInvoke, CanonicalPreview, QueryAuthority; the rest are
reserved. *Readiness:* production, Linux only. *Limits:* `serve` refuses to
start on macOS and Windows. *Missing:* nothing. *Boundary:* the
kernel-reported peer uid is the principal; strict decoders; bounded frames.
*Evidence:* `make authority-transport-evidence` (its cross-uid half hosted),
`make authority-state-evidence`.

**4. Sessions, leases and run admission.** AcquireLease, Heartbeat, AdmitRun
with an `agent_profile` name and requested capabilities (ADR-0036, ADR-0039,
ADR-0063). *Readiness:* production. *Limits:* a run's capabilities are its
profile's, attenuated; a name the store does not hold resolves to the most
restrictive meaning. *Missing:* the slice's profile and session binding
(item 5). *Boundary:* fenced epochs, durable admission, the principal's
ownership of its session, workspace and profile. *Evidence:* `make
authority-state-evidence`; the admission suites in `make test`.

**5. Operator provisioning: profiles, workspaces, principals.**
`OperatorBootstrap` (`state/mod.rs`, `state/config.rs`, `state/ownership.rs`):
installs agent profiles, skills, workspaces and their roots, session bindings
and the principals that hold them. *Interface:* **an in-process Rust API
only** -- for the operator's own tooling and for tests; no DWKP operation
reaches it and no shipped command calls it. *Readiness:* used by every
hosted end-to-end suite, which seeds `kernel.db` and then starts the
released daemon on the same files. *Missing:* a way for the slice to
provision its profile, workspace and principals (D6). *Boundary:* not a
runtime path; every change audited; sensitivity only tightens; a
workspace's root is bound once. *Evidence:* the F-18 ownership suites
(ADR-0063).

**6. Policy loading.** `serve --policy-shipped safe|balanced|power`, or
`--policy-file` (repeatable) with `--policy-profile`, under `--mode` and
`--ceiling` (ADR-0038, ADR-0075). *Readiness:* production. *Limits:* the
shipped packs deny every read until a home anchor exists; a
`REQUIRE_APPROVAL` rule needs `approval.ttl` and `approval.max_uses`.
*Missing:* the slice's policy file. *Boundary:* a policy file is trusted only
as the operator's other files are (ADR-0075); `RequireApproval` is decided,
never sent on the wire. *Evidence:* the policy loader, composition and pack
suites.

**7. Capability evaluation.** The lattice (M3b, ADR-0037), minted at
admission and checked at every call. *Readiness:* production. *Missing:*
nothing. *Boundary:* `child ⊑ parent`; no ambient authority. *Evidence:* the
attenuation properties (10⁶ chains, zero escalations).

**8. Filesystem tool execution: `fs.read`.** ToolInvoke `fs_read` → the
resolver (ADR-0042: `openat2` beneath the workspace root and path anchors) →
the broker's private protocol (ADR-0043) → `observe::read` by descriptor.
*Readiness:* production, Linux. *Limits:* runs on the host through the
broker, **not in a sandbox**; **no approval route** -- under
`REQUIRE_APPROVAL` it asks for nothing and is denied. *Missing:* nothing for
a read; an approval only under D1's option B. *Boundary:* resolution by
identity (no symlink, mount or Unicode escape); the broker's single-use
authorisation. *Evidence:* `make broker-fs-read-evidence`, `make
filesystem-canonicalization-evidence` (three-identity halves hosted).

**9. Sandbox preparation and `process.exec`.** `serve --sandbox-config`
(Linux) attaches an operator-provisioned workspace and image; the authority
decides each workload and the broker runs exactly its plan in a measured
`oci-strict` environment (ADR-0047, ADR-0052). *Readiness:* production,
hosted-verified. *Limits:* Linux with a Docker-compatible runtime; a shared
kernel, not VM isolation; every environment shares uid 10001 (F-05).
*Missing:* the slice's sandbox file and image pin. *Boundary:* measured from
two vantages; no host fallback; the environment's own uid. *Evidence:* `make
sandbox-workload-evidence`, `make sandbox-release-evidence` (real OCI,
hosted).

**10. Approval request and decision.** A sandboxed `process.exec` under a
`REQUIRE_APPROVAL` rule (`exact_action`, A1) is denied `APPROVAL_REQUIRED`
and its request recorded; the approver decides at `serve --approver-socket
--approver-uid` through `direwolf approve`; the next identical invocation
spends the approval in its intent's transaction (ADR-0079 to ADR-0082).
*Readiness:* production, for this route alone. *Limits:* A1 only;
`exact_action` only; a per-run fatigue bound (16 requests a minute; a third
denial of one binding ends the run). *Missing:* nothing under D1's options A
or C. *Boundary:* binding v1 (13 members), the kernel's peer check before a
byte is read, single use, revocation by the grantor. *Evidence:* the
registry, hardening, operations and production suites; 56 real-process
crash cases.

**11. Budget allocation and consumption.** Each run's root budget, allocated
at admission from built-in defaults and the sandbox file's `[budget]` keys,
charged in the effect's intent transaction (ADR-0085). *Readiness:*
production for `net.http`, workloads, capture and proxy allowances.
*Limits:* no tool-call, token or money dimension; no production child
budget. *Missing:* nothing; the slice reads the charges. *Boundary:*
subtractive, durable, never refunded; `BUDGET_EXHAUSTED` before any effect.
*Evidence:* `make budget-ledger-evidence` with its crash and separation
tasks.

**12. Audit and result delivery.** The hash-chained audit record in
`kernel.db`; `dwkd-authority verify-audit <state-dir>`; results on the
ToolInvoke reply. *Readiness:* production. *Boundary:* every
authority-changing operation recorded; the chain verified at each start.
*Evidence:* the audit suites; `make authority-state-evidence`.

**13. Run completion and cleanup.** ReleaseRun ends the run, and its live
environments are destroyed and recorded (M5d.6); an orderly stop drains the
transport's audit (ADR-0083). *Readiness:* production. *Evidence:* `make
sandbox-release-evidence`, `make authority-shutdown-evidence`.

**14. Measurement.** `make policy-benchmark` measures policy evaluation only
(M3: p99 3.6 µs at 300 rules). *Missing:* a round-trip and cold-start
harness (M3.5.5). The policy figure is never a round trip.

**The smallest legitimate integration surface:** a task driver and a
runtime-side DWKP client (D2, D3), a fixture with its policy, sandbox file
and provisioning (D6), and a measurement harness. No authority, broker,
registry, ledger or sandbox change is expected under D1's options A or C.

## D. Available in production

The authenticated DWKP socket; admission of a provisioned profile; brokered
`fs.read` and the other filesystem tools beneath an operator-bound
workspace; a sandboxed `process.exec` in a measured `oci-strict`
environment; one approval route -- that launch, `exact_action`, A1, through
`direwolf approve`; a root budget per run; the audit chain and its verifier;
release with cleanup; the orderly stop.

## E. Unavailable, and not to be assumed

Verified A2 presence; host execution; Landlock; standing grants in a shipped
build; file and network approval consumption; broad-scope approvals; a
production child run; tool-call, token or money accounting; a model
provider (M7); an event store or a run state machine beyond the authority's
(M8); an agent loop (M9); native Windows or macOS daemons; a shipped command
that provisions profiles or workspaces. The slice is designed around their
absence.

## F. Decisions to make first

D1 the approved step (Option C recommended); D2 the runtime leg; D3 the CLI
leg; D4 thresholds and the approval-count target; D5 platform and
publication; D6 the slice's provisioning --
[M3_5_DECISION_PACKAGE.md](M3_5_DECISION_PACKAGE.md) §9.

## G. Code and test entry points

- DWKP operations: `crates/dwkd-authority/src/state/mod.rs` (`admit_run`,
  `release_run`, `dispatch`), `server/` (the accept loops; `config.rs` for
  `serve`'s flags);
- provisioning: `OperatorBootstrap` in `state/mod.rs`, its records in
  `state/config.rs` and `state/ownership.rs`;
- `fs.read`: `state/tool.rs`, `resource/fs`, the broker's `exchange/`
  (`observe::read`);
- sandboxed launches: `state/workload.rs`, `state/workload_route.rs`, the
  broker's `sandbox/`;
- approvals: `state/approvals.rs`, `state/binding.rs`, `server/approver.rs`,
  `crates/direwolf-cli/src/approve`;
- budgets: `state/budget.rs`;
- end-to-end precedent: `crates/dwkd-authority/tests/sandbox_workload.rs`
  (the released `serve` with an approver, seeded by `OperatorBootstrap`),
  `tests/runtime_support` (a Rust DWKP client), `make
  approver-production-evidence`.

## H. Toolchain and environment

Linux (WSL2 counts) for every measured and security result; Docker (or a
compatible runtime) and the pinned sandbox image; at least two OS users --
the runtime's and the approver's -- and, for the three-identity evidence, the
broker's and a hostile peer's, reachable by `sudo -n -u` as the hosted jobs
have them (`DW_*_AS`); Rust from `rust-toolchain.toml`, release builds for
measurement; Python 3.12+ and `uv` at the CI pin for the runtime.

## I. Residuals that bear on M3.5

The `fs.read` mismatch (D1); provisioning only in-process (D6); no A2, so no
host or credential step; per-run fatigue (irrelevant at one approval);
Linux-only results; M6's independent review not performed, which the slice's
results do not change. [M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md) §18 lists every residual and
whether it constrains M3.5.

## J. Blockers

- **D1** -- the owner's choice of the approved step, and the roadmap wording
  that follows; implementation cannot start without it.
- **D6** -- how the pinned task's profile, workspace and principals reach
  `kernel.db`.
- Environment: the approved stage needs a second OS user and Docker; a
  workstation without them can build and test, but not measure the approved
  stage.

## K. Evidence and acceptance

M3.5 is accepted when the pinned task runs end to end on the released
daemons with its expected approval count; its measurements are published
with raw samples and a GO, INVESTIGATE or REDESIGN verdict against the
thresholds D4 sets; its security cases ([M3_5_IMPLEMENTATION_PLAN.md](M3_5_IMPLEMENTATION_PLAN.md) §8)
have hosted Linux evidence at their levels; and the owner accepts the
verdict. A NOT EXERCISED case is never a pass.

## L. Definition of ready

| condition | state |
|---|---|
| production components inventoried | done (§C) |
| the path mapped, real and conceptual boundaries apart | done (§B) |
| scope conflicts identified | done: `fs.read` has no approval route and no sandbox step; provisioning is in-process only |
| the genuine approval route understood | done (§C, item 10) |
| options and trade-offs documented | done ([M3_5_DECISION_PACKAGE.md](M3_5_DECISION_PACKAGE.md)) |
| dependencies and prerequisites explicit | done (§H, §J) |
| a realistic pinned task designed | done (plan §5) |
| a reproducible measurement method | done (plan §7) |
| security acceptance criteria defined | done (plan §8) |
| phases with measurable exit criteria | done (plan §4) |
| deferred M6 capabilities not assumed | done (§E) |
| open decisions apart from accepted ones | done: D1 to D6 open; nothing accepted |
| no M3.5 implementation introduced | done: documents only |

## M. First step and verdict

M3.5.0: the owner's decisions D1 to D6, and the roadmap wording D1 implies.
Then M3.5.1, the pinned task's fixture, policy and provisioning.
**Preparation: complete. Implementation: not started, and blocked until D1
and D6 are decided.**
