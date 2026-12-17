# M3.5 implementation plan: the vertical slice (proposed)

**Status (2026-12-16): proposed; not started.** This is the plan M3.5 would
follow once the owner settles [M3_5_DECISION_PACKAGE.md](M3_5_DECISION_PACKAGE.md). It assumes that
package's recommendations -- Option C (one pinned task, a brokered stage and
an approved sandboxed stage), a minimal runtime client (D2-a), a measured CLI
leg (D3-a) and harness-side provisioning (D6-a) -- and says where another
choice changes it. Phase labels are this plan's, not roadmap milestones. The
entry state is [M3_5_PREPARATION_HANDOFF.md](M3_5_PREPARATION_HANDOFF.md).

## 1. Scope and non-goals

**In scope:** one pinned task, end to end, through the real daemons; its
measurements -- kernel round trip p50 and p99 for non-side-effecting and
side-effecting calls, cold start, the approval count -- published with their
raw samples; the security evidence that the slice keeps M3 to M6's
boundaries.

**Not in scope:** a model provider or model egress (M7); an event store or
run state machine beyond the authority's (M8); an agent loop (M9); new tools
(M10); a second approval registry, policy engine, sandbox or authority; host
execution; an A2 step; standing grants; positive file or network approvals
(unless D1 chooses Option B); Windows or macOS results; a polished
demonstration; general abstractions the slice does not need.

## 2. The path

```
 direwolf slice run   (CLI, D3-a)          user process, uid R
        |
 runtime DWKP client  (Python, D2-a)       same process
        |  Unix socket, SO_PEERCRED
 dwkd-authority serve                      uid A: admission, policy, capabilities,
        |                                  registry, ledger, audit
        |  private broker protocol 12
 dwkd-broker serve                         uid B: fs.read by descriptor;
        |                                  OCI environment and workload
 measured OCI environment (oci-strict)     the workload's own uid (10001)

 direwolf approve     (trusted client)     uid P, the operator's approver
        |  approver socket, approver protocol 1
 dwkd-authority                            list, show, decide

 harness (D6-a): OperatorBootstrap seeds kernel.db before serve starts;
 never during a measured interval, never reachable by uid R
```

Process boundaries are real. The approver is a distinct OS user in every
configuration -- no `serve` flag lets it share the runtime's or the
authority's identity -- so the approved stage needs at least two users wherever
it runs; the broker may share the authority's uid only with the development
flag `--allow-shared-broker-uid`, and results taken that way say so. The
hosted jobs have the `DW_*_AS` users; a workstation without them cannot run
the approved stage.

## 3. Integration contracts (existing, reused)

| step | operation | contract |
|---|---|---|
| connect | DWKP `Handshake` | ADR-0032 (framing), ADR-0041 (authenticated transport), ADR-0063 (the peer uid is the principal) |
| tenure | `AcquireLease`, `Heartbeat`, `ReleaseLease` | ADR-0039 (durable authority state), ADR-0041 |
| admission | `AdmitRun` (`agent_profile`, requested capabilities) | ADR-0036, ADR-0037, ADR-0063 |
| stage 1 | `ToolInvoke` `fs_read` | ADR-0042 (resolver), ADR-0043 (brokered read) |
| stage 2 | `ToolInvoke` `process_exec` (sandboxed) | ADR-0047, ADR-0052; the request ADR-0080 records on `APPROVAL_REQUIRED` |
| approval | approver endpoint `list`, `show`, `decide` through `direwolf approve` | ADR-0077, ADR-0081, ADR-0082 |
| spend | the same `ToolInvoke`, its use in its intent's transaction | ADR-0079, ADR-0080, ADR-0064 |
| budget | the run's root, charged with the intent | ADR-0085 |
| release | `ReleaseRun`; the environment destroyed and recorded | ADR-0052 §8, ADR-0064 |

## 4. Phases

### M3.5.0 -- decisions

| | |
|---|---|
| Objective | the owner settles D1 to D6; the roadmap wording follows D1 |
| Dependencies | M6 closed (done) |
| In scope | the decisions recorded; any Proposed record that D1-B, D3-a or D6-b needs |
| Exclusions | any code |
| Source areas | `docs/` only |
| ADRs | new ones only if D1-B, D3-a or D6-b is chosen |
| Tests | none new; `make docs` and the docs-truth tests |
| Security invariants | none changed |
| Evidence level | documentary |
| Entry | this preparation committed and its CI green |
| Exit | every decision recorded; the roadmap's M3.5 wording matches D1 |
| Blockers | the owner's decisions |
| Documentation | the decision record; ROADMAP M3.5 |

### M3.5.1 -- the pinned task, its fixture and its provisioning

| | |
|---|---|
| Objective | the task of §5, reproducible from a checksum |
| Dependencies | M3.5.0 |
| In scope | a fixture directory and its SHA-256 manifest; the slice policy file; the sandbox file and image pin; the provisioning step (D6-a) |
| Exclusions | any client, CLI or authority change |
| Source areas | a fixture under `evals/` or `tests/fixtures/`; the harness's provisioning beside the existing end-to-end support |
| ADRs | ADR-0038, ADR-0052, ADR-0063, ADR-0075 |
| Tests | the fixture's digest; the policy loads under `serve`; the provisioning installs exactly the profile, workspace and principals the task names; nothing provisioned is reachable by DWKP |
| Security invariants | provisioning is operator set-up, audited, never a runtime path |
| Evidence level | component, then the released `serve` |
| Entry | M3.5.0's exit |
| Exit | `serve` starts on the provisioned store with the slice policy, and a hand-driven `AdmitRun` admits the profile |
| Blockers | D6 |
| Documentation | the fixture's README; the plan's §5 kept in step |

### M3.5.2 -- the runtime client and the CLI leg

| | |
|---|---|
| Objective | a minimal DWKP client in `runtime/src/direwolf` and `direwolf slice run` |
| Dependencies | M3.5.1 |
| In scope | handshake, lease, heartbeat, admission, invocation, preview, release; the driver command |
| Exclusions | an agent loop, a model, retries beyond DWKP's own idempotency, any approval, grant or budget operation on DWKP |
| Source areas | `runtime/src/direwolf/` (a client module beside `wire/`); `crates/direwolf-cli` |
| ADRs | ADR-0032, ADR-0039, ADR-0041, ADR-0063 |
| Tests | framing and envelope round trips against the shared vectors; a refused handshake; a lease lost mid-task; the CLI's surface tests and README's command list name the one new command; `run`, `chat` and `agent` stay refused |
| Security invariants | the client never names an approval, a grant or a budget, and the authority's strict decoders refuse any such member; the runtime stays untrusted |
| Evidence level | component; end-to-end against the released `serve` |
| Entry | M3.5.1's exit |
| Exit | stage 1 runs through `direwolf slice run` against a real `serve` and returns the file's bytes, digest-checked |
| Blockers | D2, D3 |
| Documentation | the client module's documentation; the command in OPERATIONS.md |

### M3.5.3 -- the brokered and sandboxed stages

| | |
|---|---|
| Objective | stage 1 (`fs.read`) and stage 2 (`process.exec` in a measured OCI environment) through the real broker |
| Dependencies | M3.5.2 |
| In scope | configuration and the driver; stage 2 first under an `ALLOW` rule, before approvals |
| Exclusions | an authority, broker or sandbox change (none expected; one found is its own reviewed change) |
| Source areas | the fixture's policy and sandbox file; the driver |
| ADRs | ADR-0042, ADR-0043, ADR-0047, ADR-0052 |
| Tests | path escape, symlink, a replaced root and a denied path refused at stage 1; a workload that writes outside its workspace, reaches the network or overruns its output refused or bounded at stage 2; no fallback to the host |
| Security invariants | resolution by identity; the broker's single-use authorisation; the measured environment; no host fallback |
| Evidence level | real broker; real OCI (Linux) |
| Entry | M3.5.2's exit; Docker and the image |
| Exit | both stages pass with stage 2 allowed |
| Blockers | the environment (§2) |
| Documentation | the slice's record |

### M3.5.4 -- the approval and the budget

| | |
|---|---|
| Objective | stage 2 under `REQUIRE_APPROVAL` (`exact_action`, A1): denied `APPROVAL_REQUIRED`, approved through `direwolf approve`, spent once |
| Dependencies | M3.5.3 |
| In scope | the slice policy's approval rule; the approver's set-up; the driver's handling of `APPROVAL_REQUIRED` and the retry after the decision |
| Exclusions | any new approval route, scope or level; a scripted decision anywhere but on the approver socket as the approver's uid |
| Source areas | the fixture's policy; the driver |
| ADRs | ADR-0077 to ADR-0082, ADR-0085 |
| Tests | drift (another argv), replay (the key again), expiry, revocation by the grantor, another run's approval, budget exhaustion before the spend -- each refused with nothing spent or charged |
| Security invariants | binding v1; single use in the intent's transaction; the approver's identity checked before a byte is read; subtractive budgets |
| Evidence level | end-to-end on the released daemons; genuine identities in hosted CI |
| Entry | M3.5.3's exit; a second OS user |
| Exit | the task completes with exactly the approvals of §5 |
| Blockers | none beyond M3.5.3's |
| Documentation | OPERATIONS.md's approver set-up for the slice |

### M3.5.5 -- measurements

| | |
|---|---|
| Objective | the measurements of §7, reproducible, published with raw samples |
| Dependencies | M3.5.4 |
| In scope | a `make` target that runs the harness and writes machine-readable results; the results record |
| Exclusions | tuning that weakens a check; excluding samples; mixing policy-only figures with round trips |
| Source areas | the harness; `docs/` for the record |
| ADRs | none new |
| Tests | the harness's own: percentiles computed from a known sample; a failed or timed-out call counted, not dropped |
| Security invariants | every measured call goes through the production path; no test seam in a measured build |
| Evidence level | release builds on a recorded Linux machine |
| Entry | M3.5.4's exit |
| Exit | the results record written; GO, INVESTIGATE or REDESIGN stated against D4 |
| Blockers | D4's thresholds |
| Documentation | the results record beside BENCHMARKS.md; PRODUCT_SPEC §9's "targets until M3.5 measures them" answered |

### M3.5.6 -- adversarial verification and closeout

| | |
|---|---|
| Objective | §8's security evidence on the slice; a mutation review of the new integration |
| Dependencies | M3.5.5 |
| In scope | hosted cases for §8; mutants of the client's refusals, the driver's counting and the CLI's surface |
| Exclusions | new product scope |
| Source areas | tests; CI; the closeout |
| ADRs | none new |
| Tests | §8, each named; the mutation campaign |
| Security invariants | as §8 |
| Evidence level | hosted Linux: genuine identities and real OCI |
| Entry | M3.5.5's exit |
| Exit | hosted evidence for every case; the closeout record; the owner's decision on the verdict |
| Blockers | hosted runner capacity |
| Documentation | the closeout; ROADMAP; README |

## 5. The pinned task

| | |
|---|---|
| Workspace | a fixed directory of three small text files (`README.md`, `src/config.toml`, `notes/todo.txt`), its SHA-256 manifest committed; no secret, no network address |
| Fixture version | the manifest's digest, recorded in every result |
| Principal | the runtime's OS user (uid R); the approver uid P |
| Profile | one agent profile, `slice`, revision 1, provisioned by D6 |
| Policy | a slice policy file: `fs.read` allowed beneath the workspace; a sandboxed `process.exec` of one executable `REQUIRE_APPROVAL`, `exact_action`, TTL 10 minutes, one use; everything else `DENY` |
| Capabilities | `fs.read` beneath the workspace; `process.exec` of the one executable |
| Stage 1 | read `src/config.toml` (non-side-effecting) |
| Stage 2 | run one manifest-pinned executable in the sandbox, with a fixed argv, that counts the lines of the workspace's files and writes a small report into the workspace (side-effecting, approved) |
| Expected approvals | exactly 1 (stage 2's); stage 1 needs none |
| Expected results | stage 1 returns the file's bytes, digest-checked; stage 2 exits 0 and the report's digest is the expected one |
| Expected sandbox behaviour | one measured environment; the workload as uid 10001; no network; the report the only new file |
| Budget | the run's root at the operator's configuration (one launch, its seconds and capture capacity charged); a deliberately low ceiling for the exhaustion case |
| Expected audit | admission; the read's decision; `approval.requested`, `approval.granted`, `approval.used`; the workload's intent and outcome; the environment's destruction; the run's release -- the chain verified by `verify-audit` |
| Denial cases | §4's, each run separately, so the happy path's count stays 1 |
| Cleanup | the environment destroyed at release; no container left; the state directory disposable |
| Reproduction | one `make` target from a clean checkout on Linux, Docker running, the two users present |

The approved step uses the real registry and the trusted approver boundary.
In measurement runs the operator's decision may be typed by a scripted
operator **through `direwolf approve` on the approver socket, as the
approver's uid** -- the real channel and the real check -- and its time is
recorded apart from kernel time; it is never counted as human approval
latency, and no measured run uses a test seam. A preview, an approval check
or a synthetic event is never counted as an approval.

## 6. Test plan

| level | what |
|---|---|
| component | the runtime client's codecs and state machine; the CLI command's argument handling; the harness's statistics |
| end-to-end, released daemons | the pinned task; every denial case of §4 |
| genuine identities (hosted) | runtime, authority, broker and approver as separate OS users |
| real OCI (Linux) | stage 2's environment, workload and cleanup |
| mutation | the client's refusals, the driver's counting, the CLI's surface |
| portable | the client's codecs and the CLI's parsing run on every platform CI builds; they establish nothing about containment |

## 7. Measurement method

**Boundaries, measured apart:** runtime serialisation; DWKP transport; the
authority's admission; policy and capability evaluation; its durable
writes; the broker's work; sandbox start; the approval request's creation;
human (or scripted) decision time; the use's spend; result delivery; end to
end. Human decision time is never inside kernel latency.

**Cold start:** two numbers. *Warm daemon:* the CLI process starting, its
imports, its handshake and its first decision. *Cold:* the daemons starting,
the store opening, the audit chain verified, then the warm-daemon sequence;
the sandbox image already present, the fixture already in place. Image pull,
fixture creation and provisioning are reported apart and excluded from both.
Cold-cache (first run after a reboot or dropped page cache) and warm-cache
figures are reported separately where they differ.

**Method:**

- hardware and OS: one Linux machine; CPU model, cores, memory, kernel,
  container runtime and its version recorded;
- toolchain and build: Rust from `rust-toolchain.toml`, release profile for
  every measured binary (the harness declines to report from a debug build,
  as the policy benchmark does); Python and `uv` at the CI pin;
- revision: the commit measured, recorded in every result;
- fixture: §5's, by digest;
- warm-up: 50 calls discarded per measure;
- samples: at least 1,000 per non-side-effecting measure and 200 per
  side-effecting one, in at least 5 independent runs, each on fresh daemons
  and a fresh store;
- percentiles: p50 and p99 by nearest rank on the pooled samples, each run's
  own p99 shown beside them;
- concurrency: 1, the slice's own, stated;
- load: no other workload; background load sampled and reported;
- failures and timeouts: counted and reported, never dropped; a run with a
  failure is reported, not repeated until clean;
- outliers: none removed;
- output: a JSON file of every sample with the revision, environment and
  command; a summary table;
- reproduction: one `make` target;
- reporting: a dated results record beside [BENCHMARKS.md](BENCHMARKS.md), linked from
  ROADMAP M3.5;
- limits: one machine; concurrency 1; Linux only; the scripted operator's
  time is not a human's.

M3's policy benchmark (p99 3.6 µs at 300 rules) is a policy-evaluation figure
and is never reported as a round trip.

**Verdict:** GO, INVESTIGATE or REDESIGN per D4; a result outside GO names
the boundary that dominates it.

## 8. Security verification

The slice must show, with hosted evidence on Linux, each case at the level
named:

| case | level |
|---|---|
| an unauthorised runtime uid refused at the handshake | genuine identities |
| the runtime refused at the approver endpoint | genuine identities |
| a missing or malformed capability refused at admission or the call | end-to-end |
| a path escape, a symlink and a replaced root refused at stage 1 | real broker; three identities hosted |
| a policy denial, with its rule named | end-to-end |
| approval drift (another argv) refused, nothing spent | end-to-end; real OCI |
| replay of a spent approval refused | end-to-end |
| an expired approval refused | end-to-end (the approval clock) |
| a revoked approval refused | genuine identities |
| another run's approval refused (cross-run substitution) | end-to-end |
| budget exhaustion refused before the spend, nothing charged | end-to-end |
| a sandbox preparation failure answered, no host fallback | real OCI |
| a broker failure answered, nothing half-done | real broker |
| a runtime restart: the lease lost, the run fenced, nothing re-run | end-to-end |
| an authority restart mid-task: the run fenced, the audit chain continuous | real process |
| partial completion: stage 1 done, stage 2 denied, the run released cleanly | end-to-end |
| cleanup: no container and no stray state after release | real OCI |
| no test-only authority in the release artifacts the slice runs | release separation scans |

Component tests, real multi-process tests, genuine-identity tests and real
OCI tests are reported apart, and none stands for another. Windows and macOS
unit results establish nothing about containment. The new integration --
the client, the driver, the CLI command, the provisioning -- gets negative
controls and a mutation campaign (M3.5.6).

## 9. Documentation

The decision record (M3.5.0); the roadmap's M3.5 wording per D1; the
runtime client's module documentation; the command in
[OPERATIONS.md](OPERATIONS.md); the results record; M3.5's closeout; README's milestone row
when M3.5 closes.

## 10. Exit criteria

M3.5 is complete when the pinned task runs end to end on the released
daemons with the approval count of §5; its measurements are published with
raw samples and a verdict against D4; §8's evidence is hosted; and the owner
accepts the verdict -- including a REDESIGN verdict, which is a successful
M3.5 that changes what follows it.
