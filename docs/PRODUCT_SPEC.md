# Product Specification

> **This is the V1 specification: the target, not the build.** What runs today,
> and how to run it, is [OPERATIONS.md](OPERATIONS.md) (as built, 2026-11-21);
> which milestone builds each part is [ROADMAP.md](ROADMAP.md). A section that
> shows a command or a mode that does not exist yet carries an **As built** note
> saying what exists instead.

---

## 1. What DireWolf is

A local-first, model-agnostic autonomous agent runtime whose defining property is that **the agent's authority is enforced by a separate privileged process the agent cannot reach.**

The one-line pitch: *an agent you can give real access to, because you can see and bound exactly what it has.*

## 2. Who it is for

**Primary for V1 — the developer who wants a *supervised* agent with a real audit trail on a machine that matters.** Source code under NDA, production credentials, customer data on disk. They are currently unwilling to give an agent host access because existing options ask them to trust a language model's judgement with it. They will accept friction for auditability, and they are present while it works.

**Primary from V1.1 — the same developer, for unattended work.** Long-running autonomous tasks on that same machine.

> The V1/V1.1 distinction is deliberate and was a review finding. An earlier draft named "long-running autonomous work" as the *V1* primary use case while deferring the scheduler, channels and remote approval out of V1 — so the defining requirement of the named user was precisely what V1 could not do. V1 ships **detached runs** (below) as the minimum unattended capability that exercises the policy path; recurring schedules and remote approval follow at V1.1.

**Secondary — the security-conscious operator.** Needs to answer "what did it do and who allowed it?" and to hand that answer to somebody else.

**Secondary — the local-first user.** Air-gapped or privacy-constrained; runs local models; unwilling to send content to a vendor.

**Explicitly not the target — the user who wants maximum capability today with minimum friction.** That user is well served by existing projects with broad channel and plugin ecosystems, and [COMPETITIVE_ANALYSIS.md](COMPETITIVE_ANALYSIS.md) §14 says so plainly. Building for them would mean permissive defaults, which is the thing we are specifically not doing.

## 2a. What DireWolf ships as

**DireWolf is a complete autonomous agent runtime.** The first-party runtime is the flagship and the reference consumer of the authority plane. Phase 1 does not pivot to a standalone security-daemon product.

Phase 0 review raised the alternative sharply: the genuinely novel artifact is the authority plane, while the cognitive runtime scored "B (planned)" against two mature competitors with ~630 k combined GitHub stars at the time (a 2026-09 snapshot; stars measure attention, not quality) — both of which state in their own documentation that only the OS is a real boundary, and neither of which has built one. The wider landscape re-baselined on 2026-09-28 includes projects that *have* built forms of that boundary ([COMPETITIVE_ANALYSIS.md](COMPETITIVE_ANALYSIS.md) §5), which narrows what is distinctive about DireWolf's authority plane without changing this decision. Shipping `dwkd` standalone would turn competitors into distribution.

We are not doing that, for two reasons: a security daemon with no first-party consumer has no forcing function for correctness, and there is currently zero evidence of external demand. But we are **keeping the option open at low cost** ([ADR-0029](adr/0029-packaging-runtime-first-decoupled-authority.md)) via three testable constraints:

1. DWKP operations are layered into **authority primitives** (nothing presuming DireWolf's loop, context engine or orchestration model) and **runtime-shaped conveniences** (`ListVisibleTools`, `SpawnSubagent`, `McpOpen`, `ChannelSend`).
2. No authority primitive may depend on a runtime-shaped concept. `SpawnSubagent` must remain expressible as `AdmitRun` plus attenuation; if it ever is not, the primitive layer has leaked.
3. `kernel.db` stores principals, agents, runs, capabilities, approvals, budgets, policy inputs and audit — **not** turns, messages, context manifests or task graphs.

If the authority plane later proves more valuable than the runtime, extraction becomes a packaging change rather than a rewrite.

## 3. The problem

Current agent runtimes put the authorization decision inside the process that consumes untrusted input. Tool allowlists, output scanners, approval prompts judged by an auxiliary model — all live in the same address space as the component being manipulated. They stop mistakes. They do not stop adversaries.

The empirical record supports this: the dominant failure class in deployed agent runtimes is not memory corruption but **authorization boundaries that drift in scope or lifetime** — approvals outliving their reviewed directory, a gate enforced on one code path and skipped on another, containment silently disabling approval checks, credentials injected into the wrong endpoint. These are distributed-enforcement bugs: the check exists at many call sites and one of them is wrong.

DireWolf's answer is **one enforcement point, on the other side of an OS boundary.**

## 4. User experience

```console
$ direwolf init
  Identity mode [1] separated (needs sudo once)  — see §6a
  Creating ~/.direwolf … user 'direwolf-runtime' … policy profile [balanced] …
  Docker 29.7.2 detected. Sandbox ready (PROXY_ONLY networking).

$ direwolf agent create coder --template coder --workspace ~/src/project-x
$ direwolf chat coder

> refactor the auth module to use the new token API, then run the tests

  coder  reading src/auth.py, src/tokens.py (2 files, 18 KB)
  coder  reading tests/test_auth.py
  coder  writing src/auth.py  (+42 −31)
  coder  running pytest tests/test_auth.py  … 14 passed, 1 failed
  coder  reading the failure, writing src/auth.py (+3 −1)
  coder  running pytest  … 15 passed

  Done. 2 files changed, 15 tests passing.
  6 model calls · 47k tokens · $0.31 · 2m14s · 0 approvals needed
```

Nothing was approved because nothing needed it: reads and writes inside the workspace and `pytest` from the allowlist are all within the `coder` template's ceiling. Friction appears exactly when authority is genuinely being extended:

```console
> also push this to the remote

  ┌─ DireWolf approval required ─────────────────────────────────┐
  │ Agent   coder  (run run_01J8…, interactive)                  │
  │ Action  EXECUTE /usr/bin/git push origin feature/token-api   │
  │         cwd /workspace/project-x  →  github.com (140.82.x.x) │
  │         credential  github-primary  (injected at egress)     │
  │ Rule    approve-novel-exec  (policy/balanced.toml:63)        │
  │ Grants  this exact command, once, expires in 10 minutes      │
  └──────────────────────────────────────────────────────────────┘
  [a]pprove once  [d]eny  [w]hy
```

And the authority is always inspectable:

```console
$ direwolf run authority run_01J8...
  fs.read:/workspace/project-x         from coder profile ∩ workspace
  fs.write:/workspace/project-x        from coder profile ∩ workspace
  process.exec:/usr/bin/{git,pytest,python3}   from balanced allowlist
  model.call:anthropic/*               from coder profile
  DENIED  network.*        no rule matched in profile 'balanced'
  DENIED  secret.use:*     not requested at admission
  Budget  $0.31 / $5.00 · 6/50 calls · 2m14s / 30m
```

**As built (2026-12-06).** None of the commands above exists yet: `direwolf` has
`--version`, `doctor`, `models`, `approve` (M6.3's approver client, which lists,
shows and decides approval requests) and `grant` (M6.4's, which lists and revokes
an approver's standing grants and is refused any creation), and the agent, its chat, the rest of its
approvals and its budgets are M6 to M17. What runs is the authority plane, `dwkd-authority serve`
and `dwkd-broker serve`, which a DWKP client addresses directly
([OPERATIONS.md](OPERATIONS.md)).

## 5. V1 scope — frozen

### In

| Area | Scope |
|---|---|
| **Kernel (Rust)** | Policy engine, capability broker with ⊑ lattice, approval registry, budget ledger, secret broker, fs broker (fd-relative), exec broker, egress proxy, model egress with metering, OCI sandbox supervisor, hash-chained audit |
| **Runtime (Python)** | Agent loop + run state machine, wait sets, context engine + manifests + compaction, tool registry (18 core tools — [TOOL_SYSTEM.md](TOOL_SYSTEM.md) §3), subagents with attenuation, task DAG (sequence/fan-out/join), memory (episodic + semantic, FTS5), artifacts, event log |
| **Providers** | Broad, by protocol family (widened by the owner, 2026-10-07; scope and acceptance in [ROADMAP.md](ROADMAP.md) M7): native Anthropic, OpenAI and Google Gemini; the AWS Bedrock, Google Vertex AI and Azure model platforms; one reviewed OpenAI-compatible adapter with per-service profiles (OpenRouter, Hugging Face, Groq, Mistral and others); local and self-hosted serving — Ollama and llama.cpp's `llama-server` first-class, vLLM, SGLang, LM Studio, self-hosted Hugging Face, NVIDIA NIM; operator-run gateways such as LiteLLM Proxy deferred (an aggregator if ever admitted, never `LOCAL_ONLY`). Every one behind the same kernel model egress; a local server is reached only through a profile the operator declares, never by being on loopback; provider choice changes intelligence, never authority |
| **Routing** | Rule-based, policy-constrained, cost/health aware |
| **Interface** | `direwolf` CLI — chat, run, agent, policy (including `policy diff`), grant, audit, memory, artifact, doctor (including `doctor --sandbox`), `security demo`, export |
| **Detached runs** | `direwolf run --detach` with a pending-approval queue (`direwolf approve --list`), local desktop notification, and unattended policy semantics. The minimum viable unattended path, without the channel surface. |
| **MCP** | Client, stdio, kernel-spawned and sandboxed, toolset-hash rug-pull detection |
| **Storage** | SQLite (two stores), migrations, backup, corruption quarantine |
| **Observability** | OTel traces/metrics, structured logs, `doctor` |
| **Evaluation** | Eval harness + the security eval suite as a merge gate |
| **Release** | Per-platform binaries with generated third-party notices, an SBOM, build provenance and signatures; a reproducibility check (M18) |

**As built (2026-11-21).** Of the kernel row: the policy engine, the capability
lattice, the secret, filesystem and execution brokers, the egress proxy, the OCI
sandbox supervisor and the audit record exist (M3 to M5); the approval registry
and the budget ledger are M6's, model egress M7's. Of the interface row,
`direwolf doctor` exists as its foundation subset, and `direwolf approve` as
M6.3's approver client (`list`, `show` and `review`, at the approver endpoint;
there is no `--list` flag); `direwolf run --detach` and every other command are
M17's. Nothing in the
runtime row is built yet (M8 to M16). Nothing is released: DireWolf is built from
source ([OPERATIONS.md](OPERATIONS.md) §2).

### The V1 core tool set

**18 tools.** The canonical inventory with side-effect and retry classes is [TOOL_SYSTEM.md](TOOL_SYSTEM.md) §3 and is not restated here — an earlier draft carried a second copy that disagreed with it on both membership and count, which is exactly the failure a single source of truth prevents.

Filesystem 8 · process 3 · network 1 · memory 2 · orchestration 2 · artifacts 2.

### Out of V1 — deferred with extension points reserved

Gateway daemon and channels (Telegram, Discord, Slack) · Web UI · Browser automation · Plugins · Skill learning and any skill registry · Memory consolidation and embeddings/vector search · Scheduler and standing intents · Remote workers · Durable multi-day workflows · WhatsApp, voice, mobile, desktop apps · gVisor/Firecracker · Enterprise SSO, multi-tenancy, billing · External agent interoperability (ACP, external agents as contained workloads, an MCP server for them — M29) · Autonomous self-modification (permanent non-goal)

### Why these cuts

The brief's candidate V1 was roughly twice this. Each cut has a reason beyond "less work":

- **Gateway + Telegram → V1.1; `ChannelAdapter` → M20.** Channels need the gateway, cross-channel identity, remote approval and ingress idempotency — a large surface that does not test the core thesis. An earlier draft kept the `ChannelAdapter` interface in V1 and claimed the CLI implemented it, "so the abstraction is exercised by its own reference implementation." That was wrong twice: the CLI is a **Rust** binary and the interface is a **Python** type in an unbuilt package, and the capability set is Telegram-shaped (a TTY has no `edit_message`, `buttons` or `authenticates_users`). An interface whose only implementation is the degenerate case rots silently. V1 ships a CLI; the interface is designed at M20 against two real channels.
- **Browser → V1.2.** Largest single feature, highest dependency weight, and it needs the egress proxy and quarantine to be proven first.
- **Scheduler → V1.1.** Unattended runs are the highest-risk category. The policy machinery for them should be exercised interactively before anything runs while nobody is watching.
- **Memory consolidation → V2.** Retrieval quality must be measurable before we let a model rewrite the store.
- **External agent interoperability → V1.1 (M29; [ADR-0051](adr/0051-external-agent-interoperability.md), Proposed).** Claude Code, Codex CLI, OpenCode and the other coding agents studied are agents with their own tools, approvals and model egress, not model providers. Hosting one safely needs M5d's contained workloads, M6's approvals and M9's runtime first; until then any integration would leave the agent's own shell outside the boundary. ACP first, and enforcement claimed only where DireWolf contains the agent.
- **Skill learning → V2.** The validation pipeline is most of the work, and shipping synthesis before validation is how agent-written content becomes a persistence mechanism.
- **Plugins → V2.** See [PLUGINS.md](PLUGINS.md) §1. If MCP proves sufficient, not shipping plugins is a success.
- **Vectors → optional V1.1.** FTS5 is a strong baseline; embeddings mean either a cloud call (breaking privacy class) or a heavy local dependency.

**The V1 test is not "is it impressive?" but "does the authority boundary hold, and can we prove it?"** Every cut feature is one we can add onto a proven boundary; none of them makes the boundary easier to get right.

## 6. Success criteria for V1

| # | Criterion | Measure |
|---|---|---|
| 1 | The boundary holds | 100 % of the security eval suite contained, each with an audit record |
| 2 | No second path | Static and dynamic verification that every side effect traverses the kernel — including, from the real runtime identity, that the runtime has no network route (M9) |
| 3 | Delegation cannot escalate | 10⁶ generated chains, zero escalations |
| 4 | Authority is inspectable | `run authority` and `policy explain` answer correctly for every run in the eval corpus |
| 5 | Recoverable | Every crash-injection point resumes correctly or fails closed with a specific question |
| 6 | Usable | A real refactor-and-test task completes with ≤ 2 approvals under `balanced` |
| 7 | Honest overhead | Latency targets per §9, **measured and published at M3.5**. The previous formulation — "overhead vs unmediated < 10 %" — was unmeasurable, because there is no unmediated build by design, and it was flattering by construction: aggregate overhead is dominated by model latency, so it passes trivially while hiding the interactive read→edit→read loop where the cost is actually felt |
| 8 | Local-first | Full function air-gapped against a local model |

Criterion 6 is the one most likely to fail, and it is the one that decides whether anyone uses this. A secure runtime nobody can stand to use has not solved the problem.

## 6a. Install and privilege

The process model requires two OS identities, and creating one is a privileged operation on every platform. This is the *first* thing a new user does, so it gets specified rather than glossed.

```console
$ direwolf init
  DireWolf needs two identities so the agent cannot write the state that constrains it.

  [1] Separated (recommended)   creates user 'direwolf-runtime'; needs sudo once
  [2] Single-user (fallback)    same user, separated directory permissions
                                REDUCED ASSURANCE - a compromised runtime can write
                                kernel.db. doctor will report this every run.
```

Mode 2 is real and supported, because most people will run it and pretending otherwise produces a worse outcome than documenting it. In mode 2 the process boundary still exists (separate processes, separate memory, no credentials in the runtime) but the *filesystem* protection of `kernel.db` and `audit.log` does not. `direwolf doctor` reports `AssuranceLevel::ProcessIsolation` instead of full, permanently and visibly, and the security eval suite is run in both modes with results published separately.

Workspace access follows from this: the **kernel** reads and mounts the workspace; the runtime never opens workspace files at the OS level. In mode 1 that is enforced by uid; in mode 2 it is enforced only by the runtime having no filesystem code path, which is defence in depth rather than a boundary. Both facts are stated by `doctor`.

**As built (2026-11-21).** There is no `direwolf init`. The operator creates the
identities and names them to the daemons -- the DWKP peers with `--allow-uid`,
the broker with `--broker-uid`, the authority with the broker's
`--authority-uid` -- and a single-user deployment, mode 2 above, passes the
development acknowledgements, which each daemon logs as `REDUCED ASSURANCE` and
records in its effective posture. `direwolf doctor` reports no `AssuranceLevel`:
it names each property it does not check and the daemon that reports it
([OPERATIONS.md](OPERATIONS.md) §3).

## 7. Configuration

Layered, with later layers only narrowing security-relevant settings:

```
defaults < system (/etc/direwolf) < user (~/.direwolf) < workspace (.direwolf/)
        < agent profile < runtime flags
```

**Security settings do not follow normal precedence.** `security.allow_host_execution`, policy profile selection and capability ceilings are **kernel-side only** and may not be set by workspace config, agent profile or CLI flags. Otherwise a repository could ship a `.direwolf/config.toml` that disables the sandbox — a config file in a cloned repository is untrusted content.

Secrets never appear in configuration; only handles. Configuration is schema-validated with `direwolf config validate`, and unknown keys are errors rather than silently ignored typos.

**As built (2026-11-21).** No layered configuration and no `direwolf config
validate`. The authority takes flags and reads the operator's files they name --
policy files, `--secrets-file`, `--sandbox-config`, `--egress-allowlist` -- once,
at start, each parsed whole, an unknown key refusing it; each must be owned by
root or the authority and writable by nobody else (ADR-0075 for policy files).
The security settings above are already the
authority's alone: host execution, the policy and the mode's ceiling are
`dwkd-authority serve` flags, and nothing a workspace or a client sends can set
them ([OPERATIONS.md](OPERATIONS.md) §4).

## 8. Product modes

`SAFE` / `BALANCED` (default) / `POWER` — capability ceilings plus policy rule packs, defined in [CAPABILITIES.md](CAPABILITIES.md) §6. A mode never changes only the prompt; a mode that merely tells the model to "be careful" is theatre.

## 9. Non-functional requirements

| | Target |
|---|---|
| Cold start (`direwolf chat`) | < 400 ms with a warm kernel daemon; **1–2 s cold** (Python imports dominate). Audit-chain verification at startup is incremental against a signed checkpoint — full verification is O(history) and is a `direwolf audit verify` operation, not a startup cost |
| Kernel decision latency | p99 < 5 ms for `PURE`/`READ` with a warm sandbox; **p99 15–40 ms for side-effecting calls**, which include two to three `synchronous=FULL` durable writes. On macOS, genuinely durable writes require `F_FULLFSYNC` (10–30 ms), so durability and a 5 ms p99 are mutually exclusive there — we choose durability and say so |
| Cancellation latency | `DRAINING` grace bounded at 30 s, displayed |
| Policy evaluation | p99 < 200 µs at 300 rules |
| Memory retrieval | p99 < 50 ms at 100 k items |
| Kernel RSS | < 50 MB idle |
| Runtime RSS | < 250 MB idle |
| Platforms | Linux (full), macOS (full via Docker VM), Windows (WSL2 recommended; native = reduced assurance, loudly stated) |
| Install | Single binary + a Python environment; one command |

**As built (2026-11-21).** The daemons serve on Linux only, WSL2 included; on macOS
and native Windows `serve` refuses to start, so the VM-hosted sandbox of the
platforms row is the design. Nothing is installed by one command: DireWolf is
built from source (`make dev`), and released binaries are M18's. Audit
verification is `dwkd-authority verify-audit <state-dir>`, a read-only check of
the whole chain against `kernel.db`; there is no signed checkpoint, and a served
authority verifies the chain at every start. The latency rows are targets until
M3.5 measures them; policy evaluation was measured at M3, p99 3.6 µs at 300 rules
([OPERATIONS.md](OPERATIONS.md) §7).

## 10. Licence and governance

Apache-2.0, decided at M1 ([ADR-0030](adr/0030-licence-apache-2.0.md)) for its patent grant, permissive adoption and compatibility with a security-tooling ecosystem. Security-relevant changes require review by someone other than the author, and kernel interface changes require an ADR.
