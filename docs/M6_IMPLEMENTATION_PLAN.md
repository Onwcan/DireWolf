# M6 implementation plan: Approvals and budgets

**Current state (2026-12-16): M6 closed within its accepted engineering scope.** M6.0 to M6.7 are complete. M6.7 is committed as `d7ed87a`; CI #267 (run 49603195776, attempt 1) passed 33 of 33 and CodeQL #73 4 of 4 at it, and `make m6-gate-check` on that run's job logs reports `HOSTED EVIDENCE COMPLETE` (37 of 37). The closure is the sole maintainer's decision of 2026-12-16, within M6's accepted engineering scope; independent human review has not been performed and is not waived, and governance compliance is not met ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md)). M3.5 is next and has not started ([M3_5_PREPARATION_HANDOFF.md](M3_5_PREPARATION_HANDOFF.md)). *As of 2026-12-13 (M6.7):* M6.0 to M6.6 are complete. M6.7 -- adversarial verification and closeout -- is built locally on `188ff75` and not committed: it changes no production source, adds nine cross-boundary cases, the approval crash evidence's joint charge and the M6 acceptance gate, re-runs F-02's concurrency campaign (20 of 20 killed) and triages all 86 open code-scanning alerts ([M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md)). Its hosted run, the review status and the owner's decision are pending, and **M6 is not closed**; the closeout package is prepared ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md)). *As of 2026-12-13 (M6.6's closeout):* M6.0 to M6.6 are complete. M6.6 -- host execution under approval, `1a05681` -- is closed by the sole maintainer's decision, with no independent review performed; [ADR-0086](adr/0086-host-execution-under-approval-mandatory-a2-exact-identity-and-the-landlock-boundary.md) is accepted, OD-1 to OD-10, OD-8 as its option (b), on CI #262's evidence at `1a05681`, 33 of 33 ([M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md)). Its exit is wired and shown to deny: host execution is not enabled, and Landlock is not implemented. M6.7 is next and has not started (§10). *As of 2026-12-12:* M6.6 was implemented locally on `161fec2` and not committed. *As of 2026-12-11:* M6.0 to M6.5 are complete. M6.5 --
`82de598`, and M6.5.1, its process-output and `PROXY_ONLY` integrations,
`b5a571a` -- is closed by the sole maintainer's decision, with no
independent review performed; ADR-0085 is accepted, OD-1 to OD-14 as
revised, on CI #260's evidence at `0bf010f`, 33 of 33
([M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md)). M6.6 is next and has
not started (§10). *As of 2026-12-10:* M6.5.1 was built locally on
`33b1be1` and not committed. *As of 2026-12-07:* M6.5 was built locally
on `3bf50ab` and not committed. As of 2026-12-06: M6.0 to M6.4 are complete. M6.3 and M6.4
are each closed by the sole maintainer's decision, with no independent
review performed. M6.4 is committed as `ef82273` and hosted-verified by
CI #245 at `07d3005`, 33 of 33; ADR-0084 is accepted. No standing grant can
be created or spent in any shipped build. M6.5 is next and has not started
(§10). The rest of this introduction is the plan as written for M6.0.

**As of 2026-11-24 (M6.0).** The bounded plan for M6
([ROADMAP.md](ROADMAP.md): binding hash; approval registry with scopes,
expiry and single-use burn; standing grants with the 90-day cap and
`require_untainted_run`; kernel-rendered prompts; hierarchical subtractive
budgets; unattended `DENY`). **Nothing of M6.1 to M6.7 is built**, no
approval operation exists, and no approval, grant or budget authority is
active. The decisions it rests on are
[M6_0_DECISION_PACKAGE.md](M6_0_DECISION_PACKAGE.md); what came before is
[M6_PREPARATION_HANDOFF.md](M6_PREPARATION_HANDOFF.md). The milestone order
stays M6 → M3.5 → M7 → M8 → M9.

The phase labels M6.1 to M6.7 are this plan's, not roadmap milestones.

## 1. Baseline

| | |
|---|---|
| Revision | `0bd727d` on `main` (`0bd727ded1ce8aea25764efcae67c8b7ef5ef99b`), equal to `origin/main` |
| CI | #216, [run 45276662436](https://github.com/Onwcan/DireWolf/actions/runs/45276662436): attempt 2 succeeded, 33 of 33 job records; attempt 1's only non-success was `tests (make test) (macos-latest)`, cancelled, which made its aggregate `CI` job fail |
| Push workflow (CodeQL) | #34, [run 45276662285](https://github.com/Onwcan/DireWolf/actions/runs/45276662285): 4 of 4 |
| Namespace evidence | `sandbox egress`: `namespace evidence: 5 tests, 10 markers, each exercised` -- F-16's six cases, F-05's two, the hidden-pid peer reader, and the bind mount inside a workspace refused `MOUNT_CROSSING` |
| Approver boundary | `authority boundary`: "approver evidence: 1 test, 6 cases contained, three identities" |
| Ownership | `authority boundary`: the cross-uid ownership tests; `sandbox agent`: `i09-runtime-holds-only-what-the-operator-declared` at `hosted-three-identity` |
| `net.http` | 193 cases, `obligation-unenforceable` among them |
| Not exercised hosted | a casefold filesystem (`canonical filesystem` lists it NOT EXERCISED, with the cross-device link; the bind mount is NOT EXERCISED in that job by design and exercised in `sandbox egress`) |
| Store schema | 14 (`state/schema.rs` `CURRENT_VERSION`) |
| Records | ADR-0075 Accepted; ADR-0063, ADR-0067, ADR-0077 (OD-1) accepted 2026-11-24, recorded in `5520ab8`; ADR-0078 (OD-2) accepted 2026-11-24; ADR-0062, ADR-0076 and ADR-0079 accepted 2026-11-25; ADR-0064 and ADR-0080 accepted 2026-11-27 |

## 2. The M6.0 gate

| Gate | Needs | State |
|---|---|---|
| **M6.0a** the channel and the principal | ADR-0063, ADR-0067, ADR-0077 OD-1 | **met**: recorded in `5520ab8`; CI #218 at `6475172`, 33 of 33 |
| **M6.0b** the assurance policy | ADR-0078 (OD-1 to OD-3) | **met**: accepted 2026-11-24, as recommended |
| M6.1's own record | [ADR-0079](adr/0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md), amending ADR-0021 (§4 below) | **Accepted** 2026-11-25, OD-1 to OD-5, on CI #225's evidence |

Both are met: M6.1 may start, and M6.3 starts with its assurance policy
decided.

## 3. Security invariants for M6.1 to M6.7

Each is a property a phase's tests must hold, not an aspiration. Changing one
is a new ADR.

1. **The runtime is never an approver.** Approval-shaped input on DWKP is an
   unknown field; no descriptor is received on either endpoint (TX061); a
   coding agent's permission mode, remembered approval or token is never
   authority (ADR-0067 §4, ADR-0077 §4).
2. **The approved action is immutable.** An approval covers the canonical
   action and context it was granted for; an action changed after approval
   is denied (`approval.drift_detected`) or needs a new approval.
3. **An approval is not transferable** between principals, agents, runs,
   resources, environments or security states; a parent and a child never
   spend each other's.
4. **Single use is transactional.** With `max_uses = 1`, of two concurrent
   spenders exactly one succeeds; the burn commits with the effect's intent,
   inside ADR-0064's gate; no crash or restart resurrects a spent use.
5. **Revocation is authoritative.** A revoked approval, a changed policy
   revision, a risen taint, a new tenure or epoch, a reaped run and a revoked
   ownership each leave no spendable approval.
6. **Obligations are enforceable.** An approval binds the decision's
   obligations, and only obligations the route keeps (ADR-0076); a spend
   never reports one kept that was not.
7. **Displayed content cannot make authority.** The trusted client renders
   the kernel's canonical data; agent prose is a separate, labelled region,
   and nothing in it changes what is bound.
8. **Unattended stays `DENY`.** No decision within the window means no
   execution; `approval.expired` and `approval.denied` stay distinct, and only
   denials count toward fatigue (APPROVALS.md §8).
9. **Standing grants never widen.** Never created from a prompt; a hard
   90-day cap; bound to a principal and an agent; `require_untainted_run` by
   default; listed and revocable.
10. **Budgets subtract.** A child's allowance is reserved from its parent's;
    fan-out mints nothing; overflow, underflow and races refuse; settlement
    returns at most what was reserved.
11. **Host-local execution stays disabled** without the operator's opt-in, a
    per-invocation approval, the assurance ADR-0078 requires, executable and
    environment identity at use, and the confinement ADR-0070 OD-D decides.
    Nothing in M6.0 changes it.
12. **Assurance is never overstated.** A0 never suffices; an approval records
    the level actually provided; A1 is never A2; an A2 class without a
    verified factor is `DENY`.

## 4. The binding contract (M6.1's input)

[APPROVALS.md](APPROVALS.md) §2 and [ADR-0021](adr/0021-approval-binding-v2.md)
(as amended by [ADR-0032](adr/0032-wire-contract-framing-strict-json-and-jcs.md):
`SHA256(jcs({...}))`) name eleven fields; APPROVALS.md adds a schema member.
Nothing has ever been encoded (ADR-0032: "Nothing is hashed or MACed yet"),
so M6.1 encodes the first version. Its record amends ADR-0021 for two
additions ADR-0067 §7 proposes or this plan finds necessary: the requesting
principal, and the schema member.

### 4.1 Encoding

- **JCS** through `dwk_proto::json::to_canonical_bytes` (`dwk-proto/src/json/jcs.rs`),
  the one canonical encoding (ADR-0032, key rule per ADR-0034); **SHA-256**
  through the authority's own `Sha256Hash` (`state/digest.rs`). No new
  dependency.
- **Domain separation:** the object's member
  `"schema": "direwolf.approval.binding.v1"` (JCS sorts it among the
  others; ADR-0079 §2); a later field set is a new schema string, never a
  reinterpretation.
- **Integers past 2^53 - 1** -- a device or inode number, a byte count --
  are decimal strings: DWKP's integers stop there (`wire::scalar`), and a
  JCS number is an IEEE-754 double.
- **Sets** (inodes, handles, addresses, obligations) are sorted arrays of
  their canonical strings, duplicates refused.
- The binding is computed in `dwkd-authority`. The runtime never computes
  one; the trusted client receives it as data. Golden vectors under
  `tests/protocol/vectors` only if a second implementation (Python) ever
  computes it -- none is planned.

### 4.2 Fields

"Hash" means inside `binding_hash`; "spend" means re-derived or checked in
the spending transaction. The producer is where the value comes from today.

| Field | Trusted producer (today) | Canonical form | Mutable | Hash | Spend | Negative tests |
|---|---|---|---|---|---|---|
| `schema` | constant | `direwolf.approval.binding.v1` | no | yes | -- | a different schema string never matches |
| `verb` | the decided `CanonicalAction`'s capability (`policy/action.rs`) | the verb's spelling (`fs.delete`) | no | yes | re-derived, equal | another verb on the same resource |
| `resource_identity` | files: `FileIdentity` (dev, ino) from the resolver (`resource/fs`); executables: `ExecutableIdentity` (canonical path, SHA-256) from `resource/exec`; hosts: the pinned address set and the decided name (`state/net_http` plan); a credential: the handle | a tagged object; dev and ino as strings; addresses sorted | **yes** (the world changes) | yes | re-resolved, equal; else drift | a swapped inode at the same path; a rewritten binary; a changed DNS answer |
| `canonical_args` | process: the checked argv (`resource/exec/argv.rs`); `net.http`: method and the URL's SHA-256 -- never the path or query (ADR-0050 §13); file writes: the content's SHA-256 | an object per route | no | yes | recomputed from the actual request, equal | one changed argument; another body |
| `workspace_id` | the run's bound workspace (`state/config.rs` `WorkspaceId`) and its root's identity | the id; the root's dev and ino | root can be replaced | yes | root re-pinned (`RootError::Replaced` denies) | a replaced root |
| `environment_profile` | **mismatch:** `policy::Environment` is `Sandbox` or `Host` only; it carries no profile id, though its comment says one travels. M6.1 defines it: `host`, or for a sandbox the operator file's runtime client, image and probe digests (`sandbox::operator`) and the measured assurance level | a tagged object of digests | the environment is re-measured | yes | the broker's re-judged environment, equal | sandbox-granted spent on host; another image digest |
| `credential_handles` | `secret::metadata::SecretHandle` and its revision (`secret_revision`) | sorted `handle@revision` | revoked or replaced | yes | each revision current, not revoked | a replaced credential; one added |
| `agent` | **mismatch:** no `AgentId` exists. A run is admitted under an agent profile (`ProfileName`, `profile_principal`); sub-agents arrive with the agent loop (M8+). M6.1 binds the profile's name and revision | `profile@revision` | revision can change | yes | equal | another profile; a profile revision changed |
| `requester` (new) | the run's subject (`state/identity.rs` `AuthenticatedSubject`), held under ADR-0063's ownership | `uid:N` | ownership can be revoked | yes | still the run's subject, still permitted | another principal's run; a revoked delegate |
| `scope` | the matched rule's `ApprovalSpec` (`policy/approval.rs`: `ApprovalScopeKind`, TTL, `max_uses`) plus its resolved payload | the scope's tag and payload: `path_set` sorted identities, `path_subtree` root identity and verbs, `executable_and_argv` identity and argv shape, `host_and_methods` name, addresses and methods, `credential_use` handle and origin | no | yes (the scope, not each action) | the actual action is **within** the scope | an action outside the scope; a fourth inode for a three-file `path_set` |
| `taint_level` | the run's taint (`policy::TaintLevel`; `state/taint.rs`, ADR-0062) | `NONE`, `LOCAL_UNVERIFIED`, `EXTERNAL_UNTRUSTED` | **rises** | yes (at grant) | current taint not above it | the patient attack: approve clean, spend tainted |
| `privacy_class` | the decision's capability constraints (`capability/constraint.rs` `PrivacyClass`) | its spelling | no | yes | equal | a wider class |
| `obligations` | the decision record's obligations (`policy/obligation.rs`), each one the route keeps | sorted canonical spellings | no | yes | the re-decided rule carries the same set | a later match without `network_deny` |
| `run_id` | the request's run (`wire::id::RunId`) | the id | no | **no** (one hash serves a standing grant) | equal for a run-scoped approval; absent for a grant | spent in another run; after the run is reaped |
| `policy_revision` | the active policy's `Sha256Hash` (`state/policy_state.rs`) | hex | changes at a start | no | equal, or the approval is void | a policy changed between grant and use |
| tenure | the lease epoch (`wire::scalar::Epoch`) and the holder's incarnation (`state/identity.rs`) | -- | yes | no | the run's tenure still live (the fence) | a restart; a takeover |
| `not_after`, `max_uses`, `uses` | the authority's clock; the rule's `ApprovalSpec` | -- | `uses` | no | `now < not_after`, `uses < max_uses`, atomically | expired; the second concurrent spender |
| request id, nonce | the registry | -- | burned | no | single use | replayed decision; replayed nonce |
| approver, channel, assurance | the approver endpoint's kernel report; the factor if any | -- | no | no | the approver still in the set, not the requester | self-approval; a removed approver; A1 for an A2 class |

**Broad scopes without aliasing.** A broad scope's hash covers the scope's
descriptor, not one action; every spend computes the actual action's own
canonical form and requires it inside the scope, and `approval.used` records
that action's fingerprint. Two distinct actions are two uses of one approval,
never one action.

## 5. The phases

Each phase ends with a green hosted run and its evidence lines read, and is
its own commit group or groups. Nothing in a later phase starts until the
earlier one's exit holds.

### M6.1 -- canonical approval binding

| | |
|---|---|
| Scope | the binding type and its hash; nothing stores, asks or spends one |
| Depends on | M6.0a; its own ADR (amends ADR-0021); ADR-0062, ADR-0076 accepted by its closeout |
| Reuses | `CanonicalAction`, `ApprovalSpec`, `FileIdentity`, `ExecutableIdentity`, the `net_http` plan's pinned addresses, `SecretHandle`, `TaintLevel`, `PrivacyClass`, `Obligations`, `dwk_proto::json::to_canonical_bytes`, `Sha256Hash` |
| New | an authority-internal `ApprovalBinding` built only from decided, resolved values; `binding_hash()`; the environment-profile and agent identities §4.2 defines |
| Store / protocol | none |
| Tests | property: every field's change changes the hash; equal actions equal hashes; distinct inodes, binaries, address sets never alias; JCS vectors; integers past 2^53 as strings; no constructor takes a runtime-supplied field |
| Adversarial | the §4.2 negative column, one test each |
| Mutation | each field dropped from the hash, in turn: a named test must fail |
| Hosted | `make test` on three platforms |
| Exit | the above; no registry, endpoint operation or spend |
| Forbidden | any persistence, any DWKP or approver operation, any spend |

**State (2026-11-25): hosted-verified and accepted.** Committed as
`b87f2d4`; CI #225 ([run 45492684496](https://github.com/Onwcan/DireWolf/actions/runs/45492684496)) passed 33 of 33 jobs --
the binding's 33 tests on Linux, Windows and macOS, its five Linux
real-authority tests, the oracle's five tests on each platform, TX066 and
TX067 -- and the Push workflow ([run 45492684058](https://github.com/Onwcan/DireWolf/actions/runs/45492684058)) 4 of 4.
[ADR-0079](adr/0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md) is the record, accepted 2026-11-25 with ADR-0062
and ADR-0076; [M6_1_IMPLEMENTATION.md](M6_1_IMPLEMENTATION.md) is the
report. `make approval-binding-mutations` (43 of 43) is local evidence.
M6.2 starts once these acceptance records are committed and their own CI
is green.

### M6.2 -- the kernel-owned registry

| | |
|---|---|
| Scope | durable requests and approvals; atomic burn; revocation; restart |
| Depends on | M6.1; ADR-0064 accepted by its closeout; its own ADR (the schema) |
| Reuses | `state/schema.rs` migrations, `state/gate.rs` (ADR-0064), `state/audit.rs`, `state/crash.rs`, `state/interleave.rs`, ownership (`state/ownership.rs`) |
| New | the next store schema (15 today): request, approval and use records; `approval.*` audit kinds (ADR-0067 §7) |
| Store / protocol | store migration; DWKP and the private protocol unchanged |
| Tests | burn atomic with intent; `uses` never past `max_uses`; expired, revoked, stale-revision, wrong-run, wrong-principal each deny; self-approval refused by a trigger |
| Concurrency and crash | N concurrent spenders, one effect; crash windows before, during and after the burn (`state/crash.rs`'s child); restart finds the use burned; revocation racing a spend under the gate |
| Mutation | the burn outside the intent's transaction; the `uses` check removed; the gate skipped |
| Hosted | `make test`; `authority-state-evidence` hosted if it is made a job |
| Exit | the above; no approver operation yet, so nothing grants |
| Forbidden | any operation that creates an approval from outside the authority |

**State (2026-11-26): built locally, not committed; hosted evidence pending.**
[ADR-0080](adr/0080-the-approval-registry-durable-requests-and-atomic-consumption.md) is the record
(Proposed); [M6_2_IMPLEMENTATION.md](M6_2_IMPLEMENTATION.md) is the report.
Store schema 15 holds requests, approvals and uses; a sandboxed launch
denied `REQUIRE_APPROVAL` at A1 records a request, and an approved one spends
its use after its intent, in its intent's transaction. The decision seam has
no production caller and the shipped build attaches no approver: nothing is
approvable before M6.3. Its hosted evidence is `make test` and
`make approval-registry-evidence`, a step of the `authority-transport` job;
its crash windows are in-process hooks on a reopened store, real process
termination not exercised (the report's §12). ADR-0064's acceptance package
is the report's §20.

**State (2026-11-27): committed; M6.2.1 evidence built locally.** M6.2 was
committed as `b8414fd`; CI #227 ([run 45859307449](https://github.com/Onwcan/DireWolf/actions/runs/45859307449)) passed 33 of 33,
its 27 registry cases each once. M6.2.1 --
[M6_2_1_SECURITY_EVIDENCE.md](M6_2_1_SECURITY_EVIDENCE.md) -- closes the three
evidence lines M6.2 left open, locally: 34 crash windows with real process
termination (an external supervisor kills the unit-test executable's child
with SIGKILL at each and another process recovers its files), the
thirteen binding members' drift, every unsupported scope and every A2 class
on its real route, the release build's separation from every test seam, and
54 of 54 mutants killed. It adds no authority; ADR-0080 and ADR-0064 stay
Proposed. Its hosted run is pending.

**State (2026-11-27): hosted-verified and accepted -- M6.2 is complete.**
M6.2.1 was committed as `f81b898`; CI #228 ([run 45985130343](https://github.com/Onwcan/DireWolf/actions/runs/45985130343))
passed 33 of 33 and the Push workflow 4 of 4: 34 registry cases, each
once, and 34 real-process crash cases in `authority boundary`, the
release build's separation, `make test` on three platforms.
[ADR-0080](adr/0080-the-approval-registry-durable-requests-and-atomic-consumption.md) is accepted, OD-1 to OD-6 as written, and
[ADR-0064](adr/0064-f02-authority-endings-serialised-with-decided-effects.md) as written, on 2026-11-27, each its own change. Crash
recovery, real-process crash evidence and scope and binding drift each
pass within M6.2's supported scope; positive broad-scope consumption is
not enabled, and nothing is approvable before M6.3. The closeout is
[M6_2_IMPLEMENTATION.md](M6_2_IMPLEMENTATION.md) §22; the mutation reviews are local.

### M6.3 -- the approver endpoint's operations and the trusted client

| | |
|---|---|
| Scope | list, show, decide on the approver endpoint (ADR-0067 §7); `direwolf approve` as the trusted client; rendering |
| Depends on | M6.2; **M6.0b (ADR-0078)**; its own ADR replacing TX065 |
| Reuses | `server/approver.rs`, `server/config.rs`, `server/peer.rs`, `crates/direwolf-cli` |
| New | the approver protocol's frames on that socket only; request ids and nonces; the client's renderer (control, ANSI and bidi characters stripped, bounded, truncation shown, agent prose labelled) |
| Store / protocol | approver frames; DWKP unchanged |
| Tests | a decision only from an authenticated approver; nonce single use; binding echoed and re-verified; level recorded |
| Real-process and adversarial | three identities: the runtime uid cannot list, show, decide or replay; no descriptor received; prompt-injection and terminal-control strings in agent text stay in the labelled region; an A1 decision for each ADR-0078 class refused |
| Mutation | TX065's successor rule; the approver check; the nonce burn; the level |
| Hosted | `authority boundary` three-identity suite extended |
| Exit | an A1 class approvable and spent once; every A2 class still `DENY` |
| Forbidden | any A2 class approvable without a verified factor; a remote channel; a terminal descriptor |

**State (2026-11-28): committed as `acfc9c0`, its production check corrected
at `481a970`; hosted-verified by CI #231 (run 46252352773), 33 of 33.**
[ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md) is the record
(Proposed); [M6_3_IMPLEMENTATION.md](M6_3_IMPLEMENTATION.md) is the report.
The approver endpoint answers one bounded `approver.list`, `approver.show` or
`approver.decide` per connection, after the kernel's judgement and through
the authority's worker; the start-up attaches the operator's set once; a
decision names its request id -- the challenge, no separate nonce, schema 15
unchanged -- and echoes the binding hash; `direwolf approve` renders the
authority's record escaped and whole and decides only on a typed line. A
sandboxed `process.exec` under `exact_action` is approvable at A1 and spent
once; every A2 class still denies. TX065 has its successor; TX069-TX071 hold
the new production seams. No revocation operation (ADR-0081 OD-4). The
genuine-identity and real-OCI evidence runs hosted only.

### M6.3.1 -- approval fatigue and revocation hardening

| | |
|---|---|
| Scope | APPROVALS.md §8's rate per run and `REPETITION` fault; production revocation (ADR-0081 OD-3, OD-4) |
| Depends on | M6.3; ADR-0064; its own ADR (ADR-0082) |
| Reuses | the registry, the worker, `serve_approver`, ADR-0064's gate, the environment's run end, `direwolf approve` |
| New | the request rate; the run's `REPETITION` fault (store schema 16, `run_fault`); `approver.revoke` by the grantor; `direwolf approve revoke` |
| Store / protocol | schema 16; approver protocol 1 additively; DWKP and the private protocol unchanged |
| Tests | the rate across bindings, answered and expired requests, the boundary, the clock moving back, separate handles; denials only committed ones; the fault's order and gate; revocation's state machine and its race with a spend |
| Real-process and adversarial | 18 new real-process crash cases; four identities refused or judged at the revocation; a second approver refused in production |
| Mutation | `approval-hardening-mutations`; M6.3's, M6.2's and F-18's campaigns again |
| Hosted | `approval-hardening-evidence` in `authority boundary`; the revocation identities; the production revocation and fatigue in `sandbox workload` |
| Exit | fatigue and revocation PASS on hosted evidence; ADR-0081 and ADR-0082 accepted |
| Forbidden | a revocation by anyone but the grantor; a configurable or disableable rate; a fault outside the ending section; an expiry counted |

**State (2026-11-29): built locally, not committed; hosted evidence pending.**
[ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md)
(Proposed) is the record; [M6_3_1_APPROVAL_HARDENING.md](M6_3_1_APPROVAL_HARDENING.md)
is the report. M6.3's formal closeout waits for it; M6.4 has not started.

**State (2026-12-01): committed as `2a3543c` and hosted-verified** (CI run
46311279185, every job but `dependencies` -- RUSTSEC-2026-0620, a reviewed
exception since `cc917f6` -- and again in CI #237, run 46668349455, 33 of 33
at `01c373b`): 57 hardening cases, 9 revocation-identity cases across four
identities, 11 production cases (3 real OCI), 56 real-process crash cases.
**ADR-0081 and ADR-0082 accepted 2026-12-01**: ADR-0082's OD-1 to OD-9;
ADR-0081's OD-1 (its vocabulary as ADR-0082 extends it), OD-2 and OD-5 to
OD-8, its OD-3 and OD-4 answered and replaced by ADR-0082. This
checkpoint's exit holds.

### M6.3.2 -- the authority's orderly stop

| | |
|---|---|
| Scope | M6.3.1 §23's stop limitation: a transport record queued when the server is told to stop is not written; `serve` has no orderly stop; PR #34's transport failure investigated |
| Depends on | M6.3.1; ADR-0041; its own ADR (ADR-0083) |
| Reuses | the worker and its rate limiter, the audit outbox, the accept loops, ADR-0052 §8's parked launches |
| New | the authority cut-off; the audit gate and the worker's last job; the final count (`window: final`); `settle`, one stop for `serve` and the harness; `SIGTERM`/`SIGINT` by one `sigwait` thread; exit codes 0 and 5; TX075, TX076 |
| Store / protocol | unchanged: schema 16, DWKP, approver protocol 1, the private protocol; `nix`'s `signal` feature, no new crate |
| Tests | the worker's queue in a chosen order on a real store; a held worker, a full queue, blocked senders, a deadline, a poisoned store, a parked launch; the approver endpoint and the harness's door on real sockets; the released `serve` under `SIGTERM`, `SIGINT`, `SIGKILL` |
| Mutation | `authority-shutdown-mutations` (28) |
| Hosted | `authority-shutdown-evidence` in `authority boundary` |
| Exit | the stop PASS on hosted evidence; ADR-0083's decisions the owner's |
| Forbidden | a signal handler; a stop operation on a socket; authority work begun after the stop; a drain past the rate limit; a stop reported complete that was not |

**State (2026-12-01): built locally, not committed; hosted evidence pending.**
[ADR-0083](adr/0083-the-authoritys-orderly-stop.md) (Proposed) is the record;
[M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md) is
the report. M6.3's formal closeout waits for its CI run; M6.4 has not
started.

**State (2026-12-02): committed as `c04121c` and hosted-verified; ADR-0083
accepted.** CI #238 (run 46887149984) at `c04121c`: `authority boundary` ran
`authority-shutdown-evidence` -- 36 named cases, each once (component 21,
in-process 6, real-process 9; stops complete 31, incomplete 3, killed 1,
poisoned 1) -- and the four transport stress tests; 31 of 33 jobs passed. The
macOS `make test` was never acquired by a hosted runner, in either attempt,
and did not run, so the run's aggregate failed. **ADR-0083 accepted
2026-12-02**, OD-1 to OD-6 as written. This checkpoint's exit holds; the
closeout and what it still waits for are in
[M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md).

ADR-0078 OD-3 keeps the presence factor out of M6. If a later decision brings
it in, **M6.3b** is its own checkpoint here: the factor's ADR and dependency
review, its verification in the authority over the binding hash and nonce,
enrolment and recovery, and hosted evidence -- before any A2 class is enabled
anywhere.

### M6.4 -- standing grants

| | |
|---|---|
| Scope | create, list, revoke on the approver endpoint; matching at spend |
| Depends on | M6.3; its ADR (revalidation across a policy change) |
| New | grant records (principal, agent profile, scope, `not_after` ≤ 90 days, uses); `grant.*` audit kinds; `StandingGrantState` gains its first real variant (`policy/context.rs`) |
| Tests | no grant from a prompt; the cap enforced at creation and use; `require_untainted_run` default; revoked or expired never used; a scope never widened |
| Adversarial | creating a grant through DWKP; a grant spent by another principal or profile; a grant surviving a policy change it should not |
| Exit | the above; creating any standing grant on the approver endpoint is an A2 act (ADR-0078 §1), and A2 is not in M6, so creation stays refused through M6 |
| Forbidden | an implicit grant; a grant with no expiry; an A1 path to a grant's creation |

**State (2026-12-06): complete; committed as `ef82273`, hosted-verified by
CI #245 (run 47660644807) at `07d3005`, 33 of 33; ADR-0084 accepted; closed
by the sole maintainer's decision, with no independent review performed.**
[ADR-0084](adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md) (accepted 2026-12-06, OD-1 to OD-12) is the record;
[M6_4_IMPLEMENTATION.md](M6_4_IMPLEMENTATION.md) is the report and
[M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md) the closeout. The grant's
record (schema 17), its predicate, limits, life and conditions, the
activation fence (Option A: a policy change ends every grant, never to
reopen), the grantor's revocation, an approver's own listing and the use
written with its intent are built. Creation stays refused in every build:
the approver endpoint answers `grant.create` with `ASSURANCE_UNAVAILABLE`.
Creation, matching and use run only in test builds, through a presence
fixture compiled into them alone.

### M6.5 -- hierarchical budgets

| | |
|---|---|
| Scope | a subtractive ledger: reservations from a parent, spends, settlement |
| Depends on | M6.2 (transactions, crash discipline); its ADR (units) |
| Reuses | the existing per-route bounds -- `NetBudget` (`state/net_http`), the process stream limits, `PROXY_ONLY`'s byte budgets -- as consumers, not as the ledger |
| New | budget units and a reservation ledger in the store |
| Tests | property: no amplification through children; checked arithmetic refuses overflow and underflow; settlement returns at most the reservation |
| Concurrency and crash | concurrent children on one parent; a crash mid-reservation and mid-settlement |
| Exit | the above; fan-out mints nothing |
| Forbidden | a budget that grows on release |
| As built (2026-12-07) | [ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md) (Proposed), schema 18: one root per admitted run from configuration, charged by `net.http` and sandboxed workloads in their intents' transactions, a second ceiling beside each route's own; reservations and settlement in test builds only ([M6_5_IMPLEMENTATION.md](M6_5_IMPLEMENTATION.md)) |
| As built (M6.5.1, 2026-12-10) | ADR-0085 revised; schema 19: a workload's capture capacity (both streams at the final policy-narrowed bound) charged with its intent, and a `PROXY_ONLY` environment's whole delegated allowance charged with its preparation's intent before the broker is asked -- eight dimensions, never refunded; the start checks every required charge ([M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](M6_5_1_RESOURCE_BUDGET_INTEGRATION.md)) |
| Closed (2026-12-11) | committed `82de598` and `b5a571a`; CI #260 at `0bf010f`, 33 of 33; ADR-0085 accepted, OD-1 to OD-14 as revised; closed by the sole maintainer's decision, its independent review not performed ([M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md)) |

### M6.6 -- host execution under approval

| | |
|---|---|
| Scope | the host floor (ADR-0045) wired to approvals; executable and environment identity at use |
| Depends on | M6.3; ADR-0078; ADR-0070 OD-D (Landlock) |
| Tests | without `--allow-host-execution`: `DENY`; without an approval: `DENY`; with an A1 approval: `DENY` (host execution is an A2 class); binary or environment drift: `DENY`; no sandbox-to-host escalation |
| Hosted | `process-broker` evidence |
| Exit (ADR-0078 §3) | **wired and shown to deny**; host execution is not enabled and M6 does not call it complete |
| Exit if M6.3b exists | the same, plus a launch with a verified A2 approval, its own evidence, and the Landlock decision applied |
| As built (2026-12-12) | ADR-0086 (accepted 2026-12-13, OD-8 option (b); committed `1a05681`, hosted-verified by CI #262; closed, [M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md)): the floor asks `approvals::required` and `approvals::available`; a host launch is A2 and A2 is unavailable, so it is denied with the opt-in (`ASSURANCE_UNAVAILABLE` on record), with an A1 approval, a stored A2 label, a held budget or after a restart, and asks for nothing; M4d's stand-in replaced by an exact-launch test fixture; drift shown at the binding and the fixture, descriptor-bound execution unchanged; Landlock not implemented (OD-8); schema 19, DWKP, private protocol 12, approver protocol 1, binding v1 unchanged ([M6_6_IMPLEMENTATION.md](M6_6_IMPLEMENTATION.md)) |

### M6.7 -- adversarial verification and closeout

Replay and substitution; file, DNS, executable and environment drift;
revocation and crash recovery; parent and child laundering (as far as M6
has children: profiles and runs); standing-grant widening; budget
amplification; fatigue; an agent's self-approval. Every ROADMAP M6
acceptance item mapped to a hosted evidence line; no NOT EXERCISED case
reported as passing; a final review; M6's records accepted; the closeout
the owner's.

**State (2026-12-13): built locally on `188ff75`, not committed; hosted
evidence pending.** No production source changes. Nine cross-boundary cases
on the real authority and store (`make m6-adversarial-evidence`, six
`end-to-end-fake-broker`, three `isolated-positive`), the approval crash
evidence's joint charge across its 56 real-process cases, one trusted-display
test, and `make m6-gate-check`, which judges a run's job logs against the
acceptance matrix -- 37 requirements, each to named evidence -- and reports
BLOCKED on CI #263's logs exactly on M6.7's own references. F-02's
concurrency campaign re-run: 20 of 20 killed; M6.7's own campaign: 5 of 5 killed. One defect
found and corrected, in the test harness: F-02's interleavings waited for ever
when an effect never reached their point; they are bounded now. No production
defect found. All 86 open alerts triaged one by one: none a confirmed defect,
none dismissed. The matrix is [M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md); the triage [M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md); the report [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md);
the closeout package [M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md).

## 6. Where the code meets M6

| Concern | Module today | M6's use |
|---|---|---|
| canonical action, environment | `policy/action.rs` | the binding's verb, environment |
| `REQUIRE_APPROVAL`, the rule's approval shape | `policy/effect.rs`, `policy/eval.rs`, `policy/approval.rs` | when a request is made; scope, TTL, uses |
| taint, standing grants | `policy/context.rs`, `state/taint.rs` | the binding's taint; `StandingGrantState` |
| obligations | `policy/obligation.rs`; each route's keeper (`state/net_http/plan.rs`, `state/process.rs`, `state/workload.rs`, `state/plan.rs`, `state/secret_use.rs`, `state/workload_egress.rs`) | only kept obligations are bound |
| resources | `resource/fs` (`FileIdentity`, the resolver), `resource/exec` (`ExecutableIdentity`, argv) | resource identity and args |
| principals, ownership | `state/identity.rs`, `state/ownership.rs`, `state/adoption.rs` | requester; self-approval refusal |
| the gate, crash windows | `state/gate.rs`, `state/crash.rs`, `state/interleave.rs` | the burn's transaction |
| store, audit | `state/schema.rs` (schema 15 since M6.2), `state/audit.rs` | the registry; `approval.*`, `grant.*` |
| approver endpoint | `server/approver.rs`, `server/config.rs`, `server/peer.rs` | M6.3's operations |
| secrets | `secret/metadata.rs` (`SecretHandle`), `secret_revision` | credential handles in the binding |
| existing bounds | `state/net_http` (`NetBudget`), process stream limits, the sandbox's byte budgets | budget consumers |
| canonical JSON | `dwk-proto/src/json/jcs.rs` | the binding's encoding |
| the client | `crates/direwolf-cli` (`doctor`, `models`; `approve` since M6.3) | `direwolf approve` |

## 7. A1, A2, and what M6 delivers

Under ADR-0078, accepted 2026-11-24, M6 delivers approvals at A1 for
sandboxed, non-credential, non-deleting actions; `secret.use`, `fs.delete`,
host execution and standing grants for them stay `DENY` until a verified
presence factor exists, and M6 builds none (OD-3). That is a smaller M6 than
"everything approvable", stated so; it is not a deferral hidden behind a
completed phase. If a later decision brings the factor into M6, M6.3b adds it
and M6.4 and M6.6 gain their A2 exits.

## 8. Evidence plan

| Phase | Required hosted evidence |
|---|---|
| M6.1 | `make test` on three platforms with the binding's property and vector tests |
| M6.2 | the registry's concurrency and crash tests in `make test`; the burn's mutation review recorded; M6.2.1: `make approval-registry-crash-evidence` (real process termination) and `make approval-registry-separation` |
| M6.3 | the three-identity approver suite in `authority boundary`, extended to every operation and refusal |
| M6.4 | grant creation (test builds), use, expiry and revocation in `make test`; `make standing-grant-evidence` (with the DWKP refusal) and `make standing-grant-crash-evidence` in `authority boundary`; the grant identities in `approver-operations-evidence`; `make standing-grant-separation` in `release build` |
| M6.5 | the ledger's property and concurrency tests in `make test`; `make budget-ledger-evidence` and `make budget-ledger-crash-evidence` in `authority boundary`; `make budget-ledger-separation` in `release build`; M6.5.1: the same tasks with their new cases, and the `ledger-*` cases in `sandbox-egress-evidence` |
| M6.6 | `process-broker` evidence: every deny case, each production-floor and host-floor outcome pinned; `make approval-registry-separation` with the exact-launch fixture's traces; with M6.3b, one approved launch (no M6.3b exists). Met on CI #262: 154 process cases, six cross-UID cases, seven release artifacts |
| M6.7 | every M6 acceptance item named in a hosted log line; NOT EXERCISED cases listed, never counted. As built: `make m6-adversarial-evidence` in `authority boundary`, and `make m6-gate-check`, the offline judge of a run's job logs against the acceptance matrix ([M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md)) |

## 9. Remaining risks

| Risk | Owner of the decision | Closed when |
|---|---|---|
| standing grants across a policy change | ADR-0084 OD-6, accepted 2026-12-06: Option A, the activation fence | closed: OD-6 accepted |
| no presence factor: the four A2 classes `DENY` through M6 | ADR-0078 OD-3 (accepted) | a factor's ADR, after M6 |
| casefold filesystem evidence | engineering | the hosted plan in the handoff §G runs |
| ISR2-07 branch protection | the owner | a ruleset, or a recorded decision |
| F-05 per-environment user namespace | upstream runtimes | partially completed, unchanged |
| F-12 artifact capture | M8 | its storage exists; until then `require_artifact_capture` refuses |
| M5e.2 | -- | partially completed, tracked by its existing issue |
| domain fronting, the shared kernel | accepted residuals | not closed |
| M6.3.2's authority change without a second reviewer; deferred 2026-12-05 by the sole maintainer's decision, not performed. M6.3's and M6.3.1's (`acfc9c0`, `2a3543c`) have none recorded either | CONTRIBUTING.md's security-sensitive rule, unchanged | a reviewer other than its author has reviewed `c04121c`'s authority change and the review is recorded; to revisit when a qualified reviewer is available, and before any stronger assurance or production-readiness claim |
| M6.4's authority change (`ef82273`) without a second reviewer; its closure the sole maintainer's decision of 2026-12-06, a recorded variance for that revision alone | CONTRIBUTING.md's security-sensitive rule, unchanged | a reviewer other than its author has reviewed `ef82273`'s authority change and the review is recorded ([M6_4_FORMAL_CLOSEOUT](M6_4_FORMAL_CLOSEOUT.md) §14) |
| M6.5's and M6.5.1's authority changes (`82de598`, `b5a571a`) without a second reviewer; their closure the sole maintainer's decision of 2026-12-11, a recorded variance for those revisions alone | CONTRIBUTING.md's security-sensitive rule, unchanged | a reviewer other than their author has reviewed both and the review is recorded ([M6_5_FORMAL_CLOSEOUT](M6_5_FORMAL_CLOSEOUT.md) §27) |
| sixteen code-scanning alerts opened by M6.5's and M6.5.1's analyses (#78 to #93, `rust/cleartext-storage-database` and `rust/cleartext-logging` in the test-only `budget_route_tests.rs`, `budget_resource_tests.rs` and `tests/sandbox_lifecycle.rs`) | engineering | each triaged; none dismissed by this record |
| six code-scanning alerts opened by M6.4's analysis (#72 to #77, `rust/cleartext-logging` and `rust/cleartext-storage-database` in the test-only `state/grant_route_tests.rs`) | engineering | each triaged; none dismissed by this record |
| M6.6's authority change (`1a05681`) without a second reviewer; its closure the sole maintainer's decision of 2026-12-13, a recorded variance for that revision alone | CONTRIBUTING.md's security-sensitive rule, unchanged | a reviewer other than its author has reviewed `1a05681`'s authority change and the review is recorded ([M6_6_FORMAL_CLOSEOUT](M6_6_FORMAL_CLOSEOUT.md) §27) |
| Landlock for host execution (ADR-0070 OD-D, unresolved) | ADR-0086 OD-8, accepted 2026-12-13: option (b), deferred | a reviewed confinement decision, its dependency's resolved closure, enforcement and hosted evidence, before any decision that enables a host launch |
| F-02's concurrency campaign not re-run on M6.6's code (the host campaign skips its release test, a TIMEOUT under floor mutants) | engineering | M6.7 re-runs it ([M6_6_FORMAL_CLOSEOUT](M6_6_FORMAL_CLOSEOUT.md) §22). *2026-12-13:* re-run locally by M6.7 on its final tree, 20 of 20 killed; the release test is bounded, so H02 is a named failure ([M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md) §3, §4) |
| 86 open code-scanning alerts, none triaged one by one; M6.6's analysis opened none | engineering | each triaged in M6.7; none dismissed without a recorded reason. *2026-12-13:* each of the 86 triaged on its own flow ([M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md)): none a confirmed defect, four reachable in a production build and none of them sensitive; all stay open, none dismissed. *2026-12-16:* 89 open: M6.7's analysis opened #94 to #96 in its own trusted-display test, synthetic test data; none dismissed |
| M6.7's change without a second reviewer (no production source; tests, harness, CI and documentation) | CONTRIBUTING.md's security-sensitive rule, unchanged | a reviewer other than its author has reviewed it and the review is recorded; no variance covers it ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md) §17). *2026-12-16:* not performed; M6 closed within its scope without it, and the closure records no variance |
| approval fatigue is bounded per run (ADR-0082): a runtime with many runs can ask in each, within the store-wide pending bound | ADR-0082, accepted | the agent loop, where runs multiply, reviews a per-principal bound |
| RUSTSEC-2026-0620, a reviewed exception | engineering; [issue #37](https://github.com/Onwcan/DireWolf/issues/37) | a release of `age` takes a fixed `curve25519-dalek`, and the exception is removed. *2026-12-16:* `age` 0.13.0 (2026-12-01) requires `curve25519-dalek` `^5`; the migration is issue #37's and pending, and the exception stays ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md) §13) |

## 10. Next engineering task

**M3.5 -- the vertical slice -- is next and has not started.** M6 closed within its accepted engineering scope on 2026-12-16 ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md)): M6.7, committed as `d7ed87a`, passed CI #267 (33 of 33) and CodeQL #73 (4 of 4), and `make m6-gate-check` on its job logs reports `HOSTED EVIDENCE COMPLETE`. M3.5's entry is [M3_5_PREPARATION_HANDOFF.md](M3_5_PREPARATION_HANDOFF.md); its first step is the owner's decisions in [M3_5_DECISION_PACKAGE.md](M3_5_DECISION_PACKAGE.md), above all how the slice gets its one approval when `fs.read` has no approval route.

*Earlier (2026-12-13, M6.7):* **M6.7 -- adversarial verification and closeout -- was built locally (2026-12-13) on `188ff75` and not committed.** Its record is the report [M6_7_IMPLEMENTATION.md](M6_7_IMPLEMENTATION.md), the acceptance matrix [M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md) and the alert triage [M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md); M6's closeout package is prepared ([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md)). M6 closes only when M6.7's commit passes its hosted run and `make m6-gate-check` on that run reports `HOSTED EVIDENCE COMPLETE`, the review status is recorded, and the owner decides; until then M6 is not closed. The next milestone is M3.5, the vertical slice; it has not started, and its entry decision -- `fs.read` has no positive approval route -- is the closeout's §21.

*Earlier (2026-12-13, M6.6's closeout):* **M6.7 -- adversarial verification and closeout -- was next and had not started.**
Its entry is [M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md) §30: replay and substitution; file, DNS, executable and
environment drift; revocation and crash recovery; parent-child laundering within
the hierarchy M6 has; standing-grant widening; budget amplification; fatigue; an
agent's self-approval; the twelve invariants (§3) each mapped to hosted evidence;
F-02's concurrency campaign re-run on M6.6's code; the triage of the open
code-scanning alerts; every NOT EXERCISED case listed, never counted. It starts
once this closeout is committed and its CI passes, on the owner's authorization.

**M6.6 is closed** (2026-12-13) by the sole maintainer's decision, with no
independent review performed ([M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md)): `1a05681` built it;
CI #262 (run 49041797792) at `1a05681` passed 33 of 33 jobs in its first attempt
-- 154 process cases, six cross-UID cases, 12 released production-floor refusals
with zero broker contacts, seven release artifacts with no test-only seam -- and
CodeQL Push #70 4 of 4. ADR-0086 is accepted, OD-1 to OD-10, OD-8 as its option
(b). Host execution is not enabled; Landlock is not implemented; no M6.6.1 exists.

*Earlier (2026-12-12):* **M6.6 -- host execution under approval -- was implemented
locally on `161fec2` and not committed.**
Its record is [ADR-0086](adr/0086-host-execution-under-approval-mandatory-a2-exact-identity-and-the-landlock-boundary.md) (then Proposed) and its report
[M6_6_IMPLEMENTATION.md](M6_6_IMPLEMENTATION.md). The host floor asks ADR-0078's classifier and one
availability decision: every host launch is A2, A2 cannot be verified, and so an
opted-in host launch is denied and leaves nothing behind. **The host execution
approval boundary is implemented, wired and shown to deny without verified A2
presence**; host execution is not enabled, and Landlock is not implemented (OD-8).
Its hosted evidence (§8), the owner's decision on ADR-0086 and its formal closeout
were pending; M6.7 does not start before them.

*Earlier (2026-12-11):* **M6.6 -- host execution under approval -- was next and had
not started.**
Its entry is [M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md) §30: the
host floor (ADR-0045) wired to approvals and shown to deny -- every host
action is A2 (ADR-0078), M6 has no presence factor, an A1 approval never
stands in for it, and no budget, standing grant or operator setting enables
a host launch. It starts once this closeout is committed and its CI passes,
on the owner's authorization.

**M6.5 is closed** (2026-12-11) by the sole maintainer's decision, with no
independent review performed
([M6_5_FORMAL_CLOSEOUT.md](M6_5_FORMAL_CLOSEOUT.md)): `82de598` and
`b5a571a` built it; CI #260 (run 48831410927) at `0bf010f`, whose only
change after `b5a571a` is three `pyproject.toml` build requirements, passed
33 of 33 jobs, its macOS `make test` in the second attempt; ADR-0085 is
accepted, OD-1 to OD-14 as revised. No production child budget exists.

*Earlier (2026-12-10):* **M6.5.1 -- the ledger's process-output and `PROXY_ONLY` integrations -- was
built locally (2026-12-10) on `33b1be1` and not committed.** Its record is
ADR-0085, revised and still Proposed, and its report
[M6_5_1_RESOURCE_BUDGET_INTEGRATION.md](M6_5_1_RESOURCE_BUDGET_INTEGRATION.md):
a workload is charged the capture capacity both its streams were authorised
at their final, policy-narrowed bound, with its intent; a `PROXY_ONLY`
environment is charged the whole upload and download allowance its proxy is
delegated, with its preparation's intent, before the broker is asked; store
schema 19 adds the three dimensions without allocating any to an older run;
the start checks that every effect carries its required charge. Its hosted
evidence, the owner's decision on the revised ADR-0085 and M6.5's formal
closeout are pending; M6.6 has not started.

*Earlier (2026-12-07):* **M6.5 -- hierarchical budgets -- was built
locally (2026-12-07) and not committed.** It is since committed as
`82de598`; CI #252 failed only on new `serde_json` advisories, remediated by
`c99c22e`; CI #257 at `33b1be1` passed 33 of 33. It started once M6.4's closeout records were committed
(`9bf1710`, `3bf50ab`) and their CI passed (CI #246 and CI #247, 33 of 33
each). Its record is
[ADR-0085](adr/0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md)
(Proposed) and its report [M6_5_IMPLEMENTATION.md](M6_5_IMPLEMENTATION.md):
every admitted run's root budget is allocated from the operator's
configuration in its admission's transaction, and every `net.http` hop and
sandboxed workload is charged to it in its intent's transaction, never
refunded -- a second ceiling beside each route's own. A child's
subtractive reservation and its settlement run in test builds only: no
production producer of a child run exists before the agent loop. Its
hosted evidence, the owner's decision on ADR-0085 and its formal closeout
are pending; M6.6 has not started.

**M6.4 is closed** (2026-12-06) by the sole maintainer's decision, with no
independent review performed ([M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md)).

- **Committed and hosted-verified.** `ef82273` built it; CI #245 (run
  47660644807) at `07d3005`, which changes only `uv.lock` after it, passed
  33 of 33 jobs: `make test` on three platforms, 36 standing-grant cases, 24
  DWKP refusals, 13 cases across four identities, 20 real-process crash
  cases and seven release artifacts with no test-only seam. CodeQL's Push #59
  passed 4 of 4.
- **ADR-0084 is accepted**, OD-1 to OD-12 as written.
- **No standing grant can be created or spent in any shipped build.**
  Creation is an A2 act and M6 has no presence factor; the positive path is
  evidenced in test builds alone.
- **The independent review CONTRIBUTING.md requires of `ef82273`'s authority
  change has not been performed.** The closure is the maintainer's decision
  for that revision, not compliance with the rule, which is unchanged, and it
  exempts no later change (§9).

| phase | state |
|---|---|
| M6.0 | complete |
| M6.1 | complete |
| M6.2 | complete |
| M6.2.1 | complete |
| M6.3 | complete; closed by the sole maintainer's decision, its independent review deferred and not performed |
| M6.3.1 | complete |
| M6.3.2 | complete |
| M6.4 | complete; closed by the sole maintainer's decision, its independent review not performed; ADR-0084 accepted |
| M6.5 | complete; closed by the sole maintainer's decision, its independent review not performed; ADR-0085 accepted |
| M6.5.1 | complete (`b5a571a`); part of M6.5's closure |
| M6.6 | complete; closed by the sole maintainer's decision, its independent review not performed; ADR-0086 accepted; wired and shown to deny, host execution not enabled |
| M6.7 | complete: committed as `d7ed87a`, hosted-verified by CI #267 (33 of 33) and CodeQL #73 (4 of 4); the M6 gate `HOSTED EVIDENCE COMPLETE`; its independent review not performed |

M6 closed within its accepted engineering scope on 2026-12-16, by the sole maintainer's decision; independent human review not performed, governance compliance not met. *As of 2026-12-13:* M6 itself was not complete.

*Earlier (2026-12-06):* M6.5's entry was [M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md) §17. In
short: a subtractive ledger -- a child's reservation taken from its parent's,
durable spends, a settlement that never returns more than was reserved --
in checked arithmetic, under its own ADR (expected to be the next record,
0085: budget units and accounting), with the existing route bounds as its consumers, not
replacements for it. A standing grant's use counters are not budgets.

*Earlier (2026-12-06, before the commit):* M6.4 was built locally, not
committed, its hosted evidence pending and ADR-0084 Proposed. M6.3's final
closeout records, committed as `52270e5`, passed CI #243 (run 47544368001,
33 of 33) and CodeQL #57 (4 of 4).

*Earlier (2026-12-05):* M6.4 was next and had not started; it started once
M6.3's final closeout records were committed and their CI passed.

**M6.3 is closed** by the sole maintainer's decision, with its independent
review deferred and not performed
([M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md), the last follow-up).

- **Hosted verification is complete.** CI #242 (run 47521301876) at
  `4a938a8` passed 33 of 33 jobs, macOS `make test` among them, with every
  named case of M6.3, M6.3.1 and M6.3.2. CodeQL's Push #56 passed 4 of 4.
  `4a938a8`'s production code is `c04121c`'s.
- **The independent review that CONTRIBUTING.md requires of `c04121c`'s
  authority change has not been performed.** The repository has one
  maintainer, who decided to close M6.3 instead of waiting. That decision is
  not compliance with the rule, which is unchanged, and it exempts no later
  change (§9).

M6.4's entry is the closeout's last follow-up. In short:

- ADR-0078 makes every standing grant's creation an A2 act. A2 is not in M6,
  so creation stays refused, and M6.4 adds no A1 path to it.
- Under its own ADR (grants across a policy change, not yet written), M6.4
  may build the grant's record, lifecycle, matching, expiry, revocation,
  policy-revision handling and refusals.

*Earlier, from 2026-12-02 to CI #241:* **M6.3's formal closeout
(2026-12-02): the package is complete; the closure waits for two
conditions.** M6.3, M6.3.1 and M6.3.2 are implemented and their
focused hosted evidence is verified; ADR-0081, ADR-0082 and ADR-0083 are
accepted ([M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md)). The closure
waits for:

1. a hosted run in which every job passes, the macOS `make test` among them,
   at `c04121c` or a later revision with the same production code -- CI #238's
   macOS job was never acquired by a runner;
2. the independent review of M6.3.2's authority change that CONTRIBUTING.md
   requires, recorded.

The closeout commit's own CI run can satisfy the first. **M6.4 -- standing
grants -- is not started** and starts only after that closure (§5).

*Since 2026-12-03:* the closeout was committed as `229b33a`. Its CI #239
(run 47094414833) ran the macOS `make test`, and it passed. The run's
aggregate still failed. `sandbox registry evidence` made one attempt to
download the pinned Node.js archive, and a TLS handshake with nodejs.org
timed out; the M5 gate behind it was skipped. The harness now tries a
network failure again, at most three times, each attempt checked whole
against its pin ([M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md)).
The first condition waits for that correction's CI run; the second, the
independent review, is unchanged.

*Since 2026-12-04:* the correction was committed as `c0c6cf5`. Its CI #240
(run 47327350042) passed 31 of 33 jobs, `sandbox registry evidence` and
the M5 gate among them. The macOS `make test` failed in two of the
approver client's tests: their test endpoint named its directory by
process id and time, and on macOS's microsecond clock two tests started
together shared one. The test helper now adds a per-process count
([M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md)). The first condition
waits for that correction's CI run.

*Since 2026-12-05:* the test correction was committed as `c54351b`. Its
CI #241 (run 47513226418) failed in two jobs, both because of it:

- macOS's test endpoint socket path no longer fitted `sun_path`
  (104 bytes, under a 49-byte temporary directory);
- `approver-operations-evidence` refused the trusted client's suite at
  21 tests, where it requires 20.

The name is now short, and the count is 21
([M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md)). The first condition
waits for that correction's CI run.

*Before 2026-12-02:* **M6.3's formal closeout (2026-12-01): pending M6.3.2's hosted run.** M6.3
and M6.3.1 are hosted-verified ([M6_3_IMPLEMENTATION.md](M6_3_IMPLEMENTATION.md),
[M6_3_1_APPROVAL_HARDENING.md](M6_3_1_APPROVAL_HARDENING.md)), and
[ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md)
and [ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md)
are accepted. M6.3.2 -- the authority's orderly stop,
[M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md),
[ADR-0083](adr/0083-the-authoritys-orderly-stop.md) (Proposed) -- is built
locally; the closeout needs the owner's commit, its CI run green with
`authority-shutdown-evidence`, and the records brought to the closed state
together. ADR-0083's acceptance is the owner's decision and is not part of
that gate. **M6.4 -- standing grants -- is not started** and starts only
after that closeout (§5).
