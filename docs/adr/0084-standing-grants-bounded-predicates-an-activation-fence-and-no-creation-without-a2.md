# ADR-0084: Standing grants -- durable bounded predicates, a policy-activation fence, transactional use, and no creation without a verified A2

**Status:** Accepted · **Date:** 2026-12-06 (proposed 2026-12-06 for M6.4 and built on `52270e5`; committed as `ef82273`; hosted-verified by CI #245 (run 47660644807) at `07d3005`, whose only change after `ef82273` is `uv.lock` -- `make test` on Linux, macOS and Windows; in `authority boundary`, 36 standing-grant cases in 37 tests (component 19, end-to-end with a fake broker 13, isolated positive 2, structural 2), 24 DWKP refusals, 13 cases across four OS identities and 20 real-process crash cases; in `release build`, seven artifacts with no standing-grant seam; accepted 2026-12-06 on the owner's authorization, OD-1 to OD-12 as written; no standing grant can be created or spent in any shipped build) · **Builds on:** [ADR-0078](0078-approval-assurance-which-classes-need-a2-and-the-presence-factor.md) (a standing grant's creation is an A2 act; no presence factor in M6), [ADR-0038](0038-policy-evaluation-phases-and-composition.md) (two phases; `StandingGrantState` the one way `unless.standing_grant` is answered), [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) (the registry's clock, its use-with-intent discipline), [ADR-0082](0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md) (the grantor's revocation under the ending section), [ADR-0064](0064-f02-authority-endings-serialised-with-decided-effects.md) (the gate), [ADR-0063](0063-principal-ownership-of-sessions-workspaces-and-profiles.md) (principals, profile and workspace grants), [ADR-0062](0062-taint-follows-delivered-content.md) (the run's taint), [ADR-0079](0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md) (the binding's members and encoding), [ADR-0067](0067-f18-approver-endpoint-identity-boundary.md) §7 and [ADR-0081](0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md) (the approver endpoint and its closed vocabulary), [ADR-0083](0083-the-authoritys-orderly-stop.md) (the stop every operation passes) · **Amends:** [ADR-0039](0039-durable-authority-state.md) (store schema 17); [ADR-0067](0067-f18-approver-endpoint-identity-boundary.md) §7 (the approver vocabulary gains `grant.list`, `grant.revoke` and a refusal-only `grant.create`); [ADR-0038](0038-policy-evaluation-phases-and-composition.md) (`StandingGrantState` gains a second variant; phase one never reads it) · **Refines:** [ADR-0079](0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md) OD-4 (the `executable_and_argv` allowlist's source); [ADR-0080](0080-the-approval-registry-durable-requests-and-atomic-consumption.md) "Revisit if" (standing grants share its clock, not its tables) · **Leaves unchanged:** DWKP and every runtime operation, the private broker protocol, `direwolf.approval.binding.v1`, ADR-0078's classes and its OD-2/OD-3, every ordinary approval's record and meaning, the shipped policy packs, the approver protocol's version (1) and every message it already had, the dependency set

> **A standing grant is a durable, bounded predicate bound to one
> principal, one agent profile revision, one workspace, one policy
> activation and a life of at most 90 days -- and creating one is an A2 act
> that no build of DireWolf can perform yet.** M6.4 builds the registry, the
> predicate, the fence, the revocation, the listing and the transactional
> use; the shipped authority refuses every creation, holds no presence
> verifier, compiles no positive grant match, and honours no stored record,
> whatever it claims. The positive half runs only in the authority's test
> builds, where a test-only presence fixture stands in for the factor
> ADR-0078 OD-3 keeps out of M6.

## Context

APPROVALS.md §4 defines the one long-lived approval construct: a
`StandingGrant` with a predicate (never `ExactAction`), a hard 90-day cap,
optional total and daily use limits, conditions (`require_untainted_run` by
default), always listed and always revocable. The M6 plan's M6.4 row asks for
create, list and revoke on the approver endpoint, matching at spend, and
`StandingGrantState` gaining its first real variant -- and its exit records
ADR-0078 §1 as accepted: **creating any standing grant is an A2 act**, and
A2 needs a presence factor verified by the authority over what it approves.
ADR-0078 OD-3 builds no such factor in M6.

Five things in the existing contracts constrain the design:

1. **`StandingGrantState` is a security property, not a placeholder.**
   ADR-0038 made it a single-variant enum so that no caller could say a
   grant exists: `deny-approval-needed-when-unattended` -- every shipped
   pack's postcondition -- is suppressed by `unless.standing_grant = true`,
   and a caller-held boolean would turn it off. Every runtime admission is
   origin `api` (F-18), so in production that postcondition denies every
   `REQUIRE_APPROVAL`: a standing grant is exactly what would let an
   unattended run be served without a prompt.
2. **The policy is circular if read naively.** A grant should satisfy the
   approval requirement of the rule it was created for, but whether a rule
   requires approval is decided by the policy the grant would change.
3. **A content hash does not record history.** The active policy is
   `(revision, mode, flags, ceiling)` per incarnation; `activation` appends a
   new id whenever any of them changes and reuses the latest when all are
   equal (`state/policy_state.rs`). A revision equal to an earlier one says
   nothing about whether another policy was active in between.
4. **ADR-0079 OD-4 left a hole.** `executable_and_argv`'s payload is an
   executable identity and an `argv_allowlist`, a sorted token set
   (`capability::ArgvAllowlist`), with no policy source; and the authority's
   own producer derives an allowlist of the *first* argument only
   (`state/workload.rs`). A token set alone admits every combination of its
   tokens and every argument after the first.
5. **Only one route is A1 in M6.** ADR-0079's residual and ADR-0078 §1 make
   every filesystem verb, the kernel-performed `net.http` hop and host
   execution `Environment::Host`, hence A2; `secret.use` and an injected
   credential are A2. The sandboxed `process.exec` without a credential
   (`state/workload.rs`) is the only action an approval or a grant could
   satisfy in M6.

## Decision

### 1. A grant is its own record, never an approval

A standing grant is a row of its own table, `standing_grant`, with uses in
`standing_grant_use`. It shares nothing writable with the approval registry:
an approval's `run_id` stays required, its TTL stays at most a day, its
`max_uses` at most 1000, its requester and binding immutable, and no
statement, trigger, command or migration turns an approval, a request, a use
or a policy `ALLOW` into a grant. The two share safe primitives only -- the
registry's clock (§6), ADR-0064's gate, the audit outbox, the canonical
encoder and the digest. An invocation spends at most one of them: the
database refuses a grant use and an approval use on the same intent, in
either order.

### 2. The record

| member | type | from | mutable |
|---|---|---|---|
| `grant_id` | 64 hex | `DomainHash("direwolf.standing_grant.v1")` of the grantor, beneficiary, predicate digest, creation instant and the store's grant count | no |
| `beneficiary` | `uid:N` | the principal whose runs may spend it | no |
| `granted_by` | `uid:N` | the approver the endpoint's kernel report named, never the beneficiary (a `CHECK`) | no |
| `channel` | `APPROVER_ENDPOINT` | ADR-0077 OD-1 | no |
| `assurance` | `A2` only (a `CHECK`) | the verified level; there is no A1 grant | no |
| `presence_sha256` | 64 hex | the digest of the presence verification's own record | no |
| `agent_profile`, `agent_profile_revision` | name, integer ≥ 1 | an installed profile revision (a foreign key) | no |
| `workspace_id` | text | an installed workspace (a foreign key) | no |
| `rule_id` | text | the rule whose `REQUIRE_APPROVAL` it answers | no |
| `scope` | `executable_and_argv` (§4) | the rule's scope kind | no |
| `predicate_schema`, `predicate_sha256`, `predicate` | §3 | the canonical predicate and its hash | no |
| `max_taint` | `NONE` or `LOCAL_UNVERIFIED` | §7; `EXTERNAL_UNTRUSTED` is unrepresentable | no |
| `interactive_only` | 0 or 1 | §7 | no |
| `activation_id`, `policy_revision` | the activation's id and its revision | §8 | no |
| `created_ms`, `not_after_ms` | registry-clock instants | `0 < not_after - created ≤ 7 776 000 000` (a `CHECK`) | no |
| `max_uses_total`, `max_uses_per_day` | `NULL`, or 1..=10 000 and 1..=1 000, daily ≤ total | §6 | no |
| `uses` | integer | the count of its use rows (a trigger) | only by a use |
| `state`, `ended_ms`, `ended_reason`, `revoked_by` | §9 | | once |

There is no `AgentId`: none exists before the agent loop, so the grant binds
the run's profile and revision, as ADR-0079 binds an approval. A grant binds
no run id: a grant spans runs, and still needs a valid current run at every
use (§10).

### 3. The predicate: canonical, versioned, its own domain

`predicate` is RFC 8785 JSON through `dwk_proto::json::to_canonical_bytes`,
`predicate_sha256` its SHA-256, at most 16 384 bytes:

```json
{"environment": {"kind": "sandbox", "runtime": "...", "socket": "...",
                 "image": "...", "probe_sha256": "...", "topology": "...",
                 "relay_sha256": null, "assurance": "..."},
 "schema": "direwolf.standing_grant.predicate.v1",
 "scope": {"kind": "executable_and_argv",
           "executable": {"path": "/...", "sha256": "..."},
           "argv": [["check", "."], ["format", "--check"]]}}
```

Exactly these three members, and exactly these within `scope` and
`executable`; any other member is undecodable. There is no `verb` member:
the scope's kind names the verb (`executable_and_argv` is a sandboxed
`process.exec`), and a second spelling of it could disagree. The
`environment` member is ADR-0079's `environment_profile` value as the
binding encodes it (the operator's sandbox and its measured assurance);
`argv` is a set of exact argument vectors (§5), sorted, a duplicate refused.
The schema string is a new domain: `direwolf.approval.binding.v1` is not
reread, and a later field set is a new string. A stored predicate is decoded
only against its stored digest, and only if re-encoding what was read gives
back the same bytes.

### 4. Which predicate kinds exist, and which can be created

| kind | foundation (typed, canonical, matched) | creatable in M6.4 | why |
|---|---|---|---|
| `exact_action` | -- | **never** | APPROVALS.md §4: pointless as a grant |
| `executable_and_argv` | yes: executable path and SHA-256, exact argv vectors, the sandbox's identity | **yes, by an A2 act** -- which nothing can perform | the sandboxed `process.exec` without a credential is A1 and has every producer: the resolved executable identity, the checked argv, the measured environment |
| `path_set` | yes, component: one verb, a set of `(device, inode)`, members exact | no (`UNSUPPORTED_SCOPE`) | every filesystem verb is decided in `Environment::Host` -- an A2 class -- so no grant could ever answer one |
| `host_and_methods` | yes, component: decided name, port, the pinned address set, methods | no | the `net.http` hop is decided in `Environment::Host` |
| `credential_use` | yes, component: handle, revision, origin name and port | no | `secret.use` is A2 per action (ADR-0078 §1) |
| `path_subtree` | **none** | no | no producer proves containment: the resolver pins one root and resolves beneath it; it produces no proof that a target lies under another directory identity, and a textual prefix is not one |

Membership is identity, never spelling: a file by device and inode (a hard
link to a member is a member -- aliasing by design, as ADR-0079 records); an
executable by path and digest; a host by name, port and the whole pinned
address set; a credential by handle and revision. The component foundations
are tested as such and are not end-to-end guarantees.

### 5. `executable_and_argv`: the allowlist's source (ADR-0079 OD-4)

**No policy field supplies an argv allowlist, and no runtime value does.** A
rule contributes only its scope kind and its id; the shipped packs gain no
field and change no byte. A grant's argument shape is the grant's own:
**at most 8 exact argument vectors**, each **at most 16 tokens** of
`capability::ArgvToken`'s grammar (ASCII letters, digits, `_`, `.`, `-`; no
empty token, no `*`, `/` or `=`), matched by equality of the whole vector:
the same tokens, in the same order, the same count. An extra, missing,
changed or reordered argument, an empty argument, a token with a quote, a
space, a slash or an `=`, and an option the vector does not name are
outside. Arguments are never joined, split, unquoted or read by a shell.
A token set (`ArgvAllowlist`) is never a matching rule for a grant: it
would admit every combination of its tokens. An argument that `ArgvToken`
cannot spell -- a path, an assignment -- cannot be granted; such a launch
needs an ordinary approval. The binding's own `argv_allowlist` member is
unchanged for `direwolf.approval.binding.v1` and still has no producer for
an ordinary broad-scope approval, which stays disabled.

### 6. Life, the clock and use limits

- **The cap.** `MAX_STANDING_GRANT_TTL_MS = 7 776 000 000` -- 90 periods of
  86 400 000 ms on the registry clock, no calendar arithmetic. A life is
  mandatory, non-zero, at most the cap, computed with checked arithmetic (an
  overflow refuses), and checked at creation, by the table's `CHECK`, at
  loading (a stored row past the cap is the store's fault and refuses), at
  every use and at listing. Nothing -- a policy, a flag, a restart, a
  revalidation, a revocation -- extends it; `now ≥ not_after` is no use.
- **One clock.** The approval registry's (ADR-0080): the authority's clock,
  never below the `approval_clock` high-water mark, raised by every write.
  An instant once committed is never current again; a clock moved back is
  read as the mark. A clock that moves back and forward again entirely
  between two committed observations is not detected -- and cannot enlarge
  anything, because every bound below is monotone in the mark.
- **Limits.** `max_uses_total` and `max_uses_per_day` are each absent or
  1..=10 000 and 1..=1 000, the daily one never above the total; zero is
  refused, never "unlimited", and no magic value means "none". An absent
  limit removes no other bound, and an absent total is not "unlimited"
  either: a grant's uses are numbered 1..=10 000 by the store (`seq`), so
  10 000 is the most any grant spends in its life. A use is counted by the
  database: a grant's `uses` is the count of its use rows, its `seq` the next one, and the use
  that reaches `max_uses_total` ends it `EXHAUSTED` in the same statement.
- **The day.** `day = floor(registry_clock_ms / 86 400 000)` -- a UTC day
  since the epoch, from the mark. A use records its day; the daily count is
  the grant's uses with that day. The mark never falls, so a clock moved
  back across midnight neither returns to yesterday's count nor reopens it.
- **No refund.** A use stands whatever its workload's outcome; nothing
  deletes or decrements one. These limits are not M6.5's budget ledger.

### 7. Conditions: taint and origin, from the authority's own state

- **`require_untainted_run`** is not a switch: every grant has it, and its
  threshold is `max_taint`. **By default `NONE`.** A grant may be created
  with `LOCAL_UNVERIFIED` explicitly; `EXTERNAL_UNTRUSTED` has no spelling,
  so no grant ever covers a run that has ingested external content
  (APPROVALS.md §4, literally). This is stricter than APPROVALS.md's
  sentence by default and equal to it at most, and it is stated so: under
  ADR-0062 a run's first workload output raises it to `LOCAL_UNVERIFIED`,
  so a `NONE` grant stops applying from then on, and an operator who wants
  a grant to survive workspace content says so at creation.
- The taint read is the decision's own context: the run's stored taint,
  raised as the route raises it (never lowered), read in the use's
  transaction. A cached earlier answer is never used.
- **`interactive_only`** needs the run's origin to be `interactive`, read
  from `run_policy_input`. Every runtime admission is origin `api` (F-18), so
  such a grant applies to no run that exists today; it is kept so that the
  origin's producer, when one exists, decides it.
- An unknown condition is a decoding failure, never ignored; a missing input
  refuses.

### 8. Policy change: an activation fence, irreversible (Option A)

**A grant is valid only under the activation it was created in.** The grant
records the activation id and its revision. At a start that activates
anything else -- another revision, mode, `allow_host_execution` or ceiling
-- every `OPEN` grant of another activation ends `POLICY_INVALIDATED`, in the
activation's own transaction, each audited `grant.policy_invalidated`. At
every use the grant's activation must equal the run's and the active one --
the second, independent statement. Activation ids are only ever appended,
never reused: a policy changed from A to B and back to A activates a third
id, so the grant made under A's first activation stays ended. A restart
with exactly the same policy, mode, flags and ceiling reuses the activation
and keeps every grant.

Rejected: **B**, a semantic revalidation proving that a new policy preserves
or narrows every capability, scope, obligation, assurance and constraint --
the policy model has no containment proof between compositions, and a
partial one is a widening waiting for its counterexample; **C**, continuing
by rule name or textual similarity -- a rule's name is not its meaning.

### 9. The lifecycle

`OPEN` → `EXHAUSTED` (the last use), `EXPIRED` (observed past its life),
`REVOKED` (its grantor), `POLICY_INVALIDATED` (§8). Each end is terminal and
written once (a trigger); `ended_ms` and `ended_reason` with it; `revoked_by`
exactly for `REVOKED`. A daily limit reached is not an end: the next day's
first use is allowed. Nothing returns a grant to `OPEN` -- not a clock, not a
policy that resembles an earlier one, not a restart, not a replayed request.

### 10. Matching and use: one transaction with the effect's intent

A use is considered only for a launch whose decision, with the grant held
fixed at none, is `REQUIRE_APPROVAL` from a rule whose scope is the grant's,
and only where the action's assurance class is A1 (ADR-0078 §1: no host, no
`secret.use`, no `fs.delete`, no injected credential). Inside the launch's
transaction the registry reads, for the run, every `OPEN` grant of its
subject, profile and revision, workspace, activation and rule (an index; at
most 16 examined), and selects the **first, by creation instant then id**,
whose every guard holds:

1. not past its life on the registry clock, and its stored life within the
   cap;
2. its predicate equal to its digest, its schema known, and the action
   inside it: a sandboxed `process.exec` (the scope's kind), the
   executable's path and digest, the exact argv, and the sandbox's identity
   as the run's `READY` environment measures it now;
3. the run `ACTIVE`, its subject the beneficiary, its session's tenure the
   caller's, its profile revision and workspace the grant's, its activation
   the grant's and the active one;
4. the beneficiary still a principal of the profile and the workspace
   (ADR-0063), and its run not a delegate's (a delegate's run has its own
   subject);
5. the grantor still one of the operator's approvers, and never the
   beneficiary;
6. the conditions (§7) on the decision's own context;
7. a use left in total and today;
8. **its creation re-verified by the authority's presence verifier** (§12).

Grants are never combined: the selected grant alone satisfies every member,
and a launch no single grant covers is not covered -- no expiry, uses,
vectors, methods or origins are borrowed from another. The use is written
**after the launch's intent, in the intent's transaction**, so that neither
commits without the other; the database checks the grant `OPEN`, the `seq`,
the life, the day's count, the run's subject, profile, workspace and
activation, and a `LAUNCHING` intent of that run. An ordinary approval found
for the same launch is spent instead, and a grant never: one invocation,
one authority. A grant that fails a guard is passed over, never a reason to
skip an ordinary approval; with none left, the launch is decided as if no
grant existed.

### 11. `StandingGrantState` and the order of evaluation

`StandingGrantState` gains its first real variant, `Covered(Box<GrantCover>)`.
A `GrantCover` names the canonical action and the primary rule it was
matched for, has no public field, no `Default`, no deserialisation and no
conversion, and **its one constructor is compiled into test builds only**:
a shipped authority cannot make a value of the variant at all. The order:

1. The canonical action and the run's kernel-owned context.
2. **Phase one never reads the grant.** First match over the primary rules,
   `unless.standing_grant` answered as if no grant is held -- what it is
   today -- so a grant can never skip a denying rule, enable a rule that
   applies only with a grant, change which rule matches or turn a failed
   resolution into anything.
3. If phase one's rule is `REQUIRE_APPROVAL` (`policy::provisional`, pure),
   the registry looks for a grant for that action and that rule (§10).
4. Phase two runs with the cover: a postcondition's `unless.standing_grant`
   reads `true` only when the cover names **this** action and **this**
   primary rule. Postconditions only narrow (`Effect::meet`), so the most a
   cover can do is keep `deny-approval-needed-when-unattended` from
   narrowing `REQUIRE_APPROVAL` to `DENY`.
5. The egress ceiling, the capability gate and the obligations' keepers
   decide after, unchanged.
6. The decision stays `REQUIRE_APPROVAL`; the launch runs only if the grant's
   use is written with its intent (§10).

No evaluation runs twice to search for a permissive answer, and no context
is mutated mid-evaluation: the cover is a value the state layer builds once,
from a match, before phase two.

### 12. Creation provenance, and why nothing can create

A grant's creation needs **`VerifiedPresence`**: the authority's own record
that it verified a presence factor over the grant's canonical content. Its
type exists; **its one constructor is compiled into test builds only**, as a
test fixture, and so is the registry's `create`. A stored `assurance` of
`A2` is a label, never evidence: at every use the authority's presence
verifier must re-verify the grant's `presence_sha256`, and **a shipped build
has no presence verifier** -- its attachment exists only in test builds. So
in a shipped authority:

- no path inserts a grant (the approver endpoint refuses `grant.create`, §13;
  DWKP has no grant message; the CLI has no database writer; the migration
  inserts none);
- no stored row is honoured, whatever its `assurance`, however it got there;
- the launch path never consults the grant table: no verifier, no lookup --
  a shipped launch costs nothing for a feature that cannot be used.

A1 is never recorded as A2; an authenticated approver, a typed
confirmation, a flag, a configuration file, an import, a remembered
approval and a coding agent's permission mode are none of them A2.

### 13. The approver protocol: version 1, three operations added

| request | answer | who |
|---|---|---|
| `grant.list` | `grant.listed`: the grants **this approver created**, oldest first, at most 16, and their total | an authenticated approver |
| `grant.revoke` (`grant_id`, `predicate_sha256` echoed) | `grant.revoked` (`grant_id`, `uses`) | its grantor only, still in the set |
| `grant.create` (no other member) | always `approver.refused`, `ASSURANCE_UNAVAILABLE` | -- |

`grant.create` deliberately carries no predicate, life or limit: a creation
format belongs with the presence factor that will sign it, and fixing one
now would fix a wire shape no verifier checks. Any member beyond `kind` and
`protocol` is undecodable. The refusal is the endpoint's existing
rate-limited `approver.request_refused` record, never `grant.created`.
Two refusal codes join: `UNKNOWN_GRANT` and `PREDICATE_MISMATCH`;
`NOT_GRANTOR`, `NOT_REVOCABLE`, `UNKNOWN_APPROVER` and
`ASSURANCE_UNAVAILABLE` are reused with their meanings. A listing names each
grant's beneficiary, profile and revision, workspace, grantor, assurance,
rule, scope, predicate (text and digest, which the client re-hashes),
creation and expiry, limits and uses (in total and today), conditions,
state, whether its activation is the active one, and whether this authority
can honour it now (`usable`) -- false in every shipped build. An authority
that predates M6.4 answers each new request `MALFORMED_REQUEST`; only these
requests are answered with the new codes or messages. Every bound of the
endpoint is unchanged: authentication before a byte is read, one request
per connection, `MAX_REQUEST_BODY` (1024), the deadlines, four connections,
no descriptor. `grant.revoke` enters ADR-0064's ending section before its
transaction, as `approver.revoke` does; every operation is taken by the
worker before ADR-0083's cut-off or refused unbegun.

### 14. The trusted client: `direwolf grant`

`direwolf grant list --socket <PATH>` renders the listing, every value
escaped as `direwolf approve` escapes it, the predicate verified canonical
and hashing to its digest. `direwolf grant revoke --socket <PATH>
<GRANT_ID>` shows the grant from a listing and revokes only on a typed
`revoke <code>` (the grant id's first eight characters) at an interactive
terminal. `direwolf grant create --socket <PATH>` asks the authority and
says that creation needs a verified presence factor this authority does not
have; it creates nothing and never offers a confirmation that could look
like one. No command writes the store.

### 15. Store schema 17

Schema 17 adds `standing_grant` and `standing_grant_use`, their indexes
(`(beneficiary, agent_profile, agent_profile_revision, workspace_id,
rule_id, state)`, `(activation_id, state)`, `(granted_by, created_ms)`,
`(grant_id, day)`) and triggers: no delete; every
member but the uses and the end immutable; one end, once; `uses` equal to the
use rows; an insert `OPEN` with no use, of the latest activation and its
revision, never by the beneficiary, within the cap; a use of an `OPEN` grant
within its life, as its next `seq`, of its own day, within the day's limit,
by an `ACTIVE` run of the beneficiary under its profile revision, workspace
and activation, on a `LAUNCHING` intent of that run with no approval use; and
on `approval_use`, no use of an intent a grant has spent. **The migration
grants nothing**: both tables start empty; no request, approval or use is
read into them; schema 16's objects are unchanged. A failed migration rolls
back whole; a store at a version above 17 is refused.

### 16. Audit

`grant.created` (test builds' fixture creations only), `grant.used`,
`grant.revoked`, `grant.expired`, `grant.policy_invalidated` -- each through
the outbox and the chain, carrying the grant id, its beneficiary, profile
and revision, workspace, grantor, channel, assurance, rule, scope,
`predicate_sha256`, activation and revision, and: a use, its run,
invocation, action fingerprint (`DomainHash("direwolf.standing_grant.action.v1")`
of the verb, the executable's path and digest, the exact argv and the
environment's canonical encoding), `seq`, day and day count; a revocation, the revoker
and the uses that stand. Never a secret, the predicate's text, an argument,
untrusted prose or a raw frame: the predicate is named by its digest. A
refused creation is the endpoint's rate-limited refusal record. A matched
predicate is not a use: `grant.used` follows only a committed use.

### 17. Architecture

- **TX077** -- only the registry writes `standing_grant*`: `state/grants.rs`
  (an end), the test-only fixture registry `state/grant_match.rs` (a
  creation, a use), schema 17, and the route tests' raw writes the database
  must refuse.
- **TX078** -- a cover is made in test builds alone: `from_verified_grant`,
  `with_standing_grant` and `StandingGrantState::Covered` are named only by
  the policy context, the evaluator's tests and the fixture registry.
- **TX079** -- no presence is verified outside the test fixture:
  `PresenceFixture`, `VerifiedPresence`, `GrantCreation`, the attachment
  and the creation's entry point are named only by `grant_match.rs`, the
  authority's `#[cfg(test)]` attachment slot and the route tests.
- **TX080** -- only the approver protocol reaches a grant operation:
  `Request::Grant*`, `grant.create|list|revoke` and the grantor's revocation
  are named only by the protocol module, the registry, the endpoint, the
  trusted client and their tests -- never the runtime, DWKP or the broker.

A record test reads the `cfg` attributes and the shipped stubs; the
separation scan reads the release artifacts for every test-only trace.

## Consequences

- The registry, its fence, its revocation, its listing and its use exist and
  are tested end to end with a fake broker, in test builds; the shipped
  authority lists nothing, revokes nothing (`UNKNOWN_GRANT`), creates nothing
  and decides every unattended `REQUIRE_APPROVAL` exactly as before: `DENY`.
- Policy evaluation is unchanged in every shipped decision: phase one reads
  no grant, and phase two's cover is unconstructible.
- A presence-factor milestone, when decided, has a record to sign, a fence to
  respect and a use to make; it moves creation, the verifier and the match
  into the shipped build under its own ADR and evidence.
- The cost: a standing grant cannot be used in M6 by anyone; the grant's
  argument language is narrower than any allowlist; `LOCAL_UNVERIFIED` must
  be chosen at creation to outlive a run's first output; every policy,
  mode, flag or ceiling change ends every grant.

## Residuals

- No A2 exists, so the whole positive path is evidenced only in test builds
  (component, isolated route with a fake broker, and real-process crash
  recovery); no production grant was ever created or spent, by design.
- `path_set`, `host_and_methods` and `credential_use` are component
  foundations; `path_subtree` has none.
- `interactive_only` has no producer of an interactive origin.
- A wall clock moved back and forward entirely between two committed
  observations is not detected.
- Root, or anyone who can write the store directly, is outside the threat
  model; the triggers and the verifier's absence make such a row unusable in
  a shipped build, not impossible to write.
- Parent and child agents do not exist: a grant binds a principal and a
  profile revision; sub-agent isolation is the agent loop's (M8+).

## Alternatives considered

- **A grant as an approval with `run_id = NULL` and a long TTL.** Rejected:
  it reuses every approval guard's meaning under different assumptions and
  makes "an approval" two things.
- **A public `Held` variant, or a `bool`.** Rejected: ADR-0038's bypass.
- **Matching in the shipped build, gated by an empty verifier at run time.**
  Rejected for M6.4: a lookup per unattended launch for a feature no build
  can use, and a positive path that exists in the binary. Compile-time
  absence is the stronger and cheaper statement until a factor exists.
- **Semantic revalidation across policy changes (Option B) or by rule name
  (Option C).** Rejected, §8.
- **A token-set allowlist (`ArgvAllowlist`) as the grant's argument
  language.** Rejected, §5.
- **`require_untainted_run` at `EXTERNAL_UNTRUSTED` by default.** The
  literal reading of APPROVALS.md §4; rejected as the default because
  `NONE` is the stricter start and widening is the operator's explicit act.
- **A creation wire format now.** Rejected, §13.

## Owner decisions

Each was proposed with the answer "accept". The owner accepted all twelve on
2026-12-06, as written, after the hosted evidence below passed.

- **OD-1 record and identity.** A separate `standing_grant` record bound to
  beneficiary principal, profile and revision, workspace, rule, activation;
  grantor ≠ beneficiary; no `AgentId`. **Accepted 2026-12-06.**
- **OD-2 predicate and kinds.** `direwolf.standing_grant.predicate.v1` (§3);
  `executable_and_argv` the only creatable kind; `path_set`,
  `host_and_methods`, `credential_use` component foundations; `path_subtree`
  and `exact_action` refused. **Accepted 2026-12-06**; no kind is creatable
  in a shipped build.
- **OD-3 the argv source (ADR-0079 OD-4).** No policy field; at most 8
  exact vectors of at most 16 `ArgvToken`s; equality only. **Accepted
  2026-12-06**: the grant's own exact vectors, not a policy allowlist field.
- **OD-4 life, clock, limits.** 7 776 000 000 ms cap; the registry clock;
  totals 1..=10 000 and daily 1..=1 000, zero refused; UTC day from the
  mark; no refund. **Accepted 2026-12-06**, with the store's `seq` bound
  (10 000 uses in a grant's life) applying when no total is set.
- **OD-5 conditions.** `max_taint` `NONE` by default, `LOCAL_UNVERIFIED`
  only explicitly, `EXTERNAL_UNTRUSTED` never; `interactive_only` on the
  stored origin. **Accepted 2026-12-06.**
- **OD-6 policy change.** Option A: the activation fence, irreversible.
  **Accepted 2026-12-06**; Options B and C rejected.
- **OD-7 evaluation.** Phase one grant-free; the cover per action and
  primary rule, test-only constructor; at most `REQUIRE_APPROVAL`.
  **Accepted 2026-12-06.**
- **OD-8 revocation and ends.** Grantor-only, under the ending section;
  five states, terminal once; no administrative revoker. **Accepted
  2026-12-06.**
- **OD-9 schema 17 and the use.** §15 and §10; one authority per
  invocation. **Accepted 2026-12-06.**
- **OD-10 the approver protocol and client.** §13, §14; `grant.create`
  refusal-only until a presence-factor ADR. **Accepted 2026-12-06.**
- **OD-11 audit.** §16. **Accepted 2026-12-06.**
- **OD-12 production unavailability and evidence.** §12, §17; the required
  hosted evidence below; no positive production evidence required or
  possible. **Accepted 2026-12-06, on CI #245's named hosted evidence.**

## Evidence

Required before acceptance, from a hosted run at the committed revision:
`make test` on three platforms; `make standing-grant-evidence` (component,
structural, isolated positive, end-to-end with a fake broker) in `authority
boundary`; `make standing-grant-crash-evidence` (real-process termination
and recovery); `make standing-grant-separation` (the grant seams absent
from every release artifact); the approver identities and the
released-binary refusals (`grant.create`
refused at A1 for every identity, the runtime's grant claims undecodable on
DWKP, an empty listing, an unknown revocation); the existing approval,
revocation, shutdown and OCI regressions unchanged. Local evidence is
[M6_4_IMPLEMENTATION.md](../M6_4_IMPLEMENTATION.md).

Hosted: CI #245 ([run 47660644807](https://github.com/Onwcan/DireWolf/actions/runs/47660644807)),
attempt 1, at `07d3005`, 33 of 33 jobs. `07d3005` differs from `ef82273`,
the commit that built this record, only in `uv.lock` (`filelock` 4.3.3); every
production source is `ef82273`'s. CI #244, at `ef82273` itself, was
cancelled before its last three jobs finished, its `dependencies` job failing
on `filelock` 4.2.4's advisories; it is not this record's evidence.

- `make test` passed on Linux, macOS and Windows.
- `authority boundary` (job 146117262791): `standing grants: 36 cases in 37
  tests, each once (component 19, end-to-end-fake-broker 13,
  isolated-positive 2, structural 2)`; `standing grant DWKP: 1 test, 24
  cases contained`; `standing grant identities: 1 test, 13 cases contained,
  four identities`; `standing grant crash evidence: 20 cases, each a real
  process killed at its window by this supervisor and recovered by
  another`, every audit chain verified. The same job's approval, approver,
  revocation and orderly-stop suites passed with their earlier counts, and
  the 56 approval-registry crash cases recovered at schema 17.
- `release build` (job 146117262898): `standing grant separation: 7 release
  artifacts, no test-only seam`, none of the twelve standing-grant
  test-only traces in any of them.
- `sandbox workload` (job 146117263000): the production approval at A1 (7
  cases, real OCI) and its hardening (11 cases: 3 real OCI, 8 real
  production with nothing run) unchanged.

No case is a positive production grant: the positive cases run in test
builds, through the test-only presence fixture, against a fake broker or a
real process killed and recovered; the production cases are refusals.

Acceptance, 2026-12-06, on the owner's authorization, after the committed
code was read against §1-§17: the schema's `CHECK`s and triggers are §15's
(the cap, `A2` only, grantor ≠ beneficiary, the limits' ranges, `seq` at
most 10 000, an insert `OPEN` under the latest activation, one end once,
uses equal to their rows, a use only on its run's `LAUNCHING` intent and
never beside an approval use); the shipped `consider` reads nothing, the
shipped `consume` is an invariant failure, and no shipped build can tell a
grant `usable`; the cover's constructor, the context's builder, the presence
fixture and the creation are compiled into test builds alone; `grant.create`
is refused `ASSURANCE_UNAVAILABLE` with nothing read; `grant.list` names
only the approver's own grants, at most 16, and their total; `grant.revoke`
is the grantor's alone, its digest echoed, inside ADR-0064's ending
section; the fence runs in the activation's own transaction. Two readings
are recorded rather than changed: a grant the fence finds already past its
life ends `EXPIRED`, not `POLICY_INVALIDATED` (§9's end for a grant
observed past its life; terminal either way); and a revocation of a grant
that is not `OPEN` is answered `NOT_REVOCABLE`, one of §13's reused codes.
The closeout is [M6_4_FORMAL_CLOSEOUT.md](../M6_4_FORMAL_CLOSEOUT.md).

## Revisit if

A presence factor is decided (creation, the verifier and the match move into
the shipped build); a route other than the sandboxed launch becomes A1; a
producer proves subtree containment; an interactive origin gets a producer;
the policy model gains a containment proof between compositions; or the
agent loop brings agent identities.
