# M6.4 -- standing grants

**Status:** built and reviewed locally 2026-12-06 (WSL2, Linux); committed
as `ef82273`; hosted-verified by CI #245 at `07d3005`; the record,
[ADR-0084](adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md),
accepted 2026-12-06; M6.4 closed by the sole maintainer's decision with no
independent review performed
([M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md)). §1 to §36 are the
report as delivered before the commit: where they say "Proposed", "pending"
or "not committed", they mean on that date. The follow-up at the end records
what has happened since.

M6.4 builds the standing grant -- the one long-lived approval -- as far as
M6 allows it to exist: its record, its bounded predicate, its limits, life
and conditions, the activation fence that ends it at a policy change, the
grantor's revocation, an approver's listing, and the use written with its
launch's intent. **No standing grant can be created in any shipped build.**
ADR-0078 makes every standing grant's creation an A2 act and M6 has no
presence factor, so the approver endpoint refuses every creation, and the
shipped authority holds no verifier, compiles no positive match and honours
no stored row. The positive path -- creation, matching, use -- runs only in
the authority's test builds, through a presence fixture compiled into them
alone. Standing grants are not available to operators.

## 1. Verified entry baseline

`main` at `52270e5` (`52270e57df363abf723de575db6742a23b859473`,
"docs(m6): finalize M6.3 closeout and prepare standing grants"), parent
`4a938a8`. Its production code is `c04121c`'s. The work was done in a plain
filesystem copy of the checkout and compared against `git archive 52270e5`;
the checkout was only read until the delivery.

## 2. Final M6.3 closeout CI reconciliation

M6.3's final closeout package recorded its own CI as pending when it was
written. That record stands as written; a dated follow-up in
[M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md) now records the result:
[CI #243](https://github.com/Onwcan/DireWolf/actions/runs/47544368001) (run
47544368001) at `52270e5`, attempt 1, **33 of 33 jobs succeeded**; CodeQL #57
([run 47544367496](https://github.com/Onwcan/DireWolf/actions/runs/47544367496)),
attempt 1, 4 of 4. From `4a938a8` to `52270e5` only documentation and one
architecture test changed; the production crates and every lockfile are the
same Git objects. M6.3 stays closed by the sole maintainer's decision, its
independent review deferred and not performed.

## 3. Exact M6.4 scope

| | shipped build | test builds |
|---|---|---|
| the record, schema 17, its triggers | yes | yes |
| the predicate: encoding, decoding, matching | yes (decoding, for a listing) | yes |
| the activation fence at a start | yes | yes |
| the grantor's revocation (`grant.revoke`) | yes | yes |
| an approver's listing (`grant.list`) | yes | yes |
| `grant.create` | refused, `ASSURANCE_UNAVAILABLE` | refused, `ASSURANCE_UNAVAILABLE` |
| a presence verifier | **none** | the presence fixture |
| creation | **none** | through the fixture only |
| matching at a launch | **none**: `consider` answers at once and reads nothing | the fixture registry |
| a use | **none**: `consume` is an invariant failure no launch reaches | written with its intent |
| a `GrantCover` | **unconstructible** | one constructor |

Out of scope, and not begun: A2, FIDO2 or any presence factor, a remote
approval channel, production creation or use of a grant, positive
broad-scope ordinary approvals, M6.5 (budgets), M6.6 (host execution), M6.7.
No DWKP operation, broker message, policy pack byte, dependency, lockfile or
advisory exception changed.

## 4. ADR-0084 decision package

[ADR-0084](adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md),
Proposed, with twelve owner decisions (§34). It builds on ADR-0078, ADR-0038,
ADR-0080, ADR-0082, ADR-0064, ADR-0063, ADR-0062, ADR-0079, ADR-0067 §7,
ADR-0081 and ADR-0083; accepted, it would amend ADR-0039 (store schema 17),
ADR-0067 §7 (the approver vocabulary) and ADR-0038 (`StandingGrantState`'s
second variant). Accepted ADRs are not edited. ADR-0084 is not in
`docs/adr/accepted.sha256`: 85 records, 68 accepted, 13 Proposed, 4
superseded, 72 digest entries, the manifest unchanged.

## 5. Standing-grant record and schema

A standing grant is its own row in `standing_grant` (store schema 17), never
an approval: the approval registry's tables, guards and meanings are
unchanged, and nothing turns an approval, a request, a use or a policy
`ALLOW` into a grant. Its members: `grant_id`
(`DomainHash("direwolf.standing_grant.v1")` of the grantor, beneficiary,
predicate digest, creation instant and the store's grant count), the
beneficiary and the grantor (`uid:N`, never equal), `channel`
(`APPROVER_ENDPOINT`), `assurance` (`A2` only), `presence_sha256`, the agent
profile and revision, the workspace, the rule, the scope
(`executable_and_argv`), the predicate's schema, digest and bytes,
`max_taint`, `interactive_only`, the activation and its revision, `created_ms`,
`not_after_ms`, the two limits, `uses` and the end (`state`, `ended_ms`,
`ended_reason`, `revoked_by`). Uses are rows of `standing_grant_use`.
Indexes: `(beneficiary, agent_profile, agent_profile_revision, workspace_id,
rule_id, state)`, `(activation_id, state)`, `(granted_by, created_ms)` and
`(grant_id, day)`. Triggers: no delete; every member but the uses and the end
immutable; one end, once; `uses` equal to the use rows; an insert `OPEN` and
unused, of the latest activation and its revision; a use of an `OPEN` grant
within its life, as its next `seq`, of its own day within the day's limit,
by an `ACTIVE` run of the beneficiary under its profile revision, workspace
and activation, on a `LAUNCHING` intent of that run with no approval use; and
on `approval_use`, no use of an intent a grant has spent.

## 6. Creation-assurance provenance

A creation needs a `VerifiedPresence`: the authority's record that it verified
a presence factor over the grant's canonical content -- beneficiary,
grantor, profile and revision, workspace, rule, predicate digest, life,
limits and conditions. In test builds the presence fixture stands in for a
verifier: its evidence is a domain hash under
`direwolf.test.standing_grant.presence.v1`, a creation whose content differs
from what it vouched for is refused (`creation-provenance`), and at every use
it re-verifies the stored grant from its columns. A stored `A2` label is
never evidence: a row written past the registry, however labelled, is never
honoured (`stored-a2-label-not-evidence`).

## 7. Mandatory production A2 refusal

The shipped build has no presence verifier: `consider` returns at once
without reading the store, `consume` is an invariant failure ("a standing
grant cannot be spent in a shipped build"), and `honourable` is false, so a
listing's `usable` is false for every grant. The approver endpoint answers
`grant.create` with `ASSURANCE_UNAVAILABLE` in every build, recorded as the
endpoint's rate-limited refusal, never `grant.created`. DWKP has no grant
operation; the CLI has no store writer; the migration inserts nothing.

## 8. Predicate representation

`direwolf.standing_grant.predicate.v1`: RFC 8785 JSON with exactly three
members -- `environment` (ADR-0079's `environment_profile` value, the
operator's sandbox and its measured assurance), `schema` and `scope` -- at
most 16 384 bytes. There is no `verb` member: the scope's kind names it. A
stored predicate is decoded only against its stored digest and only if
re-encoding what was read gives back the same bytes; an unknown member, a
non-canonical encoding or a changed byte is refused
(`predicate-canonical-domain`).

## 9. Supported and unsupported scope foundations

| kind | foundation | creatable | evidence |
|---|---|---|---|
| `executable_and_argv` | the executable's path and digest, exact argument vectors, the sandbox's identity | yes, by an A2 act -- which nothing can perform | `exec-exact-vector-membership`, `exec-shape-bounded`, `exact-vectors-only` |
| `path_set` | one verb and `(device, inode)` members | no (`UNSUPPORTED_SCOPE`) | `path-set-identity-membership` (component) |
| `host_and_methods` | a decided name, port, the whole pinned address set, methods | no | `host-and-methods-membership` (component) |
| `credential_use` | a handle at a revision against one origin | no | `credential-use-membership` (component) |
| `path_subtree` | **none**: no producer proves containment | no | `creatable-kinds` |
| `exact_action` | -- | never | `creatable-kinds` |

The three component foundations are tested as such and are not end-to-end
guarantees: their actions are A2 and no grant could answer one.

## 10. Argv allowlist policy source

No policy field supplies an argv allowlist (ADR-0079 OD-4), and no runtime
value does. A grant carries at most 8 exact argument vectors of at most 16
`ArgvToken`s each, sorted, a duplicate refused, matched by equality of the
whole vector. An extra, missing, changed or reordered argument is outside; a
token set is never a grant's matching rule.

## 11. Principal and profile binding

A grant binds its beneficiary principal and its agent profile revision; there
is no `AgentId`. A use needs the run `ACTIVE`, its subject the beneficiary,
its session's tenure the caller's, its profile revision the grant's, and the
beneficiary still a principal of the profile and the workspace (ADR-0063).
Another principal's or another profile's run is never covered
(`principal-profile-isolation`); the grantor is never the beneficiary (a
`CHECK`, and a creation refusal).

## 12. Workspace and environment validation

The run's workspace must be the grant's. The predicate's `environment` is the
sandbox's identity as the run's `READY` environment measures it at the use,
encoded as the binding encodes it; an environment whose identity changed is
outside (`environment-bound`).

## 13. Lifetime and trusted clock

The life is mandatory and non-zero, at most `MAX_STANDING_GRANT_TTL_MS` =
7 776 000 000 ms, computed with checked arithmetic, and checked at creation,
by the table's `CHECK`, at loading and at every use; nothing extends it
(`ninety-day-cap`, `expiry-boundary`). The clock is the approval registry's
`approval_clock` high-water mark, so an instant once committed is never
current again and a clock moved back reads as the mark. A grant ends at
`not_after` exactly; a restart or a clock moved back never reopens it.

## 14. Total and daily usage limits

`max_uses_total` (1..=10 000) and `max_uses_per_day` (1..=1 000, never above
the total) are each optional; zero is refused, and no total is not
"unlimited": a grant's uses are numbered 1..=10 000 by the store. The day is
`registry_clock_ms / 86 400 000`; the mark never falls, so a clock moved back
across midnight neither returns to yesterday's count nor reopens it
(`daily-window`, `daily-and-total-limits`). Counting is checked
(`use-limits-checked`); concurrent launches never spend past a total
(`concurrent-total`); a use stands whatever its workload's outcome.

## 15. Taint and origin conditions

`max_taint` is `NONE` by default; `LOCAL_UNVERIFIED` only if chosen at
creation; `EXTERNAL_UNTRUSTED` has no spelling. Under ADR-0062 a run's first
workload output raises its taint to `LOCAL_UNVERIFIED`, so a `NONE` grant
stops covering a run from then on (`taint-condition`). `interactive_only`
reads the run's stored origin; every runtime admission is `api`, so such a
grant covers no run that exists today. Both are read from the decision's own
kernel-owned context, never a cached answer.

## 16. StandingGrantState provenance

`StandingGrantState` gains `Covered(Box<GrantCover>)`. A `GrantCover` names
the canonical action and the primary rule it was matched for; it has no
public field, no `Default`, no conversion and no deserialisation, and its one
constructor, `GrantCover::from_verified_grant`, and the context's one
builder, `PolicyContext::with_standing_grant`, are `#[cfg(test)]`. Every
constructor and builder a caller outside the state layer's test path has
yields `Unavailable` (`unattended-denial-without-grant`). TX078 and the
release separation scan hold this from two sides.

## 17. Policy evaluation ordering

Phase one never reads a grant: `unless.standing_grant` is answered as if none
is held, so a grant cannot skip a denying rule, enable a grant-only rule or
change which rule matches (`phase-one-grant-free`). `policy::provisional` --
phase one alone, pure, compiled into test builds alone as the matching that
calls it is -- says which rule asks for an approval
(`provisional-phase-one`); the evaluator's public functions stay `evaluate`
and `would_require_approval`, as F-06's ceiling requires. Phase two reads a
cover only for the action and the primary rule it names
(`cover-only-its-action-and-rule`), so the most it can do is keep a
postcondition from narrowing `REQUIRE_APPROVAL` to `DENY`.
The egress ceiling (`egress-ceiling-preserved`), the capability gate and the
obligations decide after it, unchanged; the decision stays
`REQUIRE_APPROVAL`, and the launch runs only if the grant's use is written
with its intent. Without a grant every unattended launch is denied as before
(`unattended-denied-without-grant`).

## 18. Policy revision and invalidation

ADR-0084 OD-6, Option A. A grant is valid only under the activation it was
created in. At a start that activates anything else, every `OPEN` grant of
another activation ends `POLICY_INVALIDATED` in the activation's own
transaction, each audited; one found past its life ends `EXPIRED`.
Activation ids are append-only, so a policy changed from A to B and back to A
activates a third id and the grant made under A stays ended
(`policy-activation-fence`). A restart with the same policy, mode, flags and
ceiling reuses its activation and keeps its grants.

## 19. Revocation authorization

`grant.revoke` carries the grant id and the echoed predicate digest. The
registry, under ADR-0064's ending section entered before its transaction,
refuses an unknown grant (`UNKNOWN_GRANT`), a digest that is not the grant's
(`PREDICATE_MISMATCH`), a revoker who is not its grantor (`NOT_GRANTOR`), an
ended grant and one found past its life, which it ends `EXPIRED`
(`NOT_REVOCABLE`); otherwise it ends the grant `REVOKED`,
`REVOKED_BY_GRANTOR`, naming the revoker the kernel reported. The uses
already written stand (`grantor-revocation`); without an ending section
nothing is written (`revocation-section-and-life`). A use decided before the
revocation stands and a later one is refused (`revocation-use-race`).

## 20. Transactional use foundations

Considered only for a sandboxed launch whose phase-one decision is
`REQUIRE_APPROVAL` from an `executable_and_argv` rule, whose class is A1,
whose capability is satisfied and obligations kept, in a `READY`
environment, for the caller's active run. The registry reads, in the launch's
transaction, the run principal's `OPEN` grants for its profile revision,
workspace and rule (at most 16), and selects the first by creation instant
whose every guard holds. Grants are never combined (`no-composite-authority`).
The use is written after the launch's intent, in the intent's transaction,
and one is written per launch until the total (`use-with-intent-until-total`).
An ordinary approval found for the same launch is spent instead; the database
refuses a grant use and an approval use on one invocation, in either order,
a use out of sequence, one past its day's limit and a use on a settled
intent -- each condition refused alone, every other member of the statement
valid (`database-refusals`, `database-sequence-day-and-one-authority`). A
refused grant creation leaves the ordinary A1 approval exactly as it was
(`ordinary-a1-approval-preserved`).

## 21. Audit contract

Five kinds, through the outbox and the chain: `grant.created` (test builds'
fixture creations only), `grant.used`, `grant.revoked`, `grant.expired` and
`grant.policy_invalidated` -- 89 kinds in all. Each names the grant, its
beneficiary, profile and revision, workspace, grantor, channel, assurance,
rule, scope, predicate digest, activation and revision; a use adds its run,
invocation, `seq`, day and day count and an action fingerprint
(`direwolf.standing_grant.action.v1`); a revocation its revoker. Never the
predicate's text, an argument, a secret or a raw frame. A refused creation is
the endpoint's rate-limited refusal record. A matched predicate is not a use.

## 22. Trusted operator interface

`direwolf grant list|revoke|create --socket <PATH>`. `list` escapes every
value and shows a predicate only if it is strict JSON, canonical and hashes
to the digest the authority named; one that fails any of the three is
replaced by a warning naming which. `revoke` shows the grant from a listing
and sends only on the typed line `revoke <code>` at a terminal. `create` asks
the authority, reports the refusal and creates nothing, and offers no
confirmation that could look like one. No command writes the store. The
trusted client's suite: 27 tests.

## 23. Protocol compatibility

The approver protocol stays version 1. Three requests join -- `grant.list`,
`grant.revoke`, `grant.create` -- and two responses -- `grant.listed`,
`grant.revoked` -- with two refusal codes, `UNKNOWN_GRANT` and
`PREDICATE_MISMATCH`; every message version 1 already had is unchanged. An
authority that predates M6.4 answers each new request `MALFORMED_REQUEST`. A
summary the protocol would send inconsistently -- a self-grant, an A1 grant,
a life past the cap, a revoked or fenced grant called usable, uses past a
limit -- is refused at encoding. Every endpoint bound is unchanged. The
protocol's suite: 12 tests; the endpoint's: 9. DWKP and the private broker
protocol are unchanged.

## 24. Architecture boundaries

- **TX077** -- only the registry writes `standing_grant*` (`state/grants.rs`,
  the test-only `state/grant_match.rs`, schema 17, and the route tests' raw
  writes).
- **TX078** -- a grant cover is made in test builds alone.
- **TX079** -- no presence is verified outside the test fixture.
- **TX080** -- only the approver protocol reaches a grant operation.

Each has a violation fixture and a test of its exact findings. The grant
route tests join the exemptions of TX062, TX068, TX069 and TX070 that the
M6.2 to M6.3.1 route tests already hold. The registry's statements are each
one string fixed at compile time (`concat!` of a column-list macro), as TX006
asks. A record test (`test_m6_4_standing_grants.py`) reads the `cfg`
attributes, the shipped stubs, the evaluator's two calls, the inventories,
the crash table, the bounds and the record.

## 25. Migration and crash recovery

Schema 17's migration from 16 grants nothing; a failed one rolls back whole
(`version_17_*` schema tests). `make standing-grant-crash-evidence`: **20
cases**, each child killed with SIGKILL at its window by the supervisor and
its files recovered by another process -- a creation (windows `M`, `B`, `C`,
`D`, `F`), a use with its intent (`N`, `B`, `C`, `D`, `q`), the grantor's
revocation (`O`, `B`, `C`, `G`), the activation fence (`P`, `B`, `C`) and the
migration (`y`, `H`, `I`). In each, the audit chain verified, nothing left
pending, no grant reopened, no use refunded or written twice, nothing
performed again, a committed end never undone, the fence applied once by
whichever process committed it, and an uncommitted migration leaving schema
16 with no partial object. A process kill is not a power loss. M6.2.1's
56-case approval crash evidence now recovers at schema 17.

## 26. Real OS-identity evidence

`no_identity_creates_a_standing_grant_and_an_approver_sees_only_its_own`
joins `approver-operations-evidence`: 13 cases across the authority, the
runtime (`DW_PEER_AS`), the approver (`DW_APPROVER_AS`) and an unrelated uid
(`DW_OTHER_AS`), against the released `serve` and trusted client -- the
runtime and the unrelated uid refused unread for each grant operation, a
descriptor refused, the approver's creation refused for its assurance, its
claims refused, its listing empty, an unknown grant's revocation refused, the
client's creation refused, nothing on the DWKP door. **NOT EXERCISED
locally**: it needs four genuine identities, which the hosted `authority
boundary` job provides. It compiles and is listed locally.

## 27. Production refusal evidence

`make standing-grant-evidence` -- **36 cases in 37 tests, each once at its
level**: component 19, end-to-end with a fake broker 13, isolated positive
2, structural 2 -- and the runtime's door: `transport_hostile`'s
`a_runtime_cannot_create_claim_or_spend_a_standing_grant_on_the_wire`, **24
cases contained** on the production server (no `direwolf.grant.*` operation;
the approver protocol's `grant.create` name refused by the decoder; nine claim
members -- `standing_grant`, `grant_id`, `grant_cover`, `assurance`,
`verified_presence`, `presence`, `beneficiary`, `remembered_approval`,
`permission_mode` -- refused in the envelope and in the payload; the
approver protocol's own grant frames never answered as an operation), none
reaching the state layer.

| level | cases |
|---|---|
| component | `cover-only-its-action-and-rule`, `phase-one-grant-free`, `provisional-phase-one`, `egress-ceiling-preserved`, `exec-exact-vector-membership`, `exec-shape-bounded`, `predicate-canonical-domain`, `environment-bound`, `path-set-identity-membership`, `host-and-methods-membership`, `credential-use-membership`, `creatable-kinds`, `use-limits-checked`, `ninety-day-cap`, `daily-window`, `taint-and-origin-conditions`, `revocation-section-and-life`, `database-refusals`, `database-sequence-day-and-one-authority` |
| end-to-end-fake-broker | `unattended-denied-without-grant`, `use-with-intent-until-total`, `exact-vectors-only`, `principal-profile-isolation`, `taint-condition`, `daily-and-total-limits`, `expiry-boundary`, `policy-activation-fence`, `grantor-revocation`, `ordinary-a1-approval-preserved`, `revocation-use-race`, `concurrent-total`, `no-composite-authority` |
| isolated-positive | `creation-provenance`, `endpoint-create-refused-list-own` |
| structural | `unattended-denial-without-grant`, `stored-a2-label-not-evidence` |

"End-to-end with a fake broker" is a launch through the real workload route
on a real authority and store -- the decision, the intent and the use in one
transaction -- with the route tests' fake broker running nothing: no
containment is claimed. "Isolated positive" is a creation, which exists only
in test builds, through the presence fixture; it is never presented as A2.
The released binaries' refusals across real identities are §26's hosted
half; the existing real-OCI approval evidence (`approver-production-evidence`)
is unchanged and hosted.

## 28. Artifact separation

`make standing-grant-separation`: 7 release artifacts -- `direwolf`,
`dwkd-authority`, `dwkd-broker`, `dwk-sandbox-probe`, `dwk-sandbox-relay`,
`protogen` and `libdwkd_authority.rlib` -- hold none of 12 standing-grant
test-only traces (the fixture's module and types, the creation and its
attachment, the cover's constructor and builder, the crash children's names
and the fixture's domain string), each first found in the unit-test
executable. The scan counts only if the release daemon holds the predicate's
schema and the shipped `consume`'s refusal, both release binaries speak
`grant.create`, and the release library shows a compiled symbol. M6.2.1's
scan (13 traces) passes unchanged.

## 29. Adversarial findings and corrections

Each was found in this work and corrected before delivery; none was invented
for the list.

| # | found | root cause | correction | regression |
|---|---|---|---|---|
| 1 | a grant with no total limit was allowed past 10 000 uses by `GrantLimits::allows`, where the store's `seq` `CHECK` would then refuse the use as an error, not a denial | "no total" read as "unlimited" | the store's bound, `MAX_GRANT_USES_TOTAL`, is the total when none is set | `use-limits-checked`; mutant G18 |
| 2 | M6.2.1's approval crash recovery pinned schema 16; at schema 17 every one of its 56 recoveries would have failed. Its children are `#[ignore]`d, so `make test` did not show it | a literal schema version in a test-only harness | the recovery and `APPROVAL_CRASH_SCHEMA` read 17 | `approval-registry-crash-evidence`, run again (§31) |
| 3 | the registry's queries spliced the column list into SQL with `format!` | a shared column list as a run-time string | one compile-time string per statement (`concat!` of a column-list macro); the fixture's candidate query selects only the id it reads | TX006 (`make arch`) |
| 4 | `Origin::Interactive` spelled in the state path (`interactive_only`) | a direct comparison | `Origin::attended()` | TX062 (`make arch`) |
| 5 | F-18's record test that `StandingGrantState` has one variant still passed with two: its pattern skipped a tuple variant | a pattern that read only unit variants | the test now holds M6.4's property: exactly `Unavailable` and `Covered(Box<GrantCover>)`, the cover's constructor and the context's builder `#[cfg(test)]`, no public field | `test_f18_approver_identity.py` |
| 6 | the trusted client's canonical-form and digest checks of a listed predicate had no test that only they would fail (the hostile predicate fails parsing first) | a test that exercised one check for three | one case per check, each warning named | `a_grant_listing_is_escaped_and_its_predicate_shown_only_verified`; mutants G64, G65 |
| 7 | the new grant call duplicated M6.2 mutant A54's anchor (`obligations_kept: plan.obligations_enforced,`), and schema 17's use trigger M6.2's A43 text | new code spelled like an existing anchor | `let enforced = ...`; the trigger's tables aliased | every campaign's anchors match once (§32) |
| 8 | the first M6.4 mutation campaign left four schema-17 guards unkilled: a use out of sequence, one past its day's limit, and a grant use and an approval use on one invocation in either order | each raw insert of the database-refusals test was refused for more than one reason, so no single condition was ever the one refusing | a test in which each condition is refused alone -- a raw `LAUNCHING` intent, an open approval and an open grant of the run, every other member valid, each statement taken once the condition holds, all rolled back | `database-sequence-day-and-one-authority`; G54, G56, G57, G58 killed |
| 9 | three tests that build an older store from a current one by dropping the newer tables -- M6.2.1's migration crash case (schema 14), `state_ownership`'s schema-13 migration and `resource_workspace`'s M3 and M4a stores (schema 1) -- did not drop schema 17's tables, so the restart's migration met `standing_grant` already present, or a schema-17 trigger naming a table already dropped. All are outside the grant suites: an ignored crash child and two integration tests, found by `approval-registry-crash-evidence` and by the full `make test` | a downgrade written as a list of what to drop | `standing_grant_use` and `standing_grant` dropped first | `approval-registry-crash-evidence` 56 of 56; `state_ownership` 18 of 18; `resource_workspace` and the `m4-security/path-traversal` eval (§31) |
| 10 | `policy::provisional` was a public function of the evaluator beside `evaluate` and `would_require_approval`, the only two F-06's ceiling allows it (OF-2: nothing outside the evaluator reaches a decision past the egress ceiling). Found by the full `pytest` | a helper of the test builds' matching exported as if it were shipped | `provisional` and `Provisional` compiled into test builds alone (`#[cfg(test)] pub(crate)`), as the matching that calls them is; a shipped evaluator exports what it did before M6.4 | `test_f06_egress_allowlist.py`; `test_m6_4_standing_grants.py` |
| 11 | the five grant audit kinds were declared after `authority.posture`, which F-03 keeps the last kind | kinds appended at the end | declared and listed before it, as M6.2's were; names and count unchanged | `test_f03_posture.py` |
| 12 | the documents-truth checks did not know `direwolf grant`: its usage text was not read, the README's sentence on what `direwolf` supports left it out, the pre-M6 ledger did not link ADR-0084, and M6.3's closeout test pinned CI #242's follow-up as the last section | a new command and a new follow-up with no place in the checks | the check reads `direwolf grant`'s usage text from source (`list`, `revoke`, `create`, `--socket`); the README and PRODUCT_SPEC's as-built note name `grant`; the ledger links ADR-0084 as it links M6's other records; the closeout test holds CI #242's follow-up where it stands, unchanged, and CI #243's as the current one | `test_docs_truth.py`; `test_m6_3_2_shutdown.py` |

Reviewed with no defect found -- each by reading the code and the test that
holds it: a forgeable A2 producer (no `VerifiedPresence`, verifier or
creation in a shipped build; TX079, the separation scan); an assurance label
read as evidence (`stored-a2-label-not-evidence`); a grant made from an
ordinary approval (separate tables, no conversion; TX077); a public positive
constructor (`PolicyContext`'s field is private and its constructor sets
`Unavailable`; `GrantCover` has no public field, `Default` or decoder);
evaluation circularity and the unattended bypass (§17); scope widening and
argument ambiguity (§9, §10); policy resurrection (§18); expiry arithmetic,
daily rollover and clock rollback (§13, §14); cross-principal and
cross-profile use (§11); revocation's authorization and its ending section
(§19); a use outside its intent's transaction, refunded or reset (§20, the
triggers); terminal resurrection (`standing_grant_ends_once`); audit
attribution and privacy (§21); admission after the stop (every grant
operation is the worker's job, behind ADR-0083's cut-off, as every approver
request is); test fixtures in a release (§28). One property is kept and
stated rather than changed: a stored grant that does not decode is an
invariant failure, so a store edited by hand stops a listing and the start's
fence rather than being skipped -- fail-closed, and outside the threat model
(§32).

## 30. Mutation evidence

`make standing-grant-mutations` weakens each guard in turn, with C3's judge:
a mutant counts as killed only when a named test fails -- never a compile
error, a timeout, a missing anchor or a test run of zero. The unmutated
baseline passes first; every file is restored byte-identically and checked.
The record is `target/m6-4-evidence/mutations/record.json`.

| run | result |
|---|---|
| first, 2026-12-05 23:15-23:36Z | 61 of 65 killed; G54, G56, G57 and G58 survived (§29, finding 8) |
| after the new test, 2026-12-05 23:40Z-2026-12-06 00:02Z | **65 of 65 killed**, baseline PASS, every mutant applied and restored |
| on the final tree, 2026-12-06 13:22Z-13:42Z | **65 of 65 killed**, baseline PASS, every mutant applied and restored |

By detector: the registry's, schema's, evaluator's and endpoint's unit tests
with the grant route tests (`grant-authority`) 55; the record tests
(`grant-record`) 4 -- G05 and G06, a cover or a context builder compiled
into a shipped build, and G39 and G40, a shipped build that spends or
honours a grant, which no unit test can see because no test build compiles
those lines; the protocol's suite 4; the trusted client's 2.

The mutants cover the evaluator's two phases and the cover (G01-G06); the
predicate's membership by argv, digest, environment, verb, address set and
credential revision, and the creatable kinds (G07-G16); the cap, the limits,
the taint ceiling, `interactive_only` and the unspellable
`EXTERNAL_UNTRUSTED` (G17-G22); the fence (G23-G25); the grantor's
revocation, its echo, its terminal and life checks and its ending section,
and the endpoint's creation refusal and listing scope (G26-G34); the use with
its intent and the re-decision (G35-G38); the shipped stubs (G39, G40); the
fixture registry's match and creation (G41-G47); schema 17's refusals
(G48-G59); the protocol's consistency (G60-G63); and the trusted client's
verification (G64, G65).

Equivalent, and not run (`STANDING_GRANT_EQUIVALENT`), each with its
reason: E1 the match's activation equality (the fence and the use trigger
already exclude another activation); E2 the load-time life check (the
table's `CHECK` and immutability exclude such a row); E3 and E4 the
decode's two canonical comparisons, each the other's second line; E5
`granted()`'s primary-rule equality (phase one never reads a grant, so the
re-decision's primary rule is the candidate's).

The campaigns of the earlier approval, approver and shutdown work, run again
on the M6.4 tree, 2026-12-06 08:47Z-10:46Z, one after another, each from its
own baseline, every mutant restored:

| campaign | result | record |
|---|---|---|
| `make approver-identity-mutations` (F-18) | 13 of 13 killed, P13 "a standing grant is held" among them | `target/p34-evidence` |
| `make approval-binding-mutations` (M6.1) | 43 of 43 killed | `target/m6-1-evidence` |
| `make approval-registry-mutations` (M6.2) | 54 of 54 killed | `target/m6-2-evidence` |
| `make approver-operations-mutations` (M6.3) | 37 of 37 killed | `target/m6-3-evidence` |
| `make approval-hardening-mutations` (M6.3.1) | 29 of 29 killed | `target/m6-3-1-evidence` |
| `make authority-shutdown-mutations` (M6.3.2) | 28 of 28 killed | `target/m6-3-2-evidence` |

After the campaigns, the work tree was compared file by file with the entry
baseline and M6.4's changes: identical. These six ran before §29's findings
10 and 11 were corrected; those corrections change a visibility
(`#[cfg(test)]`) and a declaration order, no behaviour, and in the final
tree every campaign's anchors still match exactly once, but for the five
that already matched nothing at the entry baseline (§32; 660 counted). The
M6.4 campaign ran again on the final tree (above).

## 31. Full local validation

On the final tree, 2026-12-06 13:22Z-13:36Z: WSL2, Ubuntu 26.04, x86_64; a
plain copy of the entry baseline with M6.4's changes, its own target
directory. Each command's exit code is its own.

| command | exit | result |
|---|---|---|
| `make fmt-check` | 0 | rustfmt; ruff format, 130 files |
| `make lint` | 0 | clippy `-D warnings` on every target; ruff check |
| `make typecheck` | 0 | mypy, 133 source files |
| `make schema-check` | 0 | 61 generated Rust files and 5 Python modules match |
| `make docs` | 0 | links and ADR citations |
| `make arch` | 0 | imports, deps, links, adr, version, closure |
| `make adr-history` | 0 | accepted records anchored to the baseline: unchanged |
| `make test` | 0 | cargo: 81 suites, 1 950 passed, 0 failed, 135 ignored; pytest: 2 342 passed, 0 failed, 18 skipped |
| `make eval-check` | 0 | 20 of 24 passed, 0 failed; 4 not exercised here |
| `make standing-grant-evidence` | 0 | 36 cases in 37 tests; DWKP 24 cases contained |
| `make standing-grant-crash-evidence` | 0 | 20 real-process cases |
| `make standing-grant-separation` | 0 | 7 release artifacts, none of 12 traces |
| `make approval-registry-evidence` | 0 | 34 cases |
| `make approval-registry-crash-evidence` | 0 | 56 real-process cases, recovered at schema 17 |
| `make approval-hardening-evidence` | 0 | 57 cases in 22 tests |
| `make authority-shutdown-evidence` | 0 | 36 cases |
| `make approver-operations-evidence` | 2 | its unit suites and 22 registry cases pass; the identity half, M6.4's 13 grant cases among them, **NOT EXERCISED** |
| `make authority-transport-evidence` | 2 | every same-uid suite passes, 107 cases contained; the cross-uid half **NOT EXERCISED** |
| `make security` | 2 | `cargo deny`, both workspaces: ok; `pip-audit`: 30 advisories in `filelock 4.2.4`, the same at the entry baseline (§32) |

The two exit codes of 2 for identity are the tasks refusing to report a
half they could not run: this machine has no second operating-system
identity to switch to (`DW_PEER_AS`, `DW_APPROVER_AS`, `DW_OTHER_AS`). The
135 ignored Rust tests each name what they need: a real OCI runtime (80),
more operating-system identities (15), a disposable hosted runner (9), a
provisioned workspace (7), or another task that runs them -- crash and
recovery children, benchmarks, privileged or cgroup-bound evidence (24),
M6.4's two crash and recovery children among them; the 18 skipped Python
tests are platform guards and ADR-0057's superseded records. The 4 evals not
exercised need a second identity (1) or a real OCI runtime (3). None of
these is a pass; the hosted jobs run them (§35). No Windows or macOS build
was made locally. An earlier pass of the same commands, before the
corrections of §29's findings 10 to 12, is superseded by this one.

## 32. Remaining limitations

- No A2 exists, so **no standing grant can be created** in any build, and
  the positive path is evidenced only in test builds: component, isolated
  route with a fake broker, real-process crash recovery.
- `path_set`, `host_and_methods` and `credential_use` are component
  foundations; `path_subtree` has none.
- `interactive_only` has no producer of an interactive origin.
- A clock moved back and forward entirely between two committed observations
  is not detected; it cannot enlarge any bound.
- Root, or anyone who can write the store directly, is outside the threat
  model; such a row is unusable in a shipped build, not impossible to write.
- The four-identity cases (§26) are hosted only.
- Five `WORKLOAD_MUTATIONS` anchors (`scripts/dw.py`) match nothing at the
  entry baseline `52270e5`, before any M6.4 change: "the capability gate is
  not consulted" and "policy is not consulted" (`state/workload.rs`), "the
  broker ignores the hygiene launch" (`dwkd-broker/src/sandbox/workload_plan.rs`),
  "the launcher sets none of the obligation's variables"
  (`dwk-sandbox-probe/src/launch.rs`) and "a tool without real-tool evidence
  keeps the obligation" (`resource/exec/hygiene.rs`). That campaign refuses
  to start. M6.4 neither caused nor changed it; it is recorded and not fixed
  here. Every other campaign's anchors match exactly once (660 checked).
- `make security` fails locally on 2026-12-06 at the entry baseline
  `52270e5` exactly as it does with M6.4: `pip-audit` reports 30 advisories
  against `filelock 4.2.4` (fixed in 4.3.0), a Python development dependency
  pinned in `uv.lock`, which M6.4 does not change. Both `cargo deny` checks
  pass, and RUSTSEC-2026-0620's reviewed exception is unchanged. CI #243's
  `dependencies` job passed on 2026-12-05, before these advisories reached
  the local audit. Upgrading `filelock` is a dependency change outside this
  work; it is recorded here and not made.

## 33. Review status

The review of M6.4's code recorded in §29 was performed by the implementer,
AI-assisted, against the focus list the task set. **It is not an independent
human review.** CONTRIBUTING.md's rule for security-sensitive changes is
unchanged: an authority change needs a reviewer other than its author,
recorded. None is recorded for M6.4.

## 34. Owner decisions

ADR-0084's OD-1 to OD-12, each Proposed with its recommended answer; the ADR
states each contract, its alternatives and its residuals.

| | decision | evidence | recommended |
|---|---|---|---|
| OD-1 | a separate `standing_grant` record bound to beneficiary, profile revision, workspace, rule and activation; grantor ≠ beneficiary; no `AgentId` | §5, §11 | accept |
| OD-2 | `direwolf.standing_grant.predicate.v1`; `executable_and_argv` the one creatable kind; three component foundations; `path_subtree` and `exact_action` refused | §8, §9 | accept |
| OD-3 | no policy field for argv; at most 8 exact vectors of at most 16 tokens | §10 | accept |
| OD-4 | the 7 776 000 000 ms cap; the registry clock; totals 1..=10 000, daily 1..=1 000; the UTC day from the mark; no refund | §13, §14 | accept |
| OD-5 | `max_taint` `NONE` by default, `LOCAL_UNVERIFIED` only explicitly, `EXTERNAL_UNTRUSTED` never; `interactive_only` on the stored origin | §15 | accept |
| OD-6 | Option A: the activation fence, irreversible | §18 | accept |
| OD-7 | phase one grant-free; the cover per action and primary rule, test-only; at most `REQUIRE_APPROVAL` | §16, §17 | accept |
| OD-8 | grantor-only revocation under the ending section; five states, terminal once | §19 | accept |
| OD-9 | schema 17; the use with its intent; one authority per invocation | §5, §20, §25 | accept |
| OD-10 | approver protocol 1, `grant.list`/`grant.revoke`, `grant.create` refusal-only; `direwolf grant` | §22, §23 | accept |
| OD-11 | the five audit kinds and their fields | §21 | accept |
| OD-12 | production unavailability; the evidence of §35 | §7, §26-§28 | accept after the hosted evidence passes |

Acceptance is the owner's, after hosted verification; nothing here accepts
any of them.

## 35. Required hosted evidence

From a hosted run at the committed revision: `make test` on three platforms;
`make standing-grant-evidence` and `make standing-grant-crash-evidence` in
`authority boundary`; `approver-operations-evidence` with its 13 grant
identity cases; `make standing-grant-separation` in `release build`; and every
existing approval, revocation, shutdown, transport and real-OCI regression
unchanged. No positive production creation or use is required, or possible.

## 36. M6.4 formal-closeout conditions

M6.4 closes when: the owner has committed and pushed this change; a hosted run
at that revision passes every job, §35's named cases among them; the owner has
decided ADR-0084's OD-1 to OD-12 and, if accepted, its digest is added to
`accepted.sha256` in that change; and CONTRIBUTING.md's review rule for the
authority change is met, or a recorded decision says otherwise. M6.5 starts
after that, not before.

## Follow-up, 2026-12-06: committed, hosted-verified and accepted

- **Committed.** M6.4 is `ef82273`. Its CI #244 (run 47659372565) was
  cancelled when `07d3005` was pushed: 29 jobs had passed, `dependencies`
  had failed on `filelock` 4.2.4's advisories (§32), and three jobs were
  cancelled. It is not M6.4's hosted evidence.
- **`filelock`.** `07d3005` changes `uv.lock` alone (`filelock` 4.3.3). §31's
  `make security` failure and §32's bullet stand as they happened; since
  `07d3005` the dependency gate passes (`No known vulnerabilities found`;
  both Cargo workspaces `advisories ok, bans ok, licenses ok, sources ok`).
- **Hosted-verified.** CI #245 (run 47660644807) at `07d3005`, whose
  production sources are `ef82273`'s, passed 33 of 33 jobs, and CodeQL's Push
  #59 4 of 4. §35's evidence, by its hosted lines: `make test` on Linux,
  macOS and Windows; `standing grants: 36 cases in 37 tests, each once
  (component 19, end-to-end-fake-broker 13, isolated-positive 2,
  structural 2)`; `standing grant DWKP: 1 test, 24 cases contained`;
  `standing grant identities: 1 test, 13 cases contained, four identities`;
  `standing grant crash evidence: 20 cases`; `standing grant separation: 7
  release artifacts, no test-only seam`; every approval, revocation,
  shutdown and real-OCI regression with its earlier count. §26's and §27's
  hosted-only cases are no longer NOT EXERCISED: they passed in CI #245.
- **Accepted.** ADR-0084, OD-1 to OD-12 as written, on 2026-12-06, on the
  owner's authorization; one digest added, 73 in all.
- **Code scanning.** Push #58 at `ef82273` opened six alerts, #72 to #77,
  in the test-only `state/grant_route_tests.rs`; 70 are open, none
  dismissed.
- **The workload campaign.** §32's five stale `WORKLOAD_MUTATIONS` anchors
  were traced to M6.2, M5e.5 and M5's acceptance of the npm profile and
  re-anchored onto the same properties in the current source; no production
  file changed. `make sandbox-workload-mutations` then ran in full on
  2026-12-06, from a clean baseline with real OCI environments: **53 of 53
  killed** (42 by a unit suite, 11 by the real-OCI evidence), none by a
  compile error or a missing anchor, every file restored byte for byte. A
  test now fails whenever any campaign's anchor is not in its file exactly
  once ([M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md) §11).
- **Review.** §33 stands: the review of §29 is the implementer's,
  AI-assisted, not an independent human review. M6.4 is closed by the sole
  maintainer's decision, a recorded variance for `ef82273` alone
  ([M6_4_FORMAL_CLOSEOUT.md](M6_4_FORMAL_CLOSEOUT.md) §14).
- **Unchanged.** No standing grant can be created or spent in any shipped
  build. M6.5 has not started.
