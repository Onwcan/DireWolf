# M6.3.1 -- approval fatigue and revocation hardening

**Status:** built and reviewed locally 2026-11-29 (WSL2, Linux); not
committed; hosted evidence pending. The record is
[ADR-0082](adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md)
(Proposed); [ADR-0081](adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md)
stays Proposed, its OD-3 and OD-4 answered by ADR-0082. Nothing here is
accepted.

M6.3 left two requirements incomplete: approval fatigue (**partial** -- three
denials of one binding were not asked again, but nothing bounded how fast a
run asked across bindings, and no `REPETITION` fault ended a run) and
revocation (**blocked** -- `revoke_approval` existed with no production
caller). M6.3.1 completes both: a per-run request rate, a repetition fault
that ends the run as an end of authority under ADR-0064, and the grantor's
revocation at the approver endpoint and in the trusted client.

## 1. Entry baseline

`main` at `481a970` ("test(sandbox): join wrapped client lines in the M6.3
production check"), parent `acfc9c0` (M6.3). CI #231
([run 46252352773](https://github.com/Onwcan/DireWolf/actions/runs/46252352773))
33 of 33 jobs, and Push #47 (CodeQL,
[run 46252352475](https://github.com/Onwcan/DireWolf/actions/runs/46252352475))
4 of 4, both attempt 1 at that revision. The work copy was a plain
filesystem copy of the checkout; the checkout was only read until the
delivery.

## 2. M6.3's hosted evidence, reconciled

| job | what it reported at `481a970` |
|---|---|
| `authority boundary` | approver evidence 1 test, 6 cases, three identities; approver identities 1 test, 11 cases, four identities; approver operations 22 registry cases (component 15, end-to-end-fake-broker 7); approval registry 34 cases; crash 38 cases, each a real process killed and recovered; authority-security 5 passed, 0 pending |
| `sandbox workload` | approver production 7 cases, real OCI, the released serve, broker and trusted client, two identities |
| `release build` | approval registry separation: 7 release artifacts, no test-only seam |
| `m5e-gate` | inventory COMPLETE, 14 bundles of the run and revision, READY; 2 evaluations passed, 2 pending (pending is not passing) |

The CI failure before it (run 46155517640, at `acfc9c0`) was the production
test's own assertion: it looked for the 64-hex binding hash as one string,
and the client wraps a value past its 76 columns onto a continuation line.
The client rendered the request correctly; `481a970` joins the wrapped lines
and checks the request id and the hash under their labels, and the renderer
is unchanged. M6.3's local evidence (Rust 1835 passed, Python 2248 passed;
mutants M6.3 37/37, M6.2 54/54, F-18 13/13) was local, not hosted.

## 3. The two incomplete requirements

| requirement | M6.3 | M6.3.1 |
|---|---|---|
| APPROVALS.md §8 rate limit per run | the waiting bounds only (16 per run, 1024 per store) | 16 new requests per run per rolling 60 s, every recorded request counted |
| repeated explicit denials escalate to `REPETITION` | not asked a fourth time; the run stays active | the third committed denial of a binding ends the run, a `run_fault` record, the environment destroyed |
| revocation | `revoke_approval`, no production caller | `approver.revoke`, by the grantor, at the endpoint and in `direwolf approve revoke` |

## 4. The decision

ADR-0082 (Proposed) decides OD-1 to OD-9: the rate (§2), the repetition
fault and what counts as a denial (§3-§4), the ordering (§5), revocation by
the grantor (§6-§7), store schema 16 (§8), the protocol (§9), the client
(§10), the audit (§11) and the hosted evidence (OD-9). It would amend ADR-0067
§7 (one attenuating operation added to the vocabulary) and ADR-0039 (schema
16), and refine ADR-0080 §3 and §8 and ADR-0081 §1, §13 and §14.

## 5. The rate

`MAX_REQUESTS_PER_WINDOW` = 16 requests per run in any rolling
`REQUEST_RATE_WINDOW_MS` = 60 000 ms. A request recorded at `t` counts at
`t <= now < t + 60 000` (`window_start(now) = now - 59 999`, saturating at
zero). Sixteen is the run's waiting bound, so a run fills its waiting
allowance at most once a minute; both are constants with no configuration,
flag, variable or protocol member (TX074 keeps them the registry's).

## 6. Accounting and the clock

The count is of the run's request rows in the window, whatever their state:
a grant, a denial or an expiry frees nothing. A deduplicated launch, a
replay, a launch refused before a request (another decision, A2, no
environment, a bound), a malformed operation and an uncommitted transaction
record nothing and count nothing. The check is in `request`'s own
transaction, after the stale requests are ended and the pending request
looked for, and before the insert; `BEGIN IMMEDIATE` serialises it against
every other writer. The clock is the registry's: never below its committed
high-water mark, which every request raises, so the host clock moving back
cannot shrink the window, and one stalled below the mark keeps it where it
was. A change that happens and reverses entirely between two committed
observations is not seen, and is not claimed. The count reads at most
sixteen rows on schema 16's `approval_request(run_id, requested_ms)`.

## 7. Deduplication and the waiting bounds

The order in `request`: the run's stale requests ended; the binding's
pending request (`Pending`, nothing recorded); the binding's denials
(`Declined`, a second line behind §9); the rate (`Limited`); the waiting
bounds (`Exhausted`); the insert. Each refusal denies the launch exactly as
before -- the same DWKP answer, the launch's own audit record -- and records
nothing more, so the limiter amplifies no audit. The waiting bounds are
unchanged and enforced independently: a run whose rate has reopened but
whose sixteen still wait is refused by the waiting bound.

## 8. Explicit denials

A committed `DENIED` request from an authenticated approver's `DENY`. Never:
an expiry (request or approval), an unattended window, a closed client, an
empty or invalid line, a wrong id or hash, an unknown approver, an
unauthorised peer, a malformed frame, a replayed or duplicate decision, a
rate or waiting-bound refusal, a policy, capability or A2 refusal, or a run
ending otherwise. The count is read in the decision's own transaction, so an
uncommitted decision counts nothing and a replay (`NOT_PENDING`) counts
nothing again.

## 9. The repetition fault

The decision that records a binding's third denial in a run ends the run in
the same transaction. Bindings never add up: three unrelated actions denied
once each are not repetition (the rate bounds them).

## 10. The run's end and the gate

`serve_approver` enters ADR-0064's ending section before the transaction of
every `DENY` and every revocation -- never inside one -- and drops it after
the commit; a grant, a listing and a showing enter none. In the third
denial's transaction, in order: the run `REAPED` at the decision's instant;
the request `DENIED`; the `run_fault` row; `run.faulted`; the run's live
environment `DESTROYING`. The fault and the revocation each ask for the held
section (`gate::Section::is_ending`) and write nothing without it. Effect
wins: a spend already in its effect section is decided and recorded first,
its use stays consumed, the ending commits after. Ending wins: an effect
decided after the fault finds the run ended and is refused -- no use, no
intent, nothing to the broker. Schema 16 holds the outcome too: a binding's
third denial cannot be recorded while its run is `ACTIVE`, and a fault
cannot exist without its three denials and its ended run. Only the run ends:
not its lease, session, workspace or principal, and not another run.

## 11. Environment cleanup

As a release's (ADR-0052 §8): the environment's destruction is begun in the
fault's transaction, and performed after the commit -- at most one broker
exchange now, the rest by reclamation or the next start. A workload still
running in it is settled `UNKNOWN` or as collected, never run again.
**There is no suspension**: the store's runs are `ACTIVE`, `RELEASED` or
`REAPED`, and an expiry leaves its run `ACTIVE`, never ended or faulted;
APPROVALS.md §8's "suspends the run for later resumption" is the runtime's
future lifecycle.

## 12. Revocation: who

The approver who granted the approval, as the kernel reported them for the
connection and still in the operator's set. The runtime, the broker, the
authority's uid and an unrelated uid never reach the operation (closed
unread, ADR-0067); another approver is refused `NOT_GRANTOR`; no field names
a revoker or a level. Revoking another approver's approval is an
administrative permission this endpoint does not have; the operator's
remedies are the run's end, the requester's ownership's revocation and a
restart. No A2 is needed to remove an A1 approval.

## 13. The protocol

`approver.revoke {request_id, approval_id, binding_sha256}` answered
`approver.revoked {request_id, approval_id, uses, max_uses}` or refused with
`UNKNOWN_REQUEST`, `BINDING_MISMATCH`, `UNKNOWN_APPROVER` or one of four new
codes that only a revocation is answered with: `NOT_GRANTED`,
`APPROVAL_MISMATCH`, `NOT_GRANTOR`, `NOT_REVOCABLE`. Version 1, additively:
every M6.3 message keeps its bytes (golden vectors), an older authority
refuses `approver.revoke` `MALFORMED_REQUEST` and revokes nothing, and an
older client never receives the new response or codes. Every bound stays:
authentication before a byte, one request per connection, 1024 bytes, four
connections, five-second deadlines, strict decoding. DWKP and the private
broker protocol are unchanged.

## 14. The trusted client

`direwolf approve revoke --socket <PATH> <REQUEST_ID>` needs a terminal,
shows the request and its approval as `show` does, offers revocation only
for an `OPEN` approval, says what it does (no further use; the uses spent
stand; a workload already started is not stopped), and reads one line:
`revoke <first eight characters of the approval id>`. `approve <code>`,
`deny`, an empty line, the end of input or the wait revokes nothing. A
refusal is reported as one (an older authority's `MALFORMED_REQUEST` named
as such); a lost answer is an unknown outcome, read back with `show`. As for
a decision, the interaction proves nothing about who typed.

## 15. The revocation's state machine

In one transaction under the ending section: the request known and its
binding hashing to its digest; both echoes its own; the revoker its grantor;
the approval `OPEN` and inside its life (one past it is ended `EXPIRED`);
then `REVOKED`, `ended_reason = 'REVOKED_BY_GRANTOR'`. `EXHAUSTED`,
`EXPIRED` and `REVOKED` are `NOT_REVOCABLE`: one successful transition,
ever. Uses, the limit, the life and the binding never change; an ended
approval never reopens; the original grant replayed is `NOT_PENDING`. An
`OPEN` approval of a run that has ended (or of a store restarted since) can
be revoked, making permanent in its row what its run's end already meant.

## 16. Revocation against consumption

Through `serve_approver` on separate handles, with deterministic holds at
the crash points (no sleep is a proof): a spend standing inside its
transaction makes the revocation wait at the gate, and its use stands; a
revocation standing inside its transaction makes the spend wait, which then
finds it revoked and records nothing. Contended rounds -- one revoker
against eight spenders of a five-use approval, four revocations at once, a
revocation beside a single-use approval's last use -- never spend past the
revocation, report exactly the uses that stand, and revoke at most once. No
claim of exactly-once external execution is made, and a revocation does not
stop a workload that has already started.

## 17. Audit and privacy

- `run.faulted` (new kind): run, subject, `fault: REPETITION`, binding hash,
  denials, deciding request, approver, channel, rule, policy revision.
- `approval.revoked` from the endpoint: approval, request, run, binding
  hash, requester, the grantor, the revoker, channel, assurance, rule,
  policy revision, uses, `max_uses`, `reason: REVOKED_BY_GRANTOR`. The test
  seam's record is unchanged.
- `approver.request_refused` names `approver.revoke` as the operation of a
  refused revocation, in its rate-limited class.
- No binding member, command, raw frame, terminal sequence, caller's reason
  or secret is recorded. A rate refusal adds no record.

## 18. Identity evidence

Hosted only (`approver-operations-evidence`'s identity half, in `authority
boundary`): `linux::a_revocation_reaches_only_an_approver_and_carries_no_identity_of_its_own`,
nine cases -- the runtime, an unrelated uid and the authority's own uid
refused unread; a descriptor passed with a revocation unread; the approver's
revocation reaching the registry under the kernel's uid; a revocation that
names a revoker, an approver, a level or a uid refused as malformed; the
released client sending nothing without a terminal; nothing on the DWKP
door; an approver removed by a restart refused unread. The four identities
are M6.3's (`DW_PEER_AS`, `DW_APPROVER_AS`, `DW_OTHER_AS` and the runner).
The grantor-only refusal needs a real approval and so a real environment: it
is in the production test below, with a second approver. None of it runs on
a one-user machine, and none is claimed until it runs.

## 19. Production and OCI evidence

Hosted only (`approver-production-evidence`, in `sandbox workload`, a second
approver `dwapprover2` added): `linux::m6_3::production_serve_revokes_for_the_grantor_and_ends_a_repeating_run`,
eleven cases through the released `serve`, broker and trusted client. Real
OCI (a workload ran, or a real environment was destroyed): the revocation
after a partial spend (one of two uses run, the rest revoked), the faulted
run's environment destroyed and gone from the runtime, and an unrelated run
going on. Real production with nothing run: another approver refused
`NOT_GRANTOR`, the grantor's revocation through the client, its audit
provenance, the revoked approval not spent, sixteen distinct requests
denied and the seventeenth refused inside one window (the case asserts its
own duration), the third denial ending the run, the ended run's later
launch refused, and the audit chain. M6.3's seven production cases are
unchanged and still required.

## 20. Real-process crash matrix

`make approval-registry-crash-evidence`: 56 cases, M6.2.1's and M6.3's 38
unchanged, each a real child process ended with `SIGKILL` at its window and
recovered by another on the files it left. Added:

| scenario | windows | durable from |
|---|---|---|
| `endpoint-revoke` (7) -- through `serve_approver`, not the test seam | A, K (before the end), B, C, D, F, G (recorded, answer lost) | C |
| `repetition` (9) -- the third denial at the endpoint | A, J (run ended and denied, no fault yet), B, C, D, F, L (committed, broker told nothing), l (the destruction answered), G (its outcome recorded) | C |
| `rate-window` (2) -- the request that fills the window | B, C | C |

Each recovery reads the files raw first -- integrity, foreign keys, version
16, the rows the case must have left (a repetition: the run `REAPED`, three
denials and one fault, or `ACTIVE`, two and none) -- then starts a new
incarnation and proves: the audit chain against the store, nothing pending;
a committed revocation kept, its revoker the kernel's uid, a retry
`NOT_REVOCABLE`, an uncommitted one revoked once by its retry; a committed
fault kept once and an uncommitted one never fabricated by the restart, the
denial's retry refused, the environment ended, nothing redispatched; the
rate window's rows exactly as committed, the clock's floor not below them,
the stale run refused, a new run's own allowance. A process kill is not a
power loss: written but unsynced bytes survive it.

## 21. Architecture

- **TX072** `run_fault` is written by the registry alone.
- **TX073** a revocation is reached only through the approver protocol:
  `revoke_granted` and its refusals in the registry, `Request::Revoke` and
  `approver.revoke` in the protocol, the endpoint, the trusted client and
  their tests.
- **TX074** the fatigue bounds are the registry's constants, and no
  variable is named for them.
- TX068, TX069 and TX070 exempt M6.3.1's route tests, as they exempt M6.3's;
  TX073 the endpoint's own tests. TX006, TX010, TX061, TX062, TX065 (its
  successor), TX066, TX067 and TX071 are unchanged.
- Fixtures: a fault recorded and erased outside the registry; the server
  revoking past the registry under a revoker a request named and ending the
  approval itself; the runtime making an `approver.revoke`; a bound
  redefined and a variable to switch it.

## 22. Production separation

`make approval-registry-separation` is unchanged and passes: 7 release
artifacts, no test-only seam. M6.3.1 adds no fixture, no fake approver, no
clock override, no fatigue switch, no reset command, no bypass and no Cargo
feature; `revoke_granted`, `answer_approver`, the rate and the fault are
production code and are in the release build, the test seams
(`attach_approvers`, the crash children) are not.

## 23. Security review

Reviewed: cross-binding bypass, expiry or answers replenishing the window,
clock rollback, a check apart from its insert, a denial counted twice or a
replay counted, a fault on the wrong run, gate inversion, an effect after the
end, cleanup, revocation without authenticated identity or by the wrong
approver or past the gate, the revocation-consumption race, resurrection,
audit provenance and flooding, protocol compatibility and test seams in
production. No defect was found in the implementation as built. Three of
the review's own test designs were wrong and corrected before they counted:
a clock-rollback case whose sixteen requests still waited (so the waiting
bound, not the rate, refused -- the requests are now answered first); a
production rate case where the waiting bound and the rate coincided (each
request is now denied at the client before the seventeenth, and the case
asserts it ran inside one window); and an effect-wins ordering that assumed
a sandboxed launch's outcome is recorded inside its effect section (it ends
at the broker's start, so the case orders the intent and the use before the
fault, not the outcome).

Found by the validation and corrected:

- **A test that killed its mutant by chance (M6.3's client tests).** The
  mutation review's rerun of M6.3's campaign found M29 ("the end of input
  approves") surviving. The trusted client's scripted endpoint stopped
  listening after its last scripted answer, so a decision the client should
  never have sent could fail to connect and be reported as "nothing was
  sent" -- the test then passed with the mutant in place, and M6.3's own run
  had killed it only because the race went the other way. Root cause: the
  test double, not the client. The endpoint now accepts and records every
  connection until the test reads what it saw, so a request sent in error is
  always seen; M29 is killed deterministically (§24). No production code
  changed.
- **An in-process endpoint that could stop before its last record (M6.3's
  route-test harness).** A full `make test`, run beside a mutation campaign,
  failed M6.3's `m6_3_the_endpoint_lists_shows_and_decides_and_the_launch_is_spent`
  once: one `approver.request_refused` record where two were expected. A
  connection queues its refusal record on the worker and then answers; the
  test harness's `Endpoint::drop` (`server::testing`, test builds only) asked
  the worker to stop first, and a worker asked to stop returns after the job
  in hand -- so a worker preempted between its answer and its stop check
  left the refusal queued and unwritten. A pause inserted after the worker's
  answer, in a throwaway copy, reproduces it deterministically with the old
  harness and never with the fixed one (§25). The harness now settles the
  worker -- one job behind everything already sent -- before it stops it;
  the M6.3.1 revocation case reads its refusal the same way and shares the
  fix. No production code changed. The production server's stop
  (`Served::halt`) has the same order: a transport record still queued when
  the server is told to stop is not written. Transport records are
  rate-limited and summarised by design (ADR-0041), not a complete log, and
  no approval decision or revocation depends on one -- those are written in
  the registry's own transaction before the answer. Recorded here, not
  changed. *Since 2026-12-01:* reproduced at the baseline and closed by
  M6.3.2 ([M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md),
  ADR-0083, Proposed): the server's own stop -- `SIGTERM` to `serve`, and
  `Served::stop` -- now writes or counts every transport record already
  queued, and the test harness's hand-settling is replaced by it.
- **Downgrade fixtures that predate schema 16.** Three integration tests
  (`resource_workspace.rs`, `state_ownership.rs`) and the crash children's
  migration case make an older store by dropping the registry's tables; they
  left `run_fault`, whose trigger names `approval_request`, so the migration
  back to 16 failed. Each now drops `run_fault` first. `eval-check`'s
  `m4-security/path-traversal` suite runs the same binary and failed with it.
- **Lint** (`similar_names`, `assertions_on_constants`, line length) in the
  new tests and the task runner: renamed and split; no behaviour changed.

Outside this change: **RUSTSEC-2026-0620** (curve25519-dalek 4.1.3, a
scalar-multiplication bug in the AVX-512 backend), published during the
validation, makes `make security`'s `cargo deny` fail on both lockfiles --
on the baseline `481a970` as on this change, which leaves `Cargo.lock`
untouched. The crate is reached through `age` -> `x25519-dalek` (M4e's
secret crates); its 4.x AVX-512 backend needs a nightly toolchain and the
CPU's `avx512ifma`/`avx512vl`, and the workspace builds on stable 1.98.1, so
the affected code is not compiled in. It is not addressed here (the
dependency baseline is frozen for this change): it needs its own reviewed
change -- an upgrade path or a recorded `deny.toml` exception -- before the
hosted `dependencies` check can pass. *Since 2026-12-01:* no upgrade path
exists (the fix is 5.1.0, which no age release accepts), and the advisory is
a recorded exception, unreachable from DireWolf through x25519-dalek's
calls, that fails the gate once it no longer applies
([CONTRIBUTING.md](../CONTRIBUTING.md) "Advisory exceptions").

## 24. Mutations

Each campaign ran in an ordinary filesystem copy of the final work tree with
its own target directory, never the checkout. Before it, every mutant's
anchor was found in its file exactly once (M6.3.1 29, M6.3 37, F-18 13,
M6.2 54); every source file's SHA-256 was recorded before and compared
after.

- `make approval-hardening-mutations` (M6.3.1): **29 of 29 killed** -- 26
  in the authority (H01-H06: the rate not checked, its bound raised,
  counted per binding, an answered or an expired request freeing its place,
  the window a minute short; H07-H13: the third denial not ending its run,
  another binding's denials counted, the fault ending another run, not
  recorded, recorded without its denial, made or a denial entered without
  the ending section; H14-H16: the database letting a third denial leave
  its run active, counting an expiry, letting a fault be rewritten;
  H17-H26: another approver revoking, the revoker taken to be the grantor,
  either echo not compared, an ended or an expired approval revoked, a
  revocation without or outside the ending section, uses refunded, the
  endpoint recording a revocation as a decision), 1 in the protocol (H27: a
  revoked answer over its limit accepted) and 2 in the client (H28: any line
  revokes; H29: an ended approval offered). The record tests
  (`test_m6_3_1_approval_hardening.py`) are a stage of their own.
- Four mutants are named as equivalent and not run, each with its reason in
  `APPROVAL_HARDENING_EQUIVALENT`: E1 (the revocation's record naming the
  grantor as the revoker: only the grantor can revoke, so both are the same
  principal whenever one is recorded), E2 (the two indexes dropped: they
  bound the queries' cost, not their answers; the schema's exact-shape
  check refuses a store without them), E3 (the rate read on the host's
  clock: never above the registry's, so it can only count more) and E4
  (`request`'s `Declined` check: the third denial ends its run in the same
  transaction, so no path reaches it).
- `make approver-operations-mutations` (M6.3): **37 of 37 killed** -- M01, M02 and
  M10 re-anchored where M6.3.1 moved their code; M11 ("a binding denied
  three times asked again") follows its property from `request`'s
  `Declined` check, now a second line, to the decision that holds it: the
  third denial ending its run. M29 ("the end of input approves") survived the first rerun:
  the client's scripted test endpoint stopped listening after its script,
  so a decision sent in error was reported as unsent (§23). With the
  endpoint fixed it is killed by the test, not by timing.
- `make approver-identity-mutations` (F-18): **13 of 13 killed**, its table
  unchanged.
- `make approval-registry-mutations` (M6.2): **54 of 54 killed**, its table
  unchanged.

Two copies: one for M6.3.1, M6.3 and F-18 (it differs from the final tree
in `test_docs_truth.py`'s one-line `revoke` expectation alone, which none of
the three runs), one for M6.2 (identical to the final tree). Restoration:
after each round, all 436 source files byte-identical to the round's start;
only Python's own bytecode caches (`__pycache__`, the same set of files)
were rewritten by the record-test stages. No process was left running.

Before these, a first round on an earlier tree found M29 (above) and was
interrupted by a hang-up signal during F-18's second mutant (P2); that copy,
holding P2's change, was compared with its start (the difference was P2's
file, `server/approver.rs`, alone), its records kept and the copy deleted.
No mutated file reached the work tree or the checkout.

## 25. Validation

Local, on the final tree: WSL2 Linux (kernel 6.18.58.1), rustc 1.98.1, one
user. Hosted evidence has not run.

| command | exit | result |
|---|---|---|
| `make fmt-check` | 0 | |
| `make lint` | 0 | clippy and ruff clean |
| `make typecheck` | 0 | |
| `make schema-check` | 0 | |
| `make docs` | 0 | links and citations |
| `make arch` | 0 | TX072-TX074 among the rules |
| `make adr-history` | 0 | the accepted records' digests unchanged |
| `make security` | 2 | `cargo deny`: advisories fail on RUSTSEC-2026-0620 in both lockfiles; bans, licenses and sources pass. The baseline `481a970`, with byte-identical lockfiles and deny files, fails the same way (§23) |
| `make eval-check` | 0 | 856 s |
| `make test` | 0 | cargo 1868 passed, 0 failed, 132 ignored (the hosted-only and privileged tests, M6.3.1's two among them); pytest 2272 passed, 18 skipped |
| `make approval-hardening-evidence` | 0 | 57 cases in 22 tests, each once (component 54, end-to-end-fake-broker 3) |
| `make approval-registry-evidence` | 0 | 34 cases, each once |
| `make approver-operations-evidence` | 2 | the local half: protocol 10 tests, endpoint 9 tests, 22 registry cases (component 15, end-to-end-fake-broker 7); the identity half NOT EXERCISED -- it needs four genuine identities (hosted `authority boundary`) |
| `make approval-registry-crash-evidence` | 0 | 56 cases, each a real process killed at its window and recovered by another |
| `make approval-registry-separation` | 0 | 7 release artifacts, no test-only seam |
| the mutation campaigns | -- | §24 |

The endpoint-stop race (§23), reproduced in a throwaway copy with a 300 ms
pause after the worker's approver answer: the baseline harness failed the
M6.3 endpoint test three runs of three (one refusal record of two), the
fixed harness passed three of three with the M6.3.1 route tests beside it.
Not run here: `approver-operations-evidence`'s identity half and
`approver-production-evidence` (four identities, a second approver, real
OCI), both in this commit's CI.

## 26. Limitations

- A uid is the approver (ADR-0077): any process of a grantor's uid can
  revoke its grants, as it can decide.
- The rate is per run: cross-run pressure is bounded by admission, leases
  and the store's 1024 waiting requests.
- No suspension and resumption after an expiry: the runtime's lifecycle,
  not built; the authority never ends a run for one.
- Grantor-only revocation: no approver ends another's approval.
- The production fatigue case denies sixteen requests through the client
  inside one minute; a runner too slow for that fails the case, loudly.
- Hosted only: the identity and production halves cannot run on a one-user
  machine; local evidence never claims them.

## 27. Owner decisions

ADR-0081 (Proposed): **OD-1, OD-2, OD-5, OD-6, OD-7, OD-8 unchanged**;
**OD-3** (fatigue without run termination) and **OD-4** (no production
revocation) are answered by ADR-0082 and are not to be accepted as written.
ADR-0082 (Proposed), OD-1 to OD-9:

| | decision | recommended |
|---|---|---|
| OD-1 | 16 requests per run per rolling 60 s, every recorded request counted, constants | accept |
| OD-2 | the third committed denial of a binding ends the run `REAPED` with a `run_fault`, its environment destroyed; expiry never counts; no suspension | accept |
| OD-3 | every `DENY` and revocation enters the ending section before its transaction; fault and revocation require it | accept |
| OD-4 | revocation by the grantor alone, `NOT_REVOCABLE` on a repeat | accept; a cross-approver revocation is a later decision if wanted |
| OD-5 | protocol version 1, `approver.revoke` added, ADR-0067 §7 amended by one attenuating operation | accept |
| OD-6 | `revoke <code>` on a terminal, nothing else | accept |
| OD-7 | store schema 16 | accept |
| OD-8 | the audit as ADR-0082 §11 | accept |
| OD-9 | hosted evidence before acceptance | accept after the run |

## 28. M6.3's formal closeout

1. The owner commits and pushes this change.
2. CI on that revision: `approval-hardening-evidence`, the identity halves
   of `approver-operations-evidence` (both tests) and
   `approver-production-evidence` (both tests), every case reported.
3. The owner accepts ADR-0081 (with OD-3 and OD-4 as answered here) and
   ADR-0082, and their digests are recorded (`dwcheck adr --record`).
4. `make adr-history` passes on the accepted records.
5. The records -- this report, M6_3_IMPLEMENTATION, the plan, the roadmap
   -- are brought to the closed state together.

M6.4 has not started.

## Final status

```
M6.3 BASELINE HOSTED EVIDENCE: VERIFIED (CI #231 33/33, CodeQL Push #47 4/4, at 481a970)
M6.3.1 ARCHITECTURAL ADR: PROPOSED (ADR-0082)

PER-RUN REQUEST RATE LIMIT: PASS
CROSS-BINDING SPAM DEFENSE: PASS
DURABLE RATE ACCOUNTING: PASS
REQUEST DEDUPLICATION: PASS
PENDING REQUEST BOUNDS: PASS
RATE-LIMIT CONCURRENCY: PASS
RATE-LIMIT CLOCK ROLLBACK DEFENSE: PASS
RATE-LIMIT CRASH RECOVERY: PASS

EXPLICIT DENIAL ACCOUNTING: PASS
EXPIRY NOT COUNTED AS DENIAL: PASS
CANCELLATION NOT COUNTED AS DENIAL: PASS
REPLAY NOT COUNTED TWICE: PASS
REPETITION THRESHOLD: PASS
TERMINAL REPETITION FAULT: PASS
RUN AUTHORITY ENDING: PASS
REPETITION GATE ORDERING: PASS
REPETITION CRASH RECOVERY: PASS
ENVIRONMENT CLEANUP: PASS (fake broker and real-process crash; real OCI destruction hosted, pending)
UNRELATED RUN ISOLATION: PASS

APPROVAL FATIGUE DEFENSE: PASS (local; the production case is hosted, pending)

AUTHENTICATED REVOCATION OPERATION: PASS
REVOCATION AUTHORIZATION: PASS
TRUSTED REVOKER PROVENANCE: PASS
REVOCATION TARGET VERIFICATION: PASS
REVOCATION PROTOCOL COMPATIBILITY: PASS
TRUSTED CLI REVOCATION: PASS
EXPLICIT REVOCATION CONFIRMATION: PASS
ATOMIC REVOCATION: PASS
REVOCATION IDEMPOTENCY: PASS
CROSS-PRINCIPAL REVOCATION BOUNDARY: PASS (one uid locally; the four-identity case is hosted, pending)
REVOCATION VS CONSUMPTION: PASS
MULTI-USE REVOCATION: PASS
COMMITTED USE PRESERVATION: PASS
REVOCATION CRASH RECOVERY: PASS
REVOCATION AUDIT PROVENANCE: PASS
RUNTIME REVOCATION REFUSAL: PASS
UNAUTHORIZED REVOCATION REFUSAL: PASS
NO APPROVAL RESURRECTION: PASS

REVOCATION INTEGRATION: PASS (local; the OS-identity and OCI halves are hosted, pending)

REAL OS-IDENTITY EVIDENCE: NOT EXERCISED locally (one-user machine); built: 1 test, 9 cases, four identities -- first run is this commit's CI
REAL PRODUCTION FATIGUE EVIDENCE: NOT EXERCISED locally; built: 1 test, 11 cases with the revocation, real OCI, two approvers -- pending
REAL PRODUCTION REVOCATION EVIDENCE: NOT EXERCISED locally; built in the same test -- pending
REAL OCI REVOCATION EVIDENCE: NOT EXERCISED locally; built in the same test -- pending

EXISTING PRODUCTION A1 APPROVAL: PRESERVED (every local A1 suite passes; its hosted test reruns with this commit)
EXISTING REGISTRY EVIDENCE: PASS (34 cases)
EXISTING REAL-PROCESS CRASH EVIDENCE: PASS (the 38 earlier cases, within 56)
A2 FAIL-CLOSED ENFORCEMENT: PASS
ATOMIC USE AND INTENT PRESERVATION: PASS
AUDIT INTEGRITY AND PRIVACY: PASS
AUTHORITY GATE PRESERVATION: PASS
ARCHITECTURE BOUNDARIES: PASS
PRODUCTION TEST-SEAM SEPARATION: PASS (7 release artifacts, no seam)
MUTATION CAMPAIGN: PASS (M6.3.1 29/29, M6.3 37/37, F-18 13/13, M6.2 54/54; 4 named equivalents)
MUTATION RESTORATION: VERIFIED (436 source files byte-identical after each round)
TCB AND DEPENDENCY BOUNDARY: PASS (no manifest or lockfile changed)
EXISTING SECURITY GATES: FAIL -- make security: RUSTSEC-2026-0620 (curve25519-dalek 4.1.3), external, on the unchanged lockfiles; every other gate passes

ADR-0081: PROPOSED
M6.3.1 ADR: PROPOSED
PREVIOUS ACCEPTED DIGESTS: PRESERVED

M6.3.1 LOCAL IMPLEMENTATION: COMPLETE
M6.3.1 HOSTED EVIDENCE: PENDING
M6.3 FORMAL CLOSEOUT: PENDING
READY FOR M6.4: NO

RUNTIME SELF-APPROVAL ENABLED: NO
UNAUTHORIZED REVOCATION ENABLED: NO
PRODUCTION TEST BYPASS: NO
A2 PRESENCE FACTOR ENABLED: NO
REMOTE APPROVAL CHANNEL ENABLED: NO
STANDING GRANTS ENABLED: NO
POSITIVE BROAD-SCOPE CONSUMPTION ENABLED: NO
HOST-LOCAL EXECUTION ENABLED: NO

WORKING-TREE DELIVERY: COMPLETE (unstaged onto 481a970)
COMMIT CREATED: NO
PUSH PERFORMED: NO
BRANCH CREATED OR SWITCHED: NO
```

## 29. Follow-up, 2026-12-01: hosted-verified and accepted

The sections above, the final status among them, are M6.3.1 as it was
delivered on 2026-11-29; this one records what has happened since.

- **Committed** as `2a3543c`. Its CI run 46311279185 passed every job but
  `dependencies` (and the aggregate that requires it): RUSTSEC-2026-0620,
  §23, made a reviewed exception by `cc917f6`. This change's evidence was
  complete in that run, and passed again at `01c373b` (CI #237, run
  46668349455, attempt 2, 33 of 33; its evidence jobs those of attempt 1):
  - `authority boundary`: approval hardening, 57 cases in 22 tests, each once
    (component 54, end-to-end-fake-broker 3); the revocation identities, 9
    cases across four genuine identities; the approver identities, 11 cases;
    the registry, 34 cases; the real-process crash matrix, 56 cases, each a
    process killed at its window and recovered by another.
  - `sandbox workload`: the production hardening, 11 cases -- 3 through a
    real OCI environment, 8 in the released serve, broker and trusted client
    where nothing ran -- across three identities; M6.3's production approval,
    7 cases, real OCI.
- **ADR-0082 accepted, 2026-12-01**, OD-1 to OD-9 as written, on the owner's
  authorization; ADR-0081 with it, its OD-3 and OD-4 as this record answers
  them. Both digests are recorded.
- **§23's stop limitation** is closed by M6.3.2
  ([M6_3_2_SHUTDOWN_AUDIT_HARDENING.md](M6_3_2_SHUTDOWN_AUDIT_HARDENING.md)).
- **§28's closeout**: items 1 to 4 are done; item 5, the records brought to
  the closed state together, waits for M6.3.2's own CI run.

```
M6.3.1 HOSTED EVIDENCE: VERIFIED (CI run 46311279185 at 2a3543c; CI #237 at 01c373b)
APPROVAL FATIGUE DEFENSE: PASS
REVOCATION INTEGRATION: PASS
ADR-0081: ACCEPTED (OD-3, OD-4 answered by ADR-0082)
ADR-0082: ACCEPTED (OD-1 to OD-9)
M6.3 FORMAL CLOSEOUT: PENDING M6.3.2'S HOSTED VERIFICATION
```

## 30. Follow-up, 2026-12-02: M6.3.2 committed and hosted-verified

M6.3.2 was committed as `c04121c`. Its CI #238 (run 46887149984) ran this
change's evidence again in `authority boundary`:

- approval hardening, 57 cases in 22 tests (component 54,
  end-to-end-fake-broker 3);
- the revocation identities, 9 cases, four identities;
- the registry, 34 cases;
- the real-process crash matrix, 56 cases.

`sandbox workload` ran the production hardening, 11 cases (3 real OCI, 8 real
production where nothing ran), three identities. The run's macOS `make test`
never ran. ADR-0083 was accepted 2026-12-02. §28's item 5 is
[M6_3_FORMAL_CLOSEOUT.md](M6_3_FORMAL_CLOSEOUT.md), whose closure waits for a
hosted run with every job passed and an independent review of M6.3.2's
authority change.

## 31. Follow-up, 2026-12-05: M6.3 closed

CI #242 (run 47521301876) at `4a938a8` passed every job, 33 of 33, on Linux,
Windows and macOS. `4a938a8`'s production code is `c04121c`'s. It ran this
change's evidence again:

- `authority boundary`: approval hardening, 57 cases in 22 tests (component
  54, end-to-end-fake-broker 3); the revocation identities, 9 cases, four
  identities; the registry, 34 cases; the real-process crash matrix, 56
  cases.
- `sandbox workload`: the production hardening, 11 cases (3 real OCI, 8 real
  production where nothing ran), three identities.

§28's item 5 is done by the closeout's last follow-up. M6.3 is closed by the
sole maintainer's decision. The independent review of M6.3.2's authority
change is deferred and has not been performed. No review of this report's
change (`2a3543c`) by a person other than its author is recorded either.

```
M6.3.1 IMPLEMENTATION: COMPLETE
M6.3.1 HOSTED SECURITY EVIDENCE: VERIFIED (again in CI #242 at 4a938a8)
APPROVAL FATIGUE DEFENSE: PASS
REVOCATION INTEGRATION: PASS
INDEPENDENT HUMAN REVIEW: DEFERRED BY SOLE-MAINTAINER DECISION; NOT PERFORMED
M6.3 FORMAL CLOSEOUT: CLOSED BY OWNER DECISION; INDEPENDENT REVIEW DEFERRED
M6.4 IMPLEMENTATION STARTED: NO
```
