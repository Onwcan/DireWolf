# M6.7: adversarial verification of M6 -- implementation report

**State (2026-12-16): committed as `d7ed87a` and hosted-verified** -- CI #267
([run 49603195776](https://github.com/Onwcan/DireWolf/actions/runs/49603195776), attempt 1) 33 of 33, CodeQL Push #73 4 of 4, and
`make m6-gate-check` on CI #267's job logs `HOSTED EVIDENCE COMPLETE` (§8). M6
was closed within its accepted engineering scope on 2026-12-16
([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md)).

*As of 2026-12-13:* **built locally on `188ff75`, not committed; its hosted
run pending.** M6.7 is the last engineering phase of M6
([M6_IMPLEMENTATION_PLAN.md](M6_IMPLEMENTATION_PLAN.md), "M6.7 --
adversarial verification and closeout"; its entry
[M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md) §30). It adds no
capability and changes **no production source**: no schema, protocol,
binding, dependency, lockfile or deny-file change, no new record, no unsafe
code. It verifies M6's boundaries together, records the evidence in a
machine-checkable matrix, re-runs F-02's concurrency campaign, triages every
open code-scanning alert, and corrects the one defect its review found -- in
the test harness, not the product.

| record | what |
|---|---|
| [M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md) | the M6 acceptance matrix: twelve invariants, eight approval properties, every ROADMAP M6 item, each to its named evidence, level and hosted provenance |
| [M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md) | each of the 86 open alerts, on its own flow |
| [M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md) | M6's consolidated closeout package, prepared, its closure pending |

## 1. Baseline

`188ff758f99fbc92f1f1719a0da8de4acb249d64` on `main`, equal to `origin/main`,
the checkout clean: `docs(adr): accept ADR-0086 and close M6.6`. CI #263
([run 49126085724](https://github.com/Onwcan/DireWolf/actions/runs/49126085724)) at it: attempt 1, 33 of 33 jobs succeeded; CodeQL
Push #71 ([run 49126085708](https://github.com/Onwcan/DireWolf/actions/runs/49126085708)) 4 of 4. `1a05681..188ff75` changes 26
documentation, ADR-manifest and architecture-test files and no production
source. Store schema 19, private broker protocol 12, approver protocol 1,
approval binding v1, eight budget dimensions; 87 records, 71 accepted, 12
Proposed, 4 superseded, 75 digests.

The hosted entry evidence was read from the job logs, read-only, and every
case named in [M6_6_FORMAL_CLOSEOUT.md](M6_6_FORMAL_CLOSEOUT.md) §19 is in CI #263's logs at the same
counts: the approval registry's 34 cases and 56 real-process crash cases;
approver identities 11 and revocation identities 9, each across four
identities; hardening 57 in 22 tests; standing grants 36 in 37 tests, 24
DWKP refusals, 20 crash cases; the budget ledger 50 in 39 tests, 40 DWKP
refusals, 25 crash cases; 36 shutdown cases; 154 process cases, six
cross-UID cases (authority uid 1001, broker 999, runtime 65534) and 12
released production-floor refusals; seven release artifacts in each of the
three separation scans; the M5 gate READY, 14 bundles, 680 of 680; the
authority-security eval 5 of 5.

## 2. What M6.7 adds

### 2.1 Cross-boundary cases (`state/adversarial_route_tests.rs`)

Nine tests, on the real authority and store with the route tests' recording
broker, each holding two or more of M6's mechanisms in one authority
context. Each prints one `M6X-EVIDENCE` line after its assertions; `make
m6-adversarial-evidence` requires each once, at its level, with its
invariants and its observed outcome (the cases and what each observed are
listed in [M6_7_ADVERSARIAL_EVIDENCE.md](M6_7_ADVERSARIAL_EVIDENCE.md)). Six are `end-to-end-fake-broker`;
three are `isolated-positive`, because a child budget and a standing grant
exist in test builds only. None claims containment.

What they add to the phases' own suites: the joint record of one approved
launch (its use, its intent and its exact three charges, linked by
invocation); a grant's use against a budget refusal and against fan-out
across runs; a budget hierarchy that never becomes an approval; two runs
with the same binding bytes keeping their approvals and roots apart; a
preview that writes nothing before, after and across a drift; an ending (the
repetition fault, a revocation after a budget refusal) and a restart that
neither spend an open approval nor refund a charge.

Each scenario of M6.7's brief maps either to one of these or to an existing
named case (the matrix shows which); where the accepted contract has no
reachable positive route -- a production child run, an A2 approval, a file or
network approval, a host launch -- the case shows the refusal at its real
level and the scope exclusion is listed, never counted.

### 2.2 The approval crash evidence's joint charge

`make approval-registry-crash-evidence`'s recovery line gains `charges` (the
workloads the ledger charged, source `WORKLOAD`) and `launched` (the launches
the ledger's lines hold spent), each required equal to `intents` in every one
of its 56 real-process cases. A use, its intent and its charge now commit
together or not at all **at the real-process level**, across every crash
window of a spend -- the joint invariant neither crash campaign checked
alone.

### 2.3 Trusted display

`approve::render::tests::agent_prose_imitating_the_decision_stays_in_its_labelled_region`:
agent prose built to imitate a bound member, a section heading, the typed
words and an operator's approval -- padded so that a wrap falls just before
each imitation -- stays in the untrusted region, every line of it the
labelled value or the renderer's continuation, its quotes and line breaks
escaped, and approval is still offered only on the kernel's record. The
trusted client's suite is 28 tests.

### 2.4 The M6 acceptance gate

`make m6-gate-check` judges hosted job logs, offline and read-only, against
`M6_ACCEPTANCE` in `scripts/dw.py` -- 37 requirements (I1 to I12, P1 to P8,
17 ROADMAP items), each a list of named markers, summary lines and passed
tests -- for one revision. It refuses a log of another job or revision, an
unreadable, unnamed or duplicated marker, and never reports a requirement
VERIFIED with a reference missing, unexercised or mismatched; the M6.7 suite
is judged whole. It never runs in CI. Run on CI #263's logs it reports
**BLOCKED**, exactly on M6.7's own references (the nine cases, the crash
evidence's new fields, the trusted client's 28th test) and nothing else.

### 2.5 Architecture rules

The cross-boundary tests name the test-only seams they must hold together --
the approver set's attachment and the endpoint's operations, a grantor's
revocation, the repetition threshold, the presence fixture, a child budget's
reservation and settlement. Seven rules forbid those names everywhere but
their modules and the route tests that exercise them (TX068, TX069, TX070,
TX073, TX074, TX079, TX082); `state/adversarial_route_tests.rs` joins each
rule's exempt list with its reason, as every phase's route tests did. No
pattern changed and no production path is exempted. One test query was made
static so that TX006 holds unchanged. A structural test refuses a blocking
receive beside an F-02 `Meantime` (§3).

### 2.6 CI

`authority boundary` runs `make m6-adversarial-evidence` after the approval
registry's crash evidence. The job count stays 33; no requirement is
weakened, no `continue-on-error`, no macOS exception.

## 3. Findings and corrections

**One defect found, in the test harness.** F-02's interleaving tests hand
another handle's work to a hook at a crash point and then read that work's
answer with a blocking `recv()`. When a change stops the operation before its
point -- M6.6's host mutant H02 did -- the hook never runs, its closure keeps
the channel's sender alive, and the test waits for ever. That is why M6.6's
first host campaign was stopped and its stage skips
`f02_a_run_release_waits_for_a_decided_host_launch`.

**Correction (test-only).** `Meantime::answer` (`state/interleave.rs`) joins
the other handle's thread and reads its answer with `try_recv`: the work
sends before it ends, so after the join an answer is there exactly when the
operation reached its point, and its absence is a named failure ("the other
handle never acted at the point"). The seven interleavings that waited
(`concurrency_route_tests.rs` five, `net_http/tests.rs` one,
`process/tests.rs` one) use it; none of their assertions changed. A
structural test refuses a blocking receive beside a `Meantime`. The
mutation evidence below shows H02 is now a named kill of the F-02 host test.

**No production defect was found.** The review covered the areas listed in
[M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md) §7; the observations that are residuals, not
defects, are recorded there:

- **Fatigue across runs.** The request rate and the repetition fault are per
  run (ADR-0082): a runtime admitting many runs can ask for 16 approvals a
  minute in each, within the store-wide pending bound. Accepted design, a
  residual for the agent loop, where runs multiply.
- **Approvals follow an environment profile, not an instance.** A run's
  approval binds its environment's profile (runtime client, image, probe and
  measured level), so a replacement environment of the same profile in the
  same run, incarnation and policy revision may spend it. As ADR-0079
  intends; recorded so it is not mistaken for a gap.

## 4. Mutation evidence

Every newly executed mutant below compiled, reached its property, was judged
by a named failing test, and was restored byte-identically; a compile error, a
timeout, a run of no test or an infrastructure failure is never a kill. Both
records are archived with this package; their baselines passed first.

**F-02's concurrency campaign, re-run (mandatory):** `make
authority-concurrency-mutations` on M6.7's final tree (production source
`188ff75`'s), its own inventory of 20 mutants (G1 to G5, E1 to E8, C1 to C7),
its detectors the authority's whole unit suite -- F-02's host release test
included, **not skipped** -- and the store's contention tests: **20 of 20 killed**,
every one by a named failing test; baseline PASS; every file restored byte-identically. Not counted: M6.6's interrupted H02 attempt, and an earlier M6.7
run that a restart of the WSL machine stopped after 15 of the 20 (each of
those 15 killed, but an interrupted campaign is no evidence); its copy, left
holding a mutant, was discarded and the campaign run again from the start.

| mutant | outcome | stage | killed by (named failing tests) | restored |
|---|---|---|---|---|
| G1: an end of authority begins beside a decided effect | KILLED | authority-unit | `every_wait_is_bounded_and_a_refused_ending_lets_effects_in`, `f02_a_run_release_waits_for_a_decided_hop`, `f02_a_run_release_waits_for_a_decided_host_launch`, `an_ending_waits_for_every_effect_inside_and_holds_back_new_ones`, `f02_a_lease_release_waits_for_a_decided_workload_start`, `m6_2_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one`, `m6_2_a_run_or_lease_ended_beside_a_decided_spend_waits_for_it_and_nothing_is_spent_after`, `f02_a_revocation_waits_for_a_decided_write_and_nothing_it_ended_follows`, `f02_a_run_release_waits_for_a_decided_write`, `f02_a_takeover_after_expiry_waits_for_the_old_holders_decided_write`, `f02_a_revocation_waits_for_a_decided_start_and_withholds_what_it_produced`, `m6_4_a_revocation_waits_for_a_decided_use_and_wins_against_a_later_one`, `m6_3_1_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one`, `m6_3_1_a_third_denial_waits_for_a_decided_spend_and_its_use_stands` | yes |
| G2: an effect begins while an end of authority waits | KILLED | authority-unit | `an_ending_waits_for_every_effect_inside_and_holds_back_new_ones` | yes |
| G3: an effect begins beside an end of authority | KILLED | authority-unit | `every_wait_is_bounded_and_a_refused_ending_lets_effects_in`, `f02_a_lease_release_holds_its_section_through_its_transaction`, `f02_a_revocation_holds_its_section_through_its_first_phase`, `f02_a_run_release_holds_its_section_through_its_transaction`, `f02_a_takeover_holds_its_section_through_its_transaction`, `m6_3_1_a_third_denial_that_ends_first_leaves_nothing_to_spend`, `m6_3_1_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one` | yes |
| G4: an end of authority refused at the limit keeps holding effects back | KILLED | authority-unit | `every_wait_is_bounded_and_a_refused_ending_lets_effects_in` | yes |
| G5: an effect's end is not counted | KILLED | authority-unit | `a_section_ends_however_its_holder_leaves`, `every_wait_is_bounded_and_a_refused_ending_lets_effects_in`, `effects_share_the_gate_and_endings_share_it`, `only_an_ending_section_is_an_ending_witness`, `an_ending_waits_for_every_effect_inside_and_holds_back_new_ones`, `m6_3_concurrent_endpoint_decisions_record_one_and_a_lost_answer_is_read_back`, `f02_a_run_release_waits_for_a_decided_hop`, `f02_a_run_release_waits_for_a_decided_host_launch`, `m6_7_a_revocation_after_a_budget_refusal_is_final`, `m6_7_a_repetition_ending_spends_no_open_approval_and_refunds_nothing`, `m6_2_1_a_lease_taken_over_after_it_expired_leaves_the_approval_unspent`, `m6_2_1_a_matching_hash_alone_is_never_authority_and_the_schema_is_fixed`, `an_ended_runs_environment_is_reclaimed_and_live_environments_are_bounded`, `m6_2_a_decision_is_an_approvers_once_never_the_requesters_and_never_a2`, `m6_2_a_request_whose_run_has_ended_is_never_decided`, `m6_2_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one`, `m6_2_a_revoked_approval_is_never_spent`, `m6_2_a_run_or_lease_ended_beside_a_decided_spend_waits_for_it_and_nothing_is_spent_after`, `m6_3_a_decision_must_echo_its_requests_binding`, `m6_3_a_listing_leaves_out_an_ended_runs_requests`, `m6_3_a_request_is_decided_once_whatever_is_replayed`, `m6_3_an_expired_or_ended_request_decides_nothing`, `m6_3_concurrent_decisions_on_separate_handles_record_one`, `m6_3_three_denials_of_one_binding_are_not_asked_a_fourth_time`, `m6_5_the_database_refuses_what_no_guard_would_write`, `f02_a_lease_release_waits_for_a_decided_workload_start`, `f02_a_revocation_waits_for_a_decided_start_and_withholds_what_it_produced`, `f02_a_revocation_waits_for_a_decided_write_and_nothing_it_ended_follows`, `m6_3_1_the_endpoint_revokes_for_the_grantor_and_a_lost_answer_is_read_back`, `f02_a_run_release_waits_for_a_decided_write`, `m6_3_1_three_denials_at_the_endpoint_end_the_run_and_its_environment`, `f02_a_takeover_after_expiry_waits_for_the_old_holders_decided_write`, `m6_4_a_revocation_waits_for_a_decided_use_and_wins_against_a_later_one`, `m6_4_only_the_grantor_revokes_a_grant_once_and_its_uses_stand`, `m6_4_daily_and_total_limits_hold_across_days_and_a_clock_moved_back`, `m6_3_1_a_bindings_third_denial_ends_its_run_and_only_its_run`, `m6_3_1_a_fault_or_a_revocation_outside_an_ending_section_writes_nothing`, `m6_3_1_a_fenced_approval_can_be_revoked_and_a_revocation_survives_a_restart`, `m6_2_a_crash_while_revoking_leaves_the_approval_revoked_or_open`, `m6_3_1_a_partially_spent_approval_is_revoked_and_its_uses_stand`, `m6_3_1_a_restart_neither_forgets_nor_fabricates_a_fault`, `m6_3_1_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one`, `m6_3_1_a_third_denial_that_ends_first_leaves_nothing_to_spend`, `m6_3_1_a_third_denial_waits_for_a_decided_spend_and_its_use_stands`, `m6_3_1_an_ended_approval_is_never_revived_or_refunded`, `m6_3_1_contended_spends_and_revocations_never_spend_past_a_revocation`, `m6_3_1_only_committed_explicit_denials_of_one_binding_count`, `m6_3_1_only_the_grantor_and_only_the_exact_approval_is_revoked`, `m6_3_1_racing_endings_on_a_bindings_third_request_end_the_run_at_most_once`, `m6_3_1_the_database_refuses_a_third_denial_with_its_run_active_and_a_false_fault` | yes |
| E1: a lease taken over takes no ending section | KILLED | authority-unit | `f02_a_takeover_after_expiry_waits_for_the_old_holders_decided_write`, `f02_a_takeover_holds_its_section_through_its_transaction` | yes |
| E2: a lease released takes no ending section | KILLED | authority-unit | `f02_a_lease_release_holds_its_section_through_its_transaction`, `f02_a_lease_release_waits_for_a_decided_workload_start`, `m6_2_a_run_or_lease_ended_beside_a_decided_spend_waits_for_it_and_nothing_is_spent_after` | yes |
| E3: a run released takes no ending section | KILLED | authority-unit | `f02_a_run_release_waits_for_a_decided_hop`, `f02_a_run_release_waits_for_a_decided_host_launch`, `m6_2_a_run_or_lease_ended_beside_a_decided_spend_waits_for_it_and_nothing_is_spent_after`, `f02_a_run_release_holds_its_section_through_its_transaction`, `f02_a_run_release_waits_for_a_decided_write` | yes |
| E4: a revocation's first phase takes no ending section | KILLED | authority-unit | `f02_a_revocation_holds_its_section_through_its_first_phase`, `f02_a_revocation_waits_for_a_decided_write_and_nothing_it_ended_follows`, `f02_a_revocation_waits_for_a_decided_start_and_withholds_what_it_produced` | yes |
| E5: a lease taken over leaves its section before its transaction | KILLED | authority-unit | `f02_a_takeover_holds_its_section_through_its_transaction` | yes |
| E6: a lease released leaves its section before its transaction | KILLED | authority-unit | `f02_a_lease_release_holds_its_section_through_its_transaction` | yes |
| E7: a run released leaves its section before its transaction | KILLED | authority-unit | `f02_a_run_release_holds_its_section_through_its_transaction` | yes |
| E8: a revocation leaves its section before its first phase | KILLED | authority-unit | `f02_a_revocation_holds_its_section_through_its_first_phase` | yes |
| C1: a file operation is decided and handed over outside any section | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `f02_a_revocation_waits_for_a_decided_write_and_nothing_it_ended_follows`, `f02_a_run_release_waits_for_a_decided_write`, `f02_a_takeover_after_expiry_waits_for_the_old_holders_decided_write` | yes |
| C2: a file operation's section ends at its decision, before the broker | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `f02_a_revocation_waits_for_a_decided_write_and_nothing_it_ended_follows`, `f02_a_run_release_waits_for_a_decided_write`, `f02_a_takeover_after_expiry_waits_for_the_old_holders_decided_write` | yes |
| C7: a file operation takes its section only after its decision | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `f02_a_lease_release_holds_its_section_through_its_transaction`, `f02_a_revocation_holds_its_section_through_its_first_phase`, `f02_a_run_release_holds_its_section_through_its_transaction`, `f02_a_takeover_holds_its_section_through_its_transaction` | yes |
| C3: a host launch is decided and handed over outside any section | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `f02_a_run_release_waits_for_a_decided_host_launch` | yes |
| C4: a net.http hop is decided and sent outside any section | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `f02_a_run_release_waits_for_a_decided_hop` | yes |
| C5: a sandboxed launch's section ends at its route, before the start | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `m6_2_a_run_or_lease_ended_beside_a_decided_spend_waits_for_it_and_nothing_is_spent_after`, `f02_a_lease_release_waits_for_a_decided_workload_start`, `f02_a_revocation_waits_for_a_decided_start_and_withholds_what_it_produced` | yes |
| C6: an environment's preparation is held inside a launch's section | KILLED | authority-unit | `the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`, `a_preparation_past_its_deadline_is_unknown_refused_and_never_on_the_host`, `an_ended_runs_environment_is_reclaimed_and_live_environments_are_bounded`, `an_environment_that_cannot_be_prepared_refuses_and_its_attempts_are_bounded`, `m6_5_1_an_environment_the_budget_cannot_fund_is_never_prepared`, `a_crash_in_every_window_of_a_release_is_completed_at_restart_and_nothing_reruns`, `a_lease_end_the_broker_or_a_crash_interrupts_is_completed_and_nothing_reruns`, `a_lease_ends_pending_destruction_holds_brokered_changes_until_it_is_removed`, `a_lease_release_ends_its_runs_environments_durably_first_and_one_at_once`, `a_new_tenure_ends_the_old_tenures_environments_and_inherits_nothing`, `a_lease_that_only_expires_ends_nothing_until_its_session_is_acquired_again`, `a_release_destroys_its_runs_environment_durably_first_and_nothing_else`, `a_restart_destroys_every_reaped_runs_ready_environment_and_measures_none`, `a_run_reaped_while_its_environment_is_prepared_never_keeps_it`, `a_run_released_while_its_environment_is_prepared_never_keeps_it`, `a_credential_is_read_only_after_both_intents_and_handed_over_once_as_a_pipe`, `a_credential_that_cannot_be_read_or_carried_fails_the_launch_before_anything_runs`, `a_crash_in_every_window_leaves_the_use_unknown_and_never_hands_it_over_again`, `a_workspace_not_the_contracts_is_refused_before_the_broker_hears_of_it`, `no_name_changes_while_a_workload_may_run_in_the_workspace`, `a_reclamation_waits_while_a_workload_may_run_in_the_workspace`, `the_authority_prepares_the_environment_a_permitted_launch_needs_and_nothing_falls_back`, `a_release_whose_destruction_is_unconfirmed_stays_pending_until_it_is_completed` | yes |

In C1 to C7 one unrelated test also failed: `secret::backend::tests::the_kernel_keyring_round_trips_a_value_and_answers_missing_and_oversized_by_type`. Its 8 KiB seed no longer fitted the WSL user's kernel key quota (`/proc/key-users`: 16 542 of 20 000 bytes), filled by test keys that earlier mutants' aborted test processes left behind; it passed in the baseline and in every run before C1. No kill rests on it: each of C1 to C7 is killed by its own F-02 test, listed beside it.

**M6.7's own campaign:** `make m6-adversarial-mutations` on the final tree,
**5 of 5 killed** (a first run, before one test query was made static for TX006,
killed the same five by the same tests):

| mutant | outcome | stage | killed by (named failing tests) | restored |
|---|---|---|---|---|
| X01: another run's open approval is a candidate for this run's launch | KILLED | adversarial | `m6_7_another_runs_approval_and_root_are_never_this_runs` | yes |
| X02: a revoked approval is a candidate for a launch | KILLED | adversarial | `m6_7_a_revocation_after_a_budget_refusal_is_final` | yes |
| X03: a run's charge is taken from the first root, not its own | KILLED | adversarial | `m6_7_a_grant_across_runs_never_passes_its_total_and_each_run_pays_its_own_root`, `m6_7_another_runs_approval_and_root_are_never_this_runs` | yes |
| X04: a preview records the approval request a launch would | KILLED | adversarial | `m6_7_a_preview_asks_for_spends_and_charges_nothing` | yes |
| B1: A2 is available (M6.6's H02), judged by F-02's bounded host release test | KILLED | f02-host-release | `f02_a_run_release_waits_for_a_decided_host_launch` | yes |

B1 is M6.6's H02 again: under it F-02's host release test now fails by name
-- "the other handle never acted at the point (receiving on an empty
channel): the effect never reached it" -- where it used to wait for ever.

**Not re-run, and why.** M6.7 changes no production source, so no existing
mutant's code changed: every other campaign's recorded kills stand as
**historical** evidence of their own revisions -- M6.6's 92 (host 15,
affected 77), M6.5.1's 271, and the earlier phases' -- and none was re-run.
Those historical counts are records of different runs and revisions, never
summed here into a count of unique current mutants.

**Anchors:** 772 anchors across 30 tables, each in its
file exactly once (`tests/architecture/test_mutation_anchors.py`); M6.7 adds
5 in one new table. **Source identity:** every file either campaign
mutates is a production file M6.7 does not change; after both campaigns
each is byte-identical to `188ff75`'s (SHA-256):

- `crates/dwkd-authority/src/state/approvals.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `crates/dwkd-authority/src/state/budget.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `crates/dwkd-authority/src/state/gate.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `crates/dwkd-authority/src/state/mod.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `crates/dwkd-authority/src/state/net_http/mod.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `crates/dwkd-authority/src/state/workload.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `crates/dwkd-authority/src/state/workload_route.rs`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`

## 5. Validation

WSL2 (Ubuntu 26.04, 24 CPUs), an ext4 copy of `188ff75` with this change applied, `CARGO_TARGET_DIR` outside it; Docker Desktop for the real-OCI tasks. Each command's own exit code:

| command | exit | result |
|---|---|---|
| `make fmt-check` | 0 | cargo fmt and ruff format |
| `make lint` | 0 | clippy, the whole workspace, every target, `-D warnings`; ruff |
| `make typecheck` | 0 | mypy --strict, 138 files |
| `make schema-check` | 0 | 61 generated files, 5 Python modules |
| `make docs` | 0 | links and ADR citations |
| `make arch` | 0 | dwcheck all and closure; its first run failed on 17 matches in the new test file -- one dynamic query (TX006) and seven seam rules' exempt lists -- corrected as §2.5 says |
| `make security` | 0 | cargo-deny on both workspaces: advisories, bans, licenses, sources ok; pip-audit: no known vulnerabilities; action pins ok |
| `cargo test --workspace --no-fail-fast` | 0 | 81 result records: 2009 passed, 0 failed, 138 ignored |
| `pytest` (the Python half of `make test`) | 1 | 2469 passed, 20 skipped, 1 failed: `test_the_history_anchor_actually_covers_this_repositorys_adrs`, which needs `.git` (run against the checkout below) |
| `make eval-check` | 0 | gate ok: 23 passed, 0 failed, 0 pending; `authority-security/peer-credential-check` not exercised here (it needs a second OS identity; CI's gate requires and runs it) |
| `make approval-registry-evidence` | 0 | 34 cases, each once |
| `make approval-registry-crash-evidence` | 0 | 56 real-process cases, each with `charges` and `launched` equal to its intents |
| `make approver-operations-evidence` | 1 | approver protocol 12, endpoint 9, trusted client 28 tests; 22 registry cases; its four-identity half NOT EXERCISED locally (no passwordless sudo), so the task exits 1 by design |
| `make approver-production-evidence` | 1 | NOT EXERCISED locally: needs `DW_APPROVER_AS` (hosted `sandbox workload`) |
| `make approval-hardening-evidence` | 0 | 57 cases in 22 tests |
| `make authority-shutdown-evidence` | 0 | 36 cases (component 21, in-process 6, real-process 9) |
| `make standing-grant-evidence` | 0 | 36 cases in 37 tests; DWKP 24 contained |
| `make standing-grant-crash-evidence` | 0 | 20 real-process cases |
| `make budget-ledger-evidence` | 0 | 50 cases in 39 tests; DWKP 40 contained |
| `make budget-ledger-crash-evidence` | 0 | 25 real-process cases |
| `make m6-adversarial-evidence` | 0 | 9 cases in 9 tests (end-to-end-fake-broker 6, isolated-positive 3) |
| `make process-broker-evidence` | 1 | 154 cases; its three-identity half NOT EXERCISED locally, so the task exits 1 by design |
| `make sandbox-egress-evidence` | 0 | 138 real-OCI cases (the five `ledger-*` among them) and 19 in-process |
| `make sandbox-workload-evidence` | 0 | 152 cases (dwkp-end-to-end 38, real-OCI 114); no evidence container left |
| `make filesystem-canonicalization-evidence` | 0 | complete; its casefold, cross-device-link and bind-mount cases NOT EXERCISED as in CI |
| `cargo build --workspace --release` | 0 | `direwolf --version` runs |
| `make approval-registry-separation` | 0 | 7 artifacts, none of 13 traces |
| `make standing-grant-separation` | 0 | 7 artifacts, none of 12 traces |
| `make budget-ledger-separation` | 0 | 7 artifacts, none of 8 traces |
| `make authority-concurrency-mutations` | 0 (20 of 20 killed) | F-02's campaign on the final tree; see §4 |
| `make m6-adversarial-mutations` | 0 (5 of 5 killed) | see §4 |

`make adr-history` and the pytest test that reads `.git` (`test_the_history_anchor_actually_covers_this_repositorys_adrs`) need the repository's history; they were run read-only against the authoritative checkout after delivery (the delivery record). Windows and macOS `make test` are not exercised locally (Windows Application Control blocks native builds here; no macOS host); hosted CI runs both.

## 6. Changed files

22 files: 6 new, 16 modified. **No production source**: every Rust change is in
a test file, a test module (`#[cfg(test)]`) or the test-only `interleave.rs`
(`#[cfg(all(test, target_os = "linux"))] mod interleave;`).

| file | change |
|---|---|
| `crates/dwkd-authority/src/state/adversarial_route_tests.rs` | **new**: the nine cross-boundary cases |
| `crates/dwkd-authority/src/state/workload_route_tests.rs` | the module's declaration |
| `crates/dwkd-authority/src/state/approval_route_tests.rs` | the crash recovery's `charges` and `launched` |
| `crates/dwkd-authority/src/state/interleave.rs` | `Meantime::answer`: the bounded, causal read |
| `crates/dwkd-authority/src/state/concurrency_route_tests.rs` | five interleavings use it |
| `crates/dwkd-authority/src/state/net_http/tests.rs` | one interleaving uses it |
| `crates/dwkd-authority/src/state/process/tests.rs` | F-02's host release test uses it |
| `crates/direwolf-cli/src/approve/render.rs` | one test, in its `tests` module |
| `scripts/dw.py` | `m6-adversarial-evidence`, `m6-adversarial-mutations`, `m6-gate-check` and the acceptance matrix; the crash evidence's joint fields; the trusted client's count; a comment |
| `Makefile` | three targets |
| `.github/workflows/ci.yml` | `make m6-adversarial-evidence` in `authority boundary` |
| `architecture.toml` | the M6.7 route tests join the exempt lists of TX068, TX069, TX070, TX073, TX074, TX079 and TX082, each with its reason, as every phase's route tests did; no pattern changed, no production path exempted |
| `tests/architecture/test_m6_7_adversarial.py` | **new**: the judge's, the gate's and the records' controls |
| `tests/architecture/test_m6_6_host_execution.py` | its status test follows M6.7's status; its anchor count is M6.6's |
| `docs/M6_7_IMPLEMENTATION.md` | **new**: this report |
| `docs/M6_7_ADVERSARIAL_EVIDENCE.md` | **new**: the acceptance matrix |
| `docs/M6_7_CODEQL_TRIAGE.md` | **new**: the alert triage |
| `docs/M6_FORMAL_CLOSEOUT.md` | **new**: M6's closeout package, prepared |
| `docs/M6_IMPLEMENTATION_PLAN.md` | M6.7's state, its evidence row, its risks, §10 |
| `docs/ROADMAP.md` | M6.7's paragraph |
| `docs/APPROVALS.md` | §10's as-built note |
| `README.md` | I6's row |

Unchanged: every production source file, `Cargo.lock`, `fuzz/Cargo.lock`,
`uv.lock`, both deny files, every architecture rule's pattern, every ADR and
`docs/adr/accepted.sha256` (75 entries), `CONTRIBUTING.md`, `SECURITY.md`,
the store schema (19), the private broker protocol (12), the approver protocol
(1) and the approval binding (v1).


## 7. Review provenance

The implementer's review, AI-assisted. **No independent human review of
M6.7 has been performed.** M6.7 changes no production source; its test,
harness, CI and documentation changes are reviewable as one package
([M6_FORMAL_CLOSEOUT.md](M6_FORMAL_CLOSEOUT.md) §17).

## 8. Hosted result (2026-12-16)

- **Commit.** `d7ed87a4e21cb35a5b8926de0fdf396fb6ed0978`, its 22 files
  byte-identical to the tree §5 validated.
- **CI #267** (run 49603195776, attempt 1, push to `main`): 33 of 33 jobs,
  Linux, Windows and macOS `make test` among them. **CodeQL Push #73** (run
  49603192959): 4 of 4.
- **The gate.** `make m6-gate-check` on the run's seven job logs, downloaded
  unmodified through the API with
  `DW_M6_GATE_REVISION=d7ed87a4e21cb35a5b8926de0fdf396fb6ed0978`: exit 0,
  `HOSTED EVIDENCE COMPLETE` -- 37 of 37 requirements VERIFIED, 213
  references, none missing; the nine M6.7 cases in `authority boundary`, each
  once at its level (end-to-end fake broker 6, isolated positive 3), with
  invariants 2, 3, 4, 5, 8, 9 and 10; the crash evidence's 56 cases with
  `charges` and `launched`; `trusted client: 28 tests`. The same logs under
  another revision: refused, exit 2. The logs, their digests and the gate's
  report are kept outside the repository.
- **Code scanning.** M6.7's analysis opened three alerts, #94 to #96
  (`rust/cleartext-logging`, `crates/direwolf-cli/src/approve/render.rs`
  565, 568, 572): the assertion messages of the prose-imitation test of
  §2 print the synthetic rendered record. Triaged as synthetic test data
  ([M6_7_CODEQL_TRIAGE.md](M6_7_CODEQL_TRIAGE.md), its follow-up); none dismissed.
- **After it.** `c5944c5` and `6582a11` (Dependabot #43, #45) change Python
  tooling only -- `ruff`, the `uv_build` floor, the CI `uv` pin -- and no
  evidence this record rests on.
- **Review.** Unchanged from §7: no independent human review of M6.7 has
  been performed, and M6's closure does not waive it.
