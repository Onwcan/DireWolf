//! M6.2 (ADR-0080, Proposed): the approval registry through the real
//! authority and store -- runs admitted over the in-process dispatcher, the
//! sandboxed `process.exec` route, the real policy engine, the real binding,
//! the real transactions and audit -- with the route tests' fake broker,
//! which runs nothing.
//!
//! Decisions are made through the registry's own state machine
//! (`Authority::decide_approval`), the seam M6.3's approver operations will
//! call; the approver set is attached by `Authority::attach_approvers`, which
//! exists in test builds only. Nothing here is an approval operation a
//! runtime, a DWKP peer or the approver endpoint can reach.
//!
//! Each `APPROVAL-EVIDENCE` line is printed only after the assertions before
//! it held; `make approval-registry-evidence` requires every case.

use std::sync::Barrier;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use super::*;
use crate::state::ApproverPrincipal;
use crate::state::DEFAULT_LEASE_TTL_MS;
use crate::state::approvals::{ApproverDecision, Assurance, DecisionRefused};
use crate::state::interleave::{Hold, Meantime, until};
use dwk_proto::approverp;

/// An operator's approver: never a runtime's uid (ADR-0067).
const APPROVER: u32 = 2001;

/// The runtime's uid in every fixture.
const RUNTIME: u32 = 1000;

/// One line of the registry's evidence, after its assertions.
fn approval_evidence(case: &str, outcome: &str) {
    println!(
        "APPROVAL-EVIDENCE {{\"suite\":\"authority-approval-registry\",\"case\":\"{case}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

/// A sandboxed launch of the fixture needs an approval: exact action, this
/// TTL and use limit. **Not** a shipped pack.
fn approval_policy(max_uses: u32, ttl: &str) -> PolicySet {
    scoped_policy("exact_action", max_uses, ttl)
}

/// [`approval_policy`] under another scope.
fn scoped_policy(scope: &str, max_uses: u32, ttl: &str) -> PolicySet {
    PolicySet {
        profile: "m62".to_owned(),
        sources: vec![PolicySource {
            name: "m62.toml".to_owned(),
            text: format!(
                r#"schema_version = 1

[meta]
name = "m62"

[[rule]]
id = "approve-fixture"
effect = "REQUIRE_APPROVAL"
reason = "SENSITIVE_PATH"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["fixture"]
approval.scope = "{scope}"
approval.ttl = "{ttl}"
approval.max_uses = {max_uses}

[[rule]]
id = "allow-sandbox-exec"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"
"#
            ),
        }],
    }
}

fn approval_fixture_with(
    max_uses: u32,
    ttl: &str,
    hook: Option<CrashHook>,
    approvers: &[u32],
) -> Fixture {
    let mut fx = Fixture::with(approval_policy(max_uses, ttl), hook);
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(approvers));
    fx
}

fn approval_fixture(max_uses: u32) -> Fixture {
    approval_fixture_with(max_uses, "10m", None, &[APPROVER])
}

/// A run with a `READY` environment.
fn ready_run(fx: &mut Fixture, key: &str) -> RunId {
    let run = fx.run(key, &[GRANT]);
    fx.ready(&run);
    run
}

/// A `READY` run whose taint is already at its plateau: one allowed launch's
/// output has reached it (`LOCAL_UNVERIFIED`, ADR-0062). The run's taint is
/// a bound member (ADR-0079), so an approval asked for before a launch's
/// output raised it binds a world that no longer is; asked for after, the
/// same launch binds the same bytes every time.
fn warm_run(fx: &mut Fixture, key: &str) -> RunId {
    let run = ready_run(fx, key);
    let warm = format!("warm-up-{key}");
    assert!(ran_or_denied(&fx.ran(&run, &warm, &call(HYGIENIC, &[]))));
    let rank = fx.count(&format!(
        "SELECT taint FROM run_policy_input WHERE run_id = '{}'",
        run.as_str()
    ));
    assert!(rank > 0, "the warm-up's output tainted the run: {rank}");
    run
}

fn launch() -> String {
    call(FIXTURE, &["--approved"])
}

fn grant(approver: u32) -> ApproverDecision {
    ApproverDecision::Grant {
        approver: AuthenticatedSubject::unix_uid(approver),
        assurance: Assurance::A1,
    }
}

impl Fixture {
    /// Move the clock on by `ms`, the lease kept alive by heartbeats: a
    /// lease lives one TTL without one, and an expired lease fences every
    /// launch before the registry is asked.
    fn tick(&mut self, mut ms: u64) {
        while ms > 0 {
            let (caller, session, epoch) = (self.caller.unwrap(), self.session.clone(), self.epoch);
            let beat = self
                .authority()
                .heartbeat(&caller, &session, epoch)
                .unwrap();
            assert!(matches!(beat, Reply::Done(())), "{beat:?}");
            let step = ms.min(DEFAULT_LEASE_TTL_MS >> 1);
            self.clock.advance(step);
            ms -= step;
        }
    }

    fn strings(&self, sql: &str) -> Vec<String> {
        let db = self.db();
        let mut statement = db.prepare(sql).unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<String>>>()
            .unwrap()
    }

    /// The pending requests, oldest first.
    fn pending(&self) -> Vec<String> {
        self.strings(
            "SELECT request_id FROM approval_request WHERE state = 'PENDING' \
             ORDER BY requested_ms, request_id",
        )
    }

    /// The approval's `(uses, state)`.
    fn approval(&self, approval: &str) -> (i64, String) {
        self.db()
            .query_row(
                "SELECT uses, state FROM approval WHERE approval_id = ?1",
                [approval],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    /// The audit log's approval events, in order.
    fn approval_events(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter(|e| e.starts_with("approval."))
            .collect()
    }

    /// Deny a launch that needs an approval, then grant its one request.
    fn requested_and_granted(&mut self, run: &RunId, key: &str) -> String {
        let body = self.answered(run, key, &launch());
        let (_, reason, rule) = denied(&body);
        assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
        assert_eq!(rule, "approve-fixture");
        let pending = self.pending();
        assert_eq!(pending.len(), 1, "one request");
        self.authority()
            .decide_approval(&pending[0], grant(APPROVER))
            .unwrap()
            .unwrap()
            .unwrap()
    }
}

/// A launch's answer: `true` if it ran, `false` if denied.
fn ran_or_denied(body: &DwkpBody) -> bool {
    match body {
        DwkpBody::ToolResultV5(_) => true,
        DwkpBody::ToolDeniedV5(_) => false,
        other => panic!("neither ran nor denied: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The lifecycle.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_a_launch_needing_approval_is_requested_once_denied_and_nothing_runs() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    for key in ["k1", "k2", "k3"] {
        let (_, reason, _) = denied(&fx.answered(&run, key, &launch()));
        assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    }
    assert_eq!(fx.pending().len(), 1, "one pending request per binding");
    assert_eq!(fx.approval_events(), ["approval.requested"], "audited once");
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 0, "nothing ran");
    assert_eq!(
        fx.count("SELECT count(*) FROM approval"),
        0,
        "nothing granted"
    );
    assert!(fx.fake.asked_for("workload.start").is_empty());
    // Another call is another binding, and another request.
    denied(&fx.answered(&run, "k4", &call(FIXTURE, &["--other"])));
    assert_eq!(fx.pending().len(), 2);
    approval_evidence("request-recorded-once-nothing-runs", "1-request+denied");
}

#[test]
fn m6_2_a_granted_approval_is_spent_once_with_its_intent_and_never_again() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k1");
    assert_eq!(fx.approval(&approval), (0, "OPEN".to_owned()));
    let body = fx.ran(&run, "k2", &launch());
    let (plan, _) = result(&body);
    assert_eq!(plan.effect, DecisionEffect::Allow, "approved, so allowed");
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1);
    assert_eq!(fx.approval(&approval), (1, "EXHAUSTED".to_owned()));
    // The use names the launch's own intent.
    let linked = fx.strings(
        "SELECT u.invocation_id FROM approval_use u JOIN workload w \
         ON w.invocation_id = u.invocation_id AND w.run_id = u.run_id",
    );
    assert_eq!(linked.len(), 1, "the use names its intent");
    // Spent: the same launch again is denied and asks again.
    assert!(!ran_or_denied(&fx.answered(&run, "k3", &launch())));
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1, "never twice");
    assert_eq!(fx.pending().len(), 1, "a new request");
    assert_eq!(
        fx.approval_events(),
        [
            "approval.requested",
            "approval.granted",
            "approval.used",
            "approval.requested"
        ]
    );
    approval_evidence("granted-spent-once-with-its-intent", "1-use+exhausted");
}

#[test]
fn m6_2_a_k_use_approval_is_spent_k_times_and_no_more() {
    let mut fx = approval_fixture(3);
    let run = warm_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    let ran: Vec<bool> = (1..=5)
        .map(|n| ran_or_denied(&fx.ran(&run, &format!("k{n}"), &launch())))
        .collect();
    assert_eq!(ran, [true, true, true, false, false]);
    assert_eq!(fx.approval(&approval), (3, "EXHAUSTED".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 3);
    // The warm-up, and three uses.
    assert_eq!(fx.fake.asked_for("workload.start").len(), 4);
    approval_evidence("k-uses-and-no-more", "3-of-5");
}

#[test]
fn m6_2_a_run_whose_taint_rose_spends_nothing_granted_below_it() {
    // Granted while the run was clean; the first use's output taints it.
    let mut fx = approval_fixture(3);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    let bound = fx.one("SELECT binding_sha256 FROM approval_request");
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    // The same call is another binding now: denied, a new request, nothing
    // spent -- the approval stays open for the world it was granted in.
    assert!(!ran_or_denied(&fx.answered(&run, "k2", &launch())));
    assert_eq!(fx.approval(&approval), (1, "OPEN".to_owned()));
    let pending = fx.strings("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
    assert_eq!(pending.len(), 1);
    assert_ne!(pending[0], bound, "the run's taint is bound");
    approval_evidence("taint-rise-is-another-binding", "denied+new-request");
}

// ---------------------------------------------------------------------------
// Concurrency: separate handles, real transactions.
// ---------------------------------------------------------------------------

/// `contenders` handles launch the approved action at once; each answer.
///
/// Each handle waits up to two minutes for the store's write lock, not the
/// five seconds a production handle waits before answering `Busy`
/// (fail-closed, spending nothing): the property here is which of the
/// contenders, all of them decided, spends -- and the production server's
/// one worker never contends with itself.
fn contend(fx: &mut Fixture, run: &RunId, contenders: usize, round: usize) -> Vec<DwkpBody> {
    let caller = fx.caller.unwrap();
    let barrier = Arc::new(Barrier::new(contenders));
    let threads: Vec<_> = (0..contenders)
        .map(|n| {
            let message = fx.message(
                run,
                5,
                "direwolf.tool.invoke",
                Some(&format!("c{round}-{n}")),
                &format!(r#"{{"process_exec":{}}}"#, launch()),
            );
            let mut handle = fx.authority().handle().unwrap();
            handle
                .conn
                .busy_timeout(std::time::Duration::from_secs(120))
                .unwrap();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                match handle.dispatch_parkable(&caller, &message).unwrap() {
                    Dispatched::Answer(body) => body,
                    Dispatched::Parked(mut parked) => (0..1000)
                        .find_map(|_| handle.resume(&mut parked).unwrap())
                        .expect("a parked launch ends"),
                }
            })
        })
        .collect();
    threads.into_iter().map(|t| t.join().unwrap()).collect()
}

#[test]
fn m6_2_of_a_hundred_concurrent_contenders_exactly_one_spends_a_single_use() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    let answers = contend(&mut fx, &run, 100, 0);
    let ran = answers
        .iter()
        .filter(|b| matches!(b, DwkpBody::ToolResultV5(_)))
        .count();
    let denied = answers
        .iter()
        .filter(|b| matches!(b, DwkpBody::ToolDeniedV5(_)))
        .count();
    assert_eq!(ran, 1, "one winner");
    assert_eq!(
        ran + denied
            + answers
                .iter()
                .filter(|b| matches!(b, DwkpBody::ToolRefusedV5(_)))
                .count(),
        100
    );
    assert_eq!(fx.approval(&approval), (1, "EXHAUSTED".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 1, "one use");
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 1, "one intent");
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1, "one start");
    assert_eq!(
        fx.approval_events()
            .iter()
            .filter(|e| *e == "approval.used")
            .count(),
        1,
        "one successful use audited"
    );
    approval_evidence("single-use-100-contenders", "1-winner");
}

#[test]
fn m6_2_concurrent_contenders_never_spend_more_than_k_uses() {
    let mut fx = approval_fixture(5);
    let run = warm_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    let mut ran = 0;
    for round in 0..40 {
        let answers = contend(&mut fx, &run, 8, round);
        ran += answers
            .iter()
            .filter(|b| matches!(b, DwkpBody::ToolResultV5(_)))
            .count();
        let (uses, _) = fx.approval(&approval);
        assert!(uses <= 5, "never past its limit: {uses}");
        if uses == 5 {
            break;
        }
    }
    assert_eq!(ran, 5);
    assert_eq!(fx.approval(&approval), (5, "EXHAUSTED".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 5);
    // The warm-up, and five uses.
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 6);
    approval_evidence("multi-use-contended", "5-of-5");
}

// ---------------------------------------------------------------------------
// Life: the exact boundary, and the clock moving back.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_an_approval_is_spent_before_its_instant_never_at_it_and_never_again() {
    let mut fx = approval_fixture_with(5, "1m", None, &[APPROVER]);
    let run = warm_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    fx.tick(59_999);
    assert!(
        ran_or_denied(&fx.ran(&run, "k1", &launch())),
        "a millisecond before"
    );
    fx.tick(1);
    assert!(
        !ran_or_denied(&fx.answered(&run, "k2", &launch())),
        "at the instant"
    );
    assert_eq!(fx.approval(&approval).1, "EXPIRED");
    // The clock moved back: still expired, durably.
    fx.clock.set(START_MS);
    assert!(!ran_or_denied(&fx.answered(&run, "k3", &launch())));
    assert_eq!(fx.approval(&approval), (1, "EXPIRED".to_owned()));
    let events = fx.approval_events();
    assert!(events.contains(&"approval.expired".to_owned()));
    assert!(
        !events.contains(&"approval.denied".to_owned()),
        "expiry is not a denial"
    );
    approval_evidence("expiry-exact-and-durable", "expired-at-the-instant");
}

#[test]
fn m6_2_a_clock_moved_back_never_revives_a_passed_instant() {
    let mut fx = approval_fixture_with(5, "1m", None, &[APPROVER]);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    // Another registry transaction, past the approval's life, raises the
    // registry's clock -- the approval itself not yet looked at.
    fx.tick(120_000);
    denied(&fx.answered(&run, "k1", &call(FIXTURE, &["--another"])));
    // The host clock goes back inside the life: the registry's does not.
    fx.clock.set(START_MS + 1_000);
    assert!(!ran_or_denied(&fx.answered(&run, "k2", &launch())));
    assert_eq!(fx.approval(&approval).1, "EXPIRED");
    approval_evidence("clock-rollback-refused", "high-water");
}

// ---------------------------------------------------------------------------
// Decisions: who may decide, and once.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_a_decision_is_an_approvers_once_never_the_requesters_and_never_a2() {
    let mut fx = approval_fixture_with(1, "10m", None, &[APPROVER, RUNTIME]);
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k1", &launch()));
    let request = fx.pending()[0].clone();
    let decide = |fx: &mut Fixture, decision: ApproverDecision| {
        fx.authority().decide_approval(&request, decision).unwrap()
    };
    assert_eq!(
        decide(&mut fx, grant(RUNTIME)),
        Err(DecisionRefused::SelfApproval)
    );
    assert_eq!(
        decide(&mut fx, grant(3000)),
        Err(DecisionRefused::UnknownApprover)
    );
    assert_eq!(
        decide(
            &mut fx,
            ApproverDecision::Grant {
                approver: AuthenticatedSubject::unix_uid(APPROVER),
                assurance: Assurance::A2,
            }
        ),
        Err(DecisionRefused::AssuranceUnavailable),
        "no presence factor exists: A2 is never recorded"
    );
    assert_eq!(fx.count("SELECT count(*) FROM approval"), 0);
    let denial = ApproverDecision::Deny {
        approver: AuthenticatedSubject::unix_uid(APPROVER),
    };
    assert_eq!(decide(&mut fx, denial), Ok(None));
    assert_eq!(
        decide(&mut fx, grant(APPROVER)),
        Err(DecisionRefused::NotPending),
        "once"
    );
    assert!(
        !ran_or_denied(&fx.answered(&run, "k2", &launch())),
        "a denial spends nothing"
    );
    assert_eq!(
        fx.authority()
            .decide_approval(&"0".repeat(64), grant(APPROVER))
            .unwrap(),
        Err(DecisionRefused::UnknownRequest)
    );
    assert!(fx.approval_events().contains(&"approval.denied".to_owned()));
    approval_evidence("decision-refusals", "self+unknown+a2+once");
}

#[test]
fn m6_2_without_an_attached_approver_set_nothing_is_decided_or_spent() {
    // The shipped build attaches no set: no approval can be decided.
    let mut fx = Fixture::new(approval_policy(1, "10m"));
    fx.attach(IMAGE);
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k1", &launch()));
    let request = fx.pending()[0].clone();
    assert_eq!(
        fx.authority()
            .decide_approval(&request, grant(APPROVER))
            .unwrap(),
        Err(DecisionRefused::UnknownApprover)
    );
    approval_evidence("no-approver-set-no-decision", "unknown-approver");
}

// ---------------------------------------------------------------------------
// Drift, revocation, restart.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_a_call_asked_again_under_another_binding_is_drift_and_spends_nothing() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k1");
    // The same key, another argument: another binding.
    assert!(!ran_or_denied(&fx.answered(
        &run,
        "k1",
        &call(FIXTURE, &["--changed"])
    )));
    assert!(
        fx.approval_events()
            .contains(&"approval.drift_detected".to_owned())
    );
    assert_eq!(
        fx.approval(&approval),
        (0, "OPEN".to_owned()),
        "nothing spent"
    );
    // The approved binding itself still runs.
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    approval_evidence("drift-detected", "denied+untouched");
}

#[test]
fn m6_2_a_revoked_approval_is_never_spent() {
    let mut fx = approval_fixture(3);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    assert!(fx.authority().revoke_approval(&approval).unwrap());
    assert!(!fx.authority().revoke_approval(&approval).unwrap(), "once");
    assert!(!ran_or_denied(&fx.answered(&run, "k1", &launch())));
    assert_eq!(fx.approval(&approval), (0, "REVOKED".to_owned()));
    assert!(
        fx.approval_events()
            .contains(&"approval.revoked".to_owned())
    );
    approval_evidence("revoked-never-spent", "denied");
}

#[test]
fn m6_2_a_restart_leaves_no_approval_spendable() {
    let mut fx = approval_fixture(3);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    // A new incarnation and a new tenure: the run was reaped with the old
    // one, and fenced before the registry is asked.
    assert_eq!(refused(&fx.answered(&run, "k1", &launch())), R::UnknownRun);
    // A run of the new tenure binds another run: the old approval is not its.
    let again = ready_run(&mut fx, "r2");
    assert!(!ran_or_denied(&fx.answered(&again, "k2", &launch())));
    assert_eq!(
        fx.approval(&approval),
        (0, "OPEN".to_owned()),
        "nothing spent"
    );
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0);
    approval_evidence("restart-refused", "nothing-spent");
}

// ---------------------------------------------------------------------------
// Crashes inside and after the intent transaction.
// ---------------------------------------------------------------------------

/// A hook that, once armed, stops at `point` -- the first one at or after
/// `marker`, or, with no marker, the first one at all. Every generic point --
/// a commit, the audit outbox's steps -- is crossed by every transaction;
/// counting from a registry point makes each window that transaction's.
fn stop_after(marker: Option<CrashPoint>, point: CrashPoint) -> (CrashHook, Arc<AtomicBool>) {
    hook_after(marker, point, |_| HookAction::Stop)
}

/// [`stop_after`], doing `act` at the point instead of stopping: a real crash
/// child stands still there until the supervisor ends it (M6.2.1).
fn hook_after(
    marker: Option<CrashPoint>,
    point: CrashPoint,
    act: impl Fn(CrashPoint) -> HookAction + Send + Sync + 'static,
) -> (CrashHook, Arc<AtomicBool>) {
    let armed = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicBool::new(marker.is_none()));
    let (on, past) = (Arc::clone(&armed), Arc::clone(&seen));
    let hook: CrashHook = Arc::new(move |at| {
        if !on.load(Ordering::SeqCst) {
            return HookAction::Continue;
        }
        if Some(at) == marker {
            past.store(true, Ordering::SeqCst);
        }
        if past.load(Ordering::SeqCst) && at == point {
            act(at)
        } else {
            HookAction::Continue
        }
    });
    (hook, armed)
}

/// [`stop_after`] the use's own crash point: each window the intent's.
fn after_the_use(point: CrashPoint) -> (CrashHook, Arc<AtomicBool>) {
    stop_after(Some(CrashPoint::ApprovalBeforeUse), point)
}

/// Each window of an approved launch, and what a restart finds: `None` --
/// neither the use nor its intent; or both, the workload in that state.
const CRASH_WINDOWS: [(CrashPoint, Option<&str>); 11] = [
    (CrashPoint::ApprovalBeforeUse, None),
    (CrashPoint::BeforeCommit, None),
    (CrashPoint::AfterCommitBeforeAudit, Some("UNKNOWN")),
    (CrashPoint::MidAuditRecord, Some("UNKNOWN")),
    (CrashPoint::AfterAuditWriteBeforeSync, Some("UNKNOWN")),
    (CrashPoint::AfterAuditSyncBeforeMark, Some("UNKNOWN")),
    (CrashPoint::AfterAuditMark, Some("UNKNOWN")),
    (CrashPoint::WorkloadAfterIntent, Some("UNKNOWN")),
    (CrashPoint::WorkloadAfterStart, Some("UNKNOWN")),
    (CrashPoint::WorkloadAfterBroker, Some("UNKNOWN")),
    (CrashPoint::WorkloadAfterOutcome, Some("COMPLETED")),
];

#[test]
fn m6_2_a_crash_in_every_window_of_a_spend_leaves_both_or_neither_and_spends_once() {
    for (point, after) in CRASH_WINDOWS {
        let (hook, armed) = after_the_use(point);
        let mut fx = approval_fixture_with(1, "10m", Some(hook), &[APPROVER]);
        let run = ready_run(&mut fx, "r1");
        let approval = fx.requested_and_granted(&run, "k0");
        armed.store(true, Ordering::SeqCst);
        let message = fx.message(
            &run,
            5,
            "direwolf.tool.invoke",
            Some("k1"),
            &format!(r#"{{"process_exec":{}}}"#, launch()),
        );
        let caller = fx.caller.unwrap();
        let stopped = match fx.authority().dispatch_parkable(&caller, &message) {
            Err(_) => true,
            Ok(Dispatched::Parked(mut parked)) => {
                (0..10).any(|_| fx.authority().resume(&mut parked).is_err())
            }
            Ok(Dispatched::Answer(body)) => panic!("{point}: answered {body:?}"),
        };
        assert!(stopped, "{point}: the hook stopped it");
        armed.store(false, Ordering::SeqCst);
        let starts = fx.fake.asked_for("workload.start").len();
        fx.restart(Some(IMAGE));
        assert!(fx.authority().attach_approvers(&[APPROVER]));
        let spent = i64::from(after.is_some());
        assert_eq!(
            fx.count("SELECT count(*) FROM approval_use"),
            spent,
            "{point}: the use"
        );
        assert_eq!(
            fx.count("SELECT count(*) FROM workload"),
            spent,
            "{point}: its intent"
        );
        if let Some(state) = after {
            assert_eq!(
                fx.strings(
                    "SELECT w.state FROM workload w JOIN approval_use u                      ON u.invocation_id = w.invocation_id AND u.run_id = w.run_id"
                ),
                [state],
                "{point}: the use names its intent"
            );
            assert_eq!(
                fx.approval(&approval),
                (1, "EXHAUSTED".to_owned()),
                "{point}"
            );
        } else {
            assert_eq!(fx.approval(&approval), (0, "OPEN".to_owned()), "{point}");
            assert_eq!(starts, 0, "{point}: nothing reached the broker");
        }
        // The audit log agrees with the store: the use recorded once, never
        // lost and never replayed twice.
        crate::state::verify_audit_log(&fx.state().join("audit.log")).unwrap();
        let used = fx
            .approval_events()
            .iter()
            .filter(|e| *e == "approval.used")
            .count();
        assert_eq!(i64::try_from(used).unwrap(), spent, "{point}: audited once");
        // Never run again: the same key on a run of the new tenure starts
        // nothing, and nothing is spent.
        let again = ready_run(&mut fx, "r2");
        assert!(
            !matches!(
                fx.answered(&again, "k1", &launch()),
                DwkpBody::ToolResultV5(_)
            ),
            "{point}"
        );
        assert_eq!(fx.fake.asked_for("workload.start").len(), starts, "{point}");
        assert_eq!(
            fx.count("SELECT count(*) FROM approval_use"),
            spent,
            "{point}"
        );
    }
    approval_evidence("crash-windows", "11-both-or-neither");
}

// ---------------------------------------------------------------------------
// Revocation against a spend: ADR-0064's gate.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one() {
    let hold = Arc::new(Hold::default());
    let mut fx = approval_fixture_with(
        2,
        "10m",
        Some(Hold::hook(vec![Arc::clone(&hold)])),
        &[APPROVER],
    );
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    let caller = fx.caller.unwrap();
    let message = fx.message(
        &run,
        5,
        "direwolf.tool.invoke",
        Some("k1"),
        &format!(r#"{{"process_exec":{}}}"#, launch()),
    );
    let mut spender = fx.authority().handle().unwrap();
    let spender_hold = Arc::clone(&hold);
    let spend = std::thread::spawn(move || {
        spender_hold.arm_here(CrashPoint::ApprovalBeforeUse);
        match spender.dispatch_parkable(&caller, &message).unwrap() {
            Dispatched::Answer(body) => body,
            Dispatched::Parked(mut parked) => (0..1000)
                .find_map(|_| spender.resume(&mut parked).unwrap())
                .expect("a parked launch ends"),
        }
    });
    until("the spend stands inside its transaction", || hold.reached());
    let gate = fx.authority().gate();
    let mut revoker = fx.authority().handle().unwrap();
    let target = approval.clone();
    let revoke = std::thread::spawn(move || revoker.revoke_approval(&target).unwrap());
    until("the revocation waits at the gate", || {
        gate.endings_waiting() == 1
    });
    hold.release();
    assert!(
        ran_or_denied(&spend.join().unwrap()),
        "the decided spend goes on"
    );
    assert!(revoke.join().unwrap(), "then the revocation ends it");
    assert_eq!(fx.approval(&approval), (1, "REVOKED".to_owned()));
    // After the revocation, nothing more is spent.
    assert!(!ran_or_denied(&fx.answered(&run, "k2", &launch())));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 1);
    approval_evidence("revocation-spend-race", "spend-then-revoke");
}

// ---------------------------------------------------------------------------
// The database's own refusals, on a real store.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_the_registry_tables_refuse_what_no_guard_would_write() {
    let mut fx = approval_fixture(2);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    // A settled intent of the run that spent nothing: an allowed launch.
    assert!(ran_or_denied(&fx.ran(&run, "w2", &call(HYGIENIC, &[]))));
    let db = fx.db();
    let request: String = db
        .query_row(
            "SELECT request_id FROM approval WHERE approval_id = ?1",
            [&approval],
            |row| row.get(0),
        )
        .unwrap();
    let refused = |sql: &str| {
        assert!(db.execute_batch(sql).is_err(), "{sql}");
    };
    refused(&format!(
        "UPDATE approval SET uses = 2 WHERE approval_id = '{approval}'"
    ));
    refused(&format!(
        "UPDATE approval SET max_uses = 9 WHERE approval_id = '{approval}'"
    ));
    refused(&format!(
        "UPDATE approval_request SET state = 'PENDING', decided_ms = NULL WHERE request_id = '{request}'"
    ));
    refused(&format!(
        "UPDATE approval_request SET requester = 'uid:7' WHERE request_id = '{request}'"
    ));
    refused(&format!(
        "DELETE FROM approval WHERE approval_id = '{approval}'"
    ));
    refused("DELETE FROM approval_use");
    refused("UPDATE approval_use SET seq = 9");
    refused("DELETE FROM approval_request");
    refused("UPDATE approval_clock SET high_water_ms = 0");
    // A second approval for the decided request.
    refused(&format!(
        "INSERT INTO approval (approval_id, request_id, approver, channel, assurance, granted_ms, \
         not_after_ms, max_uses, uses, state) VALUES ('{}', '{request}', 'uid:2001', \
         'APPROVER_ENDPOINT', 'A1', 1, 2, 2, 0, 'OPEN')",
        "e".repeat(64)
    ));
    // A use with no intent at all, and one on an intent of its run that is
    // no longer `LAUNCHING` -- each otherwise in order: its seq next, its
    // action the approval's binding, inside its life. The first is refused
    // by the foreign key and the trigger; the second by the trigger alone.
    let bound: String = db
        .query_row(
            "SELECT binding_sha256 FROM approval_request WHERE request_id = ?1",
            [&request],
            |row| row.get(0),
        )
        .unwrap();
    let settled: String = db
        .query_row(
            "SELECT invocation_id FROM workload WHERE idempotency_key = 'w2'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    for invocation in [format!("inv_{}", "0".repeat(26)), settled] {
        refused(&format!(
            "INSERT INTO approval_use (approval_id, seq, invocation_id, run_id, action_sha256, \
             used_ms) VALUES ('{approval}', 2, '{invocation}', '{}', '{bound}', {})",
            run.as_str(),
            START_MS + 1
        ));
    }
    // A requester approving its own pending request, otherwise in bounds.
    drop(db);
    denied(&fx.answered(&run, "k2", &call(FIXTURE, &["--pending"])));
    let db = fx.db();
    let pending: String = db
        .query_row(
            "SELECT request_id FROM approval_request WHERE state = 'PENDING'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        db.execute_batch(&format!(
            "INSERT INTO approval (approval_id, request_id, approver, channel, assurance, \
             granted_ms, not_after_ms, max_uses, uses, state) VALUES ('{}', '{pending}', \
             'uid:1000', 'APPROVER_ENDPOINT', 'A1', {}, {}, 2, 0, 'OPEN')",
            "d".repeat(64),
            START_MS + 1,
            START_MS + 2
        ))
        .is_err(),
        "self-approval"
    );
    assert_eq!(fx.approval(&approval), (1, "OPEN".to_owned()), "untouched");
    approval_evidence("database-refuses", "13-writes");
}

#[test]
fn m6_2_the_registrys_audit_links_each_use_and_holds_no_binding_text() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    fx.requested_and_granted(&run, "k0");
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    let records = crate::state::read_audit_log(&fx.state().join("audit.log")).unwrap();
    let used: Vec<_> = records
        .iter()
        .filter(|r| r.event() == "approval.used")
        .collect();
    assert_eq!(used.len(), 1);
    let invocation = used[0].text("invocation_id").unwrap().to_owned();
    let intent: Vec<_> = records
        .iter()
        .filter(|r| {
            r.event() == "workload.intent_recorded"
                && r.text("invocation_id") == Some(invocation.as_str())
        })
        .collect();
    assert_eq!(intent.len(), 1, "the use names its intent's record");
    // The registry's records carry ids and digests: neither the binding's
    // members nor the command (the intent's record holds argv, SANDBOX.md
    // §4 -- the approval's never repeats it).
    let log = std::fs::read_to_string(fx.state().join("audit.log")).unwrap();
    let registry: Vec<&str> = log.lines().filter(|l| l.contains("\"approval.")).collect();
    assert_eq!(registry.len(), 3, "requested, granted, used");
    for line in registry {
        for absent in [
            "resource_identity",
            "canonical_args",
            "environment_profile",
            "--approved",
            FIXTURE,
        ] {
            assert!(!line.contains(absent), "{absent} on record: {line}");
        }
    }
    approval_evidence("audit-linked-no-binding-text", "linked");
}

// ---------------------------------------------------------------------------
// What is never asked for, and the bounds on what is.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_a_launch_without_its_capability_or_under_another_scope_asks_for_nothing() {
    // The run's grant covers another executable: no capability, no request.
    let mut fx = approval_fixture(1);
    let run = fx.run("r1", &["process.exec:/opt/tools/hygienic"]);
    fx.ready(&run);
    let (_, reason, _) = denied(&fx.answered(&run, "k1", &launch()));
    assert_eq!(reason, ProcessDecisionReason::NoCapability);
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 0);
    // A rule whose scope is not `exact_action` has no binding the registry
    // can spend in M6.2: it denies as it did before, and asks for nothing.
    let mut fx = Fixture::new(scoped_policy("executable_and_argv", 3, "10m"));
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = ready_run(&mut fx, "r1");
    let (_, reason, _) = denied(&fx.answered(&run, "k1", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 0);
    assert!(fx.approval_events().is_empty());
    approval_evidence("no-capability-or-other-scope-no-request", "denied");
}

#[test]
fn m6_2_an_approval_by_an_approver_outside_the_set_is_never_spent() {
    // A row the decision seam would never write -- its approver is not one
    // of the operator's -- made raw, as a set changed since, or a forgery
    // the triggers admit, would be.
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k1", &launch()));
    let request = fx.pending()[0].clone();
    let approval = "f".repeat(64);
    let db = fx.db();
    db.execute(
        "INSERT INTO approval (approval_id, request_id, approver, channel, assurance, \
         granted_ms, not_after_ms, max_uses, uses, state) VALUES \
         (?1, ?2, 'uid:3000', 'APPROVER_ENDPOINT', 'A1', ?3, ?4, 1, 0, 'OPEN')",
        rusqlite::params![
            approval,
            request,
            i64::try_from(START_MS).unwrap(),
            i64::try_from(START_MS + 600_000).unwrap()
        ],
    )
    .unwrap();
    db.execute(
        "UPDATE approval_request SET state = 'GRANTED', decided_ms = ?2 WHERE request_id = ?1",
        rusqlite::params![request, i64::try_from(START_MS).unwrap()],
    )
    .unwrap();
    drop(db);
    assert!(!ran_or_denied(&fx.answered(&run, "k2", &launch())));
    assert_eq!(fx.approval(&approval), (0, "OPEN".to_owned()));
    assert!(fx.fake.asked_for("workload.start").is_empty());
    approval_evidence("approver-outside-the-set-never-spent", "denied");
}

#[test]
fn m6_2_a_run_holds_at_most_sixteen_pending_requests() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    for n in 0..20 {
        let arg = format!("--n{n}");
        let (_, reason, _) = denied(&fx.answered(&run, &format!("k{n}"), &call(FIXTURE, &[&arg])));
        assert_eq!(reason, ProcessDecisionReason::ApprovalRequired, "{n}");
    }
    assert_eq!(fx.pending().len(), 16, "the run's bound");
    assert_eq!(
        fx.approval_events()
            .iter()
            .filter(|e| *e == "approval.requested")
            .count(),
        16
    );
    // Another run has a bound of its own.
    let other = ready_run(&mut fx, "r2");
    denied(&fx.answered(&other, "o1", &launch()));
    assert_eq!(fx.pending().len(), 17);
    approval_evidence("pending-bound-per-run", "16");
}

#[test]
fn m6_2_a_request_waits_ten_minutes_at_most_and_then_ends_expired() {
    // A one-hour TTL: the request still waits ten minutes, no more.
    let mut fx = approval_fixture_with(1, "1h", None, &[APPROVER]);
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k1", &call(FIXTURE, &["--a"])));
    denied(&fx.answered(&run, "k2", &call(FIXTURE, &["--b"])));
    denied(&fx.answered(&run, "k3", &call(FIXTURE, &["--c"])));
    assert_eq!(fx.pending().len(), 3);
    // By the call each was asked for: three made in one millisecond have no
    // order of their own.
    let asked = |fx: &Fixture, key: &str| {
        fx.strings(&format!(
            "SELECT request_id FROM approval_request WHERE idempotency_key = '{key}'"
        ))
        .remove(0)
    };
    let pending = [asked(&fx, "k1"), asked(&fx, "k2")];
    fx.tick(599_999);
    let decided = fx
        .authority()
        .decide_approval(&pending[0], grant(APPROVER))
        .unwrap();
    assert!(decided.is_ok(), "within the window: {decided:?}");
    fx.tick(1);
    assert_eq!(
        fx.authority()
            .decide_approval(&pending[1], grant(APPROVER))
            .unwrap(),
        Err(DecisionRefused::Expired),
        "at the window's end"
    );
    // The same call again, past its window: the old request ends EXPIRED
    // and a new one waits.
    denied(&fx.answered(&run, "k4", &call(FIXTURE, &["--c"])));
    let states = fx.strings("SELECT state FROM approval_request ORDER BY requested_ms, request_id");
    assert_eq!(
        states.iter().filter(|s| *s == "EXPIRED").count(),
        2,
        "{states:?}"
    );
    assert_eq!(fx.pending().len(), 1);
    // The approval granted in the window lives its own TTL: an hour.
    let life = fx.count("SELECT not_after_ms - granted_ms FROM approval");
    assert_eq!(life, 3_600_000);
    approval_evidence("request-window-bounded", "expired-at-ten-minutes");
}

// ---------------------------------------------------------------------------
// The remaining windows: a request recorded, a revocation, and the ends of a
// run's authority beside a spend.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_a_crash_while_a_request_is_recorded_leaves_it_whole_or_absent() {
    for (point, durable) in [
        (CrashPoint::ApprovalBeforeRequest, false),
        (CrashPoint::BeforeCommit, false),
        (CrashPoint::AfterCommitBeforeAudit, true),
        (CrashPoint::MidAuditRecord, true),
        (CrashPoint::AfterAuditSyncBeforeMark, true),
    ] {
        let (hook, armed) = stop_after(Some(CrashPoint::ApprovalBeforeRequest), point);
        let mut fx = approval_fixture_with(1, "10m", Some(hook), &[APPROVER]);
        let run = ready_run(&mut fx, "r1");
        armed.store(true, Ordering::SeqCst);
        let message = fx.message(
            &run,
            5,
            "direwolf.tool.invoke",
            Some("k1"),
            &format!(r#"{{"process_exec":{}}}"#, launch()),
        );
        let caller = fx.caller.unwrap();
        assert!(
            fx.authority().dispatch_parkable(&caller, &message).is_err(),
            "{point}"
        );
        armed.store(false, Ordering::SeqCst);
        fx.restart(Some(IMAGE));
        let n = i64::from(durable);
        assert_eq!(
            fx.count("SELECT count(*) FROM approval_request"),
            n,
            "{point}"
        );
        crate::state::verify_audit_log(&fx.state().join("audit.log")).unwrap();
        let requested = fx
            .approval_events()
            .iter()
            .filter(|e| *e == "approval.requested")
            .count();
        assert_eq!(
            i64::try_from(requested).unwrap(),
            n,
            "{point}: audited once"
        );
        // No implicit grant, nothing run.
        assert_eq!(fx.count("SELECT count(*) FROM approval"), 0, "{point}");
        assert_eq!(fx.count("SELECT count(*) FROM workload"), 0, "{point}");
        assert!(fx.fake.asked_for("workload.start").is_empty(), "{point}");
    }
    approval_evidence("crash-while-requesting", "whole-or-absent");
}

#[test]
fn m6_2_a_crash_while_revoking_leaves_the_approval_revoked_or_open() {
    for (point, durable) in [
        (CrashPoint::BeforeCommit, false),
        (CrashPoint::AfterCommitBeforeAudit, true),
        (CrashPoint::MidAuditRecord, true),
    ] {
        // The revocation's one transaction is the first after arming.
        let (hook, armed) = stop_after(None, point);
        let mut fx = approval_fixture_with(1, "10m", Some(hook), &[APPROVER]);
        let run = ready_run(&mut fx, "r1");
        let approval = fx.requested_and_granted(&run, "k0");
        armed.store(true, Ordering::SeqCst);
        assert!(
            fx.authority().revoke_approval(&approval).is_err(),
            "{point}"
        );
        armed.store(false, Ordering::SeqCst);
        fx.restart(Some(IMAGE));
        let state = if durable { "REVOKED" } else { "OPEN" };
        assert_eq!(fx.approval(&approval), (0, state.to_owned()), "{point}");
        crate::state::verify_audit_log(&fx.state().join("audit.log")).unwrap();
        let revoked = fx
            .approval_events()
            .iter()
            .filter(|e| *e == "approval.revoked")
            .count();
        assert_eq!(
            revoked,
            usize::from(durable),
            "{point}: audited as the store says"
        );
        // Either way nothing is spent: the run was fenced by the restart.
        assert_eq!(
            refused(&fx.answered(&run, "k1", &launch())),
            R::UnknownRun,
            "{point}"
        );
        assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0, "{point}");
    }
    approval_evidence("crash-while-revoking", "revoked-or-open");
}

#[test]
fn m6_2_a_run_or_lease_ended_beside_a_decided_spend_waits_for_it_and_nothing_is_spent_after() {
    for end in ["run", "lease"] {
        let meantime = Meantime::default();
        let mut fx = approval_fixture_with(
            3,
            "10m",
            Some(meantime.hook(CrashPoint::ApprovalBeforeUse)),
            &[APPROVER],
        );
        meantime.watch(fx.authority().gate());
        let run = warm_run(&mut fx, "r1");
        let approval = fx.requested_and_granted(&run, "k0");
        fx.fake.running(1);
        let mut other = fx.authority().handle().unwrap();
        let (caller, session, epoch, released) = (
            fx.caller.unwrap(),
            fx.session.clone(),
            fx.epoch,
            run.clone(),
        );
        let (tx, rx) = mpsc::channel();
        meantime.then(move || {
            let reply = if end == "run" {
                other.release_run(&caller, &session, &released, epoch)
            } else {
                other.release_lease(&caller, &session, epoch)
            };
            tx.send(reply.unwrap()).unwrap();
        });
        let dispatched = fx.exec(&run, "k1", &launch());
        meantime.join();
        // Bounded: a launch that never stood at its use -- one not approved --
        // never ran the end, and must fail here rather than wait for ever.
        let reply = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .unwrap_or_else(|_| panic!("{end}: the launch never stood decided at its use"));
        assert!(matches!(reply, Reply::Done(())), "{end}");
        assert!(
            meantime.held(),
            "{end}: the end waited at the gate while the spend stood decided"
        );
        // The decided spend went on first: its use with its intent, its start
        // at the broker while its run still held authority.
        let starts = fx.fake.asked_for("workload.start");
        assert_eq!(
            starts.len(),
            2,
            "{end}: the warm-up and the approved launch"
        );
        assert_eq!(starts[1].active_runs, 1, "{end}");
        assert_eq!(fx.approval(&approval).0, 1, "{end}: one use");
        if let Dispatched::Parked(parked) = dispatched {
            let _ = fx.settle(parked);
        }
        // After the end, the run is fenced before the registry is asked.
        let after = fx.answered(&run, "k2", &launch());
        assert!(
            matches!(after, DwkpBody::ToolRefusedV5(_)),
            "{end}: {after:?}"
        );
        assert_eq!(fx.approval(&approval).0, 1, "{end}: nothing spent after");
        assert_eq!(fx.fake.asked_for("workload.start").len(), 2, "{end}");
    }
    approval_evidence("run-or-lease-end-beside-a-spend", "spend-then-end");
}

#[test]
fn m6_2_a_replayed_key_spends_nothing_and_another_runs_binding_is_not_this_runs_approval() {
    let mut fx = approval_fixture(3);
    let run = warm_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    assert_eq!(fx.approval(&approval).0, 1);
    // The same key again is answered from its record: no intent, no use.
    let replayed = fx.ran(&run, "k1", &launch());
    assert!(
        !matches!(replayed, DwkpBody::ToolDeniedV5(_)),
        "{replayed:?}"
    );
    assert_eq!(fx.approval(&approval).0, 1, "a replay spends nothing");
    assert_eq!(
        fx.count("SELECT count(*) FROM workload"),
        2,
        "the warm-up and k1"
    );
    // Another run of the session at the same taint binds the same bytes --
    // and its launch is not this run's to approve: a hash is an identity,
    // never an authority.
    let other = warm_run(&mut fx, "r2");
    assert!(!ran_or_denied(&fx.answered(&other, "o1", &launch())));
    let hashes = fx.strings("SELECT binding_sha256 FROM approval_request");
    assert_eq!(hashes.len(), 2);
    assert_eq!(hashes[0], hashes[1], "one binding, two runs");
    assert_eq!(fx.approval(&approval).0, 1);
    approval_evidence("replay-and-another-run", "nothing-spent");
}

#[test]
fn m6_2_a_request_whose_run_has_ended_is_never_decided() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k1", &call(FIXTURE, &["--a"])));
    denied(&fx.answered(&run, "k2", &call(FIXTURE, &["--b"])));
    let asked = |fx: &Fixture, key: &str| {
        fx.strings(&format!(
            "SELECT request_id FROM approval_request WHERE idempotency_key = '{key}'"
        ))
        .remove(0)
    };
    let (first, second) = (asked(&fx, "k1"), asked(&fx, "k2"));
    let (caller, session, epoch) = (fx.caller.unwrap(), fx.session.clone(), fx.epoch);
    let released = fx
        .authority()
        .release_run(&caller, &session, &run, epoch)
        .unwrap();
    assert!(matches!(released, Reply::Done(())), "{released:?}");
    // The seam refuses, and ends the request: no approval for authority
    // that has ended.
    assert_eq!(
        fx.authority()
            .decide_approval(&first, grant(APPROVER))
            .unwrap(),
        Err(DecisionRefused::RunEnded)
    );
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM approval_request WHERE request_id = '{first}'"
        )),
        "EXPIRED"
    );
    // And the database refuses an approval of the run's other pending
    // request, otherwise in bounds.
    let db = fx.db();
    assert!(
        db.execute(
            "INSERT INTO approval (approval_id, request_id, approver, channel, assurance, \
             granted_ms, not_after_ms, max_uses, uses, state) VALUES \
             (?1, ?2, 'uid:2001', 'APPROVER_ENDPOINT', 'A1', ?3, ?4, 1, 0, 'OPEN')",
            rusqlite::params![
                "c".repeat(64),
                second,
                i64::try_from(START_MS).unwrap(),
                i64::try_from(START_MS + 1_000).unwrap()
            ],
        )
        .is_err(),
        "an approval of an ended run's request"
    );
    drop(db);
    assert_eq!(fx.count("SELECT count(*) FROM approval"), 0);
    approval_evidence("ended-run-never-decided", "refused+expired");
}

// ---------------------------------------------------------------------------
// M6.2.1: real-process crash children. Started only by the external
// supervisor (`make approval-registry-crash-evidence`, `scripts/dw.py`): it
// runs this executable, selects one child by its exact name, waits for the
// window's handshake, ends the child with SIGKILL, and starts the recovery
// child on the files the dead process left. Nothing here starts, signals or
// waits for a process (TX010), and nothing reads the environment
// (`crate::crash_child` does, outside `state/`, TX006).
// ---------------------------------------------------------------------------

/// What a crash case does before its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    /// An approved launch spends its use.
    Spend,
    /// A launch denied for want of an approval records its request.
    Request,
    /// An approver grants a pending request.
    Grant,
    /// An approver denies one.
    Deny,
    /// A decision on a request whose run has ended.
    EndedRunDecision,
    /// An approval is revoked.
    Revoke,
    /// A launch finds its approval past its instant and ends it.
    Expiry,
    /// A start migrates a schema-14 store.
    Migration,
    /// M6.3 (ADR-0081): the approver endpoint's grant, as `serve_approver`
    /// makes it -- the echoed binding checked, then the state machine.
    EndpointGrant,
    /// M6.3: the approver endpoint's denial, the same way.
    EndpointDeny,
    /// M6.3.1 (ADR-0082): the grantor's `approver.revoke`, as
    /// `serve_approver` makes it -- the ending section, the echoes, the
    /// grantor, then the end.
    EndpointRevoke,
    /// M6.3.1: a binding's third denial at the endpoint -- the run's end, its
    /// fault, its environment's destruction.
    Repetition,
    /// M6.3.1: the sixteenth request of a run's rate window.
    RateWindow,
}

/// One real-process crash case.
#[derive(Debug, Clone, Copy)]
struct CrashCase {
    name: &'static str,
    scenario: Scenario,
    /// The point the window is counted from: the first `point` at or after it.
    marker: Option<CrashPoint>,
    point: CrashPoint,
    /// Whether what the case was doing is durable at the window.
    durable: bool,
}

const fn crash_case(
    name: &'static str,
    scenario: Scenario,
    marker: Option<CrashPoint>,
    point: CrashPoint,
    durable: bool,
) -> CrashCase {
    CrashCase {
        name,
        scenario,
        marker,
        point,
        durable,
    }
}

const AT_USE: Option<CrashPoint> = Some(CrashPoint::ApprovalBeforeUse);
const AT_REQUEST: Option<CrashPoint> = Some(CrashPoint::ApprovalBeforeRequest);
const AT_REVOKE: Option<CrashPoint> = Some(CrashPoint::ApprovalBeforeRevoke);
const AT_FAULT: Option<CrashPoint> = Some(CrashPoint::ApprovalBeforeFault);
const AT_CLEANUP: Option<CrashPoint> = Some(CrashPoint::RepetitionAfterIntent);
const AT_DESTROYED: Option<CrashPoint> = Some(CrashPoint::EnvironmentDestroyAfterBroker);

/// Every real-process crash case. `scripts/dw.py`'s `APPROVAL_CRASH_CASES`
/// names the same, in the same order, with the same windows.
const CRASH_CASES: [CrashCase; 56] = [
    crash_case(
        "spend-before-transaction",
        Scenario::Spend,
        None,
        CrashPoint::BeforeTransaction,
        false,
    ),
    crash_case(
        "spend-after-intent-before-use",
        Scenario::Spend,
        None,
        CrashPoint::ApprovalBeforeUse,
        false,
    ),
    crash_case(
        "spend-use-before-commit",
        Scenario::Spend,
        AT_USE,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "spend-after-commit",
        Scenario::Spend,
        AT_USE,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "spend-mid-audit-record",
        Scenario::Spend,
        AT_USE,
        CrashPoint::MidAuditRecord,
        true,
    ),
    crash_case(
        "spend-audit-written-not-synced",
        Scenario::Spend,
        AT_USE,
        CrashPoint::AfterAuditWriteBeforeSync,
        true,
    ),
    crash_case(
        "spend-audit-synced-not-marked",
        Scenario::Spend,
        AT_USE,
        CrashPoint::AfterAuditSyncBeforeMark,
        true,
    ),
    crash_case(
        "spend-audit-marked",
        Scenario::Spend,
        AT_USE,
        CrashPoint::AfterAuditMark,
        true,
    ),
    crash_case(
        "spend-before-dispatch",
        Scenario::Spend,
        AT_USE,
        CrashPoint::WorkloadAfterIntent,
        true,
    ),
    crash_case(
        "spend-after-start",
        Scenario::Spend,
        AT_USE,
        CrashPoint::WorkloadAfterStart,
        true,
    ),
    crash_case(
        "spend-after-collect",
        Scenario::Spend,
        AT_USE,
        CrashPoint::WorkloadAfterBroker,
        true,
    ),
    crash_case(
        "spend-after-outcome",
        Scenario::Spend,
        AT_USE,
        CrashPoint::WorkloadAfterOutcome,
        true,
    ),
    crash_case(
        "request-before-insert",
        Scenario::Request,
        None,
        CrashPoint::ApprovalBeforeRequest,
        false,
    ),
    crash_case(
        "request-before-commit",
        Scenario::Request,
        AT_REQUEST,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "request-after-commit",
        Scenario::Request,
        AT_REQUEST,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "request-mid-audit-record",
        Scenario::Request,
        AT_REQUEST,
        CrashPoint::MidAuditRecord,
        true,
    ),
    crash_case(
        "request-audit-synced-not-marked",
        Scenario::Request,
        AT_REQUEST,
        CrashPoint::AfterAuditSyncBeforeMark,
        true,
    ),
    crash_case(
        "grant-before-transaction",
        Scenario::Grant,
        None,
        CrashPoint::BeforeTransaction,
        false,
    ),
    crash_case(
        "grant-before-commit",
        Scenario::Grant,
        None,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "grant-after-commit",
        Scenario::Grant,
        None,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "grant-mid-audit-record",
        Scenario::Grant,
        None,
        CrashPoint::MidAuditRecord,
        true,
    ),
    crash_case(
        "deny-before-commit",
        Scenario::Deny,
        None,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "deny-after-commit",
        Scenario::Deny,
        None,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "ended-run-decision-before-commit",
        Scenario::EndedRunDecision,
        None,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "ended-run-decision-after-commit",
        Scenario::EndedRunDecision,
        None,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "revoke-before-commit",
        Scenario::Revoke,
        None,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "revoke-after-commit",
        Scenario::Revoke,
        None,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "revoke-mid-audit-record",
        Scenario::Revoke,
        None,
        CrashPoint::MidAuditRecord,
        true,
    ),
    crash_case(
        "expiry-before-commit",
        Scenario::Expiry,
        AT_REQUEST,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "expiry-after-commit",
        Scenario::Expiry,
        AT_REQUEST,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "migration-before-transaction",
        Scenario::Migration,
        None,
        CrashPoint::MigrationBeforeTransaction,
        false,
    ),
    crash_case(
        "migration-after-schema",
        Scenario::Migration,
        None,
        CrashPoint::MigrationAfterSchema,
        false,
    ),
    crash_case(
        "migration-before-commit",
        Scenario::Migration,
        None,
        CrashPoint::MigrationBeforeCommit,
        false,
    ),
    crash_case(
        "migration-after-commit",
        Scenario::Migration,
        None,
        CrashPoint::MigrationAfterCommit,
        true,
    ),
    // M6.3 (ADR-0081): the approver endpoint's decision, committed or
    // not; its answer is what a crash after the commit loses.
    crash_case(
        "endpoint-grant-before-commit",
        Scenario::EndpointGrant,
        None,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "endpoint-grant-after-commit",
        Scenario::EndpointGrant,
        None,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "endpoint-deny-before-commit",
        Scenario::EndpointDeny,
        None,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "endpoint-deny-after-commit",
        Scenario::EndpointDeny,
        None,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    // M6.3.1 (ADR-0082): the grantor's revocation through the endpoint's
    // operation, at every window of its one transaction and its record --
    // the last (G) committed and recorded, its answer not yet returned: the
    // lost answer.
    crash_case(
        "endpoint-revoke-before-transaction",
        Scenario::EndpointRevoke,
        None,
        CrashPoint::BeforeTransaction,
        false,
    ),
    crash_case(
        "endpoint-revoke-before-end",
        Scenario::EndpointRevoke,
        None,
        CrashPoint::ApprovalBeforeRevoke,
        false,
    ),
    crash_case(
        "endpoint-revoke-ended-before-commit",
        Scenario::EndpointRevoke,
        AT_REVOKE,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "endpoint-revoke-after-commit",
        Scenario::EndpointRevoke,
        AT_REVOKE,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "endpoint-revoke-mid-audit-record",
        Scenario::EndpointRevoke,
        AT_REVOKE,
        CrashPoint::MidAuditRecord,
        true,
    ),
    crash_case(
        "endpoint-revoke-audit-synced-not-marked",
        Scenario::EndpointRevoke,
        AT_REVOKE,
        CrashPoint::AfterAuditSyncBeforeMark,
        true,
    ),
    crash_case(
        "endpoint-revoke-answer-lost",
        Scenario::EndpointRevoke,
        AT_REVOKE,
        CrashPoint::AfterAuditMark,
        true,
    ),
    // M6.3.1: a binding's third denial at the endpoint -- before its
    // transaction, inside it before its fault, before its commit, after it,
    // in its record's windows, and through its environment's destruction.
    crash_case(
        "repetition-before-transaction",
        Scenario::Repetition,
        None,
        CrashPoint::BeforeTransaction,
        false,
    ),
    crash_case(
        "repetition-denied-before-fault",
        Scenario::Repetition,
        None,
        CrashPoint::ApprovalBeforeFault,
        false,
    ),
    crash_case(
        "repetition-faulted-before-commit",
        Scenario::Repetition,
        AT_FAULT,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "repetition-after-commit",
        Scenario::Repetition,
        AT_FAULT,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
    crash_case(
        "repetition-mid-audit-record",
        Scenario::Repetition,
        AT_FAULT,
        CrashPoint::MidAuditRecord,
        true,
    ),
    crash_case(
        "repetition-audit-synced-not-marked",
        Scenario::Repetition,
        AT_FAULT,
        CrashPoint::AfterAuditSyncBeforeMark,
        true,
    ),
    crash_case(
        "repetition-before-cleanup",
        Scenario::Repetition,
        None,
        CrashPoint::RepetitionAfterIntent,
        true,
    ),
    crash_case(
        "repetition-cleanup-answered",
        Scenario::Repetition,
        AT_CLEANUP,
        CrashPoint::EnvironmentDestroyAfterBroker,
        true,
    ),
    crash_case(
        "repetition-cleanup-settled",
        Scenario::Repetition,
        AT_DESTROYED,
        CrashPoint::AfterAuditMark,
        true,
    ),
    // M6.3.1: the request that fills a run's rate window, committed or not.
    crash_case(
        "rate-window-last-before-commit",
        Scenario::RateWindow,
        AT_REQUEST,
        CrashPoint::BeforeCommit,
        false,
    ),
    crash_case(
        "rate-window-last-after-commit",
        Scenario::RateWindow,
        AT_REQUEST,
        CrashPoint::AfterCommitBeforeAudit,
        true,
    ),
];

fn crash_case_named(name: &str) -> CrashCase {
    CRASH_CASES
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("no crash case {name}"))
}

/// A case's rule: an expiry needs a short life and uses to spare.
fn case_policy(case: CrashCase) -> PolicySet {
    if case.scenario == Scenario::Expiry {
        approval_policy(5, "1m")
    } else {
        approval_policy(1, "10m")
    }
}

/// What the crash must leave in the store: requests, approvals, uses and
/// workload intents.
fn crash_left(case: CrashCase) -> (i64, i64, i64, i64) {
    let d = i64::from(case.durable);
    match case.scenario {
        Scenario::Spend => (1, 1, d, d),
        Scenario::Request => (d, 0, 0, 0),
        Scenario::Grant | Scenario::EndpointGrant => (1, d, 0, 0),
        Scenario::Deny | Scenario::EndpointDeny | Scenario::EndedRunDecision => (1, 0, 0, 0),
        Scenario::Revoke | Scenario::EndpointRevoke => (1, 1, 0, 0),
        Scenario::Expiry => (1 + d, 1, 0, 0),
        Scenario::Migration => (0, 0, 0, 0),
        Scenario::Repetition => (3, 0, 0, 0),
        Scenario::RateWindow => (RATE_BEFORE + d, 0, 0, 0),
    }
}

/// The requests a rate-window case records before its window: one short of
/// the run's allowance.
const RATE_BEFORE: i64 = crate::state::approvals::MAX_REQUESTS_PER_WINDOW - 1;

/// The store as the dead process left it, read raw before any new
/// incarnation writes.
#[derive(Debug, Clone, Copy)]
struct Left {
    version: i64,
    requests: i64,
    approvals: i64,
    uses: i64,
    intents: i64,
    /// M6.7: the workloads charged to the ledger, and the launches its lines
    /// hold spent -- each equal to `intents` whatever the crash left: a use,
    /// its intent and its charge commit together or not at all.
    charges: i64,
    launched: i64,
    runs: i64,
    registry_objects: i64,
}

fn left_in(state: &std::path::Path) -> Left {
    let db = rusqlite::Connection::open(state.join("kernel.db")).unwrap();
    let integrity: String = db
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok", "the store's integrity");
    let mut dangling = db.prepare("PRAGMA foreign_key_check").unwrap();
    assert!(
        dangling.query([]).unwrap().next().unwrap().is_none(),
        "a dangling reference"
    );
    drop(dangling);
    let count = |sql: &str| -> i64 { db.query_row(sql, [], |row| row.get(0)).unwrap() };
    let version = count("PRAGMA user_version");
    let registry_objects = count("SELECT count(*) FROM sqlite_schema WHERE name LIKE 'approval%'");
    let of = |sql: &str| if version >= 15 { count(sql) } else { 0 };
    let ledger = |sql: &str| if version >= 18 { count(sql) } else { 0 };
    Left {
        version,
        requests: of("SELECT count(*) FROM approval_request"),
        approvals: of("SELECT count(*) FROM approval"),
        uses: of("SELECT count(*) FROM approval_use"),
        intents: count("SELECT count(*) FROM workload"),
        charges: ledger(
            "SELECT count(DISTINCT invocation_id) FROM budget_spend WHERE source = 'WORKLOAD'",
        ),
        launched: ledger(
            "SELECT COALESCE(sum(spent), 0) FROM budget_line WHERE dimension = 'workload_launches'",
        ),
        runs: count("SELECT count(*) FROM run"),
        registry_objects,
    }
}

/// A crash case's authority, in the supervisor's directory.
fn crash_fixture(scratch: Scratch, case: CrashCase, hook: Option<CrashHook>) -> Fixture {
    let mut fx = Fixture::with_declared_in(scratch, case_policy(case), hook, DECLARED);
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    fx
}

/// The real-process crash child: builds its case in the supervisor's
/// directory, arms the window, and does what the case does -- standing still
/// at the window, where the supervisor ends it. Returning means the window
/// was never reached, which fails.
#[test]
#[ignore = "a real-process crash child: started only by `make approval-registry-crash-evidence`"]
fn m6_2_1_crash_child() {
    let Some(assignment) = crate::crash_child::crash() else {
        return;
    };
    let case = crash_case_named(&assignment.case);
    let reach = assignment.clone();
    let (hook, armed) = hook_after(case.marker, case.point, move |at| reach.reached(at));
    let scratch = Scratch::kept(assignment.dir().to_owned());
    if case.scenario == Scenario::Migration {
        // A schema-14 store with a run on it -- schema 15 to 19's objects
        // dropped, nothing else -- then a start that migrates it.
        let mut fx = Fixture::with_declared_in(scratch, case_policy(case), None, DECLARED);
        fx.attach(IMAGE);
        ready_run(&mut fx, "r1");
        drop(fx.authority.take());
        fx.db()
            .execute_batch(
                "DROP TABLE budget_spend; DROP TABLE budget_line; DROP TABLE budget_node; \
                 DROP TRIGGER environment_allowance_recorded; \
                 DROP TRIGGER environment_allowance_fixed; \
                 ALTER TABLE environment DROP COLUMN egress_download_bytes; \
                 ALTER TABLE environment DROP COLUMN egress_upload_bytes; \
                 DROP TABLE standing_grant_use; DROP TABLE standing_grant; \
                 DROP TABLE run_fault; DROP TABLE approval_use; DROP TABLE approval; \
                 DROP TABLE approval_request; DROP TABLE approval_clock; \
                 PRAGMA user_version = 14;",
            )
            .unwrap();
        armed.store(true, Ordering::SeqCst);
        fx.start(Some(hook));
        panic!("{}: the window was never reached", case.name);
    }
    let mut fx = crash_fixture(scratch, case, Some(hook));
    let run = ready_run(&mut fx, "r1");
    let caller = fx.caller.unwrap();
    match case.scenario {
        Scenario::Spend => {
            fx.requested_and_granted(&run, "k0");
            armed.store(true, Ordering::SeqCst);
            let message = fx.message(
                &run,
                5,
                "direwolf.tool.invoke",
                Some("k1"),
                &format!(r#"{{"process_exec":{}}}"#, launch()),
            );
            if let Ok(Dispatched::Parked(mut parked)) =
                fx.authority().dispatch_parkable(&caller, &message)
            {
                for _ in 0..100 {
                    let _ = fx.authority().resume(&mut parked);
                }
            }
        }
        Scenario::Request => {
            armed.store(true, Ordering::SeqCst);
            let _ = fx.exec(&run, "k1", &launch());
        }
        Scenario::Grant | Scenario::Deny | Scenario::EndedRunDecision => {
            denied(&fx.answered(&run, "k1", &launch()));
            let request = fx.pending().remove(0);
            if case.scenario == Scenario::EndedRunDecision {
                let (session, epoch) = (fx.session.clone(), fx.epoch);
                let released = fx
                    .authority()
                    .release_run(&caller, &session, &run, epoch)
                    .unwrap();
                assert!(matches!(released, Reply::Done(())), "{released:?}");
            }
            let decision = if case.scenario == Scenario::Deny {
                ApproverDecision::Deny {
                    approver: AuthenticatedSubject::unix_uid(APPROVER),
                }
            } else {
                grant(APPROVER)
            };
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().decide_approval(&request, decision);
        }
        Scenario::EndpointGrant | Scenario::EndpointDeny => {
            // M6.3: the approver endpoint's decision, killed at its window.
            denied(&fx.answered(&run, "k1", &launch()));
            let request = fx.pending().remove(0);
            let hash =
                fx.one("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
            let decision = if case.scenario == Scenario::EndpointDeny {
                approverp::Verdict::Deny
            } else {
                approverp::Verdict::Approve
            };
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &approverp::Request::Decide {
                    request_id: approverp::RequestId::new(&request).unwrap(),
                    binding_sha256: approverp::Digest::new(&hash).unwrap(),
                    decision,
                },
            );
        }
        Scenario::Revoke => {
            let approval = fx.requested_and_granted(&run, "k0");
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().revoke_approval(&approval);
        }
        Scenario::EndpointRevoke => {
            // M6.3.1: the grantor's revocation, as the endpoint's worker
            // makes it.
            let approval = fx.requested_and_granted(&run, "k0");
            let request = fx.one("SELECT request_id FROM approval_request");
            let hash = fx.one("SELECT binding_sha256 FROM approval_request");
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &approverp::Request::Revoke {
                    request_id: approverp::RequestId::new(&request).unwrap(),
                    approval_id: approverp::Digest::new(&approval).unwrap(),
                    binding_sha256: approverp::Digest::new(&hash).unwrap(),
                },
            );
        }
        Scenario::Repetition => {
            // M6.3.1: two denials of the launch's binding, then its third
            // request denied at the endpoint -- the run's end.
            let deny = || ApproverDecision::Deny {
                approver: AuthenticatedSubject::unix_uid(APPROVER),
            };
            for key in ["k1", "k2"] {
                denied(&fx.answered(&run, key, &launch()));
                let request = fx.pending().remove(0);
                assert_eq!(
                    fx.authority().decide_approval(&request, deny()).unwrap(),
                    Ok(None)
                );
            }
            denied(&fx.answered(&run, "k3", &launch()));
            let request = fx.pending().remove(0);
            let hash =
                fx.one("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &approverp::Request::Decide {
                    request_id: approverp::RequestId::new(&request).unwrap(),
                    binding_sha256: approverp::Digest::new(&hash).unwrap(),
                    decision: approverp::Verdict::Deny,
                },
            );
        }
        Scenario::RateWindow => {
            // M6.3.1: fifteen distinct requests, then the sixteenth.
            for n in 0..RATE_BEFORE {
                denied(&fx.answered(
                    &run,
                    &format!("d{n}"),
                    &call(FIXTURE, &[&format!("--n{n}")]),
                ));
            }
            armed.store(true, Ordering::SeqCst);
            let _ = fx.exec(&run, "last", &call(FIXTURE, &["--last"]));
        }
        Scenario::Expiry => {
            fx.requested_and_granted(&run, "k0");
            fx.tick(60_000);
            armed.store(true, Ordering::SeqCst);
            let _ = fx.exec(&run, "k1", &launch());
        }
        Scenario::Migration => unreachable!("handled above"),
    }
    panic!("{}: the window was never reached", case.name);
}

/// The recovery child: the files a killed crash child left, read raw first,
/// then a new incarnation on them; every invariant of the case asserted,
/// and its evidence line printed only after.
#[test]
#[ignore = "a real-process recovery child: started only by `make approval-registry-crash-evidence`"]
fn m6_2_1_recovery_child() {
    let Some(assignment) = crate::crash_child::recovery() else {
        return;
    };
    let case = crash_case_named(&assignment.case);
    let state = assignment.dir().join("state");
    // 1. What the dead process left, before anything writes.
    let left = left_in(&state);
    if case.scenario == Scenario::Migration {
        // Never a partial schema: the whole of 14, or the whole of the
        // current one (16 since M6.3.1).
        if case.durable {
            assert_eq!(left.version, CURRENT_SCHEMA, "{}", case.name);
            assert!(left.registry_objects > 0, "{}", case.name);
        } else {
            assert_eq!(left.version, 14, "{}", case.name);
            assert_eq!(
                left.registry_objects, 0,
                "{}: no partial registry",
                case.name
            );
        }
        assert_eq!(left.runs, 1, "{}: no record lost", case.name);
    } else {
        assert_eq!(left.version, CURRENT_SCHEMA, "{}", case.name);
    }
    if case.scenario == Scenario::Repetition {
        // M6.3.1: the third denial, the run's end and the fault are one
        // transaction -- all of it, or none of it -- in the files the dead
        // process left.
        let (run_state, denied, faults) = repetition_left(&state);
        if case.durable {
            assert_eq!(
                (run_state.as_str(), denied, faults),
                ("REAPED", 3, 1),
                "{}",
                case.name
            );
        } else {
            assert_eq!(
                (run_state.as_str(), denied, faults),
                ("ACTIVE", 2, 0),
                "{}",
                case.name
            );
        }
    }
    assert_eq!(
        (left.requests, left.approvals, left.uses, left.intents),
        crash_left(case),
        "{}: what the crash left",
        case.name
    );
    // 2. A new incarnation on those files: its audit recovered, every lease
    // invalidated, every run reaped. Its clock is earlier than the dead
    // process's last instant: the clock moved back.
    let mut fx = Fixture::reopen(
        Scratch::kept(assignment.dir().to_owned()),
        case_policy(case),
        START_MS + 2_000,
    );
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    fx.lease();
    crate::state::verify_audit_log(&state.join("audit.log")).unwrap();
    let compared = crate::state::verify_audit_against_store(&state).unwrap();
    assert_eq!(compared.pending(), 0, "{}: nothing left pending", case.name);
    assert_eq!(compared.log_records, compared.store_head, "{}", case.name);
    assert_eq!(compared.store_flushed, compared.store_head, "{}", case.name);
    // 3. The case's own invariants.
    let fenced = recovered(&mut fx, case);
    crash_evidence(case, &left, fenced);
}

/// The store's schema version since M6.5.1 (ADR-0085, Proposed): 19.
const CURRENT_SCHEMA: i64 = 19;

/// A repetition case's files, read raw: the run's state, the denials of its
/// one binding, and its faults.
fn repetition_left(state: &std::path::Path) -> (String, i64, i64) {
    let db = rusqlite::Connection::open(state.join("kernel.db")).unwrap();
    let run: String = db
        .query_row("SELECT state FROM run ORDER BY run_id LIMIT 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    let denied: i64 = db
        .query_row(
            "SELECT count(*) FROM approval_request WHERE state = 'DENIED'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let faults: i64 = db
        .query_row("SELECT count(*) FROM run_fault", [], |row| row.get(0))
        .unwrap();
    (run, denied, faults)
}

fn approval_events_of(fx: &Fixture, event: &str) -> i64 {
    i64::try_from(fx.approval_events().iter().filter(|e| *e == event).count()).unwrap()
}

/// What a recovery must find of its case, after the new incarnation started.
fn recovered(fx: &mut Fixture, case: CrashCase) -> &'static str {
    let (d, name) = (i64::from(case.durable), case.name);
    if case.scenario == Scenario::Migration {
        // The start verified the exact current schema; the migration is
        // recorded once, whichever process committed it.
        assert_eq!(fx.count("SELECT count(*) FROM run"), 1, "{name}");
        let migrated = fx
            .events()
            .iter()
            .filter(|e| *e == "store.migrated")
            .count();
        assert_eq!(migrated, 1, "{name}: the migration recorded once");
        assert_eq!(fx.count("SELECT count(*) FROM approval"), 0, "{name}");
        return "migrated";
    }
    let run = RunId::parse(&fx.one("SELECT run_id FROM run ORDER BY run_id LIMIT 1")).unwrap();
    let not_pending = |durable: bool| {
        if durable {
            DecisionRefused::NotPending
        } else {
            DecisionRefused::RunEnded
        }
    };
    match case.scenario {
        Scenario::Spend => {
            let approval = fx.one("SELECT approval_id FROM approval");
            let state = if case.durable { "EXHAUSTED" } else { "OPEN" };
            assert_eq!(fx.approval(&approval), (d, state.to_owned()), "{name}");
            assert_eq!(
                approval_events_of(fx, "approval.used"),
                d,
                "{name}: audited once"
            );
            if case.durable {
                let settled = if case.point == CrashPoint::WorkloadAfterOutcome {
                    "COMPLETED"
                } else {
                    "UNKNOWN"
                };
                assert_eq!(
                    fx.strings(
                        "SELECT w.state FROM workload w JOIN approval_use u \
                         ON u.invocation_id = w.invocation_id AND u.run_id = w.run_id"
                    ),
                    [settled],
                    "{name}: the use names its intent"
                );
                let records = crate::state::read_audit_log(&fx.state().join("audit.log")).unwrap();
                let used: Vec<String> = records
                    .iter()
                    .filter(|r| r.event() == "approval.used")
                    .filter_map(|r| r.text("invocation_id").map(str::to_owned))
                    .collect();
                let intents = records
                    .iter()
                    .filter(|r| r.event() == "workload.intent_recorded")
                    .filter(|r| r.text("invocation_id") == used.first().map(String::as_str))
                    .count();
                assert_eq!(intents, 1, "{name}: the use's record names its intent's");
            }
            // The old run is fenced; the key on a run of the new tenure starts
            // nothing; nothing reaches this process's broker; nothing more is
            // spent.
            assert_eq!(
                refused(&fx.answered(&run, "k1", &launch())),
                R::UnknownRun,
                "{name}"
            );
            let again = ready_run(fx, "r2");
            let replay = fx.answered(&again, "k1", &launch());
            assert!(
                !matches!(replay, DwkpBody::ToolResultV5(_)),
                "{name}: {replay:?}"
            );
            assert!(
                fx.fake.asked_for("workload.start").is_empty(),
                "{name}: redispatched"
            );
            assert_eq!(fx.count("SELECT count(*) FROM approval_use"), d, "{name}");
        }
        Scenario::Request => {
            assert_eq!(approval_events_of(fx, "approval.requested"), d, "{name}");
            assert_eq!(
                refused(&fx.answered(&run, "k2", &launch())),
                R::UnknownRun,
                "{name}"
            );
            assert_eq!(
                fx.count("SELECT count(*) FROM approval"),
                0,
                "{name}: no implicit grant"
            );
        }
        Scenario::Grant
        | Scenario::Deny
        | Scenario::EndedRunDecision
        | Scenario::EndpointGrant
        | Scenario::EndpointDeny => {
            let request = fx.one("SELECT request_id FROM approval_request");
            let state = match (case.scenario, case.durable) {
                (_, false) => "PENDING",
                (Scenario::Grant | Scenario::EndpointGrant, true) => "GRANTED",
                (Scenario::Deny | Scenario::EndpointDeny, true) => "DENIED",
                (_, true) => "EXPIRED",
            };
            assert_eq!(
                fx.one("SELECT state FROM approval_request"),
                state,
                "{name}"
            );
            assert_eq!(
                fx.count(
                    "SELECT count(*) FROM approval_request r WHERE r.state = 'GRANTED' AND NOT \
                     EXISTS (SELECT 1 FROM approval a WHERE a.request_id = r.request_id)"
                ),
                0,
                "{name}: no grant without its approval"
            );
            let event = match case.scenario {
                Scenario::Grant | Scenario::EndpointGrant => "approval.granted",
                Scenario::Deny | Scenario::EndpointDeny => "approval.denied",
                _ => "approval.expired",
            };
            assert_eq!(approval_events_of(fx, event), d, "{name}: audited once");
            // Decided again after the restart: once only, and never for the
            // run the restart ended -- through the endpoint's own path for
            // its cases, as an approver whose answer was lost would retry.
            if matches!(
                case.scenario,
                Scenario::EndpointGrant | Scenario::EndpointDeny
            ) {
                let hash = fx.one("SELECT binding_sha256 FROM approval_request");
                let retried = fx
                    .authority()
                    .serve_approver(
                        ApproverPrincipal::kernel_reported(APPROVER),
                        &approverp::Request::Decide {
                            request_id: approverp::RequestId::new(&request).unwrap(),
                            binding_sha256: approverp::Digest::new(&hash).unwrap(),
                            decision: approverp::Verdict::Approve,
                        },
                    )
                    .unwrap();
                let code = if case.durable {
                    approverp::RefusalCode::NotPending
                } else {
                    approverp::RefusalCode::RunEnded
                };
                assert_eq!(retried, approverp::Response::Refused(code), "{name}");
            } else {
                let again = fx
                    .authority()
                    .decide_approval(&request, grant(APPROVER))
                    .unwrap();
                assert_eq!(again, Err(not_pending(case.durable)), "{name}");
            }
            let approvals = i64::from(
                case.durable && matches!(case.scenario, Scenario::Grant | Scenario::EndpointGrant),
            );
            assert_eq!(
                fx.count("SELECT count(*) FROM approval"),
                approvals,
                "{name}"
            );
        }
        Scenario::Revoke => {
            let approval = fx.one("SELECT approval_id FROM approval");
            let state = if case.durable { "REVOKED" } else { "OPEN" };
            assert_eq!(fx.approval(&approval), (0, state.to_owned()), "{name}");
            assert_eq!(approval_events_of(fx, "approval.revoked"), d, "{name}");
            assert_eq!(
                refused(&fx.answered(&run, "k1", &launch())),
                R::UnknownRun,
                "{name}"
            );
            assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0, "{name}");
        }
        Scenario::Expiry => {
            let approval = fx.one("SELECT approval_id FROM approval");
            let state = if case.durable { "EXPIRED" } else { "OPEN" };
            assert_eq!(fx.approval(&approval), (0, state.to_owned()), "{name}");
            let high = fx.count("SELECT high_water_ms FROM approval_clock");
            let instant = fx.count("SELECT not_after_ms FROM approval");
            assert_eq!(high >= instant, case.durable, "{name}: the clock's floor");
            // This process's clock is before the instant: an expiry once
            // committed stays, and an OPEN row of a fenced run spends nothing.
            assert_eq!(
                refused(&fx.answered(&run, "k2", &launch())),
                R::UnknownRun,
                "{name}"
            );
            assert_eq!(fx.approval(&approval).1, state, "{name}: not revived");
            assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0, "{name}");
        }
        Scenario::EndpointRevoke => {
            // M6.3.1: revoked exactly when committed, by its grantor, once;
            // never spent; a retry -- an approver whose answer was lost --
            // revokes it at most once in all.
            let approval = fx.one("SELECT approval_id FROM approval");
            let state = if case.durable { "REVOKED" } else { "OPEN" };
            assert_eq!(fx.approval(&approval), (0, state.to_owned()), "{name}");
            assert_eq!(approval_events_of(fx, "approval.revoked"), d, "{name}");
            if case.durable {
                let records = crate::state::read_audit_log(&fx.state().join("audit.log")).unwrap();
                let revoked = records
                    .iter()
                    .find(|r| r.event() == "approval.revoked")
                    .unwrap();
                assert_eq!(revoked.text("revoker"), Some("uid:2001"), "{name}");
                assert_eq!(revoked.text("approver"), Some("uid:2001"), "{name}");
            }
            assert_eq!(
                refused(&fx.answered(&run, "k1", &launch())),
                R::UnknownRun,
                "{name}"
            );
            let request = fx.one("SELECT request_id FROM approval_request");
            let hash = fx.one("SELECT binding_sha256 FROM approval_request");
            let retried = fx
                .authority()
                .serve_approver(
                    ApproverPrincipal::kernel_reported(APPROVER),
                    &approverp::Request::Revoke {
                        request_id: approverp::RequestId::new(&request).unwrap(),
                        approval_id: approverp::Digest::new(&approval).unwrap(),
                        binding_sha256: approverp::Digest::new(&hash).unwrap(),
                    },
                )
                .unwrap();
            if case.durable {
                assert_eq!(
                    retried,
                    approverp::Response::Refused(approverp::RefusalCode::NotRevocable),
                    "{name}"
                );
            } else {
                assert!(
                    matches!(retried, approverp::Response::Revoked(_)),
                    "{name}: {retried:?}"
                );
            }
            assert_eq!(
                approval_events_of(fx, "approval.revoked"),
                1,
                "{name}: once"
            );
            assert_eq!(fx.approval(&approval), (0, "REVOKED".to_owned()), "{name}");
            assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0, "{name}");
        }
        Scenario::Repetition => {
            // M6.3.1: the fault exactly when committed, once; a restart --
            // which reaps the run either way -- fabricates none; the
            // denial retried changes nothing; the environment is ended and
            // nothing is redispatched.
            let faults = fx.count("SELECT count(*) FROM run_fault");
            assert_eq!(faults, d, "{name}");
            assert_eq!(
                fx.one("SELECT state FROM run ORDER BY run_id LIMIT 1"),
                "REAPED"
            );
            let faulted = fx.events().iter().filter(|e| *e == "run.faulted").count();
            assert_eq!(i64::try_from(faulted).unwrap(), d, "{name}: audited once");
            assert_eq!(approval_events_of(fx, "approval.denied"), 2 + d, "{name}");
            let third = fx.one(
                "SELECT request_id FROM approval_request ORDER BY requested_ms DESC, rowid DESC \
                 LIMIT 1",
            );
            let hash = fx.one("SELECT binding_sha256 FROM approval_request LIMIT 1");
            let retried = fx
                .authority()
                .serve_approver(
                    ApproverPrincipal::kernel_reported(APPROVER),
                    &approverp::Request::Decide {
                        request_id: approverp::RequestId::new(&third).unwrap(),
                        binding_sha256: approverp::Digest::new(&hash).unwrap(),
                        decision: approverp::Verdict::Deny,
                    },
                )
                .unwrap();
            let code = if case.durable {
                approverp::RefusalCode::NotPending
            } else {
                approverp::RefusalCode::RunEnded
            };
            assert_eq!(retried, approverp::Response::Refused(code), "{name}");
            assert_eq!(
                fx.count("SELECT count(*) FROM run_fault"),
                d,
                "{name}: none fabricated"
            );
            assert_eq!(
                fx.count("SELECT count(*) FROM environment WHERE state IN ('READY', 'PREPARING')"),
                0,
                "{name}: the environment ended"
            );
            if case.durable {
                assert_eq!(
                    fx.count("SELECT count(*) FROM environment WHERE failure = 'REPETITION'"),
                    1,
                    "{name}: ended by its fault"
                );
            }
            assert_eq!(
                refused(&fx.answered(&run, "k4", &launch())),
                R::UnknownRun,
                "{name}"
            );
            assert!(
                fx.fake.asked_for("workload.start").is_empty(),
                "{name}: redispatched"
            );
        }
        Scenario::RateWindow => {
            // M6.3.1: the window's requests are the store's own rows, kept
            // exactly; the clock's floor is not below them; the old run is
            // fenced and asks nothing; a new run has its own allowance.
            let high = fx.count("SELECT high_water_ms FROM approval_clock");
            let latest = fx.count("SELECT max(requested_ms) FROM approval_request");
            assert!(high >= latest, "{name}: the clock's floor");
            assert_eq!(
                approval_events_of(fx, "approval.requested"),
                RATE_BEFORE + d,
                "{name}"
            );
            assert_eq!(
                refused(&fx.answered(&run, "again", &call(FIXTURE, &["--again"]))),
                R::UnknownRun,
                "{name}"
            );
            assert_eq!(
                fx.count("SELECT count(*) FROM approval_request"),
                RATE_BEFORE + d,
                "{name}: the stale run asked nothing"
            );
            let fresh = ready_run(fx, "r2");
            denied(&fx.answered(&fresh, "new", &call(FIXTURE, &["--new"])));
            assert_eq!(
                fx.count(&format!(
                    "SELECT count(*) FROM approval_request WHERE run_id = '{}'",
                    fresh.as_str()
                )),
                1,
                "{name}: a new run's own allowance"
            );
        }
        Scenario::Migration => unreachable!("handled above"),
    }
    "refused"
}

/// The recovery's evidence line, canonical JSON, printed only after every
/// assertion above held. The supervisor adds what it observed of the crash
/// child -- the handshake and the signal -- and accepts neither alone.
fn crash_evidence(case: CrashCase, left: &Left, fenced: &str) {
    use dwk_proto::json::{Number, Object, Value, to_canonical_string};
    let point = case.point.letter().to_string();
    let mut fields = Object::new();
    for (key, value) in [
        ("suite", "authority-approval-registry-crash"),
        ("case", case.name),
        ("point", point.as_str()),
        ("audit", "verified"),
        ("fenced", fenced),
    ] {
        fields
            .insert(key.to_owned(), Value::String(value.to_owned()))
            .unwrap();
    }
    fields
        .insert("durable".to_owned(), Value::Bool(case.durable))
        .unwrap();
    for (key, value) in [
        ("version", left.version),
        ("requests", left.requests),
        ("approvals", left.approvals),
        ("uses", left.uses),
        ("intents", left.intents),
        ("charges", left.charges),
        ("launched", left.launched),
        ("count", 1),
    ] {
        fields
            .insert(key.to_owned(), Value::Number(Number::Int(value)))
            .unwrap();
    }
    println!(
        "APPROVAL-CRASH-EVIDENCE {}",
        to_canonical_string(&Value::Object(fields))
    );
}

// ---------------------------------------------------------------------------
// M6.2.1: drift, scope and A2, end to end on the sandboxed route.
// ---------------------------------------------------------------------------

#[test]
fn m6_2_1_an_approved_command_never_widens_to_another_argv() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    let approved = call(FIXTURE, &["--a", "--b"]);
    denied(&fx.answered(&run, "k0", &approved));
    let request = fx.pending().remove(0);
    let approval = fx
        .authority()
        .decide_approval(&request, grant(APPROVER))
        .unwrap()
        .unwrap()
        .unwrap();
    let bound = fx.one("SELECT binding_sha256 FROM approval_request");
    let variants = [
        ("a changed value", call(FIXTURE, &["--a", "--c"])),
        ("reordered", call(FIXTURE, &["--b", "--a"])),
        ("an added argument", call(FIXTURE, &["--a", "--b", "--c"])),
        ("a removed argument", call(FIXTURE, &["--a"])),
        ("no argument", call(FIXTURE, &[])),
    ];
    for (n, (what, variant)) in variants.iter().enumerate() {
        let (_, reason, _) = denied(&fx.answered(&run, &format!("v{n}"), variant));
        assert_eq!(reason, ProcessDecisionReason::ApprovalRequired, "{what}");
        assert_eq!(fx.approval(&approval), (0, "OPEN".to_owned()), "{what}");
    }
    // Each variant is its own binding, asked for apart; none is the approved.
    let pending = fx.strings("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
    assert_eq!(pending.len(), variants.len());
    assert!(pending.iter().all(|hash| *hash != bound));
    // The exact approved command spends its one use.
    assert!(ran_or_denied(&fx.ran(&run, "k1", &approved)));
    assert_eq!(fx.approval(&approval), (1, "EXHAUSTED".to_owned()));
    approval_evidence("argv-drift-each-form", "5-refused+exact-spent");
}

#[test]
fn m6_2_1_the_same_binding_through_another_connection_of_the_principal_spends_nothing() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    // The same uid on another connection: another holder, not the lease's.
    let other = fx
        .authority()
        .connect(AuthenticatedSubject::unix_uid(RUNTIME));
    let message = fx.message(
        &run,
        5,
        "direwolf.tool.invoke",
        Some("k1"),
        &format!(r#"{{"process_exec":{}}}"#, launch()),
    );
    let body = match fx.authority().dispatch_parkable(&other, &message).unwrap() {
        Dispatched::Answer(body) => body,
        Dispatched::Parked(_) => panic!("parked"),
    };
    assert_eq!(refused(&body), R::StaleEpoch, "not the lease's holder");
    assert_eq!(fx.approval(&approval), (0, "OPEN".to_owned()));
    // The holder's own launch of the same call spends it.
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    assert_eq!(fx.approval(&approval), (1, "EXHAUSTED".to_owned()));
    approval_evidence("another-connection-refused", "stale-epoch");
}

#[test]
fn m6_2_1_a_lease_taken_over_after_it_expired_leaves_the_approval_unspent() {
    let mut fx = approval_fixture(3);
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    fx.clock.advance(DEFAULT_LEASE_TTL_MS + 1);
    let session = fx.session.clone();
    let taker = fx
        .authority()
        .connect(AuthenticatedSubject::unix_uid(RUNTIME));
    let Reply::Done(epoch) = fx.authority().acquire_lease(&taker, &session).unwrap() else {
        panic!("a takeover of an expired lease")
    };
    // The old holder is fenced at its epoch.
    assert_eq!(refused(&fx.answered(&run, "k1", &launch())), R::StaleEpoch);
    // The new holder does not hold the old tenure's run.
    fx.caller = Some(taker);
    fx.epoch = epoch;
    assert_eq!(refused(&fx.answered(&run, "k2", &launch())), R::UnknownRun);
    assert_eq!(fx.approval(&approval), (0, "OPEN".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0);
    approval_evidence("lease-takeover-refused", "stale-epoch+unknown-run");
}

#[test]
fn m6_2_1_no_scope_but_exact_action_creates_any_authority() {
    for scope in [
        "executable_and_argv",
        "path_set",
        "path_subtree",
        "host_and_methods",
        "credential_use",
    ] {
        let mut fx = Fixture::new(scoped_policy(scope, 3, "10m"));
        fx.attach(IMAGE);
        assert!(fx.authority().attach_approvers(&[APPROVER]));
        let run = ready_run(&mut fx, "r1");
        let (_, reason, _) = denied(&fx.answered(&run, "k1", &launch()));
        assert_eq!(reason, ProcessDecisionReason::ApprovalRequired, "{scope}");
        assert_eq!(
            fx.count("SELECT count(*) FROM approval_request"),
            0,
            "{scope}"
        );
        assert_eq!(fx.count("SELECT count(*) FROM approval"), 0, "{scope}");
        assert!(fx.fake.asked_for("workload.start").is_empty(), "{scope}");
    }
    approval_evidence("unsupported-scopes-no-authority", "5-scopes-no-request");
}

/// A2 file operations under `REQUIRE_APPROVAL` (ADR-0078 §1: decided on the
/// host, and a deletion besides). **Not** a shipped pack.
fn file_approval_policy() -> PolicySet {
    PolicySet {
        profile: "m621".to_owned(),
        sources: vec![PolicySource {
            name: "m621.toml".to_owned(),
            text: r#"schema_version = 1

[meta]
name = "m621"

[[rule]]
id = "approve-writes"
effect = "REQUIRE_APPROVAL"
reason = "SENSITIVE_PATH"
when.verb = "fs.write"
approval.scope = "exact_action"
approval.ttl = "10m"
approval.max_uses = 1

[[rule]]
id = "approve-deletes"
effect = "REQUIRE_APPROVAL"
reason = "DESTRUCTIVE_IN_WORKSPACE"
when.verb = "fs.delete"
approval.scope = "path_set"
approval.ttl = "10m"
approval.max_uses = 1

[[rule]]
id = "allow-sandbox-exec"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"
"#
            .to_owned(),
        }],
    }
}

#[test]
fn m6_2_1_a_file_operation_needing_an_approval_is_a2_and_asks_for_nothing() {
    let declared: Vec<&str> = super::workspace::WRITES
        .iter()
        .copied()
        .chain(["fs.delete:*"])
        .collect();
    let mut fx = Fixture::with_declared(file_approval_policy(), None, &declared);
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = fx.run("r1", &declared);
    std::fs::write(fx.scratch.path().join("ws").join("old.txt"), b"x").unwrap();
    for (key, call) in [
        ("w1", super::workspace::write("/workspace/new.txt")),
        (
            "d1",
            r#"{"fs_delete":{"path":"/workspace/old.txt"}}"#.to_owned(),
        ),
    ] {
        let body = fx.tool(&run, key, &call);
        assert!(matches!(body, DwkpBody::ToolDeniedV2(_)), "{key}: {body:?}");
    }
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM approval"), 0);
    assert!(fx.fake.asked_for("fs.write").is_empty());
    assert!(fx.fake.asked_for("fs.delete").is_empty());
    assert!(fx.scratch.path().join("ws").join("old.txt").exists());
    approval_evidence("a2-file-operations-not-requested", "write+delete-denied");
}

#[test]
fn m6_2_1_a_matching_hash_alone_is_never_authority_and_the_schema_is_fixed() {
    let mut fx = approval_fixture(1);
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k0", &launch()));
    let genuine = fx.pending().remove(0);
    // The genuine request denied; a forged one under the same hash with other
    // bytes, granted by an approver in the set -- rows no guard would write.
    let denial = ApproverDecision::Deny {
        approver: AuthenticatedSubject::unix_uid(APPROVER),
    };
    assert_eq!(
        fx.authority().decide_approval(&genuine, denial).unwrap(),
        Ok(None)
    );
    let db = fx.db();
    let copy = |id: &str, schema: &str, bytes: &[u8]| {
        db.execute(
            "INSERT INTO approval_request (request_id, run_id, session_id, requester, epoch, \
             incarnation, idempotency_key, binding_schema, binding_sha256, binding, scope, ttl_s, \
             max_uses, assurance_required, policy_revision, rule_id, requested_ms, not_after_ms, \
             state, decided_ms) SELECT ?1, run_id, session_id, requester, epoch, incarnation, \
             idempotency_key, ?2, binding_sha256, ?3, scope, ttl_s, max_uses, \
             assurance_required, policy_revision, rule_id, requested_ms, not_after_ms, \
             'PENDING', NULL FROM approval_request WHERE request_id = ?4",
            rusqlite::params![id, schema, bytes, genuine],
        )
    };
    // Another binding schema is refused by the table itself.
    assert!(
        copy(&"9".repeat(64), "direwolf.approval.binding.v2", b"{}").is_err(),
        "another binding schema"
    );
    let forged = "8".repeat(64);
    copy(
        &forged,
        "direwolf.approval.binding.v1",
        b"{\"forged\":true}",
    )
    .unwrap();
    db.execute(
        "INSERT INTO approval (approval_id, request_id, approver, channel, assurance, \
         granted_ms, not_after_ms, max_uses, uses, state) VALUES \
         (?1, ?2, 'uid:2001', 'APPROVER_ENDPOINT', 'A1', ?3, ?4, 1, 0, 'OPEN')",
        rusqlite::params![
            "7".repeat(64),
            forged,
            i64::try_from(START_MS).unwrap(),
            i64::try_from(START_MS + 600_000).unwrap()
        ],
    )
    .unwrap();
    db.execute(
        "UPDATE approval_request SET state = 'GRANTED', decided_ms = ?2 WHERE request_id = ?1",
        rusqlite::params![forged, i64::try_from(START_MS).unwrap()],
    )
    .unwrap();
    drop(db);
    // The launch's binding hashes to the forged row's hash; its bytes are
    // not the forged row's: nothing is spent, nothing runs.
    assert!(!ran_or_denied(&fx.answered(&run, "k1", &launch())));
    assert_eq!(fx.approval(&"7".repeat(64)), (0, "OPEN".to_owned()));
    assert!(fx.fake.asked_for("workload.start").is_empty());
    approval_evidence("hash-is-not-authority", "bytes-compared+schema-fixed");
}

#[test]
fn m6_2_1_an_obligation_the_launch_cannot_keep_asks_for_nothing_and_a_kept_one_is_bound() {
    let obligated = |obligation: &str| {
        let mut policy = approval_policy(1, "10m");
        let text = &mut policy.sources[0].text;
        let marker = "reason = \"SENSITIVE_PATH\"\n";
        assert!(text.contains(marker));
        *text = text.replacen(
            marker,
            &format!("{marker}obligations = [\"{obligation}\"]\n"),
            1,
        );
        policy
    };
    // Half a byte a stream is no bound a launch can keep.
    let mut fx = Fixture::new(obligated("max_output_bytes=1"));
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = ready_run(&mut fx, "r1");
    denied(&fx.answered(&run, "k1", &launch()));
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 0);
    // A bound it can keep is in the binding, and the approval spends under it.
    let mut fx = Fixture::new(obligated("max_output_bytes=64"));
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = ready_run(&mut fx, "r1");
    let approval = fx.requested_and_granted(&run, "k0");
    let binding: Vec<u8> = fx
        .db()
        .query_row("SELECT binding FROM approval_request", [], |row| row.get(0))
        .unwrap();
    assert!(
        String::from_utf8(binding)
            .unwrap()
            .contains("max_output_bytes"),
        "the kept obligation is bound"
    );
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    assert_eq!(fx.approval(&approval), (1, "EXHAUSTED".to_owned()));
    approval_evidence("obligations-unkept-refused-kept-bound", "no-request+bound");
}

// ---------------------------------------------------------------------------
// M6.6 (ADR-0086): a genuine A1 approval is never a host approval.
// ---------------------------------------------------------------------------

/// The host route's `process.exec` of `executable` with `args`, in the run's
/// workspace.
fn host_launch(executable: &str, args: &[&str], key: &str) -> crate::state::ProcessRequest {
    use dwk_proto::dwkp::procops::{ProcessArgs, ProcessExecCall, ToolCallV3};
    use dwk_proto::wire::scalar::{HostPath, IdempotencyKey, ProcessArg, WorkspacePath};
    let args = args
        .iter()
        .map(|a| ProcessArg::new((*a).to_owned()).unwrap())
        .collect();
    let call = ToolCallV3 {
        fs_read: None,
        fs_list: None,
        fs_search: None,
        fs_stat: None,
        fs_write: None,
        fs_patch: None,
        fs_move: None,
        fs_delete: None,
        process_exec: Some(ProcessExecCall {
            executable: HostPath::new(executable.to_owned()).unwrap(),
            args: ProcessArgs::new(args).unwrap(),
            cwd: Some(WorkspacePath::new("/workspace".to_owned()).unwrap()),
        }),
        process_status: None,
        process_kill: None,
    };
    crate::state::ProcessRequest::new(call, Some(IdempotencyKey::new(key.to_owned()).unwrap()))
        .unwrap()
}

#[test]
fn m6_6_a_genuine_a1_approval_never_authorises_the_host_launch() {
    // The registry's own policy, with every host launch allowed, and the
    // operator's opt-in: everything a host launch needs but A2.
    let mut policy = approval_policy(2, "10m");
    let text = &mut policy.sources[0].text;
    let default = "[[rule]]\nid = \"default\"";
    assert_eq!(text.matches(default).count(), 1);
    *text = text.replace(
        default,
        "[[rule]]\nid = \"allow-host-exec\"\neffect = \"ALLOW\"\nwhen.verb = \"process.exec\"\n\
         when.environment = \"host\"\n\n[[rule]]\nid = \"default\"",
    );
    let mut fx = Fixture::with(policy, None);
    fx.config.flags = crate::state::ConfigFlags {
        security_allow_host_execution: true,
    };
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = ready_run(&mut fx, "r1");
    // A genuine approval: requested by a denied sandboxed launch, decided by
    // an approver of the set at A1, on the registry's one decision path.
    let _approval = fx.requested_and_granted(&run, "k0");
    let open =
        "SELECT count(*) FROM approval WHERE assurance = 'A1' AND state = 'OPEN' AND uses = 0";
    assert_eq!(fx.count(open), 1);
    // The same executable name and argv, on the host: the floor asks for A2,
    // and nothing verifies A2. No promotion, no use, no intent, no start.
    let request = host_launch("/usr/bin/true", &["--approved"], "h1");
    let (caller, session, epoch) = (fx.caller.unwrap(), fx.session.clone(), fx.epoch);
    let reply = fx
        .authority()
        .process_invoke(&caller, &session, &run, epoch, &request)
        .unwrap();
    let crate::state::ProcessReply::Denied(plan) = &reply else {
        panic!("denied: {reply:?}")
    };
    assert_eq!(
        plan.action().floor(),
        crate::state::process::Floor::AssuranceUnavailable
    );
    assert_eq!(
        plan.action().reason(),
        ProcessDecisionReason::ApprovalRequired
    );
    assert!(plan.action().policy_satisfied());
    assert_eq!(fx.count(open), 1, "the A1 approval is not spent");
    for sql in [
        "SELECT count(*) FROM approval_use",
        "SELECT count(*) FROM process_invocation",
        "SELECT count(*) FROM tool_process",
        "SELECT count(*) FROM standing_grant_use",
        "SELECT count(*) FROM approval WHERE assurance = 'A2'",
    ] {
        assert_eq!(fx.count(sql), 0, "{sql}");
    }
    assert_eq!(
        fx.count("SELECT count(*) FROM approval_request"),
        1,
        "the host launch asked for nothing"
    );
    assert!(fx.fake.asked_for("process.start").is_empty());
    // The approval was genuine: its own sandboxed launch spends it.
    assert!(ran_or_denied(&fx.ran(&run, "k1", &launch())));
    assert_eq!(
        fx.count("SELECT count(*) FROM approval WHERE assurance = 'A1' AND uses = 1"),
        1
    );
    let case = "m6-6-genuine-a1-approval-not-host";
    let outcome = "host-ASSURANCE_UNAVAILABLE-a1-unspent-then-spent-in-sandbox";
    println!(
        "PROC-EVIDENCE {{\"suite\":\"authority-process\",\"case\":\"{case}\",\
         \"outcome\":\"{outcome}\",\"count\":1}}"
    );
}
