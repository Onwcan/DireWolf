//! M6.3.1 (ADR-0082, Proposed): approval fatigue and revocation on the real
//! authority and store -- the per-run request rate, the repetition fault that
//! ends a run on a binding's third explicit denial, and the grantor's
//! `approver.revoke` -- through `Authority::serve_approver` on real
//! transactions and, for the `end-to-end-fake-broker` cases, through the real
//! approver endpoint and worker on a real socket. The route tests' fake
//! broker runs nothing, so no containment is claimed here; the approver set
//! is attached by the test (`attach_approvers`, test builds only). Genuine
//! identities and a real OCI environment are the hosted evidence's
//! (`tests/transport_approver.rs`, `tests/sandbox_workload.rs`).
//!
//! Each `HARDENING-EVIDENCE` line is printed only after the assertions before
//! it held; `make approval-hardening-evidence` requires every case once, at
//! its level.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::sync::Barrier;

use dwk_proto::approverp::{
    Digest, Outcome, RefusalCode, Request, RequestId, RequestState, Response, Verdict,
};

use super::*;
use crate::state::Clock as _;
use crate::state::approvals::{
    self, ApproverDecision, MAX_DENIALS_PER_BINDING, MAX_REQUESTS_PER_WINDOW,
    REQUEST_RATE_WINDOW_MS,
};
use crate::state::interleave::{Hold, until};
use crate::state::{ApproverPrincipal, AuthorityError, CallerContext, DEFAULT_LEASE_TTL_MS};
use dwk_proto::dwkp::DwkpMessage;

/// The operator's approvers in these tests: never a runtime's uid.
const APPROVER: u32 = 2001;
const OTHER_APPROVER: u32 = 2002;

const COMPONENT: &str = "component";
const E2E: &str = "end-to-end-fake-broker";

/// One line of the M6.3.1 evidence, after its assertions.
fn evidence(case: &str, outcome: &str, level: &str) {
    println!(
        "HARDENING-EVIDENCE {{\"suite\":\"authority-approval-hardening\",\"case\":\"{case}\",\"outcome\":\"{outcome}\",\"level\":\"{level}\",\"count\":1}}"
    );
}

/// A sandboxed launch of the fixture needs an approval: exact action, this
/// TTL and use limit. **Not** a shipped pack.
fn policy(max_uses: u32, ttl: &str) -> PolicySet {
    PolicySet {
        profile: "m631".to_owned(),
        sources: vec![PolicySource {
            name: "m631.toml".to_owned(),
            text: format!(
                r#"schema_version = 1

[meta]
name = "m631"

[[rule]]
id = "approve-fixture"
effect = "REQUIRE_APPROVAL"
reason = "SENSITIVE_PATH"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["fixture"]
approval.scope = "exact_action"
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

fn fixture_with(max_uses: u32, ttl: &str, hook: Option<CrashHook>, runtime: u32) -> Fixture {
    let mut fx = Fixture::with_declared_in_as(
        Scratch::new("hardening-route"),
        policy(max_uses, ttl),
        hook,
        DECLARED,
        runtime,
    );
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    fx
}

fn fixture() -> Fixture {
    fixture_with(1, "10m", None, 1000)
}

fn ready(fx: &mut Fixture, key: &str) -> RunId {
    let run = fx.run(key, &[GRANT]);
    fx.ready(&run);
    run
}

fn launch() -> String {
    call(FIXTURE, &["--approved"])
}

/// The `n`th of a run's distinct actions: another argv, another binding.
fn distinct(n: usize) -> String {
    call(FIXTURE, &[&format!("--n{n}")])
}

fn serve(fx: &mut Fixture, as_uid: u32, request: &Request) -> Response {
    fx.authority()
        .serve_approver(ApproverPrincipal::kernel_reported(as_uid), request)
        .unwrap()
}

fn requests(fx: &Fixture) -> i64 {
    fx.count("SELECT count(*) FROM approval_request")
}

fn newest_request(fx: &Fixture) -> String {
    fx.one("SELECT request_id FROM approval_request ORDER BY requested_ms DESC, rowid DESC LIMIT 1")
}

fn stored(fx: &Fixture, request: &str) -> (String, String) {
    fx.db()
        .query_row(
            "SELECT state, binding_sha256 FROM approval_request WHERE request_id = ?1",
            [request],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

fn decide_request(request: &str, hash: &str, verdict: Verdict) -> Request {
    Request::Decide {
        request_id: RequestId::new(request).unwrap(),
        binding_sha256: Digest::new(hash).unwrap(),
        decision: verdict,
    }
}

fn decide(fx: &mut Fixture, as_uid: u32, request: &str, verdict: Verdict) -> Response {
    let (_, hash) = stored(fx, request);
    serve(fx, as_uid, &decide_request(request, &hash, verdict))
}

/// The approval `request`'s grant recorded.
fn approval_of(fx: &Fixture, request: &str) -> String {
    fx.db()
        .query_row(
            "SELECT approval_id FROM approval WHERE request_id = ?1",
            [request],
            |row| row.get(0),
        )
        .unwrap()
}

/// The approval's `(uses, state, ended_reason)`.
fn approval(fx: &Fixture, approval: &str) -> (i64, String, Option<String>) {
    fx.db()
        .query_row(
            "SELECT uses, state, ended_reason FROM approval WHERE approval_id = ?1",
            [approval],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

/// The revocation of `request`'s approval, its echoes as stored.
fn revoke_request(fx: &Fixture, request: &str) -> Request {
    let (_, hash) = stored(fx, request);
    Request::Revoke {
        request_id: RequestId::new(request).unwrap(),
        approval_id: Digest::new(approval_of(fx, request)).unwrap(),
        binding_sha256: Digest::new(hash).unwrap(),
    }
}

/// `as_uid` revokes `request`'s approval, echoing it as stored.
fn revoke(fx: &mut Fixture, as_uid: u32, request: &str) -> Response {
    let revoke = revoke_request(fx, request);
    serve(fx, as_uid, &revoke)
}

/// A launch denied for want of an approval, then granted by `APPROVER`:
/// the request.
fn requested_and_granted(fx: &mut Fixture, run: &RunId, key: &str, launch: &str) -> String {
    let (_, reason, _) = denied(&fx.answered(run, key, launch));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    let request = newest_request(fx);
    assert!(matches!(
        decide(fx, APPROVER, &request, Verdict::Approve),
        Response::Decided(_)
    ));
    request
}

/// A launch denied for want of an approval; its request is the newest.
fn asked(fx: &mut Fixture, run: &RunId, key: &str, launch: &str) {
    let (_, reason, _) = denied(&fx.answered(run, key, launch));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
}

/// Move the clock on by `ms`, the lease kept alive by heartbeats.
fn tick(fx: &mut Fixture, mut ms: u64) {
    while ms > 0 {
        let (caller, session, epoch) = (fx.caller.unwrap(), fx.session.clone(), fx.epoch);
        let beat = fx.authority().heartbeat(&caller, &session, epoch).unwrap();
        assert!(matches!(beat, Reply::Done(())), "{beat:?}");
        let step = ms.min(DEFAULT_LEASE_TTL_MS >> 1);
        fx.clock.advance(step);
        ms -= step;
    }
}

fn run_state(fx: &Fixture, run: &RunId) -> String {
    fx.one(&format!(
        "SELECT state FROM run WHERE run_id = '{}'",
        run.as_str()
    ))
}

fn records(fx: &Fixture, kind: &str) -> Vec<crate::state::AuditRecord> {
    crate::state::read_audit_log(&fx.state().join("audit.log"))
        .unwrap()
        .into_iter()
        .filter(|r| r.event() == kind)
        .collect()
}

fn refused_launch(body: &DwkpBody) -> bool {
    matches!(body, DwkpBody::ToolRefusedV5(_))
}

fn ran(body: &DwkpBody) -> bool {
    matches!(body, DwkpBody::ToolResultV5(_))
}

/// A launch dispatched on its own handle, parked or not, to its end.
fn launched(handle: &mut Authority, caller: &CallerContext, message: &DwkpMessage) -> DwkpBody {
    match handle.dispatch_parkable(caller, message).unwrap() {
        Dispatched::Answer(body) => body,
        Dispatched::Parked(mut parked) => (0..1000)
            .find_map(|_| handle.resume(&mut parked).unwrap())
            .expect("a parked launch ends"),
    }
}

fn invoke(fx: &Fixture, run: &RunId, key: &str, call: &str) -> DwkpMessage {
    fx.message(
        run,
        5,
        "direwolf.tool.invoke",
        Some(key),
        &format!(r#"{{"process_exec":{call}}}"#),
    )
}

/// A handle that waits for the store's write lock as long as a contended
/// test needs: the property is which contenders win, not how long one waits.
fn patient(fx: &mut Fixture) -> Authority {
    let handle = fx.authority().handle().unwrap();
    handle
        .conn
        .busy_timeout(std::time::Duration::from_secs(120))
        .unwrap();
    handle
}

// ---------------------------------------------------------------------------
// The per-run request rate (ADR-0082 §2).
// ---------------------------------------------------------------------------

#[test]
fn m6_3_1_the_rate_counts_every_binding_and_every_answered_request() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    // One binding asked twenty times, and one key replayed: one request.
    for n in 0..20 {
        asked(&mut fx, &run, &format!("same-{n}"), &launch());
    }
    let _ = fx.answered(&run, "same-0", &launch());
    assert_eq!(requests(&fx), 1, "deduplicated");
    evidence("rate-identical-binding-deduplicated", "1-for-21", COMPONENT);
    // Distinct bindings, as fast as they can be asked: the run's sixteen.
    for n in 1..MAX_REQUESTS_PER_WINDOW {
        asked(
            &mut fx,
            &run,
            &format!("d-{n}"),
            &distinct(usize::try_from(n).unwrap()),
        );
    }
    assert_eq!(requests(&fx), MAX_REQUESTS_PER_WINDOW);
    // Every one answered at once -- approved or denied, once each: nothing
    // waits, and still nothing more is recorded in the window.
    let ids = fx
        .db()
        .prepare("SELECT request_id FROM approval_request ORDER BY rowid")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<String>>>()
        .unwrap();
    for (n, id) in ids.iter().enumerate() {
        let verdict = if n % 2 == 0 {
            Verdict::Approve
        } else {
            Verdict::Deny
        };
        assert!(matches!(
            decide(&mut fx, APPROVER, id, verdict),
            Response::Decided(_)
        ));
    }
    assert_eq!(
        fx.count("SELECT count(*) FROM approval_request WHERE state = 'PENDING'"),
        0
    );
    assert_eq!(
        run_state(&fx, &run),
        "ACTIVE",
        "one denial per binding faults nothing"
    );
    let audited = records(&fx, "approval.requested").len();
    for n in 100..110 {
        asked(&mut fx, &run, &format!("more-{n}"), &distinct(n));
    }
    assert_eq!(requests(&fx), MAX_REQUESTS_PER_WINDOW, "the window is full");
    assert_eq!(records(&fx, "approval.requested").len(), audited);
    assert_eq!(listed_waiting(&mut fx), 0);
    evidence("rate-distinct-bindings-bounded", "16-of-26", COMPONENT);
    evidence(
        "rate-answered-requests-still-count",
        "decided-16-then-refused",
        COMPONENT,
    );
    evidence(
        "rate-refusal-records-nothing",
        "denied-as-before",
        COMPONENT,
    );
}

fn listed_waiting(fx: &mut Fixture) -> u16 {
    match serve(fx, APPROVER, &Request::List) {
        Response::Listed(listed) => listed.waiting.get(),
        other => panic!("not listed: {other:?}"),
    }
}

#[test]
fn m6_3_1_an_expired_request_frees_nothing_and_the_window_ends_exactly() {
    // A 30-second request window, so the sixteen expire inside the minute.
    let mut fx = fixture_with(1, "30s", None, 1000);
    let run = ready(&mut fx, "r1");
    let start = fx.clock.now_ms();
    for n in 0..usize::try_from(MAX_REQUESTS_PER_WINDOW).unwrap() {
        asked(&mut fx, &run, &format!("d-{n}"), &distinct(n));
    }
    let instants = fx.count("SELECT count(DISTINCT requested_ms) FROM approval_request");
    assert_eq!(instants, 1, "sixteen requests at one instant");
    evidence("rate-same-instant-counted", "16-at-one-ms", COMPONENT);
    // Past their windows -- expired, not one waiting -- and still counted.
    tick(&mut fx, 31_000);
    asked(&mut fx, &run, "late-1", &distinct(100));
    assert_eq!(requests(&fx), MAX_REQUESTS_PER_WINDOW);
    assert_eq!(
        fx.count("SELECT count(*) FROM approval_request WHERE state = 'EXPIRED'"),
        MAX_REQUESTS_PER_WINDOW
    );
    evidence(
        "rate-expired-requests-still-count",
        "expired-16-then-refused",
        COMPONENT,
    );
    // The last instant inside the window, and the first past it.
    tick(&mut fx, REQUEST_RATE_WINDOW_MS - 1 - 31_000);
    assert_eq!(fx.clock.now_ms(), start + REQUEST_RATE_WINDOW_MS - 1);
    asked(&mut fx, &run, "late-2", &distinct(101));
    assert_eq!(
        requests(&fx),
        MAX_REQUESTS_PER_WINDOW,
        "59 999 ms: still inside"
    );
    tick(&mut fx, 1);
    asked(&mut fx, &run, "late-3", &distinct(102));
    assert_eq!(
        requests(&fx),
        MAX_REQUESTS_PER_WINDOW + 1,
        "60 000 ms: past it"
    );
    evidence(
        "rate-window-boundary-exact",
        "59999-refused-60000-recorded",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_the_clock_moving_back_enlarges_no_allowance() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    let start = fx.clock.now_ms();
    for n in 0..usize::try_from(MAX_REQUESTS_PER_WINDOW).unwrap() {
        asked(&mut fx, &run, &format!("d-{n}"), &distinct(n));
        // Answered at once, so none waits: only the rate can refuse below.
        let request = newest_request(&fx);
        assert!(matches!(
            decide(&mut fx, APPROVER, &request, Verdict::Approve),
            Response::Decided(_)
        ));
    }
    let high = fx.count("SELECT high_water_ms FROM approval_clock");
    assert_eq!(u64::try_from(high).unwrap(), start);
    // The host clock an hour back: the registry's clock stays at its mark,
    // and the window with it.
    fx.clock.set(start - 3_600_000);
    asked(&mut fx, &run, "back-1", &distinct(100));
    assert_eq!(requests(&fx), MAX_REQUESTS_PER_WINDOW);
    let after = fx.count("SELECT high_water_ms FROM approval_clock");
    assert_eq!(after, high, "the mark never falls");
    evidence("rate-clock-rollback", "refused-at-the-mark", COMPONENT);
    // Forward again, past the window: the allowance is back.
    fx.clock.set(start);
    tick(&mut fx, REQUEST_RATE_WINDOW_MS);
    asked(&mut fx, &run, "forward-1", &distinct(101));
    assert_eq!(requests(&fx), MAX_REQUESTS_PER_WINDOW + 1);
    evidence(
        "rate-window-reopens-in-time",
        "recorded-past-60s",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_runs_have_their_own_allowances_and_the_pending_bounds_stand() {
    let mut fx = fixture();
    let a = ready(&mut fx, "ra");
    let b = ready(&mut fx, "rb");
    for n in 0..usize::try_from(MAX_REQUESTS_PER_WINDOW).unwrap() {
        asked(&mut fx, &a, &format!("a-{n}"), &distinct(n));
    }
    asked(&mut fx, &a, "a-more", &distinct(100));
    let of = |fx: &Fixture, run: &RunId| {
        fx.count(&format!(
            "SELECT count(*) FROM approval_request WHERE run_id = '{}'",
            run.as_str()
        ))
    };
    assert_eq!(of(&fx, &a), MAX_REQUESTS_PER_WINDOW);
    asked(&mut fx, &b, "b-0", &distinct(0));
    assert_eq!(of(&fx, &b), 1, "another run, another allowance");
    evidence(
        "rate-independent-runs",
        "a-16-refused-b-recorded",
        COMPONENT,
    );
    // A minute on: A's rate allows one more, but its sixteen still wait --
    // the pending bound refuses, independently.
    tick(&mut fx, REQUEST_RATE_WINDOW_MS + 1);
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM approval_request WHERE run_id = '{}' AND state = 'PENDING'",
            a.as_str()
        )),
        MAX_REQUESTS_PER_WINDOW
    );
    asked(&mut fx, &a, "a-later", &distinct(101));
    assert_eq!(
        of(&fx, &a),
        MAX_REQUESTS_PER_WINDOW,
        "sixteen wait: no room"
    );
    evidence(
        "rate-pending-bounds-preserved",
        "rate-open-pending-full",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_concurrent_launches_on_separate_handles_never_pass_the_rate_together() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    let room = usize::try_from(MAX_REQUESTS_PER_WINDOW).unwrap() - 1;
    for n in 0..room {
        asked(&mut fx, &run, &format!("d-{n}"), &distinct(n));
        let request = newest_request(&fx);
        assert!(matches!(
            decide(&mut fx, APPROVER, &request, Verdict::Approve),
            Response::Decided(_)
        ));
    }
    // Fifteen recorded and none waiting: one place left in the window. Two
    // dozen distinct launches race for it, each on its own handle -- the
    // same principal over its own connection.
    let caller = fx.caller.unwrap();
    let contenders = 24;
    let barrier = Arc::new(Barrier::new(contenders));
    let threads: Vec<_> = (0..contenders)
        .map(|n| {
            let message = invoke(&fx, &run, &format!("c-{n}"), &distinct(200 + n));
            let mut handle = patient(&mut fx);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                launched(&mut handle, &caller, &message)
            })
        })
        .collect();
    for thread in threads {
        let body = thread.join().unwrap();
        assert!(matches!(body, DwkpBody::ToolDeniedV5(_)), "{body:?}");
    }
    assert_eq!(requests(&fx), MAX_REQUESTS_PER_WINDOW, "exactly one won");
    evidence("rate-concurrent-handles-bounded", "1-of-24", COMPONENT);
}

// ---------------------------------------------------------------------------
// Repetition (ADR-0082 §3-§4).
// ---------------------------------------------------------------------------

/// Ask for `launch` and deny its request, once.
fn ask_and_deny(fx: &mut Fixture, run: &RunId, key: &str, launch: &str) -> Response {
    asked(fx, run, key, launch);
    let request = newest_request(fx);
    decide(fx, APPROVER, &request, Verdict::Deny)
}

#[test]
fn m6_3_1_a_bindings_third_denial_ends_its_run_and_only_its_run() {
    let mut fx = fixture();
    let a = ready(&mut fx, "ra");
    let b = ready(&mut fx, "rb");
    // B holds an approval of its own, and its environment.
    let granted_b = requested_and_granted(&mut fx, &b, "b-0", &launch());
    let destroyed = fx.fake.asked_for("environment.destroy").len();
    for n in 1..MAX_DENIALS_PER_BINDING {
        assert!(matches!(
            ask_and_deny(&mut fx, &a, &format!("a-{n}"), &launch()),
            Response::Decided(_)
        ));
        assert_eq!(run_state(&fx, &a), "ACTIVE");
    }
    evidence("repetition-two-denials-run-active", "ACTIVE", COMPONENT);
    asked(&mut fx, &a, "a-3", &launch());
    let third = newest_request(&fx);
    let (_, hash) = stored(&fx, &third);
    let answer = decide(&mut fx, APPROVER, &third, Verdict::Deny);
    match answer {
        Response::Decided(decided) => assert_eq!(decided.outcome, Outcome::Denied),
        other => panic!("not decided: {other:?}"),
    }
    assert_eq!(run_state(&fx, &a), "REAPED");
    let (fault, binding, denials, request, faulted): (String, String, i64, String, i64) = fx
        .db()
        .query_row(
            "SELECT fault, binding_sha256, denials, request_id, faulted_ms FROM run_fault \
             WHERE run_id = ?1",
            [a.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        (fault.as_str(), binding.as_str(), denials, request.as_str()),
        (
            "REPETITION",
            hash.as_str(),
            MAX_DENIALS_PER_BINDING,
            third.as_str()
        )
    );
    let ended = fx.count(&format!(
        "SELECT ended_ms FROM run WHERE run_id = '{}'",
        a.as_str()
    ));
    let decided = fx.count(&format!(
        "SELECT decided_ms FROM approval_request WHERE request_id = '{third}'"
    ));
    assert_eq!(
        (faulted, ended),
        (decided, decided),
        "one instant, one transaction"
    );
    evidence(
        "repetition-third-denial-ends-run",
        "REAPED+REPETITION",
        COMPONENT,
    );
    let faults = records(&fx, "run.faulted");
    assert_eq!(faults.len(), 1);
    assert_eq!(faults[0].text("run_id"), Some(a.as_str()));
    assert_eq!(faults[0].text("fault"), Some("REPETITION"));
    assert_eq!(faults[0].text("binding_sha256"), Some(hash.as_str()));
    assert_eq!(faults[0].int("denials"), Some(3));
    assert_eq!(faults[0].text("request_id"), Some(third.as_str()));
    assert_eq!(faults[0].text("approver"), Some("uid:2001"));
    assert_eq!(fx.count("SELECT count(*) FROM run_fault"), 1);
    evidence("repetition-fault-audited-once", "run.faulted-1", COMPONENT);
    // Its environment ended with it: destruction begun in the transaction,
    // performed after it.
    assert_eq!(
        fx.fake.asked_for("environment.destroy").len(),
        destroyed + 1
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM environment WHERE run_id = '{}' AND state = 'DESTROYED' \
             AND failure = 'REPETITION'",
            a.as_str()
        )),
        1
    );
    evidence("repetition-environment-ended", "DESTROYED", COMPONENT);
    // Nothing later uses the ended run's authority: no request, no use.
    let before = (requests(&fx), fx.count("SELECT count(*) FROM workload"));
    assert!(refused_launch(&fx.answered(&a, "a-4", &launch())));
    assert!(refused_launch(&fx.answered(&a, "a-5", &distinct(9))));
    assert_eq!(
        (requests(&fx), fx.count("SELECT count(*) FROM workload")),
        before
    );
    evidence("repetition-later-effects-refused", "refused", COMPONENT);
    // B: untouched -- its run, its lease, its approval, spent now.
    assert_eq!(run_state(&fx, &b), "ACTIVE");
    assert_eq!(
        fx.one("SELECT state FROM session_lease LIMIT 1"),
        "HELD",
        "the lease is not ended"
    );
    assert!(ran(&fx.ran(&b, "b-1", &launch())));
    assert_eq!(approval(&fx, &approval_of(&fx, &granted_b)).0, 1);
    evidence(
        "repetition-unrelated-run-isolated",
        "B-ACTIVE-and-spent",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_only_committed_explicit_denials_of_one_binding_count() {
    let mut fx = fixture_with(1, "10m", None, 1000);
    let run = ready(&mut fx, "r1");
    // Three bindings, each denied once: not repetition.
    for n in 0..3 {
        assert!(matches!(
            ask_and_deny(&mut fx, &run, &format!("x-{n}"), &distinct(n)),
            Response::Decided(_)
        ));
    }
    assert_eq!(run_state(&fx, &run), "ACTIVE");
    evidence(
        "repetition-different-bindings-not-counted",
        "3-bindings-ACTIVE",
        COMPONENT,
    );
    // One binding: two expiries, then every way a decision is not a denial.
    asked(&mut fx, &run, "k-1", &launch());
    tick(&mut fx, 10 * 60 * 1000);
    asked(&mut fx, &run, "k-2", &launch());
    tick(&mut fx, 10 * 60 * 1000);
    asked(&mut fx, &run, "k-3", &launch());
    let request = newest_request(&fx);
    let (_, hash) = stored(&fx, &request);
    assert_eq!(
        serve(
            &mut fx,
            APPROVER,
            &decide_request(&request, &"1".repeat(64), Verdict::Deny)
        ),
        Response::Refused(RefusalCode::BindingMismatch)
    );
    assert_eq!(
        serve(
            &mut fx,
            9_999,
            &decide_request(&request, &hash, Verdict::Deny)
        ),
        Response::Refused(RefusalCode::UnknownApprover)
    );
    assert!(matches!(
        decide(&mut fx, APPROVER, &request, Verdict::Deny),
        Response::Decided(_)
    ));
    // The denial replayed: refused, and counted once.
    assert_eq!(
        decide(&mut fx, APPROVER, &request, Verdict::Deny),
        Response::Refused(RefusalCode::NotPending)
    );
    assert_eq!(
        decide(&mut fx, OTHER_APPROVER, &request, Verdict::Deny),
        Response::Refused(RefusalCode::NotPending)
    );
    let denials_of = |fx: &Fixture| {
        fx.count(&format!(
            "SELECT count(*) FROM approval_request WHERE binding_sha256 = '{hash}' \
             AND state = 'DENIED'"
        ))
    };
    assert_eq!(denials_of(&fx), 1);
    evidence(
        "repetition-replay-not-counted",
        "1-denial-for-3-tries",
        COMPONENT,
    );
    assert!(matches!(
        ask_and_deny(&mut fx, &run, "k-4", &launch()),
        Response::Decided(_)
    ));
    assert_eq!(denials_of(&fx), 2);
    assert_eq!(
        run_state(&fx, &run),
        "ACTIVE",
        "two expiries and two denials"
    );
    evidence(
        "repetition-non-decisions-not-counted",
        "expiry-mismatch-unknown-ignored",
        COMPONENT,
    );
    assert!(matches!(
        ask_and_deny(&mut fx, &run, "k-5", &launch()),
        Response::Decided(_)
    ));
    assert_eq!(run_state(&fx, &run), "REAPED");
    assert_eq!(fx.count("SELECT denials FROM run_fault"), 3);
    evidence(
        "repetition-threshold-is-three-denials",
        "faulted-at-3",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_a_fault_or_a_revocation_outside_an_ending_section_writes_nothing() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    for n in 1..MAX_DENIALS_PER_BINDING {
        ask_and_deny(&mut fx, &run, &format!("k-{n}"), &launch());
    }
    asked(&mut fx, &run, "k-3", &launch());
    let third = newest_request(&fx);
    let deny = ApproverDecision::Deny {
        approver: AuthenticatedSubject::unix_uid(APPROVER),
    };
    let outside = fx
        .authority()
        .transact(|work| approvals::decide(work, &third, deny, None));
    assert!(
        matches!(outside, Err(AuthorityError::Invariant(_))),
        "{outside:?}"
    );
    assert_eq!(stored(&fx, &third).0, "PENDING");
    assert_eq!(run_state(&fx, &run), "ACTIVE");
    assert_eq!(fx.count("SELECT count(*) FROM run_fault"), 0);
    evidence(
        "repetition-ending-section-required",
        "invariant-nothing-written",
        COMPONENT,
    );
    // A revocation the same way.
    let run2 = ready(&mut fx, "r2");
    let granted = requested_and_granted(&mut fx, &run2, "g-1", &launch());
    let approval_id = approval_of(&fx, &granted);
    let (_, hash) = stored(&fx, &granted);
    let outside = fx.authority().transact(|work| {
        approvals::revoke_granted(
            work,
            ApproverPrincipal::kernel_reported(APPROVER),
            &granted,
            &approval_id,
            &hash,
            None,
        )
    });
    assert!(
        matches!(outside, Err(AuthorityError::Invariant(_))),
        "{outside:?}"
    );
    assert_eq!(approval(&fx, &approval_id).1, "OPEN");
    evidence(
        "revoke-ending-section-required",
        "invariant-nothing-written",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_the_database_refuses_a_third_denial_with_its_run_active_and_a_false_fault() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    for n in 1..MAX_DENIALS_PER_BINDING {
        ask_and_deny(&mut fx, &run, &format!("k-{n}"), &launch());
    }
    asked(&mut fx, &run, "k-3", &launch());
    let third = newest_request(&fx);
    let (_, hash) = stored(&fx, &third);
    let db = fx.db();
    let refused = |sql: &str| assert!(db.execute_batch(sql).is_err(), "{sql}");
    refused(&format!(
        "UPDATE approval_request SET state = 'DENIED', decided_ms = 1 \
         WHERE request_id = '{third}'"
    ));
    refused(&format!(
        "INSERT INTO run_fault (run_id, fault, binding_sha256, denials, request_id, faulted_ms) \
         VALUES ('{}', 'REPETITION', '{hash}', 3, '{third}', 1)",
        run.as_str()
    ));
    drop(db);
    assert_eq!(stored(&fx, &third).0, "PENDING");
    // Once faulted, the record is fixed and kept.
    decide(&mut fx, APPROVER, &third, Verdict::Deny);
    let db = fx.db();
    let refused = |sql: &str| assert!(db.execute_batch(sql).is_err(), "{sql}");
    refused("UPDATE run_fault SET denials = 4");
    refused("UPDATE run_fault SET fault = 'REPETITION', faulted_ms = faulted_ms + 1");
    refused("DELETE FROM run_fault");
    refused(&format!(
        "UPDATE run SET state = 'ACTIVE', ended_ms = NULL WHERE run_id = '{}'",
        run.as_str()
    ));
    drop(db);
    assert_eq!(fx.count("SELECT count(*) FROM run_fault"), 1);
    evidence(
        "repetition-database-refuses",
        "trigger-refusals-held",
        COMPONENT,
    );
}

// ---------------------------------------------------------------------------
// Repetition against effects: ADR-0064's gate, deterministically.
// ---------------------------------------------------------------------------

#[test]
fn m6_3_1_a_third_denial_waits_for_a_decided_spend_and_its_use_stands() {
    let hold = Arc::new(Hold::default());
    let mut fx = fixture_with(1, "10m", Some(Hold::hook(vec![Arc::clone(&hold)])), 1000);
    let run = ready(&mut fx, "r1");
    // Another binding approved; this binding denied twice.
    let granted = requested_and_granted(&mut fx, &run, "g-0", &distinct(7));
    for n in 1..MAX_DENIALS_PER_BINDING {
        ask_and_deny(&mut fx, &run, &format!("k-{n}"), &launch());
    }
    asked(&mut fx, &run, "k-3", &launch());
    let third = newest_request(&fx);
    let (_, hash) = stored(&fx, &third);
    // The spend stands inside its transaction -- its effect section held.
    let caller = fx.caller.unwrap();
    let message = invoke(&fx, &run, "spend", &distinct(7));
    let mut spender = patient(&mut fx);
    let spender_hold = Arc::clone(&hold);
    let spend = std::thread::spawn(move || {
        spender_hold.arm_here(CrashPoint::ApprovalBeforeUse);
        launched(&mut spender, &caller, &message)
    });
    until("the spend stands inside its transaction", || hold.reached());
    let gate = fx.authority().gate();
    let mut denier = patient(&mut fx);
    let deny = std::thread::spawn(move || {
        denier
            .serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &decide_request(&third, &hash, Verdict::Deny),
            )
            .unwrap()
    });
    until("the third denial waits at the gate", || {
        gate.endings_waiting() == 1
    });
    hold.release();
    // The decided spend goes on -- approved, its use spent with its intent --
    // whatever its workload's ending once the run has ended under it.
    let body = spend.join().unwrap();
    assert!(!matches!(body, DwkpBody::ToolDeniedV5(_)), "{body:?}");
    assert!(matches!(deny.join().unwrap(), Response::Decided(_)));
    let approval_id = approval_of(&fx, &granted);
    assert_eq!(approval(&fx, &approval_id).0, 1, "its use stands");
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM approval_use u JOIN workload w ON w.invocation_id = \
             u.invocation_id AND w.run_id = '{}' AND w.idempotency_key = 'spend'",
            run.as_str()
        )),
        1,
        "linked to its intent"
    );
    assert_eq!(run_state(&fx, &run), "REAPED");
    let events = fx.events();
    let intent = events
        .iter()
        .rposition(|e| e == "workload.intent_recorded")
        .unwrap();
    let used = events.iter().position(|e| e == "approval.used").unwrap();
    let faulted = events.iter().position(|e| e == "run.faulted").unwrap();
    assert!(intent < used && used < faulted, "{events:?}");
    evidence(
        "repetition-effect-wins",
        "spend-decided-then-run-ended",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_a_third_denial_that_ends_first_leaves_nothing_to_spend() {
    let hold = Arc::new(Hold::default());
    let mut fx = fixture_with(1, "10m", Some(Hold::hook(vec![Arc::clone(&hold)])), 1000);
    let run = ready(&mut fx, "r1");
    requested_and_granted(&mut fx, &run, "g-0", &distinct(7));
    for n in 1..MAX_DENIALS_PER_BINDING {
        ask_and_deny(&mut fx, &run, &format!("k-{n}"), &launch());
    }
    asked(&mut fx, &run, "k-3", &launch());
    let third = newest_request(&fx);
    let (_, hash) = stored(&fx, &third);
    // The fault stands inside its transaction -- its ending section held.
    let mut denier = patient(&mut fx);
    let denier_hold = Arc::clone(&hold);
    let deny = std::thread::spawn(move || {
        denier_hold.arm_here(CrashPoint::ApprovalBeforeFault);
        denier
            .serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &decide_request(&third, &hash, Verdict::Deny),
            )
            .unwrap()
    });
    until("the fault stands inside its transaction", || hold.reached());
    let gate = fx.authority().gate();
    let caller = fx.caller.unwrap();
    let message = invoke(&fx, &run, "spend", &distinct(7));
    let mut spender = patient(&mut fx);
    let starts = fx.fake.asked_for("workload.start").len();
    let spend = std::thread::spawn(move || launched(&mut spender, &caller, &message));
    until("the spend waits at the gate", || {
        gate.effects_waiting() == 1
    });
    hold.release();
    assert!(matches!(deny.join().unwrap(), Response::Decided(_)));
    assert!(refused_launch(&spend.join().unwrap()), "the run had ended");
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0, "no use");
    assert_eq!(
        fx.count("SELECT count(*) FROM workload WHERE idempotency_key = 'spend'"),
        0,
        "no intent"
    );
    assert_eq!(
        fx.fake.asked_for("workload.start").len(),
        starts,
        "nothing reached the broker"
    );
    evidence(
        "repetition-ending-wins",
        "run-ended-then-spend-refused",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_racing_endings_on_a_bindings_third_request_end_the_run_at_most_once() {
    // Each round: a run whose binding was denied twice, its third request
    // pending, and a competitor on another handle, started together.
    #[derive(Clone, Copy, Debug)]
    enum Rival {
        Denials,
        Grant,
        Release,
        Takeover,
        OwnershipRevoked,
    }
    for rival in [
        Rival::Denials,
        Rival::Grant,
        Rival::Release,
        Rival::Takeover,
        Rival::OwnershipRevoked,
    ] {
        for round in 0..4 {
            let mut fx = fixture();
            let run = ready(&mut fx, "r1");
            for n in 1..MAX_DENIALS_PER_BINDING {
                ask_and_deny(&mut fx, &run, &format!("k-{n}"), &launch());
            }
            asked(&mut fx, &run, "k-3", &launch());
            let third = newest_request(&fx);
            let (_, hash) = stored(&fx, &third);
            let barrier = Arc::new(Barrier::new(if matches!(rival, Rival::Denials) {
                4
            } else {
                2
            }));
            let mut threads = Vec::new();
            let denials = if matches!(rival, Rival::Denials) {
                4
            } else {
                1
            };
            for _ in 0..denials {
                let mut denier = patient(&mut fx);
                let (third, hash, barrier) = (third.clone(), hash.clone(), Arc::clone(&barrier));
                threads.push(std::thread::spawn(move || {
                    barrier.wait();
                    format!(
                        "{:?}",
                        denier
                            .serve_approver(
                                ApproverPrincipal::kernel_reported(APPROVER),
                                &decide_request(&third, &hash, Verdict::Deny),
                            )
                            .unwrap()
                    )
                }));
            }
            let (caller, session, epoch) = (fx.caller.unwrap(), fx.session.clone(), fx.epoch);
            match rival {
                Rival::Denials => {}
                Rival::Grant => {
                    let mut granter = patient(&mut fx);
                    let (third, hash, barrier) =
                        (third.clone(), hash.clone(), Arc::clone(&barrier));
                    threads.push(std::thread::spawn(move || {
                        barrier.wait();
                        format!(
                            "{:?}",
                            granter
                                .serve_approver(
                                    ApproverPrincipal::kernel_reported(OTHER_APPROVER),
                                    &decide_request(&third, &hash, Verdict::Approve),
                                )
                                .unwrap()
                        )
                    }));
                }
                Rival::Release => {
                    let mut releaser = patient(&mut fx);
                    let (run, barrier) = (run.clone(), Arc::clone(&barrier));
                    threads.push(std::thread::spawn(move || {
                        barrier.wait();
                        format!(
                            "{:?}",
                            releaser
                                .release_run(&caller, &session, &run, epoch)
                                .unwrap()
                        )
                    }));
                }
                Rival::Takeover => {
                    // The lease past its life, so another holder may take it
                    // over: a new tenure, which reaps the old one's runs.
                    fx.clock.advance(DEFAULT_LEASE_TTL_MS + 1);
                    let mut taker = patient(&mut fx);
                    let barrier = Arc::clone(&barrier);
                    threads.push(std::thread::spawn(move || {
                        barrier.wait();
                        let next = taker.connect(AuthenticatedSubject::unix_uid(1000));
                        format!("{:?}", taker.acquire_lease(&next, &session).unwrap())
                    }));
                }
                Rival::OwnershipRevoked => {
                    let mut operator = patient(&mut fx);
                    let barrier = Arc::clone(&barrier);
                    threads.push(std::thread::spawn(move || {
                        barrier.wait();
                        format!(
                            "{:?}",
                            operator
                                .operator()
                                .revoke_profile_principal(
                                    &AgentProfileName::new("operator").unwrap(),
                                    AuthenticatedSubject::unix_uid(1000),
                                )
                                .is_ok()
                        )
                    }));
                }
            }
            let answers: Vec<String> = threads.into_iter().map(|t| t.join().unwrap()).collect();
            let state = run_state(&fx, &run);
            let faults = fx.count("SELECT count(*) FROM run_fault");
            let denied = fx.count(&format!(
                "SELECT count(*) FROM approval_request WHERE request_id = '{third}' \
                 AND state = 'DENIED'"
            ));
            assert!(faults <= 1, "{rival:?} {round}: {answers:?}");
            // A fault exactly when the third denial was recorded: the run's
            // end is then the fault's, and nobody else's.
            assert_eq!(faults, denied, "{rival:?} {round}: {answers:?}");
            assert_eq!(
                records(&fx, "run.faulted").len(),
                usize::try_from(faults).unwrap()
            );
            let decided = answers.iter().filter(|a| a.starts_with("Decided")).count();
            match rival {
                Rival::Denials => {
                    assert_eq!((decided, faults), (1, 1), "{answers:?}");
                    assert_eq!(state, "REAPED");
                }
                Rival::Grant => {
                    assert_eq!(decided, 1, "{answers:?}");
                    let granted = fx.count("SELECT count(*) FROM approval");
                    assert_eq!(granted + faults, 1, "{rival:?} {round}");
                    // The grant won and the run holds its authority, or the
                    // denial won and the run has ended.
                    let expected = if granted == 1 { "ACTIVE" } else { "REAPED" };
                    assert_eq!(state, expected, "{rival:?} {round}");
                }
                Rival::Release | Rival::Takeover | Rival::OwnershipRevoked => {
                    assert_ne!(state, "ACTIVE", "{rival:?} {round}: an ending always wins");
                    if faults == 0 {
                        assert!(
                            answers.iter().any(|a| a.contains("RunEnded")),
                            "{answers:?}"
                        );
                    }
                }
            }
        }
    }
    evidence("repetition-duplicate-third-denials", "1-of-4", COMPONENT);
    evidence(
        "repetition-third-denial-vs-grant",
        "one-decision",
        COMPONENT,
    );
    evidence(
        "repetition-third-denial-vs-release",
        "one-ending",
        COMPONENT,
    );
    evidence(
        "repetition-third-denial-vs-lease-takeover",
        "one-ending",
        COMPONENT,
    );
    evidence(
        "repetition-third-denial-vs-ownership-revocation",
        "one-ending",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_a_restart_neither_forgets_nor_fabricates_a_fault() {
    let mut fx = fixture();
    let faulted = ready(&mut fx, "ra");
    for n in 1..=MAX_DENIALS_PER_BINDING {
        ask_and_deny(&mut fx, &faulted, &format!("a-{n}"), &launch());
    }
    let quiet = ready(&mut fx, "rb");
    for n in 1..MAX_DENIALS_PER_BINDING {
        ask_and_deny(&mut fx, &quiet, &format!("b-{n}"), &launch());
    }
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    assert_eq!(run_state(&fx, &faulted), "REAPED");
    assert_eq!(
        run_state(&fx, &quiet),
        "REAPED",
        "a restart reaps every run"
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM run_fault WHERE run_id = '{}'",
            faulted.as_str()
        )),
        1
    );
    evidence("repetition-restart-keeps-the-fault", "1-fault", COMPONENT);
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM run_fault WHERE run_id = '{}'",
            quiet.as_str()
        )),
        0,
        "a restart is not repetition"
    );
    evidence(
        "repetition-restart-fabricates-nothing",
        "0-faults",
        COMPONENT,
    );
}

// ---------------------------------------------------------------------------
// Revocation (ADR-0082 §6-§8).
// ---------------------------------------------------------------------------

#[test]
fn m6_3_1_the_grantor_revokes_an_open_approval_once_and_it_is_never_spent() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    let request = requested_and_granted(&mut fx, &run, "k-1", &launch());
    let approval_id = approval_of(&fx, &request);
    let (_, hash) = stored(&fx, &request);
    let revoke = revoke_request(&fx, &request);
    match serve(&mut fx, APPROVER, &revoke) {
        Response::Revoked(revoked) => {
            assert_eq!(revoked.request_id.as_str(), request);
            assert_eq!(revoked.approval_id.as_str(), approval_id);
            assert_eq!((revoked.uses.get(), revoked.max_uses.get()), (0, 1));
        }
        other => panic!("not revoked: {other:?}"),
    }
    assert_eq!(
        approval(&fx, &approval_id),
        (
            0,
            "REVOKED".to_owned(),
            Some("REVOKED_BY_GRANTOR".to_owned())
        )
    );
    evidence("revoke-open-by-grantor", "REVOKED", COMPONENT);
    let revoked = records(&fx, "approval.revoked");
    assert_eq!(revoked.len(), 1);
    let record = &revoked[0];
    for (field, value) in [
        ("approval_id", approval_id.as_str()),
        ("request_id", request.as_str()),
        ("run_id", run.as_str()),
        ("binding_sha256", hash.as_str()),
        ("requester", "uid:1000"),
        ("approver", "uid:2001"),
        ("revoker", "uid:2001"),
        ("channel", "APPROVER_ENDPOINT"),
        ("assurance", "A1"),
        ("rule_id", "approve-fixture"),
        ("reason", "REVOKED_BY_GRANTOR"),
    ] {
        assert_eq!(record.text(field), Some(value), "{field}");
    }
    assert_eq!(record.int("uses"), Some(0));
    assert!(record.text("binding").is_none() && record.text("argv").is_none());
    evidence("revoke-audit-provenance", "both-identities", COMPONENT);
    // Once: a second is refused, and audited as no revocation.
    assert_eq!(
        serve(&mut fx, APPROVER, &revoke),
        Response::Refused(RefusalCode::NotRevocable)
    );
    assert_eq!(records(&fx, "approval.revoked").len(), 1);
    evidence("revoke-repeat-not-revocable", "NOT_REVOCABLE", COMPONENT);
    // Never spent: the launch is denied and asks again.
    let (_, reason, _) = denied(&fx.answered(&run, "k-2", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0);
    assert_eq!(fx.fake.asked_for("workload.start").len(), 0);
    evidence(
        "revoke-before-use-not-spent",
        "APPROVAL_REQUIRED",
        COMPONENT,
    );
    // The grant replayed cannot bring it back.
    assert_eq!(
        decide(&mut fx, APPROVER, &request, Verdict::Approve),
        Response::Refused(RefusalCode::NotPending)
    );
    assert_eq!(approval(&fx, &approval_id).1, "REVOKED");
    evidence("revoke-grant-replay-refused", "NOT_PENDING", COMPONENT);
}

#[test]
fn m6_3_1_only_the_grantor_and_only_the_exact_approval_is_revoked() {
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    let request = requested_and_granted(&mut fx, &run, "k-1", &launch());
    let approval_id = approval_of(&fx, &request);
    let (_, hash) = stored(&fx, &request);
    let revoke = revoke_request(&fx, &request);
    assert_eq!(
        serve(&mut fx, OTHER_APPROVER, &revoke),
        Response::Refused(RefusalCode::NotGrantor)
    );
    evidence("revoke-other-approver-refused", "NOT_GRANTOR", COMPONENT);
    assert_eq!(
        serve(&mut fx, 9_999, &revoke),
        Response::Refused(RefusalCode::UnknownApprover)
    );
    assert_eq!(
        serve(&mut fx, 1000, &revoke),
        Response::Refused(RefusalCode::UnknownApprover),
        "the runtime is not an approver"
    );
    evidence(
        "revoke-removed-approver-refused",
        "UNKNOWN_APPROVER",
        COMPONENT,
    );
    let with = |request_id: &str, approval: &str, binding: &str| Request::Revoke {
        request_id: RequestId::new(request_id).unwrap(),
        approval_id: Digest::new(approval).unwrap(),
        binding_sha256: Digest::new(binding).unwrap(),
    };
    assert_eq!(
        serve(&mut fx, APPROVER, &with(&request, &"2".repeat(64), &hash)),
        Response::Refused(RefusalCode::ApprovalMismatch)
    );
    assert_eq!(
        serve(
            &mut fx,
            APPROVER,
            &with(&request, &approval_id, &"3".repeat(64))
        ),
        Response::Refused(RefusalCode::BindingMismatch)
    );
    assert_eq!(
        serve(
            &mut fx,
            APPROVER,
            &with(&"4".repeat(64), &approval_id, &hash)
        ),
        Response::Refused(RefusalCode::UnknownRequest)
    );
    // A request never granted -- pending, or denied -- has nothing to end.
    asked(&mut fx, &run, "k-2", &distinct(1));
    let pending = newest_request(&fx);
    let (_, pending_hash) = stored(&fx, &pending);
    assert_eq!(
        serve(
            &mut fx,
            APPROVER,
            &with(&pending, &approval_id, &pending_hash)
        ),
        Response::Refused(RefusalCode::NotGranted)
    );
    decide(&mut fx, APPROVER, &pending, Verdict::Deny);
    assert_eq!(
        serve(
            &mut fx,
            APPROVER,
            &with(&pending, &approval_id, &pending_hash)
        ),
        Response::Refused(RefusalCode::NotGranted)
    );
    evidence(
        "revoke-echo-mismatch-refused",
        "every-echo-checked",
        COMPONENT,
    );
    // None of it changed anything.
    assert_eq!(approval(&fx, &approval_id), (0, "OPEN".to_owned(), None));
    assert!(records(&fx, "approval.revoked").is_empty());
    assert!(ran(&fx.ran(&run, "k-3", &launch())), "still spendable");
    evidence(
        "revoke-refusals-change-nothing",
        "OPEN-and-spent",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_an_ended_approval_is_never_revived_or_refunded() {
    // Exhausted.
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    let spent = requested_and_granted(&mut fx, &run, "k-1", &launch());
    assert!(ran(&fx.ran(&run, "k-2", &launch())));
    let spent_id = approval_of(&fx, &spent);
    assert_eq!(
        revoke(&mut fx, APPROVER, &spent),
        Response::Refused(RefusalCode::NotRevocable)
    );
    assert_eq!(
        approval(&fx, &spent_id),
        (1, "EXHAUSTED".to_owned(), Some("EXHAUSTED".to_owned()))
    );
    evidence(
        "revoke-exhausted-not-revocable",
        "EXHAUSTED-1-use",
        COMPONENT,
    );
    // Past its life: ended EXPIRED, never revoked.
    let mut fx = fixture_with(1, "1m", None, 1000);
    let run = ready(&mut fx, "r1");
    let old = requested_and_granted(&mut fx, &run, "k-1", &launch());
    tick(&mut fx, 60_000);
    assert_eq!(
        revoke(&mut fx, APPROVER, &old),
        Response::Refused(RefusalCode::NotRevocable)
    );
    let old_id = approval_of(&fx, &old);
    assert_eq!(approval(&fx, &old_id).1, "EXPIRED");
    assert_eq!(records(&fx, "approval.revoked").len(), 0);
    evidence("revoke-expired-not-revocable", "EXPIRED", COMPONENT);
}

#[test]
fn m6_3_1_a_partially_spent_approval_is_revoked_and_its_uses_stand() {
    let mut fx = fixture_with(3, "10m", None, 1000);
    // Warm: the run's taint at its plateau, so the same launch binds the same
    // bytes before and after a use (ADR-0079's taint member).
    let run = ready(&mut fx, "r1");
    assert!(ran(&fx.ran(&run, "warm", &call(HYGIENIC, &[]))));
    let request = requested_and_granted(&mut fx, &run, "k-1", &launch());
    let approval_id = approval_of(&fx, &request);
    assert!(ran(&fx.ran(&run, "k-2", &launch())));
    assert_eq!(approval(&fx, &approval_id).0, 1);
    match revoke(&mut fx, APPROVER, &request) {
        Response::Revoked(revoked) => {
            assert_eq!((revoked.uses.get(), revoked.max_uses.get()), (1, 3));
        }
        other => panic!("not revoked: {other:?}"),
    }
    let (_, reason, _) = denied(&fx.answered(&run, "k-3", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(
        approval(&fx, &approval_id),
        (
            1,
            "REVOKED".to_owned(),
            Some("REVOKED_BY_GRANTOR".to_owned())
        )
    );
    evidence(
        "revoke-after-partial-spend",
        "1-of-3-then-REVOKED",
        COMPONENT,
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM approval_use u JOIN workload w ON w.invocation_id = \
             u.invocation_id AND w.idempotency_key = 'k-2' WHERE u.approval_id = '{approval_id}'"
        )),
        1
    );
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 1);
    evidence(
        "revoke-committed-use-preserved",
        "use-linked-to-intent",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_a_fenced_approval_can_be_revoked_and_a_revocation_survives_a_restart() {
    let mut fx = fixture();
    let a = ready(&mut fx, "ra");
    let fenced = requested_and_granted(&mut fx, &a, "a-1", &launch());
    let (caller, session, epoch) = (fx.caller.unwrap(), fx.session.clone(), fx.epoch);
    assert!(matches!(
        fx.authority()
            .release_run(&caller, &session, &a, epoch)
            .unwrap(),
        Reply::Done(())
    ));
    assert!(matches!(
        revoke(&mut fx, APPROVER, &fenced),
        Response::Revoked(_)
    ));
    evidence("revoke-fenced-approval", "REVOKED-after-run-end", COMPONENT);
    let b = ready(&mut fx, "rb");
    let revoked = requested_and_granted(&mut fx, &b, "b-1", &launch());
    assert!(matches!(
        revoke(&mut fx, APPROVER, &revoked),
        Response::Revoked(_)
    ));
    let c = ready(&mut fx, "rc");
    let open = requested_and_granted(&mut fx, &c, "c-1", &distinct(3));
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    assert_eq!(approval(&fx, &approval_of(&fx, &revoked)).1, "REVOKED");
    assert_eq!(
        revoke(&mut fx, APPROVER, &revoked),
        Response::Refused(RefusalCode::NotRevocable)
    );
    assert!(matches!(
        revoke(&mut fx, APPROVER, &open),
        Response::Revoked(_)
    ));
    evidence("revoke-restart", "kept-and-once", COMPONENT);
}

#[test]
fn m6_3_1_a_revocation_waits_for_a_decided_spend_and_wins_against_a_later_one() {
    // Consumption wins: the spend stands inside its transaction; the
    // revocation waits at the gate; the use stands, and nothing more.
    let hold = Arc::new(Hold::default());
    let mut fx = fixture_with(2, "10m", Some(Hold::hook(vec![Arc::clone(&hold)])), 1000);
    let run = ready(&mut fx, "r1");
    assert!(ran(&fx.ran(&run, "warm", &call(HYGIENIC, &[]))));
    let request = requested_and_granted(&mut fx, &run, "k-0", &launch());
    let approval_id = approval_of(&fx, &request);
    let caller = fx.caller.unwrap();
    let message = invoke(&fx, &run, "k-1", &launch());
    let mut spender = patient(&mut fx);
    let spender_hold = Arc::clone(&hold);
    let spend = std::thread::spawn(move || {
        spender_hold.arm_here(CrashPoint::ApprovalBeforeUse);
        launched(&mut spender, &caller, &message)
    });
    until("the spend stands inside its transaction", || hold.reached());
    let gate = fx.authority().gate();
    let revoke = revoke_request(&fx, &request);
    let mut revoker = patient(&mut fx);
    let revoking = std::thread::spawn(move || {
        revoker
            .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), &revoke)
            .unwrap()
    });
    until("the revocation waits at the gate", || {
        gate.endings_waiting() == 1
    });
    hold.release();
    assert!(ran(&spend.join().unwrap()));
    assert!(matches!(revoking.join().unwrap(), Response::Revoked(_)));
    assert_eq!(approval(&fx, &approval_id).0, 1);
    assert_eq!(approval(&fx, &approval_id).1, "REVOKED");
    assert!(!ran(&fx.answered(&run, "k-2", &launch())));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 1);
    evidence("revoke-consumption-wins", "spend-then-revoke", COMPONENT);
    // Revocation wins: the revocation stands inside its transaction; the
    // spend waits at the gate, then finds it revoked.
    let hold = Arc::new(Hold::default());
    let mut fx = fixture_with(2, "10m", Some(Hold::hook(vec![Arc::clone(&hold)])), 1000);
    let run = ready(&mut fx, "r1");
    assert!(ran(&fx.ran(&run, "warm", &call(HYGIENIC, &[]))));
    let request = requested_and_granted(&mut fx, &run, "k-0", &launch());
    let approval_id = approval_of(&fx, &request);
    let revoke = revoke_request(&fx, &request);
    let mut revoker = patient(&mut fx);
    let revoker_hold = Arc::clone(&hold);
    let revoking = std::thread::spawn(move || {
        revoker_hold.arm_here(CrashPoint::ApprovalBeforeRevoke);
        revoker
            .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), &revoke)
            .unwrap()
    });
    until("the revocation stands inside its transaction", || {
        hold.reached()
    });
    let gate = fx.authority().gate();
    let caller = fx.caller.unwrap();
    let message = invoke(&fx, &run, "k-1", &launch());
    let mut spender = patient(&mut fx);
    let starts = fx.fake.asked_for("workload.start").len();
    let spend = std::thread::spawn(move || launched(&mut spender, &caller, &message));
    until("the spend waits at the gate", || {
        gate.effects_waiting() == 1
    });
    hold.release();
    assert!(matches!(revoking.join().unwrap(), Response::Revoked(_)));
    let body = spend.join().unwrap();
    assert!(matches!(body, DwkpBody::ToolDeniedV5(_)), "{body:?}");
    assert_eq!(approval(&fx, &approval_id).0, 0, "no use");
    assert_eq!(
        fx.count("SELECT count(*) FROM workload WHERE idempotency_key = 'k-1'"),
        0,
        "no intent"
    );
    assert_eq!(fx.fake.asked_for("workload.start").len(), starts);
    evidence(
        "revoke-revocation-wins",
        "revoke-then-spend-denied",
        COMPONENT,
    );
}

#[test]
fn m6_3_1_contended_spends_and_revocations_never_spend_past_a_revocation() {
    // One revoker against eight spenders of a five-use approval, in rounds.
    for round in 0..6 {
        let mut fx = fixture_with(5, "10m", None, 1000);
        let run = ready(&mut fx, "r1");
        assert!(ran(&fx.ran(&run, "warm", &call(HYGIENIC, &[]))));
        let request = requested_and_granted(&mut fx, &run, "k-0", &launch());
        let approval_id = approval_of(&fx, &request);
        let caller = fx.caller.unwrap();
        let barrier = Arc::new(Barrier::new(9));
        let mut spenders = Vec::new();
        for n in 0..8 {
            let message = invoke(&fx, &run, &format!("s{round}-{n}"), &launch());
            let mut handle = patient(&mut fx);
            let barrier = Arc::clone(&barrier);
            spenders.push(std::thread::spawn(move || {
                barrier.wait();
                launched(&mut handle, &caller, &message)
            }));
        }
        let revoke = revoke_request(&fx, &request);
        let mut revoker = patient(&mut fx);
        let barrier_r = Arc::clone(&barrier);
        let revoking = std::thread::spawn(move || {
            barrier_r.wait();
            revoker
                .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), &revoke)
                .unwrap()
        });
        let ran_count = spenders
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(ran)
            .count();
        let answer = revoking.join().unwrap();
        let (uses, state, _) = approval(&fx, &approval_id);
        assert_eq!(usize::try_from(uses).unwrap(), ran_count, "{round}");
        assert!(uses <= 5, "{round}: {uses}");
        assert_eq!(
            fx.count(&format!(
                "SELECT count(*) FROM approval_use WHERE approval_id = '{approval_id}'"
            )),
            uses
        );
        match answer {
            Response::Revoked(answered) => {
                assert_eq!(state, "REVOKED");
                assert_eq!(
                    i64::from(answered.uses.get()),
                    uses,
                    "the uses it reported stand"
                );
                // No use after the revocation's instant.
                let late = fx.count(&format!(
                    "SELECT count(*) FROM approval_use u JOIN approval a ON a.approval_id = \
                     u.approval_id WHERE a.approval_id = '{approval_id}' AND u.used_ms > a.ended_ms"
                ));
                assert_eq!(late, 0, "{round}");
            }
            Response::Refused(RefusalCode::NotRevocable) => {
                assert_eq!((state.as_str(), uses), ("EXHAUSTED", 5), "{round}");
            }
            other => panic!("{round}: {other:?}"),
        }
    }
    evidence(
        "revoke-many-spenders-contended",
        "never-past-revocation",
        COMPONENT,
    );
    // Several revocations at once: one.
    let mut fx = fixture();
    let run = ready(&mut fx, "r1");
    let request = requested_and_granted(&mut fx, &run, "k-0", &launch());
    let barrier = Arc::new(Barrier::new(4));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let revoke = revoke_request(&fx, &request);
            let mut handle = patient(&mut fx);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                handle
                    .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), &revoke)
                    .unwrap()
            })
        })
        .collect();
    let answers: Vec<Response> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let succeeded = answers
        .iter()
        .filter(|a| matches!(a, Response::Revoked(_)))
        .count();
    let refused = answers
        .iter()
        .filter(|a| **a == Response::Refused(RefusalCode::NotRevocable))
        .count();
    assert_eq!((succeeded, refused), (1, 3), "{answers:?}");
    assert_eq!(records(&fx, "approval.revoked").len(), 1);
    evidence("revoke-concurrent-revocations-one", "1-of-4", COMPONENT);
    // Beside the last use: a single-use approval, one spender, one revoker.
    for round in 0..8 {
        let mut fx = fixture();
        let run = ready(&mut fx, "r1");
        let request = requested_and_granted(&mut fx, &run, "k-0", &launch());
        let approval_id = approval_of(&fx, &request);
        let caller = fx.caller.unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let message = invoke(&fx, &run, "last", &launch());
        let mut spender = patient(&mut fx);
        let barrier_s = Arc::clone(&barrier);
        let spend = std::thread::spawn(move || {
            barrier_s.wait();
            launched(&mut spender, &caller, &message)
        });
        let revoke = revoke_request(&fx, &request);
        let mut revoker = patient(&mut fx);
        let revoking = std::thread::spawn(move || {
            barrier.wait();
            revoker
                .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), &revoke)
                .unwrap()
        });
        let used_it = ran(&spend.join().unwrap());
        let answer = revoking.join().unwrap();
        let (uses, state, _) = approval(&fx, &approval_id);
        if used_it {
            assert_eq!((uses, state.as_str()), (1, "EXHAUSTED"), "{round}");
            assert_eq!(answer, Response::Refused(RefusalCode::NotRevocable));
        } else {
            assert_eq!((uses, state.as_str()), (0, "REVOKED"), "{round}");
            assert!(matches!(answer, Response::Revoked(_)));
        }
    }
    evidence("revoke-beside-final-use", "spent-xor-revoked", COMPONENT);
}

// ---------------------------------------------------------------------------
// Through the endpoint: a real socket, the real worker.
// ---------------------------------------------------------------------------

fn own_uid(fx: &Fixture) -> u32 {
    std::fs::metadata(fx.scratch.path()).unwrap().uid()
}

/// One request over the endpoint at `path`; its answer, or `None` if the
/// connection closed unanswered.
fn over_socket(path: &std::path::Path, request: &Request) -> Option<Response> {
    let mut stream = UnixStream::connect(path).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    stream.write_all(&request.encode_frame().unwrap()).unwrap();
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    (!bytes.is_empty())
        .then(|| Response::decode_frame_body(&bytes[dwk_proto::frame::HEADER_LEN..]).unwrap())
}

/// A fixture whose approver is this process -- the kernel's report for every
/// connection it makes -- and whose runtime is another uid.
fn endpoint_fixture() -> (Fixture, u32) {
    let probe = Scratch::new("hardening-uid");
    let me = std::fs::metadata(probe.path()).unwrap().uid();
    let runtime = if me == 4242 { 4243 } else { 4242 };
    let mut fx = Fixture::with_declared_in_as(
        Scratch::new("hardening-endpoint"),
        policy(1, "10m"),
        None,
        DECLARED,
        runtime,
    );
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[me]));
    assert_eq!(own_uid(&fx), me);
    (fx, me)
}

#[test]
fn m6_3_1_the_endpoint_revokes_for_the_grantor_and_a_lost_answer_is_read_back() {
    let (mut fx, me) = endpoint_fixture();
    let run = ready(&mut fx, "r1");
    asked(&mut fx, &run, "k-1", &launch());
    let request = newest_request(&fx);
    let (_, hash) = stored(&fx, &request);
    let path = fx.scratch.path().join("approver.sock");
    let endpoint =
        crate::server::testing::approver_endpoint(fx.authority().handle().unwrap(), &path, &[me]);
    let Some(Response::Decided(decided)) =
        over_socket(&path, &decide_request(&request, &hash, Verdict::Approve))
    else {
        panic!("not decided")
    };
    let approval_id = decided.approval_id.clone().unwrap();
    // A wrong echo first: refused, and recorded as the revocation it was.
    let wrong = Request::Revoke {
        request_id: RequestId::new(&request).unwrap(),
        approval_id: approval_id.clone(),
        binding_sha256: Digest::new("5".repeat(64)).unwrap(),
    };
    assert_eq!(
        over_socket(&path, &wrong),
        Some(Response::Refused(RefusalCode::BindingMismatch))
    );
    let revoke = Request::Revoke {
        request_id: RequestId::new(&request).unwrap(),
        approval_id: approval_id.clone(),
        binding_sha256: Digest::new(&hash).unwrap(),
    };
    let Some(Response::Revoked(revoked)) = over_socket(&path, &revoke) else {
        panic!("not revoked")
    };
    assert_eq!(revoked.approval_id, approval_id);
    drop(endpoint);
    let refused = records(&fx, "approver.request_refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].text("operation"), Some("approver.revoke"));
    assert_eq!(refused[0].text("code"), Some("BINDING_MISMATCH"));
    assert_eq!(
        records(&fx, "approval.revoked")[0].text("revoker"),
        Some(format!("uid:{me}").as_str())
    );
    let (_, reason, _) = denied(&fx.answered(&run, "k-2", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0);
    evidence("endpoint-revoke-by-grantor", "REVOKED-then-not-spent", E2E);
    // Another approval revoked by a client that hangs up before its answer:
    // recorded anyway, read back with `show`, and a retry revokes nothing.
    asked(&mut fx, &run, "k-3", &distinct(1));
    let request = newest_request(&fx);
    let (_, hash) = stored(&fx, &request);
    let _ = std::fs::remove_file(&path);
    let endpoint =
        crate::server::testing::approver_endpoint(fx.authority().handle().unwrap(), &path, &[me]);
    let Some(Response::Decided(decided)) =
        over_socket(&path, &decide_request(&request, &hash, Verdict::Approve))
    else {
        panic!("not decided")
    };
    let revoke = Request::Revoke {
        request_id: RequestId::new(&request).unwrap(),
        approval_id: decided.approval_id.clone().unwrap(),
        binding_sha256: Digest::new(&hash).unwrap(),
    };
    {
        let mut stream = UnixStream::connect(&path).unwrap();
        stream.write_all(&revoke.encode_frame().unwrap()).unwrap();
        drop(stream);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let Some(Response::Shown(detail)) =
            over_socket(&path, &Request::Show(RequestId::new(&request).unwrap()))
        else {
            panic!("not shown")
        };
        assert_eq!(detail.state, RequestState::Granted);
        if detail.approval.as_ref().map(|a| a.state)
            == Some(dwk_proto::approverp::ApprovalState::Revoked)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the revocation never landed"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(
        over_socket(&path, &revoke),
        Some(Response::Refused(RefusalCode::NotRevocable))
    );
    drop(endpoint);
    evidence("endpoint-revoke-lost-answer-read-back", "REVOKED-once", E2E);
}

#[test]
fn m6_3_1_three_denials_at_the_endpoint_end_the_run_and_its_environment() {
    let (mut fx, me) = endpoint_fixture();
    let run = ready(&mut fx, "r1");
    let path = fx.scratch.path().join("approver.sock");
    let destroyed = fx.fake.asked_for("environment.destroy").len();
    for n in 1..=MAX_DENIALS_PER_BINDING {
        asked(&mut fx, &run, &format!("k-{n}"), &launch());
        let request = newest_request(&fx);
        let (_, hash) = stored(&fx, &request);
        let endpoint = crate::server::testing::approver_endpoint(
            fx.authority().handle().unwrap(),
            &path,
            &[me],
        );
        let answer = over_socket(&path, &decide_request(&request, &hash, Verdict::Deny));
        drop(endpoint);
        let Some(Response::Decided(decided)) = answer else {
            panic!("not decided: {answer:?}")
        };
        assert_eq!(decided.outcome, Outcome::Denied);
        let _ = std::fs::remove_file(&path);
    }
    assert_eq!(run_state(&fx, &run), "REAPED");
    assert_eq!(fx.count("SELECT count(*) FROM run_fault"), 1);
    assert_eq!(records(&fx, "run.faulted").len(), 1);
    assert_eq!(
        fx.fake.asked_for("environment.destroy").len(),
        destroyed + 1
    );
    assert!(refused_launch(&fx.answered(&run, "k-9", &launch())));
    evidence("endpoint-third-denial-ends-run", "REAPED+destroyed", E2E);
}
