//! M6.7: cross-boundary adversarial evidence on the real authority and
//! store -- runs admitted over the in-process dispatcher, the sandboxed
//! `process.exec` route, the real policy engine, binding, approval registry,
//! standing-grant registry and budget ledger, their real transactions,
//! triggers and audit -- with the route tests' fake broker, which runs
//! nothing, so no containment is claimed here.
//!
//! Each mechanism has its own suite (M6.2 to M6.6). These cases hold two or
//! more of them in one authority context and assert what one must never do
//! to another: a budget refusal spends no approval or grant use, a budget
//! relationship is no approval, another run's approval and root are never
//! this run's, a preview records and spends nothing, an ended or revoked
//! authority leaves its uses and charges as they were, and a replay after a
//! restart mints nothing.
//!
//! **Every child budget and every standing grant here is a test build's**
//! (`budget::reserve_child_budget`, the presence fixture): no shipped build
//! can create either. Their cases are `isolated-positive`.
//!
//! Each `M6X-EVIDENCE` line is printed only after the assertions before it
//! held; `make m6-adversarial-evidence` requires every case once, at its
//! level, with its invariants and its outcome.

#![allow(clippy::too_many_lines)]

use super::*;
use crate::policy::TaintLevel;
use crate::state::ApproverPrincipal;
use crate::state::approvals;
use crate::state::binding::BoundEnvironment;
use crate::state::budget::{self, Dimension, Vector};
use crate::state::grant_match::{GrantCreation, PresenceFixture};
use crate::state::grants::{GrantConditions, GrantLimits, GrantPredicate, GrantScope};
use dwk_proto::approverp::{Digest, Request, RequestId, Response, Verdict};
use dwk_proto::brokerp::sandbox::AssuranceLevel;

/// The operator's approver: never a runtime's uid (ADR-0067).
const APPROVER: u32 = 2001;

/// The runtime's uid in every fixture: a grant's beneficiary.
const RUNTIME: u32 = 1000;

const E2E: &str = "end-to-end-fake-broker";
const ISOLATED: &str = "isolated-positive";

/// The rule a standing grant answers.
const GRANT_RULE: &str = "approve-fixture-shape";

/// The presence fixture's key (test builds only).
const PRESENCE_KEY: &str = "m6-7-presence-fixture";

const DAY_MS: u64 = 86_400_000;

/// One line of the M6.7 evidence, after its assertions: the case, its
/// level, the M6 invariants (`M6_IMPLEMENTATION_PLAN.md` §3) it bears on, and
/// what was observed.
fn m6x(case: &str, level: &str, invariants: &[u8], outcome: &str) {
    let invariants: Vec<String> = invariants.iter().map(u8::to_string).collect();
    println!(
        "M6X-EVIDENCE {{\"suite\":\"authority-m6-adversarial\",\"case\":\"{case}\",\"level\":\"{level}\",\"invariants\":[{}],\"outcome\":\"{outcome}\",\"count\":1}}",
        invariants.join(",")
    );
}

// ---------------------------------------------------------------------------
// Policies and fixtures. **Not** shipped packs.
// ---------------------------------------------------------------------------

/// A sandboxed launch of the fixture needs an exact-action approval of
/// `max_uses` uses; every other sandboxed launch is allowed.
fn approval_policy(max_uses: u32) -> PolicySet {
    PolicySet {
        profile: "m67".to_owned(),
        sources: vec![PolicySource {
            name: "m67.toml".to_owned(),
            text: format!(
                r#"schema_version = 1

[meta]
name = "m67"

[[rule]]
id = "approve-fixture"
effect = "REQUIRE_APPROVAL"
reason = "SENSITIVE_PATH"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["fixture"]
approval.scope = "exact_action"
approval.ttl = "10m"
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

/// A launch of the fixture needs an `executable_and_argv` approval, and an
/// unattended run -- every runtime admission is origin `api` -- is denied it
/// unless a standing grant covers it.
fn grant_policy() -> PolicySet {
    PolicySet {
        profile: "m67g".to_owned(),
        sources: vec![PolicySource {
            name: "m67g.toml".to_owned(),
            text: format!(
                r#"schema_version = 1

[meta]
name = "m67g"

[[rule]]
id = "{GRANT_RULE}"
effect = "REQUIRE_APPROVAL"
reason = "UNKNOWN_EXECUTABLE"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["fixture"]
approval.scope = "executable_and_argv"
approval.ttl = "1h"
approval.max_uses = 20

[[rule]]
id = "allow-sandbox-exec"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"

[[postcondition]]
id = "deny-approval-needed-when-unattended"
effect = "DENY"
reason = "NO_HUMAN_AVAILABLE"
when.provisional_effect = ["REQUIRE_APPROVAL"]
when.origin = ["scheduled", "channel", "subagent", "api"]
unless.standing_grant = true
"#
            ),
        }],
    }
}

fn approval_fx(max_uses: u32) -> Fixture {
    let mut fx = Fixture::with(approval_policy(max_uses), None);
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    fx
}

fn grant_fx() -> Fixture {
    let mut fx = Fixture::with(grant_policy(), None);
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    assert!(
        fx.authority()
            .attach_presence_fixture(PresenceFixture::new(PRESENCE_KEY))
    );
    fx
}

/// A run with a `READY` environment.
fn ready_run(fx: &mut Fixture, key: &str) -> RunId {
    let run = fx.run(key, &[GRANT]);
    fx.ready(&run);
    run
}

/// A `READY` run whose taint is at its plateau: one allowed launch's output
/// has raised it (ADR-0062), so an approval asked for now binds the bytes
/// every later launch of the same action binds.
fn warm_run(fx: &mut Fixture, key: &str) -> RunId {
    let run = ready_run(fx, key);
    assert!(matches!(
        fx.ran(&run, &format!("warm-{key}"), &call(HYGIENIC, &[])),
        DwkpBody::ToolResultV5(_)
    ));
    run
}

/// The launch the approval policy asks an approval for.
fn launch() -> String {
    call(FIXTURE, &["--approved"])
}

fn ran_ok(body: &DwkpBody) -> bool {
    matches!(body, DwkpBody::ToolResultV5(_))
}

fn serve(fx: &mut Fixture, request: &Request) -> Response {
    fx.authority()
        .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), request)
        .unwrap()
}

/// The newest request: `(request_id, binding_sha256)`.
fn newest_request(fx: &Fixture) -> (String, String) {
    fx.db()
        .query_row(
            "SELECT request_id, binding_sha256 FROM approval_request \
             ORDER BY requested_ms DESC, rowid DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// `call` denied for want of an approval, its request decided `verdict`
/// by the operator's approver at the endpoint: the request.
fn asked_and_decided(
    fx: &mut Fixture,
    run: &RunId,
    key: &str,
    call: &str,
    verdict: Verdict,
) -> String {
    let (_, reason, _) = denied(&fx.answered(run, key, call));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    let (request, hash) = newest_request(fx);
    let decided = serve(
        fx,
        &Request::Decide {
            request_id: RequestId::new(&request).unwrap(),
            binding_sha256: Digest::new(&hash).unwrap(),
            decision: verdict,
        },
    );
    assert!(matches!(decided, Response::Decided(_)), "{decided:?}");
    request
}

fn approval_of(fx: &Fixture, request: &str) -> String {
    fx.db()
        .query_row(
            "SELECT approval_id FROM approval WHERE request_id = ?1",
            [request],
            |row| row.get(0),
        )
        .unwrap()
}

/// The approval's `(uses, state)`.
fn approval_row(fx: &Fixture, approval: &str) -> (i64, String) {
    fx.db()
        .query_row(
            "SELECT uses, state FROM approval WHERE approval_id = ?1",
            [approval],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// The root a run's admission allocated.
fn root(fx: &Fixture, run: &RunId) -> String {
    fx.db()
        .query_row(
            "SELECT node_id FROM budget_node WHERE run_id = ?1 AND parent_id IS NULL",
            [run.as_str()],
            |row| row.get(0),
        )
        .unwrap()
}

/// A line's `[allocated, spent, delegated, consumed]`.
fn line(fx: &Fixture, node: &str, dimension: Dimension) -> [i64; 4] {
    fx.db()
        .query_row(
            "SELECT allocated, spent, delegated, consumed FROM budget_line \
             WHERE node_id = ?1 AND dimension = ?2",
            rusqlite::params![node, dimension.as_str()],
            |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]),
        )
        .unwrap()
}

/// Every line of every node, in a fixed order: the whole ledger's state.
fn ledger(fx: &Fixture) -> Vec<(String, String, i64, i64, i64, i64)> {
    let db = fx.db();
    let mut statement = db
        .prepare(
            "SELECT node_id, dimension, allocated, spent, delegated, consumed FROM budget_line \
             ORDER BY node_id, dimension",
        )
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

fn launches(n: u64) -> Vector {
    Vector::of(&[(Dimension::WorkloadLaunches, n)]).unwrap()
}

/// What a node can still give, in workload launches.
fn free_launches(fx: &mut Fixture, node: &str) -> u64 {
    fx.authority()
        .transact(|work| budget::available(work, node))
        .unwrap()
        .get(Dimension::WorkloadLaunches)
        .get()
}

/// A child of `parent` holding `amount` (test builds only).
fn reserve(fx: &mut Fixture, parent: &str, key: &str, amount: &Vector) -> String {
    fx.authority()
        .transact(|work| budget::reserve_child_budget(work, parent, key, amount))
        .unwrap()
        .unwrap()
}

/// Settle a child (test builds only): what went back to its parent.
fn settle(fx: &mut Fixture, node: &str) -> Vector {
    fx.authority()
        .transact(|work| budget::settle_child_budget(work, node))
        .unwrap()
        .unwrap()
}

/// The fixture executable as the manifest pins it.
fn fixture_exec() -> crate::resource::ExecutableIdentity {
    crate::resource::synthetic::executable(&["opt", "tools", "fixture"], 0xab).unwrap()
}

/// A standing grant of `argv` for the runtime, by the approver (test builds
/// only), at most `total` uses.
fn creation(argv: &[&[&str]], total: Option<u32>) -> GrantCreation<'static> {
    let environment = BoundEnvironment::sandbox(
        &sandbox(IMAGE, &manifest()),
        &approvals::measured(AssuranceLevel::ContainerIsolation),
    )
    .unwrap();
    GrantCreation {
        beneficiary: RUNTIME,
        granted_by: APPROVER,
        agent_profile: "operator",
        agent_profile_revision: 1,
        workspace: "ws",
        rule: GRANT_RULE,
        predicate: GrantPredicate::new(
            GrantScope::executable_and_argv(&fixture_exec(), argv).unwrap(),
            &environment,
        )
        .unwrap(),
        life_ms: DAY_MS,
        limits: GrantLimits::new(total, None).unwrap(),
        conditions: GrantConditions::default(),
    }
}

fn create(fx: &mut Fixture, creation: &GrantCreation<'_>) -> String {
    let presence = PresenceFixture::new(PRESENCE_KEY).vouch(creation);
    fx.authority()
        .create_standing_grant(creation, &presence)
        .unwrap()
        .unwrap()
}

/// The grant's `(uses, state)`.
fn grant_row(fx: &Fixture, grant: &str) -> (i64, String) {
    fx.db()
        .query_row(
            "SELECT uses, state FROM standing_grant WHERE grant_id = ?1",
            [grant],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// An unattended launch denied for want of a human.
#[track_caller]
fn no_human(body: &DwkpBody) {
    let (_, reason, rule) = denied(body);
    assert_eq!(reason, ProcessDecisionReason::DeniedByRule, "{body:?}");
    assert_eq!(rule, "deny-approval-needed-when-unattended");
}

/// `(approval uses, grant uses, workload intents, spends, starts)`: every
/// trace a launch's authority leaves.
fn traces(fx: &Fixture) -> (i64, i64, i64, i64, usize) {
    (
        fx.count("SELECT count(*) FROM approval_use"),
        fx.count("SELECT count(*) FROM standing_grant_use"),
        fx.count("SELECT count(*) FROM workload"),
        fx.count("SELECT count(*) FROM budget_spend"),
        fx.fake.asked_for("workload.start").len(),
    )
}

fn intent_of(fx: &Fixture, run: &RunId, key: &str) -> String {
    fx.db()
        .query_row(
            "SELECT invocation_id FROM workload WHERE run_id = ?1 AND idempotency_key = ?2",
            [run.as_str(), key],
            |row| row.get(0),
        )
        .unwrap()
}

// ---------------------------------------------------------------------------
// X1: one approved launch, one use, one intent, one charge.
// ---------------------------------------------------------------------------

#[test]
fn m6_7_one_approved_launch_is_one_use_one_intent_and_its_exact_charge() {
    let mut fx = approval_fx(1);
    let run = warm_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let before = ledger(&fx);
    let spends = fx.count("SELECT count(*) FROM budget_spend");
    let request = asked_and_decided(&mut fx, &run, "k0", &launch(), Verdict::Approve);
    let approval = approval_of(&fx, &request);
    assert_eq!(approval_row(&fx, &approval), (0, "OPEN".to_owned()));
    // Asking and deciding charged nothing.
    assert_eq!(ledger(&fx), before);
    assert!(ran_ok(&fx.ran(&run, "k1", &launch())));
    let intent = intent_of(&fx, &run, "k1");
    // The use names this launch's intent, in this run.
    let (used, used_run): (String, String) = fx
        .db()
        .query_row(
            "SELECT invocation_id, run_id FROM approval_use WHERE approval_id = ?1",
            [approval.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (used.as_str(), used_run.as_str()),
        (intent.as_str(), run.as_str())
    );
    assert_eq!(approval_row(&fx, &approval), (1, "EXHAUSTED".to_owned()));
    // Its charge: exactly the workload's three dimensions at the intent's
    // own bounds, from the source WORKLOAD, on this run's root -- and
    // nothing else was charged.
    let (wall_clock, stream_limit): (i64, i64) = fx
        .db()
        .query_row(
            "SELECT wall_clock_s, stream_limit FROM workload WHERE invocation_id = ?1",
            [intent.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let db = fx.db();
    let mut statement = db
        .prepare(
            "SELECT node_id, dimension, source, amount FROM budget_spend \
             WHERE invocation_id = ?1 ORDER BY dimension",
        )
        .unwrap();
    let charged: Vec<(String, String, String, i64)> = statement
        .query_map([intent.as_str()], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    drop(statement);
    drop(db);
    let expected: Vec<(String, String, String, i64)> = [
        ("process_output_bytes", 2 * stream_limit),
        ("workload_launches", 1),
        ("workload_seconds", wall_clock),
    ]
    .iter()
    .map(|(d, a)| (node.clone(), (*d).to_owned(), "WORKLOAD".to_owned(), *a))
    .collect();
    assert_eq!(charged, expected);
    assert_eq!(fx.count("SELECT count(*) FROM budget_spend"), spends + 3);
    for (dimension, amount) in [
        (Dimension::WorkloadLaunches, 1),
        (Dimension::WorkloadSeconds, wall_clock),
        (Dimension::ProcessOutputBytes, 2 * stream_limit),
    ] {
        let was = before
            .iter()
            .find(|l| l.0 == node && l.1 == dimension.as_str())
            .unwrap()
            .3;
        assert_eq!(
            line(&fx, &node, dimension)[1],
            was + amount,
            "{dimension:?}"
        );
    }
    // Spent, never again: the same launch asks anew and charges nothing.
    let after = ledger(&fx);
    let (_, reason, _) = denied(&fx.answered(&run, "k2", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(ledger(&fx), after);
    m6x(
        "approval-use-intent-charge-one",
        E2E,
        &[4, 10],
        "1-use+1-intent+3-charges",
    );
}

// ---------------------------------------------------------------------------
// X13: a standing grant and the budget (test builds only).
// ---------------------------------------------------------------------------

#[test]
fn m6_7_a_grant_is_not_spent_on_a_budget_refusal() {
    let mut fx = grant_fx();
    let grant = create(&mut fx, &creation(&[&["--check"]], None));
    let run = ready_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let free = free_launches(&mut fx, &node);
    let hold = reserve(&mut fx, &node, "hold-every-launch", &launches(free));
    // Covered by the grant -- and the run's root has no launch left: the
    // launch is refused for its budget, and the grant is not spent.
    assert_eq!(
        refused(&fx.answered(&run, "k1", &call(FIXTURE, &["--check"]))),
        R::BudgetExhausted
    );
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    assert_eq!(traces(&fx), (0, 0, 0, 0, 0));
    // A vector outside the grant is denied for want of a human, budget or
    // not: a reservation answers no policy question.
    no_human(&fx.answered(&run, "k2", &call(FIXTURE, &["--other"])));
    assert_eq!(traces(&fx), (0, 0, 0, 0, 0));
    // The child settles, having spent nothing: every launch goes back, and
    // the covered launch runs on one use of the grant and one charge.
    assert_eq!(settle(&mut fx, &hold), launches(free));
    assert!(ran_ok(&fx.ran(&run, "k3", &call(FIXTURE, &["--check"]))));
    assert_eq!(grant_row(&fx, &grant).0, 1);
    let intent = intent_of(&fx, &run, "k3");
    assert_eq!(
        fx.one("SELECT invocation_id FROM standing_grant_use"),
        intent
    );
    assert_eq!(traces(&fx), (0, 1, 1, 3, 1));
    assert_eq!(line(&fx, &node, Dimension::WorkloadLaunches)[1], 1);
    m6x(
        "grant-not-spent-on-budget-refusal",
        ISOLATED,
        &[9, 10],
        "refused+grant-0;settled+grant-1",
    );
}

#[test]
fn m6_7_a_grant_across_runs_never_passes_its_total_and_each_run_pays_its_own_root() {
    let mut fx = grant_fx();
    // Runs share the workspace, and one launch's output marks it (ADR-0062):
    // a grant for more than one run says so at its creation (ADR-0084 §7).
    let mut asked = creation(&[&["--check"]], Some(2));
    asked.conditions = GrantConditions::new(TaintLevel::LocalUnverified, false).unwrap();
    let grant = create(&mut fx, &asked);
    let first = ready_run(&mut fx, "r1");
    let second = ready_run(&mut fx, "r2");
    let third = fx.run("r3", &[GRANT]);
    let roots = [root(&fx, &first), root(&fx, &second), root(&fx, &third)];
    // Each run fans out: a child holds half its launches. A child is no
    // grant: the fan-out adds no use.
    let mut children = Vec::new();
    for (n, node) in roots.iter().enumerate() {
        let half = free_launches(&mut fx, node) >> 1;
        children.push((
            reserve(&mut fx, node, &format!("child-{n}"), &launches(half)),
            half,
        ));
    }
    // One session, one key namespace across its runs: each launch its own key.
    assert!(ran_ok(&fx.ran(&first, "f1", &call(FIXTURE, &["--check"]))));
    assert!(ran_ok(&fx.ran(&second, "s1", &call(FIXTURE, &["--check"]))));
    assert_eq!(grant_row(&fx, &grant).0, 2);
    // The grant's total is spent: a third run, with budget to spare, is
    // denied for want of a human, and nothing is charged for it.
    no_human(&fx.answered(&third, "t1", &call(FIXTURE, &["--check"])));
    assert_eq!(grant_row(&fx, &grant).0, 2);
    let used: Vec<String> = {
        let db = fx.db();
        let mut statement = db
            .prepare("SELECT run_id FROM standing_grant_use ORDER BY seq")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    assert_eq!(used, [first.as_str(), second.as_str()]);
    // Each launch charged its own run's root, never another's, and no child.
    assert_eq!(line(&fx, &roots[0], Dimension::WorkloadLaunches)[1], 1);
    assert_eq!(line(&fx, &roots[1], Dimension::WorkloadLaunches)[1], 1);
    assert_eq!(line(&fx, &roots[2], Dimension::WorkloadLaunches)[1], 0);
    // Every child settles whole: it spent nothing, so all of it goes back.
    for (child, half) in &children {
        assert_eq!(settle(&mut fx, child), launches(*half));
    }
    m6x(
        "grant-fan-out-bounded-by-its-total",
        ISOLATED,
        &[9, 10],
        "2-of-2+third-denied+own-roots",
    );
}

// ---------------------------------------------------------------------------
// The hierarchy M6 has: a child budget is never an approval.
// ---------------------------------------------------------------------------

#[test]
fn m6_7_a_budget_relationship_is_never_an_approval() {
    let mut fx = approval_fx(1);
    let run = ready_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let child = reserve(&mut fx, &node, "child", &launches(10));
    let grandchild = reserve(&mut fx, &child, "grandchild", &launches(4));
    // Reserving wrote no request, approval or grant.
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM approval"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant"), 0);
    // A launch that needs an approval is asked for, not allowed, whatever
    // the run holds in reserve.
    let (_, reason, _) = denied(&fx.answered(&run, "k0", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 1);
    let (request, hash) = newest_request(&fx);
    let decided = serve(
        &mut fx,
        &Request::Decide {
            request_id: RequestId::new(&request).unwrap(),
            binding_sha256: Digest::new(&hash).unwrap(),
            decision: Verdict::Approve,
        },
    );
    assert!(matches!(decided, Response::Decided(_)), "{decided:?}");
    let approval = approval_of(&fx, &request);
    // The tree changes; the binding does not: the budget is no member of it.
    assert_eq!(settle(&mut fx, &grandchild), launches(4));
    assert_eq!(settle(&mut fx, &child), launches(10));
    assert!(ran_ok(&fx.ran(&run, "k1", &launch())));
    assert_eq!(approval_row(&fx, &approval), (1, "EXHAUSTED".to_owned()));
    let (_, hash_spent): (String, String) = fx
        .db()
        .query_row(
            "SELECT r.request_id, r.binding_sha256 FROM approval_use u \
             JOIN approval a ON a.approval_id = u.approval_id \
             JOIN approval_request r ON r.request_id = a.request_id",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(hash_spent, hash);
    // A settled child holds nothing an approval could be spent from.
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM budget_spend WHERE node_id != '{node}'"
        )),
        0
    );
    m6x(
        "budget-relationship-no-approval",
        ISOLATED,
        &[3, 10],
        "asked+binding-unmoved+spent-once",
    );
}

// ---------------------------------------------------------------------------
// X3/X5: another run's approval and root are never this run's.
// ---------------------------------------------------------------------------

#[test]
fn m6_7_another_runs_approval_and_root_are_never_this_runs() {
    let mut fx = approval_fx(1);
    let first = warm_run(&mut fx, "r1");
    let second = warm_run(&mut fx, "r2");
    let (one, two) = (root(&fx, &first), root(&fx, &second));
    let granted = asked_and_decided(&mut fx, &first, "k0", &launch(), Verdict::Approve);
    let approval = approval_of(&fx, &granted);
    // The second run's launch binds the very same bytes -- and asks for its
    // own approval: a hash is an identity, never an authority.
    let (_, reason, _) = denied(&fx.answered(&second, "o0", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    let (asked, hash) = newest_request(&fx);
    assert_ne!(asked, granted);
    assert_eq!(
        hash,
        fx.one(&format!(
            "SELECT binding_sha256 FROM approval_request WHERE request_id = '{granted}'"
        )),
        "one binding, two runs"
    );
    assert_eq!(approval_row(&fx, &approval), (0, "OPEN".to_owned()));
    // The second run's root is held whole by a child: the first run's
    // approved launch is charged to the first run's root alone.
    let free = free_launches(&mut fx, &two);
    let hold = reserve(&mut fx, &two, "hold", &launches(free));
    let two_before = line(&fx, &two, Dimension::WorkloadLaunches);
    assert!(ran_ok(&fx.ran(&first, "k1", &launch())));
    assert_eq!(approval_row(&fx, &approval), (1, "EXHAUSTED".to_owned()));
    assert_eq!(line(&fx, &one, Dimension::WorkloadLaunches)[1], 2);
    assert_eq!(line(&fx, &two, Dimension::WorkloadLaunches), two_before);
    // The second run's own approval: granted, then refused for the second
    // run's own budget, unspent; spent once that budget is back.
    let decided = serve(
        &mut fx,
        &Request::Decide {
            request_id: RequestId::new(&asked).unwrap(),
            binding_sha256: Digest::new(&hash).unwrap(),
            decision: Verdict::Approve,
        },
    );
    assert!(matches!(decided, Response::Decided(_)), "{decided:?}");
    let own = approval_of(&fx, &asked);
    assert_eq!(
        refused(&fx.answered(&second, "o1", &launch())),
        R::BudgetExhausted
    );
    assert_eq!(approval_row(&fx, &own), (0, "OPEN".to_owned()));
    assert_eq!(settle(&mut fx, &hold), launches(free));
    assert!(ran_ok(&fx.ran(&second, "o2", &launch())));
    assert_eq!(approval_row(&fx, &own), (1, "EXHAUSTED".to_owned()));
    assert_eq!(line(&fx, &two, Dimension::WorkloadLaunches)[1], 2);
    assert_eq!(line(&fx, &one, Dimension::WorkloadLaunches)[1], 2);
    m6x(
        "another-runs-approval-and-root",
        E2E,
        &[3, 10],
        "own-request+own-approval+own-root",
    );
}

// ---------------------------------------------------------------------------
// X14: a preview is no authority.
// ---------------------------------------------------------------------------

#[test]
fn m6_7_a_preview_asks_for_spends_and_charges_nothing() {
    let mut fx = approval_fx(1);
    let run = warm_run(&mut fx, "r1");
    let before = traces(&fx);
    let previewed = |body: &DwkpBody| -> DecisionEffect {
        match body {
            DwkpBody::ToolPreviewedV5(preview) => preview.plan.effect,
            other => panic!("not previewed: {other:?}"),
        }
    };
    // Before any request: the preview says an approval is needed, and asks
    // for none.
    assert_ne!(
        previewed(&fx.preview(&run, &launch())),
        DecisionEffect::Allow
    );
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 0);
    let request = asked_and_decided(&mut fx, &run, "k0", &launch(), Verdict::Approve);
    let approval = approval_of(&fx, &request);
    // Approved: the preview says the launch would run -- and spends,
    // charges and starts nothing.
    assert_eq!(
        previewed(&fx.preview(&run, &launch())),
        DecisionEffect::Allow
    );
    assert_eq!(approval_row(&fx, &approval), (0, "OPEN".to_owned()));
    assert_eq!(traces(&fx), before);
    // A drifted preview records nothing; the drifted launch is another
    // binding, asked for, and the approval stays unspent.
    let drifted = call(FIXTURE, &["--approved", "--and-more"]);
    assert_ne!(
        previewed(&fx.preview(&run, &drifted)),
        DecisionEffect::Allow
    );
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 1);
    let (_, reason, _) = denied(&fx.answered(&run, "k1", &drifted));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 2);
    assert_eq!(approval_row(&fx, &approval), (0, "OPEN".to_owned()));
    assert_eq!(traces(&fx), before);
    // The exact launch spends it, once.
    assert!(ran_ok(&fx.ran(&run, "k2", &launch())));
    assert_eq!(approval_row(&fx, &approval), (1, "EXHAUSTED".to_owned()));
    let (uses, grants, intents, spends, starts) = traces(&fx);
    assert_eq!(
        (uses, grants, intents, spends, starts),
        (1, 0, before.2 + 1, before.3 + 3, before.4 + 1)
    );
    m6x(
        "preview-no-authority",
        E2E,
        &[2, 4],
        "previews-wrote-nothing+drift-asked+exact-spent",
    );
}

// ---------------------------------------------------------------------------
// X9/X11: endings leave uses and charges as they were.
// ---------------------------------------------------------------------------

#[test]
fn m6_7_a_repetition_ending_spends_no_open_approval_and_refunds_nothing() {
    let mut fx = approval_fx(1);
    let run = warm_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let granted = asked_and_decided(&mut fx, &run, "k0", &launch(), Verdict::Approve);
    let approval = approval_of(&fx, &granted);
    let charged = ledger(&fx);
    let before = traces(&fx);
    // Three explicit denials of another binding end the run.
    let other = call(FIXTURE, &["--other"]);
    for n in 1..=approvals::MAX_DENIALS_PER_BINDING {
        asked_and_decided(&mut fx, &run, &format!("d{n}"), &other, Verdict::Deny);
    }
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM run WHERE run_id = '{}'",
            run.as_str()
        )),
        "REAPED"
    );
    assert_eq!(fx.one("SELECT fault FROM run_fault"), "REPETITION");
    // The open approval is never spent: the run's authority has ended.
    assert!(matches!(
        fx.answered(&run, "k1", &launch()),
        DwkpBody::ToolRefusedV5(_)
    ));
    assert_eq!(approval_row(&fx, &approval).0, 0);
    // Nothing was refunded and nothing new charged: the warm-up's spend
    // stands; the root's lines are exactly as they were.
    assert_eq!(traces(&fx), before);
    assert_eq!(ledger(&fx), charged);
    assert_eq!(line(&fx, &node, Dimension::WorkloadLaunches)[1], 1);
    // A restart resurrects neither the run nor its approval.
    fx.restart(Some(IMAGE));
    assert!(matches!(
        fx.answered(&run, "k2", &launch()),
        DwkpBody::ToolRefusedV5(_)
    ));
    assert_eq!(approval_row(&fx, &approval).0, 0);
    assert_eq!(traces(&fx), before);
    assert_eq!(ledger(&fx), charged);
    m6x(
        "repetition-ending-no-spend-no-refund",
        E2E,
        &[5, 8, 10],
        "REAPED+approval-unspent+charges-kept",
    );
}

#[test]
fn m6_7_a_revocation_after_a_budget_refusal_is_final() {
    let mut fx = approval_fx(1);
    let run = ready_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let granted = asked_and_decided(&mut fx, &run, "k0", &launch(), Verdict::Approve);
    let approval = approval_of(&fx, &granted);
    let free = free_launches(&mut fx, &node);
    let hold = reserve(&mut fx, &node, "hold", &launches(free));
    assert_eq!(
        refused(&fx.answered(&run, "k1", &launch())),
        R::BudgetExhausted
    );
    assert_eq!(approval_row(&fx, &approval), (0, "OPEN".to_owned()));
    assert_eq!(traces(&fx), (0, 0, 0, 0, 0));
    // The grantor revokes the approval the refusal left open.
    let hash = fx.one(&format!(
        "SELECT binding_sha256 FROM approval_request WHERE request_id = '{granted}'"
    ));
    let revoked = serve(
        &mut fx,
        &Request::Revoke {
            request_id: RequestId::new(&granted).unwrap(),
            approval_id: Digest::new(&approval).unwrap(),
            binding_sha256: Digest::new(&hash).unwrap(),
        },
    );
    assert!(matches!(revoked, Response::Revoked(_)), "{revoked:?}");
    assert_eq!(approval_row(&fx, &approval), (0, "REVOKED".to_owned()));
    // With the budget back, the revocation stands: the launch asks anew,
    // and nothing is spent, charged or started.
    assert_eq!(settle(&mut fx, &hold), launches(free));
    let (_, reason, _) = denied(&fx.answered(&run, "k2", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(approval_row(&fx, &approval), (0, "REVOKED".to_owned()));
    assert_eq!(traces(&fx), (0, 0, 0, 0, 0));
    assert_eq!(fx.count("SELECT count(*) FROM approval_request"), 2);
    m6x(
        "revocation-after-budget-refusal",
        E2E,
        &[5, 10],
        "REVOKED+asked-anew+uncharged",
    );
}

#[test]
fn m6_7_a_replay_after_a_restart_mints_no_use_no_charge_and_no_effect() {
    let mut fx = approval_fx(2);
    let run = warm_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let granted = asked_and_decided(&mut fx, &run, "k0", &launch(), Verdict::Approve);
    let approval = approval_of(&fx, &granted);
    assert!(ran_ok(&fx.ran(&run, "k1", &launch())));
    assert_eq!(approval_row(&fx, &approval), (1, "OPEN".to_owned()));
    let charged = ledger(&fx);
    let before = traces(&fx);
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    // The old run's replay is no second effect, use or charge, and a new
    // key of the old run is fenced: the approval's remaining use is not
    // revived.
    assert!(!ran_ok(&fx.ran(&run, "k1", &launch())) || traces(&fx) == before);
    assert_eq!(traces(&fx), before);
    assert_eq!(refused(&fx.answered(&run, "k2", &launch())), R::UnknownRun);
    assert_eq!(approval_row(&fx, &approval).0, 1);
    assert_eq!(traces(&fx), before);
    assert_eq!(ledger(&fx), charged);
    // A run of the new tenure has a root of its own, allocated anew from
    // configuration; the old root keeps its spend; the old approval is not
    // the new run's.
    let fresh = ready_run(&mut fx, "r2");
    let new_root = root(&fx, &fresh);
    assert_ne!(new_root, node);
    assert_eq!(line(&fx, &new_root, Dimension::WorkloadLaunches)[1], 0);
    assert_eq!(line(&fx, &node, Dimension::WorkloadLaunches)[1], 2);
    let (_, reason, _) = denied(&fx.answered(&fresh, "n1", &launch()));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    assert_eq!(approval_row(&fx, &approval).0, 1);
    assert_eq!(traces(&fx), before);
    m6x(
        "replay-after-restart-mints-nothing",
        E2E,
        &[4, 5, 10],
        "UNKNOWN_RUN+uses-1+charges-kept",
    );
}
