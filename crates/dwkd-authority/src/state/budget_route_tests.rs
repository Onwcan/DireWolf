//! M6.5 (ADR-0085, Proposed): the hierarchical budget ledger through the
//! real authority and store -- runs admitted over the in-process
//! dispatcher, the sandboxed `process.exec` route, the real ledger, its
//! triggers, transactions and audit -- with the route tests' fake broker,
//! which runs nothing.
//!
//! **Every child here is a test build's.** No production path creates a
//! child budget: no producer of a parent-child run exists before the agent
//! loop (ADR-0085 §5). A child is reserved and settled through
//! `budget::reserve` and `budget::settle`, compiled into test builds alone
//! (TX082), on the same schema, triggers and arithmetic a shipped build
//! has. Roots, spends and their refusals are the shipped paths.
//!
//! Each `BUDGET-EVIDENCE` line is printed only after the assertions before
//! it held; `make budget-ledger-evidence` requires every case.

#![allow(clippy::integer_division, clippy::too_many_lines)]

use std::sync::Barrier;
use std::sync::atomic::AtomicBool;

use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};

use super::*;
use crate::state::ApproverPrincipal;
use crate::state::AuthorityError;
use crate::state::budget::{self, BudgetRefused, Dimension, Effect, Vector};
use crate::state::net_http::NetBudget;
use dwk_proto::approverp;

/// The operator's approver (ADR-0067): never a runtime's uid.
const APPROVER: u32 = 2001;

fn budget_evidence(case: &str, level: &str, outcome: &str) {
    println!(
        "BUDGET-EVIDENCE {{\"suite\":\"authority-budget-ledger\",\"case\":\"{case}\",\"level\":\"{level}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

fn v(pairs: &[(Dimension, u64)]) -> Vector {
    Vector::of(pairs).unwrap()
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

/// A line's `[A, S, C, T]`.
fn line(fx: &Fixture, node: &str, d: Dimension) -> [u64; 4] {
    fx.db()
        .query_row(
            "SELECT allocated, spent, delegated, consumed FROM budget_line \
             WHERE node_id = ?1 AND dimension = ?2",
            rusqlite::params![node, d.as_str()],
            |row| {
                Ok([
                    u64::try_from(row.get::<_, i64>(0)?).unwrap(),
                    u64::try_from(row.get::<_, i64>(1)?).unwrap(),
                    u64::try_from(row.get::<_, i64>(2)?).unwrap(),
                    u64::try_from(row.get::<_, i64>(3)?).unwrap(),
                ])
            },
        )
        .unwrap()
}

fn available(fx: &mut Fixture, node: &str) -> Vector {
    fx.authority()
        .transact(|work| budget::available(work, node))
        .unwrap()
}

fn reserve(
    fx: &mut Fixture,
    parent: &str,
    key: &str,
    amount: &Vector,
) -> Result<String, BudgetRefused> {
    fx.authority()
        .transact(|work| budget::reserve_child_budget(work, parent, key, amount))
        .unwrap()
}

fn settle(fx: &mut Fixture, node: &str) -> Result<Vector, BudgetRefused> {
    fx.authority()
        .transact(|work| budget::settle_child_budget(work, node))
        .unwrap()
}

fn budget_events(fx: &Fixture, event: &str) -> usize {
    fx.events().iter().filter(|e| *e == event).count()
}

/// A run, its environment `READY`, and one settled workload whose row a
/// raw intent copies.
fn seeded_run(fx: &mut Fixture, key: &str) -> RunId {
    let run = fx.run(key, &[GRANT]);
    fx.ready(&run);
    assert!(matches!(
        fx.ran(&run, &format!("{key}-seed"), &call(TRUE, &[])),
        DwkpBody::ToolResultV5(_)
    ));
    run
}

/// A `LAUNCHING` intent of `run`, raw, in its `READY` environment, with
/// the bounds `wall_clock_s` and `stream_limit`: the shape a child's spend
/// needs -- no production path charges a child. Schema 19 accepts a spend
/// on it only at exactly those bounds.
pub(super) fn raw_intent(
    fx: &Fixture,
    run: &RunId,
    n: u32,
    wall_clock_s: u64,
    stream_limit: u64,
) -> String {
    let id = format!("inv_{n:026}");
    let hex = "a".repeat(64);
    fx.db()
        .execute_batch(&format!(
            "INSERT INTO workload (invocation_id, run_id, environment_id, idempotency_key, \
             request_digest, executable_path, executable_sha256, arg_count, argv_sha256, \
             stream_limit, wall_clock_s, incarnation, state, intent_ms) \
             SELECT '{id}', run_id, environment_id, 'raw-{n}', '{hex}', '{TRUE}', '{hex}', 0, \
             '{hex}', {stream_limit}, {wall_clock_s}, 1, 'LAUNCHING', 0 FROM environment \
             WHERE run_id = '{run}' AND state = 'READY'",
            run = run.as_str()
        ))
        .unwrap();
    id
}

fn raw_settle(fx: &Fixture, id: &str) {
    fx.db()
        .execute_batch(&format!(
            "UPDATE workload SET state = 'FAILED', failure = 'RAW', ended_ms = intent_ms \
             WHERE invocation_id = '{id}'"
        ))
        .unwrap();
}

/// Charge `node` for a raw intent, settled after: the shipped journal and
/// triggers, on a child no shipped path charges. The intent's bounds are
/// the amount's own -- its seconds, half its capture capacity -- so each
/// dimension charged is exactly its bound (a launch is one).
pub(super) fn spend_on(
    fx: &mut Fixture,
    run: &RunId,
    node: &str,
    n: u32,
    amount: &Vector,
) -> Result<(), AuthorityError> {
    assert!(amount.get(Dimension::WorkloadLaunches).get() <= 1);
    let seconds = amount.get(Dimension::WorkloadSeconds).get().max(1);
    let stream = (amount.get(Dimension::ProcessOutputBytes).get() / 2).max(1);
    let id = raw_intent(fx, run, n, seconds, stream);
    let charged = fx.authority().transact(|work| {
        budget::charge_budget_node(work, node, Effect::Workload { invocation: &id }, amount)
    });
    raw_settle(fx, &id);
    charged
}

fn launches(n: u64) -> Vector {
    v(&[(Dimension::WorkloadLaunches, n)])
}

// --- roots and spends: the shipped paths ------------------------------------

#[test]
fn m6_5_a_root_is_allocated_once_at_admission_from_configuration() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    let configured =
        budget::root_allocation(NetBudget::default(), Some(&sandbox(IMAGE, &manifest()))).amounts;
    for d in Dimension::ALL {
        assert_eq!(
            line(&fx, &node, d),
            [configured.get(d).get(), 0, 0, 0],
            "{d:?}: allocated from configuration, nothing spent"
        );
    }
    assert_eq!(fx.count("SELECT contract FROM budget_node"), 19);
    assert_eq!(
        fx.one("SELECT origin || '/' || state || '/' || depth FROM budget_node"),
        "ADMISSION/OPEN/0"
    );
    assert_eq!(budget_events(&fx, "budget.allocated"), 1);
    budget_evidence(
        "root-allocated-at-admission",
        "end-to-end-fake-broker",
        "configuration-once",
    );
    // The same admission, replayed: the same run, no second root, no record.
    let again = fx.run("r1", &[GRANT]);
    assert_eq!(again, run);
    assert_eq!(fx.count("SELECT count(*) FROM budget_node"), 1);
    assert_eq!(budget_events(&fx, "budget.allocated"), 1);
    // Another admission is another run, with a root of its own.
    let other = fx.run("r2", &[GRANT]);
    assert_ne!(root(&fx, &other), node);
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_node WHERE parent_id IS NULL"),
        2
    );
    budget_evidence(
        "admission-replay-allocates-nothing",
        "end-to-end-fake-broker",
        "same-run-same-root",
    );
}

#[test]
fn m6_5_a_workload_is_charged_with_its_intent_and_never_refunded() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    let body = fx.ran(&run, "k1", &call(TRUE, &[]));
    assert!(matches!(body, DwkpBody::ToolResultV5(_)), "{body:?}");
    // One launch and the whole wall-clock bound (600 s), whatever it used.
    assert_eq!(line(&fx, &node, Dimension::WorkloadLaunches)[1], 1);
    assert_eq!(line(&fx, &node, Dimension::WorkloadSeconds)[1], 600);
    for d in [
        Dimension::NetRequests,
        Dimension::NetBytesOut,
        Dimension::NetBytesIn,
    ] {
        assert_eq!(line(&fx, &node, d)[1], 0, "{d:?}: no unit becomes another");
    }
    // M6.5.1: and its capture capacity, both streams at the default bound.
    assert_eq!(
        line(&fx, &node, Dimension::ProcessOutputBytes)[1],
        2 * 131_072
    );
    let invocation = fx.one("SELECT invocation_id FROM workload");
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM budget_spend WHERE invocation_id = '{invocation}' \
             AND source = 'WORKLOAD' AND hop = 0"
        )),
        3,
        "one spend per dimension, on the workload's intent"
    );
    assert_eq!(fx.one("SELECT state FROM workload"), "COMPLETED");
    assert_eq!(budget_events(&fx, "budget.spent"), 1);
    budget_evidence(
        "workload-charged-at-intent",
        "end-to-end-fake-broker",
        "1-launch-600s-never-refunded",
    );
    // The same key again: the public route refuses a key it has bound
    // (the namespace every tool shares) -- nothing runs, nothing is charged
    // again.
    let again = fx.answered(&run, "k1", &call(TRUE, &[]));
    assert_eq!(refused(&again), R::IdempotencyKeyReused, "{again:?}");
    assert_eq!(fx.count("SELECT count(*) FROM budget_spend"), 3);
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1);
    assert_eq!(line(&fx, &node, Dimension::WorkloadSeconds)[1], 600);
    budget_evidence(
        "workload-replay-charged-once",
        "end-to-end-fake-broker",
        "key-reused-no-second-spend",
    );
}

#[test]
fn m6_5_the_routes_own_ceiling_still_holds() {
    // A run admitted before the operator's sandbox is attached: its root
    // holds the workload defaults (100 launches, 3 600 s); the sandbox
    // attached after allows one launch and 500 s. Each of the route's
    // ceilings refuses on its own with the ledger's capacity left -- a
    // launch whose 600 s bound is past the route's seconds, then a second
    // launch past its count: two ceilings, each enforced.
    let mut fx = Fixture::new(custom());
    let run = fx.run("r1", &[GRANT]);
    let config = SandboxConfig::new(
        TRUE,
        "/run/dw-fake-runtime.sock",
        IMAGE,
        PROBE,
        NetworkTopology::NoNetwork,
        WorkspaceSetting::UnverifiedEvidence,
    )
    .unwrap()
    .with_workloads(
        &manifest(),
        WorkloadBudget {
            workloads: 1,
            seconds: 500,
        },
    )
    .unwrap();
    fx.authority().attach_sandbox(config).unwrap();
    fx.ready(&run);
    let node = root(&fx, &run);
    let timed = |seconds: u32| {
        format!(r#"{{"executable":"{TRUE}","args":[],"timeout_seconds":{seconds}}}"#)
    };
    // The seconds: a 600 s bound is past the route's 500, refused, though
    // the ledger's 3 600 would hold it.
    assert_eq!(
        refused(&fx.answered(&run, "k0", &call(TRUE, &[]))),
        R::BudgetExhausted
    );
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadSeconds),
        [3_600, 0, 0, 0]
    );
    assert!(fx.fake.asked_for("workload.start").is_empty());
    // The count: one launch within both, then a second within the route's
    // seconds but past its one launch.
    assert!(matches!(
        fx.ran(&run, "k1", &timed(100)),
        DwkpBody::ToolResultV5(_)
    ));
    assert_eq!(
        refused(&fx.answered(&run, "k2", &timed(100))),
        R::BudgetExhausted
    );
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 1, 0, 0]
    );
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadSeconds),
        [3_600, 100, 0, 0]
    );
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1);
    budget_evidence(
        "route-ceiling-independent",
        "end-to-end-fake-broker",
        "route-refuses-ledger-left-99",
    );
}

#[test]
fn m6_5_an_interrupted_workload_keeps_its_charge() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    fx.fake.running(100);
    let Dispatched::Parked(_parked) = fx.exec(&run, "k1", &call(TRUE, &[])) else {
        panic!("a running launch is parked")
    };
    assert_eq!(line(&fx, &node, Dimension::WorkloadSeconds)[1], 600);
    // A restart: the workload is UNKNOWN, never run again -- and its charge
    // stands; nothing the restart does refills the root.
    fx.restart(Some(IMAGE));
    assert_eq!(fx.one("SELECT state FROM workload"), "UNKNOWN");
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 1, 0, 0]
    );
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadSeconds),
        [3_600, 600, 0, 0]
    );
    assert_eq!(fx.count("SELECT count(*) FROM budget_spend"), 3);
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_node"),
        1,
        "no root re-minted"
    );
    budget_evidence(
        "unknown-outcome-keeps-charge",
        "end-to-end-fake-broker",
        "UNKNOWN-charge-stands",
    );
}

// --- the hierarchy: test builds only --------------------------------------

#[test]
fn m6_5_a_childs_reservation_is_a_ceiling_for_the_route() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    // A child takes every launch the root has: the route's own budget (100)
    // would allow one, the root has none left.
    let child = reserve(&mut fx, &node, "all-launches", &launches(100)).unwrap();
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 0, 100, 0]
    );
    assert_eq!(
        refused(&fx.answered(&run, "k1", &call(TRUE, &[]))),
        R::BudgetExhausted
    );
    assert!(
        fx.fake.asked_for("workload.start").is_empty(),
        "nothing started"
    );
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 0, "no intent");
    // The child settles, having spent nothing: all 100 go back, and the
    // launch runs.
    assert_eq!(settle(&mut fx, &child), Ok(launches(100)));
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 0, 0, 0]
    );
    assert!(matches!(
        fx.ran(&run, "k1", &call(TRUE, &[])),
        DwkpBody::ToolResultV5(_)
    ));
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 1, 0, 0]
    );
    budget_evidence(
        "workload-hierarchy-ceiling",
        "isolated-positive",
        "child-holds-route-refuses",
    );
}

#[test]
fn m6_5_an_approval_is_not_spent_on_a_budget_refusal() {
    let policy = PolicySet {
        profile: "m65a".to_owned(),
        sources: vec![PolicySource {
            name: "m65a.toml".to_owned(),
            text: "schema_version = 1\n\n[meta]\nname = \"m65a\"\n\n[[rule]]\n\
                   id = \"approve-fixture\"\neffect = \"REQUIRE_APPROVAL\"\n\
                   reason = \"SENSITIVE_PATH\"\nwhen.verb = \"process.exec\"\n\
                   when.environment = \"sandbox\"\nwhen.executable_in = [\"fixture\"]\n\
                   approval.scope = \"exact_action\"\napproval.ttl = \"10m\"\n\
                   approval.max_uses = 1\n\n[[rule]]\nid = \"allow-sandbox-exec\"\n\
                   effect = \"ALLOW\"\nwhen.verb = \"process.exec\"\n\
                   when.environment = \"sandbox\"\n\n[[rule]]\nid = \"default\"\n\
                   effect = \"DENY\"\nreason = \"NO_MATCHING_RULE\"\n"
                .to_owned(),
        }],
    };
    let mut fx = Fixture::with(policy, None);
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    let launch = call(FIXTURE, &["--approved"]);
    let (_, reason, _) = denied(&fx.answered(&run, "k0", &launch));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    let request = fx.one("SELECT request_id FROM approval_request WHERE state = 'PENDING'");
    let hash = fx.one("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
    let decided = fx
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
    assert!(
        matches!(decided, approverp::Response::Decided(_)),
        "{decided:?}"
    );
    // Approved at A1 -- and the root's launches are all held by a child: the
    // launch is refused for its budget, and the approval is not spent.
    let child = reserve(&mut fx, &node, "hold", &launches(100)).unwrap();
    assert_eq!(
        refused(&fx.answered(&run, "k1", &launch)),
        R::BudgetExhausted
    );
    assert_eq!(
        fx.count("SELECT count(*) FROM approval_use"),
        0,
        "nothing spent"
    );
    assert_eq!(fx.one("SELECT state FROM approval"), "OPEN");
    assert_eq!(fx.count("SELECT count(*) FROM budget_spend"), 0);
    // An available budget does not satisfy REQUIRE_APPROVAL: with the budget
    // back, the launch runs only because the approval is spent.
    assert_eq!(settle(&mut fx, &child), Ok(launches(100)));
    assert!(matches!(
        fx.ran(&run, "k1", &launch),
        DwkpBody::ToolResultV5(_)
    ));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 1);
    assert_eq!(fx.one("SELECT state FROM approval"), "EXHAUSTED");
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 1, 0, 0]
    );
    budget_evidence(
        "approval-budget-integrity",
        "isolated-positive",
        "refused-unspent-then-spent-once",
    );
}

#[test]
fn m6_5_reservations_are_subtractive_and_replay_safe() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    let requests = |n: u64| v(&[(Dimension::NetRequests, n)]);
    // 100 requests: 40 to A, 35 to B, 25 left; all 100 still accounted for.
    let a = reserve(&mut fx, &node, "a", &requests(40)).unwrap();
    let b = reserve(&mut fx, &node, "b", &requests(35)).unwrap();
    assert_eq!(line(&fx, &node, Dimension::NetRequests), [100, 0, 75, 0]);
    assert_eq!(
        available(&mut fx, &node).get(Dimension::NetRequests).get(),
        25
    );
    assert_eq!(line(&fx, &a, Dimension::NetRequests), [40, 0, 0, 0]);
    // Exactly the rest fits; one unit more does not, and changes nothing.
    assert_eq!(
        reserve(&mut fx, &node, "c", &requests(26)),
        Err(BudgetRefused::Insufficient)
    );
    let c = reserve(&mut fx, &node, "c", &requests(25)).unwrap();
    assert_eq!(
        reserve(&mut fx, &node, "d", &requests(1)),
        Err(BudgetRefused::Insufficient)
    );
    assert_eq!(line(&fx, &node, Dimension::NetRequests), [100, 0, 100, 0]);
    // A vector short in one dimension is refused whole: nothing of it moves.
    let before = Dimension::ALL.map(|d| line(&fx, &node, d));
    let vector = v(&[(Dimension::NetBytesIn, 1), (Dimension::NetRequests, 1)]);
    assert_eq!(
        reserve(&mut fx, &node, "e", &vector),
        Err(BudgetRefused::Insufficient)
    );
    assert_eq!(Dimension::ALL.map(|d| line(&fx, &node, d)), before);
    budget_evidence(
        "reservation-subtractive",
        "isolated-positive",
        "40-35-25-of-100-exact-boundary",
    );
    // A replay names the child it made and moves nothing; another amount
    // under the same key is refused; a replay after settlement mints nothing.
    assert_eq!(reserve(&mut fx, &node, "a", &requests(40)), Ok(a.clone()));
    assert_eq!(
        reserve(&mut fx, &node, "a", &requests(41)),
        Err(BudgetRefused::KeyReused)
    );
    assert_eq!(budget_events(&fx, "budget.reserved"), 3);
    assert_eq!(settle(&mut fx, &b), Ok(requests(35)));
    assert_eq!(reserve(&mut fx, &node, "b", &requests(35)), Ok(b));
    assert_eq!(line(&fx, &node, Dimension::NetRequests), [100, 0, 65, 0]);
    assert_eq!(
        available(&mut fx, &node).get(Dimension::NetRequests).get(),
        35
    );
    assert_eq!(c.len(), 64);
    budget_evidence(
        "reservation-replay",
        "isolated-positive",
        "same-child-no-second-debit",
    );
}

#[test]
fn m6_5_nested_settlement_returns_only_what_was_never_spent() {
    let mut fx = fixture();
    let run = seeded_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let seconds = |n: u64| v(&[(Dimension::WorkloadSeconds, n)]);
    let start = line(&fx, &node, Dimension::WorkloadSeconds);
    assert_eq!(start, [3_600, 600, 0, 0], "the seed workload's charge");
    // Root gives A 60; A gives G 25; G spends 10 and settles: A gets 15 back,
    // and the 10 stay consumed under A.
    let a = reserve(&mut fx, &node, "a", &seconds(60)).unwrap();
    let g = reserve(&mut fx, &a, "g", &seconds(25)).unwrap();
    spend_on(&mut fx, &run, &g, 1, &seconds(10)).unwrap();
    assert_eq!(settle(&mut fx, &g), Ok(seconds(15)));
    assert_eq!(line(&fx, &a, Dimension::WorkloadSeconds), [60, 0, 0, 10]);
    assert_eq!(
        available(&mut fx, &a).get(Dimension::WorkloadSeconds).get(),
        50
    );
    // A spends 20 and settles: the root gets 60 - 20 - 10 = 30 back, and 30
    // stay consumed -- G's 10 counted once, never returned again.
    spend_on(&mut fx, &run, &a, 2, &seconds(20)).unwrap();
    assert_eq!(settle(&mut fx, &a), Ok(seconds(30)));
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadSeconds),
        [3_600, 600, 0, 30]
    );
    assert_eq!(
        available(&mut fx, &node)
            .get(Dimension::WorkloadSeconds)
            .get(),
        2_970
    );
    // Root conservation: A = F + every node's own spend.
    let spends: i64 =
        fx.count("SELECT sum(amount) FROM budget_spend WHERE dimension = 'workload_seconds'");
    assert_eq!(2_970 + spends, 3_600);
    // Two siblings under one child, one with a grandchild: each settles
    // after its own children, and the tree adds up again.
    let p = reserve(&mut fx, &node, "p", &seconds(90)).unwrap();
    let s1 = reserve(&mut fx, &p, "s1", &seconds(30)).unwrap();
    let s2 = reserve(&mut fx, &p, "s2", &seconds(30)).unwrap();
    let s2g = reserve(&mut fx, &s2, "g", &seconds(10)).unwrap();
    spend_on(&mut fx, &run, &s2g, 3, &seconds(4)).unwrap();
    spend_on(&mut fx, &run, &s1, 4, &seconds(7)).unwrap();
    assert_eq!(settle(&mut fx, &s2), Err(BudgetRefused::LiveChildren));
    assert_eq!(settle(&mut fx, &s2g), Ok(seconds(6)));
    assert_eq!(settle(&mut fx, &s2), Ok(seconds(26)));
    assert_eq!(settle(&mut fx, &s1), Ok(seconds(23)));
    assert_eq!(settle(&mut fx, &p), Ok(seconds(79)));
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadSeconds),
        [3_600, 600, 0, 41]
    );
    budget_evidence(
        "nested-settlement",
        "isolated-positive",
        "60-25-10-20-root-gets-30",
    );
}

#[test]
fn m6_5_settlement_is_once_after_children_and_terminal() {
    let mut fx = fixture();
    let run = seeded_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let child = reserve(&mut fx, &node, "c", &launches(3)).unwrap();
    let grandchild = reserve(&mut fx, &child, "g", &launches(1)).unwrap();
    assert_eq!(
        settle(&mut fx, &node),
        Err(BudgetRefused::NotAChild),
        "a root never settles"
    );
    assert_eq!(settle(&mut fx, &child), Err(BudgetRefused::LiveChildren));
    assert_eq!(settle(&mut fx, &grandchild), Ok(launches(1)));
    spend_on(&mut fx, &run, &child, 1, &launches(1)).unwrap();
    assert_eq!(settle(&mut fx, &child), Ok(launches(2)));
    assert_eq!(settle(&mut fx, &child), Err(BudgetRefused::NotOpen), "once");
    assert_eq!(budget_events(&fx, "budget.settled"), 2);
    // A settled node spends nothing and reserves nothing.
    let spent = spend_on(&mut fx, &run, &child, 2, &launches(1));
    assert!(
        matches!(spent, Err(AuthorityError::Rejected(_))),
        "{spent:?}"
    );
    assert_eq!(
        reserve(&mut fx, &child, "late", &launches(1)),
        Err(BudgetRefused::NotOpen)
    );
    // Nothing reopens it: the database refuses.
    let db = fx.db();
    for sql in [
        "UPDATE budget_node SET state = 'OPEN', settled_ms = NULL WHERE node_id = ?1",
        "UPDATE budget_node SET settled_ms = settled_ms + 1 WHERE node_id = ?1",
        "DELETE FROM budget_node WHERE node_id = ?1",
    ] {
        assert!(db.execute(sql, [&child]).is_err(), "{sql}");
    }
    // The database refuses on its own: a child under a settled parent, and
    // a settlement before a child's own children have settled -- a valid
    // settlement in every other respect, as the control below shows.
    let parent = reserve(&mut fx, &node, "p", &launches(2)).unwrap();
    let kid = reserve(&mut fx, &parent, "k", &launches(1)).unwrap();
    let settle_raw_sql =
        "UPDATE budget_node SET state = 'SETTLED', settled_ms = created_ms WHERE node_id = ?1";
    let db = fx.db();
    assert!(
        db.execute(settle_raw_sql, [&parent]).is_err(),
        "a node with an open child does not settle"
    );
    assert!(
        db.execute_batch(&format!(
            "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
             reservation_key, state, created_ms, settled_ms, contract) VALUES ('{}', '{node}', '{child}', \
             '{}', 2, 'RESERVATION', 'raw', 'OPEN', 0, NULL, 19)",
            "d".repeat(64),
            run.as_str()
        ))
        .is_err(),
        "no child under a settled parent"
    );
    drop(db);
    assert!(settle(&mut fx, &kid).is_ok());
    // The control: with its child settled, the same statement settles it
    // (rolled back -- the settlement that counts is the ledger's).
    let db = fx.db();
    db.execute_batch("SAVEPOINT control").unwrap();
    assert_eq!(db.execute(settle_raw_sql, [&parent]).unwrap(), 1);
    db.execute_batch("ROLLBACK TO control; RELEASE control")
        .unwrap();
    drop(db);
    assert!(settle(&mut fx, &parent).is_ok());
    assert_eq!(
        line(&fx, &node, Dimension::WorkloadLaunches),
        [100, 1, 0, 1]
    );
    budget_evidence(
        "settlement-terminal",
        "isolated-positive",
        "once-after-children-never-reopened",
    );
}

#[test]
fn m6_5_the_tree_is_bounded() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    let one = launches(1);
    // Depth: the root is 0; a fourth level is refused.
    let mut parent = node.clone();
    for level in 1..=3 {
        parent = reserve(&mut fx, &parent, &format!("d{level}"), &one).unwrap();
    }
    assert_eq!(
        reserve(&mut fx, &parent, "d4", &one),
        Err(BudgetRefused::TooDeep)
    );
    // Fan-out: eight open children of one node; a ninth waits for one to end.
    let pool = reserve(&mut fx, &node, "pool", &launches(20)).unwrap();
    let mut kids = Vec::new();
    for k in 0..8 {
        kids.push(reserve(&mut fx, &pool, &format!("k{k}"), &one).unwrap());
    }
    assert_eq!(
        reserve(&mut fx, &pool, "k8", &one),
        Err(BudgetRefused::TooManyChildren)
    );
    {
        let db = fx.db();
        let raw = |id: &str, parent: &str, depth: i64| {
            format!(
                "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
                 reservation_key, state, created_ms, settled_ms, contract) VALUES ('{id}', '{node}', \
                 '{parent}', '{}', {depth}, 'RESERVATION', 'raw', 'OPEN', 0, NULL, 19)",
                run.as_str()
            )
        };
        assert!(
            db.execute_batch(&raw(&"9".repeat(64), &pool, 2)).is_err(),
            "a ninth open sibling, written raw"
        );
        assert!(
            db.execute_batch(&raw(&"8".repeat(64), &node, 2)).is_err(),
            "a child two levels below its parent"
        );
    }
    assert!(settle(&mut fx, &kids[0]).is_ok());
    assert!(reserve(&mut fx, &pool, "k8", &one).is_ok());
    // The tree: at most 64 nodes, settled or open, for good -- repeated
    // reserve-and-settle cannot grow it, or the root's authority.
    let mut n = fx.count("SELECT count(*) FROM budget_node");
    let mut i = 0;
    while n < 64 {
        let child = reserve(&mut fx, &node, &format!("churn{i}"), &one).unwrap();
        assert_eq!(settle(&mut fx, &child), Ok(one));
        i += 1;
        n += 1;
    }
    assert_eq!(
        reserve(&mut fx, &node, "one-more", &one),
        Err(BudgetRefused::TooManyNodes)
    );
    let [allocated, spent, held, consumed] = line(&fx, &node, Dimension::WorkloadLaunches);
    assert_eq!(
        (allocated, spent, consumed),
        (100, 0, 0),
        "{held}: churn consumed nothing, minted nothing"
    );
    // The database holds the same bounds whatever writes it.
    let db = fx.db();
    let raw_child = |id: &str, parent: &str, depth: i64| {
        format!(
            "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
             reservation_key, state, created_ms, settled_ms, contract) VALUES ('{id}', '{node}', \
             '{parent}', '{run}', {depth}, 'RESERVATION', 'raw', 'OPEN', 0, NULL, 19)",
            run = run.as_str()
        )
    };
    assert!(
        db.execute_batch(&raw_child(&"e".repeat(64), &parent, 4))
            .is_err()
    );
    assert!(
        db.execute_batch(&raw_child(&"f".repeat(64), &node, 1))
            .is_err()
    );
    budget_evidence(
        "topology-bounds",
        "isolated-positive",
        "depth-3-fanout-8-tree-64",
    );
}

#[test]
fn m6_5_the_database_refuses_what_no_guard_would_write() {
    let mut fx = fixture();
    let run = seeded_run(&mut fx, "r1");
    let other = fx.run("r2", &[GRANT]);
    let node = root(&fx, &run);
    let other_root = root(&fx, &other);
    // The child holds 2 launches and 2 500 s: the root has 98 launches and
    // 3 600 - 600 (seed) - 2 500 = 500 s left.
    let child = reserve(
        &mut fx,
        &node,
        "c",
        &v(&[
            (Dimension::WorkloadLaunches, 2),
            (Dimension::WorkloadSeconds, 2_500),
        ]),
    )
    .unwrap();
    let db = fx.db();
    let refused = |sql: &str| assert!(db.execute_batch(sql).is_err(), "{sql}");
    let ok = |sql: &str| {
        db.execute_batch(sql)
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
    };
    let id = |n: u32| format!("inv_{n:026}");
    let intent = |n: u32, seconds: u32| {
        format!(
            "INSERT INTO workload (invocation_id, run_id, environment_id, idempotency_key, \
             request_digest, executable_path, executable_sha256, arg_count, argv_sha256, \
             stream_limit, wall_clock_s, incarnation, state, intent_ms) \
             SELECT '{}', run_id, environment_id, 'raw-{n}', request_digest, executable_path, \
             executable_sha256, arg_count, argv_sha256, stream_limit, {seconds}, incarnation, \
             'LAUNCHING', intent_ms FROM workload WHERE run_id = '{run}' LIMIT 1",
            id(n),
            run = run.as_str()
        )
    };
    let spend = |node: &str, dimension: &str, n: u32, amount: &str| {
        format!(
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, amount, \
             spent_ms) VALUES ('{node}', '{dimension}', 'WORKLOAD', '{}', 0, {amount}, 0)",
            id(n)
        )
    };
    // One launching intent at a time: an environment runs one workload.
    let end = |n: u32| {
        format!(
            "UPDATE workload SET state = 'FAILED', failure = 'RAW', ended_ms = intent_ms \
             WHERE invocation_id = '{}'",
            id(n)
        )
    };
    ok("BEGIN");
    // M6.5.1: a spend at anything but its intent's bound -- below, above, a
    // launch counted twice -- is refused, though 500 s and 98 launches are
    // available.
    ok(&intent(7, 300));
    refused(&spend(&node, "workload_seconds", 7, "299"));
    refused(&spend(&node, "workload_seconds", 7, "301"));
    refused(&spend(&node, "workload_launches", 7, "2"));
    refused(&spend(&node, "workload_seconds", 7, "0"));
    refused(&spend(&node, "workload_seconds", 7, "-1"));
    refused(&spend(&node, "workload_seconds", 7, "4611686018427387904"));
    // A dimension of another kind of effect; a dimension that is none.
    refused(&spend(&node, "net_requests", 7, "1"));
    refused(&spend(&node, "proxy_bytes_out", 7, "1"));
    refused(&spend(&node, "tokens", 7, "1"));
    ok(&end(7));
    // Overdraw: an intent bound to 501 s, with 500 left, is refused at its
    // bound; one bound to exactly 500 is charged.
    ok(&intent(1, 501));
    refused(&spend(&node, "workload_seconds", 1, "501"));
    ok(&end(1));
    ok(&intent(5, 500));
    ok(&spend(&node, "workload_seconds", 5, "500"));
    // No intent; another run's intent; a spend twice.
    refused(&spend(&node, "workload_seconds", 2, "1"));
    refused(&spend(&other_root, "workload_seconds", 5, "500"));
    refused(&spend(&node, "workload_seconds", 5, "500"));
    ok("ROLLBACK");
    // Counts the records do not give; an allocation changed; history gone.
    for (sql, values) in [
        (
            "UPDATE budget_line SET spent = 0 WHERE node_id = ?1",
            vec![node.as_str()],
        ),
        (
            "UPDATE budget_line SET delegated = 0 WHERE node_id = ?1 \
             AND dimension = 'workload_launches'",
            vec![node.as_str()],
        ),
        (
            "UPDATE budget_line SET consumed = 1 WHERE node_id = ?1",
            vec![node.as_str()],
        ),
        (
            "UPDATE budget_line SET allocated = allocated + 1 WHERE node_id = ?1",
            vec![node.as_str()],
        ),
        (
            "DELETE FROM budget_line WHERE node_id = ?1",
            vec![child.as_str()],
        ),
        ("UPDATE budget_spend SET amount = 1", vec![]),
        ("DELETE FROM budget_spend", vec![]),
        (
            "UPDATE budget_node SET parent_id = ?1 WHERE node_id = ?2",
            vec![other_root.as_str(), child.as_str()],
        ),
        (
            "UPDATE budget_node SET run_id = ?1 WHERE node_id = ?2",
            vec![other.as_str(), child.as_str()],
        ),
    ] {
        assert!(
            db.execute(sql, rusqlite::params_from_iter(values)).is_err(),
            "{sql}"
        );
    }
    // A second root for a run; a root that is not its admission's; a child
    // of another tree; a line added later; a negative or oversized line.
    let raw_node = |id: &str,
                    root_id: &str,
                    parent: &str,
                    run_id: &str,
                    depth: i64,
                    created: &str| {
        format!(
            "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
             reservation_key, state, created_ms, settled_ms, contract) VALUES ('{id}', '{root_id}', \
             {parent}, '{run_id}', {depth}, {origin}, {key}, 'OPEN', {created}, NULL, 19)",
            origin = if parent == "NULL" {
                "'ADMISSION'"
            } else {
                "'RESERVATION'"
            },
            key = if parent == "NULL" { "NULL" } else { "'raw'" },
        )
    };
    let fresh = "a".repeat(64);
    let admitted = fx
        .count(&format!(
            "SELECT admitted_ms FROM run WHERE run_id = '{}'",
            run.as_str()
        ))
        .to_string();
    refused(&raw_node(
        &fresh,
        &fresh,
        "NULL",
        run.as_str(),
        0,
        &admitted,
    ));
    let third = fx.run("r3", &[GRANT]);
    let third_root = root(&fx, &third);
    refused(&raw_node(&fresh, &fresh, "NULL", third.as_str(), 0, "1"));
    refused(&raw_node(
        &fresh,
        &other_root,
        &format!("'{node}'"),
        run.as_str(),
        1,
        "0",
    ));
    refused(&raw_node(
        &fresh,
        &node,
        &format!("'{node}'"),
        third.as_str(),
        1,
        "0",
    ));
    refused(&format!(
        "INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed) \
         VALUES ('{third_root}', 'workload_launches', 1, 0, 0, 0)"
    ));
    ok("BEGIN");
    ok(&raw_node(
        &fresh,
        &node,
        &format!("'{node}'"),
        run.as_str(),
        1,
        "0",
    ));
    refused(&format!(
        "INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed) \
         VALUES ('{fresh}', 'workload_launches', -1, 0, 0, 0)"
    ));
    refused(&format!(
        "INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed) \
         VALUES ('{fresh}', 'workload_launches', 1, 1, 0, 0)"
    ));
    // A child's line past its parent's available balance: refused, and with
    // it the whole reservation.
    refused(&format!(
        "INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed) \
         VALUES ('{fresh}', 'workload_launches', 98, 0, 0, 0)"
    ));
    ok("ROLLBACK");
    // An ended run's budget spends nothing, even on an open intent of its
    // own: with the node open and the intent open, the run's end alone
    // refuses a spend of the same intent that was allowed a moment before.
    ok("BEGIN");
    ok(&intent(4, 1));
    ok(&spend(&node, "workload_seconds", 4, "1"));
    db.execute(
        "UPDATE run SET state = 'REAPED', ended_ms = admitted_ms WHERE run_id = ?1",
        [run.as_str()],
    )
    .unwrap();
    refused(&spend(&node, "workload_launches", 4, "1"));
    ok("ROLLBACK");
    // And through the ledger's own charge, after a real release.
    let caller = fx.caller.unwrap();
    let (session, epoch) = (fx.session.clone(), fx.epoch);
    fx.authority()
        .release_run(&caller, &session, &other, epoch)
        .unwrap();
    assert!(
        fx.authority()
            .transact(|work| {
                budget::charge(
                    work,
                    other.as_str(),
                    Effect::Workload { invocation: &id(6) },
                    &launches(1),
                )
            })
            .is_err(),
        "a released run is charged nothing"
    );
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_spend WHERE amount = 500"),
        0
    );
    budget_evidence(
        "database-refusals",
        "component",
        "overdraw-forgery-rewrite-refused",
    );
}

// --- the reference model: generated sequences -------------------------------

/// One generated step.
#[derive(Debug, Clone)]
enum Step {
    /// Reserve `amount` -- every dimension, in [`Dimension::ALL`]'s order --
    /// under `parent` (an index into the nodes so far).
    Reserve { parent: usize, amount: [u64; 8] },
    /// The same key and amount as an earlier reservation, again.
    Replay { child: usize },
    /// Settle a node.
    Settle { node: usize },
    /// A workload's spend on a node, at its bounds: a launch or none, its
    /// wall-clock bound (none at 0) and its per-stream bound (none at 0) --
    /// the capture capacity charged is twice it.
    Workload {
        node: usize,
        launch: bool,
        seconds: u64,
        stream: u64,
    },
    /// A `PROXY_ONLY` environment's allowance on a node: a new environment
    /// delegated `upload` and `download`, each charged unless 0.
    Proxy {
        node: usize,
        upload: u64,
        download: u64,
    },
    /// The last environment's allowance charged again: never twice.
    Recharge,
}

fn step() -> impl proptest::strategy::Strategy<Value = Step> {
    use proptest::prelude::*;
    let amount = prop::array::uniform8(0_u64..40);
    prop_oneof![
        4 => (0_usize..64, amount).prop_map(|(parent, amount)| Step::Reserve { parent, amount }),
        1 => (0_usize..64).prop_map(|child| Step::Replay { child }),
        3 => (0_usize..64).prop_map(|node| Step::Settle { node }),
        3 => (0_usize..64, any::<bool>(), 0_u64..60, 0_u64..20).prop_map(
            |(node, launch, seconds, stream)| Step::Workload { node, launch, seconds, stream }
        ),
        2 => (0_usize..64, 0_u64..40, 0_u64..40)
            .prop_map(|(node, upload, download)| Step::Proxy { node, upload, download }),
        1 => Just(Step::Recharge),
    ]
}

/// The model's node: its own `A` and `S`, its parent, its state, its key.
#[derive(Debug, Clone)]
struct Model {
    parent: Option<usize>,
    allocated: [u128; 8],
    spent: [u128; 8],
    settled: bool,
    depth: u8,
    key: String,
}

fn children(nodes: &[Model], of: usize) -> impl Iterator<Item = usize> + '_ {
    (0..nodes.len()).filter(move |&i| nodes[i].parent == Some(of))
}

/// `T`: what `of`'s settled children consumed -- their `S + T`, recursively.
fn consumed(nodes: &[Model], of: usize, d: usize) -> u128 {
    children(nodes, of)
        .filter(|&c| nodes[c].settled)
        .map(|c| nodes[c].spent[d] + consumed(nodes, c, d))
        .sum()
}

/// `C`: what `of`'s open children hold.
fn delegated(nodes: &[Model], of: usize, d: usize) -> u128 {
    children(nodes, of)
        .filter(|&c| !nodes[c].settled)
        .map(|c| nodes[c].allocated[d])
        .sum()
}

fn free(nodes: &[Model], of: usize, d: usize) -> u128 {
    nodes[of].allocated[d] - nodes[of].spent[d] - delegated(nodes, of, d) - consumed(nodes, of, d)
}

fn vector_of(amount: [u64; 8]) -> Vector {
    let pairs: Vec<(Dimension, u64)> = Dimension::ALL.into_iter().zip(amount).collect();
    v(&pairs)
}

/// A raw `PROXY_ONLY` environment of `run`, in place of its live one: the
/// live one ended (`READY`, `DESTROYING`, `DESTROYED`), the new one
/// inserted `PREPARING` with its allowance -- the moment its preparation's
/// charge is taken -- and returned.
pub(super) fn raw_proxy_environment(
    fx: &Fixture,
    run: &RunId,
    n: u32,
    (upload, download): (u64, u64),
) -> String {
    let id = format!("env_{n:026}");
    fx.db()
        .execute_batch(&format!(
            "UPDATE environment SET state = 'DESTROYING' WHERE run_id = '{run}' \
             AND state = 'READY'; \
             UPDATE environment SET state = 'DESTROYED', ended_ms = intent_ms \
             WHERE run_id = '{run}' AND state = 'DESTROYING'; \
             INSERT INTO environment (environment_id, run_id, profile, network, image, \
             probe_sha256, declared, measured, effective, container, state, failure, \
             incarnation, intent_ms, ended_ms, egress_upload_bytes, egress_download_bytes) \
             VALUES ('{id}', '{run}', 'OCI_STRICT', 'PROXY_ONLY', '{IMAGE}', '{PROBE}', \
             'CONTAINER_ISOLATION', NULL, NULL, NULL, 'PREPARING', NULL, 1, 0, NULL, \
             {upload}, {download});",
            run = run.as_str()
        ))
        .unwrap();
    id
}

/// A raw environment `PREPARING` made `READY`: the run's workloads run in it.
pub(super) fn raw_ready(fx: &Fixture, environment: &str, n: u32) {
    fx.db()
        .execute_batch(&format!(
            "UPDATE environment SET state = 'READY', container = '{n:064x}', \
             measured = 'CONTAINER_ISOLATION', effective = 'CONTAINER_ISOLATION' \
             WHERE environment_id = '{environment}'"
        ))
        .unwrap();
}

#[test]
fn m6_5_conservation_holds_for_every_generated_sequence() {
    // A deterministic generator (ChaCha's fixed seed): the same 64
    // sequences every run, so a failure is reproduced, never sampled away.
    // M6.5.1: eight dimensions, on a PROXY_ONLY root, with a workload's
    // capture capacity and an environment's allowance among the spends.
    let config = ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(RngAlgorithm::ChaCha));
    let strategy = proptest::collection::vec(step(), 1..28);
    let checked = std::sync::atomic::AtomicUsize::new(0);
    let result = runner.run(&strategy, |steps| {
        let mut fx = proxy_fixture();
        let run = fx.run("r1", &[GRANT]);
        fx.ready(&run);
        let root_id = root(&fx, &run);
        let mut ids = vec![root_id.clone()];
        let first = Dimension::ALL.map(|d| line(&fx, &root_id, d));
        let mut nodes = vec![Model {
            parent: None,
            allocated: first.map(|l| u128::from(l[0])),
            spent: first.map(|l| u128::from(l[1])),
            settled: false,
            depth: 0,
            key: String::new(),
        }];
        let mut serial = 1_u32;
        let mut last_environment: Option<(String, usize, [u64; 2])> = None;
        for (n, step) in steps.iter().enumerate() {
            match step {
                Step::Reserve { parent, amount } => {
                    let p = parent % nodes.len();
                    let key = format!("k{n}");
                    let open_children = children(&nodes, p).filter(|&c| !nodes[c].settled).count();
                    let expected = if nodes[p].settled {
                        Err(BudgetRefused::NotOpen)
                    } else if nodes[p].depth >= 3 {
                        Err(BudgetRefused::TooDeep)
                    } else if open_children >= 8 {
                        Err(BudgetRefused::TooManyChildren)
                    } else if nodes.len() >= 64 {
                        Err(BudgetRefused::TooManyNodes)
                    } else if (0..8).any(|d| u128::from(amount[d]) > free(&nodes, p, d)) {
                        Err(BudgetRefused::Insufficient)
                    } else {
                        Ok(())
                    };
                    let got = reserve(&mut fx, &ids[p], &key, &vector_of(*amount));
                    match expected {
                        Ok(()) => {
                            ids.push(got.unwrap());
                            nodes.push(Model {
                                parent: Some(p),
                                allocated: amount.map(u128::from),
                                spent: [0; 8],
                                settled: false,
                                depth: nodes[p].depth + 1,
                                key,
                            });
                        }
                        Err(why) => assert_eq!(got, Err(why), "step {n}: {step:?}"),
                    }
                }
                Step::Replay { child } => {
                    let c = child % nodes.len();
                    let Some(p) = nodes[c].parent else { continue };
                    let amount = nodes[c].allocated.map(|a| u64::try_from(a).unwrap());
                    let key = nodes[c].key.clone();
                    assert_eq!(
                        reserve(&mut fx, &ids[p], &key, &vector_of(amount)),
                        Ok(ids[c].clone()),
                        "step {n}: a replay names its child"
                    );
                }
                Step::Settle { node } => {
                    let c = node % nodes.len();
                    let expected = if nodes[c].parent.is_none() {
                        Err(BudgetRefused::NotAChild)
                    } else if nodes[c].settled {
                        Err(BudgetRefused::NotOpen)
                    } else if children(&nodes, c).any(|k| !nodes[k].settled) {
                        Err(BudgetRefused::LiveChildren)
                    } else {
                        Ok(())
                    };
                    let got = settle(&mut fx, &ids[c]);
                    match expected {
                        Ok(()) => {
                            let back = got.unwrap();
                            for (d, dim) in Dimension::ALL.iter().enumerate() {
                                let returned = nodes[c].allocated[d]
                                    - nodes[c].spent[d]
                                    - consumed(&nodes, c, d);
                                assert_eq!(u128::from(back.get(*dim).get()), returned);
                                assert!(returned <= nodes[c].allocated[d]);
                            }
                            nodes[c].settled = true;
                        }
                        Err(why) => assert_eq!(got, Err(why), "step {n}: {step:?}"),
                    }
                }
                Step::Workload {
                    node,
                    launch,
                    seconds,
                    stream,
                } => {
                    let c = node % nodes.len();
                    let charge = [(3, u64::from(*launch)), (4, *seconds), (5, 2 * *stream)];
                    if charge.iter().all(|(_, a)| *a == 0) {
                        continue;
                    }
                    let fits = !nodes[c].settled
                        && charge
                            .iter()
                            .all(|(d, a)| u128::from(*a) <= free(&nodes, c, *d));
                    let amount = v(&[
                        (Dimension::WorkloadLaunches, charge[0].1),
                        (Dimension::WorkloadSeconds, charge[1].1),
                        (Dimension::ProcessOutputBytes, charge[2].1),
                    ]);
                    let got = spend_on(&mut fx, &run, &ids[c], serial, &amount);
                    serial += 1;
                    if fits {
                        got.unwrap();
                        for (d, a) in charge {
                            nodes[c].spent[d] += u128::from(a);
                        }
                    } else {
                        assert!(
                            matches!(got, Err(AuthorityError::Rejected(_))),
                            "step {n}: the database refuses {step:?}: {got:?}"
                        );
                    }
                }
                Step::Proxy {
                    node,
                    upload,
                    download,
                } => {
                    let c = node % nodes.len();
                    if *upload == 0 && *download == 0 {
                        continue;
                    }
                    let fits = !nodes[c].settled
                        && u128::from(*upload) <= free(&nodes, c, 6)
                        && u128::from(*download) <= free(&nodes, c, 7);
                    // The environment's record holds at least a byte each way;
                    // a direction charged nothing is not charged.
                    let environment = raw_proxy_environment(
                        &fx,
                        &run,
                        serial,
                        ((*upload).max(1), (*download).max(1)),
                    );
                    let amount = v(&[
                        (Dimension::ProxyBytesOut, *upload),
                        (Dimension::ProxyBytesIn, *download),
                    ]);
                    let got = fx.authority().transact(|work| {
                        budget::charge_budget_node(
                            work,
                            &ids[c],
                            Effect::ProxyEnvironment {
                                environment: &environment,
                            },
                            &amount,
                        )
                    });
                    raw_ready(&fx, &environment, serial);
                    serial += 1;
                    if fits {
                        got.unwrap();
                        nodes[c].spent[6] += u128::from(*upload);
                        nodes[c].spent[7] += u128::from(*download);
                        last_environment = Some((environment, c, [*upload, *download]));
                    } else {
                        assert!(
                            matches!(got, Err(AuthorityError::Rejected(_))),
                            "step {n}: the database refuses {step:?}: {got:?}"
                        );
                    }
                }
                Step::Recharge => {
                    // An environment's allowance is charged once: again, on its
                    // own node or any other, it is refused.
                    let Some((environment, c, [upload, download])) = &last_environment else {
                        continue;
                    };
                    let amount = v(&[
                        (Dimension::ProxyBytesOut, *upload),
                        (Dimension::ProxyBytesIn, *download),
                    ]);
                    let got = fx.authority().transact(|work| {
                        budget::charge_budget_node(
                            work,
                            &ids[*c],
                            Effect::ProxyEnvironment { environment },
                            &amount,
                        )
                    });
                    assert!(
                        matches!(got, Err(AuthorityError::Rejected(_))),
                        "step {n}: an allowance charged twice: {got:?}"
                    );
                }
            }
            // Every line is the model's, and every root's dimension adds up:
            // A = (F of every open node) + (S of every node).
            for (i, id) in ids.iter().enumerate() {
                for (d, dim) in Dimension::ALL.iter().enumerate() {
                    let [a, s, c, t] = line(&fx, id, *dim).map(u128::from);
                    assert_eq!(
                        [a, s, c, t],
                        [
                            nodes[i].allocated[d],
                            nodes[i].spent[d],
                            delegated(&nodes, i, d),
                            consumed(&nodes, i, d)
                        ],
                        "step {n}, node {i}, {dim:?}"
                    );
                }
            }
            for d in 0..8 {
                let open: u128 = (0..nodes.len())
                    .filter(|&i| !nodes[i].settled)
                    .map(|i| free(&nodes, i, d))
                    .sum();
                let spent: u128 = nodes.iter().map(|m| m.spent[d]).sum();
                assert_eq!(
                    open + spent,
                    nodes[0].allocated[d],
                    "step {n}: conservation"
                );
            }
            // No root re-minted, none added: one root, its allocation as it was.
            assert_eq!(
                fx.count("SELECT count(*) FROM budget_node WHERE parent_id IS NULL"),
                1
            );
        }
        checked.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(checked.load(Ordering::SeqCst), 64);
    budget_evidence(
        "property-conservation",
        "property",
        "64-sequences-8-dimensions-chacha-deterministic",
    );
}

// --- concurrency: separate handles -----------------------------------------

#[test]
fn m6_5_one_last_unit_goes_to_one_of_a_hundred_contenders() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    let pool = reserve(&mut fx, &node, "pool", &v(&[(Dimension::NetRequests, 1)])).unwrap();
    let barrier = Arc::new(Barrier::new(100));
    let handles: Vec<_> = (0..100)
        .map(|i| {
            let mut handle = fx.authority().handle().unwrap();
            // Each handle waits up to two minutes for the store's write lock,
            // as the approval registry's contenders do, not the five seconds
            // a production handle waits before answering `Busy` (failing
            // closed, writing nothing): the property is which contender,
            // every one decided, reserves the last unit.
            handle
                .conn
                .busy_timeout(std::time::Duration::from_secs(120))
                .unwrap();
            let (barrier, pool) = (Arc::clone(&barrier), pool.clone());
            std::thread::spawn(move || {
                barrier.wait();
                handle
                    .transact(|work| {
                        budget::reserve_child_budget(
                            work,
                            &pool,
                            &format!("c{i}"),
                            &v(&[(Dimension::NetRequests, 1)]),
                        )
                    })
                    .unwrap()
            })
        })
        .collect();
    let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "exactly one"
    );
    assert!(
        outcomes
            .iter()
            .filter(|o| o.is_err())
            .all(|o| *o == Err(BudgetRefused::Insufficient))
    );
    assert_eq!(line(&fx, &pool, Dimension::NetRequests), [1, 0, 1, 0]);
    assert_eq!(line(&fx, &node, Dimension::NetRequests), [100, 0, 1, 0]);
    budget_evidence(
        "concurrent-last-unit",
        "multi-handle-concurrency",
        "1-of-100",
    );
}

#[test]
fn m6_5_a_spend_racing_a_settlement_is_counted_once() {
    for round in 0..8 {
        let mut fx = fixture();
        let run = seeded_run(&mut fx, "r1");
        let node = root(&fx, &run);
        let child = reserve(&mut fx, &node, "c", &v(&[(Dimension::WorkloadSeconds, 50)])).unwrap();
        let id = raw_intent(&fx, &run, 1, 20, 1);
        let barrier = Arc::new(Barrier::new(2));
        let mut spender = fx.authority().handle().unwrap();
        let mut settler = fx.authority().handle().unwrap();
        let (b1, c1, i1) = (Arc::clone(&barrier), child.clone(), id.clone());
        let spend = std::thread::spawn(move || {
            b1.wait();
            spender.transact(|work| {
                budget::charge_budget_node(
                    work,
                    &c1,
                    Effect::Workload { invocation: &i1 },
                    &v(&[(Dimension::WorkloadSeconds, 20)]),
                )
            })
        });
        let (b2, c2) = (Arc::clone(&barrier), child.clone());
        let end = std::thread::spawn(move || {
            b2.wait();
            settler
                .transact(|work| budget::settle_child_budget(work, &c2))
                .unwrap()
        });
        let charged = spend.join().unwrap();
        let returned = end.join().unwrap().unwrap();
        raw_settle(&fx, &id);
        // Either the spend came first and stays consumed, or the settlement
        // came first and the spend was refused: never both, never neither.
        let [allocated, own, held, consumed] = line(&fx, &node, Dimension::WorkloadSeconds);
        assert_eq!((allocated, own, held), (3_600, 600, 0), "round {round}");
        if charged.is_ok() {
            assert_eq!(returned.get(Dimension::WorkloadSeconds).get(), 30);
            assert_eq!(consumed, 20);
        } else {
            assert!(
                matches!(charged, Err(AuthorityError::Rejected(_))),
                "{charged:?}"
            );
            assert_eq!(returned.get(Dimension::WorkloadSeconds).get(), 50);
            assert_eq!(consumed, 0);
        }
    }
    budget_evidence(
        "spend-settle-race",
        "multi-handle-concurrency",
        "8-rounds-counted-once",
    );
}

// --- restart and migration --------------------------------------------------

/// A schema-17 store from a schema-19 one: schema 18's and schema 19's
/// objects dropped -- the ledger's three tables, the environment's
/// allowance and its triggers -- nothing else.
pub(super) fn to_schema_17(db: &rusqlite::Connection) {
    db.execute_batch(
        "DROP TABLE budget_spend; DROP TABLE budget_line; DROP TABLE budget_node; \
         DROP TRIGGER environment_allowance_recorded; \
         DROP TRIGGER environment_allowance_fixed; \
         ALTER TABLE environment DROP COLUMN egress_download_bytes; \
         ALTER TABLE environment DROP COLUMN egress_upload_bytes; \
         PRAGMA user_version = 17;",
    )
    .unwrap();
}

/// The ledger's refusal of a line whose counts are not its records.
const COUNTS: &str = "a budget line's counts are not its records";

#[test]
fn m6_5_a_restart_refills_nothing_and_a_forged_count_fails_closed() {
    let mut fx = fixture();
    let run = seeded_run(&mut fx, "r1");
    let node = root(&fx, &run);
    let child = reserve(&mut fx, &node, "c", &launches(5)).unwrap();
    let before = Dimension::ALL.map(|d| line(&fx, &node, d));
    fx.restart(Some(IMAGE));
    // The run is reaped; its budget is what it was: nothing re-minted,
    // nothing returned, the child still holding its 5.
    assert_eq!(Dimension::ALL.map(|d| line(&fx, &node, d)), before);
    assert_eq!(fx.count("SELECT count(*) FROM budget_node"), 2);
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM budget_node WHERE node_id = '{child}'"
        )),
        "OPEN"
    );
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM run WHERE run_id = '{}'",
            run.as_str()
        )),
        "REAPED"
    );
    assert!(
        !fx.authority()
            .transact(|work| budget::fits(work, run.as_str(), &launches(1)))
            .unwrap()
            || fx.count("SELECT count(*) FROM run WHERE state = 'ACTIVE'") == 0
    );
    budget_evidence(
        "restart-refills-nothing",
        "structural",
        "lines-unchanged-no-remint",
    );
    // A count the records do not give -- written past the triggers, as only
    // someone with the store's file could, each trigger in the way put back
    // byte-identical so the schema's own check passes -- stops the next start
    // at the ledger's verification, each alone: nothing is repaired, nothing
    // enlarged.
    for (forgery, trigger, sql, refusal) in [
        (
            "spent",
            "budget_line_counts_are_its_records",
            "UPDATE budget_line SET spent = 0 \
             WHERE node_id = '{root}' AND dimension = 'workload_seconds'",
            COUNTS,
        ),
        (
            "delegated",
            "budget_line_counts_are_its_records",
            "UPDATE budget_line SET delegated = 0 \
             WHERE node_id = '{root}' AND dimension = 'workload_launches'",
            COUNTS,
        ),
        (
            "consumed",
            "budget_line_counts_are_its_records",
            "UPDATE budget_line SET consumed = 0 \
             WHERE node_id = '{root}' AND dimension = 'workload_seconds'",
            COUNTS,
        ),
        (
            "missing-line",
            "budget_line_no_delete",
            "DELETE FROM budget_line WHERE node_id = '{root}' AND dimension = 'net_requests'",
            "a budget node is missing a dimension",
        ),
    ] {
        let mut fx = fixture();
        let run = seeded_run(&mut fx, "r1");
        let node = root(&fx, &run);
        reserve(&mut fx, &node, "held", &launches(5)).unwrap();
        let spender = reserve(
            &mut fx,
            &node,
            "spender",
            &v(&[
                (Dimension::WorkloadLaunches, 1),
                (Dimension::WorkloadSeconds, 10),
                (Dimension::ProcessOutputBytes, 2),
            ]),
        )
        .unwrap();
        spend_on(
            &mut fx,
            &run,
            &spender,
            1,
            &v(&[
                (Dimension::WorkloadLaunches, 1),
                (Dimension::WorkloadSeconds, 5),
                (Dimension::ProcessOutputBytes, 2),
            ]),
        )
        .unwrap();
        settle(&mut fx, &spender).unwrap();
        assert_eq!(
            line(&fx, &node, Dimension::WorkloadSeconds),
            [3_600, 600, 0, 5]
        );
        drop(fx.authority.take());
        let db = fx.db();
        let definition: String = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                [trigger],
                |row| row.get(0),
            )
            .unwrap();
        db.execute_batch(&format!(
            "DROP TRIGGER {trigger}; {}; {definition};",
            sql.replace("{root}", &node)
        ))
        .unwrap();
        drop(db);
        let reopened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fx.start(None);
        }));
        let payload = reopened.expect_err(forgery);
        let message = payload.downcast_ref::<String>().map_or("", String::as_str);
        assert!(
            message.contains(refusal),
            "{forgery}: the ledger's verification refused the start: {message}"
        );
    }
    budget_evidence(
        "forged-count-fails-start",
        "structural",
        "spent-delegated-consumed-missing-line",
    );
}

#[test]
fn m6_5_a_run_from_before_schema_18_has_no_root_and_spends_nothing() {
    // A schema-17 store with a run on it -- schema 18's objects dropped,
    // nothing else -- then a start that migrates it.
    let mut fx = fixture();
    let run = seeded_run(&mut fx, "r1");
    drop(fx.authority.take());
    to_schema_17(&fx.db());
    fx.start(None);
    fx.lease();
    fx.attach(IMAGE);
    assert_eq!(fx.count("PRAGMA user_version"), 19);
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_node"),
        0,
        "no root minted"
    );
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM run WHERE run_id = '{}'",
            run.as_str()
        )),
        "REAPED"
    );
    assert!(
        !fx.authority()
            .transact(|work| budget::fits(work, run.as_str(), &launches(1)))
            .unwrap(),
        "a run with no root fits nothing"
    );
    // A run admitted now has its root.
    let fresh = fx.run("r2", &[GRANT]);
    assert_eq!(
        line(&fx, &root(&fx, &fresh), Dimension::WorkloadLaunches),
        [100, 0, 0, 0]
    );
    budget_evidence(
        "migration-allocates-nothing",
        "structural",
        "legacy-run-no-root-reaped",
    );
}

/// The statements of `ddl`, each starting a line with `CREATE `, split into
/// its tables and indexes, then its triggers.
pub(super) fn statements(ddl: &str) -> (Vec<String>, Vec<String>) {
    let mut all: Vec<String> = Vec::new();
    for piece in ddl.split("\nCREATE ") {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let text = if piece.starts_with("CREATE ") {
            piece.to_owned()
        } else {
            ["CREATE ", piece].concat()
        };
        all.push(text);
    }
    all.into_iter()
        .partition(|statement| !statement.starts_with("CREATE TRIGGER"))
}

/// A schema-18 store from a schema-19 one, every row of the ledger schema 18
/// could hold kept: what an M6.5 build would have left. The ledger's tables
/// rebuilt to schema 18's definitions -- five dimensions, two sources, no
/// contract -- their rows copied back before their triggers; the
/// environment's allowance and its triggers dropped.
pub(super) fn to_schema_18(db: &rusqlite::Connection) {
    db.execute_batch(
        "PRAGMA foreign_keys = OFF; \
         CREATE TEMP TABLE n18 AS SELECT node_id, root_id, parent_id, run_id, depth, origin, \
         reservation_key, state, created_ms, settled_ms FROM budget_node; \
         CREATE TEMP TABLE l18 AS SELECT * FROM budget_line WHERE dimension IN \
         ('net_requests', 'net_bytes_out', 'net_bytes_in', 'workload_launches', \
         'workload_seconds'); \
         CREATE TEMP TABLE s18 AS SELECT node_id, dimension, source, invocation_id, hop, amount, \
         spent_ms FROM budget_spend WHERE source IN ('NET_HOP', 'WORKLOAD') AND dimension IN \
         ('net_requests', 'net_bytes_out', 'net_bytes_in', 'workload_launches', \
         'workload_seconds'); \
         DROP TABLE budget_spend; DROP TABLE budget_line; DROP TABLE budget_node; \
         DROP TRIGGER environment_allowance_recorded; \
         DROP TRIGGER environment_allowance_fixed; \
         ALTER TABLE environment DROP COLUMN egress_download_bytes; \
         ALTER TABLE environment DROP COLUMN egress_upload_bytes;",
    )
    .unwrap();
    let (tables, triggers) = statements(crate::state::schema::SCHEMA_V18);
    for statement in tables {
        db.execute_batch(&statement).unwrap();
    }
    db.execute_batch(
        "INSERT INTO budget_node SELECT * FROM temp.n18; \
         INSERT INTO budget_line SELECT * FROM temp.l18; \
         INSERT INTO budget_spend SELECT * FROM temp.s18; \
         DROP TABLE temp.n18; DROP TABLE temp.l18; DROP TABLE temp.s18; \
         PRAGMA user_version = 18;",
    )
    .unwrap();
    for statement in triggers {
        db.execute_batch(&statement).unwrap();
    }
}

/// The ledger's rows of schema 18, each table's in one canonical text.
pub(super) fn ledger_18(db: &rusqlite::Connection) -> [String; 3] {
    let text = |sql: &str| -> String {
        db.query_row(sql, [], |row| row.get::<_, Option<String>>(0))
            .unwrap()
            .unwrap_or_default()
    };
    [
        text(
            "SELECT group_concat(node_id || '/' || root_id || '/' || coalesce(parent_id, '-') \
             || '/' || run_id || '/' || depth || '/' || origin || '/' || state || '/' \
             || created_ms || '/' || coalesce(settled_ms, '-'), ';') FROM \
             (SELECT * FROM budget_node ORDER BY node_id)",
        ),
        text(
            "SELECT group_concat(node_id || '/' || dimension || '/' || allocated || '/' || spent \
             || '/' || delegated || '/' || consumed, ';') FROM (SELECT * FROM budget_line \
             WHERE dimension IN ('net_requests', 'net_bytes_out', 'net_bytes_in', \
             'workload_launches', 'workload_seconds') ORDER BY node_id, dimension)",
        ),
        text(
            "SELECT group_concat(node_id || '/' || dimension || '/' || source || '/' \
             || invocation_id || '/' || hop || '/' || amount || '/' || spent_ms, ';') FROM \
             (SELECT * FROM budget_spend ORDER BY source, invocation_id, hop, dimension)",
        ),
    ]
}

// --- real-process crash recovery (`make budget-ledger-crash-evidence`) -----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BudgetScenario {
    Allocate,
    Charge,
    Reserve,
    Settle,
    Migration,
    /// M6.5.1: a `PROXY_ONLY` environment's preparation, its allowance
    /// charged with its intent.
    Proxy,
    /// M6.5.1: schema 19's migration of a schema-18 ledger.
    Migration19,
}

#[derive(Debug, Clone, Copy)]
struct BudgetCrash {
    name: &'static str,
    scenario: BudgetScenario,
    point: CrashPoint,
    marker: Option<CrashPoint>,
    durable: bool,
}

const BUDGET_CRASHES: [BudgetCrash; 25] = {
    use BudgetScenario as S;
    use CrashPoint as P;
    const fn case(
        name: &'static str,
        scenario: BudgetScenario,
        point: CrashPoint,
        marker: Option<CrashPoint>,
        durable: bool,
    ) -> BudgetCrash {
        BudgetCrash {
            name,
            scenario,
            point,
            marker,
            durable,
        }
    }
    [
        case(
            "allocate-before-root",
            S::Allocate,
            P::BudgetBeforeAllocate,
            None,
            false,
        ),
        case(
            "allocate-before-commit",
            S::Allocate,
            P::BeforeCommit,
            Some(P::BudgetBeforeAllocate),
            false,
        ),
        case(
            "allocate-after-commit",
            S::Allocate,
            P::AfterCommitBeforeAudit,
            Some(P::BudgetBeforeAllocate),
            true,
        ),
        case(
            "charge-before-spend",
            S::Charge,
            P::BudgetBeforeCharge,
            None,
            false,
        ),
        case(
            "charge-before-commit",
            S::Charge,
            P::BeforeCommit,
            Some(P::BudgetBeforeCharge),
            false,
        ),
        case(
            "charge-after-commit",
            S::Charge,
            P::AfterCommitBeforeAudit,
            Some(P::BudgetBeforeCharge),
            true,
        ),
        case(
            "charge-before-dispatch",
            S::Charge,
            P::WorkloadAfterIntent,
            Some(P::BudgetBeforeCharge),
            true,
        ),
        case(
            "reserve-before-child",
            S::Reserve,
            P::BudgetBeforeReserve,
            None,
            false,
        ),
        case(
            "reserve-before-commit",
            S::Reserve,
            P::BeforeCommit,
            Some(P::BudgetBeforeReserve),
            false,
        ),
        case(
            "reserve-after-commit",
            S::Reserve,
            P::AfterCommitBeforeAudit,
            Some(P::BudgetBeforeReserve),
            true,
        ),
        case(
            "settle-before-end",
            S::Settle,
            P::BudgetBeforeSettle,
            None,
            false,
        ),
        case(
            "settle-before-commit",
            S::Settle,
            P::BeforeCommit,
            Some(P::BudgetBeforeSettle),
            false,
        ),
        case(
            "settle-after-commit",
            S::Settle,
            P::AfterCommitBeforeAudit,
            Some(P::BudgetBeforeSettle),
            true,
        ),
        case(
            "migration-before-transaction",
            S::Migration,
            P::MigrationBeforeTransaction,
            None,
            false,
        ),
        case(
            "migration-before-commit",
            S::Migration,
            P::MigrationBeforeCommit,
            None,
            false,
        ),
        case(
            "migration-after-commit",
            S::Migration,
            P::MigrationAfterCommit,
            None,
            true,
        ),
        case(
            "proxy-before-spend",
            S::Proxy,
            P::BudgetBeforeCharge,
            None,
            false,
        ),
        case(
            "proxy-before-commit",
            S::Proxy,
            P::BeforeCommit,
            Some(P::BudgetBeforeCharge),
            false,
        ),
        case(
            "proxy-after-commit",
            S::Proxy,
            P::AfterCommitBeforeAudit,
            Some(P::BudgetBeforeCharge),
            true,
        ),
        case(
            "proxy-before-dispatch",
            S::Proxy,
            P::EnvironmentAfterIntent,
            Some(P::BudgetBeforeCharge),
            true,
        ),
        case(
            "proxy-after-broker",
            S::Proxy,
            P::EnvironmentAfterBroker,
            Some(P::BudgetBeforeCharge),
            true,
        ),
        case(
            "migration-19-before-transaction",
            S::Migration19,
            P::MigrationBeforeTransaction,
            None,
            false,
        ),
        case(
            "migration-19-after-schema",
            S::Migration19,
            P::MigrationAfterSchema,
            None,
            false,
        ),
        case(
            "migration-19-before-commit",
            S::Migration19,
            P::MigrationBeforeCommit,
            None,
            false,
        ),
        case(
            "migration-19-after-commit",
            S::Migration19,
            P::MigrationAfterCommit,
            None,
            true,
        ),
    ]
};

/// The allowance the crash cases' `PROXY_ONLY` environment is delegated,
/// each way (`proxy_sandbox`'s).
const PROXY_ALLOWANCE: u64 = 1 << 30;

fn budget_crash_named(name: &str) -> BudgetCrash {
    BUDGET_CRASHES
        .iter()
        .copied()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no budget crash case {name}"))
}

/// A hook that does nothing until armed and, once armed and past `marker`
/// (if any), acts at `point`.
fn armed(
    marker: Option<CrashPoint>,
    point: CrashPoint,
    act: impl Fn(CrashPoint) -> HookAction + Send + Sync + 'static,
) -> (CrashHook, Arc<AtomicBool>) {
    let on = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicBool::new(marker.is_none()));
    let (armed, past) = (Arc::clone(&on), Arc::clone(&seen));
    let hook: CrashHook = Arc::new(move |at| {
        if !armed.load(Ordering::SeqCst) {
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
    (hook, on)
}

/// What the cases reserve: 7 launches.
const RESERVED: u64 = 7;

/// The real-process crash child: builds its case in the supervisor's
/// directory, arms the window, and stands still there until the supervisor
/// ends it. Returning means the window was never reached, which fails.
#[test]
#[ignore = "a real-process crash child: started only by `make budget-ledger-crash-evidence`"]
fn m6_5_crash_child() {
    let Some(assignment) = crate::crash_child::crash() else {
        return;
    };
    let case = budget_crash_named(&assignment.case);
    let reach = assignment.clone();
    let (hook, on) = armed(case.marker, case.point, move |at| reach.reached(at));
    let scratch = Scratch::kept(assignment.dir().to_owned());
    if case.scenario == BudgetScenario::Migration19 {
        // A schema-18 store with a ledger on it -- schema 19's objects taken
        // back, every row of 18 kept -- then a start that migrates it.
        let mut fx = Fixture::with_declared_in(scratch, custom(), None, DECLARED);
        fx.attach(IMAGE);
        seeded_run(&mut fx, "r1");
        drop(fx.authority.take());
        to_schema_18(&fx.db());
        on.store(true, Ordering::SeqCst);
        fx.start(Some(hook));
        panic!("{}: the window was never reached", case.name);
    }
    if case.scenario == BudgetScenario::Migration {
        // A schema-17 store with a run on it -- schema 18's objects dropped,
        // nothing else -- then a start that migrates it.
        let mut fx = Fixture::with_declared_in(scratch, custom(), None, DECLARED);
        fx.attach(IMAGE);
        seeded_run(&mut fx, "r1");
        drop(fx.authority.take());
        to_schema_17(&fx.db());
        on.store(true, Ordering::SeqCst);
        fx.start(Some(hook));
        panic!("{}: the window was never reached", case.name);
    }
    let mut fx = Fixture::with_declared_in(scratch, custom(), Some(Arc::clone(&hook)), DECLARED);
    if case.scenario == BudgetScenario::Proxy {
        fx.authority().attach_sandbox(proxy_sandbox(IMAGE)).unwrap();
    } else {
        fx.attach(IMAGE);
    }
    match case.scenario {
        BudgetScenario::Allocate => {
            on.store(true, Ordering::SeqCst);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fx.run("r1", &[GRANT]);
            }));
        }
        BudgetScenario::Charge => {
            let run = fx.run("r1", &[GRANT]);
            fx.ready(&run);
            fx.fake.running(100);
            on.store(true, Ordering::SeqCst);
            let _ = fx.exec(&run, "k1", &call(TRUE, &[]));
        }
        BudgetScenario::Reserve => {
            let run = fx.run("r1", &[GRANT]);
            let node = root(&fx, &run);
            on.store(true, Ordering::SeqCst);
            let _ = fx.authority().transact(|work| {
                budget::reserve_child_budget(work, &node, "c", &launches(RESERVED))
            });
        }
        BudgetScenario::Settle => {
            let run = fx.run("r1", &[GRANT]);
            let node = root(&fx, &run);
            let child = reserve(&mut fx, &node, "c", &launches(RESERVED)).unwrap();
            on.store(true, Ordering::SeqCst);
            let _ = fx
                .authority()
                .transact(|work| budget::settle_child_budget(work, &child));
        }
        BudgetScenario::Proxy => {
            let run = fx.run("r1", &[GRANT]);
            on.store(true, Ordering::SeqCst);
            let _ = fx.authority().environment_prepare(&run);
        }
        BudgetScenario::Migration | BudgetScenario::Migration19 => unreachable!("handled above"),
    }
    panic!("{}: the window was never reached", case.name);
}

/// What a crash left, read raw before anything writes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BudgetLeft {
    version: i64,
    runs: i64,
    nodes: i64,
    spends: i64,
    intents: i64,
    child: String,
    delegated: i64,
    /// M6.5.1: the environment's state, or `none`.
    environment: String,
}

fn budget_left_in(state: &std::path::Path) -> BudgetLeft {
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
    let count = |sql: &str| -> i64 { db.query_row(sql, [], |row| row.get(0)).unwrap_or(0) };
    let version = count("PRAGMA user_version");
    let ledger = version >= 18;
    let of = |sql: &str| if ledger { count(sql) } else { 0 };
    BudgetLeft {
        version,
        runs: count("SELECT count(*) FROM run"),
        nodes: of("SELECT count(*) FROM budget_node"),
        spends: of("SELECT count(*) FROM budget_spend"),
        intents: count("SELECT count(*) FROM workload"),
        child: if ledger {
            db.query_row(
                "SELECT state FROM budget_node WHERE parent_id IS NOT NULL",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_else(|_| "none".to_owned())
        } else {
            "none".to_owned()
        },
        delegated: of(
            "SELECT coalesce(sum(delegated), 0) FROM budget_line l JOIN budget_node n \
             ON n.node_id = l.node_id WHERE n.parent_id IS NULL",
        ),
        environment: db
            .query_row("SELECT state FROM environment", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap_or_else(|_| "none".to_owned()),
    }
}

/// The recovery child: the files a killed crash child left, read raw first,
/// then a new incarnation on them; every invariant of the case asserted,
/// and its evidence line printed only after.
#[test]
#[ignore = "a real-process recovery child: started only by `make budget-ledger-crash-evidence`"]
fn m6_5_recovery_child() {
    let Some(assignment) = crate::crash_child::recovery() else {
        return;
    };
    let case = budget_crash_named(&assignment.case);
    let state = assignment.dir().join("state");
    let left = budget_left_in(&state);
    let d = i64::from(case.durable);
    let name = case.name;
    let reserved = i64::try_from(RESERVED).unwrap();
    // 1. What the dead process left.
    match case.scenario {
        BudgetScenario::Migration19 => {
            assert_eq!(left.version, if case.durable { 19 } else { 18 }, "{name}");
            assert_eq!(
                (left.runs, left.nodes, left.spends, left.intents),
                (1, 1, 2, 1),
                "{name}: the schema-18 ledger kept whole"
            );
        }
        BudgetScenario::Proxy => {
            assert_eq!(left.spends, 2 * d, "{name}: both directions, or neither");
            let environment = if case.durable { "PREPARING" } else { "none" };
            assert_eq!(
                left.environment, environment,
                "{name}: the intent with its charge"
            );
            assert_eq!(left.intents, 0, "{name}");
        }
        BudgetScenario::Migration => {
            assert_eq!(left.version, if case.durable { 19 } else { 17 }, "{name}");
            assert_eq!(left.runs, 1, "{name}: the run is kept");
            assert_eq!(
                (left.nodes, left.spends),
                (0, 0),
                "{name}: nothing allocated"
            );
        }
        BudgetScenario::Allocate => {
            assert_eq!(
                (left.runs, left.nodes),
                (d, d),
                "{name}: a run and its root, or neither"
            );
        }
        BudgetScenario::Charge => {
            assert_eq!(
                (left.intents, left.spends),
                (d, 3 * d),
                "{name}: both or neither"
            );
        }
        BudgetScenario::Reserve => {
            let child = if case.durable { "OPEN" } else { "none" };
            assert_eq!(left.child, child, "{name}");
            assert_eq!(
                left.delegated,
                d * reserved,
                "{name}: the parent's debit with it"
            );
        }
        BudgetScenario::Settle => {
            let child = if case.durable { "SETTLED" } else { "OPEN" };
            assert_eq!(left.child, child, "{name}");
            assert_eq!(left.delegated, (1 - d) * reserved, "{name}");
        }
    }
    // 2. A new incarnation on those files (its start checks the ledger).
    let mut fx = Fixture::reopen(
        Scratch::kept(assignment.dir().to_owned()),
        custom(),
        START_MS + 2_000,
    );
    if case.scenario == BudgetScenario::Proxy {
        fx.authority().attach_sandbox(proxy_sandbox(IMAGE)).unwrap();
    } else {
        fx.attach(IMAGE);
    }
    fx.lease();
    crate::state::verify_audit_log(&state.join("audit.log")).unwrap();
    let compared = crate::state::verify_audit_against_store(&state).unwrap();
    assert_eq!(compared.pending(), 0, "{name}: nothing left pending");
    assert_eq!(compared.log_records, compared.store_head, "{name}");
    assert_eq!(compared.store_flushed, compared.store_head, "{name}");
    // 3. The case's invariants: each record once at most, nothing re-minted,
    // refunded or performed again.
    let once = |event: &str| usize::try_from(d).unwrap() == budget_events(&fx, event);
    let after = match case.scenario {
        BudgetScenario::Migration19 => {
            assert_eq!(fx.count("PRAGMA user_version"), 19, "{name}");
            let node = fx.one("SELECT node_id FROM budget_node");
            assert_eq!(fx.count("SELECT contract FROM budget_node"), 18, "{name}");
            for dimension in Dimension::ADDED_IN_19 {
                assert_eq!(line(&fx, &node, dimension), [0, 0, 0, 0], "{name}");
            }
            assert_eq!(fx.count("SELECT count(*) FROM budget_spend"), 2, "{name}");
            assert_eq!(
                line(&fx, &node, Dimension::WorkloadSeconds),
                [3_600, 600, 0, 0],
                "{name}: nothing refunded, nothing re-minted"
            );
            "MIGRATED".to_owned()
        }
        BudgetScenario::Proxy => {
            assert!(once("budget.spent"), "{name}: audited once");
            assert_eq!(
                fx.count("SELECT count(*) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'"),
                2 * d,
                "{name}"
            );
            assert!(
                fx.fake.grants.lock().unwrap().is_empty()
                    && fx.fake.asked_for("environment.prepare").is_empty(),
                "{name}: nothing prepared again"
            );
            let node = fx.one("SELECT node_id FROM budget_node");
            assert_eq!(
                line(&fx, &node, Dimension::ProxyBytesOut),
                [
                    8 * PROXY_ALLOWANCE,
                    u64::try_from(d).unwrap() * PROXY_ALLOWANCE,
                    0,
                    0
                ],
                "{name}: the charge stands, never refunded"
            );
            assert_eq!(
                fx.count("SELECT count(*) FROM environment WHERE state = 'READY'"),
                0,
                "{name}: nothing usable came of it"
            );
            if case.durable {
                "CHARGED".to_owned()
            } else {
                "none".to_owned()
            }
        }
        BudgetScenario::Migration => {
            assert_eq!(fx.count("SELECT count(*) FROM budget_node"), 0, "{name}");
            assert_eq!(
                fx.count("SELECT count(*) FROM run"),
                1,
                "{name}: no record lost"
            );
            "none".to_owned()
        }
        BudgetScenario::Allocate => {
            assert!(once("budget.allocated"), "{name}: audited once");
            assert_eq!(fx.count("SELECT count(*) FROM budget_node"), d, "{name}");
            if case.durable {
                let node = fx.one("SELECT node_id FROM budget_node");
                assert_eq!(
                    line(&fx, &node, Dimension::WorkloadLaunches),
                    [100, 0, 0, 0]
                );
                "OPEN".to_owned()
            } else {
                "none".to_owned()
            }
        }
        BudgetScenario::Charge => {
            assert!(once("budget.spent"), "{name}: audited once");
            assert_eq!(
                fx.count("SELECT count(*) FROM budget_spend"),
                3 * d,
                "{name}"
            );
            assert!(
                fx.fake.asked_for("workload.start").is_empty(),
                "{name}: nothing performed again"
            );
            if case.durable {
                assert_eq!(fx.one("SELECT state FROM workload"), "UNKNOWN", "{name}");
                let node = fx.one("SELECT node_id FROM budget_node");
                assert_eq!(
                    line(&fx, &node, Dimension::WorkloadSeconds),
                    [3_600, 600, 0, 0],
                    "{name}: the charge stands"
                );
                "CHARGED".to_owned()
            } else {
                "none".to_owned()
            }
        }
        BudgetScenario::Reserve => {
            assert!(once("budget.reserved"), "{name}: audited once");
            let node = fx.one("SELECT node_id FROM budget_node WHERE parent_id IS NULL");
            assert_eq!(
                line(&fx, &node, Dimension::WorkloadLaunches),
                [100, 0, u64::try_from(d * reserved).unwrap(), 0],
                "{name}: no debit lost, none doubled"
            );
            left.child.clone()
        }
        BudgetScenario::Settle => {
            assert!(once("budget.settled"), "{name}: audited once");
            let node = fx.one("SELECT node_id FROM budget_node WHERE parent_id IS NULL");
            assert_eq!(
                line(&fx, &node, Dimension::WorkloadLaunches),
                [100, 0, u64::try_from((1 - d) * reserved).unwrap(), 0],
                "{name}: returned once or not at all"
            );
            fx.one("SELECT state FROM budget_node WHERE parent_id IS NOT NULL")
        }
    };
    println!(
        "BUDGET-CRASH-EVIDENCE {{\"suite\":\"authority-budget-ledger-crash\",\"case\":\"{name}\",\"point\":\"{}\",\"durable\":{},\"version\":{},\"runs\":{},\"nodes\":{},\"spends\":{},\"intents\":{},\"left\":\"{}\",\"after\":\"{after}\",\"audit\":\"verified\",\"count\":1}}",
        case.point.letter(),
        case.durable,
        left.version,
        left.runs,
        left.nodes,
        left.spends,
        left.intents,
        if case.scenario == BudgetScenario::Proxy {
            &left.environment
        } else {
            &left.child
        },
    );
}
