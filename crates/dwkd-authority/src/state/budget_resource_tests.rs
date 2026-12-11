//! M6.5.1 (ADR-0085, Proposed): the ledger's three new dimensions through
//! the real authority and store -- a sandboxed workload's capture capacity,
//! charged at its final, policy-narrowed per-stream bound with its intent,
//! and a `PROXY_ONLY` environment's upload and download allowance, charged
//! whole at its preparation's intent -- with the route tests' fake broker,
//! which runs nothing.
//!
//! **A charge is a bound, never a measurement.** What a workload printed and
//! what crossed a proxy are never read here: the capacity was authorised,
//! the allowance delegated, and each stays charged whatever came of it.
//!
//! Every child here is a test build's, as in `budget_route_tests.rs`. Each
//! `BUDGET-EVIDENCE` line is printed only after the assertions before it
//! held; `make budget-ledger-evidence` requires every case.

#![allow(clippy::integer_division, clippy::too_many_lines)]

use std::sync::Barrier;
use std::sync::atomic::AtomicI64;

use super::*;
use crate::sandbox::RunResources;
use crate::state::ApproverPrincipal;
use crate::state::EnvironmentReply;
use crate::state::budget::{self, BudgetRefused, Dimension, Effect, Vector};
use crate::state::environment::{self, Begun};
use dwk_proto::approverp;

/// The operator's approver (ADR-0067): never a runtime's uid.
const APPROVER: u32 = 2001;
/// What `proxy_sandbox` delegates each environment's proxy, each way.
const GIB: u64 = 1 << 30;
/// Most capture capacity one workload is authorised: 131 072 per stream.
const MOST: u64 = 2 * 131_072;

fn budget_evidence(case: &str, level: &str, outcome: &str) {
    println!(
        "BUDGET-EVIDENCE {{\"suite\":\"authority-budget-ledger\",\"case\":\"{case}\",\"level\":\"{level}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

fn v(pairs: &[(Dimension, u64)]) -> Vector {
    Vector::of(pairs).unwrap()
}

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

/// A launch of `executable` asking `stream` bytes of each stream.
fn streamed(executable: &str, stream: u32) -> String {
    format!(r#"{{"executable":"{executable}","args":[],"max_stream_bytes":{stream}}}"#)
}

/// A `NO_NETWORK` fixture whose runs' capture capacity is `output_bytes`.
fn output_fixture(output_bytes: u64) -> Fixture {
    let mut fx = Fixture::new(custom());
    let config = sandbox(IMAGE, &manifest())
        .with_run_resources(RunResources {
            output_bytes: Some(output_bytes),
            ..RunResources::default()
        })
        .unwrap();
    fx.authority().attach_sandbox(config).unwrap();
    fx
}

/// The `PROXY_ONLY` configuration (each environment delegated 1 GiB each
/// way) with each run's allowances as stated.
fn proxy_config(upload: Option<u64>, download: Option<u64>) -> SandboxConfig {
    proxy_sandbox(IMAGE)
        .with_run_resources(RunResources {
            output_bytes: None,
            proxy_upload_bytes: upload,
            proxy_download_bytes: download,
        })
        .unwrap()
}

/// A `PROXY_ONLY` fixture under the F-17 policy whose runs' allowances are
/// as stated (`None`: derived, 8 environments' worth).
fn proxy_budget_fixture(upload: Option<u64>, download: Option<u64>) -> Fixture {
    let mut declared = DECLARED.to_vec();
    declared.push("network.https:*");
    let mut fx = Fixture::with_declared(egress_policy(), None, &declared);
    fx.authority()
        .attach_sandbox(proxy_config(upload, download))
        .unwrap();
    fx
}

/// The proxy spends `environment` was charged: `(upload, download)`.
fn allowance_charged(fx: &Fixture, environment: &EnvironmentId) -> (i64, i64) {
    let of = |dimension: &str| {
        fx.count(&format!(
            "SELECT coalesce(sum(amount), 0) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT' \
             AND environment_id = '{}' AND dimension = '{dimension}'",
            environment.as_str()
        ))
    };
    (of("proxy_bytes_out"), of("proxy_bytes_in"))
}

fn prepared(fx: &mut Fixture, run: &RunId) -> EnvironmentReply {
    fx.authority().environment_prepare(run).unwrap()
}

fn destroy(fx: &mut Fixture, environment: &EnvironmentId) {
    let reply = fx.authority().environment_destroy(environment).unwrap();
    assert!(
        matches!(reply, EnvironmentReply::Destroyed { .. }),
        "{reply:?}"
    );
}

/// Every capture spend against its workload's recorded bound: none differs.
fn capture_spends_match_their_bounds(fx: &Fixture) {
    assert_eq!(
        fx.count(
            "SELECT count(*) FROM budget_spend s JOIN workload w \
             ON w.invocation_id = s.invocation_id \
             WHERE s.dimension = 'process_output_bytes' AND s.amount != 2 * w.stream_limit"
        ),
        0
    );
    assert_eq!(
        fx.count(
            "SELECT count(*) FROM workload w WHERE NOT EXISTS (SELECT 1 FROM budget_spend s \
             WHERE s.invocation_id = w.invocation_id AND s.dimension = 'process_output_bytes')"
        ),
        0,
        "every workload carries its capture charge"
    );
}

// --- process output: the shipped workload route ------------------------------

#[test]
fn m6_5_1_capture_capacity_is_charged_at_the_policy_narrowed_bound() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    let mut spent = 0;
    // (launch, asked per stream, the policy's per stream, charged): the
    // request's own bound, then `capped`'s `max_output_bytes=64` narrowing
    // it to 32 per stream -- and a request already narrower than the policy.
    for (n, (launch, recorded, charged)) in [
        (call(TRUE, &[]), 131_072, MOST),
        (streamed(TRUE, 1_000), 1_000, 2_000),
        (call(CAPPED, &[]), 32, 64),
        (streamed(CAPPED, 10), 10, 20),
        (streamed(TRUE, 1), 1, 2),
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("k{n}");
        let body = fx.ran(&run, &key, &launch);
        assert!(matches!(body, DwkpBody::ToolResultV5(_)), "{body:?}");
        let (stored, invocation): (i64, String) = fx
            .db()
            .query_row(
                "SELECT stream_limit, invocation_id FROM workload WHERE idempotency_key = ?1",
                [&key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            stored, recorded,
            "{launch}: the recorded bound is the final one"
        );
        // The broker was told the same bound the ledger charged for.
        let started = fx.fake.asked_for("workload.start");
        let told = started
            .iter()
            .find(|a| a.invocation.as_str() == invocation)
            .and_then(|a| a.workload.as_ref())
            .map(|w| i64::from(w.stream_limit.get()));
        assert_eq!(told, Some(recorded), "{launch}");
        assert_eq!(
            fx.count(&format!(
                "SELECT amount FROM budget_spend WHERE invocation_id = '{invocation}' \
                 AND dimension = 'process_output_bytes'"
            )),
            i64::try_from(charged).unwrap(),
            "{launch}"
        );
        spent += charged;
        assert_eq!(line(&fx, &node, Dimension::ProcessOutputBytes)[1], spent);
    }
    capture_spends_match_their_bounds(&fx);
    budget_evidence(
        "output-charged-at-policy-narrowed-bound",
        "end-to-end-fake-broker",
        "2x-final-stream-bound-as-recorded-and-sent",
    );
}

#[test]
fn m6_5_1_capture_capacity_exhausts_cumulatively_and_refuses_cleanly() {
    // 4 064 bytes of capture capacity: two launches at 1 000 per stream
    // leave 64.
    let mut fx = output_fixture(4_064);
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    for key in ["a", "b"] {
        assert!(matches!(
            fx.ran(&run, key, &streamed(TRUE, 1_000)),
            DwkpBody::ToolResultV5(_)
        ));
    }
    assert_eq!(
        line(&fx, &node, Dimension::ProcessOutputBytes),
        [4_064, 4_000, 0, 0]
    );
    let starts = fx.fake.asked_for("workload.start").len();
    let intents = fx.count("SELECT count(*) FROM workload");
    // Past what is left -- the default bound, and two bytes over -- is
    // refused as the budget: no intent, nothing started, nothing charged.
    for (key, launch) in [("c", call(TRUE, &[])), ("d", streamed(TRUE, 33))] {
        assert_eq!(
            refused(&fx.answered(&run, key, &launch)),
            R::BudgetExhausted,
            "{launch}"
        );
    }
    assert_eq!(fx.fake.asked_for("workload.start").len(), starts);
    assert_eq!(fx.count("SELECT count(*) FROM workload"), intents);
    assert_eq!(
        line(&fx, &node, Dimension::ProcessOutputBytes),
        [4_064, 4_000, 0, 0]
    );
    assert_eq!(line(&fx, &node, Dimension::WorkloadLaunches)[1], 2);
    // A policy-narrowed launch fits what a wider request did not: `capped`
    // asks the default and policy leaves it 32 per stream -- exactly 64.
    assert!(matches!(
        fx.ran(&run, "e", &call(CAPPED, &[])),
        DwkpBody::ToolResultV5(_)
    ));
    assert_eq!(
        line(&fx, &node, Dimension::ProcessOutputBytes),
        [4_064, 4_064, 0, 0]
    );
    // Nothing is left: even the narrowest launch is refused.
    assert_eq!(
        refused(&fx.answered(&run, "f", &streamed(TRUE, 1))),
        R::BudgetExhausted
    );
    capture_spends_match_their_bounds(&fx);
    budget_evidence(
        "output-exhaustion-refuses-launch",
        "end-to-end-fake-broker",
        "cumulative-exact-fit-then-refused",
    );
    // The two ceilings are each enforced alone. The ledger funds a run
    // whose stream ceiling refuses a request: a bound past 131 072 bytes is
    // not a request the protocol carries.
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let past = format!(
        r#"{{"v":1,"id":"msg_{id}","type":"request","schema":"direwolf.tool.invoke","schema_version":5,"ts":"2026-10-18T10:00:02.000Z","session_id":"{session}","run_id":"{run}","epoch":1,"idempotency_key":"x","payload":{{"process_exec":{call}}}}}"#,
        id = encode_uuid(uuid(31_000)),
        session = fx.session.as_str(),
        run = run.as_str(),
        call = streamed(TRUE, 131_073),
    );
    assert!(dwkp::decode_body(past.as_bytes()).is_err());
    assert!(
        fx.authority()
            .transact(|work| budget::fits(
                work,
                run.as_str(),
                &budget::workload_charge(600, 131_072)
            ))
            .unwrap(),
        "the ledger would fund the most a protocol request may ask"
    );
    // And the ledger refuses a request the stream ceiling allows (above).
    budget_evidence(
        "output-ceiling-independent",
        "end-to-end-fake-broker",
        "stream-ceiling-and-ledger-each-refuse",
    );
}

/// A workload's capture charge stands whatever it printed or however it
/// ended: one stream, the other, both, neither, cut short, never started,
/// or never known -- and after a restart.
#[test]
fn m6_5_1_a_capture_charge_stands_whatever_the_workload_did() {
    let both = {
        let mut done = ran(WorkloadEnding::Exited, b"out", Verdict::Pass);
        done.stderr = ProcessStreamSnapshot {
            content: StreamContent::from_bytes(b"err").unwrap(),
            observed: ByteCount::new(3).unwrap(),
            truncated: false,
        };
        done
    };
    let stderr_only = {
        let mut done = ran(WorkloadEnding::Exited, b"", Verdict::Pass);
        done.stderr = ProcessStreamSnapshot {
            content: StreamContent::from_bytes(b"err").unwrap(),
            observed: ByteCount::new(3).unwrap(),
            truncated: false,
        };
        done
    };
    let truncated = {
        let mut done = ran(WorkloadEnding::Exited, b"0123456789", Verdict::Pass);
        done.stdout.observed = ByteCount::new(1 << 20).unwrap();
        done.stdout.truncated = true;
        done
    };
    let outcomes: Vec<(&str, Option<Answer>, Option<Answer>)> = vec![
        (
            "stdout-only",
            None,
            Some(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                ran(WorkloadEnding::Exited, b"out", Verdict::Pass),
                None,
            )))),
        ),
        (
            "stderr-only",
            None,
            Some(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                stderr_only,
                None,
            )))),
        ),
        (
            "both",
            None,
            Some(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                both, None,
            )))),
        ),
        (
            "empty",
            None,
            Some(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                ran(WorkloadEnding::Exited, b"", Verdict::Pass),
                None,
            )))),
        ),
        (
            "truncated",
            None,
            Some(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                truncated, None,
            )))),
        ),
        (
            "never-ran",
            None,
            Some(Ok(BrokerDelivery::WorkloadCollected(Collected::NeverRan(
                BrokerRefusal::ExecSetupFailed,
                None,
            )))),
        ),
        (
            "start-refused",
            Some(Err(BrokerError::after_sending(BrokerFailure::Refused(
                BrokerRefusal::DigestMismatch,
            )))),
            None,
        ),
        (
            "unknown",
            None,
            Some(Err(BrokerError::after_sending(
                BrokerFailure::Indeterminate(Indeterminate::WorkloadUnconfirmed),
            ))),
        ),
    ];
    for (case, start, collect) in outcomes {
        let mut fx = fixture();
        let run = fx.run("r1", &[GRANT]);
        fx.ready(&run);
        let node = root(&fx, &run);
        if let Some(answer) = start {
            fx.fake.then_start(answer);
        }
        if let Some(answer) = collect {
            fx.fake.then_collect(answer);
        }
        let _ = fx.ran(&run, "k1", &streamed(TRUE, 4_096));
        assert_eq!(
            line(&fx, &node, Dimension::ProcessOutputBytes)[1],
            8_192,
            "{case}: the authorised capacity, never what was printed"
        );
        assert_eq!(
            fx.count("SELECT count(*) FROM budget_spend WHERE dimension = 'process_output_bytes'"),
            1,
            "{case}"
        );
        // A restart refunds nothing and re-mints nothing.
        fx.restart(Some(IMAGE));
        assert_eq!(
            line(&fx, &node, Dimension::ProcessOutputBytes)[1],
            8_192,
            "{case}: after a restart"
        );
        assert_eq!(fx.count("SELECT count(*) FROM budget_node"), 1, "{case}");
    }
    // A replayed key is charged nothing again.
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    assert!(matches!(
        fx.ran(&run, "k1", &streamed(TRUE, 4_096)),
        DwkpBody::ToolResultV5(_)
    ));
    assert_eq!(
        refused(&fx.answered(&run, "k1", &streamed(TRUE, 4_096))),
        R::IdempotencyKeyReused
    );
    assert_eq!(line(&fx, &node, Dimension::ProcessOutputBytes)[1], 8_192);
    budget_evidence(
        "output-charge-kept-every-outcome",
        "end-to-end-fake-broker",
        "8-outcomes-restart-replay-no-refund",
    );
}

#[test]
fn m6_5_1_an_approval_is_not_spent_when_capture_capacity_is_short() {
    let policy = PolicySet {
        profile: "m651a".to_owned(),
        sources: vec![PolicySource {
            name: "m651a.toml".to_owned(),
            text: "schema_version = 1\n\n[meta]\nname = \"m651a\"\n\n[[rule]]\n\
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
    // Capacity for one launch at the default bound and 37 856 bytes more.
    let config = sandbox(IMAGE, &manifest())
        .with_run_resources(RunResources {
            output_bytes: Some(300_000),
            ..RunResources::default()
        })
        .unwrap();
    fx.authority().attach_sandbox(config).unwrap();
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let approve = |fx: &mut Fixture| {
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
    };
    let launch = call(FIXTURE, &["--approved"]);
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    assert!(matches!(
        fx.ran(&run, "k0", &call(TRUE, &[])),
        DwkpBody::ToolResultV5(_)
    ));
    let (_, reason, _) = denied(&fx.answered(&run, "k1", &launch));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    approve(&mut fx);
    // Approved at A1, and its 262 144 bytes are past the 37 856 left: refused
    // as the budget -- the approval not spent, no intent, no charge.
    let spends = fx.count("SELECT count(*) FROM budget_spend");
    assert_eq!(
        refused(&fx.answered(&run, "k2", &launch)),
        R::BudgetExhausted
    );
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0);
    assert_eq!(fx.one("SELECT state FROM approval"), "OPEN");
    assert_eq!(fx.count("SELECT count(*) FROM budget_spend"), spends);
    assert_eq!(
        fx.count("SELECT count(*) FROM workload WHERE idempotency_key = 'k2'"),
        0
    );
    assert_eq!(
        line(&fx, &node, Dimension::ProcessOutputBytes),
        [300_000, MOST, 0, 0]
    );
    // Another run with its own capacity: the approved launch runs, and its
    // approval's use, its intent and its capture charge are one commit.
    let other = fx.run("r2", &[GRANT]);
    fx.ready(&other);
    let (_, reason, _) = denied(&fx.answered(&other, "o1", &launch));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    approve(&mut fx);
    assert!(matches!(
        fx.ran(&other, "o2", &launch),
        DwkpBody::ToolResultV5(_)
    ));
    let invocation = fx.one("SELECT invocation_id FROM workload WHERE idempotency_key = 'o2'");
    assert_eq!(
        fx.one("SELECT invocation_id FROM approval_use"),
        invocation,
        "spent on the intent it authorised"
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM budget_spend WHERE invocation_id = '{invocation}'"
        )),
        3
    );
    assert_eq!(
        fx.one("SELECT state FROM approval WHERE state = 'OPEN'"),
        "OPEN"
    );
    budget_evidence(
        "output-approval-not-spent-on-refusal",
        "end-to-end-fake-broker",
        "refused-unspent-then-spent-with-its-charge",
    );
}

// --- PROXY_ONLY: the environment's preparation ------------------------------

#[test]
fn m6_5_1_a_proxy_allowance_is_charged_before_its_preparation_is_sent() {
    let mut fx = proxy_budget_fixture(None, None);
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesOut),
        [8 * GIB, 0, 0, 0]
    );
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesIn),
        [8 * GIB, 0, 0, 0]
    );
    // What the store held when the broker was asked to prepare.
    let seen = Arc::new(AtomicI64::new(-1));
    {
        let (seen, db) = (Arc::clone(&seen), fx.state().join("kernel.db"));
        *fx.fake.during_prepare.lock().unwrap() = Some(Meanwhile(Box::new(move || {
            let charged: i64 = rusqlite::Connection::open(db)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            seen.store(charged, Ordering::SeqCst);
        })));
    }
    let environment = fx.ready(&run);
    assert_eq!(
        seen.load(Ordering::SeqCst),
        2,
        "both directions durable before the broker heard of it"
    );
    let gib = i64::try_from(GIB).unwrap();
    assert_eq!(allowance_charged(&fx, &environment), (gib, gib));
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesOut),
        [8 * GIB, GIB, 0, 0]
    );
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesIn),
        [8 * GIB, GIB, 0, 0]
    );
    let (upload, download): (i64, i64) = fx
        .db()
        .query_row(
            "SELECT egress_upload_bytes, egress_download_bytes FROM environment \
             WHERE environment_id = ?1",
            [environment.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (upload, download),
        (gib, gib),
        "the record holds what was charged"
    );
    budget_evidence(
        "proxy-allowance-charged-at-preparation",
        "end-to-end-fake-broker",
        "whole-allowance-durable-before-dispatch",
    );
    // The broker was delegated exactly what the ledger charged: the grant it
    // received names the same two budgets, from the same record.
    let grants = fx.fake.grants.lock().unwrap().clone();
    let [(prepared, Some(grant))] = grants.as_slice() else {
        panic!("one PROXY_ONLY preparation: {grants:?}")
    };
    assert_eq!(prepared, &environment);
    assert_eq!(grant.max_upload_bytes.get(), GIB);
    assert_eq!(grant.max_download_bytes.get(), GIB);
    assert!(
        u64::try_from(allowance_charged(&fx, &environment).0).unwrap()
            >= grant.max_upload_bytes.get()
    );
    // Each direction is its own: an environment delegated 1 MiB up and
    // 64 MiB down is charged exactly that, each way, as its record holds and
    // its proxy is told.
    let mut fx = Fixture::with_declared(egress_policy(), None, &{
        let mut declared = DECLARED.to_vec();
        declared.push("network.https:*");
        declared
    });
    let unequal = SandboxConfig::proxy_only(
        TRUE,
        "/run/dw-fake-runtime.sock",
        IMAGE,
        PROBE,
        crate::sandbox::EgressConfig::new(&"c".repeat(64), 8, 1 << 20, 64 << 20).unwrap(),
        WorkspaceSetting::UnverifiedEvidence,
    )
    .unwrap()
    .with_workloads(&manifest(), WorkloadBudget::default())
    .unwrap();
    fx.authority().attach_sandbox(unequal).unwrap();
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesOut)[0],
        8 << 20,
        "8 environments' upload"
    );
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesIn)[0], 8 * (64 << 20));
    let environment = fx.ready(&run);
    assert_eq!(allowance_charged(&fx, &environment), (1 << 20, 64 << 20));
    let grants = fx.fake.grants.lock().unwrap().clone();
    let [(_, Some(grant))] = grants.as_slice() else {
        panic!("one PROXY_ONLY preparation: {grants:?}")
    };
    assert_eq!(
        (grant.max_upload_bytes.get(), grant.max_download_bytes.get()),
        (1 << 20, 64 << 20)
    );
    budget_evidence(
        "authority-broker-allowance-consistent",
        "end-to-end-fake-broker",
        "grant-equals-charge-equals-record",
    );
}

#[test]
fn m6_5_1_one_environment_is_charged_once_whatever_runs_in_it() {
    let mut fx = proxy_budget_fixture(None, None);
    let run = fx.run("r1", &[GRANT]);
    let environment = fx.ready(&run);
    let node = root(&fx, &run);
    for key in ["w1", "w2", "w3"] {
        assert!(matches!(
            fx.ran(&run, key, &call(TRUE, &[])),
            DwkpBody::ToolResultV5(_)
        ));
    }
    let gib = i64::try_from(GIB).unwrap();
    assert_eq!(allowance_charged(&fx, &environment), (gib, gib));
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'"),
        2,
        "the environment's two spends, and no workload's"
    );
    assert_eq!(fx.fake.grants.lock().unwrap().len(), 1, "prepared once");
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesOut)[1], GIB);
    assert_eq!(line(&fx, &node, Dimension::WorkloadLaunches)[1], 3);
    capture_spends_match_their_bounds(&fx);
    budget_evidence(
        "proxy-environment-reuse-charged-once",
        "end-to-end-fake-broker",
        "3-workloads-1-allowance",
    );
}

#[test]
fn m6_5_1_a_new_environment_is_charged_anew_and_nothing_is_refilled() {
    // Three environments' worth each way.
    let mut fx = proxy_budget_fixture(Some(3 * GIB), Some(3 * GIB));
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    let gib = i64::try_from(GIB).unwrap();
    // 1: ready, then destroyed -- its allowance stays charged.
    let first = fx.ready(&run);
    destroy(&mut fx, &first);
    assert_eq!(allowance_charged(&fx, &first), (gib, gib));
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesOut)[1], GIB);
    // 2: the broker refuses it -- charged, never refunded.
    fx.fake.prepares.lock().unwrap().push_back(false);
    let second = prepared(&mut fx, &run);
    let EnvironmentReply::Failed {
        environment: second,
        ..
    } = second
    else {
        panic!("refused by the broker: {second:?}")
    };
    assert_eq!(allowance_charged(&fx, &second), (gib, gib));
    // 3: the broker's answer never comes -- UNKNOWN, charged, never refunded;
    // and destroyed, still charged.
    fx.fake
        .prepare_errors
        .lock()
        .unwrap()
        .push_back(BrokerError::after_sending(BrokerFailure::Unreachable(
            Unreachable::Timeout,
        )));
    let third = prepared(&mut fx, &run);
    let EnvironmentReply::Unknown {
        environment: third, ..
    } = third
    else {
        panic!("unknown: {third:?}")
    };
    assert_eq!(allowance_charged(&fx, &third), (gib, gib));
    destroy(&mut fx, &third);
    assert_eq!(allowance_charged(&fx, &third), (gib, gib));
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesOut),
        [3 * GIB, 3 * GIB, 0, 0]
    );
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesIn),
        [3 * GIB, 3 * GIB, 0, 0]
    );
    budget_evidence(
        "proxy-failure-keeps-charge",
        "end-to-end-fake-broker",
        "destroyed-refused-unknown-all-charged",
    );
    // A fourth environment finds nothing left: no record, nothing sent, and
    // no allowance an old environment never used comes back.
    let asked = fx.fake.asked_for("environment.prepare").len();
    assert!(matches!(
        prepared(&mut fx, &run),
        EnvironmentReply::Refused("BUDGET_EXHAUSTED")
    ));
    assert_eq!(fx.fake.asked_for("environment.prepare").len(), asked);
    assert_eq!(fx.count("SELECT count(*) FROM environment"), 3);
    // A restart -- the store's checks included -- refills nothing either.
    fx.start(None);
    fx.authority()
        .attach_sandbox(proxy_config(Some(3 * GIB), Some(3 * GIB)))
        .unwrap();
    fx.clock.advance(1);
    fx.lease();
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesOut),
        [3 * GIB, 3 * GIB, 0, 0]
    );
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'"),
        6
    );
    // A new run is a new root, allocated from configuration once.
    let fresh = fx.run("r2", &[GRANT]);
    assert_eq!(
        line(&fx, &root(&fx, &fresh), Dimension::ProxyBytesOut),
        [3 * GIB, 0, 0, 0]
    );
    budget_evidence(
        "proxy-recreation-no-refill",
        "end-to-end-fake-broker",
        "each-environment-charged-none-refunded",
    );
}

#[test]
fn m6_5_1_an_environment_the_budget_cannot_fund_is_never_prepared() {
    // (upload, download, prepared before the refusal): none at zero; none
    // with a single byte short in one direction -- the other never debited;
    // one at an exact fit, then none.
    for (case, upload, download, before) in [
        ("zero", 0, 8 * GIB, 0),
        ("download-one-short", GIB, GIB - 1, 0),
        ("exact-fit", GIB, GIB, 1),
    ] {
        let mut fx = proxy_budget_fixture(Some(upload), Some(download));
        let run = fx.run("r1", &[GRANT]);
        let node = root(&fx, &run);
        for _ in 0..before {
            let environment = fx.ready(&run);
            destroy(&mut fx, &environment);
        }
        let lines = Dimension::ALL.map(|d| line(&fx, &node, d));
        let environments = fx.count("SELECT count(*) FROM environment");
        assert!(
            matches!(
                prepared(&mut fx, &run),
                EnvironmentReply::Refused("BUDGET_EXHAUSTED")
            ),
            "{case}"
        );
        assert_eq!(Dimension::ALL.map(|d| line(&fx, &node, d)), lines, "{case}");
        assert_eq!(
            fx.count("SELECT count(*) FROM environment"),
            environments,
            "{case}"
        );
        assert_eq!(
            fx.fake.asked_for("environment.prepare").len(),
            usize::try_from(before).unwrap(),
            "{case}: nothing sent"
        );
        // Through the public route: the launch is refused as the budget, never
        // a different topology.
        assert_eq!(
            refused(&fx.answered(&run, "k1", &call(TRUE, &[]))),
            R::BudgetExhausted,
            "{case}"
        );
        assert_eq!(fx.count("SELECT count(*) FROM workload"), 0, "{case}");
        assert_eq!(
            fx.count("SELECT count(*) FROM environment WHERE network != 'PROXY_ONLY'"),
            0,
            "{case}: no other topology"
        );
    }
    budget_evidence(
        "proxy-exhaustion-refuses-preparation",
        "end-to-end-fake-broker",
        "zero-one-short-exact-fit-nothing-sent",
    );
}

#[test]
fn m6_5_1_no_network_holds_no_proxy_authority() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesOut), [0, 0, 0, 0]);
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesIn), [0, 0, 0, 0]);
    let environment = fx.ready(&run);
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'"),
        0
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM environment WHERE environment_id = '{}' \
             AND network = 'NO_NETWORK' AND egress_upload_bytes IS NULL \
             AND egress_download_bytes IS NULL",
            environment.as_str()
        )),
        1
    );
    assert!(
        matches!(fx.fake.grants.lock().unwrap().as_slice(), [(_, None)]),
        "no grant sent"
    );
    // Nothing writes it either: no allowance on a NO_NETWORK record, no spend
    // of proxy bytes against one.
    let db = fx.db();
    assert!(
        db.execute(
            "UPDATE environment SET egress_upload_bytes = 1 WHERE environment_id = ?1",
            [environment.as_str()],
        )
        .is_err()
    );
    assert!(
        db.execute(
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, \
             environment_id, amount, spent_ms) VALUES (?1, 'proxy_bytes_out', \
             'PROXY_ENVIRONMENT', NULL, 0, ?2, 1, 0)",
            rusqlite::params![node, environment.as_str()],
        )
        .is_err()
    );
    budget_evidence(
        "no-network-no-proxy-authority",
        "end-to-end-fake-broker",
        "zero-lines-no-grant-no-spend",
    );
}

// --- the database: a spend at its record's bound ----------------------------

#[test]
fn m6_5_1_a_spend_is_taken_only_at_its_records_bound() {
    let mut fx = proxy_budget_fixture(None, None);
    let run = fx.run("r1", &[GRANT]);
    let live = fx.ready(&run);
    let other = fx.run("r2", &[GRANT]);
    let node = root(&fx, &run);
    let other_root = root(&fx, &other);
    // A raw PREPARING environment delegated 100 up and 200 down, in place of
    // the live one.
    let raw = super::budget::raw_proxy_environment(&fx, &run, 1, (100, 200));
    let db = fx.db();
    let refused = |sql: &str| assert!(db.execute_batch(sql).is_err(), "{sql}");
    let ok = |sql: &str| {
        db.execute_batch(sql)
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
    };
    let proxy = |node: &str, environment: &str, dimension: &str, amount: &str| {
        format!(
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, \
             environment_id, amount, spent_ms) VALUES ('{node}', '{dimension}', \
             'PROXY_ENVIRONMENT', NULL, 0, '{environment}', {amount}, 0)"
        )
    };
    ok("BEGIN");
    // Another run's budget, at exactly the bound, before any spend of the
    // environment exists: refused by the run's linkage alone.
    refused(&proxy(&other_root, &raw, "proxy_bytes_out", "100"));
    // Below, above: refused; exactly: accepted, once.
    refused(&proxy(&node, &raw, "proxy_bytes_out", "99"));
    refused(&proxy(&node, &raw, "proxy_bytes_out", "101"));
    ok(&proxy(&node, &raw, "proxy_bytes_out", "100"));
    refused(&proxy(&node, &raw, "proxy_bytes_out", "100"));
    refused(&proxy(&node, &raw, "proxy_bytes_in", "100"));
    ok(&proxy(&node, &raw, "proxy_bytes_in", "200"));
    // An environment past its preparation; one that does not exist; a
    // dimension the source may not spend.
    refused(&proxy(
        &node,
        live.as_str(),
        "proxy_bytes_out",
        &GIB.to_string(),
    ));
    refused(&proxy(
        &node,
        &format!("env_{:026}", 99),
        "proxy_bytes_out",
        "1",
    ));
    refused(&proxy(&node, &raw, "workload_launches", "1"));
    refused(&proxy(&node, &raw, "net_bytes_out", "100"));
    // The source's shape: an environment's spend names no invocation, an
    // invocation's spend names no environment.
    refused(&format!(
        "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, \
         environment_id, amount, spent_ms) VALUES ('{node}', 'proxy_bytes_out', \
         'PROXY_ENVIRONMENT', 'inv_{:026}', 0, '{raw}', 100, 0)",
        1
    ));
    refused(&format!(
        "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, \
         environment_id, amount, spent_ms) VALUES ('{node}', 'workload_launches', \
         'WORKLOAD', 'inv_{:026}', 0, '{raw}', 1, 0)",
        1
    ));
    ok("ROLLBACK");
    // The record's allowance: present for PROXY_ONLY, absent otherwise, and
    // fixed once written.
    let env_row = |id: u32, network: &str, upload: &str, download: &str| {
        format!(
            "INSERT INTO environment (environment_id, run_id, profile, network, image, \
             probe_sha256, declared, state, incarnation, intent_ms, egress_upload_bytes, \
             egress_download_bytes) VALUES ('env_{id:026}', '{}', 'OCI_STRICT', '{network}', \
             '{IMAGE}', '{PROBE}', 'CONTAINER_ISOLATION', 'PREPARING', 1, 0, {upload}, {download})",
            other.as_str()
        )
    };
    ok("BEGIN");
    refused(&env_row(2, "PROXY_ONLY", "NULL", "NULL"));
    refused(&env_row(3, "PROXY_ONLY", "1", "NULL"));
    refused(&env_row(4, "NO_NETWORK", "1", "1"));
    refused(&env_row(5, "PROXY_ONLY", "0", "1"));
    refused(&env_row(6, "PROXY_ONLY", "17179869185", "1"));
    ok(&env_row(7, "PROXY_ONLY", "17179869184", "1"));
    refused(&format!(
        "UPDATE environment SET egress_upload_bytes = 1 WHERE environment_id = 'env_{:026}'",
        7
    ));
    ok("ROLLBACK");
    // A workload's capture: at twice its recorded bound and nowhere else.
    drop(db);
    super::budget::raw_ready(&fx, &raw, 1);
    let intent = super::budget::raw_intent(&fx, &run, 7, 30, 500);
    let db = fx.db();
    // Past its preparation and never charged, at exactly its bound: refused
    // -- the very spend accepted above while the environment was PREPARING,
    // so no other constraint stands in for the state's.
    assert!(db.execute_batch("BEGIN").is_ok());
    assert!(
        db.execute_batch(&format!(
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, \
             environment_id, amount, spent_ms) VALUES ('{node}', 'proxy_bytes_out', \
             'PROXY_ENVIRONMENT', NULL, 0, '{raw}', 100, 0)"
        ))
        .is_err(),
        "an environment past its preparation takes no charge"
    );
    assert!(db.execute_batch("ROLLBACK").is_ok());
    let capture = |amount: &str| {
        format!(
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, amount, \
             spent_ms) VALUES ('{node}', 'process_output_bytes', 'WORKLOAD', '{intent}', 0, \
             {amount}, 0)"
        )
    };
    assert!(db.execute_batch("BEGIN").is_ok());
    assert!(
        db.execute_batch(&capture("500")).is_err(),
        "one stream only"
    );
    assert!(db.execute_batch(&capture("999")).is_err());
    assert!(db.execute_batch(&capture("1001")).is_err());
    assert!(db.execute_batch(&capture("1000")).is_ok(), "both streams");
    assert!(db.execute_batch("ROLLBACK").is_ok());
    // A node is allocated under this build's contract, which never changes.
    assert!(
        db.execute(
            "UPDATE budget_node SET contract = 18 WHERE node_id = ?1",
            [&node]
        )
        .is_err()
    );
    // A hop's spend: its request, and exactly the bytes its intent recorded
    // each way -- one byte off is refused.
    let hop = "inv_00000000000000000000000077";
    let hex = "b".repeat(64);
    assert!(
        db.execute_batch(
            &[
                "INSERT INTO net_request (invocation_id, run_id, method, host, port, url_sha256, \
             credential_handle, follow_redirects, incarnation, state, intent_ms) VALUES ('",
                hop,
                "', '",
                run.as_str(),
                "', 'GET', 'example.com', 443, '",
                &hex,
                "', NULL, 0, 1, 'INTENT', 0); \
             INSERT INTO net_hop (invocation_id, hop, run_id, method, host, port, url_sha256, \
             addresses, charge_out, charge_in, incarnation, state, tls_established, intent_ms) \
             VALUES ('",
                hop,
                "', 1, '",
                run.as_str(),
                "', 'GET', 'example.com', 443, '",
                &hex,
                "', '7f000001', 700, 900, 1, 'INTENT', 0, 0);",
            ]
            .concat()
        )
        .is_ok()
    );
    let hop_spend = |dimension: &str, amount: u64| {
        [
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, amount, \
             spent_ms) VALUES ('",
            node.as_str(),
            "', '",
            dimension,
            "', 'NET_HOP', '",
            hop,
            "', 1, ",
            &amount.to_string(),
            ", 0)",
        ]
        .concat()
    };
    assert!(db.execute_batch("BEGIN").is_ok());
    for (dimension, wrong, right) in [
        ("net_requests", 2, 1),
        ("net_bytes_out", 699, 700),
        ("net_bytes_in", 901, 900),
    ] {
        assert!(
            db.execute_batch(&hop_spend(dimension, wrong)).is_err(),
            "{dimension}"
        );
        assert!(
            db.execute_batch(&hop_spend(dimension, right)).is_ok(),
            "{dimension}"
        );
    }
    assert!(db.execute_batch("ROLLBACK").is_ok());
    // A node of the old contract is refused, however else it is well formed;
    // the same node under this build's is accepted (rolled back).
    let child = |contract: u32| {
        format!(
            "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
             reservation_key, state, created_ms, settled_ms, contract) VALUES ('{}', '{node}', \
             '{node}', '{}', 1, 'RESERVATION', 'raw', 'OPEN', 0, NULL, {contract})",
            "e".repeat(64),
            run.as_str()
        )
    };
    assert!(db.execute_batch("BEGIN").is_ok());
    assert!(db.execute_batch(&child(18)).is_err(), "the old contract");
    assert!(db.execute_batch(&child(19)).is_ok(), "this build's");
    assert!(db.execute_batch("ROLLBACK").is_ok());
    budget_evidence(
        "spend-at-its-intents-bound",
        "structural",
        "below-above-twice-foreign-refused",
    );
}

/// A store whose ledger sums agree but misses or misstates a charge --
/// written past the triggers, as only someone with the store's file could,
/// each trigger put back byte-identical -- stops the next start, each
/// forgery at the one check it breaks.
#[test]
fn m6_5_1_a_missing_or_misstated_charge_fails_the_start() {
    let cases: [(&str, &[&str], &str, &str); 5] = [
        (
            "capture-charge-deleted",
            &[
                "budget_spend_no_delete",
                "budget_line_counts_are_its_records",
            ],
            "DELETE FROM budget_spend WHERE dimension = 'process_output_bytes'; \
             UPDATE budget_line SET spent = 0 WHERE dimension = 'process_output_bytes'",
            "a workload of a run with a budget was not charged in full",
        ),
        (
            "capture-charge-understated",
            &[
                "budget_spend_no_update",
                "budget_line_counts_are_its_records",
            ],
            "UPDATE budget_spend SET amount = amount - 1 \
             WHERE dimension = 'process_output_bytes'; \
             UPDATE budget_line SET spent = spent - 1 WHERE dimension = 'process_output_bytes' \
             AND spent > 0",
            "a spend names no record of its run, or not at that record's bound",
        ),
        (
            "allowance-deleted",
            &[
                "budget_spend_no_delete",
                "budget_line_counts_are_its_records",
            ],
            "DELETE FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'; \
             UPDATE budget_line SET spent = 0 WHERE dimension IN ('proxy_bytes_out', \
             'proxy_bytes_in')",
            "a PROXY_ONLY environment of a run with a budget holds no allowance, or was not \
             charged it",
        ),
        (
            "charge-on-another-runs-intent",
            &["budget_spend_no_update"],
            "UPDATE budget_spend SET invocation_id = (SELECT invocation_id FROM workload \
             WHERE idempotency_key = 'raw-9') WHERE dimension = 'workload_launches' \
             AND invocation_id = (SELECT invocation_id FROM workload \
             WHERE idempotency_key = 'mine')",
            "a spend names no record of its run, or not at that record's bound",
        ),
        (
            "contract-rewritten",
            &["budget_node_contract_fixed"],
            "UPDATE budget_node SET contract = 18 WHERE run_id = '{idle}'",
            "a budget allocated before schema 19 holds a dimension schema 19 added",
        ),
    ];
    for (forgery, triggers, sql, refusal) in cases {
        let mut fx = proxy_budget_fixture(None, None);
        let run = fx.run("r1", &[GRANT]);
        fx.ready(&run);
        assert!(matches!(
            fx.ran(&run, "mine", &call(TRUE, &[])),
            DwkpBody::ToolResultV5(_)
        ));
        let other = fx.run("r2", &[GRANT]);
        fx.ready(&other);
        assert!(matches!(
            fx.ran(&other, "theirs", &call(TRUE, &[])),
            DwkpBody::ToolResultV5(_)
        ));
        // A run with neither workload nor environment: what is held against
        // it is its allocation alone.
        let idle = fx.run("r3", &[GRANT]);
        if forgery == "charge-on-another-runs-intent" {
            // Another run's intent with no spend of its own to collide with.
            super::budget::raw_intent(&fx, &other, 9, 600, 131_072);
            fx.db()
                .execute_batch(
                    "UPDATE workload SET state = 'FAILED', failure = 'RAW', \
                     ended_ms = intent_ms WHERE idempotency_key = 'raw-9'",
                )
                .unwrap();
        }
        drop(fx.authority.take());
        let db = fx.db();
        let mut restore = String::new();
        for trigger in triggers {
            let definition: String = db
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                    [trigger],
                    |row| row.get(0),
                )
                .unwrap();
            db.execute_batch(&["DROP TRIGGER ", trigger].concat())
                .unwrap();
            restore.push_str(&definition);
            restore.push_str(";\n");
        }
        db.execute_batch(&sql.replace("{idle}", idle.as_str()))
            .unwrap();
        db.execute_batch(&restore).unwrap();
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
        "uncharged-effect-fails-start",
        "structural",
        "deleted-understated-foreign-allowance-contract",
    );
}

// --- schema 19's migration ---------------------------------------------------

#[test]
fn m6_5_1_a_schema_18_store_migrates_without_new_authority() {
    // An M6.5 store's ledger: a PROXY_ONLY run with a workload, a child with
    // a spend of its own, a settled grandchild -- made by this build, then
    // taken back to schema 18 exactly as an M6.5 build holds it.
    let mut fx = proxy_budget_fixture(None, None);
    let run = fx.run("r1", &[GRANT]);
    let environment = fx.ready(&run);
    assert!(matches!(
        fx.ran(&run, "k1", &call(TRUE, &[])),
        DwkpBody::ToolResultV5(_)
    ));
    let node = root(&fx, &run);
    let child = reserve(
        &mut fx,
        &node,
        "c",
        &v(&[
            (Dimension::WorkloadLaunches, 2),
            (Dimension::WorkloadSeconds, 90),
        ]),
    )
    .unwrap();
    super::budget::spend_on(
        &mut fx,
        &run,
        &child,
        1,
        &v(&[
            (Dimension::WorkloadLaunches, 1),
            (Dimension::WorkloadSeconds, 40),
        ]),
    )
    .unwrap();
    let grandchild = reserve(
        &mut fx,
        &child,
        "g",
        &v(&[(Dimension::WorkloadSeconds, 20)]),
    )
    .unwrap();
    settle(&mut fx, &grandchild).unwrap();
    drop(fx.authority.take());
    super::budget::to_schema_18(&fx.db());
    let before = super::budget::ledger_18(&fx.db());
    assert_eq!(fx.count("PRAGMA user_version"), 18);
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_spend"),
        4,
        "the workload's launch and seconds, the child's two"
    );
    // A start migrates it: its own checks pass, nothing is re-minted.
    fx.start(None);
    fx.authority()
        .attach_sandbox(proxy_config(None, None))
        .unwrap();
    fx.clock.advance(1);
    fx.lease();
    assert_eq!(fx.count("PRAGMA user_version"), 19);
    assert_eq!(
        super::budget::ledger_18(&fx.db()),
        before,
        "every row of schema 18 as it was"
    );
    assert_eq!(
        fx.count("SELECT count(*) FROM budget_node WHERE contract = 18"),
        3,
        "each node keeps the contract it was allocated under"
    );
    for d in Dimension::ADDED_IN_19 {
        for id in [&node, &child, &grandchild] {
            assert_eq!(line(&fx, id, d), [0, 0, 0, 0], "{d:?}: nothing allocated");
        }
    }
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM environment WHERE environment_id = '{}' \
             AND egress_upload_bytes IS NULL AND egress_download_bytes IS NULL",
            environment.as_str()
        )),
        1,
        "no allowance invented for an environment schema 18 never charged"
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
            .transact(|work| budget::fits(work, run.as_str(), &budget::workload_charge(1, 1)))
            .unwrap(),
        "the legacy run spends nothing again"
    );
    // A run admitted now: eight lines, schema 19's contract, its allowances.
    let fresh = fx.run("r2", &[GRANT]);
    let fresh_root = root(&fx, &fresh);
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM budget_line WHERE node_id = '{fresh_root}'"
        )),
        8
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT contract FROM budget_node WHERE node_id = '{fresh_root}'"
        )),
        19
    );
    assert_eq!(
        line(&fx, &fresh_root, Dimension::ProxyBytesOut),
        [8 * GIB, 0, 0, 0]
    );
    budget_evidence(
        "schema-19-migration-preserves-history",
        "structural",
        "rows-kept-new-lines-zero-contract-18",
    );
}

// --- the hierarchy: test builds only --------------------------------------

#[test]
fn m6_5_1_a_childs_reservation_holds_capture_and_proxy_capacity() {
    // Capture: a child holding the root's whole capacity refuses the launch;
    // settled, it gives all of it back and the launch runs.
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let node = root(&fx, &run);
    let all = line(&fx, &node, Dimension::ProcessOutputBytes)[0];
    let child = reserve(
        &mut fx,
        &node,
        "all",
        &v(&[(Dimension::ProcessOutputBytes, all)]),
    )
    .unwrap();
    assert_eq!(
        refused(&fx.answered(&run, "k1", &streamed(TRUE, 1))),
        R::BudgetExhausted
    );
    assert!(fx.fake.asked_for("workload.start").is_empty());
    assert_eq!(
        settle(&mut fx, &child),
        Ok(v(&[(Dimension::ProcessOutputBytes, all)]))
    );
    assert!(matches!(
        fx.ran(&run, "k1", &streamed(TRUE, 1)),
        DwkpBody::ToolResultV5(_)
    ));
    budget_evidence(
        "output-hierarchy-ceiling",
        "isolated-positive",
        "child-holds-route-refuses",
    );
    // Proxy: a child holding the root's upload refuses the preparation; the
    // download alone is not enough; settled, the environment is prepared.
    let mut fx = proxy_budget_fixture(None, None);
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    let child = reserve(
        &mut fx,
        &node,
        "up",
        &v(&[(Dimension::ProxyBytesOut, 8 * GIB)]),
    )
    .unwrap();
    assert!(matches!(
        prepared(&mut fx, &run),
        EnvironmentReply::Refused("BUDGET_EXHAUSTED")
    ));
    assert_eq!(fx.count("SELECT count(*) FROM environment"), 0);
    assert_eq!(
        line(&fx, &node, Dimension::ProxyBytesIn),
        [8 * GIB, 0, 0, 0]
    );
    settle(&mut fx, &child).unwrap();
    let environment = fx.ready(&run);
    let gib = i64::try_from(GIB).unwrap();
    assert_eq!(allowance_charged(&fx, &environment), (gib, gib));
    budget_evidence(
        "proxy-hierarchy-ceiling",
        "isolated-positive",
        "child-holds-preparation-refused",
    );
    // Mixed: a vector of old and new dimensions, one short, moves nothing;
    // a nested settlement after capture and proxy spends -- one of them on a
    // workload that failed -- returns exactly what was never spent.
    let node = root(&fx, &run);
    let lines = Dimension::ALL.map(|d| line(&fx, &node, d));
    assert_eq!(
        reserve(
            &mut fx,
            &node,
            "short",
            &v(&[
                (Dimension::WorkloadLaunches, 1),
                (Dimension::ProxyBytesIn, 7 * GIB + 1),
            ])
        ),
        Err(BudgetRefused::Insufficient)
    );
    assert_eq!(Dimension::ALL.map(|d| line(&fx, &node, d)), lines);
    let parent = reserve(
        &mut fx,
        &node,
        "p",
        &v(&[
            (Dimension::WorkloadLaunches, 2),
            (Dimension::WorkloadSeconds, 60),
            (Dimension::ProcessOutputBytes, 1_000),
            (Dimension::ProxyBytesOut, 500),
            (Dimension::ProxyBytesIn, 500),
        ]),
    )
    .unwrap();
    let kid = reserve(
        &mut fx,
        &parent,
        "k",
        &v(&[
            (Dimension::WorkloadLaunches, 1),
            (Dimension::WorkloadSeconds, 30),
            (Dimension::ProcessOutputBytes, 400),
            (Dimension::ProxyBytesOut, 300),
        ]),
    )
    .unwrap();
    super::budget::spend_on(
        &mut fx,
        &run,
        &kid,
        11,
        &v(&[
            (Dimension::WorkloadLaunches, 1),
            (Dimension::WorkloadSeconds, 10),
            (Dimension::ProcessOutputBytes, 200),
        ]),
    )
    .unwrap();
    let raw = super::budget::raw_proxy_environment(&fx, &run, 12, (300, 1));
    fx.authority()
        .transact(|work| {
            budget::charge_budget_node(
                work,
                &kid,
                Effect::ProxyEnvironment { environment: &raw },
                &v(&[(Dimension::ProxyBytesOut, 300)]),
            )
        })
        .unwrap();
    super::budget::raw_ready(&fx, &raw, 12);
    assert_eq!(
        settle(&mut fx, &kid),
        Ok(v(&[
            (Dimension::WorkloadSeconds, 20),
            (Dimension::ProcessOutputBytes, 200),
        ]))
    );
    super::budget::spend_on(
        &mut fx,
        &run,
        &parent,
        13,
        &v(&[(Dimension::ProcessOutputBytes, 100)]),
    )
    .unwrap();
    assert_eq!(
        settle(&mut fx, &parent),
        Ok(v(&[
            (Dimension::WorkloadLaunches, 1),
            (Dimension::WorkloadSeconds, 50),
            (Dimension::ProcessOutputBytes, 700),
            (Dimension::ProxyBytesOut, 200),
            (Dimension::ProxyBytesIn, 500),
        ]))
    );
    assert_eq!(line(&fx, &node, Dimension::ProcessOutputBytes)[3], 300);
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesOut)[3], 300);
    assert_eq!(line(&fx, &node, Dimension::ProxyBytesOut)[2], 0);
    budget_evidence(
        "mixed-dimension-reservation",
        "isolated-positive",
        "one-short-moves-nothing-settles-exactly",
    );
}

// --- concurrency: separate handles -----------------------------------------

#[test]
fn m6_5_1_the_last_unit_of_each_new_dimension_goes_to_one_contender() {
    let mut fx = proxy_budget_fixture(None, None);
    let run = fx.run("r1", &[GRANT]);
    let node = root(&fx, &run);
    for d in Dimension::ADDED_IN_19 {
        let pool = reserve(&mut fx, &node, d.as_str(), &v(&[(d, 1)])).unwrap();
        let barrier = Arc::new(Barrier::new(32));
        let handles: Vec<_> = (0..32)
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
                                &v(&[(d, 1)]),
                            )
                        })
                        .unwrap()
                })
            })
            .collect();
        let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 1, "{d:?}");
        assert!(
            outcomes
                .iter()
                .filter(|o| o.is_err())
                .all(|o| *o == Err(BudgetRefused::Insufficient)),
            "{d:?}"
        );
        assert_eq!(line(&fx, &pool, d), [1, 0, 1, 0], "{d:?}");
    }
    budget_evidence(
        "concurrent-last-new-dimension-unit",
        "multi-handle-concurrency",
        "1-of-32-each-new-dimension",
    );
}

#[test]
fn m6_5_1_racing_preparations_charge_one_allowance_and_an_ending_run_none() {
    // Two handles prepare the same run's environment at once: one intent,
    // one allowance; the other is refused before anything is charged.
    for round in 0..8 {
        let mut fx = proxy_budget_fixture(Some(GIB), Some(GIB));
        let run = fx.run("r1", &[GRANT]);
        let node = root(&fx, &run);
        let config = proxy_config(Some(GIB), Some(GIB));
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let mut handle = fx.authority().handle().unwrap();
                let (barrier, run, config) = (Arc::clone(&barrier), run.clone(), config.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    handle
                        .transact(|work| environment::begin_prepare(work, &run, &config))
                        .unwrap()
                })
            })
            .collect();
        let outcomes: Vec<Begun> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let intents = outcomes
            .iter()
            .filter(|b| matches!(b, Begun::Intent(_)))
            .count();
        assert_eq!(intents, 1, "round {round}: {outcomes:?}");
        assert!(
            outcomes
                .iter()
                .any(|b| matches!(b, Begun::Refused("ENVIRONMENT_EXISTS" | "BUDGET_EXHAUSTED"))),
            "round {round}: {outcomes:?}"
        );
        assert_eq!(line(&fx, &node, Dimension::ProxyBytesOut), [GIB, GIB, 0, 0]);
        assert_eq!(
            fx.count("SELECT count(*) FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT'"),
            2
        );
    }
    budget_evidence(
        "concurrent-preparations-charge-once",
        "multi-handle-concurrency",
        "8-rounds-one-intent-one-allowance",
    );
    // A preparation racing its run's release: the intent and its charge
    // commit before the end, or the run is ended first and nothing is
    // charged -- never a charge on an ended run.
    let mut charged_first = 0;
    for round in 0..8 {
        let mut fx = proxy_budget_fixture(None, None);
        let run = fx.run("r1", &[GRANT]);
        let node = root(&fx, &run);
        let config = proxy_config(None, None);
        let barrier = Arc::new(Barrier::new(2));
        let mut preparer = fx.authority().handle().unwrap();
        let mut releaser = fx.authority().handle().unwrap();
        let caller = fx.caller.unwrap();
        let (session, epoch) = (fx.session.clone(), fx.epoch);
        let (b1, r1) = (Arc::clone(&barrier), run.clone());
        let prepare = std::thread::spawn(move || {
            b1.wait();
            preparer
                .transact(|work| environment::begin_prepare(work, &r1, &config))
                .unwrap()
        });
        let (b2, r2) = (Arc::clone(&barrier), run.clone());
        let release = std::thread::spawn(move || {
            b2.wait();
            releaser.release_run(&caller, &session, &r2, epoch).unwrap()
        });
        let begun = prepare.join().unwrap();
        let _ = release.join().unwrap();
        assert_ne!(
            fx.one(&format!(
                "SELECT state FROM run WHERE run_id = '{}'",
                run.as_str()
            )),
            "ACTIVE",
            "round {round}"
        );
        let spent = line(&fx, &node, Dimension::ProxyBytesOut)[1];
        match begun {
            Begun::Intent(_) => {
                charged_first += 1;
                assert_eq!(spent, GIB, "round {round}: charged before the end");
            }
            Begun::Refused(why) => {
                assert_eq!(why, "RUN_NOT_ACTIVE", "round {round}");
                assert_eq!(spent, 0, "round {round}: nothing charged to an ended run");
            }
        }
        assert!(
            fx.authority()
                .transact(|work| budget::fits(
                    work,
                    run.as_str(),
                    &budget::proxy_allowance_charge(1, 1).unwrap()
                ))
                .is_ok()
        );
    }
    println!("racing preparations charged first in {charged_first} of 8 rounds");
    budget_evidence(
        "preparation-racing-release",
        "multi-handle-concurrency",
        "8-rounds-charged-before-end-or-not-at-all",
    );
}
