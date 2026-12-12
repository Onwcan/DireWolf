//! M4d's production floor, end to end (ADR-0045 §2, evidence A): the released
//! `dwkd-authority` and `dwkd-broker`, this process as the runtime speaking
//! DWKP version 3 — and **no process is ever started**.
//!
//! A host `process.exec` needs the operator's opt-in *and* a per-invocation
//! approval at the assurance it needs (SANDBOX.md §4). Every host action is
//! A2 (ADR-0078 §1), and A2 needs a presence factor no build has (M6.6,
//! ADR-0086). So a production `process.exec` — planned, both gates run, the
//! executable resolved and hashed, the decision audited — is always denied:
//! with the opt-in absent `HOST_EXECUTION_DISABLED`, with it present
//! `APPROVAL_REQUIRED`, the floor at `ASSURANCE_UNAVAILABLE` — even with an
//! approver endpoint attached and a policy that asks for an approval. That is
//! the security property, and these tests are its evidence, not a gap in
//! them.
//!
//! "The broker was not contacted" is measured from the broker's own event
//! lines: it writes one `connection` event for every connection the kernel
//! attributes to the authority, before it reads a byte.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use dwk_proto as _;
#[cfg(target_os = "linux")]
use nix as _;
use proptest as _;
use rusqlite as _;
#[cfg(target_os = "linux")]
use rustix as _;
use sha2 as _;
use toml as _;
use unicode_normalization as _;
// M4e's secret crates (ADR-0046), reached only through the library.
use age as _;
use getrandom as _;
use hmac as _;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use keyring as _;
#[cfg(target_os = "linux")]
use linux_keyutils as _;
use zeroize as _;

#[cfg(target_os = "linux")]
mod broker_support;
mod state_support;
#[cfg(target_os = "linux")]
mod transport_support;

#[cfg(target_os = "linux")]
mod linux {
    use dwk_proto::dwkp::DwkpBody;
    use dwk_proto::wire::scalar::{ProcessDecisionReason, ToolRefusalReasonV3};

    use super::broker_support::{Broker, Runtime, Setup};
    use super::state_support::raw;
    use super::transport_support::{Server, own_uid};

    /// A policy that allows every host process verb outright: the most
    /// permissive an operator could write. The floor must hold anyway.
    const ALLOW_HOST: &str = r#"schema_version = 1

[meta]
name = "m4d"

[[rule]]
id = "allow-host-process"
effect = "ALLOW"
when.verb = ["process.exec", "process.inspect", "process.signal"]
when.environment = "host"

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"
"#;

    const CAPS: &[&str] = &["process.exec:*", "process.inspect:*", "process.signal:*"];

    fn evidence(case: &str, outcome: &str, broker_contacts: usize) {
        println!(
            "PROC-EVIDENCE {{\"suite\":\"production-floor\",\"case\":\"{case}\",\"outcome\":\"{outcome}\",\
             \"broker_contacts\":{broker_contacts},\"count\":1}}"
        );
    }

    fn exec(path: &str, args: &[&str]) -> String {
        let args: Vec<String> = args.iter().map(|a| format!("\"{a}\"")).collect();
        format!(
            r#"{{"process_exec":{{"executable":"{path}","args":[{}]}}}}"#,
            args.join(",")
        )
    }

    /// The decision reason of a v3 denial or preview.
    fn reason(body: &DwkpBody) -> ProcessDecisionReason {
        let plan = match body {
            DwkpBody::ToolDeniedV3(denial) => &denial.plan,
            DwkpBody::ToolPreviewedV3(preview) => &preview.plan,
            other => panic!("a denial or a preview: {other:?}"),
        };
        let action = plan.actions.iter().next().unwrap();
        action.process.as_ref().unwrap().decision.reason
    }

    fn start(setup: &Setup, extra: &[&str]) -> (Broker, Server) {
        let broker = Broker::start(
            &setup.broker_socket(),
            own_uid(),
            &["--allow-shared-authority-uid"],
        );
        let server = Server::start(&setup.authority_args(Some(own_uid()), extra));
        (broker, server)
    }

    #[test]
    fn a_released_authority_launches_nothing_before_approvals_exist() {
        // Opted out (the default): HOST_EXECUTION_DISABLED.
        let setup = Setup::process("proc-floor-off", ALLOW_HOST);
        let (broker, _server) = start(&setup, &[]);
        let mut rt = Runtime::admit_as(&setup.kernel_socket(), 1, "operator", CAPS);
        let denied = rt.invoke_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]), "x1");
        assert_eq!(
            reason(&denied.body),
            ProcessDecisionReason::HostExecutionDisabled
        );
        assert_eq!(broker.count("connection"), 0);
        evidence("released-opted-out", "HOST_EXECUTION_DISABLED", 0);

        // Opted in, capability granted, policy ALLOW: APPROVAL_REQUIRED.
        let setup = Setup::process("proc-floor-on", ALLOW_HOST);
        let (broker, _server) = start(&setup, &["--allow-host-execution"]);
        let mut rt = Runtime::admit_as(&setup.kernel_socket(), 1, "operator", CAPS);
        let denied = rt.invoke_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]), "x1");
        let DwkpBody::ToolDeniedV3(denial) = &denied.body else {
            panic!("denied: {denied:?}")
        };
        let action = denial.plan.actions.iter().next().unwrap();
        let process = action.process.as_ref().unwrap();
        assert_eq!(
            process.decision.reason,
            ProcessDecisionReason::ApprovalRequired
        );
        // The plan is complete: the executable resolved and hashed, argv
        // counted and classified, both gates satisfied — and still denied.
        assert!(
            process
                .executable
                .path
                .as_str()
                .starts_with("/usr/bin/python3")
        );
        assert_eq!(process.executable.sha256.as_str().len(), 64);
        assert_eq!(process.arg_count.map(|c| c.get()), Some(2));
        assert_eq!(
            process.decision.capability_result,
            dwk_proto::wire::scalar::GateResult::Satisfied
        );
        assert_eq!(
            process.decision.policy_result,
            dwk_proto::wire::scalar::GateResult::Satisfied
        );
        // A preview: the same, and nothing more.
        let previewed = rt.preview_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]));
        assert_eq!(
            reason(&previewed.body),
            ProcessDecisionReason::ApprovalRequired
        );
        // No process id exists, so a status or a kill names none.
        let invented = "prc_01M24BB8G4E87TVJX9GX248ADD";
        for (payload, key) in [
            (
                format!(r#"{{"process_status":{{"process_id":"{invented}"}}}}"#),
                "s1",
            ),
            (
                format!(r#"{{"process_kill":{{"process_id":"{invented}"}}}}"#),
                "k1",
            ),
        ] {
            let refused = rt.invoke_v3(&payload, key);
            let DwkpBody::ToolRefusedV3(refusal) = &refused.body else {
                panic!("refused: {refused:?}")
            };
            assert_eq!(refusal.reason, ToolRefusalReasonV3::UnknownProcess);
        }
        assert_eq!(
            broker.count("connection"),
            0,
            "the broker was never contacted"
        );
        let conn = raw(&setup.state());
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
        assert_eq!(count("SELECT count(*) FROM process_invocation"), 0);
        assert_eq!(count("SELECT count(*) FROM tool_process"), 0);
        // The decision is audited, argv included.
        let denied_records = setup.events("tool.denied");
        assert!(!denied_records.is_empty());
        evidence("released-opted-in", "APPROVAL_REQUIRED", 0);
        evidence("released-preview", "APPROVAL_REQUIRED-no-rows", 0);
        evidence("released-status-kill-no-process", "UNKNOWN_PROCESS", 0);
    }

    /// A policy that asks for an approval of every host launch: what an
    /// operator who wanted host execution under approval would write.
    const APPROVE_HOST: &str = r#"schema_version = 1

[meta]
name = "m4d"

[[rule]]
id = "approve-host-exec"
effect = "REQUIRE_APPROVAL"
reason = "UNKNOWN_EXECUTABLE"
when.verb = "process.exec"
when.environment = "host"
approval.scope = "executable_and_argv"
approval.ttl = "10m"
approval.max_uses = 1

[[rule]]
id = "allow-host-handles"
effect = "ALLOW"
when.verb = ["process.inspect", "process.signal"]
when.environment = "host"

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"
"#;

    /// `(host_floor, assurance_required)` of the `tool.denied` records.
    fn floors(setup: &Setup) -> Vec<(String, String)> {
        setup
            .events("tool.denied")
            .iter()
            .map(|r| {
                (
                    r.text("host_floor").unwrap_or_default().to_owned(),
                    r.text("assurance_required").unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn m6_6_a_released_host_launch_needs_a2_which_no_build_verifies() {
        // Opted in, capability granted, policy ALLOW: the floor asks the
        // shared classifier (A2) and the availability decision (no).
        let setup = Setup::process("proc-m66-allow", ALLOW_HOST);
        let (broker, _server) = start(&setup, &["--allow-host-execution"]);
        let mut rt = Runtime::admit_as(&setup.kernel_socket(), 1, "operator", CAPS);
        let denied = rt.invoke_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]), "x1");
        assert_eq!(
            reason(&denied.body),
            ProcessDecisionReason::ApprovalRequired
        );
        assert_eq!(
            floors(&setup),
            [("ASSURANCE_UNAVAILABLE".to_owned(), "A2".to_owned())]
        );
        assert_eq!(broker.count("connection"), 0);
        // The run holds a budget -- every admitted run does (ADR-0085) --
        // and it authorised nothing and was charged nothing.
        {
            let conn = raw(&setup.state());
            let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
            assert!(count("SELECT count(*) FROM budget_node") >= 1);
            assert_eq!(count("SELECT count(*) FROM budget_spend"), 0);
            assert_eq!(count("SELECT count(*) FROM process_invocation"), 0);
        }
        // A runtime cannot claim an assurance: the strict decoder the
        // authority reads with refuses a member the schema does not name
        // (component level, on the same decoder).
        let claimed = rt.v3_json(
            "direwolf.tool.invoke",
            r#"{"process_exec":{"executable":"/usr/bin/python3","args":[],"assurance":"A2"}}"#,
            Some("x9"),
        );
        assert!(dwk_proto::dwkp::decode_body(claimed.as_bytes()).is_err());
        evidence(
            "released-host-a2-unavailable",
            "APPROVAL_REQUIRED:ASSURANCE_UNAVAILABLE:A2",
            0,
        );
        evidence(
            "released-budget-authorises-nothing",
            "root-held:zero-spend",
            0,
        );
        evidence(
            "runtime-assurance-claim-refused",
            "strict-decoder-refuses",
            0,
        );

        // Both daemons restarted on the same store: the earlier run ended with
        // its incarnation (its admission is not replayed), and the same request
        // under the same key, in a new run, is decided afresh -- nothing of the
        // denial was kept to replay, nothing became authority across the
        // incarnation.
        drop((broker, _server));
        let (broker, _server) = start(&setup, &["--allow-host-execution"]);
        let mut rt = Runtime::admit_as(&setup.kernel_socket(), 2, "operator", CAPS);
        let denied = rt.invoke_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]), "x1");
        assert_eq!(
            reason(&denied.body),
            ProcessDecisionReason::ApprovalRequired
        );
        assert_eq!(
            floors(&setup),
            [
                ("ASSURANCE_UNAVAILABLE".to_owned(), "A2".to_owned()),
                ("ASSURANCE_UNAVAILABLE".to_owned(), "A2".to_owned())
            ]
        );
        {
            let conn = raw(&setup.state());
            let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
            for table in ["process_invocation", "tool_process", "process_idempotency"] {
                assert_eq!(
                    count(&format!("SELECT count(*) FROM {table}")),
                    0,
                    "{table}"
                );
            }
        }
        assert_eq!(broker.count("connection"), 0);
        evidence(
            "released-restart-replay-denied",
            "APPROVAL_REQUIRED:no-rows",
            0,
        );

        // A policy that asks for an approval, and an approver endpoint that
        // could verify A1: still nothing is asked, decided or spent -- an A1
        // approval never authorises a host launch.
        let setup = Setup::process("proc-m66-approve", APPROVE_HOST);
        let approver = setup
            .state()
            .with_file_name("approve")
            .join("approver.sock");
        let approver = approver.to_str().unwrap().to_owned();
        let approver_uid = own_uid().wrapping_add(1).to_string();
        let (broker, server) = start(
            &setup,
            &[
                "--allow-host-execution",
                "--approver-socket",
                &approver,
                "--approver-uid",
                &approver_uid,
            ],
        );
        assert!(
            server.stderr().contains("approver endpoint at"),
            "the approver endpoint is attached"
        );
        let mut rt = Runtime::admit_as(&setup.kernel_socket(), 1, "operator", CAPS);
        let denied = rt.invoke_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]), "x1");
        let DwkpBody::ToolDeniedV3(denial) = &denied.body else {
            panic!("denied: {denied:?}")
        };
        let action = denial.plan.actions.iter().next().unwrap();
        let process = action.process.as_ref().unwrap();
        assert_eq!(
            process.decision.reason,
            ProcessDecisionReason::ApprovalRequired
        );
        assert_eq!(process.decision.rule_id.as_str(), "approve-host-exec");
        let previewed = rt.preview_v3(&exec("/usr/bin/python3", &["-c", "print(1)"]));
        assert_eq!(
            reason(&previewed.body),
            ProcessDecisionReason::ApprovalRequired
        );
        assert_eq!(
            floors(&setup),
            [("ASSURANCE_UNAVAILABLE".to_owned(), "A2".to_owned())]
        );
        let conn = raw(&setup.state());
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
        for table in [
            "approval_request",
            "approval",
            "approval_use",
            "standing_grant_use",
            "budget_spend",
            "process_invocation",
            "tool_process",
        ] {
            assert_eq!(
                count(&format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        assert_eq!(broker.count("connection"), 0);
        evidence(
            "released-require-approval-asks-nothing",
            "APPROVAL_REQUIRED:no-request:approver-attached",
            0,
        );
    }

    #[test]
    fn the_shipped_profiles_never_launch_on_the_host_either() {
        // Each for its own reason: balanced has no opt-in; power's pinned
        // host rule requires approval, and its postcondition denies an
        // approval nobody is present to give; safe denies all execution.
        for (profile, extra, expected, rule) in [
            (
                "balanced",
                &[][..],
                ProcessDecisionReason::HostExecutionDisabled,
                "deny-host-exec-unless-opted-in",
            ),
            (
                "power",
                &["--allow-host-execution"][..],
                ProcessDecisionReason::DeniedByRule,
                "deny-approval-needed-when-unattended",
            ),
            (
                "safe",
                &["--allow-host-execution"][..],
                ProcessDecisionReason::DeniedByRule,
                "deny-all-execution",
            ),
        ] {
            let text = dwkd_authority::state::PolicySet::shipped(profile)
                .unwrap()
                .sources
                .remove(0)
                .text;
            let setup = Setup::process(&format!("proc-shipped-{profile}"), &text)
                .with_profile_name(profile);
            let (broker, _server) = start(&setup, extra);
            let mut rt = Runtime::admit_as(&setup.kernel_socket(), 1, "operator", CAPS);
            let denied = rt.invoke_v3(&exec("/usr/bin/python3", &["-V"]), "x1");
            assert_eq!(reason(&denied.body), expected, "{profile}");
            let DwkpBody::ToolDeniedV3(denial) = &denied.body else {
                unreachable!("a denial")
            };
            let action = denial.plan.actions.iter().next().unwrap();
            assert_eq!(
                action.process.as_ref().unwrap().decision.rule_id.as_str(),
                rule,
                "{profile}"
            );
            assert_eq!(broker.count("connection"), 0, "{profile}");
            evidence(
                &format!("shipped-{profile}"),
                &format!("{}:{rule}", expected.as_str()),
                0,
            );
        }
    }
}
