//! M6.4 (ADR-0084, Proposed): the standing-grant registry's component
//! foundations on every platform -- the predicate's canonical form, its
//! decoding and its membership for each kind, the limits, the life, the day
//! and the conditions. Identities are synthetic: a device and an inode
//! nothing opened, an executable nothing hashed. The real store, routes and
//! clock are `grant_route_tests.rs`' (Linux).
//!
//! Each `GRANT-EVIDENCE` line follows the assertions before it
//! (`make standing-grant-evidence`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::integer_division,
    clippy::as_conversions
)]

use dwk_proto::brokerp::sandbox::{AssuranceLevel, NetworkTopology};
use dwk_proto::json::{self, ParseOptions, Value};
use dwk_proto::wire::guard::Address;

use super::{
    GRANT_DAY_MS, GrantConditions, GrantLimits, GrantPredicate, GrantScope, GrantState, LifeError,
    MAX_ARGV_TOKENS, MAX_ARGV_VECTORS, MAX_GRANT_USES_PER_DAY, MAX_GRANT_USES_TOTAL,
    MAX_PREDICATE_MEMBERS, MAX_STANDING_GRANT_TTL_MS, PREDICATE_SCHEMA, PredicateError, Proposed,
    day, not_after,
};
use crate::capability::{Method, MethodSet, Verb};
use crate::policy::{ApprovalScopeKind, Origin, TaintLevel};
use crate::resource::fs::FileIdentity;
use crate::resource::{ExecutableIdentity, synthetic};
use crate::sandbox::{
    DeclaredAssurance, EffectiveAssurance, Judgement, MeasuredAssurance, SandboxConfig,
    WorkspaceSetting,
};
use crate::secret::metadata::SecretHandle;
use crate::state::binding::BoundEnvironment;

fn grant_evidence(case: &str, outcome: &str) {
    println!(
        "GRANT-EVIDENCE {{\"suite\":\"authority-standing-grant\",\"case\":\"{case}\",\"level\":\"component\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

fn sandbox(image_fill: &str, level: AssuranceLevel) -> BoundEnvironment {
    let config = SandboxConfig::new(
        "/usr/bin/podman",
        "/run/podman/podman.sock",
        &format!("sha256:{}", image_fill.repeat(32)),
        &"bb".repeat(32),
        NetworkTopology::NoNetwork,
        WorkspaceSetting::UnverifiedEvidence,
    )
    .unwrap();
    let judgement = Judgement {
        declared: DeclaredAssurance(AssuranceLevel::ContainerIsolation),
        measured: MeasuredAssurance(level),
        effective: EffectiveAssurance(level),
        failed: Vec::new(),
        unobservable: Vec::new(),
    };
    BoundEnvironment::sandbox(&config, &judgement).unwrap()
}

fn env() -> BoundEnvironment {
    sandbox("aa", AssuranceLevel::ContainerIsolation)
}

fn ruff(fill: u8) -> ExecutableIdentity {
    synthetic::executable(&["usr", "bin", "ruff"], fill).unwrap()
}

fn args(text: &[&str]) -> Vec<String> {
    text.iter().map(|a| (*a).to_owned()).collect()
}

fn exec_predicate(vectors: &[&[&str]]) -> GrantPredicate {
    GrantPredicate::new(
        GrantScope::executable_and_argv(&ruff(7), vectors).unwrap(),
        &env(),
    )
    .unwrap()
}

fn admits_exec(predicate: &GrantPredicate, executable: &ExecutableIdentity, argv: &[&str]) -> bool {
    let argv = args(argv);
    predicate.admits(
        &Proposed::Exec {
            executable,
            argv: &argv,
        },
        &env(),
    )
}

fn file(device: u64, inode: u64) -> FileIdentity {
    synthetic::file(device, inode)
}

fn verb(text: &str) -> Verb {
    crate::policy::testing::verb(text)
}

#[test]
fn an_executable_grant_admits_its_exact_vectors_and_nothing_near_them() {
    let predicate = exec_predicate(&[&["check", "."], &["format", "--check"]]);
    let exe = ruff(7);
    assert!(admits_exec(&predicate, &exe, &["check", "."]));
    assert!(admits_exec(&predicate, &exe, &["format", "--check"]));
    for (what, argv) in [
        ("an extra argument", &["check", ".", "--fix"][..]),
        ("a missing argument", &["check"][..]),
        ("a changed token", &["check", "src"][..]),
        ("reordered arguments", &[".", "check"][..]),
        ("an injected option", &["--config", "x", "check", "."][..]),
        ("one argument split in two", &["che", "ck", "."][..]),
        ("two arguments joined", &["check ."][..]),
        ("a quoted argument", &["\"check\"", "."][..]),
        ("an empty argument", &["check", "", "."][..]),
        ("no arguments", &[][..]),
        ("another vector's prefix", &["format"][..]),
    ] {
        assert!(!admits_exec(&predicate, &exe, argv), "{what}");
    }
    // The executable is its path and its digest: the same path rewritten,
    // and another binary of the same name elsewhere, are outside.
    assert!(
        !admits_exec(&predicate, &ruff(8), &["check", "."]),
        "a rewritten binary"
    );
    let elsewhere = synthetic::executable(&["opt", "tools", "ruff"], 7).unwrap();
    assert!(
        !admits_exec(&predicate, &elsewhere, &["check", "."]),
        "the same basename"
    );
    grant_evidence("exec-exact-vector-membership", "11-near-misses-outside");
}

#[test]
fn an_executable_grant_is_bounded_and_refuses_every_argument_it_cannot_spell() {
    let exe = ruff(7);
    for (what, vectors, why) in [
        ("no vector", vec![], PredicateError::EmptySet),
        (
            "a vector twice",
            vec![vec!["check"], vec!["check"]],
            PredicateError::DuplicateMember,
        ),
        ("an empty token", vec![vec![""]], PredicateError::Malformed),
        ("a space", vec![vec!["check ."]], PredicateError::Malformed),
        ("a quote", vec![vec!["\"x\""]], PredicateError::Malformed),
        (
            "a path",
            vec![vec!["src/main.py"]],
            PredicateError::Malformed,
        ),
        (
            "an assignment",
            vec![vec!["--line-length=100"]],
            PredicateError::Malformed,
        ),
        ("a glob", vec![vec!["*"]], PredicateError::Malformed),
        (
            "a shell metacharacter",
            vec![vec!["a;b"]],
            PredicateError::Malformed,
        ),
        (
            "a control character",
            vec![vec!["a\u{1b}[2J"]],
            PredicateError::Malformed,
        ),
    ] {
        let refs: Vec<&[&str]> = vectors.iter().map(Vec::as_slice).collect();
        assert_eq!(
            GrantScope::executable_and_argv(&exe, &refs).unwrap_err(),
            why,
            "{what}"
        );
    }
    // The bounds: exactly the most is a predicate; one past is not.
    let tokens: Vec<String> = (0..MAX_ARGV_TOKENS).map(|n| format!("t{n}")).collect();
    let long: Vec<&str> = tokens.iter().map(String::as_str).collect();
    assert!(GrantScope::executable_and_argv(&exe, &[&long]).is_ok());
    let tokens: Vec<String> = (0..=MAX_ARGV_TOKENS).map(|n| format!("t{n}")).collect();
    let too_long: Vec<&str> = tokens.iter().map(String::as_str).collect();
    assert_eq!(
        GrantScope::executable_and_argv(&exe, &[&too_long]).unwrap_err(),
        PredicateError::TooManyMembers
    );
    let names: Vec<String> = (0..=MAX_ARGV_VECTORS).map(|n| format!("v{n}")).collect();
    let vectors: Vec<[&str; 1]> = names.iter().map(|n| [n.as_str()]).collect();
    let refs: Vec<&[&str]> = vectors.iter().map(|v| &v[..]).collect();
    assert!(GrantScope::executable_and_argv(&exe, &refs[..MAX_ARGV_VECTORS]).is_ok());
    assert_eq!(
        GrantScope::executable_and_argv(&exe, &refs).unwrap_err(),
        PredicateError::TooManyMembers
    );
    grant_evidence("exec-shape-bounded", "refused-past-bounds");
}

#[test]
fn a_predicate_is_canonical_in_its_own_domain_and_reads_back_only_as_written() {
    let predicate = exec_predicate(&[&["format", "--check"], &["check", "."]]);
    let text = std::str::from_utf8(predicate.canonical_bytes()).unwrap();
    let value = json::parse(text.as_bytes(), ParseOptions::dwkp()).unwrap();
    assert_eq!(
        json::to_canonical_bytes(&value),
        predicate.canonical_bytes()
    );
    let Value::Object(top) = &value else {
        panic!("an object")
    };
    assert_eq!(
        top.get("schema"),
        Some(&Value::String(PREDICATE_SCHEMA.to_owned()))
    );
    assert_ne!(PREDICATE_SCHEMA, crate::state::binding::SCHEMA);
    // The vectors are a set: two orders, one predicate.
    assert_eq!(
        predicate.hash(),
        exec_predicate(&[&["check", "."], &["format", "--check"]]).hash()
    );
    // It reads back as itself, and only from its own bytes and digest.
    let hash = predicate.hash().to_hex();
    let back = GrantPredicate::decode(predicate.canonical_bytes(), &hash).unwrap();
    assert_eq!(back, predicate);
    assert!(admits_exec(&back, &ruff(7), &["check", "."]));
    assert!(GrantPredicate::decode(predicate.canonical_bytes(), &"0".repeat(64)).is_err());
    let mutate = |from: &str, to: &str| -> Vec<u8> { text.replacen(from, to, 1).into_bytes() };
    // Every change: never read back against the stored digest. A change that
    // is not itself a well-formed predicate: not read back against its own
    // digest either. (A narrowed vector is a well-formed other predicate --
    // with another digest.)
    for (what, bytes, well_formed) in [
        (
            "another schema",
            mutate(PREDICATE_SCHEMA, "direwolf.approval.binding.v1"),
            false,
        ),
        (
            "another kind",
            mutate("executable_and_argv", "path_subtree"),
            false,
        ),
        (
            "a changed vector",
            mutate("\"check\",\".\"", "\"check\""),
            true,
        ),
        (
            "an added member",
            mutate("{\"environment\"", "{\"any\":true,\"environment\""),
            false,
        ),
        (
            "non-canonical spacing",
            mutate("{\"environment\"", "{ \"environment\""),
            false,
        ),
    ] {
        assert!(
            GrantPredicate::decode(&bytes, &hash).is_err(),
            "{what} read back as the stored predicate"
        );
        let own = crate::state::digest::plain(&bytes).to_hex();
        assert_eq!(
            GrantPredicate::decode(&bytes, &own).is_ok(),
            well_formed,
            "{what}"
        );
    }
    grant_evidence("predicate-canonical-domain", "decode-refuses-every-change");
}

#[test]
fn a_grant_covers_its_environment_and_no_other() {
    let predicate = exec_predicate(&[&["check", "."]]);
    let exe = ruff(7);
    let argv = args(&["check", "."]);
    let asked = Proposed::Exec {
        executable: &exe,
        argv: &argv,
    };
    assert!(predicate.admits(&asked, &env()));
    for (what, other) in [
        (
            "another image",
            sandbox("cc", AssuranceLevel::ContainerIsolation),
        ),
        (
            "a third image",
            sandbox("dd", AssuranceLevel::ContainerIsolation),
        ),
        ("the host", BoundEnvironment::host()),
    ] {
        assert!(!predicate.admits(&asked, &other), "{what}");
    }
    grant_evidence("environment-bound", "changed-environment-outside");
}

#[test]
fn a_path_set_is_identities_under_one_verb() {
    let files = [file(1, 10), file(1, 11), file(2, 10)];
    let set = GrantScope::path_set(verb("fs.write"), &files).unwrap();
    let predicate = GrantPredicate::new(set, &BoundEnvironment::host()).unwrap();
    let asks = |v: &str, f: FileIdentity| {
        predicate.admits(
            &Proposed::File {
                verb: verb(v),
                file: f,
            },
            &BoundEnvironment::host(),
        )
    };
    assert!(asks("fs.write", file(1, 10)), "an exact member");
    // A hard link to a member is the same object: a member (ADR-0079's
    // aliasing by identity, stated).
    assert!(asks("fs.write", file(2, 10)), "a member by its identity");
    assert!(
        !asks("fs.write", file(1, 12)),
        "a non-member: another inode"
    );
    assert!(
        !asks("fs.write", file(3, 10)),
        "the same inode on another device"
    );
    assert!(!asks("fs.delete", file(1, 10)), "another verb");
    assert!(!asks("fs.read", file(1, 10)), "another verb");
    let host = BoundEnvironment::host();
    let set = |files: &[FileIdentity]| GrantScope::path_set(verb("fs.write"), files);
    assert_eq!(set(&[]).unwrap_err(), PredicateError::EmptySet);
    assert_eq!(
        set(&[file(1, 1), file(1, 1)]).unwrap_err(),
        PredicateError::DuplicateMember
    );
    let most: Vec<FileIdentity> = (0..MAX_PREDICATE_MEMBERS as u64)
        .map(|n| file(1, n))
        .collect();
    assert!(set(&most).is_ok());
    let more: Vec<FileIdentity> = (0..=MAX_PREDICATE_MEMBERS as u64)
        .map(|n| file(1, n))
        .collect();
    assert_eq!(set(&more).unwrap_err(), PredicateError::TooManyMembers);
    // A component foundation only: no path set can be created now.
    assert_eq!(
        set(&[file(1, 1)]).unwrap().creatable(),
        Err(PredicateError::UnsupportedScope)
    );
    let _ = host;
    grant_evidence("path-set-identity-membership", "component-not-creatable");
}

#[test]
fn a_host_grant_is_its_name_port_whole_answer_and_methods() {
    let v4 = |d: u8| Address::V4([93, 184, 216, d]);
    let methods = MethodSet::new(&[Method::Get]).unwrap();
    let scope =
        GrantScope::host_and_methods("api.example.com", 443, &[v4(34), v4(35)], methods).unwrap();
    let predicate = GrantPredicate::new(scope, &BoundEnvironment::host()).unwrap();
    let asks = |host: &str, port: u16, addresses: &[Address], method: &str| {
        predicate.admits(
            &Proposed::Http {
                host,
                port,
                addresses,
                method,
            },
            &BoundEnvironment::host(),
        )
    };
    assert!(
        asks("api.example.com", 443, &[v4(35), v4(34)], "GET"),
        "either order"
    );
    for (what, host, port, addresses, method) in [
        (
            "another host",
            "api.example.org",
            443,
            vec![v4(34), v4(35)],
            "GET",
        ),
        (
            "another port",
            "api.example.com",
            8443,
            vec![v4(34), v4(35)],
            "GET",
        ),
        (
            "another answer",
            "api.example.com",
            443,
            vec![v4(34), v4(36)],
            "GET",
        ),
        (
            "a partial answer",
            "api.example.com",
            443,
            vec![v4(34)],
            "GET",
        ),
        (
            "a wider answer",
            "api.example.com",
            443,
            vec![v4(34), v4(35), v4(36)],
            "GET",
        ),
        (
            "another method",
            "api.example.com",
            443,
            vec![v4(34), v4(35)],
            "POST",
        ),
        (
            "a suffix host",
            "evil-api.example.com",
            443,
            vec![v4(34), v4(35)],
            "GET",
        ),
    ] {
        assert!(!asks(host, port, &addresses, method), "{what}");
    }
    assert_eq!(
        GrantScope::host_and_methods("*.example.com", 443, &[v4(1)], methods).unwrap_err(),
        PredicateError::Malformed,
        "no wildcard"
    );
    assert_eq!(
        GrantScope::host_and_methods("api.example.com", 0, &[v4(1)], methods).unwrap_err(),
        PredicateError::Malformed
    );
    assert_eq!(
        GrantScope::host_and_methods("api.example.com", 443, &[], methods).unwrap_err(),
        PredicateError::EmptySet
    );
    grant_evidence("host-and-methods-membership", "component-not-creatable");
}

#[test]
fn a_credential_grant_is_its_handle_at_its_revision_against_one_origin() {
    let handle = SecretHandle::new("github-token").unwrap();
    let other = SecretHandle::new("other-token").unwrap();
    let scope = GrantScope::credential_use(&handle, 3, "api.github.com", 443).unwrap();
    assert_eq!(scope.creatable(), Err(PredicateError::UnsupportedScope));
    let predicate = GrantPredicate::new(scope, &BoundEnvironment::host()).unwrap();
    let asks = |h: &SecretHandle, revision: u64, host: &str, port: u16| {
        predicate.admits(
            &Proposed::Credential {
                handle: h,
                revision,
                host,
                port,
            },
            &BoundEnvironment::host(),
        )
    };
    assert!(asks(&handle, 3, "api.github.com", 443));
    assert!(!asks(&other, 3, "api.github.com", 443), "another handle");
    assert!(
        !asks(&handle, 4, "api.github.com", 443),
        "a replaced credential"
    );
    assert!(
        !asks(&handle, 3, "uploads.github.com", 443),
        "another origin"
    );
    assert!(!asks(&handle, 3, "api.github.com", 8443), "another port");
    // A credential's value is never in it: its text names the handle only.
    let text = std::str::from_utf8(predicate.canonical_bytes()).unwrap();
    assert!(text.contains("github-token") && !text.contains("secret"));
    assert_eq!(
        GrantScope::credential_use(&handle, 0, "api.github.com", 443).unwrap_err(),
        PredicateError::Malformed
    );
    grant_evidence("credential-use-membership", "component-not-creatable");
}

#[test]
fn only_an_executable_grant_can_be_created_and_never_an_exact_action_or_subtree() {
    assert_eq!(
        GrantScope::kind_allowed(ApprovalScopeKind::ExactAction),
        Err(PredicateError::ExactAction)
    );
    assert_eq!(
        GrantScope::kind_allowed(ApprovalScopeKind::PathSubtree),
        Err(PredicateError::UnsupportedScope),
        "no producer proves subtree containment"
    );
    for kind in [
        ApprovalScopeKind::PathSet,
        ApprovalScopeKind::ExecutableAndArgv,
        ApprovalScopeKind::HostAndMethods,
        ApprovalScopeKind::CredentialUse,
    ] {
        assert_eq!(GrantScope::kind_allowed(kind), Ok(()), "{kind}");
    }
    assert_eq!(
        GrantScope::executable_and_argv(&ruff(7), &[&["check"]])
            .unwrap()
            .creatable(),
        Ok(())
    );
    grant_evidence("creatable-kinds", "exec-only-exact-and-subtree-refused");
}

#[test]
fn use_limits_are_bounded_checked_and_never_zero() {
    for (total, day) in [
        (Some(0), None),
        (None, Some(0)),
        (Some(MAX_GRANT_USES_TOTAL + 1), None),
        (None, Some(MAX_GRANT_USES_PER_DAY + 1)),
        (Some(3), Some(4)),
    ] {
        assert!(GrantLimits::new(total, day).is_none(), "{total:?} {day:?}");
    }
    let limits = GrantLimits::new(Some(3), Some(2)).unwrap();
    assert!(limits.allows(0, 0), "the first use");
    assert!(limits.allows(1, 1), "the last of the day");
    assert!(!limits.allows(2, 2), "the first past the day");
    assert!(limits.allows(2, 0), "the last in all, on a new day");
    assert!(!limits.allows(3, 0), "past the total with the day free");
    // No limit given: no day bound, and the store's own life-long bound.
    let unlimited = GrantLimits::new(None, None).unwrap();
    assert!(unlimited.allows(MAX_GRANT_USES_TOTAL - 1, 5_000));
    assert!(
        !unlimited.allows(MAX_GRANT_USES_TOTAL, 0),
        "the store's bound"
    );
    assert!(
        !unlimited.allows(u32::MAX, 0),
        "a count at its end allows nothing"
    );
    assert!(
        !GrantLimits::new(None, Some(1)).unwrap().allows(0, u32::MAX),
        "a day count at its end allows nothing"
    );
    let most = GrantLimits::new(Some(MAX_GRANT_USES_TOTAL), Some(MAX_GRANT_USES_PER_DAY)).unwrap();
    assert!(most.allows(MAX_GRANT_USES_TOTAL - 1, 0));
    assert!(!most.allows(MAX_GRANT_USES_TOTAL, 0));
    grant_evidence("use-limits-checked", "boundaries-and-overflow");
}

#[test]
fn a_life_is_mandatory_capped_at_ninety_days_and_never_wrapped() {
    assert_eq!(MAX_STANDING_GRANT_TTL_MS, 90 * 86_400_000);
    assert_eq!(MAX_STANDING_GRANT_TTL_MS / 1000, 7_776_000);
    assert_eq!(not_after(1_000, 0), Err(LifeError::Zero));
    assert_eq!(
        not_after(1_000, MAX_STANDING_GRANT_TTL_MS),
        Ok(1_000 + MAX_STANDING_GRANT_TTL_MS),
        "exactly 90 days"
    );
    assert_eq!(
        not_after(1_000, MAX_STANDING_GRANT_TTL_MS + 1),
        Err(LifeError::PastCap)
    );
    assert_eq!(not_after(u64::MAX, 1), Err(LifeError::Overflow));
    let edge = dwk_proto::approverp::Millis::MAX;
    assert_eq!(not_after(edge - 1, 1), Ok(edge));
    assert_eq!(
        not_after(edge, 1),
        Err(LifeError::Overflow),
        "past 2^53 - 1"
    );
    grant_evidence("ninety-day-cap", "zero-cap-overflow-refused");
}

#[test]
fn a_day_is_the_registry_clocks_utc_day() {
    assert_eq!(day(0), 0);
    assert_eq!(day(GRANT_DAY_MS - 1), 0);
    assert_eq!(day(GRANT_DAY_MS), 1);
    assert_eq!(day(u64::MAX), u64::MAX / GRANT_DAY_MS);
    grant_evidence("daily-window", "utc-day-of-the-mark");
}

#[test]
fn conditions_default_to_an_untainted_run_and_never_admit_external_content() {
    let default = GrantConditions::default();
    assert_eq!(default.max_taint(), TaintLevel::None);
    assert!(!default.interactive_only());
    assert!(GrantConditions::new(TaintLevel::ExternalUntrusted, false).is_none());
    let local = GrantConditions::new(TaintLevel::LocalUnverified, false).unwrap();
    for origin in Origin::ALL {
        assert!(default.hold(TaintLevel::None, origin));
        assert!(!default.hold(TaintLevel::LocalUnverified, origin));
        assert!(!default.hold(TaintLevel::ExternalUntrusted, origin));
        assert!(local.hold(TaintLevel::LocalUnverified, origin));
        assert!(!local.hold(TaintLevel::ExternalUntrusted, origin));
    }
    let attended = GrantConditions::new(TaintLevel::None, true).unwrap();
    for origin in Origin::ALL {
        assert_eq!(
            attended.hold(TaintLevel::None, origin),
            origin.as_str() == "interactive",
            "{origin}"
        );
    }
    grant_evidence(
        "taint-and-origin-conditions",
        "none-by-default-external-never",
    );
}

#[test]
fn a_grant_state_has_one_spelling_each() {
    for state in [
        GrantState::Open,
        GrantState::Exhausted,
        GrantState::Expired,
        GrantState::Revoked,
        GrantState::PolicyInvalidated,
    ] {
        assert_eq!(GrantState::parse(state.as_str()), Some(state));
    }
    for bad in ["open", "ACTIVE", "", "REVOKED "] {
        assert_eq!(GrantState::parse(bad), None, "{bad}");
    }
}
