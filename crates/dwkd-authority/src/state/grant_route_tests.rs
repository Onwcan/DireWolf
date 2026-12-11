//! M6.4 (ADR-0084, Proposed): standing grants through the real authority
//! and store -- runs admitted over the in-process dispatcher, the sandboxed
//! `process.exec` route, the real policy engine with the unattended
//! postcondition, the real registry and its triggers, the real
//! transactions and audit -- with the route tests' fake broker, which runs
//! nothing.
//!
//! **Every positive case here is a test build's.** A grant is created with
//! the presence fixture (`grant_match.rs`), the test builds' stand-in for a
//! presence factor no build of DireWolf has; the shipped authority compiles
//! none of it. What these cases show is the registry's own logic -- the
//! predicate, the guards, the clock, the limits, the fence, the gate, the
//! database -- not a production grant: no production grant can exist.
//!
//! Each `GRANT-EVIDENCE` line is printed only after the assertions before it
//! held; `make standing-grant-evidence` requires every case.

#![allow(clippy::integer_division)]

use std::sync::Barrier;
use std::sync::atomic::AtomicBool;

use super::*;
use crate::policy::TaintLevel;
use crate::state::ApproverPrincipal;
use crate::state::Clock as _;
use crate::state::approvals;
use crate::state::binding::BoundEnvironment;
use crate::state::grant_match::{CreateRefused, GrantCreation, PresenceFixture};
use crate::state::grants::{
    GrantConditions, GrantLimits, GrantPredicate, GrantScope, LifeError, MAX_STANDING_GRANT_TTL_MS,
};
use crate::state::interleave::{Hold, until};
use dwk_proto::approverp;
use dwk_proto::brokerp::sandbox::AssuranceLevel;

/// An operator's approver: never a runtime's uid (ADR-0067).
const APPROVER: u32 = 2001;

/// Another operator's approver.
const OTHER_APPROVER: u32 = 2002;

/// The runtime's uid in every fixture: the grant's beneficiary.
const RUNTIME: u32 = 1000;

/// The rule a grant answers: an `executable_and_argv` approval of the
/// fixture executable.
const RULE: &str = "approve-fixture-shape";

/// The presence fixture's key.
const KEY: &str = "m6-4-presence-fixture";

/// One day of the registry clock.
const DAY_MS: u64 = 86_400_000;

fn grant_evidence(case: &str, level: &str, outcome: &str) {
    println!(
        "GRANT-EVIDENCE {{\"suite\":\"authority-standing-grant\",\"case\":\"{case}\",\"level\":\"{level}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

/// A launch of the fixture needs an `executable_and_argv` approval, and an
/// unattended run -- every runtime admission is origin `api` -- is denied
/// it unless a standing grant covers it. `extra` is appended to the rules
/// (a policy change is a changed source). **Not** a shipped pack.
fn grant_policy_with(extra: &str) -> PolicySet {
    PolicySet {
        profile: "m64".to_owned(),
        sources: vec![PolicySource {
            name: "m64.toml".to_owned(),
            text: format!(
                r#"schema_version = 1

[meta]
name = "m64"

[[rule]]
id = "{RULE}"
effect = "REQUIRE_APPROVAL"
reason = "UNKNOWN_EXECUTABLE"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["fixture"]
approval.scope = "executable_and_argv"
approval.ttl = "1h"
approval.max_uses = 20

[[rule]]
id = "approve-hygienic-exactly"
effect = "REQUIRE_APPROVAL"
reason = "UNKNOWN_EXECUTABLE"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["capped"]
approval.scope = "exact_action"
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
{extra}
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

fn grant_policy() -> PolicySet {
    grant_policy_with("")
}

/// Policy B: the same rules, another source -- another revision.
fn policy_b() -> PolicySet {
    grant_policy_with("\n# policy B: one comment more, another revision\n")
}

/// Attach what a grant needs: the image, the operator's approvers and the
/// presence fixture.
fn attached(fx: &mut Fixture) {
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    assert!(
        fx.authority()
            .attach_presence_fixture(PresenceFixture::new(KEY))
    );
}

fn grant_fixture_with(policy: PolicySet, hook: Option<CrashHook>) -> Fixture {
    let mut fx = Fixture::with(policy, hook);
    attached(&mut fx);
    fx
}

fn grant_fixture() -> Fixture {
    grant_fixture_with(grant_policy(), None)
}

/// A run with a `READY` environment.
fn ready_run(fx: &mut Fixture, key: &str) -> RunId {
    let run = fx.run(key, &[GRANT]);
    fx.ready(&run);
    run
}

/// The fixture executable as the manifest pins it.
fn fixture_exec() -> crate::resource::ExecutableIdentity {
    crate::resource::synthetic::executable(&["opt", "tools", "fixture"], 0xab).unwrap()
}

/// The environment a `READY` environment of this fixture is bound as.
fn environment() -> BoundEnvironment {
    BoundEnvironment::sandbox(
        &sandbox(IMAGE, &manifest()),
        &approvals::measured(AssuranceLevel::ContainerIsolation),
    )
    .unwrap()
}

fn predicate(argv: &[&[&str]]) -> GrantPredicate {
    GrantPredicate::new(
        GrantScope::executable_and_argv(&fixture_exec(), argv).unwrap(),
        &environment(),
    )
    .unwrap()
}

/// [`creation`] for a run that has taken in workspace content: a launch's
/// own output raises its run to `LOCAL_UNVERIFIED` (ADR-0062), so a grant
/// for more than one launch in one run says so at its creation (ADR-0084
/// §7).
fn creation_for_workspace(argv: &[&[&str]]) -> GrantCreation<'static> {
    let mut asked = creation(argv);
    asked.conditions = GrantConditions::new(TaintLevel::LocalUnverified, false).unwrap();
    asked
}

/// A creation of a grant of `argv` for the runtime, by the approver.
fn creation(argv: &[&[&str]]) -> GrantCreation<'static> {
    GrantCreation {
        beneficiary: RUNTIME,
        granted_by: APPROVER,
        agent_profile: "operator",
        agent_profile_revision: 1,
        workspace: "ws",
        rule: RULE,
        predicate: predicate(argv),
        life_ms: DAY_MS,
        limits: GrantLimits::new(None, None).unwrap(),
        conditions: GrantConditions::default(),
    }
}

/// Create `creation`, vouched for by the presence fixture.
fn create(fx: &mut Fixture, creation: &GrantCreation<'_>) -> Result<String, CreateRefused> {
    let presence = PresenceFixture::new(KEY).vouch(creation);
    fx.authority()
        .create_standing_grant(creation, &presence)
        .unwrap()
}

fn launch(args: &[&str]) -> String {
    call(FIXTURE, args)
}

fn ran_ok(body: &DwkpBody) -> bool {
    matches!(body, DwkpBody::ToolResultV5(_))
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

fn grant_events(fx: &Fixture, event: &str) -> usize {
    fx.events().iter().filter(|e| *e == event).count()
}

/// An unattended launch denied for want of a human, as before M6.4.
#[track_caller]
fn no_human(body: &DwkpBody) {
    let (_, reason, rule) = denied(body);
    assert_eq!(reason, ProcessDecisionReason::DeniedByRule, "{body:?}");
    assert_eq!(rule, "deny-approval-needed-when-unattended");
}

/// The approver endpoint's answer for `approver`, as the worker gets it.
fn serve(fx: &mut Fixture, approver: u32, request: &approverp::Request) -> approverp::Response {
    fx.authority()
        .serve_approver(ApproverPrincipal::kernel_reported(approver), request)
        .unwrap()
}

fn revoke_request(grant: &str, predicate: &str) -> approverp::Request {
    approverp::Request::GrantRevoke {
        grant_id: approverp::Digest::new(grant).unwrap(),
        predicate_sha256: approverp::Digest::new(predicate).unwrap(),
    }
}

fn predicate_of(fx: &Fixture, grant: &str) -> String {
    fx.db()
        .query_row(
            "SELECT predicate_sha256 FROM standing_grant WHERE grant_id = ?1",
            [grant],
            |row| row.get(0),
        )
        .unwrap()
}

/// Move the clock by `ms` -- past every lease -- then a new tenure and a new
/// run: a grant spans runs, a run does not span tenures.
fn later(fx: &mut Fixture, ms: u64, key: &str) -> RunId {
    fx.clock.advance(ms);
    fx.lease();
    ready_run(fx, key)
}

// ---------------------------------------------------------------------------
// No grant: as before.
// ---------------------------------------------------------------------------

#[test]
fn m6_4_with_no_grant_an_unattended_launch_is_denied_as_before() {
    // No presence fixture: a shipped build's shape. And with one, but no
    // grant. Either way the unattended postcondition denies, and the
    // registry is untouched.
    let mut bare = Fixture::new(grant_policy());
    bare.attach(IMAGE);
    let run = ready_run(&mut bare, "r1");
    no_human(&bare.answered(&run, "k1", &launch(&["--check"])));
    let mut fx = grant_fixture();
    let run = ready_run(&mut fx, "r1");
    no_human(&fx.answered(&run, "k1", &launch(&["--check"])));
    for fixture in [&bare, &fx] {
        assert_eq!(fixture.count("SELECT count(*) FROM standing_grant"), 0);
        assert_eq!(fixture.count("SELECT count(*) FROM standing_grant_use"), 0);
        assert_eq!(
            fixture.count("SELECT count(*) FROM workload"),
            0,
            "nothing ran"
        );
        assert_eq!(fixture.fake.asked_for("workload.start").len(), 0);
    }
    grant_evidence(
        "unattended-denied-without-grant",
        "end-to-end-fake-broker",
        "deny",
    );
}

// ---------------------------------------------------------------------------
// A grant: its use, its limits, its predicate.
// ---------------------------------------------------------------------------

#[test]
fn m6_4_a_grant_is_spent_once_per_launch_with_its_intent_until_its_total() {
    let mut fx = grant_fixture();
    let mut asked = creation_for_workspace(&[&["--check"]]);
    asked.limits = GrantLimits::new(Some(2), None).unwrap();
    let grant = create(&mut fx, &asked).unwrap();
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    let run = ready_run(&mut fx, "r1");
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--check"]))));
    assert_eq!(grant_row(&fx, &grant), (1, "OPEN".to_owned()));
    // The use names its intent, in its run; the record says which.
    let (invocation, workload_run): (String, String) = fx
        .db()
        .query_row(
            "SELECT u.invocation_id, w.run_id FROM standing_grant_use u \
             JOIN workload w ON w.invocation_id = u.invocation_id",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(workload_run, run.as_str());
    let records = crate::state::read_audit_log(&fx.state().join("audit.log")).unwrap();
    let used: Vec<_> = records
        .iter()
        .filter(|r| r.event() == "grant.used")
        .collect();
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].text("invocation_id"), Some(invocation.as_str()));
    assert_eq!(used[0].text("grant_id"), Some(grant.as_str()));
    assert_eq!(used[0].text("granted_by"), Some("uid:2001"));
    assert_eq!(used[0].text("beneficiary"), Some("uid:1000"));
    assert_eq!(used[0].text("assurance"), Some("A2"));
    assert!(
        used[0].text("predicate").is_none(),
        "the predicate by its digest only"
    );
    let order: Vec<&str> = records
        .iter()
        .map(crate::state::AuditRecord::event)
        .filter(|e| *e == "workload.intent_recorded" || *e == "grant.used")
        .collect();
    assert_eq!(order, ["workload.intent_recorded", "grant.used"]);
    // The second use is the last.
    assert!(ran_ok(&fx.ran(&run, "k2", &launch(&["--check"]))));
    assert_eq!(grant_row(&fx, &grant), (2, "EXHAUSTED".to_owned()));
    no_human(&fx.answered(&run, "k3", &launch(&["--check"])));
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant_use"), 2);
    assert_eq!(fx.fake.asked_for("workload.start").len(), 2);
    assert_eq!(grant_events(&fx, "grant.created"), 1);
    assert_eq!(grant_events(&fx, "grant.used"), 2);
    grant_evidence(
        "use-with-intent-until-total",
        "end-to-end-fake-broker",
        "2-uses-then-exhausted",
    );
}

#[test]
fn m6_4_a_grant_covers_its_exact_argument_vectors_and_nothing_near_them() {
    let mut fx = grant_fixture();
    let grant = create(&mut fx, &creation(&[&["--check"], &["format", "--diff"]])).unwrap();
    let run = ready_run(&mut fx, "r1");
    for (n, args) in [
        &["--check", "--fix"][..],
        &[][..],
        &["format"][..],
        &["--diff", "format"][..],
        &["--check="][..],
        &["--Check"][..],
    ]
    .into_iter()
    .enumerate()
    {
        no_human(&fx.answered(&run, &format!("o{n}"), &launch(args)));
    }
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["format", "--diff"]))));
    assert_eq!(grant_row(&fx, &grant), (1, "OPEN".to_owned()));
    // Another executable, under a rule the grant was not made for.
    let (_, _, rule) = denied(&fx.answered(&run, "c1", &call(CAPPED, &["--check"])));
    assert_eq!(rule, "deny-approval-needed-when-unattended");
    assert_eq!(grant_row(&fx, &grant), (1, "OPEN".to_owned()));
    grant_evidence(
        "exact-vectors-only",
        "end-to-end-fake-broker",
        "6-near-misses-denied",
    );
}

#[test]
fn m6_4_a_grant_is_its_principals_profiles_and_workspaces_alone() {
    let mut fx = grant_fixture();
    {
        let mut operator = fx.authority().operator();
        operator
            .install_agent_profile(&AgentProfileSpec {
                name: AgentProfileName::new("other").unwrap(),
                declared: DECLARED.iter().map(|c| (*c).to_owned()).collect(),
                baseline_skills: Vec::new(),
                privacy_default: PrivacyClass::Any,
            })
            .unwrap();
        let workspace = WorkspaceId::new("ws").unwrap();
        for profile in ["operator", "other"] {
            operator
                .grant_profile_principal(
                    &AgentProfileName::new(profile).unwrap(),
                    AuthenticatedSubject::unix_uid(3000),
                )
                .unwrap();
        }
        operator
            .grant_profile_principal(
                &AgentProfileName::new("other").unwrap(),
                AuthenticatedSubject::unix_uid(RUNTIME),
            )
            .unwrap();
        // A workspace's second principal needs its sharing acknowledged.
        operator.acknowledge_root_share(&workspace).unwrap();
        operator
            .grant_workspace_principal(&workspace, AuthenticatedSubject::unix_uid(3000))
            .unwrap();
    }
    // Another principal's grant, and the runtime's grant for another
    // profile: neither is this run's.
    let mut theirs = creation(&[&["--check"]]);
    theirs.beneficiary = 3000;
    let theirs = create(&mut fx, &theirs).unwrap();
    let mut other_profile = creation(&[&["--check"]]);
    other_profile.agent_profile = "other";
    let other_profile = create(&mut fx, &other_profile).unwrap();
    let run = ready_run(&mut fx, "r1");
    no_human(&fx.answered(&run, "k1", &launch(&["--check"])));
    assert_eq!(grant_row(&fx, &other_profile), (0, "OPEN".to_owned()));
    assert_eq!(grant_row(&fx, &theirs), (0, "OPEN".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant_use"), 0);
    // A self-grant, an unknown profile revision, a principal the profile
    // never named, a rule that answers nothing, a kind that cannot be
    // created: each refused, nothing written.
    let mut selfish = creation(&[&["--check"]]);
    selfish.granted_by = RUNTIME;
    assert_eq!(create(&mut fx, &selfish), Err(CreateRefused::SelfGrant));
    let mut revision = creation(&[&["--check"]]);
    revision.agent_profile_revision = 2;
    assert_eq!(
        create(&mut fx, &revision),
        Err(CreateRefused::UnknownProfile)
    );
    let mut stranger = creation(&[&["--check"]]);
    stranger.beneficiary = 4242;
    assert_eq!(
        create(&mut fx, &stranger),
        Err(CreateRefused::NotAPrincipal)
    );
    for rule in [
        "allow-sandbox-exec",
        "approve-hygienic-exactly",
        "default",
        "nope",
    ] {
        let mut asked = creation(&[&["--check"]]);
        asked.rule = rule;
        assert_eq!(
            create(&mut fx, &asked),
            Err(CreateRefused::UnknownRule),
            "{rule}"
        );
    }
    let mut unknown = creation(&[&["--check"]]);
    unknown.granted_by = 2999;
    assert_eq!(
        create(&mut fx, &unknown),
        Err(CreateRefused::UnknownApprover)
    );
    let files = [crate::resource::synthetic::file(1, 2)];
    let mut path_set = creation(&[&["--check"]]);
    path_set.predicate = GrantPredicate::new(
        GrantScope::path_set(crate::policy::testing::verb("fs.write"), &files).unwrap(),
        &BoundEnvironment::host(),
    )
    .unwrap();
    assert_eq!(
        create(&mut fx, &path_set),
        Err(CreateRefused::UnsupportedScope)
    );
    grant_evidence(
        "principal-profile-isolation",
        "end-to-end-fake-broker",
        "other-principal-and-profile-unspent",
    );
}

#[test]
fn m6_4_a_creation_needs_a_verification_of_exactly_itself() {
    let mut fx = grant_fixture();
    // A verification of other content, or by another key, is no
    // verification.
    let asked = creation(&[&["--check"]]);
    let mut other = creation(&[&["--check"]]);
    other.life_ms = 2 * DAY_MS;
    let wrong = PresenceFixture::new(KEY).vouch(&other);
    assert_eq!(
        fx.authority()
            .create_standing_grant(&asked, &wrong)
            .unwrap(),
        Err(CreateRefused::PresenceMismatch)
    );
    let foreign = PresenceFixture::new("another-key").vouch(&asked);
    assert_eq!(
        fx.authority()
            .create_standing_grant(&asked, &foreign)
            .unwrap(),
        Err(CreateRefused::PresenceMismatch)
    );
    // No verifier attached: no creation, whatever is claimed.
    let mut bare = Fixture::new(grant_policy());
    bare.attach(IMAGE);
    assert!(bare.authority().attach_approvers(&[APPROVER]));
    let presence = PresenceFixture::new(KEY).vouch(&asked);
    assert_eq!(
        bare.authority()
            .create_standing_grant(&asked, &presence)
            .unwrap(),
        Err(CreateRefused::NoPresenceVerifier)
    );
    // The life: zero, past the cap and exactly the cap.
    for (life, why) in [
        (0, Some(LifeError::Zero)),
        (MAX_STANDING_GRANT_TTL_MS + 1, Some(LifeError::PastCap)),
        (MAX_STANDING_GRANT_TTL_MS, None),
    ] {
        let mut asked = creation(&[&["--check"]]);
        asked.life_ms = life;
        match why {
            Some(why) => assert_eq!(create(&mut fx, &asked), Err(CreateRefused::Life(why))),
            None => assert!(create(&mut fx, &asked).is_ok(), "exactly 90 days"),
        }
    }
    assert_eq!(
        fx.count("SELECT count(*) FROM standing_grant"),
        1,
        "the 90-day one"
    );
    assert_eq!(bare.count("SELECT count(*) FROM standing_grant"), 0);
    grant_evidence(
        "creation-provenance",
        "isolated-positive",
        "verified-content-only",
    );
}

#[test]
fn m6_4_a_grant_does_not_cover_a_tainted_run_unless_made_for_one() {
    let mut fx = grant_fixture();
    let clean = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    // A millisecond apart: the older grant is the clean one.
    fx.clock.advance(1);
    let mut local = creation(&[&["--check"]]);
    local.conditions = GrantConditions::new(TaintLevel::LocalUnverified, false).unwrap();
    let workspace_ok = create(&mut fx, &local).unwrap();
    let run = ready_run(&mut fx, "r1");
    // A clean run: the oldest grant answers.
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--check"]))));
    assert_eq!(grant_row(&fx, &clean).0, 1);
    // That launch's output tainted the run (ADR-0062): the `NONE` grant no
    // longer covers it; the one made for workspace content does.
    let rank = fx.count(&format!(
        "SELECT taint FROM run_policy_input WHERE run_id = '{}'",
        run.as_str()
    ));
    assert!(rank > 0, "the run's taint rose: {rank}");
    assert!(ran_ok(&fx.ran(&run, "k2", &launch(&["--check"]))));
    assert_eq!(grant_row(&fx, &clean).0, 1, "not spent once tainted");
    assert_eq!(grant_row(&fx, &workspace_ok).0, 1);
    grant_evidence(
        "taint-condition",
        "end-to-end-fake-broker",
        "none-grant-stops-at-first-output",
    );
}

#[test]
fn m6_4_daily_and_total_limits_hold_across_days_and_a_clock_moved_back() {
    let mut fx = grant_fixture();
    let mut asked = creation_for_workspace(&[&["--check"]]);
    asked.limits = GrantLimits::new(Some(3), Some(2)).unwrap();
    asked.life_ms = 10 * DAY_MS;
    let grant = create(&mut fx, &asked).unwrap();
    let run = ready_run(&mut fx, "r1");
    let mut uses = 0;
    for key in ["a1", "a2"] {
        assert!(ran_ok(&fx.ran(&run, key, &launch(&["--check"]))));
        uses += 1;
    }
    no_human(&fx.answered(&run, "a3", &launch(&["--check"])));
    assert_eq!(grant_row(&fx, &grant), (uses, "OPEN".to_owned()));
    // The next day: one left in all.
    let run = later(&mut fx, DAY_MS, "r2");
    assert!(ran_ok(&fx.ran(&run, "b1", &launch(&["--check"]))));
    assert_eq!(grant_row(&fx, &grant), (3, "EXHAUSTED".to_owned()));
    no_human(&fx.answered(&run, "b2", &launch(&["--check"])));
    // A second grant, used up for its day; the host clock moved back a day:
    // the registry clock's mark does not, so yesterday's count is not
    // reopened, nor the day restarted.
    let mut second = creation_for_workspace(&[&["format", "--diff"]]);
    second.limits = GrantLimits::new(None, Some(1)).unwrap();
    second.life_ms = 10 * DAY_MS;
    let second = create(&mut fx, &second).unwrap();
    assert!(ran_ok(&fx.ran(&run, "c1", &launch(&["format", "--diff"]))));
    no_human(&fx.answered(&run, "c2", &launch(&["format", "--diff"])));
    // The same run and lease: the host clock reads yesterday; the
    // registry's mark does not.
    let now = fx.clock.now_ms();
    fx.clock.set(now - DAY_MS);
    no_human(&fx.answered(&run, "c3", &launch(&["format", "--diff"])));
    assert_eq!(grant_row(&fx, &second), (1, "OPEN".to_owned()));
    grant_evidence(
        "daily-and-total-limits",
        "end-to-end-fake-broker",
        "day-rollover-and-rollback",
    );
}

#[test]
fn m6_4_a_grant_ends_at_its_life_and_a_restart_or_clock_never_reopens_it() {
    let mut fx = grant_fixture();
    let mut asked = creation(&[&["--check"]]);
    asked.life_ms = 2 * DAY_MS;
    let grant = create(&mut fx, &asked).unwrap();
    // One millisecond before its end: covered. (A new tenure and run: the
    // grant spans them.)
    let created = fx.clock.now_ms();
    let run = later(&mut fx, 2 * DAY_MS - 1, "r1");
    let at = fx.clock.now_ms();
    assert!(at < created + 2 * DAY_MS, "inside its life");
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--check"]))));
    // At its end -- the same run and lease -- not, and found past its life
    // it is ended, audited once.
    fx.clock.set(created + 2 * DAY_MS + 1);
    no_human(&fx.answered(&run, "k2", &launch(&["--check"])));
    assert_eq!(grant_row(&fx, &grant), (1, "EXPIRED".to_owned()));
    assert_eq!(grant_events(&fx, "grant.expired"), 1);
    // The clock moved back past its end, and a restart: it stays ended.
    let now = fx.clock.now_ms();
    fx.clock.set(now - DAY_MS);
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    assert!(
        fx.authority()
            .attach_presence_fixture(PresenceFixture::new(KEY))
    );
    let run = ready_run(&mut fx, "r3");
    no_human(&fx.answered(&run, "k3", &launch(&["--check"])));
    assert_eq!(grant_row(&fx, &grant), (1, "EXPIRED".to_owned()));
    // A grant past its life at a start is ended by the start.
    let mut short = creation(&[&["format", "--diff"]]);
    short.life_ms = 1_000;
    let short = create(&mut fx, &short).unwrap();
    fx.clock.advance(3 * DAY_MS);
    fx.restart(Some(IMAGE));
    assert_eq!(grant_row(&fx, &short), (0, "EXPIRED".to_owned()));
    assert_eq!(grant_events(&fx, "grant.expired"), 2);
    grant_evidence(
        "expiry-boundary",
        "end-to-end-fake-broker",
        "ends-at-not-after-never-reopens",
    );
}

// ---------------------------------------------------------------------------
// The policy: the activation fence.
// ---------------------------------------------------------------------------

#[test]
fn m6_4_a_policy_change_fences_every_grant_and_a_to_b_to_a_never_reopens_it() {
    let mut fx = grant_fixture();
    let grant = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    let activation = fx.count("SELECT max(id) FROM activation");
    // The same policy again: the same activation, the grant kept.
    fx.restart(Some(IMAGE));
    attach_after_restart(&mut fx);
    assert_eq!(fx.count("SELECT max(id) FROM activation"), activation);
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    let run = ready_run(&mut fx, "r1");
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--check"]))));
    // Policy B: fenced, never to reopen -- not by policy A's return.
    fx.config.policy = policy_b();
    fx.restart(Some(IMAGE));
    attach_after_restart(&mut fx);
    assert_eq!(grant_row(&fx, &grant), (1, "POLICY_INVALIDATED".to_owned()));
    let run = ready_run(&mut fx, "r2");
    no_human(&fx.answered(&run, "k2", &launch(&["--check"])));
    fx.config.policy = grant_policy();
    fx.restart(Some(IMAGE));
    attach_after_restart(&mut fx);
    assert_eq!(fx.count("SELECT max(id) FROM activation"), activation + 2);
    assert_eq!(grant_row(&fx, &grant), (1, "POLICY_INVALIDATED".to_owned()));
    let run = ready_run(&mut fx, "r3");
    no_human(&fx.answered(&run, "k3", &launch(&["--check"])));
    assert_eq!(grant_events(&fx, "grant.policy_invalidated"), 1);
    // A flag is part of the activation: a grant made now, and the operator
    // turning host execution on, fences it too.
    let again = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    fx.config.flags.security_allow_host_execution = true;
    fx.restart(Some(IMAGE));
    assert_eq!(grant_row(&fx, &again), (0, "POLICY_INVALIDATED".to_owned()));
    grant_evidence(
        "policy-activation-fence",
        "end-to-end-fake-broker",
        "a-b-a-stays-invalidated",
    );
}

fn attach_after_restart(fx: &mut Fixture) {
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    assert!(
        fx.authority()
            .attach_presence_fixture(PresenceFixture::new(KEY))
    );
}

// ---------------------------------------------------------------------------
// The approver endpoint: create refused, list, the grantor's revoke.
// ---------------------------------------------------------------------------

#[test]
fn m6_4_the_endpoint_refuses_every_creation_and_lists_only_the_approvers_own() {
    let mut fx = grant_fixture();
    // A creation is refused at A1 -- even here, with a presence fixture
    // attached: the endpoint has no creation path at all.
    for approver in [APPROVER, OTHER_APPROVER] {
        assert_eq!(
            serve(&mut fx, approver, &approverp::Request::GrantCreate),
            approverp::Response::Refused(approverp::RefusalCode::AssuranceUnavailable)
        );
    }
    assert_eq!(
        serve(&mut fx, 2999, &approverp::Request::GrantCreate),
        approverp::Response::Refused(approverp::RefusalCode::UnknownApprover)
    );
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant"), 0);
    assert_eq!(grant_events(&fx, "grant.created"), 0);
    // An empty registry lists as empty.
    let approverp::Response::GrantListed(listed) =
        serve(&mut fx, APPROVER, &approverp::Request::GrantList)
    else {
        panic!("a listing")
    };
    assert_eq!((listed.total.get(), listed.grants.len()), (0, 0));
    // A grant (the fixture's) is listed to its grantor alone, whole.
    let grant = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    let approverp::Response::GrantListed(listed) =
        serve(&mut fx, APPROVER, &approverp::Request::GrantList)
    else {
        panic!("a listing")
    };
    assert_eq!(listed.grants.len(), 1);
    let shown = &listed.grants.as_slice()[0];
    assert_eq!(shown.grant_id.as_str(), grant);
    assert_eq!(shown.assurance, approverp::Assurance::A2);
    assert_eq!(shown.state, approverp::GrantState::Open);
    assert_eq!(shown.policy, approverp::PolicyStatus::Current);
    assert!(shown.usable, "the fixture re-verifies it");
    assert_eq!(shown.max_taint, approverp::TaintCeiling::None);
    let approverp::Response::GrantListed(theirs) =
        serve(&mut fx, OTHER_APPROVER, &approverp::Request::GrantList)
    else {
        panic!("a listing")
    };
    assert_eq!(
        (theirs.total.get(), theirs.grants.len()),
        (0, 0),
        "not another's"
    );
    grant_evidence(
        "endpoint-create-refused-list-own",
        "isolated-positive",
        "assurance-unavailable",
    );
}

#[test]
fn m6_4_only_the_grantor_revokes_a_grant_once_and_its_uses_stand() {
    let mut fx = grant_fixture();
    let grant = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    let predicate = predicate_of(&fx, &grant);
    let run = ready_run(&mut fx, "r1");
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--check"]))));
    let refused = |code| approverp::Response::Refused(code);
    assert_eq!(
        serve(&mut fx, OTHER_APPROVER, &revoke_request(&grant, &predicate)),
        refused(approverp::RefusalCode::NotGrantor)
    );
    assert_eq!(
        serve(&mut fx, APPROVER, &revoke_request(&grant, &"0".repeat(64))),
        refused(approverp::RefusalCode::PredicateMismatch)
    );
    assert_eq!(
        serve(
            &mut fx,
            APPROVER,
            &revoke_request(&"1".repeat(64), &predicate)
        ),
        refused(approverp::RefusalCode::UnknownGrant)
    );
    assert_eq!(
        serve(&mut fx, 2999, &revoke_request(&grant, &predicate)),
        refused(approverp::RefusalCode::UnknownApprover)
    );
    assert_eq!(grant_row(&fx, &grant), (1, "OPEN".to_owned()));
    let approverp::Response::GrantRevoked(revoked) =
        serve(&mut fx, APPROVER, &revoke_request(&grant, &predicate))
    else {
        panic!("revoked")
    };
    assert_eq!(
        (revoked.grant_id.as_str(), revoked.uses.get()),
        (grant.as_str(), 1)
    );
    assert_eq!(grant_row(&fx, &grant), (1, "REVOKED".to_owned()));
    assert_eq!(
        fx.one("SELECT revoked_by FROM standing_grant"),
        "uid:2001",
        "the revoker named"
    );
    assert_eq!(
        serve(&mut fx, APPROVER, &revoke_request(&grant, &predicate)),
        refused(approverp::RefusalCode::NotRevocable),
        "once"
    );
    no_human(&fx.answered(&run, "k2", &launch(&["--check"])));
    assert_eq!(
        fx.count("SELECT count(*) FROM standing_grant_use"),
        1,
        "its use stands"
    );
    assert_eq!(grant_events(&fx, "grant.revoked"), 1);
    let records = crate::state::read_audit_log(&fx.state().join("audit.log")).unwrap();
    let revoked = records
        .iter()
        .find(|r| r.event() == "grant.revoked")
        .unwrap();
    assert_eq!(revoked.text("revoker"), Some("uid:2001"));
    assert_eq!(revoked.text("reason"), Some("REVOKED_BY_GRANTOR"));
    grant_evidence(
        "grantor-revocation",
        "end-to-end-fake-broker",
        "grantor-once-uses-stand",
    );
}

#[test]
fn m6_4_a_refused_grant_creation_leaves_the_ordinary_a1_approval_as_it_was() {
    // M6.2's shape: a policy with no unattended postcondition, the fixture
    // approvable exactly, once.
    let policy = PolicySet {
        profile: "m64a".to_owned(),
        sources: vec![PolicySource {
            name: "m64a.toml".to_owned(),
            text: "schema_version = 1\n\n[meta]\nname = \"m64a\"\n\n[[rule]]\n\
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
    let mut fx = grant_fixture_with(policy, None);
    let run = ready_run(&mut fx, "r1");
    let (_, reason, _) = denied(&fx.answered(&run, "k0", &launch(&["--approved"])));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    // A grant's creation, asked now at A1: refused, nothing written.
    assert_eq!(
        serve(&mut fx, APPROVER, &approverp::Request::GrantCreate),
        approverp::Response::Refused(approverp::RefusalCode::AssuranceUnavailable)
    );
    // The ordinary request is decided and spent exactly as before.
    let request = fx.one("SELECT request_id FROM approval_request WHERE state = 'PENDING'");
    let hash = fx.one("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
    let decided = serve(
        &mut fx,
        APPROVER,
        &approverp::Request::Decide {
            request_id: approverp::RequestId::new(&request).unwrap(),
            binding_sha256: approverp::Digest::new(&hash).unwrap(),
            decision: approverp::Verdict::Approve,
        },
    );
    assert!(
        matches!(decided, approverp::Response::Decided(_)),
        "{decided:?}"
    );
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--approved"]))));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 1);
    assert_eq!(fx.one("SELECT assurance FROM approval"), "A1");
    assert_eq!(fx.one("SELECT state FROM approval"), "EXHAUSTED");
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant_use"), 0);
    grant_evidence(
        "ordinary-a1-approval-preserved",
        "end-to-end-fake-broker",
        "a1-spent-once-no-grant",
    );
}

#[test]
fn m6_4_a_revocation_needs_its_ending_section_and_a_grant_in_its_life() {
    let mut fx = grant_fixture();
    let grant = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    let predicate = predicate_of(&fx, &grant);
    // Outside ADR-0064's ending section: an invariant failure, nothing
    // written -- the second statement of what `serve_approver` enters.
    let (target, echo) = (grant.clone(), predicate.clone());
    let outside = fx.authority().transact(move |work| {
        crate::state::grants::revoke_standing_grant(work, "uid:2001", &target, &echo, None)
    });
    assert!(outside.is_err(), "{outside:?}");
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    assert_eq!(grant_events(&fx, "grant.revoked"), 0);
    // A grant found past its life: ended `EXPIRED` by the attempt, which
    // revokes nothing.
    let mut short = creation(&[&["format", "--diff"]]);
    short.life_ms = 1_000;
    let short = create(&mut fx, &short).unwrap();
    let short_predicate = predicate_of(&fx, &short);
    fx.clock.advance(2_000);
    assert_eq!(
        serve(&mut fx, APPROVER, &revoke_request(&short, &short_predicate)),
        approverp::Response::Refused(approverp::RefusalCode::NotRevocable)
    );
    assert_eq!(grant_row(&fx, &short), (0, "EXPIRED".to_owned()));
    assert_eq!(grant_events(&fx, "grant.expired"), 1);
    assert_eq!(grant_events(&fx, "grant.revoked"), 0);
    grant_evidence(
        "revocation-section-and-life",
        "component",
        "outside-section-refused-expired-not-revoked",
    );
}

#[test]
fn m6_4_a_revocation_waits_for_a_decided_use_and_wins_against_a_later_one() {
    let hold = Arc::new(Hold::default());
    let mut fx = grant_fixture_with(grant_policy(), Some(Hold::hook(vec![Arc::clone(&hold)])));
    let grant = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    let predicate = predicate_of(&fx, &grant);
    let run = ready_run(&mut fx, "r1");
    let caller = fx.caller.unwrap();
    let message = fx.message(
        &run,
        5,
        "direwolf.tool.invoke",
        Some("k1"),
        &format!(r#"{{"process_exec":{}}}"#, launch(&["--check"])),
    );
    let mut spender = fx.authority().handle().unwrap();
    let spender_hold = Arc::clone(&hold);
    let spend = std::thread::spawn(move || {
        spender_hold.arm_here(CrashPoint::GrantBeforeUse);
        match spender.dispatch_parkable(&caller, &message).unwrap() {
            Dispatched::Answer(body) => body,
            Dispatched::Parked(mut parked) => (0..1000)
                .find_map(|_| spender.resume(&mut parked).unwrap())
                .expect("a parked launch ends"),
        }
    });
    until("the use stands inside its transaction", || hold.reached());
    let gate = fx.authority().gate();
    let mut revoker = fx.authority().handle().unwrap();
    let request = revoke_request(&grant, &predicate);
    let revoke = std::thread::spawn(move || {
        revoker
            .serve_approver(ApproverPrincipal::kernel_reported(APPROVER), &request)
            .unwrap()
    });
    until("the revocation waits at the gate", || {
        gate.endings_waiting() == 1
    });
    hold.release();
    assert!(ran_ok(&spend.join().unwrap()), "the decided use goes on");
    assert!(matches!(
        revoke.join().unwrap(),
        approverp::Response::GrantRevoked(_)
    ));
    assert_eq!(grant_row(&fx, &grant), (1, "REVOKED".to_owned()));
    no_human(&fx.answered(&run, "k2", &launch(&["--check"])));
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant_use"), 1);
    grant_evidence(
        "revocation-use-race",
        "end-to-end-fake-broker",
        "use-then-revoke",
    );
}

#[test]
fn m6_4_concurrent_launches_never_spend_past_a_grants_total() {
    let mut fx = grant_fixture();
    let mut asked = creation_for_workspace(&[&["--check"]]);
    asked.limits = GrantLimits::new(Some(3), None).unwrap();
    let grant = create(&mut fx, &asked).unwrap();
    let run = ready_run(&mut fx, "r1");
    let caller = fx.caller.unwrap();
    let mut ran = 0;
    for round in 0..40 {
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|n| {
                let message = fx.message(
                    &run,
                    5,
                    "direwolf.tool.invoke",
                    Some(&format!("c{round}-{n}")),
                    &format!(r#"{{"process_exec":{}}}"#, launch(&["--check"])),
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
        ran += threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(ran_ok)
            .count();
        let (uses, _) = grant_row(&fx, &grant);
        assert!(uses <= 3, "never past its total: {uses}");
        if uses == 3 {
            break;
        }
    }
    assert_eq!(ran, 3);
    assert_eq!(grant_row(&fx, &grant), (3, "EXHAUSTED".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant_use"), 3);
    assert_eq!(
        fx.count("SELECT count(*) FROM workload"),
        3,
        "one intent per use"
    );
    assert_eq!(grant_events(&fx, "grant.used"), 3);
    grant_evidence("concurrent-total", "end-to-end-fake-broker", "3-of-3");
}

#[test]
fn m6_4_the_oldest_passing_grant_alone_is_spent_and_none_are_combined() {
    let mut fx = grant_fixture();
    // Two grants, each insufficient alone for `format --diff`: the first
    // names only `--check`; the second names `format --diff` but its life
    // has passed. Nothing is borrowed from one for the other: no use.
    let first = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    let mut late = creation(&[&["format", "--diff"]]);
    late.life_ms = 1_000;
    let late = create(&mut fx, &late).unwrap();
    let run = ready_run(&mut fx, "r1");
    fx.clock.advance(2_000);
    no_human(&fx.answered(&run, "k1", &launch(&["format", "--diff"])));
    assert_eq!(grant_row(&fx, &late), (0, "EXPIRED".to_owned()));
    assert_eq!(grant_row(&fx, &first), (0, "OPEN".to_owned()));
    // Two grants that both pass: the oldest is spent, the other untouched.
    let second = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    assert!(ran_ok(&fx.ran(&run, "k2", &launch(&["--check"]))));
    assert_eq!(grant_row(&fx, &first).0, 1);
    assert_eq!(grant_row(&fx, &second).0, 0);
    grant_evidence(
        "no-composite-authority",
        "end-to-end-fake-broker",
        "oldest-passing-alone",
    );
}

// ---------------------------------------------------------------------------
// Nothing but the presence verifier makes a stored row usable.
// ---------------------------------------------------------------------------

#[test]
fn m6_4_a_stored_a2_label_is_never_evidence() {
    // A grant the fixture made, then an authority with no verifier -- a
    // shipped build's shape -- on the same store: never honoured.
    let mut fx = grant_fixture();
    let grant = create(&mut fx, &creation(&[&["--check"]])).unwrap();
    fx.restart(Some(IMAGE));
    assert!(fx.authority().attach_approvers(&[APPROVER]));
    let run = ready_run(&mut fx, "r1");
    no_human(&fx.answered(&run, "k1", &launch(&["--check"])));
    let approverp::Response::GrantListed(listed) =
        serve(&mut fx, APPROVER, &approverp::Request::GrantList)
    else {
        panic!("a listing")
    };
    assert!(
        !listed.grants.as_slice()[0].usable,
        "no verifier: not usable"
    );
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    // A row written past the registry -- `A2`, well-formed, every trigger
    // satisfied -- with evidence nobody vouched for: never honoured, even
    // with the fixture attached.
    let mut fx = grant_fixture();
    let mut stored = creation(&[&["--check"]]);
    stored.limits = GrantLimits::new(None, None).unwrap();
    let pred = stored.predicate.clone();
    let (activation, revision): (i64, String) = fx
        .db()
        .query_row(
            "SELECT id, policy_revision FROM activation ORDER BY id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let now = i64::try_from(fx.clock.now_ms()).unwrap();
    fx.db()
        .execute(
            "INSERT INTO standing_grant (grant_id, beneficiary, granted_by, channel, assurance, \
             presence_sha256, agent_profile, agent_profile_revision, workspace_id, rule_id, \
             scope, predicate_schema, predicate_sha256, predicate, max_taint, interactive_only, \
             activation_id, policy_revision, created_ms, not_after_ms, uses, state) VALUES \
             (?1, 'uid:1000', 'uid:2001', 'APPROVER_ENDPOINT', 'A2', ?2, 'operator', 1, 'ws', \
             ?3, 'executable_and_argv', 'direwolf.standing_grant.predicate.v1', ?4, ?5, 'NONE', \
             0, ?6, ?7, ?8, ?9, 0, 'OPEN')",
            rusqlite::params![
                "f".repeat(64),
                "9".repeat(64),
                RULE,
                pred.hash().to_hex(),
                pred.canonical_bytes(),
                activation,
                revision,
                now,
                now + 1_000_000,
            ],
        )
        .unwrap();
    let run = ready_run(&mut fx, "r1");
    no_human(&fx.answered(&run, "k1", &launch(&["--check"])));
    assert_eq!(fx.count("SELECT count(*) FROM standing_grant_use"), 0);
    // A row whose predicate does not hash to its digest is the store's
    // fault: never shown, never honoured.
    fx.db()
        .execute(
            "INSERT INTO standing_grant (grant_id, beneficiary, granted_by, channel, assurance, \
             presence_sha256, agent_profile, agent_profile_revision, workspace_id, rule_id, \
             scope, predicate_schema, predicate_sha256, predicate, max_taint, interactive_only, \
             activation_id, policy_revision, created_ms, not_after_ms, uses, state) VALUES \
             (?1, 'uid:1000', 'uid:2001', 'APPROVER_ENDPOINT', 'A2', ?2, 'operator', 1, 'ws', \
             ?3, 'executable_and_argv', 'direwolf.standing_grant.predicate.v1', ?4, ?5, 'NONE', \
             0, ?6, ?7, ?8, ?9, 0, 'OPEN')",
            rusqlite::params![
                "d".repeat(64),
                "9".repeat(64),
                RULE,
                "8".repeat(64),
                pred.canonical_bytes(),
                activation,
                revision,
                now,
                now + 1_000_000,
            ],
        )
        .unwrap();
    assert!(
        fx.authority()
            .serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &approverp::Request::GrantList
            )
            .is_err(),
        "a tampered predicate is never shown"
    );
    grant_evidence(
        "stored-a2-label-not-evidence",
        "structural",
        "unverified-row-never-honoured",
    );
}

// ---------------------------------------------------------------------------
// The database's own refusals, on a real store.
// ---------------------------------------------------------------------------

#[test]
fn m6_4_the_grant_tables_refuse_what_no_guard_would_write() {
    let mut fx = grant_fixture();
    let mut asked = creation(&[&["--check"]]);
    asked.limits = GrantLimits::new(Some(5), None).unwrap();
    let grant = create(&mut fx, &asked).unwrap();
    let run = ready_run(&mut fx, "r1");
    assert!(ran_ok(&fx.ran(&run, "k1", &launch(&["--check"]))));
    // A settled intent of the run that spent nothing: an allowed launch.
    assert!(ran_ok(&fx.ran(&run, "w2", &call(HYGIENIC, &[]))));
    let db = fx.db();
    let spare: String = db
        .query_row(
            "SELECT invocation_id FROM workload WHERE invocation_id NOT IN \
             (SELECT invocation_id FROM standing_grant_use)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let spent: String = db
        .query_row("SELECT invocation_id FROM standing_grant_use", [], |row| {
            row.get(0)
        })
        .unwrap();
    let refused = |sql: &str| assert!(db.execute_batch(sql).is_err(), "{sql}");
    refused(&format!(
        "UPDATE standing_grant SET uses = 0 WHERE grant_id = '{grant}'"
    ));
    refused(&format!(
        "UPDATE standing_grant SET max_uses_total = 9 WHERE grant_id = '{grant}'"
    ));
    refused(&format!(
        "UPDATE standing_grant SET not_after_ms = not_after_ms + 1 WHERE grant_id = '{grant}'"
    ));
    refused(&format!(
        "UPDATE standing_grant SET beneficiary = 'uid:7' WHERE grant_id = '{grant}'"
    ));
    refused(&format!(
        "DELETE FROM standing_grant WHERE grant_id = '{grant}'"
    ));
    refused("DELETE FROM standing_grant_use");
    refused("UPDATE standing_grant_use SET seq = 9");
    // A refund: never.
    refused(&format!(
        "UPDATE standing_grant SET uses = uses - 1 WHERE grant_id = '{grant}'"
    ));
    let used_ms = fx.clock.now_ms();
    let day = used_ms / DAY_MS;
    let insert = |seq: i64, invocation: &str, day: u64, used_ms: u64| {
        format!(
            "INSERT INTO standing_grant_use (grant_id, seq, day, invocation_id, run_id, \
             action_sha256, used_ms) VALUES ('{grant}', {seq}, {day}, '{invocation}', '{}', \
             '{}', {used_ms})",
            run.as_str(),
            "a".repeat(64)
        )
    };
    // Each a valid use but for one thing. On a settled intent -- its run's,
    // unspent, every other member in order: refused for want of a
    // `LAUNCHING` intent alone.
    refused(&insert(2, &spare, day, used_ms));
    // Out of sequence; on an intent the grant already spent; a day that is
    // not its instant's.
    refused(&insert(3, &spare, day, used_ms));
    refused(&insert(2, &spent, day, used_ms));
    refused(&insert(2, &spare, day + 5, used_ms));
    // An approval use on the intent the grant spent: one invocation, one
    // authority.
    refused(&format!(
        "INSERT INTO approval_use (approval_id, seq, invocation_id, run_id, action_sha256, \
         used_ms) VALUES ('{}', 1, '{spent}', '{}', '{}', {used_ms})",
        "e".repeat(64),
        run.as_str(),
        "a".repeat(64)
    ));
    // A grant written open with a use, or ended, or revoked by nobody.
    refused(&format!(
        "UPDATE standing_grant SET state = 'REVOKED', ended_ms = {used_ms}, \
         ended_reason = 'REVOKED_BY_GRANTOR' WHERE grant_id = '{grant}'"
    ));
    assert_eq!(grant_row(&fx, &grant), (1, "OPEN".to_owned()));
    grant_evidence("database-refusals", "component", "no-refund-no-rewrite");
}

/// The grant rule and an ordinary `exact_action` approval of another
/// executable, with no unattended postcondition: one run can hold both an
/// open approval and an open grant.
fn both_authorities_policy() -> PolicySet {
    PolicySet {
        profile: "m64b".to_owned(),
        sources: vec![PolicySource {
            name: "m64b.toml".to_owned(),
            text: format!(
                r#"schema_version = 1

[meta]
name = "m64b"

[[rule]]
id = "{RULE}"
effect = "REQUIRE_APPROVAL"
reason = "UNKNOWN_EXECUTABLE"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["fixture"]
approval.scope = "executable_and_argv"
approval.ttl = "1h"
approval.max_uses = 20

[[rule]]
id = "approve-capped"
effect = "REQUIRE_APPROVAL"
reason = "UNKNOWN_EXECUTABLE"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["capped"]
approval.scope = "exact_action"
approval.ttl = "1h"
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
            ),
        }],
    }
}

/// Each of schema 17's use conditions, refused alone: every other member of
/// the statement valid -- a `LAUNCHING` intent of the run, the grant open,
/// the approval open -- and the same statement taken once the one condition
/// holds. Inside transactions that are rolled back: nothing of it remains.
#[allow(clippy::too_many_lines)]
#[test]
fn m6_4_the_database_takes_each_use_in_sequence_within_its_day_and_one_authority() {
    let mut fx = grant_fixture_with(both_authorities_policy(), None);
    let mut asked = creation(&[&["--check"]]);
    asked.life_ms = 3 * DAY_MS;
    asked.limits = GrantLimits::new(Some(5), Some(1)).unwrap();
    let grant = create(&mut fx, &asked).unwrap();
    let run = ready_run(&mut fx, "r1");
    // An ordinary approval of the run: requested, granted, not spent.
    let (_, reason, _) = denied(&fx.answered(&run, "c0", &call(CAPPED, &["--check"])));
    assert_eq!(reason, ProcessDecisionReason::ApprovalRequired);
    let request = fx.one("SELECT request_id FROM approval_request WHERE state = 'PENDING'");
    let binding = fx.one("SELECT binding_sha256 FROM approval_request WHERE state = 'PENDING'");
    let decided = serve(
        &mut fx,
        APPROVER,
        &approverp::Request::Decide {
            request_id: approverp::RequestId::new(&request).unwrap(),
            binding_sha256: approverp::Digest::new(&binding).unwrap(),
            decision: approverp::Verdict::Approve,
        },
    );
    assert!(
        matches!(decided, approverp::Response::Decided(_)),
        "{decided:?}"
    );
    let approval = fx.one("SELECT approval_id FROM approval WHERE state = 'OPEN'");
    // A settled intent of the run to copy: an allowed launch, spending nothing.
    assert!(ran_ok(&fx.ran(&run, "w1", &call(HYGIENIC, &[]))));
    let settled = fx.one("SELECT invocation_id FROM workload");
    let now = fx.clock.now_ms();
    let db = fx.db();
    let ok = |sql: &str| {
        db.execute_batch(sql)
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
    };
    let refused = |sql: &str| assert!(db.execute_batch(sql).is_err(), "{sql}");
    let id = |n: u32| format!("inv_{n:026}");
    // A `LAUNCHING` intent of the run, raw: the shape every use below needs.
    let intent = |n: u32| {
        format!(
            "INSERT INTO workload (invocation_id, run_id, environment_id, idempotency_key, \
             request_digest, executable_path, executable_sha256, arg_count, argv_sha256, \
             stream_limit, wall_clock_s, incarnation, state, intent_ms) \
             SELECT '{}', run_id, environment_id, 'raw-{n}', request_digest, executable_path, \
             executable_sha256, arg_count, argv_sha256, stream_limit, wall_clock_s, \
             incarnation, 'LAUNCHING', intent_ms FROM workload WHERE invocation_id = '{settled}'",
            id(n)
        )
    };
    let settle = |n: u32| {
        format!(
            "UPDATE workload SET state = 'FAILED', failure = 'RAW', ended_ms = {now} \
             WHERE invocation_id = '{}'",
            id(n)
        )
    };
    let grant_use = |seq: i64, n: u32, used_ms: u64| {
        format!(
            "INSERT INTO standing_grant_use (grant_id, seq, day, invocation_id, run_id, \
             action_sha256, used_ms) VALUES ('{grant}', {seq}, {}, '{}', '{}', '{}', {used_ms})",
            used_ms / DAY_MS,
            id(n),
            run.as_str(),
            "a".repeat(64)
        )
    };
    let approval_use = |n: u32| {
        format!(
            "INSERT INTO approval_use (approval_id, seq, invocation_id, run_id, action_sha256, \
             used_ms) VALUES ('{approval}', 1, '{}', '{}', '{binding}', {now})",
            id(n),
            run.as_str()
        )
    };

    // 1. In sequence: a use numbered past the next is refused; the next is
    //    taken. 2. Within its day: the day's one use spent, a second that day
    //    is refused on a fresh intent, and taken the next day.
    ok("BEGIN");
    ok(&intent(1));
    refused(&grant_use(2, 1, now));
    ok(&grant_use(1, 1, now));
    ok(&settle(1));
    ok(&intent(2));
    refused(&grant_use(2, 2, now));
    ok(&grant_use(2, 2, now + DAY_MS));
    ok("ROLLBACK");
    // 3. One authority per invocation, in either order: an approval spent
    //    on an intent leaves no grant use for it, and a grant's use leaves no
    //    approval use.
    ok("BEGIN");
    ok(&intent(3));
    ok(&approval_use(3));
    refused(&grant_use(1, 3, now));
    ok("ROLLBACK");
    ok("BEGIN");
    ok(&intent(4));
    ok(&grant_use(1, 4, now));
    refused(&approval_use(4));
    ok("ROLLBACK");
    drop(db);
    // Nothing of it remains.
    assert_eq!(grant_row(&fx, &grant), (0, "OPEN".to_owned()));
    assert_eq!(fx.count("SELECT count(*) FROM approval_use"), 0);
    assert_eq!(fx.one("SELECT state FROM approval"), "OPEN");
    assert_eq!(
        fx.count("SELECT count(*) FROM workload WHERE state = 'LAUNCHING'"),
        0
    );
    grant_evidence(
        "database-sequence-day-and-one-authority",
        "component",
        "each-condition-refused-alone",
    );
}

// ---------------------------------------------------------------------------
// M6.4: real-process crash children (`make standing-grant-crash-evidence`).
// ---------------------------------------------------------------------------

/// What a crash case does before its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantScenario {
    /// The presence fixture's creation.
    Create,
    /// A launch spending the grant's use with its intent.
    Use,
    /// The grantor's revocation at the endpoint.
    Revoke,
    /// A start that activates policy B, fencing the grant.
    Fence,
    /// A start that migrates a schema-16 store.
    Migration,
}

/// One real-process crash case.
#[derive(Debug, Clone, Copy)]
struct GrantCrash {
    name: &'static str,
    scenario: GrantScenario,
    point: CrashPoint,
    marker: Option<CrashPoint>,
    durable: bool,
}

const fn case(
    name: &'static str,
    scenario: GrantScenario,
    point: CrashPoint,
    marker: Option<CrashPoint>,
    durable: bool,
) -> GrantCrash {
    GrantCrash {
        name,
        scenario,
        point,
        marker,
        durable,
    }
}

/// Every case, in the supervisor's order (`scripts/dw.py`'s
/// `GRANT_CRASH_CASES` is this table).
const GRANT_CRASHES: [GrantCrash; 20] = {
    use CrashPoint as P;
    use GrantScenario as S;
    [
        case(
            "create-before-insert",
            S::Create,
            P::GrantBeforeCreate,
            None,
            false,
        ),
        case(
            "create-before-commit",
            S::Create,
            P::BeforeCommit,
            Some(P::GrantBeforeCreate),
            false,
        ),
        case(
            "create-after-commit",
            S::Create,
            P::AfterCommitBeforeAudit,
            Some(P::GrantBeforeCreate),
            true,
        ),
        case(
            "create-mid-audit-record",
            S::Create,
            P::MidAuditRecord,
            Some(P::GrantBeforeCreate),
            true,
        ),
        case(
            "create-audit-synced-not-marked",
            S::Create,
            P::AfterAuditSyncBeforeMark,
            Some(P::GrantBeforeCreate),
            true,
        ),
        case(
            "use-after-intent-before-use",
            S::Use,
            P::GrantBeforeUse,
            None,
            false,
        ),
        case(
            "use-before-commit",
            S::Use,
            P::BeforeCommit,
            Some(P::GrantBeforeUse),
            false,
        ),
        case(
            "use-after-commit",
            S::Use,
            P::AfterCommitBeforeAudit,
            Some(P::GrantBeforeUse),
            true,
        ),
        case(
            "use-mid-audit-record",
            S::Use,
            P::MidAuditRecord,
            Some(P::GrantBeforeUse),
            true,
        ),
        case(
            "use-before-dispatch",
            S::Use,
            P::WorkloadAfterIntent,
            Some(P::GrantBeforeUse),
            true,
        ),
        case(
            "revoke-before-end",
            S::Revoke,
            P::GrantBeforeRevoke,
            None,
            false,
        ),
        case(
            "revoke-before-commit",
            S::Revoke,
            P::BeforeCommit,
            Some(P::GrantBeforeRevoke),
            false,
        ),
        case(
            "revoke-after-commit",
            S::Revoke,
            P::AfterCommitBeforeAudit,
            Some(P::GrantBeforeRevoke),
            true,
        ),
        case(
            "revoke-answer-lost",
            S::Revoke,
            P::AfterAuditMark,
            Some(P::GrantBeforeRevoke),
            true,
        ),
        case(
            "fence-before-end",
            S::Fence,
            P::GrantBeforeFence,
            None,
            false,
        ),
        case(
            "fence-before-commit",
            S::Fence,
            P::BeforeCommit,
            Some(P::GrantBeforeFence),
            false,
        ),
        case(
            "fence-after-commit",
            S::Fence,
            P::AfterCommitBeforeAudit,
            Some(P::GrantBeforeFence),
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
    ]
};

fn grant_crash_named(name: &str) -> GrantCrash {
    GRANT_CRASHES
        .iter()
        .copied()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no grant crash case {name}"))
}

/// A hook that does nothing until armed and, once armed and past `marker`
/// (if any), acts at `point`.
fn armed_hook(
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

/// The store's schema since M6.5.1 (ADR-0085, Proposed).
const GRANT_SCHEMA: i64 = 19;

/// The real-process crash child: builds its case in the supervisor's
/// directory, arms the window, and stands still there until the supervisor
/// ends it. Returning means the window was never reached, which fails.
#[test]
#[ignore = "a real-process crash child: started only by `make standing-grant-crash-evidence`"]
fn m6_4_crash_child() {
    let Some(assignment) = crate::crash_child::crash() else {
        return;
    };
    let case = grant_crash_named(&assignment.case);
    let reach = assignment.clone();
    let (hook, armed) = armed_hook(case.marker, case.point, move |at| reach.reached(at));
    let scratch = Scratch::kept(assignment.dir().to_owned());
    if case.scenario == GrantScenario::Migration {
        // A schema-16 store with a run on it -- schema 17 to 19's objects
        // dropped, nothing else -- then a start that migrates it.
        let mut fx = Fixture::with_declared_in(scratch, grant_policy(), None, DECLARED);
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
                 DROP TRIGGER approval_use_not_on_a_grants_intent; \
                 DROP TABLE standing_grant_use; DROP TABLE standing_grant; \
                 PRAGMA user_version = 16;",
            )
            .unwrap();
        armed.store(true, Ordering::SeqCst);
        fx.start(Some(hook));
        panic!("{}: the window was never reached", case.name);
    }
    let mut fx =
        Fixture::with_declared_in(scratch, grant_policy(), Some(Arc::clone(&hook)), DECLARED);
    attached(&mut fx);
    let mut asked = creation(&[&["--check"]]);
    asked.limits = GrantLimits::new(Some(2), None).unwrap();
    match case.scenario {
        GrantScenario::Create => {
            let presence = PresenceFixture::new(KEY).vouch(&asked);
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().create_standing_grant(&asked, &presence);
        }
        GrantScenario::Use => {
            create(&mut fx, &asked).unwrap();
            let run = ready_run(&mut fx, "r1");
            let caller = fx.caller.unwrap();
            let message = fx.message(
                &run,
                5,
                "direwolf.tool.invoke",
                Some("k1"),
                &format!(r#"{{"process_exec":{}}}"#, launch(&["--check"])),
            );
            armed.store(true, Ordering::SeqCst);
            if let Ok(Dispatched::Parked(mut parked)) =
                fx.authority().dispatch_parkable(&caller, &message)
            {
                for _ in 0..100 {
                    let _ = fx.authority().resume(&mut parked);
                }
            }
        }
        GrantScenario::Revoke => {
            let grant = create(&mut fx, &asked).unwrap();
            let predicate = predicate_of(&fx, &grant);
            armed.store(true, Ordering::SeqCst);
            let _ = fx.authority().serve_approver(
                ApproverPrincipal::kernel_reported(APPROVER),
                &revoke_request(&grant, &predicate),
            );
        }
        GrantScenario::Fence => {
            // The grant under policy A; then a start that activates policy B,
            // killed inside its activation transaction.
            create(&mut fx, &asked).unwrap();
            drop(fx.authority.take());
            fx.config = startup(policy_b(), DECLARED);
            armed.store(true, Ordering::SeqCst);
            fx.start(Some(hook));
        }
        GrantScenario::Migration => unreachable!("handled above"),
    }
    panic!("{}: the window was never reached", case.name);
}

/// What a crash left, read raw before anything writes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GrantLeft {
    version: i64,
    grants: i64,
    uses: i64,
    intents: i64,
    state: String,
    objects: i64,
}

fn grant_left_in(state: &std::path::Path) -> GrantLeft {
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
    let objects = count("SELECT count(*) FROM sqlite_schema WHERE name LIKE 'standing_grant%'");
    let of = |sql: &str| if version >= 17 { count(sql) } else { 0 };
    let state = if version >= 17 {
        db.query_row(
            "SELECT state FROM standing_grant ORDER BY created_ms LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap_or_else(|_| "none".to_owned())
    } else {
        "none".to_owned()
    };
    GrantLeft {
        version,
        grants: of("SELECT count(*) FROM standing_grant"),
        uses: of("SELECT count(*) FROM standing_grant_use"),
        intents: count("SELECT count(*) FROM workload"),
        state,
        objects,
    }
}

/// The recovery child: the files a killed crash child left, read raw first,
/// then a new incarnation on them; every invariant of the case asserted,
/// and its evidence line printed only after.
#[test]
#[ignore = "a real-process recovery child: started only by `make standing-grant-crash-evidence`"]
fn m6_4_recovery_child() {
    let Some(assignment) = crate::crash_child::recovery() else {
        return;
    };
    let case = grant_crash_named(&assignment.case);
    let state = assignment.dir().join("state");
    let left = grant_left_in(&state);
    let d = i64::from(case.durable);
    let name = case.name;
    // 1. What the dead process left.
    match case.scenario {
        GrantScenario::Migration => {
            if case.durable {
                assert_eq!(left.version, GRANT_SCHEMA, "{name}");
                assert!(left.objects > 0, "{name}");
            } else {
                assert_eq!(
                    (left.version, left.objects),
                    (16, 0),
                    "{name}: no partial schema"
                );
            }
            assert_eq!((left.grants, left.uses), (0, 0), "{name}: nothing granted");
        }
        GrantScenario::Create => {
            assert_eq!((left.grants, left.uses, left.intents), (d, 0, 0), "{name}");
        }
        GrantScenario::Use => {
            assert_eq!((left.grants, left.uses, left.intents), (1, d, d), "{name}");
            assert_eq!(left.state, "OPEN", "{name}");
        }
        GrantScenario::Revoke => {
            let state = if case.durable { "REVOKED" } else { "OPEN" };
            assert_eq!((left.grants, left.state.as_str()), (1, state), "{name}");
        }
        GrantScenario::Fence => {
            let state = if case.durable {
                "POLICY_INVALIDATED"
            } else {
                "OPEN"
            };
            assert_eq!((left.grants, left.state.as_str()), (1, state), "{name}");
        }
    }
    // 2. A new incarnation on those files, its clock earlier than the dead
    // process's last instant.
    let policy = if case.scenario == GrantScenario::Fence {
        policy_b()
    } else {
        grant_policy()
    };
    let mut fx = Fixture::reopen(
        Scratch::kept(assignment.dir().to_owned()),
        policy,
        START_MS + 2_000,
    );
    fx.attach(IMAGE);
    assert!(fx.authority().attach_approvers(&[APPROVER, OTHER_APPROVER]));
    assert!(
        fx.authority()
            .attach_presence_fixture(PresenceFixture::new(KEY))
    );
    fx.lease();
    crate::state::verify_audit_log(&state.join("audit.log")).unwrap();
    let compared = crate::state::verify_audit_against_store(&state).unwrap();
    assert_eq!(compared.pending(), 0, "{name}: nothing left pending");
    assert_eq!(compared.log_records, compared.store_head, "{name}");
    assert_eq!(compared.store_flushed, compared.store_head, "{name}");
    // 3. The case's own invariants: each lifecycle record once at most, no
    // end undone, nothing performed again.
    let once = |event: &str| usize::try_from(d).unwrap() == grant_events(&fx, event);
    let after = match case.scenario {
        GrantScenario::Migration => {
            assert_eq!(
                fx.count("SELECT count(*) FROM run"),
                1,
                "{name}: no record lost"
            );
            assert_eq!(fx.count("SELECT count(*) FROM standing_grant"), 0, "{name}");
            "none".to_owned()
        }
        GrantScenario::Create => {
            assert!(once("grant.created"), "{name}: audited once");
            if case.durable {
                let run = ready_run(&mut fx, "r9");
                assert!(ran_ok(&fx.ran(&run, "k9", &launch(&["--check"]))), "{name}");
            }
            fx.db()
                .query_row("SELECT state FROM standing_grant", [], |row| row.get(0))
                .unwrap_or_else(|_| "none".to_owned())
        }
        GrantScenario::Use => {
            assert!(once("grant.used"), "{name}: audited once");
            assert_eq!(
                fx.fake.asked_for("workload.start").len(),
                0,
                "{name}: nothing performed again"
            );
            if case.durable {
                let settled = fx.one("SELECT state FROM workload");
                assert!(
                    settled == "UNKNOWN" || settled == "COMPLETED",
                    "{name}: {settled}"
                );
            }
            assert_eq!(
                fx.count("SELECT count(*) FROM standing_grant_use"),
                d,
                "{name}: no use refunded or spent again"
            );
            fx.one("SELECT state FROM standing_grant")
        }
        GrantScenario::Revoke => {
            assert!(once("grant.revoked"), "{name}: audited once");
            let state = fx.one("SELECT state FROM standing_grant");
            assert_eq!(
                state,
                if case.durable { "REVOKED" } else { "OPEN" },
                "{name}: no end undone"
            );
            state
        }
        GrantScenario::Fence => {
            // The recovery's own start activated policy B: whichever process
            // committed the fence, it ended the grant once.
            assert_eq!(grant_events(&fx, "grant.policy_invalidated"), 1, "{name}");
            let state = fx.one("SELECT state FROM standing_grant");
            assert_eq!(state, "POLICY_INVALIDATED", "{name}: fenced for good");
            state
        }
    };
    println!(
        "GRANT-CRASH-EVIDENCE {{\"suite\":\"authority-standing-grant-crash\",\"case\":\"{name}\",\"point\":\"{}\",\"durable\":{},\"version\":{},\"grants\":{},\"uses\":{},\"intents\":{},\"left\":\"{}\",\"after\":\"{after}\",\"audit\":\"verified\",\"count\":1}}",
        case.point.letter(),
        case.durable,
        left.version,
        left.grants,
        left.uses,
        left.intents,
        left.state,
    );
}
