//! M6.4 ([ADR-0084] §11, Proposed): where a standing grant enters policy
//! evaluation, and where it cannot.
//!
//! A cover is made here with the constructor only test builds compile -- the
//! registry's match is the state layer's, and is tested there. What these
//! tests hold is the evaluator's half: phase one never reads a grant; phase
//! two reads it only for the action and the primary rule the cover names;
//! the most a cover can do is keep a postcondition from narrowing
//! `REQUIRE_APPROVAL` -- never an `ALLOW`, never past a denying rule, the
//! egress ceiling or an unevaluable predicate.
//!
//! Each `GRANT-EVIDENCE` line follows the assertions before it
//! (`make standing-grant-evidence`).
//!
//! [ADR-0084]: ../../../../../docs/adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md

use super::action::{ArgvSafety, CanonicalAction, IpAddress};
use super::context::{GrantCover, Origin, PolicyContext, StandingGrantState, TaintLevel};
use super::effect::Effect;
use super::reason::Reason;
use super::rule::CompiledPolicy;
use super::testing::{
    anchors, executable_capability, interactive, on_host, sandboxed, scheduled,
    syntactic_capability,
};
use super::{ApprovalScopeKind, Decision, RuleId, compose, evaluate, load, profiles, provisional};

/// One line of the grant evidence, after its assertions.
fn grant_evidence(case: &str, level: &str, outcome: &str) {
    println!(
        "GRANT-EVIDENCE {{\"suite\":\"authority-standing-grant\",\"case\":\"{case}\",\"level\":\"{level}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

fn compiled(file: &str, text: &str) -> CompiledPolicy {
    let Ok(profile) = load(file, text) else {
        unreachable!("{file} loads")
    };
    let name = profile.name().clone();
    let Ok(policy) = compose(&name, &[profile]) else {
        unreachable!("{file} composes")
    };
    policy
}

fn balanced() -> CompiledPolicy {
    let Some((_, text)) = profiles::ALL
        .into_iter()
        .find(|(name, _)| *name == "balanced.toml")
    else {
        unreachable!("balanced is a shipped pack")
    };
    compiled("balanced.toml", text)
}

fn rule(id: &str) -> RuleId {
    let Some(rule) = RuleId::new(id) else {
        unreachable!("{id} is a rule id")
    };
    rule
}

/// A sandboxed launch of an executable `balanced` does not know: phase one
/// asks for an `executable_and_argv` approval (`approve-novel-exec`).
fn novel(fill: u8) -> CanonicalAction {
    sandboxed(executable_capability(
        "process.exec",
        &["usr", "bin", "curl"],
        fill,
    ))
    .with_argv_safety(ArgvSafety::Safe)
}

fn covered(context: PolicyContext, action: &CanonicalAction, primary: &str) -> PolicyContext {
    context.with_standing_grant(GrantCover::from_verified_grant(
        action.clone(),
        rule(primary),
        "fixture-grant".to_owned(),
    ))
}

#[track_caller]
fn decided(decision: &Decision, effect: Effect, rule: &str) {
    assert_eq!(
        (decision.effect(), decision.rule_id().as_str()),
        (effect, rule),
        "decision was:\n{decision}"
    );
}

#[test]
fn a_cover_keeps_only_its_own_actions_unattended_denial_from_narrowing() {
    let policy = balanced();
    let action = novel(0x22);
    // Without a grant, an unattended run's approval is narrowed to DENY.
    decided(
        &evaluate(&policy, &action, &scheduled()),
        Effect::Deny,
        "deny-approval-needed-when-unattended",
    );
    // A cover for this action and this primary rule: the postcondition is
    // suppressed, and the decision stays REQUIRE_APPROVAL -- never ALLOW.
    let decision = evaluate(
        &policy,
        &action,
        &covered(scheduled(), &action, "approve-novel-exec"),
    );
    decided(&decision, Effect::RequireApproval, "approve-novel-exec");
    assert!(decision.applied_postconditions().is_empty());
    assert_eq!(
        decision.approval().map(super::ApprovalSpec::scope),
        Some(ApprovalScopeKind::ExecutableAndArgv)
    );
    // A cover for another action -- another digest at the same path -- or
    // for another rule does nothing.
    for context in [
        covered(scheduled(), &novel(0x23), "approve-novel-exec"),
        covered(scheduled(), &action, "approve-workspace-delete"),
        covered(
            scheduled(),
            &on_host(executable_capability(
                "process.exec",
                &["usr", "bin", "curl"],
                0x22,
            )),
            "approve-novel-exec",
        ),
    ] {
        decided(
            &evaluate(&policy, &action, &context),
            Effect::Deny,
            "deny-approval-needed-when-unattended",
        );
    }
    grant_evidence(
        "cover-only-its-action-and-rule",
        "component",
        "require-approval-never-allow",
    );
}

/// A policy whose primary rules write `unless.standing_grant` both ways: a
/// denial a grant would skip, and an allowance only a grant would enable.
const PRIMARY_GRANT_RULES: &str = "schema_version = 1\n\n[meta]\nname = \"m64\"\n\n\
    [[rule]]\nid = \"deny-unless-granted\"\neffect = \"DENY\"\nreason = \"SENSITIVE_PATH\"\n\
    when.verb = \"process.exec\"\nwhen.executable_in = [\"curl\"]\nunless.standing_grant = true\n\n\
    [[rule]]\nid = \"allow-only-with-grant\"\neffect = \"ALLOW\"\n\
    when.verb = \"process.exec\"\nunless.standing_grant = false\n\n\
    [[rule]]\nid = \"approve-exec\"\neffect = \"REQUIRE_APPROVAL\"\nreason = \"UNKNOWN_EXECUTABLE\"\n\
    when.verb = \"process.exec\"\napproval.scope = \"executable_and_argv\"\n\
    approval.ttl = \"1h\"\napproval.max_uses = 20\n\n\
    [[rule]]\nid = \"default\"\neffect = \"DENY\"\nreason = \"NO_MATCHING_RULE\"\n";

#[test]
fn phase_one_never_reads_a_grant() {
    let policy = compiled("m64.toml", PRIMARY_GRANT_RULES);
    let curl = novel(0x22);
    // The denying rule a grant would skip still denies, whichever rule the
    // cover names.
    for primary in [
        "deny-unless-granted",
        "allow-only-with-grant",
        "approve-exec",
    ] {
        decided(
            &evaluate(&policy, &curl, &covered(interactive(), &curl, primary)),
            Effect::Deny,
            "deny-unless-granted",
        );
    }
    // The allowance only a grant would enable is never enabled: another
    // executable falls through it to the approval, cover or not.
    let other = sandboxed(executable_capability(
        "process.exec",
        &["usr", "bin", "ruff"],
        0x33,
    ));
    for primary in ["allow-only-with-grant", "approve-exec"] {
        decided(
            &evaluate(&policy, &other, &covered(interactive(), &other, primary)),
            Effect::RequireApproval,
            "approve-exec",
        );
    }
    decided(
        &evaluate(&policy, &other, &interactive()),
        Effect::RequireApproval,
        "approve-exec",
    );
    grant_evidence(
        "phase-one-grant-free",
        "component",
        "no-rule-skipped-or-enabled",
    );
}

#[test]
fn provisional_is_phase_one_alone() {
    let policy = balanced();
    let action = novel(0x22);
    for context in [interactive(), scheduled()] {
        let Some(found) = provisional(&policy, &action, &context) else {
            unreachable!("phase one asks for an approval")
        };
        assert_eq!(found.rule.as_str(), "approve-novel-exec");
        assert_eq!(found.approval.scope(), ApprovalScopeKind::ExecutableAndArgv);
    }
    // A rule that allows or denies offers nothing for a grant to answer.
    let known = sandboxed(executable_capability(
        "process.exec",
        &["usr", "bin", "git"],
        0x11,
    ))
    .with_argv_safety(ArgvSafety::Safe);
    assert!(provisional(&policy, &known, &interactive()).is_none());
    let strict = compiled("m64.toml", PRIMARY_GRANT_RULES);
    assert!(provisional(&strict, &action, &interactive()).is_none());
    grant_evidence("provisional-phase-one", "component", "rule-and-shape-only");
}

/// An operator policy that asks for approval of every HTTPS action, under
/// the unattended postcondition.
const NETWORK_APPROVAL: &str = "schema_version = 1\n\n[meta]\nname = \"net\"\n\n\
    [[rule]]\nid = \"approve-https\"\neffect = \"REQUIRE_APPROVAL\"\nreason = \"UNKNOWN_EXECUTABLE\"\n\
    when.verb = [\"network.https\"]\napproval.scope = \"host_and_methods\"\n\
    approval.ttl = \"1h\"\napproval.max_uses = 5\n\n\
    [[rule]]\nid = \"default\"\neffect = \"DENY\"\nreason = \"NO_MATCHING_RULE\"\n\n\
    [[postcondition]]\nid = \"deny-approval-needed-when-unattended\"\neffect = \"DENY\"\n\
    reason = \"NO_HUMAN_AVAILABLE\"\nwhen.provisional_effect = [\"REQUIRE_APPROVAL\"]\n\
    when.origin = [\"scheduled\", \"channel\", \"subagent\", \"api\"]\n\
    unless.standing_grant = true\n";

#[test]
fn a_cover_never_lifts_the_egress_ceiling() {
    let policy = compiled("net.toml", NETWORK_APPROVAL);
    let base = sandboxed(syntactic_capability("network.https:api.example.com:443"))
        .with_destination_ip(IpAddress::V4([93, 184, 216, 34]));
    for outside in [
        base.clone(),
        base.clone().with_destination_allowlisted(false),
    ] {
        let decision = evaluate(
            &policy,
            &outside,
            &covered(scheduled(), &outside, "approve-https"),
        );
        decided(&decision, Effect::Deny, "operator-egress-ceiling");
        assert_eq!(decision.reason(), Reason::OutsideEgressAllowlist);
    }
    // Inside the ceiling, the cover keeps the approval asked for: no ALLOW.
    let inside = base.with_destination_allowlisted(true);
    decided(
        &evaluate(
            &policy,
            &inside,
            &covered(scheduled(), &inside, "approve-https"),
        ),
        Effect::RequireApproval,
        "approve-https",
    );
    grant_evidence("egress-ceiling-preserved", "component", "deny-past-ceiling");
}

#[test]
fn no_context_any_caller_can_build_holds_a_grant() {
    // Every constructor and builder a caller outside the state layer's test
    // path has: none sets a standing grant.
    for origin in Origin::ALL {
        for taint in TaintLevel::ALL {
            let context = PolicyContext::new(origin, taint)
                .with_anchors(anchors())
                .with_taint_at_least(TaintLevel::None);
            assert_eq!(context.standing_grant(), &StandingGrantState::Unavailable);
            assert!(!context.standing_grant().is_held());
        }
    }
    // Every origin but `interactive` is still denied an approval without a
    // grant, as before M6.4.
    let policy = balanced();
    let action = novel(0x22);
    for origin in Origin::ALL.into_iter().filter(|o| !o.attended()) {
        let context = PolicyContext::new(origin, TaintLevel::None).with_anchors(anchors());
        let decision = evaluate(&policy, &action, &context);
        decided(
            &decision,
            Effect::Deny,
            "deny-approval-needed-when-unattended",
        );
        assert_eq!(decision.reason(), Reason::NoHumanAvailable);
    }
    grant_evidence(
        "unattended-denial-without-grant",
        "structural",
        "deny-every-unattended-origin",
    );
}
