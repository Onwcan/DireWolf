//! M6.4: the positive half of standing grants -- creation, matching and use
//! -- **compiled into the authority's test builds only** ([ADR-0084] §12).
//!
//! Creating a standing grant is an A2 act (ADR-0078 §1) and no presence
//! factor exists (OD-3). So the one thing that could say a person was
//! present for a grant's creation -- a presence verifier -- is a test
//! fixture here, [`PresenceFixture`], and everything that would use its
//! verdict is compiled with it and nowhere else: [`VerifiedPresence`]'s
//! constructor, [`create`], [`consider`], [`consume`] and the attachment
//! [`Authority::attach_presence_fixture`]. A shipped build compiles none of
//! them (TX078; `make standing-grant-separation` reads the release
//! artifacts), so it has no way to make a grant, match one or spend one.
//!
//! The fixture models what a verifier must do, not how: it vouches for one
//! creation's canonical content with a digest keyed by a secret the test
//! chooses, and re-verifies a stored grant from its own columns at every
//! use. A row written past the registry -- `assurance = 'A2'` in a raw
//! insert -- carries no evidence the fixture vouched for, and is never
//! honoured. Everything else here is the registry's real logic on the real
//! store: the predicate, the limits, the clock, the conditions, the
//! ownership and approver checks, the database's own triggers.
//!
//! [ADR-0084]: ../../../../../docs/adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md

use dwk_proto::wire::id::{InvocationId, RunId};
use rusqlite::OptionalExtension as _;

use crate::policy::{self, ApprovalScopeKind, Effect, GrantCover};

use super::audit::{AuditEvent, Fields};
use super::binding::BoundEnvironment;
use super::digest::{self, DomainHash, Sha256Hash};
use super::error::AuthorityError;
use super::grants::{
    self, GrantAsked, GrantCandidate, GrantConditions, GrantConsidered, GrantLimits,
    GrantPredicate, GrantState, LifeError, MAX_GRANT_CANDIDATES, MAX_OPEN_GRANTS, Proposed, Stored,
};
use super::identity::AuthenticatedSubject;
use super::lease::to_sql;
use super::{Authority, CrashPoint, Work, approvals};

/// The fixture's own domain: what it vouches for is its digest of a
/// creation's canonical content, keyed by its secret.
const PRESENCE_FIXTURE: &str = "direwolf.test.standing_grant.presence.v1";

/// The test builds' stand-in for a presence factor's verifier.
#[derive(Debug)]
pub(crate) struct PresenceFixture {
    key: String,
}

/// What the presence fixture verified: one creation's content, and its
/// evidence. Made only by [`PresenceFixture::vouch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedPresence {
    content: Sha256Hash,
    evidence: Sha256Hash,
}

impl VerifiedPresence {
    /// The evidence's digest, as a grant records it.
    pub(crate) fn evidence(&self) -> String {
        self.evidence.to_hex()
    }
}

/// What a creation asks for: a grant's every member but its id, instant,
/// activation and uses -- the registry's.
#[derive(Debug, Clone)]
pub(crate) struct GrantCreation<'a> {
    pub(crate) beneficiary: u32,
    pub(crate) granted_by: u32,
    pub(crate) agent_profile: &'a str,
    pub(crate) agent_profile_revision: i64,
    pub(crate) workspace: &'a str,
    pub(crate) rule: &'a str,
    pub(crate) predicate: GrantPredicate,
    pub(crate) life_ms: u64,
    pub(crate) limits: GrantLimits,
    pub(crate) conditions: GrantConditions,
}

/// The canonical content a presence verification is over: every member a
/// creation fixes, in a fixed order -- the beneficiary, the grantor, the
/// profile and revision, the workspace, the rule, the predicate's digest,
/// the life, the limits and the conditions.
fn content(
    (beneficiary, granted_by): (&str, &str),
    (profile, revision): (&str, i64),
    (workspace, rule): (&str, &str),
    predicate_sha256: &str,
    life_ms: u64,
    limits: GrantLimits,
    conditions: GrantConditions,
) -> Sha256Hash {
    let limit = |n: Option<u32>| n.map_or(0, u64::from);
    DomainHash::new(PRESENCE_FIXTURE)
        .text("content")
        .text(beneficiary)
        .text(granted_by)
        .text(profile)
        .int(u64::try_from(revision).unwrap_or(0))
        .text(workspace)
        .text(rule)
        .text(predicate_sha256)
        .int(life_ms)
        .int(limit(limits.total()))
        .int(limit(limits.per_day()))
        .text(conditions.max_taint().as_str())
        .int(u64::from(conditions.interactive_only()))
        .finish()
}

fn creation_content(creation: &GrantCreation<'_>) -> Sha256Hash {
    content(
        (
            &AuthenticatedSubject::unix_uid(creation.beneficiary).storage_key(),
            &AuthenticatedSubject::unix_uid(creation.granted_by).storage_key(),
        ),
        (creation.agent_profile, creation.agent_profile_revision),
        (creation.workspace, creation.rule),
        &creation.predicate.hash().to_hex(),
        creation.life_ms,
        creation.limits,
        creation.conditions,
    )
}

fn stored_content(grant: &Stored) -> Sha256Hash {
    content(
        (&grant.beneficiary, &grant.granted_by),
        (&grant.agent_profile, grant.agent_profile_revision),
        (&grant.workspace_id, &grant.rule_id),
        &grant.predicate_sha256,
        grant.not_after_ms.saturating_sub(grant.created_ms),
        grant.limits,
        grant.conditions,
    )
}

impl PresenceFixture {
    /// A fixture keyed by `key`: what one key vouched for, another never
    /// re-verifies.
    pub(crate) fn new(key: &str) -> Self {
        Self {
            key: key.to_owned(),
        }
    }

    fn evidence(&self, content: &Sha256Hash) -> Sha256Hash {
        DomainHash::new(PRESENCE_FIXTURE)
            .text("evidence")
            .text(&self.key)
            .bytes(content.as_bytes())
            .finish()
    }

    /// Vouch that a person was present for `creation`, exactly as asked.
    pub(crate) fn vouch(&self, creation: &GrantCreation<'_>) -> VerifiedPresence {
        let content = creation_content(creation);
        VerifiedPresence {
            content,
            evidence: self.evidence(&content),
        }
    }

    fn accepts(&self, presence: &VerifiedPresence, content: &Sha256Hash) -> bool {
        presence.content == *content && presence.evidence == self.evidence(content)
    }

    /// Re-verify a stored grant's creation from its own columns.
    fn reverify(&self, grant: &Stored) -> bool {
        self.evidence(&stored_content(grant)).to_hex() == grant.presence_sha256
    }
}

/// Why a creation was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreateRefused {
    /// No presence verifier is attached.
    NoPresenceVerifier,
    /// The verification is not for this creation's content.
    PresenceMismatch,
    /// A kind that cannot be created now (ADR-0084 §4).
    UnsupportedScope,
    /// The approver is the beneficiary.
    SelfGrant,
    /// The grantor is not one of the operator's approvers.
    UnknownApprover,
    /// No such profile revision.
    UnknownProfile,
    /// The beneficiary is not an active principal of the profile or the
    /// workspace.
    NotAPrincipal,
    /// The rule is not a `REQUIRE_APPROVAL` of the predicate's kind in the
    /// active policy.
    UnknownRule,
    /// The life is refused.
    Life(LifeError),
    /// The store holds as many open grants as it may.
    TooManyOpen,
}

fn exists(
    work: &Work<'_>,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<bool, AuthorityError> {
    let found: Option<i64> =
        work.db(work.tx.query_row(sql, params, |row| row.get(0)).optional())?;
    Ok(found.is_some())
}

/// Whether `subject` is an active principal of the profile and the
/// workspace (ADR-0063).
fn principal_of(
    work: &Work<'_>,
    subject: &str,
    profile: &str,
    workspace: &str,
) -> Result<bool, AuthorityError> {
    Ok(exists(
        work,
        "SELECT 1 FROM profile_principal WHERE profile = ?1 AND subject = ?2 \
         AND revoked_ms IS NULL",
        rusqlite::params![profile, subject],
    )? && exists(
        work,
        "SELECT 1 FROM workspace_principal WHERE workspace_id = ?1 AND subject = ?2 \
         AND revoked_ms IS NULL",
        rusqlite::params![workspace, subject],
    )?)
}

/// Record a standing grant, with `presence` as its creation's verification
/// (ADR-0084 §2, §12). Every guard in this one transaction: a verifier
/// attached and the verification for exactly this content; a creatable
/// kind; never a self-grant; the grantor one of the operator's approvers;
/// the profile revision installed and the beneficiary an active principal
/// of it and of the workspace; the rule a `REQUIRE_APPROVAL` of the
/// predicate's kind in the active policy; the life within the cap on the
/// registry clock; room in the store. Then the row -- `OPEN`, unused, under
/// the active activation -- and `grant.created`.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written.
#[expect(
    clippy::too_many_lines,
    reason = "one transaction's guards, in the order ADR-0084 section 2 states them"
)]
pub(super) fn create(
    work: &mut Work<'_>,
    creation: &GrantCreation<'_>,
    presence: &VerifiedPresence,
) -> Result<Result<String, CreateRefused>, AuthorityError> {
    let refused = |why| Ok(Err(why));
    let Some(fixture) = work.shared.attachments.presence.get() else {
        return refused(CreateRefused::NoPresenceVerifier);
    };
    if !fixture.accepts(presence, &creation_content(creation)) {
        return refused(CreateRefused::PresenceMismatch);
    }
    if creation.predicate.scope().creatable().is_err() {
        return refused(CreateRefused::UnsupportedScope);
    }
    let beneficiary = AuthenticatedSubject::unix_uid(creation.beneficiary).storage_key();
    let granted_by = AuthenticatedSubject::unix_uid(creation.granted_by).storage_key();
    if beneficiary == granted_by {
        return refused(CreateRefused::SelfGrant);
    }
    if !approvals::approver_known(work, &granted_by) {
        return refused(CreateRefused::UnknownApprover);
    }
    if !exists(
        work,
        "SELECT 1 FROM agent_profile WHERE name = ?1 AND revision = ?2",
        rusqlite::params![creation.agent_profile, creation.agent_profile_revision],
    )? {
        return refused(CreateRefused::UnknownProfile);
    }
    if !principal_of(
        work,
        &beneficiary,
        creation.agent_profile,
        creation.workspace,
    )? {
        return refused(CreateRefused::NotAPrincipal);
    }
    let active = work.shared.active()?;
    let kind = creation.predicate.scope().kind();
    let rule_fits = active.compiled.rules().iter().any(|rule| {
        rule.id().as_str() == creation.rule
            && rule.effect() == Effect::RequireApproval
            && rule.approval().is_some_and(|spec| spec.scope() == kind)
    });
    if !rule_fits || kind != ApprovalScopeKind::ExecutableAndArgv {
        return refused(CreateRefused::UnknownRule);
    }
    let (activation, revision) = (active.activation_id, active.revision.to_hex());
    let now = approvals::advance(work)?;
    let not_after = match grants::not_after(now, creation.life_ms) {
        Ok(end) => end,
        Err(why) => return refused(CreateRefused::Life(why)),
    };
    let open: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM standing_grant WHERE state = 'OPEN'",
        [],
        |row| row.get(0),
    ))?;
    if open >= MAX_OPEN_GRANTS {
        return refused(CreateRefused::TooManyOpen);
    }
    let count: i64 =
        work.db(work
            .tx
            .query_row("SELECT count(*) FROM standing_grant", [], |row| row.get(0)))?;
    let predicate_sha256 = creation.predicate.hash().to_hex();
    let grant_id = DomainHash::new(digest::STANDING_GRANT)
        .text(&granted_by)
        .text(&beneficiary)
        .text(&predicate_sha256)
        .int(now)
        .int(u64::try_from(count).unwrap_or(u64::MAX))
        .finish()
        .to_hex();
    work.shared.crash(CrashPoint::GrantBeforeCreate)?;
    let limit = |n: Option<u32>| n.map(i64::from);
    work.db(work.tx.execute(
        "INSERT INTO standing_grant (grant_id, beneficiary, granted_by, channel, assurance, \
         presence_sha256, agent_profile, agent_profile_revision, workspace_id, rule_id, scope, \
         predicate_schema, predicate_sha256, predicate, max_taint, interactive_only, \
         activation_id, policy_revision, created_ms, not_after_ms, max_uses_total, \
         max_uses_per_day, uses, state) VALUES (?1, ?2, ?3, 'APPROVER_ENDPOINT', 'A2', ?4, ?5, \
         ?6, ?7, ?8, 'executable_and_argv', ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
         ?19, 0, 'OPEN')",
        rusqlite::params![
            grant_id,
            beneficiary,
            granted_by,
            presence.evidence(),
            creation.agent_profile,
            creation.agent_profile_revision,
            creation.workspace,
            creation.rule,
            grants::PREDICATE_SCHEMA,
            predicate_sha256,
            creation.predicate.canonical_bytes(),
            creation.conditions.max_taint().as_str(),
            i64::from(creation.conditions.interactive_only()),
            activation,
            revision,
            to_sql(now)?,
            to_sql(not_after)?,
            limit(creation.limits.total()),
            limit(creation.limits.per_day()),
        ],
    ))?;
    let Some(grant) = grants::stored(work, &grant_id)? else {
        return Err(AuthorityError::Invariant("a created grant was not stored"));
    };
    let fields = grants::identity_fields(&grant)
        .text("presence_sha256", presence.evidence())
        .int("created_ms", now)
        .int("not_after_ms", not_after)
        .maybe_int("max_uses_total", creation.limits.total().map(u64::from))
        .maybe_int("max_uses_per_day", creation.limits.per_day().map(u64::from))
        .text("max_taint", creation.conditions.max_taint().as_str())
        .flag("interactive_only", creation.conditions.interactive_only());
    work.audit(AuditEvent::GrantCreated, fields)?;
    Ok(Ok(grant_id))
}

/// The run a launch is for, as its record holds it.
struct RunFacts {
    subject: String,
    profile: String,
    revision: i64,
    activation: i64,
    workspace: String,
}

fn run_facts(work: &Work<'_>, run: &RunId) -> Result<Option<RunFacts>, AuthorityError> {
    let row: Option<(String, String, i64, i64, String, String)> = work.db(work
        .tx
        .query_row(
            "SELECT r.subject, r.agent_profile, r.agent_profile_revision, r.activation_id, \
             r.state, w.workspace_id FROM run r \
             JOIN session_workspace w ON w.session_id = r.session_id WHERE r.run_id = ?1",
            [run.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional())?;
    Ok(row.and_then(
        |(subject, profile, revision, activation, state, workspace)| {
            (state == "ACTIVE").then_some(RunFacts {
                subject,
                profile,
                revision,
                activation,
                workspace,
            })
        },
    ))
}

/// Every guard a grant must pass that the query's own equalities do not
/// already carry (ADR-0084 §10).
fn passes(
    work: &Work<'_>,
    grant: &Stored,
    asked: &GrantAsked<'_>,
    environment: &BoundEnvironment,
    (fixture, today): (&PresenceFixture, u64),
) -> Result<Option<u32>, AuthorityError> {
    let Ok(predicate) = GrantPredicate::decode(&grant.predicate, &grant.predicate_sha256) else {
        return Ok(None);
    };
    let proposed = Proposed::Exec {
        executable: asked.executable,
        argv: asked.args,
    };
    let uses_today = grants::uses_on(work, &grant.grant_id, today)?;
    let held = grant.activation_id == asked.active.activation_id
        && predicate.admits(&proposed, environment)
        && grant.granted_by != grant.beneficiary
        && approvals::approver_known(work, &grant.granted_by)
        && grant
            .conditions
            .hold(asked.context.taint(), asked.context.origin())
        && grant.limits.allows(grant.uses, uses_today)
        && principal_of(
            work,
            &grant.beneficiary,
            &grant.agent_profile,
            &grant.workspace_id,
        )?
        && fixture.reverify(grant);
    Ok(held.then_some(uses_today))
}

/// For one sandboxed launch, the standing grant it may spend, if one passes
/// every guard, and the open grants found past their life (ADR-0084 §10).
/// Read-only: [`grants::settle`] and [`consume`] write what this found, in
/// the same transaction.
///
/// `None` -- the launch decided as if no grant existed -- with no verifier
/// attached, no tenure, an unsatisfied capability or unkept obligation, an
/// A2 class, a phase-one rule that is not an `executable_and_argv`
/// `REQUIRE_APPROVAL`, no `READY` environment, a run not active or not the
/// caller's, or no open grant of the run's principal, profile revision,
/// workspace and rule at all.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read.
#[expect(
    clippy::too_many_lines,
    reason = "one transaction's guards, in the order ADR-0084 section 10 states them"
)]
pub(super) fn consider(
    work: &Work<'_>,
    asked: &GrantAsked<'_>,
) -> Result<Option<Box<GrantConsidered>>, AuthorityError> {
    let Some(fixture) = work.shared.attachments.presence.get() else {
        return Ok(None);
    };
    let Some(tenure) = asked.tenure else {
        return Ok(None);
    };
    if !asked.capability_satisfied
        || !asked.obligations_kept
        || approvals::required(asked.action, asked.injects_credential) != approvals::Assurance::A1
    {
        return Ok(None);
    }
    let Some(provisional) =
        policy::provisional(&asked.active.compiled, asked.action, asked.context)
    else {
        return Ok(None);
    };
    if provisional.approval.scope() != ApprovalScopeKind::ExecutableAndArgv {
        return Ok(None);
    }
    let (Some(level), Some(config)) = (asked.environment, work.shared.sandbox.get()) else {
        return Ok(None);
    };
    let Ok(environment) = BoundEnvironment::sandbox(config, &approvals::measured(level)) else {
        return Ok(None);
    };
    let Some(run) = run_facts(work, asked.run)? else {
        return Ok(None);
    };
    if run.subject != tenure.subject || run.activation != asked.active.activation_id {
        return Ok(None);
    }
    let now = approvals::clock(work)?;
    let today = grants::day(now);
    let sql = "SELECT grant_id FROM standing_grant WHERE beneficiary = ?1 \
               AND agent_profile = ?2 AND agent_profile_revision = ?3 \
               AND workspace_id = ?4 AND rule_id = ?5 AND state = 'OPEN' \
               ORDER BY created_ms, grant_id LIMIT ?6";
    let mut found = Vec::new();
    {
        let mut statement = work.db(work.tx.prepare(sql))?;
        let rows = work.db(statement.query_map(
            rusqlite::params![
                run.subject,
                run.profile,
                run.revision,
                run.workspace,
                provisional.rule.as_str(),
                MAX_GRANT_CANDIDATES
            ],
            |row| {
                let id: String = row.get(0)?;
                Ok(id)
            },
        ))?;
        for row in rows {
            found.push(work.db(row)?);
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    let fingerprint = grants::action_fingerprint(asked.executable, asked.args, &environment)?;
    let mut spendable = None;
    let mut stale = Vec::new();
    for id in found {
        let Some(grant) = grants::stored(work, &id)? else {
            continue;
        };
        if grant.state != GrantState::Open {
            continue;
        }
        if now >= grant.not_after_ms {
            stale.push(grant.grant_id);
            continue;
        }
        if spendable.is_some() {
            continue;
        }
        if let Some(uses_today) = passes(work, &grant, asked, &environment, (fixture, today))? {
            spendable = Some(GrantCandidate {
                seq: grant.uses.saturating_add(1),
                day: today,
                uses_today,
                rule: provisional.rule.clone(),
                action_sha256: fingerprint,
                grant: Box::new(grant),
            });
        }
    }
    let context = spendable.as_ref().map(|candidate| {
        asked
            .context
            .clone()
            .with_standing_grant(GrantCover::from_verified_grant(
                asked.action.clone(),
                candidate.rule.clone(),
                candidate.grant.grant_id.clone(),
            ))
    });
    Ok(Some(Box::new(GrantConsidered {
        context,
        spendable,
        stale,
    })))
}

/// Spend one use of the grant [`consider`] found, on the intent the launch
/// has just recorded -- in that intent's transaction, after it. The
/// database checks the grant open and inside its life, the use its next and
/// within its day, the run its beneficiary's under its profile revision,
/// workspace and activation, and the intent `LAUNCHING` and unspent by an
/// approval.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written, or a use the
/// database refuses -- which rolls the intent back with it.
pub(super) fn consume(
    work: &mut Work<'_>,
    considered: &GrantConsidered,
    run: &RunId,
    invocation: &InvocationId,
) -> Result<(), AuthorityError> {
    let Some(candidate) = &considered.spendable else {
        return Err(AuthorityError::Invariant(
            "a standing grant was consumed with nothing to spend",
        ));
    };
    let now = approvals::advance(work)?;
    work.shared.crash(CrashPoint::GrantBeforeUse)?;
    let day = grants::day(now);
    let grant = &candidate.grant;
    work.db(work.tx.execute(
        "INSERT INTO standing_grant_use (grant_id, seq, day, invocation_id, run_id, \
         action_sha256, used_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            grant.grant_id,
            candidate.seq,
            to_sql(day)?,
            invocation.as_str(),
            run.as_str(),
            candidate.action_sha256.to_hex(),
            to_sql(now)?,
        ],
    ))?;
    let today = grants::uses_on(work, &grant.grant_id, day)?;
    let fields: Fields = grants::identity_fields(grant)
        .int("use", u64::from(candidate.seq))
        .text("run_id", run.as_str())
        .text("invocation_id", invocation.as_str())
        .text("action_sha256", candidate.action_sha256.to_hex())
        .int("day", day)
        .int("uses_today", u64::from(today))
        .maybe_int("max_uses_total", grant.limits.total().map(u64::from))
        .maybe_int("max_uses_per_day", grant.limits.per_day().map(u64::from));
    work.audit(AuditEvent::GrantUsed, fields)
}

/// Whether this authority could honour `grant` now: a verifier attached
/// that re-verifies it, open, of the active activation, inside its life.
pub(super) fn honourable(work: &Work<'_>, grant: &Stored, now: u64, active: i64) -> bool {
    work.shared
        .attachments
        .presence
        .get()
        .is_some_and(|fixture| {
            grant.state == GrantState::Open
                && grant.activation_id == active
                && now < grant.not_after_ms
                && fixture.reverify(grant)
        })
}

impl Authority {
    /// Attach the presence fixture -- the test builds' stand-in for a
    /// verifier of a presence factor (ADR-0084 §12). **Test builds only**:
    /// no shipped build has this method, a fixture or a verifier.
    pub(crate) fn attach_presence_fixture(&self, fixture: PresenceFixture) -> bool {
        self.shared.attachments.presence.set(fixture).is_ok()
    }

    /// Record a standing grant ([`create`]), in one transaction. **Test
    /// builds only.**
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] for a store that cannot be written.
    pub(crate) fn create_standing_grant(
        &mut self,
        creation: &GrantCreation<'_>,
        presence: &VerifiedPresence,
    ) -> Result<Result<String, CreateRefused>, AuthorityError> {
        self.transact(|work| create(work, creation, presence))
    }
}
