//! M6.2: the kernel-owned approval registry ([ADR-0080], accepted) --
//! durable requests, the approvals decided on them, and each use, spent in
//! the transaction that records its effect's intent. M6.3 ([ADR-0081],
//! Proposed): the approver endpoint's three operations -- list, show,
//! decide -- answered here, the decision's binding echo checked in the
//! decision's own transaction. M6.3.1 ([ADR-0082], Proposed): a per-run
//! request rate, the repetition fault that ends a run on a binding's third
//! explicit denial, and the grantor's revocation at the endpoint.
//!
//! # What a registry row is, and is not
//!
//! A request records that a `REQUIRE_APPROVAL` decision was reached for one
//! canonical action, by its binding ([ADR-0079]). An approval records that an
//! authenticated approver granted one request, at an assurance level, for a
//! bounded life and use count. A use records that one use was spent, and on
//! which intent. None is authority by existing: a use is spent only when every
//! guard of [`consider`] holds inside the launch's own transaction, and the
//! database refuses a use that is not of an open, unexpired approval of its
//! own run, on its own intent.
//!
//! # Who may write
//!
//! | write | by | when |
//! |---|---|---|
//! | a request | [`request`] | a sandboxed launch denied `REQUIRE_APPROVAL`, at A1, exact action, with a `READY` environment, unless an approver has already denied its binding [`MAX_DENIALS_PER_BINDING`] times in its run, or the run has recorded [`MAX_REQUESTS_PER_WINDOW`] requests in the last [`REQUEST_RATE_WINDOW_MS`] (M6.3.1) |
//! | an approval or a denial | [`decide`] | M6.3: the approver endpoint's `approver.decide`, through [`decide_echoed`], from an approver the endpoint authenticated by the kernel's report; tests drive the state machine directly too |
//! | a run's end, its `REPETITION` fault | [`fault`] | M6.3.1: the denial that is its binding's third in the run, in the same transaction, under ADR-0064's ending section |
//! | a use | [`consume`] | the launch's intent transaction, after the intent |
//! | an end | [`expire`], [`revoke_granted`], [`revoke`], the use that exhausts it | an expiry observed; M6.3.1: its grantor's `approver.revoke`, under the ending section (the test seam [`revoke`] too); the last use |
//!
//! No DWKP operation reaches [`decide`] or a revocation. The approver set they
//! check against is attached once, at start, by the server's start-up from
//! the operator's `--approver-uid` ([`Authority::attach_approver_set`]), or
//! by a test ([`Authority::attach_approvers`], test builds only); without
//! one the set is empty, and no approval can be granted and none spent.
//! TX062's exemption names this module alone; TX068 keeps every other module
//! from writing the registry's tables.
//!
//! # The approver endpoint's operations (M6.3)
//!
//! [`Authority::serve_approver`] answers one `approver.list`, `approver.show`
//! or `approver.decide` for an [`ApproverPrincipal`] -- the uid the kernel
//! reported for a connection the endpoint authenticated before reading a
//! byte. Listing and showing read; a decision is one transaction that checks
//! the echoed binding hash against the stored request, then runs [`decide`]:
//! a request decided once, by an approver still in the set who is not its
//! requester, at A1 -- the level is this module's, never the client's. A
//! decision is not an effect: nothing runs until a later launch spends the
//! approval under every guard of [`consider`].
//!
//! # Fatigue and revocation (M6.3.1)
//!
//! Two bounds, kept apart. **The rate**: a run records at most
//! [`MAX_REQUESTS_PER_WINDOW`] requests in any rolling
//! [`REQUEST_RATE_WINDOW_MS`] of the registry's clock, every recorded request
//! counted whatever became of it -- checked in the request's own transaction,
//! so concurrent launches never pass it together. **Repetition**: the
//! decision that records a binding's [`MAX_DENIALS_PER_BINDING`]th explicit
//! denial in a run ends the run in the same transaction ([`fault`]) -- run
//! `REAPED`, a `run_fault` record, its environment's destruction begun.
//! Only a committed denial counts; an expiry never does.
//!
//! **Revocation** ([`revoke_granted`]) ends an `OPEN` approval at its
//! grantor's request -- the approver the kernel reported for the
//! connection, still in the set -- once; its uses stand. A fault and a
//! revocation are each an end of authority: [`Authority::serve_approver`]
//! enters ADR-0064's ending section before their transaction, and each asks
//! for that section ([`gate::Section::is_ending`]) or writes nothing.
//!
//! # Assurance (ADR-0078)
//!
//! [`required`] classifies the canonical action: the host environment,
//! `secret.use`, `fs.delete` and a launch that injects a credential are A2,
//! everything else A1. No presence factor exists, so an A2 class has no
//! request at all -- its `REQUIRE_APPROVAL` stays `DENY` -- and an approval at
//! A2 is never decided. Every route but the sandboxed `process.exec` decides
//! in `Environment::Host`, so in M6.2 only a sandboxed launch with no
//! credential can be approvable.
//!
//! # Standing grants (M6.4)
//!
//! [`Authority::serve_approver`] also answers the approver protocol's three
//! grant operations ([ADR-0084], Proposed), each in the registry's
//! transaction and through `state/grants.rs`: `grant.list` (the grants this
//! approver created), `grant.revoke` (by its grantor, under ADR-0064's
//! ending section, as `approver.revoke`), and `grant.create` -- refused
//! `ASSURANCE_UNAVAILABLE` before anything is read: creating a standing
//! grant is an A2 act and no presence factor exists. A grant shares this
//! registry's clock and gate, never its tables.
//!
//! [ADR-0080]: ../../../../../docs/adr/0080-the-approval-registry-durable-requests-and-atomic-consumption.md
//! [ADR-0084]: ../../../../../docs/adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md
//! [ADR-0079]: ../../../../../docs/adr/0079-the-approval-binding-v1-what-it-binds-and-how-it-is-encoded.md
//! [ADR-0081]: ../../../../../docs/adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md
//! [ADR-0082]: ../../../../../docs/adr/0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-and-the-grantors-revocation.md

#[cfg(unix)]
use dwk_proto::approverp;
use dwk_proto::brokerp::sandbox::AssuranceLevel;
use dwk_proto::wire::id::{InvocationId, RunId, SessionId};
use dwk_proto::wire::scalar::Epoch;
use rusqlite::OptionalExtension as _;

use crate::capability::ExecutableIdentity;
use crate::policy::{ApprovalScopeKind, CanonicalAction, Decision, Effect, Environment};
use crate::sandbox::{EffectiveAssurance, EnvironmentKind, Judgement, MeasuredAssurance};

use super::audit::{AuditEvent, Fields};
use super::binding::{
    ApprovalBinding, BindingInput, BoundArguments, BoundCredentials, BoundEnvironment,
    BoundResource, BoundScope, RunContext,
};
use super::digest::{self, DomainHash, Sha256Hash};
use super::environment;
use super::error::AuthorityError;
use super::gate;
use super::identity::AuthenticatedSubject;
use super::lease::{Teardown, to_sql};
use super::policy_state::ActiveAuthority;
use super::{Authority, CrashPoint, Work};

/// The most pending requests one run may hold: a run that asks for more is
/// denied, as it was before M6.2, and records nothing.
pub(crate) const MAX_PENDING_PER_RUN: i64 = 16;

/// The most pending requests a store holds across every run.
pub(crate) const MAX_PENDING: i64 = 1024;

/// How long a request waits for a decision: the rule's TTL, and never more
/// than this. No decision in the window is no execution (APPROVALS.md §8).
pub(crate) const MAX_REQUEST_WINDOW_MS: u64 = 10 * 60 * 1000;

/// How many explicit denials of one binding a run may draw (M6.3, ADR-0081
/// §14; M6.3.1, ADR-0082 §4, APPROVALS.md §8): the decision that records
/// the last of them ends the run -- the `REPETITION` fault -- so no approver
/// sees the same request a fourth time. Only a committed denial counts -- an
/// expiry, a run's end, an unattended window never do. Schema 16's
/// `run_fault` states the same number.
pub(crate) const MAX_DENIALS_PER_BINDING: i64 = 3;

/// The most requests one run records in any [`REQUEST_RATE_WINDOW_MS`]
/// (M6.3.1, ADR-0082 §2), whatever they bind and whatever became of them: an
/// answer or an expiry frees nothing. A constant of the authority: nothing
/// configures, raises, disables or resets it.
pub(crate) const MAX_REQUESTS_PER_WINDOW: i64 = 16;

/// The rolling window [`MAX_REQUESTS_PER_WINDOW`] counts in, on the
/// registry's clock: a request recorded at `t` counts at every `now` with
/// `t <= now < t + REQUEST_RATE_WINDOW_MS`.
pub(crate) const REQUEST_RATE_WINDOW_MS: u64 = 60 * 1000;

/// The most approvers one authority attaches: the operator's set
/// (`--approver-uid`, at most [`crate::server::MAX_APPROVER_UIDS`]).
pub(crate) const MAX_APPROVERS: usize = 16;

/// The one channel a local approval arrives on (ADR-0077 OD-1).
const CHANNEL: &str = "APPROVER_ENDPOINT";

/// An assurance level (ADR-0077 §3). There is no A0: it is never enough,
/// so it is not a value a decision can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Assurance {
    /// A dedicated approver account answered.
    A1,
    /// A1 and a presence factor the authority verified. None exists in M6.
    A2,
}

impl Assurance {
    /// The stored spelling.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::A1 => "A1",
            Self::A2 => "A2",
        }
    }
}

/// The level an action needs (ADR-0078 §1): A2 for the host environment,
/// `secret.use`, `fs.delete` and a launch that injects a credential (whose
/// injection is a `secret.use`); A1 for everything else. A policy may only
/// raise it.
pub(crate) fn required(action: &CanonicalAction, injects_credential: bool) -> Assurance {
    let verb = action.capability().verb().to_string();
    if *action.environment() == Environment::Host
        || injects_credential
        || verb == "secret.use"
        || verb == "fs.delete"
    {
        Assurance::A2
    } else {
        Assurance::A1
    }
}

/// Whether an assurance level can be verified at all (ADR-0078 §2, OD-3):
/// A1 by the approver endpoint ([`decide`]); A2 never -- it needs a presence
/// factor the authority verifies over the binding, and none exists in M6. So
/// nothing at A2 is asked for, granted or spent, whatever a policy, a stored
/// label, a standing grant, a budget or an operator's flag says. The one
/// place this is decided: the host `process.exec` floor asks it (M6.6,
/// ADR-0086), and no route may verify A2 elsewhere.
pub(crate) const fn available(level: Assurance) -> bool {
    matches!(level, Assurance::A1)
}

/// Who asks, as the public route authenticated them: the caller's subject,
/// session and lease tenure (its epoch and the holder's incarnation).
#[derive(Debug, Clone, Copy)]
pub(super) struct Tenure<'a> {
    pub(super) subject: &'a str,
    pub(super) session: &'a SessionId,
    pub(super) epoch: Epoch,
    pub(super) incarnation: u64,
}

/// A sandboxed launch's facts, as the workload route decided them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Asked<'a> {
    pub(super) run: &'a RunId,
    pub(super) action: &'a CanonicalAction,
    pub(super) decision: &'a Decision,
    pub(super) capability_satisfied: bool,
    pub(super) obligations_kept: bool,
    pub(super) injects_credential: bool,
    pub(super) executable: &'a ExecutableIdentity,
    pub(super) args: &'a [String],
    pub(super) key: &'a str,
    /// The run's `READY` environment's measured, effective level, if it has
    /// one: the binding names the environment as measured.
    pub(super) environment: Option<AssuranceLevel>,
    pub(super) tenure: Option<Tenure<'a>>,
    pub(super) active: &'a ActiveAuthority,
}

/// An approval whose every guard held, in the launch's own transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    approval_id: String,
    request_id: String,
    approver: String,
    seq: i64,
    max_uses: i64,
}

/// What the registry found for one approvable launch.
#[derive(Debug, Clone)]
pub(super) struct Considered {
    binding: ApprovalBinding,
    run: RunId,
    subject: String,
    session: SessionId,
    epoch: u64,
    incarnation: u64,
    key: String,
    ttl_s: u32,
    max_uses: u32,
    rule_id: String,
    policy_revision: Sha256Hash,
    /// The approval this launch may spend, if one passes every guard.
    pub(super) spendable: Option<Candidate>,
    /// Open approvals of this binding past their life: ended `EXPIRED`.
    stale: Vec<String>,
    /// An open approval this call's key was requested for, under another
    /// binding: the world, the run or the call changed since.
    drift: Option<String>,
}

impl Considered {
    /// Whether the launch is approved: an approval passed every guard.
    pub(super) const fn approved(&self) -> bool {
        self.spendable.is_some()
    }
}

/// The registry's clock: the authority's, never below the highest instant
/// any registry transaction has recorded -- so an instant once passed is not
/// current again after the host clock moves back.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read.
pub(super) fn clock(work: &Work<'_>) -> Result<u64, AuthorityError> {
    let high: i64 = work.db(work.tx.query_row(
        "SELECT high_water_ms FROM approval_clock WHERE singleton = 1",
        [],
        |row| row.get(0),
    ))?;
    let high = u64::try_from(high)
        .map_err(|_| AuthorityError::Invariant("the approval clock is negative"))?;
    Ok(work.now.max(high))
}

/// [`clock`], recorded: the high-water mark rises to it. The standing-grant
/// registry (M6.4, ADR-0084 §6) reads and raises the same mark: one clock.
pub(super) fn advance(work: &Work<'_>) -> Result<u64, AuthorityError> {
    let now = clock(work)?;
    work.db(work.tx.execute(
        "UPDATE approval_clock SET high_water_ms = ?1 WHERE singleton = 1 AND high_water_ms < ?1",
        [to_sql(now)?],
    ))?;
    Ok(now)
}

/// A judgement that a `READY` environment's effective level stands for: it
/// was measured usable, or it would not be `READY`.
pub(super) fn measured(level: AssuranceLevel) -> Judgement {
    let declared = EnvironmentKind::Oci.declared();
    let measured = MeasuredAssurance(level);
    Judgement {
        declared,
        measured,
        effective: EffectiveAssurance::of(declared, measured),
        failed: Vec::new(),
        unobservable: Vec::new(),
    }
}

/// Whether `subject` is one of the approvers attached to this authority.
pub(super) fn approver_known(work: &Work<'_>, subject: &str) -> bool {
    work.shared.attachments.approvers.get().is_some_and(|set| {
        set.iter()
            .any(|uid| AuthenticatedSubject::unix_uid(*uid).storage_key() == subject)
    })
}

/// One open approval of a binding, with its request.
#[derive(Debug, Clone)]
struct Open {
    approval_id: String,
    request_id: String,
    approver: String,
    assurance: String,
    not_after: u64,
    uses: i64,
    max_uses: i64,
    requester: String,
    session: String,
    epoch: u64,
    incarnation: u64,
    policy_revision: String,
    binding: Vec<u8>,
    assurance_required: String,
}

fn opened(work: &Work<'_>, run: &RunId, hash: &str) -> Result<Vec<Open>, AuthorityError> {
    let mut statement = work.db(work.tx.prepare(
        "SELECT a.approval_id, a.request_id, a.approver, a.assurance, a.not_after_ms, a.uses, \
         a.max_uses, r.requester, r.session_id, r.epoch, r.incarnation, r.policy_revision, \
         r.binding, r.assurance_required FROM approval a \
         JOIN approval_request r ON r.request_id = a.request_id \
         WHERE r.run_id = ?1 AND r.binding_sha256 = ?2 AND a.state = 'OPEN' \
         ORDER BY a.granted_ms, a.approval_id",
    ))?;
    let rows = work.db(
        statement.query_map(rusqlite::params![run.as_str(), hash], |row| {
            Ok((
                (
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ),
                (
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, i64>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, Vec<u8>>(12)?,
                    row.get::<_, String>(13)?,
                ),
            ))
        }),
    )?;
    let malformed = || AuthorityError::Invariant("a stored approval is malformed");
    let mut out = Vec::new();
    for row in rows {
        let (
            (approval_id, request_id, approver, assurance, not_after, uses, max_uses),
            (requester, session, epoch, incarnation, policy_revision, binding, assurance_required),
        ) = work.db(row)?;
        out.push(Open {
            approval_id,
            request_id,
            approver,
            assurance,
            not_after: u64::try_from(not_after).map_err(|_| malformed())?,
            uses,
            max_uses,
            requester,
            session,
            epoch: u64::try_from(epoch).map_err(|_| malformed())?,
            incarnation: u64::try_from(incarnation).map_err(|_| malformed())?,
            policy_revision,
            binding,
            assurance_required,
        });
    }
    Ok(out)
}

/// Every guard a use must pass that the binding's equality does not already
/// carry (ADR-0079 §8): the requester, session and tenure; the policy
/// revision; the binding itself, byte for byte; the approver, still one of
/// the operator's and never the requester; the assurance; a use left.
fn passes(open: &Open, canonical: &[u8], tenure: &Tenure<'_>, revision: &str) -> bool {
    open.requester == tenure.subject
        && open.session == tenure.session.as_str()
        && open.epoch == tenure.epoch.get()
        && open.incarnation == tenure.incarnation
        && open.policy_revision == revision
        && open.binding.as_slice() == canonical
        && open.approver != open.requester
        && open.assurance == Assurance::A1.as_str()
        && open.assurance_required == Assurance::A1.as_str()
        && open.uses < open.max_uses
}

/// For one sandboxed launch, whether it is approvable at all and, if so,
/// its binding and the approval it may spend. Read-only: [`settle`],
/// [`request`] and [`consume`] write what this found, in the same
/// transaction.
///
/// `None` -- no request and no spend, the launch decided as it was before
/// M6.2 -- for an in-process launch, a decision that is not
/// `REQUIRE_APPROVAL`, a missing capability, an obligation the route does not
/// keep, an A2 class, a scope other than `exact_action`, a run with no
/// `READY` environment, a run that is not active, or a binding that cannot be
/// built.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read.
pub(super) fn consider(
    work: &Work<'_>,
    asked: &Asked<'_>,
) -> Result<Option<Box<Considered>>, AuthorityError> {
    let Some(tenure) = asked.tenure else {
        return Ok(None);
    };
    if asked.decision.effect() != Effect::RequireApproval
        || !asked.capability_satisfied
        || !asked.obligations_kept
        || required(asked.action, asked.injects_credential) != Assurance::A1
    {
        return Ok(None);
    }
    let Some(spec) = asked.decision.approval() else {
        return Ok(None);
    };
    if spec.scope() != ApprovalScopeKind::ExactAction {
        return Ok(None);
    }
    let (Some(level), Some(config)) = (asked.environment, work.shared.sandbox.get()) else {
        return Ok(None);
    };
    let Ok(environment) = BoundEnvironment::sandbox(config, &measured(level)) else {
        return Ok(None);
    };
    let Ok(run) = RunContext::load(work, asked.run)? else {
        return Ok(None);
    };
    let args: Vec<&str> = asked.args.iter().map(String::as_str).collect();
    let Ok(arguments) = BoundArguments::argv(&args) else {
        return Ok(None);
    };
    let Ok(binding) = ApprovalBinding::new(&BindingInput {
        action: asked.action,
        decision: asked.decision,
        obligations_kept: asked.obligations_kept,
        run: &run,
        environment: &environment,
        resource: &BoundResource::executable(asked.executable),
        arguments: &arguments,
        credentials: &BoundCredentials::none(),
        scope: &BoundScope::exact_action(),
    }) else {
        return Ok(None);
    };
    let now = clock(work)?;
    let hash = binding.binding_hash().to_hex();
    let revision = asked.active.revision.to_hex();
    let mut spendable = None;
    let mut stale = Vec::new();
    for open in opened(work, asked.run, &hash)? {
        if now >= open.not_after {
            stale.push(open.approval_id);
            continue;
        }
        if spendable.is_none()
            && passes(&open, binding.canonical_bytes(), &tenure, &revision)
            && approver_known(work, &open.approver)
        {
            spendable = Some(Candidate {
                approval_id: open.approval_id,
                request_id: open.request_id,
                approver: open.approver,
                seq: open.uses + 1,
                max_uses: open.max_uses,
            });
        }
    }
    let drift = if spendable.is_none() {
        work.db(work
            .tx
            .query_row(
                "SELECT a.approval_id FROM approval a \
                 JOIN approval_request r ON r.request_id = a.request_id \
                 WHERE r.run_id = ?1 AND r.idempotency_key = ?2 AND r.binding_sha256 != ?3 \
                 AND a.state = 'OPEN' ORDER BY a.granted_ms, a.approval_id LIMIT 1",
                rusqlite::params![asked.run.as_str(), asked.key, hash],
                |row| row.get(0),
            )
            .optional())?
    } else {
        None
    };
    Ok(Some(Box::new(Considered {
        binding,
        run: asked.run.clone(),
        subject: tenure.subject.to_owned(),
        session: tenure.session.clone(),
        epoch: tenure.epoch.get(),
        incarnation: tenure.incarnation,
        key: asked.key.to_owned(),
        ttl_s: spec.ttl().seconds(),
        max_uses: spec.max_uses(),
        rule_id: asked.decision.rule_id().as_str().to_owned(),
        policy_revision: asked.active.revision,
        spendable,
        stale,
        drift,
    })))
}

/// End each stale approval `EXPIRED`, and record a drift: both before the
/// launch is denied or permitted, in its own transaction.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written.
pub(super) fn settle(work: &mut Work<'_>, considered: &Considered) -> Result<(), AuthorityError> {
    let now = advance(work)?;
    for approval in &considered.stale {
        expire(work, approval, now)?;
    }
    if let Some(approval) = &considered.drift {
        let fields = Fields::new()
            .text("approval_id", approval.as_str())
            .text("run_id", considered.run.as_str())
            .text("idempotency_key", considered.key.as_str())
            .text("binding_sha256", considered.binding.binding_hash().to_hex());
        work.audit(AuditEvent::ApprovalDriftDetected, fields)?;
    }
    Ok(())
}

/// End one open approval `EXPIRED`, audited.
fn expire(work: &mut Work<'_>, approval: &str, now: u64) -> Result<(), AuthorityError> {
    let ended = work.db(work.tx.execute(
        "UPDATE approval SET state = 'EXPIRED', ended_ms = ?2, ended_reason = 'EXPIRED' \
         WHERE approval_id = ?1 AND state = 'OPEN'",
        rusqlite::params![approval, to_sql(now)?],
    ))?;
    if ended == 1 {
        let fields = Fields::new()
            .text("approval_id", approval)
            .text("kind", "approval");
        work.audit(AuditEvent::ApprovalExpired, fields)?;
    }
    Ok(())
}

/// End a run's pending requests that are past their window `EXPIRED`.
fn expire_requests(work: &mut Work<'_>, run: &RunId, now: u64) -> Result<(), AuthorityError> {
    let mut statement = work.db(work.tx.prepare(
        "SELECT request_id FROM approval_request WHERE run_id = ?1 AND state = 'PENDING' \
         AND not_after_ms <= ?2 ORDER BY request_id",
    ))?;
    let ids = work
        .db(
            statement.query_map(rusqlite::params![run.as_str(), to_sql(now)?], |row| {
                row.get::<_, String>(0)
            }),
        )?
        .collect::<rusqlite::Result<Vec<String>>>();
    drop(statement);
    for request in work.db(ids)? {
        expire_request(work, &request, run.as_str(), now, "WINDOW")?;
    }
    Ok(())
}

/// End one pending request `EXPIRED`, audited, with its `cause`: its window
/// passed with no decision (`WINDOW`), or its run's authority ended before
/// one (`RUN_ENDED`). No decision is no execution.
fn expire_request(
    work: &mut Work<'_>,
    request: &str,
    run: &str,
    now: u64,
    cause: &'static str,
) -> Result<(), AuthorityError> {
    work.db(work.tx.execute(
        "UPDATE approval_request SET state = 'EXPIRED', decided_ms = ?2 \
         WHERE request_id = ?1 AND state = 'PENDING'",
        rusqlite::params![request, to_sql(now)?],
    ))?;
    let fields = Fields::new()
        .text("request_id", request)
        .text("run_id", run)
        .text("kind", "request")
        .text("cause", cause);
    work.audit(AuditEvent::ApprovalExpired, fields)
}

/// Whether `run` still holds its authority.
fn run_active(work: &Work<'_>, run: &str) -> Result<bool, AuthorityError> {
    let found: Option<i64> = work.db(work
        .tx
        .query_row(
            "SELECT 1 FROM run WHERE run_id = ?1 AND state = 'ACTIVE'",
            [run],
            |row| row.get(0),
        )
        .optional())?;
    Ok(found.is_some())
}

/// What recording a request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Requested {
    /// A new pending request, audited `approval.requested`.
    Recorded,
    /// The run already waits on this binding: nothing new.
    Pending,
    /// The run, or the store, holds as many pending requests as it may.
    Exhausted,
    /// An approver has denied this binding in this run
    /// [`MAX_DENIALS_PER_BINDING`] times: it is not asked again (M6.3,
    /// ADR-0081 §14). The launch is denied as before. Since M6.3.1 the
    /// denial that reached the bound ended the run, so this is a second line
    /// behind the fault.
    Declined,
    /// M6.3.1 (ADR-0082 §2): the run has recorded
    /// [`MAX_REQUESTS_PER_WINDOW`] requests in the last
    /// [`REQUEST_RATE_WINDOW_MS`]. Nothing is recorded; the launch is denied
    /// as before.
    Limited,
}

/// How many times an approver has explicitly denied `hash` in `run`: its
/// committed `DENIED` requests. An expired request is not a denial and is
/// never counted.
fn denials(work: &Work<'_>, run: &str, hash: &str) -> Result<i64, AuthorityError> {
    work.db(work.tx.query_row(
        "SELECT count(*) FROM approval_request WHERE run_id = ?1 AND binding_sha256 = ?2 \
         AND state = 'DENIED'",
        rusqlite::params![run, hash],
        |row| row.get(0),
    ))
}

/// The first instant of the rate window that ends at `now`: a request
/// recorded at or after it counts. Near zero the window starts at zero --
/// saturating, never wrapped.
const fn window_start(now: u64) -> u64 {
    now.saturating_sub(REQUEST_RATE_WINDOW_MS - 1)
}

/// How many requests `run` recorded in the rate window that ends at `now`,
/// counted to [`MAX_REQUESTS_PER_WINDOW`] at most: one index range, never
/// the run's history.
fn recent(work: &Work<'_>, run: &RunId, now: u64) -> Result<i64, AuthorityError> {
    work.db(work.tx.query_row(
        "SELECT count(*) FROM (SELECT 1 FROM approval_request \
         WHERE run_id = ?1 AND requested_ms >= ?2 LIMIT ?3)",
        rusqlite::params![
            run.as_str(),
            to_sql(window_start(now))?,
            MAX_REQUESTS_PER_WINDOW
        ],
        |row| row.get(0),
    ))
}

/// Whether a run that recorded `recent` requests in the window may record
/// one more.
const fn within_rate(recent: i64) -> bool {
    recent < MAX_REQUESTS_PER_WINDOW
}

/// When a request asked at `now` stops waiting: its rule's TTL, never more
/// than [`MAX_REQUEST_WINDOW_MS`]; `None` past the clock's range -- refused,
/// never wrapped.
fn request_deadline(now: u64, ttl_s: u32) -> Option<u64> {
    let window = u64::from(ttl_s)
        .checked_mul(1000)
        .map_or(MAX_REQUEST_WINDOW_MS, |ttl| ttl.min(MAX_REQUEST_WINDOW_MS));
    now.checked_add(window)
}

/// When an approval granted at `now` for `life_s` seconds expires; `None`
/// past the clock's range -- refused, never wrapped.
fn approval_deadline(now: u64, life_s: u64) -> Option<u64> {
    life_s
        .checked_mul(1000)
        .and_then(|life| now.checked_add(life))
}

/// Whether a run holding `in_run` pending requests, in a store holding
/// `in_store`, may hold one more.
const fn room(in_run: i64, in_store: i64) -> bool {
    in_run < MAX_PENDING_PER_RUN && in_store < MAX_PENDING
}

/// How many requests still wait -- pending and inside their window -- in
/// `run`, or in the store: a request whose window has passed waits for
/// nothing, whether or not a later transaction has ended it yet.
fn waiting(work: &Work<'_>, run: Option<&RunId>, now: u64) -> Result<i64, AuthorityError> {
    let now = to_sql(now)?;
    match run {
        Some(run) => work.db(work.tx.query_row(
            "SELECT count(*) FROM approval_request WHERE run_id = ?1 AND state = 'PENDING'              AND not_after_ms > ?2",
            rusqlite::params![run.as_str(), now],
            |row| row.get(0),
        )),
        None => work.db(work.tx.query_row(
            "SELECT count(*) FROM approval_request WHERE state = 'PENDING' AND not_after_ms > ?1",
            [now],
            |row| row.get(0),
        )),
    }
}

/// Record a pending request for a launch denied `REQUIRE_APPROVAL`, unless
/// its run already waits on this binding, has asked as often as its rate
/// allows (M6.3.1), or holds as many as it may. Every check and the insert
/// are this one transaction's: `BEGIN IMMEDIATE` serialises every writer, so
/// two launches never both pass a bound for the same last place.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written.
pub(super) fn request(
    work: &mut Work<'_>,
    considered: &Considered,
) -> Result<Requested, AuthorityError> {
    let now = advance(work)?;
    expire_requests(work, &considered.run, now)?;
    let hash = considered.binding.binding_hash().to_hex();
    let pending: Option<String> = work.db(work
        .tx
        .query_row(
            "SELECT request_id FROM approval_request \
             WHERE run_id = ?1 AND binding_sha256 = ?2 AND state = 'PENDING'",
            rusqlite::params![considered.run.as_str(), hash],
            |row| row.get(0),
        )
        .optional())?;
    if pending.is_some() {
        return Ok(Requested::Pending);
    }
    if denials(work, considered.run.as_str(), &hash)? >= MAX_DENIALS_PER_BINDING {
        return Ok(Requested::Declined);
    }
    // M6.3.1 (ADR-0082 §2): across every binding of the run, on the clock
    // `advance` just recorded -- never below any request it counts.
    if !within_rate(recent(work, &considered.run, now)?) {
        return Ok(Requested::Limited);
    }
    let in_run = waiting(work, Some(&considered.run), now)?;
    let in_store = waiting(work, None, now)?;
    if !room(in_run, in_store) {
        return Ok(Requested::Exhausted);
    }
    let seq: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM approval_request WHERE run_id = ?1 AND binding_sha256 = ?2",
        rusqlite::params![considered.run.as_str(), hash],
        |row| row.get(0),
    ))?;
    let seq = u64::try_from(seq).map_err(|_| AuthorityError::Invariant("a negative count"))?;
    let id = DomainHash::new(digest::APPROVAL_REQUEST)
        .text(considered.run.as_str())
        .text(&hash)
        .int(seq)
        .finish()
        .to_hex();
    let not_after = request_deadline(now, considered.ttl_s).ok_or(AuthorityError::Invariant(
        "a request window past the clock's range",
    ))?;
    work.shared.crash(CrashPoint::ApprovalBeforeRequest)?;
    work.db(work.tx.execute(
        "INSERT INTO approval_request (request_id, run_id, session_id, requester, epoch, \
         incarnation, idempotency_key, binding_schema, binding_sha256, binding, scope, ttl_s, \
         max_uses, assurance_required, policy_revision, rule_id, requested_ms, not_after_ms, \
         state, decided_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'exact_action', \
         ?11, ?12, 'A1', ?13, ?14, ?15, ?16, 'PENDING', NULL)",
        rusqlite::params![
            id,
            considered.run.as_str(),
            considered.session.as_str(),
            considered.subject,
            to_sql(considered.epoch)?,
            to_sql(considered.incarnation)?,
            considered.key,
            super::binding::SCHEMA,
            hash,
            considered.binding.canonical_bytes(),
            considered.ttl_s,
            considered.max_uses,
            considered.policy_revision.to_hex(),
            considered.rule_id,
            to_sql(now)?,
            to_sql(not_after)?,
        ],
    ))?;
    let fields = Fields::new()
        .text("request_id", id.as_str())
        .text("run_id", considered.run.as_str())
        .text("requester", considered.subject.as_str())
        .text("binding_sha256", hash)
        .text("scope", "exact_action")
        .int("ttl_s", u64::from(considered.ttl_s))
        .int("max_uses", u64::from(considered.max_uses))
        .text("assurance_required", Assurance::A1.as_str())
        .text("rule_id", considered.rule_id.as_str())
        .text("policy_revision", considered.policy_revision.to_hex())
        .int("not_after_ms", not_after);
    work.audit(AuditEvent::ApprovalRequested, fields)?;
    Ok(Requested::Recorded)
}

/// Spend one use of the approval [`consider`] found, on the intent the
/// launch has just recorded -- in that intent's transaction, after it, so
/// that neither commits without the other. The database counts the use and,
/// at `max_uses`, ends the approval `EXHAUSTED`; it refuses a use that is
/// not of an open, unexpired approval of the intent's own run.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written, or a use the
/// database refuses -- which no guarded launch reaches, and which rolls the
/// intent back with it.
pub(super) fn consume(
    work: &mut Work<'_>,
    considered: &Considered,
    invocation: &InvocationId,
) -> Result<(), AuthorityError> {
    let Some(candidate) = &considered.spendable else {
        return Err(AuthorityError::Invariant(
            "an approval was consumed with nothing to spend",
        ));
    };
    let now = advance(work)?;
    work.shared.crash(CrashPoint::ApprovalBeforeUse)?;
    let hash = considered.binding.binding_hash().to_hex();
    work.db(work.tx.execute(
        "INSERT INTO approval_use (approval_id, seq, invocation_id, run_id, action_sha256, \
         used_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            candidate.approval_id,
            candidate.seq,
            invocation.as_str(),
            considered.run.as_str(),
            hash,
            to_sql(now)?,
        ],
    ))?;
    let seq = u64::try_from(candidate.seq).unwrap_or(0);
    let fields = Fields::new()
        .text("approval_id", candidate.approval_id.as_str())
        .text("request_id", candidate.request_id.as_str())
        .text("invocation_id", invocation.as_str())
        .text("run_id", considered.run.as_str())
        .text("binding_sha256", hash)
        .text("approver", candidate.approver.as_str())
        .text("assurance", Assurance::A1.as_str())
        .text("policy_revision", considered.policy_revision.to_hex())
        .int("use", seq)
        .int("max_uses", u64::try_from(candidate.max_uses).unwrap_or(0));
    work.audit(AuditEvent::ApprovalUsed, fields)
}

/// What an approver decided on a request. Built by [`decide_echoed`] from
/// the approver endpoint's kernel report and the level this module records
/// (A1), and by tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(unix),
    expect(
        dead_code,
        reason = "the approver endpoint, its one production caller, is Unix-only"
    )
)]
pub(crate) enum ApproverDecision {
    /// Granted, at a level.
    Grant {
        /// The approver, as the kernel reported them.
        approver: AuthenticatedSubject,
        /// The level the decision carries.
        assurance: Assurance,
    },
    /// Denied.
    Deny {
        /// The approver, as the kernel reported them.
        approver: AuthenticatedSubject,
    },
}

/// Why a decision was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecisionRefused {
    /// No such request.
    UnknownRequest,
    /// Decided already, or expired: a decision is recorded once.
    NotPending,
    /// The request's window has passed; it is ended `EXPIRED`.
    Expired,
    /// The request's run no longer holds its authority; it is ended
    /// `EXPIRED`: no approval is recorded for authority that has ended.
    RunEnded,
    /// Not one of the operator's approvers.
    UnknownApprover,
    /// The approver is the requester.
    SelfApproval,
    /// An A2 decision, or a request that needs A2: no presence factor exists.
    AssuranceUnavailable,
    /// M6.3: the binding hash a decision echoed is not the request's -- the
    /// client showed another request, or none. Nothing is decided.
    BindingMismatch,
}

/// A pending request, as a decision reads it.
#[derive(Debug, Clone)]
struct Pending {
    run: String,
    requester: String,
    state: String,
    asked_ms: u64,
    not_after: u64,
    life_s: u64,
    max_uses: i64,
    needed: String,
    binding_sha256: String,
    policy_revision: String,
    rule_id: String,
}

fn pending(work: &Work<'_>, request: &str) -> Result<Option<Pending>, AuthorityError> {
    let row = work.db(work
        .tx
        .query_row(
            "SELECT run_id, requester, state, requested_ms, not_after_ms, ttl_s, max_uses, \
             assurance_required, binding_sha256, policy_revision, rule_id \
             FROM approval_request WHERE request_id = ?1",
            [request],
            |row| {
                Ok((
                    (
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ),
                    (
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, String>(7)?,
                    ),
                    (
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                    ),
                ))
            },
        )
        .optional())?;
    let Some((
        (run, requester, state),
        (asked_ms, not_after, life_s, max_uses, needed),
        (binding_sha256, policy_revision, rule_id),
    )) = row
    else {
        return Ok(None);
    };
    let malformed = || AuthorityError::Invariant("a stored request is malformed");
    Ok(Some(Pending {
        run,
        requester,
        state,
        asked_ms: u64::try_from(asked_ms).map_err(|_| malformed())?,
        not_after: u64::try_from(not_after).map_err(|_| malformed())?,
        life_s: u64::try_from(life_s).map_err(|_| malformed())?,
        max_uses,
        needed,
        binding_sha256,
        policy_revision,
        rule_id,
    }))
}

/// What a decision recorded: the approval a grant made, nothing for a
/// denial, or why nothing was recorded.
pub(super) type Decided = Result<Option<String>, DecisionRefused>;

/// The held ending section, if `ending` is one: an end of authority inside
/// a transaction asks for it (ADR-0082 §5), and without it writes nothing.
pub(super) fn ending_held(
    ending: Option<&gate::Section>,
    what: &'static str,
) -> Result<(), AuthorityError> {
    if ending.is_some_and(gate::Section::is_ending) {
        Ok(())
    } else {
        Err(AuthorityError::Invariant(what))
    }
}

/// Record an approver's decision on a pending request: an approval, with
/// its life and use limit from the request, or a denial -- and, for the
/// denial that is its binding's [`MAX_DENIALS_PER_BINDING`]th in its run,
/// the run's end ([`fault`], M6.3.1), for which `ending` must be the ending
/// section the caller entered before this transaction. What the run's end
/// left to the broker is returned, to be performed after the commit.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written, or a fault with
/// no ending section held -- nothing is written.
pub(super) fn decide(
    work: &mut Work<'_>,
    request: &str,
    decision: ApproverDecision,
    ending: Option<&gate::Section>,
) -> Result<(Decided, Teardown), AuthorityError> {
    let refused = |why: DecisionRefused| -> Result<(Decided, Teardown), AuthorityError> {
        Ok((Err(why), Teardown::new()))
    };
    let now = advance(work)?;
    let Some(pending) = pending(work, request)? else {
        return refused(DecisionRefused::UnknownRequest);
    };
    if pending.state != "PENDING" {
        return refused(DecisionRefused::NotPending);
    }
    if now >= pending.not_after {
        expire_request(work, request, &pending.run, now, "WINDOW")?;
        return refused(DecisionRefused::Expired);
    }
    if !run_active(work, &pending.run)? {
        expire_request(work, request, &pending.run, now, "RUN_ENDED")?;
        return refused(DecisionRefused::RunEnded);
    }
    let approver = match decision {
        ApproverDecision::Grant { approver, .. } | ApproverDecision::Deny { approver } => approver,
    };
    let approver = approver.storage_key();
    if !approver_known(work, &approver) {
        return refused(DecisionRefused::UnknownApprover);
    }
    if approver == pending.requester {
        return refused(DecisionRefused::SelfApproval);
    }
    match decision {
        ApproverDecision::Deny { .. } => {
            // The committed denials of this binding in this run, read in
            // this transaction: this one is the next.
            let prior = denials(work, &pending.run, &pending.binding_sha256)?;
            if prior.saturating_add(1) >= MAX_DENIALS_PER_BINDING {
                ending_held(ending, "a binding's last denial outside an ending section")?;
                let teardown = fault(work, request, &pending, &approver, now, prior + 1)?;
                return Ok((Ok(None), teardown));
            }
            deny(work, request, &pending, &approver, now)?;
            Ok((Ok(None), Teardown::new()))
        }
        ApproverDecision::Grant { assurance, .. } => {
            if assurance != Assurance::A1 || pending.needed != Assurance::A1.as_str() {
                return refused(DecisionRefused::AssuranceUnavailable);
            }
            let id = grant(work, request, &pending, &approver, now)?;
            Ok((Ok(Some(id)), Teardown::new()))
        }
    }
}

/// The `REPETITION` fault (M6.3.1, ADR-0082 §4): the denial of `request` is
/// its binding's `denials`th in its run, so the run ends, in this
/// transaction and in this order -- the run `REAPED` at `now`; the request
/// `DENIED` (schema 16 refuses a third denial while its run is `ACTIVE`);
/// its `run_fault` record (schema 16 refuses one without its denials and its
/// ended run); `run.faulted`; and the destruction of the run's live
/// environment begun, as a release begins it. What that left to the broker
/// is returned. Only the run: no lease, session, principal or other run.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written; nothing of it is
/// committed.
fn fault(
    work: &mut Work<'_>,
    request: &str,
    pending: &Pending,
    approver: &str,
    now: u64,
    denials: i64,
) -> Result<Teardown, AuthorityError> {
    let run = RunId::parse(&pending.run).ok_or(AuthorityError::Invariant(
        "a stored request's run is malformed",
    ))?;
    let at = to_sql(now)?;
    let ended = work.db(work.tx.execute(
        "UPDATE run SET state = 'REAPED', ended_ms = ?2 WHERE run_id = ?1 AND state = 'ACTIVE'",
        rusqlite::params![run.as_str(), at],
    ))?;
    if ended != 1 {
        return Err(AuthorityError::Invariant(
            "a repetition fault found its run already ended",
        ));
    }
    deny(work, request, pending, approver, now)?;
    work.shared.crash(CrashPoint::ApprovalBeforeFault)?;
    work.db(work.tx.execute(
        "INSERT INTO run_fault (run_id, fault, binding_sha256, denials, request_id, faulted_ms) \
         VALUES (?1, 'REPETITION', ?2, ?3, ?4, ?5)",
        rusqlite::params![run.as_str(), pending.binding_sha256, denials, request, at],
    ))?;
    let fields = Fields::new()
        .text("run_id", run.as_str())
        .text("subject", pending.requester.as_str())
        .text("fault", "REPETITION")
        .text("binding_sha256", pending.binding_sha256.as_str())
        .int("denials", u64::try_from(denials).unwrap_or(0))
        .text("request_id", request)
        .text("approver", approver)
        .text("channel", CHANNEL)
        .text("rule_id", pending.rule_id.as_str())
        .text("policy_revision", pending.policy_revision.as_str());
    work.audit(AuditEvent::RunFaulted, fields)?;
    environment::begin_run_end(work, &run, "REPETITION")
}

/// End a pending request `DENIED`, audited.
fn deny(
    work: &mut Work<'_>,
    request: &str,
    pending: &Pending,
    approver: &str,
    now: u64,
) -> Result<(), AuthorityError> {
    work.db(work.tx.execute(
        "UPDATE approval_request SET state = 'DENIED', decided_ms = ?2 \
         WHERE request_id = ?1 AND state = 'PENDING'",
        rusqlite::params![request, to_sql(now)?],
    ))?;
    let fields = Fields::new()
        .text("request_id", request)
        .text("run_id", pending.run.as_str())
        .text("requester", pending.requester.as_str())
        .text("approver", approver)
        .text("channel", CHANNEL)
        .text("binding_sha256", pending.binding_sha256.as_str())
        .text("rule_id", pending.rule_id.as_str())
        .text("policy_revision", pending.policy_revision.as_str())
        .int("latency_ms", now.saturating_sub(pending.asked_ms));
    work.audit(AuditEvent::ApprovalDenied, fields)
}

/// Record an A1 approval of a pending request -- its life the request's
/// TTL from now, its use limit the request's -- and end the request
/// `GRANTED`, audited. The approval's id is the request's, hashed: one
/// request, one approval, ever.
fn grant(
    work: &mut Work<'_>,
    request: &str,
    pending: &Pending,
    approver: &str,
    now: u64,
) -> Result<String, AuthorityError> {
    let not_after = approval_deadline(now, pending.life_s).ok_or(AuthorityError::Invariant(
        "an approval's life past the clock's range",
    ))?;
    let id = DomainHash::new(digest::APPROVAL)
        .text(request)
        .finish()
        .to_hex();
    work.db(work.tx.execute(
        "INSERT INTO approval (approval_id, request_id, approver, channel, assurance, \
         granted_ms, not_after_ms, max_uses, uses, state, ended_ms, ended_reason) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 'OPEN', NULL, NULL)",
        rusqlite::params![
            id,
            request,
            approver,
            CHANNEL,
            Assurance::A1.as_str(),
            to_sql(now)?,
            to_sql(not_after)?,
            pending.max_uses,
        ],
    ))?;
    work.db(work.tx.execute(
        "UPDATE approval_request SET state = 'GRANTED', decided_ms = ?2 \
         WHERE request_id = ?1 AND state = 'PENDING'",
        rusqlite::params![request, to_sql(now)?],
    ))?;
    let fields = Fields::new()
        .text("approval_id", id.as_str())
        .text("request_id", request)
        .text("run_id", pending.run.as_str())
        .text("requester", pending.requester.as_str())
        .text("approver", approver)
        .text("channel", CHANNEL)
        .text("assurance", Assurance::A1.as_str())
        .text("binding_sha256", pending.binding_sha256.as_str())
        .text("rule_id", pending.rule_id.as_str())
        .text("policy_revision", pending.policy_revision.as_str())
        .int("not_after_ms", not_after)
        .int("max_uses", u64::try_from(pending.max_uses).unwrap_or(0))
        .int("latency_ms", now.saturating_sub(pending.asked_ms));
    work.audit(AuditEvent::ApprovalGranted, fields)?;
    Ok(id)
}

/// End an open approval `REVOKED`, audited. `false` if it was not open.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written.
pub(super) fn revoke(
    work: &mut Work<'_>,
    approval: &str,
    reason: &'static str,
) -> Result<bool, AuthorityError> {
    let now = advance(work)?;
    let ended = work.db(work.tx.execute(
        "UPDATE approval SET state = 'REVOKED', ended_ms = ?2, ended_reason = ?3 \
         WHERE approval_id = ?1 AND state = 'OPEN'",
        rusqlite::params![approval, to_sql(now)?, reason],
    ))?;
    if ended != 1 {
        return Ok(false);
    }
    let fields = Fields::new()
        .text("approval_id", approval)
        .text("reason", reason);
    work.audit(AuditEvent::ApprovalRevoked, fields)?;
    Ok(true)
}

/// Why a revocation was not recorded (M6.3.1, ADR-0082 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(unix),
    expect(
        dead_code,
        reason = "the approver endpoint, its one production caller, is Unix-only"
    )
)]
pub(crate) enum RevokeRefused {
    /// No such request.
    UnknownRequest,
    /// The binding hash echoed is not the request's.
    BindingMismatch,
    /// The request was never granted: it has no approval.
    NotGranted,
    /// The approval id echoed is not the request's approval's.
    ApprovalMismatch,
    /// Another approver granted it: only its grantor revokes it.
    NotGrantor,
    /// It has ended already -- exhausted, expired, revoked -- or was found
    /// past its life now and ended `EXPIRED`. An approval ends once.
    NotRevocable,
}

/// What a revocation recorded: the uses spent before it, which stand, and
/// the approval's limit.
#[cfg_attr(
    not(unix),
    expect(
        dead_code,
        reason = "the approver endpoint, its one production caller, is Unix-only"
    )
)]
pub(crate) type RevokedUses = (i64, i64);

/// The production revocation (M6.3.1, ADR-0082 §6-§7): end the approval
/// `request`'s grant recorded, at its grantor's request, once. `revoker` is
/// the approver the kernel reported for the connection -- already checked
/// still in the set by [`Authority::serve_approver`] -- and `ending` the
/// ending section entered before this transaction. In this transaction: the
/// request known and its stored binding hashing to its digest; the echoed
/// binding hash and approval id its own; the revoker its grantor; the
/// approval `OPEN` and inside its life (one found past it is ended
/// `EXPIRED`); then `REVOKED`, `REVOKED_BY_GRANTOR`, audited with both
/// identities. Uses, the limit, the life and the binding never change.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written, a stored
/// binding that does not hash to its digest, or no ending section held --
/// nothing is written.
#[cfg(unix)]
pub(super) fn revoke_granted(
    work: &mut Work<'_>,
    revoker: ApproverPrincipal,
    request: &str,
    approval_echo: &str,
    binding_echo: &str,
    ending: Option<&gate::Section>,
) -> Result<Result<RevokedUses, RevokeRefused>, AuthorityError> {
    ending_held(ending, "a revocation outside an ending section")?;
    let now = advance(work)?;
    let stored: Option<(String, Vec<u8>, String, String, String, String)> = work.db(work
        .tx
        .query_row(
            "SELECT binding_sha256, binding, run_id, requester, rule_id, policy_revision \
             FROM approval_request WHERE request_id = ?1",
            [request],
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
    let Some((hash, bytes, run, requester, rule, revision)) = stored else {
        return Ok(Err(RevokeRefused::UnknownRequest));
    };
    if digest::plain(&bytes).to_hex() != hash {
        return Err(AuthorityError::Invariant(
            "a stored request's binding does not hash to its digest",
        ));
    }
    if binding_echo != hash {
        return Ok(Err(RevokeRefused::BindingMismatch));
    }
    let granted: Option<(String, String, String, String, i64, i64, i64)> = work.db(work
        .tx
        .query_row(
            "SELECT approval_id, approver, assurance, state, uses, max_uses, not_after_ms \
             FROM approval WHERE request_id = ?1",
            [request],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional())?;
    let Some((approval, grantor, level, state, uses, max_uses, not_after)) = granted else {
        return Ok(Err(RevokeRefused::NotGranted));
    };
    if approval_echo != approval {
        return Ok(Err(RevokeRefused::ApprovalMismatch));
    }
    let revoker = revoker.subject().storage_key();
    if revoker != grantor {
        return Ok(Err(RevokeRefused::NotGrantor));
    }
    if state != "OPEN" {
        return Ok(Err(RevokeRefused::NotRevocable));
    }
    let not_after = u64::try_from(not_after)
        .map_err(|_| AuthorityError::Invariant("a stored approval is malformed"))?;
    if now >= not_after {
        expire(work, &approval, now)?;
        return Ok(Err(RevokeRefused::NotRevocable));
    }
    work.shared.crash(CrashPoint::ApprovalBeforeRevoke)?;
    let ended = work.db(work.tx.execute(
        "UPDATE approval SET ended_reason = 'REVOKED_BY_GRANTOR', state = 'REVOKED', \
         ended_ms = ?2 WHERE approval_id = ?1 AND state = 'OPEN'",
        rusqlite::params![approval, to_sql(now)?],
    ))?;
    if ended != 1 {
        return Err(AuthorityError::Invariant(
            "an open approval was not revoked in its own transaction",
        ));
    }
    let fields = Fields::new()
        .text("approval_id", approval.as_str())
        .text("request_id", request)
        .text("run_id", run.as_str())
        .text("binding_sha256", hash.as_str())
        .text("requester", requester.as_str())
        .text("approver", grantor.as_str())
        .text("revoker", revoker.as_str())
        .text("channel", CHANNEL)
        .text("assurance", level.as_str())
        .text("rule_id", rule.as_str())
        .text("policy_revision", revision.as_str())
        .int("uses", u64::try_from(uses).unwrap_or(0))
        .int("max_uses", u64::try_from(max_uses).unwrap_or(0))
        .text("reason", "REVOKED_BY_GRANTOR");
    work.audit(AuditEvent::ApprovalRevoked, fields)?;
    Ok(Ok((uses, max_uses)))
}

// ---------------------------------------------------------------------------
// M6.3 (ADR-0081, Proposed): the approver endpoint's operations.
// ---------------------------------------------------------------------------

/// The operator's approvers, checked: one to [`MAX_APPROVERS`] uids, none
/// repeated, never the authority's own. The server's start-up makes it from
/// `--approver-uid` -- whose parser has already kept out every runtime's and
/// the broker's uid -- attaches it once ([`Authority::attach_approver_set`])
/// and makes the endpoint's admitted set from the same value, so that what
/// the endpoint admits and what a decision or a spend recognises never
/// diverge. A changed set takes a restart (ADR-0067's residual).
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApproverSet {
    uids: Vec<u32>,
}

#[cfg(unix)]
impl ApproverSet {
    /// The set of `uids`, for an authority running as `authority_uid`.
    ///
    /// # Errors
    ///
    /// Why the set is not one: empty, over [`MAX_APPROVERS`], a uid repeated,
    /// or the authority's own uid among them.
    pub(crate) fn new(uids: &[u32], authority_uid: u32) -> Result<Self, &'static str> {
        if uids.is_empty() {
            return Err("an approver set names at least one uid: there is no default approver");
        }
        if uids.len() > MAX_APPROVERS {
            return Err("an approver set names at most 16 uids");
        }
        let mut sorted = uids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != uids.len() {
            return Err("an approver uid is repeated");
        }
        if sorted.contains(&authority_uid) {
            return Err("the authority's own uid is never an approver");
        }
        Ok(Self { uids: sorted })
    }

    /// The approvers, in order.
    pub(crate) fn uids(&self) -> &[u32] {
        &self.uids
    }
}

/// An approver the approver endpoint authenticated: the uid the kernel
/// reported for its connection, found in the operator's set before a byte of
/// it was read. Made only by the endpoint (`server/approver.rs`, TX065); it
/// carries no level -- a decision's is the one this module records, A1 --
/// and no runtime path makes or holds one.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApproverPrincipal {
    uid: u32,
}

#[cfg(unix)]
impl ApproverPrincipal {
    /// The approver the kernel reported as `uid` for a connection on the
    /// approver socket, once the endpoint found it in the operator's set.
    pub(crate) const fn kernel_reported(uid: u32) -> Self {
        Self { uid }
    }

    /// The approver as a decision records it.
    fn subject(self) -> AuthenticatedSubject {
        AuthenticatedSubject::unix_uid(self.uid)
    }
}

/// The refusal a decision the registry did not record is answered with.
#[cfg(unix)]
const fn refusal(refused: DecisionRefused) -> approverp::RefusalCode {
    use approverp::RefusalCode as Code;
    match refused {
        DecisionRefused::UnknownRequest => Code::UnknownRequest,
        DecisionRefused::NotPending => Code::NotPending,
        DecisionRefused::Expired => Code::Expired,
        DecisionRefused::RunEnded => Code::RunEnded,
        DecisionRefused::UnknownApprover => Code::UnknownApprover,
        DecisionRefused::SelfApproval => Code::SelfApproval,
        DecisionRefused::AssuranceUnavailable => Code::AssuranceUnavailable,
        DecisionRefused::BindingMismatch => Code::BindingMismatch,
    }
}

/// The refusal a revocation the registry did not record is answered with
/// (M6.3.1). The four codes only a revocation is answered with are these.
#[cfg(unix)]
const fn revocation_refusal(refused: RevokeRefused) -> approverp::RefusalCode {
    use approverp::RefusalCode as Code;
    match refused {
        RevokeRefused::UnknownRequest => Code::UnknownRequest,
        RevokeRefused::BindingMismatch => Code::BindingMismatch,
        RevokeRefused::NotGranted => Code::NotGranted,
        RevokeRefused::ApprovalMismatch => Code::ApprovalMismatch,
        RevokeRefused::NotGrantor => Code::NotGrantor,
        RevokeRefused::NotRevocable => Code::NotRevocable,
    }
}

/// A stored value that does not fit the approver protocol: the store's, not
/// the approver's, fault -- answered with nothing.
#[cfg(unix)]
const fn unshowable() -> AuthorityError {
    AuthorityError::Invariant("a stored request does not fit the approver protocol")
}

#[cfg(unix)]
fn millis(value: i64) -> Result<approverp::Millis, AuthorityError> {
    u64::try_from(value)
        .ok()
        .and_then(approverp::Millis::new)
        .ok_or_else(unshowable)
}

#[cfg(unix)]
fn uses(value: i64) -> Result<approverp::Uses, AuthorityError> {
    u32::try_from(value)
        .ok()
        .and_then(approverp::Uses::new)
        .ok_or_else(unshowable)
}

#[cfg(unix)]
fn assurance(value: &str) -> Result<approverp::Assurance, AuthorityError> {
    match value {
        "A1" => Ok(approverp::Assurance::A1),
        "A2" => Ok(approverp::Assurance::A2),
        _ => Err(unshowable()),
    }
}

/// The requests that wait: pending, inside their window, their run still
/// `ACTIVE` -- the ones a decision could be recorded on now -- oldest first,
/// at most [`approverp::MAX_LISTED`], and how many wait in all. Read-only: a
/// request past its window is not listed and is not ended here.
#[cfg(unix)]
fn listing(work: &Work<'_>) -> Result<approverp::Response, AuthorityError> {
    let now = clock(work)?;
    let at = to_sql(now)?;
    let waiting: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM approval_request r JOIN run ON run.run_id = r.run_id \
         WHERE r.state = 'PENDING' AND r.not_after_ms > ?1 AND run.state = 'ACTIVE'",
        [at],
        |row| row.get(0),
    ))?;
    let limit = i64::try_from(approverp::MAX_LISTED).unwrap_or(0);
    let mut statement = work.db(work.tx.prepare(
        "SELECT r.request_id, r.run_id, r.requester, r.rule_id, r.binding_sha256, \
         r.requested_ms, r.not_after_ms FROM approval_request r JOIN run ON run.run_id = r.run_id \
         WHERE r.state = 'PENDING' AND r.not_after_ms > ?1 AND run.state = 'ACTIVE' \
         ORDER BY r.requested_ms, r.request_id LIMIT ?2",
    ))?;
    let rows = work.db(statement.query_map(rusqlite::params![at, limit], |row| {
        Ok((
            (
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ),
            (
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ),
        ))
    }))?;
    let mut summaries = Vec::new();
    for row in rows {
        let ((id, run, requester, rule), (hash, asked, until)) = work.db(row)?;
        summaries.push(approverp::Summary {
            request_id: approverp::RequestId::new(id).ok_or_else(unshowable)?,
            run_id: RunId::parse(&run).ok_or_else(unshowable)?,
            requester: approverp::Principal::new(requester).ok_or_else(unshowable)?,
            rule_id: approverp::Label::new(rule).ok_or_else(unshowable)?,
            binding_sha256: approverp::Digest::new(hash).ok_or_else(unshowable)?,
            requested_ms: millis(asked)?,
            not_after_ms: millis(until)?,
        });
    }
    drop(statement);
    Ok(approverp::Response::listed(
        u16::try_from(waiting)
            .ok()
            .and_then(approverp::Waiting::new)
            .ok_or_else(unshowable)?,
        approverp::Summaries::new(summaries).ok_or_else(unshowable)?,
        approverp::Millis::new(now).ok_or_else(unshowable)?,
    ))
}

/// One request's row, as stored.
#[cfg(unix)]
struct Stored {
    request_id: String,
    state: String,
    run_id: String,
    session_id: String,
    requester: String,
    epoch: i64,
    rule_id: String,
    policy_revision: String,
    scope: String,
    ttl_s: i64,
    max_uses: i64,
    assurance_required: String,
    requested_ms: i64,
    not_after_ms: i64,
    decided_ms: Option<i64>,
    binding_schema: String,
    binding_sha256: String,
    binding: Vec<u8>,
}

/// The approval a request's grant recorded, as stored.
#[cfg(unix)]
fn approval_view(
    work: &Work<'_>,
    request: &str,
) -> Result<Option<approverp::ApprovalView>, AuthorityError> {
    let row = work.db(work
        .tx
        .query_row(
            "SELECT approval_id, approver, channel, assurance, state, uses, max_uses, \
             not_after_ms FROM approval WHERE request_id = ?1",
            [request],
            |row| {
                Ok((
                    (
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ),
                    (
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ),
                ))
            },
        )
        .optional())?;
    let Some(((id, approver, channel, level), (state, spent, limit, until))) = row else {
        return Ok(None);
    };
    if channel != CHANNEL {
        return Err(unshowable());
    }
    let state = match state.as_str() {
        "OPEN" => approverp::ApprovalState::Open,
        "EXHAUSTED" => approverp::ApprovalState::Exhausted,
        "EXPIRED" => approverp::ApprovalState::Expired,
        "REVOKED" => approverp::ApprovalState::Revoked,
        _ => return Err(unshowable()),
    };
    Ok(Some(approverp::ApprovalView {
        approval_id: approverp::Digest::new(id).ok_or_else(unshowable)?,
        approver: approverp::Principal::new(approver).ok_or_else(unshowable)?,
        channel: approverp::Channel::ApproverEndpoint,
        assurance: assurance(&level)?,
        state,
        uses: uses(spent)?,
        max_uses: uses(limit)?,
        not_after_ms: millis(until)?,
    }))
}

/// One request as stored, whatever its state: an approver who lost a
/// decision's answer reads what was recorded here. Read-only. `None` for an
/// unknown id. A stored binding that does not hash to its digest is the
/// store's fault, never shown.
#[cfg(unix)]
fn showing(
    work: &Work<'_>,
    request: &str,
) -> Result<Option<approverp::RequestDetail>, AuthorityError> {
    let now = clock(work)?;
    let row = work.db(work
        .tx
        .query_row(
            "SELECT request_id, state, run_id, session_id, requester, epoch, rule_id, \
             policy_revision, scope, ttl_s, max_uses, assurance_required, requested_ms, \
             not_after_ms, decided_ms, binding_schema, binding_sha256, binding \
             FROM approval_request WHERE request_id = ?1",
            [request],
            |row| {
                Ok(Stored {
                    request_id: row.get(0)?,
                    state: row.get(1)?,
                    run_id: row.get(2)?,
                    session_id: row.get(3)?,
                    requester: row.get(4)?,
                    epoch: row.get(5)?,
                    rule_id: row.get(6)?,
                    policy_revision: row.get(7)?,
                    scope: row.get(8)?,
                    ttl_s: row.get(9)?,
                    max_uses: row.get(10)?,
                    assurance_required: row.get(11)?,
                    requested_ms: row.get(12)?,
                    not_after_ms: row.get(13)?,
                    decided_ms: row.get(14)?,
                    binding_schema: row.get(15)?,
                    binding_sha256: row.get(16)?,
                    binding: row.get(17)?,
                })
            },
        )
        .optional())?;
    let Some(stored) = row else {
        return Ok(None);
    };
    if digest::plain(&stored.binding).to_hex() != stored.binding_sha256 {
        return Err(AuthorityError::Invariant(
            "a stored request's binding does not hash to its digest",
        ));
    }
    let state = match stored.state.as_str() {
        "PENDING" => approverp::RequestState::Pending,
        "GRANTED" => approverp::RequestState::Granted,
        "DENIED" => approverp::RequestState::Denied,
        "EXPIRED" => approverp::RequestState::Expired,
        _ => return Err(unshowable()),
    };
    let window = u64::try_from(stored.not_after_ms).map_err(|_| unshowable())?;
    let decidable = state == approverp::RequestState::Pending
        && now < window
        && run_active(work, &stored.run_id)?;
    let text = String::from_utf8(stored.binding).map_err(|_| unshowable())?;
    Ok(Some(approverp::RequestDetail {
        request_id: approverp::RequestId::new(stored.request_id).ok_or_else(unshowable)?,
        state,
        decidable,
        run_id: RunId::parse(&stored.run_id).ok_or_else(unshowable)?,
        session_id: SessionId::parse(&stored.session_id).ok_or_else(unshowable)?,
        requester: approverp::Principal::new(stored.requester).ok_or_else(unshowable)?,
        epoch: u64::try_from(stored.epoch)
            .ok()
            .and_then(approverp::EpochNumber::new)
            .ok_or_else(unshowable)?,
        rule_id: approverp::Label::new(stored.rule_id).ok_or_else(unshowable)?,
        policy_revision: approverp::Digest::new(stored.policy_revision).ok_or_else(unshowable)?,
        scope: approverp::Label::new(stored.scope).ok_or_else(unshowable)?,
        ttl_s: u32::try_from(stored.ttl_s)
            .ok()
            .and_then(approverp::Seconds::new)
            .ok_or_else(unshowable)?,
        max_uses: uses(stored.max_uses)?,
        assurance_required: assurance(&stored.assurance_required)?,
        requested_ms: millis(stored.requested_ms)?,
        not_after_ms: millis(stored.not_after_ms)?,
        decided_ms: stored.decided_ms.map(millis).transpose()?,
        binding_schema: approverp::Label::new(stored.binding_schema).ok_or_else(unshowable)?,
        binding_sha256: approverp::Digest::new(stored.binding_sha256).ok_or_else(unshowable)?,
        binding: approverp::BindingText::new(text).ok_or_else(unshowable)?,
        approval: approval_view(work, request)?,
        now_ms: approverp::Millis::new(now).ok_or_else(unshowable)?,
    }))
}

/// Record an approver's decision on `request`, bound to what they were
/// shown: in this one transaction, the request's stored binding is hashed
/// again and must be its digest, and the hash the decision echoed must be
/// that digest -- else nothing is decided -- and then [`decide`] records it
/// once, at A1, by `approver`, its every guard read again. The challenge is
/// the request's id: unique, and decided once (ADR-0081 §6).
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written, or a
/// stored binding that does not hash to its digest.
#[cfg(unix)]
fn decide_echoed(
    work: &mut Work<'_>,
    approver: ApproverPrincipal,
    request: &str,
    echoed: &str,
    verdict: approverp::Verdict,
    ending: Option<&gate::Section>,
) -> Result<(Decided, Teardown), AuthorityError> {
    let stored: Option<(String, Vec<u8>)> = work.db(work
        .tx
        .query_row(
            "SELECT binding_sha256, binding FROM approval_request WHERE request_id = ?1",
            [request],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional())?;
    let Some((hash, bytes)) = stored else {
        return Ok((Err(DecisionRefused::UnknownRequest), Teardown::new()));
    };
    if digest::plain(&bytes).to_hex() != hash {
        return Err(AuthorityError::Invariant(
            "a stored request's binding does not hash to its digest",
        ));
    }
    if echoed != hash {
        return Ok((Err(DecisionRefused::BindingMismatch), Teardown::new()));
    }
    let approver = approver.subject();
    let decision = match verdict {
        approverp::Verdict::Approve => ApproverDecision::Grant {
            approver,
            assurance: Assurance::A1,
        },
        approverp::Verdict::Deny => ApproverDecision::Deny { approver },
    };
    decide(work, request, decision, ending)
}

/// One approver-protocol request, answered in the caller's transaction:
/// the approver checked still in the set, then the operation. `ending` is
/// the section [`Authority::serve_approver`] entered for an operation that
/// can end authority, and `None` for any other.
#[cfg(unix)]
fn answer_approver(
    work: &mut Work<'_>,
    approver: ApproverPrincipal,
    request: &approverp::Request,
    ending: Option<&gate::Section>,
) -> Result<(approverp::Response, Teardown), AuthorityError> {
    use approverp::{Outcome, RefusalCode, Request, Response};
    if !approver_known(work, &approver.subject().storage_key()) {
        return Ok((
            Response::Refused(RefusalCode::UnknownApprover),
            Teardown::new(),
        ));
    }
    match request {
        Request::List => Ok((listing(work)?, Teardown::new())),
        Request::Show(id) => Ok((
            match showing(work, id.as_str())? {
                Some(detail) => Response::shown(detail),
                None => Response::Refused(RefusalCode::UnknownRequest),
            },
            Teardown::new(),
        )),
        Request::Decide {
            request_id,
            binding_sha256,
            decision,
        } => {
            let (decided, teardown) = decide_echoed(
                work,
                approver,
                request_id.as_str(),
                binding_sha256.as_str(),
                *decision,
                ending,
            )?;
            let response = match decided {
                Ok(Some(approval)) => Response::decided(
                    request_id.clone(),
                    Outcome::Granted,
                    Some(approverp::Digest::new(approval).ok_or_else(unshowable)?),
                ),
                Ok(None) => Response::decided(request_id.clone(), Outcome::Denied, None),
                Err(refused) => Response::Refused(refusal(refused)),
            };
            Ok((response, teardown))
        }
        Request::Revoke {
            request_id,
            approval_id,
            binding_sha256,
        } => {
            let revoked = revoke_granted(
                work,
                approver,
                request_id.as_str(),
                approval_id.as_str(),
                binding_sha256.as_str(),
                ending,
            )?;
            let response = match revoked {
                Ok((spent, limit)) => Response::revoked(
                    request_id.clone(),
                    approval_id.clone(),
                    uses(spent)?,
                    uses(limit)?,
                ),
                Err(refused) => Response::Refused(revocation_refusal(refused)),
            };
            Ok((response, Teardown::new()))
        }
        // M6.4 (ADR-0084 §13): the grant operations. A creation is an A2
        // act and no presence factor exists: refused, nothing read.
        Request::GrantCreate => Ok((
            Response::Refused(RefusalCode::AssuranceUnavailable),
            Teardown::new(),
        )),
        Request::GrantList => Ok((
            super::grants::listing(work, &approver.subject().storage_key())?,
            Teardown::new(),
        )),
        Request::GrantRevoke {
            grant_id,
            predicate_sha256,
        } => {
            let revoked = super::grants::revoke_standing_grant(
                work,
                &approver.subject().storage_key(),
                grant_id.as_str(),
                predicate_sha256.as_str(),
                ending,
            )?;
            let response = match revoked {
                Ok(spent) => Response::grant_revoked(grant_id.clone(), uses(i64::from(spent))?),
                Err(refused) => Response::Refused(super::grants::revocation_refusal(refused)),
            };
            Ok((response, Teardown::new()))
        }
    }
}

/// Whether answering `request` can end authority (ADR-0082 §5): a denial,
/// which may be its binding's last and end its run, a revocation, and
/// (M6.4, ADR-0084 §13) a standing grant's revocation. Each enters
/// ADR-0064's ending section before its transaction; a grant, a listing, a
/// showing and a refused creation end nothing and enter none.
#[cfg(unix)]
const fn ends_authority(request: &approverp::Request) -> bool {
    matches!(
        request,
        approverp::Request::Decide {
            decision: approverp::Verdict::Deny,
            ..
        } | approverp::Request::Revoke { .. }
            | approverp::Request::GrantRevoke { .. }
    )
}

impl Authority {
    /// Attach the approvers an approval may be decided by and spent under.
    /// **Test-only** -- the Linux route tests' and crash children's: the
    /// shipped build attaches the operator's set through
    /// [`Authority::attach_approver_set`] alone, from its start-up.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn attach_approvers(&self, uids: &[u32]) -> bool {
        self.shared.attachments.approvers.set(uids.to_vec()).is_ok()
    }

    /// Attach the operator's approvers (M6.3, ADR-0081 §5): once, by the
    /// server's start-up (`server::start`, its one caller, TX068), before the
    /// approver endpoint accepts a connection. `false` if a set is already
    /// attached; nothing replaces one while the authority runs.
    #[cfg(unix)]
    pub(crate) fn attach_approver_set(&self, set: &ApproverSet) -> bool {
        self.shared
            .attachments
            .approvers
            .set(set.uids.clone())
            .is_ok()
    }

    /// Answer one approver-protocol request for `approver` (M6.3, ADR-0081;
    /// M6.3.1, ADR-0082): in one transaction, the approver is checked still
    /// one of the operator's -- the second statement of the endpoint's own
    /// check -- and the request listed, shown, decided or revoked. Listing
    /// and showing write nothing; a decision writes only what [`decide`]
    /// records, a revocation only what [`revoke_granted`] does. A denial and
    /// a revocation can each end authority -- a binding's last denial ends
    /// its run -- so each enters ADR-0064's ending section **before** the
    /// transaction, never inside it, and what a run's end left to the broker
    /// is performed after the commit, as a release's is. The only production
    /// caller is the server's worker, for a connection the approver endpoint
    /// authenticated (TX065).
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] when the authority cannot answer truthfully: the
    /// connection is closed with no answer, and nothing was decided.
    #[cfg(unix)]
    pub(crate) fn serve_approver(
        &mut self,
        approver: ApproverPrincipal,
        request: &approverp::Request,
    ) -> Result<approverp::Response, AuthorityError> {
        let ending = if ends_authority(request) {
            Some(self.shared.gate.ending()?)
        } else {
            None
        };
        let (response, teardown) =
            self.transact(|work| answer_approver(work, approver, request, ending.as_ref()))?;
        drop(ending);
        self.end_runs(teardown, CrashPoint::RepetitionAfterIntent)?;
        Ok(response)
    }

    /// Record an approver's decision on a pending request ([`decide`]), in
    /// one transaction: the state machine, driven directly by tests. The
    /// production path is [`Authority::serve_approver`], which checks the
    /// decision's echoed binding first ([`decide_echoed`]). A denial enters
    /// the ending section first, as the production path does: it may be its
    /// binding's last.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] for a store that cannot be written.
    #[cfg_attr(
        not(all(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "the test seam; the endpoint decides through serve_approver"
        )
    )]
    pub(crate) fn decide_approval(
        &mut self,
        request: &str,
        decision: ApproverDecision,
    ) -> Result<Decided, AuthorityError> {
        let ending = match decision {
            ApproverDecision::Deny { .. } => Some(self.shared.gate.ending()?),
            ApproverDecision::Grant { .. } => None,
        };
        let (decided, teardown) =
            self.transact(|work| decide(work, request, decision, ending.as_ref()))?;
        drop(ending);
        self.end_runs(teardown, CrashPoint::RepetitionAfterIntent)?;
        Ok(decided)
    }

    /// Revoke an open approval ([`revoke`]): an end of authority, serialised
    /// with every effect already decided (ADR-0064's gate). A use already
    /// committed stands, and its effect goes on; no use begins after. The
    /// registry's internal state machine, driven by tests; the production
    /// revocation is the grantor's `approver.revoke` through
    /// [`Authority::serve_approver`] (M6.3.1).
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] for a store that cannot be written, or a gate past
    /// its wait.
    #[cfg_attr(
        not(all(test, target_os = "linux")),
        expect(
            dead_code,
            reason = "the test seam; the grantor revokes through serve_approver"
        )
    )]
    pub(crate) fn revoke_approval(&mut self, approval: &str) -> Result<bool, AuthorityError> {
        let ending = self.shared.gate.ending()?;
        let revoked = self.transact(|work| revoke(work, approval, "REVOKED"));
        drop(ending);
        revoked
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

    use dwk_proto::wire::id::SessionId;
    use dwk_proto::wire::scalar::Epoch;

    use super::{
        Assurance, MAX_PENDING, MAX_PENDING_PER_RUN, MAX_REQUEST_WINDOW_MS,
        MAX_REQUESTS_PER_WINDOW, Open, REQUEST_RATE_WINDOW_MS, Tenure, approval_deadline, passes,
        request_deadline, required, room, window_start, within_rate,
    };
    use crate::policy::testing::{
        executable_capability, on_host, path_capability, sandboxed, syntactic_capability,
    };

    #[test]
    fn the_a2_classes_are_the_host_a_credential_and_a_deletion() {
        let exec = || executable_capability("process.exec", &["usr", "bin", "git"], 7);
        assert_eq!(required(&sandboxed(exec()), false), Assurance::A1);
        assert_eq!(
            required(&on_host(exec()), false),
            Assurance::A2,
            "host execution"
        );
        assert_eq!(
            required(&sandboxed(exec()), true),
            Assurance::A2,
            "a credential injected"
        );
        let delete = path_capability("fs.delete", &["workspace", "a"]);
        assert_eq!(
            required(&sandboxed(delete), false),
            Assurance::A2,
            "a deletion"
        );
        let secret = syntactic_capability("secret.use:gh-token");
        assert_eq!(
            required(&sandboxed(secret), false),
            Assurance::A2,
            "a credential's use"
        );
        // ADR-0078 §1 as written: every fs and net.http action is decided on
        // the host, so each is an A2 class -- and so not approvable in M6.
        let write = path_capability("fs.write", &["workspace", "a"]);
        assert_eq!(required(&on_host(write), false), Assurance::A2);
        let https = syntactic_capability("network.https:api.example.com");
        assert_eq!(required(&on_host(https), false), Assurance::A2);
    }

    #[test]
    fn a_deadline_past_the_clocks_range_is_refused_never_wrapped() {
        assert_eq!(request_deadline(1_000, 60), Some(61_000));
        assert_eq!(
            request_deadline(1_000, 3_600),
            Some(1_000 + MAX_REQUEST_WINDOW_MS),
            "ten minutes at most"
        );
        assert_eq!(request_deadline(u64::MAX - 1, 1), None);
        assert_eq!(request_deadline(u64::MAX, u32::MAX), None);
        assert_eq!(approval_deadline(1_000, 3_600), Some(3_601_000));
        assert_eq!(approval_deadline(u64::MAX - 999, 1), None);
        assert_eq!(
            approval_deadline(0, u64::MAX),
            None,
            "seconds to milliseconds"
        );
    }

    #[test]
    fn the_pending_bounds_are_the_runs_and_the_stores() {
        assert!(room(0, 0));
        assert!(room(MAX_PENDING_PER_RUN - 1, MAX_PENDING - 1));
        assert!(!room(MAX_PENDING_PER_RUN, 0), "the run's bound");
        assert!(!room(0, MAX_PENDING), "the store's bound");
        assert_eq!((MAX_PENDING_PER_RUN, MAX_PENDING), (16, 1024));
    }

    #[test]
    fn the_rate_window_counts_sixteen_requests_in_sixty_seconds_never_wrapped() {
        // M6.3.1 (ADR-0082 §2): a request recorded at `t` counts at every
        // `now` with `t <= now < t + 60 000`; the window's start saturates at
        // zero and never wraps near the clock's end.
        assert_eq!(
            (MAX_REQUESTS_PER_WINDOW, REQUEST_RATE_WINDOW_MS),
            (16, 60_000)
        );
        assert_eq!(window_start(100_000), 40_001, "t = 40 001 still counts");
        assert!(40_000 < window_start(100_000), "t = 40 000 no longer does");
        assert_eq!(window_start(60_000), 1);
        assert_eq!(window_start(59_999), 0);
        assert_eq!(window_start(0), 0);
        assert_eq!(window_start(u64::MAX), u64::MAX - 59_999);
        assert!(within_rate(0) && within_rate(MAX_REQUESTS_PER_WINDOW - 1));
        assert!(!within_rate(MAX_REQUESTS_PER_WINDOW));
        assert!(!within_rate(MAX_REQUESTS_PER_WINDOW + 1));
    }

    const REVISION: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn open(session: &SessionId) -> Open {
        Open {
            approval_id: "a".repeat(64),
            request_id: "b".repeat(64),
            approver: "uid:2001".to_owned(),
            assurance: "A1".to_owned(),
            not_after: 10,
            uses: 0,
            max_uses: 1,
            requester: "uid:1000".to_owned(),
            session: session.as_str().to_owned(),
            epoch: 3,
            incarnation: 2,
            policy_revision: REVISION.to_owned(),
            binding: b"{}".to_vec(),
            assurance_required: "A1".to_owned(),
        }
    }

    /// A version-7 UUID, `n` in its random bits.
    fn v7(n: u64) -> u128 {
        let n = u128::from(n);
        (u128::from(1_760_000_000_000_u64) << 80) | (0x7 << 76) | (0b10 << 62) | n
    }

    #[test]
    fn every_spend_guard_refuses_on_its_own() {
        let session = SessionId::from_uuid(v7(1)).unwrap();
        let other = SessionId::from_uuid(v7(2)).unwrap();
        let tenure = Tenure {
            subject: "uid:1000",
            session: &session,
            epoch: Epoch::new(3).unwrap(),
            incarnation: 2,
        };
        let base = open(&session);
        assert!(passes(&base, b"{}", &tenure, REVISION), "every guard holds");
        let cases = [
            (
                "requester",
                Open {
                    requester: "uid:1001".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "session",
                Open {
                    session: other.as_str().to_owned(),
                    ..base.clone()
                },
            ),
            (
                "epoch",
                Open {
                    epoch: 4,
                    ..base.clone()
                },
            ),
            (
                "incarnation",
                Open {
                    incarnation: 3,
                    ..base.clone()
                },
            ),
            (
                "policy revision",
                Open {
                    policy_revision: "2".repeat(64),
                    ..base.clone()
                },
            ),
            (
                "binding",
                Open {
                    binding: b"{ }".to_vec(),
                    ..base.clone()
                },
            ),
            (
                "self-approval",
                Open {
                    approver: "uid:1000".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "assurance A2",
                Open {
                    assurance: "A2".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "assurance A0",
                Open {
                    assurance: "A0".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "an A2 request",
                Open {
                    assurance_required: "A2".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "exhausted",
                Open {
                    uses: 1,
                    ..base.clone()
                },
            ),
            (
                "past its count",
                Open {
                    uses: 2,
                    ..base.clone()
                },
            ),
        ];
        for (name, refused) in cases {
            assert!(!passes(&refused, b"{}", &tenure, REVISION), "{name}");
        }
        assert!(!passes(&base, b"{ }", &tenure, REVISION), "another binding");
        assert!(
            !passes(&base, b"{}", &tenure, &"2".repeat(64)),
            "another policy"
        );
        for (name, tenure) in [
            (
                "another subject",
                Tenure {
                    subject: "uid:1001",
                    ..tenure
                },
            ),
            (
                "another session",
                Tenure {
                    session: &other,
                    ..tenure
                },
            ),
            (
                "another epoch",
                Tenure {
                    epoch: Epoch::new(4).unwrap(),
                    ..tenure
                },
            ),
            (
                "another incarnation",
                Tenure {
                    incarnation: 3,
                    ..tenure
                },
            ),
        ] {
            assert!(!passes(&base, b"{}", &tenure, REVISION), "{name}");
        }
    }
}
