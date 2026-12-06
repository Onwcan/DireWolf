//! The approver protocol (M6.3, ADR-0081, Proposed): the trusted approver
//! client and the authority's approver endpoint. **Not DWKP.**
//!
//! One request on one connection, and nothing else:
//!
//! ```text
//! direwolf approve                       dwkd-authority (approver socket)
//!    connect ────────────────────────────▶ accept
//!                                          SO_PEERCRED: an operator-declared
//!                                          approver? (else: close, nothing read)
//!    approver.list | approver.show | ─────▶ one frame, its length checked from
//!    approver.decide | approver.revoke     its header (MAX_REQUEST_BODY)
//!                                          the registry, in one transaction
//!    ◀──── approver.listed | approver.request | approver.decided |
//!          approver.revoked | approver.refused
//!    close                                 close
//! ```
//!
//! Framing is DWKP's -- a 5-byte header and canonical JSON -- and every
//! message is a strict `reject` type, but nothing else is shared: no
//! envelope, no handshake, no registry entry, no emitted schema, no Python
//! binding. A runtime cannot speak it to the authority, because the endpoint
//! asks the kernel who connected before it reads a byte, and no runtime is an
//! approver.
//!
//! # Seven operations, and no other
//!
//! * `approver.list` -- the requests that wait for a decision, oldest first,
//!   at most [`MAX_LISTED`] of them, and how many wait in all.
//! * `approver.show` -- one request, by its id, as the authority stored it:
//!   its canonical binding text, its hash, its run, requester, rule, policy
//!   revision, scope, window, life and uses; and, once decided, its outcome.
//! * `approver.decide` -- approve or deny one request, naming its id and
//!   echoing its binding hash. The request id is the challenge: unique to
//!   one request and decided once (APPROVALS.md §5, ADR-0080 §3).
//! * `approver.revoke` (M6.3.1, ADR-0082, Proposed) -- end the approval a
//!   request's grant recorded, naming the request and echoing the
//!   approval's id and the binding hash: only its grantor, once, and only
//!   while it is open. An attenuation: it removes authority and never makes
//!   any.
//! * `grant.list` (M6.4, ADR-0084, Proposed) -- the standing grants this
//!   approver created, oldest first, at most [`MAX_GRANTS_LISTED`], and how
//!   many in all; each with its predicate's canonical text and digest.
//! * `grant.revoke` (M6.4) -- end a standing grant, naming its id and
//!   echoing its predicate's digest: only its grantor, once, while it is
//!   open. An attenuation, as `approver.revoke` is.
//! * `grant.create` (M6.4) -- carries nothing but its kind and protocol,
//!   and is always refused `ASSURANCE_UNAVAILABLE`: creating a standing
//!   grant is an A2 act (ADR-0078 §1), no presence factor exists, and a
//!   creation format belongs with the factor that will verify it.
//!
//! There is no field for an approver, a revoker, an assurance level, a
//! scope, a life, a use count, a grant, a policy or anything else a decision
//! could be widened by: the approver is the uid the kernel reported, the
//! level is the one the authority records (A1), and the rest is the
//! request's. A member this module does not declare is refused.
//!
//! # Compatibility
//!
//! `approver.revoke` joined version 1 additively: every message version 1
//! had keeps its bytes and its meaning, an authority that predates it
//! refuses it `MALFORMED_REQUEST` and revokes nothing, and only a
//! revocation is answered `approver.revoked` or with the four codes added
//! for it (`NOT_GRANTED`, `APPROVAL_MISMATCH`, `NOT_GRANTOR`,
//! `NOT_REVOCABLE`), so a client that predates it never receives one.
//!
//! The three grant operations joined version 1 the same way (M6.4): every
//! earlier message keeps its bytes and its meaning, an authority that
//! predates them refuses each `MALFORMED_REQUEST`, and only they are
//! answered `grant.listed`, `grant.revoked` or with the two codes added for
//! them (`UNKNOWN_GRANT`, `PREDICATE_MISMATCH`).
//!
//! This module is wire types and nothing else: no socket, no file, no
//! decision. The authority and the client do the I/O.

use crate::error::{ErrorCode, ProtocolError, Violation};
use crate::frame::{self, ContentType};
use crate::json::{self, Number, ParseOptions, Value};
use crate::limits::MAX_SAFE_INTEGER;
use crate::schema::{Defs, int, obj, string};
use crate::wire::id::{RunId, SessionId};
use crate::wire::list::BoundedList;
use crate::wire::macros::wire_struct;
use crate::wire::scalar::{wire_enum, wire_int, wire_text};
use crate::wire::{Cx, WireType, expect_integer, expect_string};

/// The protocol version this build speaks. The client and the authority ship
/// together, so 1 is the only version either accepts; another is answered
/// `UNSUPPORTED_PROTOCOL`, never half-understood.
pub const PROTOCOL: u16 = 1;

/// The largest request body the authority reads, checked from the frame's
/// header before a body byte is buffered. A decision is a request id, a hash
/// and a word.
pub const MAX_REQUEST_BODY: usize = 1024;

/// The largest response body the client reads: one DWKP frame.
pub const MAX_RESPONSE_BODY: usize = crate::limits::MAX_FRAME_BODY;

/// The most requests one listing names. More may wait: the listing says how
/// many in all.
pub const MAX_LISTED: usize = 64;

/// The most standing grants one `grant.listed` names (M6.4). More may
/// exist: the listing says how many in all.
pub const MAX_GRANTS_LISTED: usize = 16;

/// The largest canonical predicate a standing grant holds, in bytes
/// (ADR-0084 §3): the authority refuses a larger one, and so does its
/// store.
pub const MAX_PREDICATE_BYTES: usize = 16 * 1024;

/// The longest life a standing grant has, in milliseconds of the registry
/// clock: 90 periods of 86 400 000 ms (ADR-0084 §6). A listing naming a
/// longer one is refused.
pub const MAX_GRANT_LIFE_MS: u64 = 7_776_000_000;

// A full listing fits a response: each predicate's text escaped once more
// at most doubles (canonical JSON holds no raw control character), and the
// rest of a summary is far below 4 KiB.
const _: () = assert!(MAX_GRANTS_LISTED * (2 * MAX_PREDICATE_BYTES + 4096) < MAX_RESPONSE_BODY);

/// The largest canonical binding text a request carries, in bytes. A
/// binding's argv is at most [`crate::limits::MAX_PROCESS_ARGV_BYTES`], which
/// canonical JSON's escapes can grow sixfold at worst; this bound holds that
/// and the binding's other members, and fits a frame once escaped again.
pub const MAX_BINDING_BYTES: usize = 448 * 1024;

wire_int! {
    /// The approver protocol's version.
    ApproverProtocol(u16), min = 1, max = 1
}

const _: () = assert!(ApproverProtocol::MIN == PROTOCOL && ApproverProtocol::MAX == PROTOCOL);

wire_enum! {
    /// Which approver message this is. Checked on decode, so no message can
    /// be read as another even where their fields would allow it.
    ApproverKind {
        /// List the requests that wait.
        List = "approver.list",
        /// Show one request.
        Show = "approver.show",
        /// Decide one request.
        Decide = "approver.decide",
        /// Revoke the approval a request's grant recorded (M6.3.1).
        Revoke = "approver.revoke",
        /// The waiting requests.
        Listed = "approver.listed",
        /// One request, as stored.
        Shown = "approver.request",
        /// A decision, recorded.
        Decided = "approver.decided",
        /// A revocation, recorded (M6.3.1).
        Revoked = "approver.revoked",
        /// A request refused, with why.
        Refused = "approver.refused",
        /// List the standing grants this approver created (M6.4).
        GrantList = "grant.list",
        /// Create a standing grant: always refused, no presence factor
        /// existing (M6.4).
        GrantCreate = "grant.create",
        /// Revoke a standing grant (M6.4).
        GrantRevoke = "grant.revoke",
        /// The standing grants (M6.4).
        GrantListed = "grant.listed",
        /// A standing grant, revoked (M6.4).
        GrantRevoked = "grant.revoked",
    }
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

wire_text! {
    /// A request's id: the registry's `DomainHash` of its run, its binding
    /// hash and its sequence, as 64 lowercase hexadecimal characters. Unique
    /// to one request and decided once: the challenge a decision names.
    RequestId,
    max_chars = 64,
    pattern = Some("^[0-9a-f]{64}$"),
    format = None,
    validate = |s| lower_hex(s, 64)
}

wire_text! {
    /// A SHA-256, as 64 lowercase hexadecimal characters: a binding's hash,
    /// a policy revision, an approval's id.
    Digest,
    max_chars = 64,
    pattern = Some("^[0-9a-f]{64}$"),
    format = None,
    validate = |s| lower_hex(s, 64)
}

fn valid_principal(s: &str) -> bool {
    s.strip_prefix("uid:").is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 10
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n == "0" || !n.starts_with('0'))
            && n.parse::<u32>().is_ok()
    })
}

wire_text! {
    /// A principal as the authority stores it: `uid:` and the decimal uid the
    /// kernel reported.
    Principal,
    max_chars = 14,
    pattern = Some("^uid:(0|[1-9][0-9]{0,9})$"),
    format = None,
    validate = valid_principal
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

wire_text! {
    /// A short authority-chosen word: a rule's id, a scope's name, the
    /// binding's schema. ASCII letters, digits, `.`, `_`, `-` and `:`.
    Label,
    max_chars = 128,
    pattern = Some("^[A-Za-z0-9._:-]{1,128}$"),
    format = None,
    validate = valid_label
}

fn valid_binding(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_BINDING_BYTES
}

wire_text! {
    /// A request's canonical binding, exactly the bytes the authority stored
    /// and hashed (ADR-0079): RFC 8785 JSON, as text. The client parses it
    /// strictly, re-canonicalises it and hashes it, and renders it; it never
    /// builds one.
    BindingText,
    max_chars = MAX_BINDING_BYTES,
    pattern = None,
    format = None,
    validate = valid_binding
}

wire_int! {
    /// An instant on the authority's registry clock, in milliseconds: a
    /// JSON integer, so at most 2^53 - 1.
    Millis(u64), min = 0, max = 9_007_199_254_740_991
}

const _: () = assert!(Millis::MAX == MAX_SAFE_INTEGER.unsigned_abs());

wire_int! {
    /// A rule's TTL in seconds.
    Seconds(u32), min = 0, max = 4_294_967_295
}

wire_int! {
    /// A use count or limit.
    Uses(u32), min = 0, max = 4_294_967_295
}

wire_int! {
    /// How many requests wait across the store: at most its bound (1024,
    /// ADR-0080 OD-3), and never more than this.
    Waiting(u16), min = 0, max = 65_535
}

wire_int! {
    /// A lease epoch.
    EpochNumber(u64), min = 0, max = 9_007_199_254_740_991
}

wire_enum! {
    /// Where a request stands.
    RequestState {
        /// Waiting for a decision.
        Pending = "PENDING",
        /// Approved: an approval was recorded.
        Granted = "GRANTED",
        /// Denied by an approver.
        Denied = "DENIED",
        /// Its window passed, or its run's authority ended, with no
        /// decision. Not a denial.
        Expired = "EXPIRED",
    }
}

wire_enum! {
    /// An assurance level (ADR-0077 §3). There is no A0.
    Assurance {
        /// A dedicated approver account answered.
        A1 = "A1",
        /// A1 and a presence factor the authority verified. None exists.
        A2 = "A2",
    }
}

wire_enum! {
    /// The channel an approval arrived on (ADR-0077 OD-1).
    Channel {
        /// The approver endpoint, from the trusted approver client.
        ApproverEndpoint = "APPROVER_ENDPOINT",
    }
}

wire_enum! {
    /// Where an approval stands.
    ApprovalState {
        /// Spendable while its guards hold.
        Open = "OPEN",
        /// Every use spent.
        Exhausted = "EXHAUSTED",
        /// Its life passed.
        Expired = "EXPIRED",
        /// Revoked.
        Revoked = "REVOKED",
    }
}

wire_enum! {
    /// What an approver decides. There is no third word.
    Verdict {
        /// Approve this request, once, as it is bound.
        Approve = "APPROVE",
        /// Deny it.
        Deny = "DENY",
    }
}

wire_enum! {
    /// What a decision recorded.
    Outcome {
        /// An approval, of the request's scope, life and uses.
        Granted = "GRANTED",
        /// A denial.
        Denied = "DENIED",
    }
}

wire_enum! {
    /// Why a request was refused. Closed: nothing a peer sent is echoed.
    RefusalCode {
        /// Not one of this protocol's requests, or not well formed.
        MalformedRequest = "MALFORMED_REQUEST",
        /// Another protocol version.
        UnsupportedProtocol = "UNSUPPORTED_PROTOCOL",
        /// No such request.
        UnknownRequest = "UNKNOWN_REQUEST",
        /// Decided already, or expired: a request is decided once.
        NotPending = "NOT_PENDING",
        /// Its window has passed: it is now `EXPIRED`.
        Expired = "EXPIRED",
        /// Its run's authority has ended: it is now `EXPIRED`.
        RunEnded = "RUN_ENDED",
        /// The echoed binding hash is not the request's.
        BindingMismatch = "BINDING_MISMATCH",
        /// Not one of the operator's approvers at the moment of the decision.
        UnknownApprover = "UNKNOWN_APPROVER",
        /// The approver is the requester.
        SelfApproval = "SELF_APPROVAL",
        /// The request needs a level no approver here can give (A2).
        AssuranceUnavailable = "ASSURANCE_UNAVAILABLE",
        /// The authority could not answer truthfully; nothing was decided.
        Unavailable = "UNAVAILABLE",
        /// M6.3.1: the request was not granted, so it has no approval to
        /// revoke.
        NotGranted = "NOT_GRANTED",
        /// M6.3.1: the echoed approval id is not the request's approval.
        ApprovalMismatch = "APPROVAL_MISMATCH",
        /// M6.3.1: the approval was granted by another approver; only its
        /// grantor revokes it.
        NotGrantor = "NOT_GRANTOR",
        /// M6.3.1: the approval has already ended -- exhausted, expired or
        /// revoked; it ends once.
        NotRevocable = "NOT_REVOCABLE",
        /// M6.4: no such standing grant.
        UnknownGrant = "UNKNOWN_GRANT",
        /// M6.4: the echoed predicate digest is not the grant's.
        PredicateMismatch = "PREDICATE_MISMATCH",
    }
}

wire_struct! {
    /// List the requests that wait for a decision.
    ListRequest: reject {
        /// Always `approver.list`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
    }
}

wire_struct! {
    /// Show one request.
    ShowRequest: reject {
        /// Always `approver.show`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The request.
        required request_id: RequestId,
    }
}

wire_struct! {
    /// Decide one request: its id -- the challenge -- and the binding hash
    /// the client showed, echoed. Nothing else.
    DecideRequest: reject {
        /// Always `approver.decide`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The request.
        required request_id: RequestId,
        /// The request's binding hash, as shown.
        required binding_sha256: Digest,
        /// Approve, or deny.
        required decision: Verdict,
    }
}

wire_struct! {
    /// Revoke the approval a request's grant recorded (M6.3.1, ADR-0082):
    /// the request, and the approval's id and the binding hash the client
    /// showed, echoed. Nothing else -- no revoker, no level, no reason.
    RevokeRequest: reject {
        /// Always `approver.revoke`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The request whose approval is revoked.
        required request_id: RequestId,
        /// Its approval's id, as shown.
        required approval_id: Digest,
        /// Its binding hash, as shown.
        required binding_sha256: Digest,
    }
}

wire_struct! {
    /// One waiting request, in a listing.
    Summary: reject {
        /// The request.
        required request_id: RequestId,
        /// Its run.
        required run_id: RunId,
        /// The run's subject: who asked.
        required requester: Principal,
        /// The rule that required an approval.
        required rule_id: Label,
        /// Its binding hash.
        required binding_sha256: Digest,
        /// When it was asked.
        required requested_ms: Millis,
        /// When its window ends.
        required not_after_ms: Millis,
    }
}

/// At most [`MAX_LISTED`] waiting requests.
pub type Summaries = BoundedList<Summary, MAX_LISTED>;

wire_struct! {
    /// The requests that wait, oldest first.
    Listed: reject {
        /// Always `approver.listed`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// How many wait across the store; more than are listed if over
        /// [`MAX_LISTED`].
        required waiting: Waiting,
        /// The oldest of them.
        required requests: Summaries,
        /// The authority's registry clock when it listed them.
        required now_ms: Millis,
    }
}

wire_struct! {
    /// The approval a request's grant recorded.
    ApprovalView: reject {
        /// The approval.
        required approval_id: Digest,
        /// Who granted it, as the kernel reported them.
        required approver: Principal,
        /// The channel it arrived on.
        required channel: Channel,
        /// The level it records.
        required assurance: Assurance,
        /// Where it stands.
        required state: ApprovalState,
        /// Uses spent.
        required uses: Uses,
        /// Its use limit.
        required max_uses: Uses,
        /// When its life ends.
        required not_after_ms: Millis,
    }
}

wire_struct! {
    /// One request, as the authority stored it. Every field is the
    /// authority's: the binding as it was hashed, the row's own columns, and
    /// the approval a grant recorded. No field is a runtime's prose.
    RequestDetail: reject {
        /// The request: the challenge a decision names.
        required request_id: RequestId,
        /// Where it stands.
        required state: RequestState,
        /// Whether a decision can be recorded now: pending, inside its
        /// window, its run still holding its authority.
        required decidable: bool,
        /// Its run.
        required run_id: RunId,
        /// The run's session.
        required session_id: SessionId,
        /// Who asked: the run's subject.
        required requester: Principal,
        /// The lease epoch it was asked under.
        required epoch: EpochNumber,
        /// The rule that required an approval.
        required rule_id: Label,
        /// The active policy's revision when it was asked.
        required policy_revision: Digest,
        /// The approval scope: `exact_action`.
        required scope: Label,
        /// The rule's TTL: an approval's life.
        required ttl_s: Seconds,
        /// The rule's use limit.
        required max_uses: Uses,
        /// The level an approval of it needs.
        required assurance_required: Assurance,
        /// When it was asked.
        required requested_ms: Millis,
        /// When its window ends.
        required not_after_ms: Millis,
        /// When it was decided or ended, if it was.
        optional decided_ms: Millis,
        /// The binding's schema.
        required binding_schema: Label,
        /// The binding's hash: what a decision echoes.
        required binding_sha256: Digest,
        /// The canonical binding, as hashed.
        required binding: BindingText,
        /// The approval its grant recorded, if it was granted.
        optional approval: ApprovalView,
        /// The authority's registry clock when it answered.
        required now_ms: Millis,
    }
}

wire_struct! {
    /// One request, shown.
    Shown: reject {
        /// Always `approver.request`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The request.
        required request: RequestDetail,
    }
}

wire_struct! {
    /// A decision, recorded.
    Decided: reject {
        /// Always `approver.decided`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The request decided.
        required request_id: RequestId,
        /// What was recorded.
        required outcome: Outcome,
        /// The approval a grant recorded.
        optional approval_id: Digest,
    }
}

wire_struct! {
    /// An approval revoked (M6.3.1): it can never be spent again; the uses
    /// already spent stand.
    Revoked: reject {
        /// Always `approver.revoked`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The request whose approval it was.
        required request_id: RequestId,
        /// The approval revoked.
        required approval_id: Digest,
        /// Uses spent before the revocation: they stand.
        required uses: Uses,
        /// Its use limit.
        required max_uses: Uses,
    }
}

wire_struct! {
    /// A request refused, and why. Nothing was decided.
    Refused: reject {
        /// Always `approver.refused`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// Why.
        required code: RefusalCode,
    }
}

wire_int! {
    /// An agent profile's revision (M6.4).
    Revision(u64), min = 1, max = 9_007_199_254_740_991
}

wire_int! {
    /// How many standing grants a listing stands for (M6.4).
    GrantCount(u16), min = 0, max = 65_535
}

fn valid_predicate(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_PREDICATE_BYTES
}

wire_text! {
    /// A standing grant's canonical predicate (ADR-0084 §3), exactly the bytes
    /// the authority stored and hashed: RFC 8785 JSON, as text. The client
    /// parses it strictly, re-canonicalises it and hashes it; it never builds
    /// one.
    PredicateText,
    max_chars = MAX_PREDICATE_BYTES,
    pattern = None,
    format = None,
    validate = valid_predicate
}

wire_enum! {
    /// Where a standing grant stands (M6.4, ADR-0084 §9).
    GrantState {
        /// Usable while every guard holds -- which, in a build with no
        /// presence verifier, is never.
        Open = "OPEN",
        /// Its last use was spent.
        Exhausted = "EXHAUSTED",
        /// Its life passed.
        Expired = "EXPIRED",
        /// Its grantor revoked it.
        Revoked = "REVOKED",
        /// Another policy, mode, flag set or ceiling was activated.
        PolicyInvalidated = "POLICY_INVALIDATED",
    }
}

wire_enum! {
    /// The most a run may have taken in for a standing grant to apply
    /// (ADR-0084 §7). There is no spelling for `EXTERNAL_UNTRUSTED`.
    TaintCeiling {
        /// Operator input and system-trusted content only.
        None = "NONE",
        /// Workspace content as well.
        LocalUnverified = "LOCAL_UNVERIFIED",
    }
}

wire_enum! {
    /// Whether a standing grant's activation is the active one (ADR-0084 §8).
    PolicyStatus {
        /// It is.
        Current = "CURRENT",
        /// It is not: another activation came after it.
        Fenced = "FENCED",
    }
}

wire_struct! {
    /// List the standing grants this approver created (M6.4).
    GrantListRequest: reject {
        /// Always `grant.list`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
    }
}

wire_struct! {
    /// Create a standing grant (M6.4): no member beyond its kind and
    /// protocol -- no predicate, life, limit, beneficiary or level -- and
    /// always refused `ASSURANCE_UNAVAILABLE` (ADR-0084 §13).
    GrantCreateRequest: reject {
        /// Always `grant.create`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
    }
}

wire_struct! {
    /// Revoke a standing grant (M6.4): its id, and its predicate's digest as
    /// the client showed it. Nothing else -- no revoker, no level, no reason.
    GrantRevokeRequest: reject {
        /// Always `grant.revoke`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The grant.
        required grant_id: Digest,
        /// Its predicate's digest, as shown.
        required predicate_sha256: Digest,
    }
}

wire_struct! {
    /// One standing grant, as the authority stored it (M6.4). Every field is
    /// the authority's; `usable` says whether this authority could honour it
    /// now -- never, without a presence verifier.
    GrantSummary: reject {
        /// The grant.
        required grant_id: Digest,
        /// Whose runs it is for.
        required beneficiary: Principal,
        /// Who created it, as the kernel reported them.
        required granted_by: Principal,
        /// The channel it arrived on.
        required channel: Channel,
        /// The level its creation was verified at.
        required assurance: Assurance,
        /// The agent profile it is bound to.
        required agent_profile: Label,
        /// That profile's revision.
        required agent_profile_revision: Revision,
        /// The workspace it is bound to.
        required workspace_id: Label,
        /// The rule whose approval it answers.
        required rule_id: Label,
        /// Its scope kind.
        required scope: Label,
        /// Its predicate's schema.
        required predicate_schema: Label,
        /// Its predicate's digest: what a revocation echoes.
        required predicate_sha256: Digest,
        /// Its canonical predicate, as hashed.
        required predicate: PredicateText,
        /// The most a run may have taken in.
        required max_taint: TaintCeiling,
        /// Whether it needs an interactive run.
        required interactive_only: bool,
        /// When it was created, on the registry clock.
        required created_ms: Millis,
        /// When its life ends.
        required not_after_ms: Millis,
        /// Its total use limit, if it has one.
        optional max_uses_total: Uses,
        /// Its daily use limit, if it has one.
        optional max_uses_per_day: Uses,
        /// Uses spent.
        required uses: Uses,
        /// Uses spent in the registry clock's current day.
        required uses_today: Uses,
        /// Where it stands.
        required state: GrantState,
        /// Whether its activation is the active one.
        required policy: PolicyStatus,
        /// Whether this authority could honour it now.
        required usable: bool,
    }
}

/// At most [`MAX_GRANTS_LISTED`] standing grants.
pub type GrantSummaries = BoundedList<GrantSummary, MAX_GRANTS_LISTED>;

wire_struct! {
    /// The standing grants this approver created, oldest first (M6.4).
    GrantListed: reject {
        /// Always `grant.listed`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// How many this approver created in all; more than are listed if
        /// over [`MAX_GRANTS_LISTED`].
        required total: GrantCount,
        /// The oldest of them.
        required grants: GrantSummaries,
        /// The authority's registry clock when it listed them.
        required now_ms: Millis,
    }
}

wire_struct! {
    /// A standing grant revoked (M6.4): it can never be used again; the uses
    /// already spent stand.
    GrantRevoked: reject {
        /// Always `grant.revoked`.
        required kind: ApproverKind,
        /// The protocol version.
        required protocol: ApproverProtocol,
        /// The grant revoked.
        required grant_id: Digest,
        /// Uses spent before the revocation: they stand.
        required uses: Uses,
    }
}

/// Whether one listed grant is consistent: a life within the cap, its counts
/// within its limits, and `usable` only for an open grant of the active
/// policy.
fn consistent(grant: &GrantSummary) -> bool {
    let life = grant
        .not_after_ms
        .get()
        .checked_sub(grant.created_ms.get())
        .filter(|life| *life > 0 && *life <= MAX_GRANT_LIFE_MS);
    let total = grant.max_uses_total.map(Uses::get);
    let day = grant.max_uses_per_day.map(Uses::get);
    life.is_some()
        && total.is_none_or(|total| (1..=10_000).contains(&total) && grant.uses.get() <= total)
        && day.is_none_or(|day| (1..=1_000).contains(&day) && grant.uses_today.get() <= day)
        && total.zip(day).is_none_or(|(total, day)| day <= total)
        && grant.uses_today.get() <= grant.uses.get()
        && (grant.state != GrantState::Exhausted || total == Some(grant.uses.get()))
        && (!grant.usable
            || (grant.state == GrantState::Open && grant.policy == PolicyStatus::Current))
        && grant.assurance == Assurance::A2
        && grant.beneficiary != grant.granted_by
}

/// A request a client sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `approver.list`.
    List,
    /// `approver.show`.
    Show(RequestId),
    /// `approver.decide`.
    Decide {
        /// The request: the challenge.
        request_id: RequestId,
        /// Its binding hash, echoed.
        binding_sha256: Digest,
        /// Approve, or deny.
        decision: Verdict,
    },
    /// `approver.revoke` (M6.3.1).
    Revoke {
        /// The request whose approval is revoked.
        request_id: RequestId,
        /// Its approval's id, echoed.
        approval_id: Digest,
        /// Its binding hash, echoed.
        binding_sha256: Digest,
    },
    /// `grant.list` (M6.4).
    GrantList,
    /// `grant.create` (M6.4): always refused.
    GrantCreate,
    /// `grant.revoke` (M6.4).
    GrantRevoke {
        /// The grant.
        grant_id: Digest,
        /// Its predicate's digest, echoed.
        predicate_sha256: Digest,
    },
}

/// A response the authority sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `approver.listed`.
    Listed(Listed),
    /// `approver.request`.
    Shown(Box<RequestDetail>),
    /// `approver.decided`.
    Decided(Decided),
    /// `approver.revoked` (M6.3.1).
    Revoked(Revoked),
    /// `grant.listed` (M6.4).
    GrantListed(GrantListed),
    /// `grant.revoked` (M6.4).
    GrantRevoked(GrantRevoked),
    /// `approver.refused`.
    Refused(RefusalCode),
}

fn protocol() -> ApproverProtocol {
    // PROTOCOL is the type's only value.
    ApproverProtocol(PROTOCOL)
}

/// The members a message names before its type is known: its kind, and
/// whether its protocol is this one. A body over `max` is refused before it
/// is parsed.
fn preamble(bytes: &[u8], max: usize) -> Result<(Value, ApproverKind), Malformed> {
    if bytes.len() > max {
        return Err(Malformed::Refused(ProtocolError::new(
            ErrorCode::FrameTooLarge,
            format!("an approver message of {} bytes exceeds {max}", bytes.len()),
        )));
    }
    let value = json::parse(bytes, ParseOptions::dwkp()).map_err(Malformed::Refused)?;
    let Value::Object(object) = &value else {
        return Err(Malformed::Refused(ProtocolError::schema(
            Violation::WrongType,
            "",
            "an approver message is an object",
        )));
    };
    match object.get("protocol") {
        Some(Value::Number(Number::Int(n))) if *n == i64::from(PROTOCOL) => {}
        Some(Value::Number(Number::Int(_))) => return Err(Malformed::OtherProtocol),
        _ => {
            return Err(Malformed::Refused(ProtocolError::schema(
                Violation::MissingField,
                "/protocol",
                "an approver message names its protocol version",
            )));
        }
    }
    let kind = match object.get("kind") {
        Some(kind) => {
            ApproverKind::decode(kind.clone(), &mut Cx::new()).map_err(Malformed::Refused)?
        }
        None => {
            return Err(Malformed::Refused(ProtocolError::schema(
                Violation::MissingField,
                "/kind",
                "an approver message names its kind",
            )));
        }
    };
    Ok((value, kind))
}

/// Why a message did not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Malformed {
    /// Another protocol version: answered `UNSUPPORTED_PROTOCOL`.
    OtherProtocol,
    /// Not this protocol's message: answered `MALFORMED_REQUEST`.
    Refused(ProtocolError),
}

impl Malformed {
    /// The refusal a request that did not decode is answered with.
    #[must_use]
    pub const fn code(&self) -> RefusalCode {
        match self {
            Self::OtherProtocol => RefusalCode::UnsupportedProtocol,
            Self::Refused(_) => RefusalCode::MalformedRequest,
        }
    }
}

fn wrong_kind(found: ApproverKind) -> Malformed {
    Malformed::Refused(ProtocolError::schema(
        Violation::Inconsistent,
        "/kind",
        format!("{} is not a request", found.as_str()),
    ))
}

impl Request {
    /// Decode one request body, strictly, refusing anything over
    /// [`MAX_REQUEST_BODY`], any other protocol version, any undeclared
    /// member and any response.
    ///
    /// # Errors
    ///
    /// [`Malformed`], with the refusal it is answered with.
    pub fn decode_frame_body(bytes: &[u8]) -> Result<Self, Malformed> {
        let (value, kind) = preamble(bytes, MAX_REQUEST_BODY)?;
        let cx = &mut Cx::new();
        match kind {
            ApproverKind::List => {
                ListRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::List)
            }
            ApproverKind::Show => {
                let show = ShowRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::Show(show.request_id))
            }
            ApproverKind::Decide => {
                let decide = DecideRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::Decide {
                    request_id: decide.request_id,
                    binding_sha256: decide.binding_sha256,
                    decision: decide.decision,
                })
            }
            ApproverKind::Revoke => {
                let revoke = RevokeRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::Revoke {
                    request_id: revoke.request_id,
                    approval_id: revoke.approval_id,
                    binding_sha256: revoke.binding_sha256,
                })
            }
            ApproverKind::GrantList => {
                GrantListRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::GrantList)
            }
            ApproverKind::GrantCreate => {
                GrantCreateRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::GrantCreate)
            }
            ApproverKind::GrantRevoke => {
                let revoke = GrantRevokeRequest::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::GrantRevoke {
                    grant_id: revoke.grant_id,
                    predicate_sha256: revoke.predicate_sha256,
                })
            }
            other => Err(wrong_kind(other)),
        }
    }

    /// This request as a complete frame, re-decoded first: a request this
    /// module would refuse is one it never sends.
    ///
    /// # Errors
    ///
    /// The request does not survive its own round trip.
    pub fn encode_frame(&self) -> Result<Vec<u8>, ProtocolError> {
        let value = match self {
            Self::List => ListRequest {
                kind: ApproverKind::List,
                protocol: protocol(),
            }
            .encode()?,
            Self::Show(request_id) => ShowRequest {
                kind: ApproverKind::Show,
                protocol: protocol(),
                request_id: request_id.clone(),
            }
            .encode()?,
            Self::Decide {
                request_id,
                binding_sha256,
                decision,
            } => DecideRequest {
                kind: ApproverKind::Decide,
                protocol: protocol(),
                request_id: request_id.clone(),
                binding_sha256: binding_sha256.clone(),
                decision: *decision,
            }
            .encode()?,
            Self::Revoke {
                request_id,
                approval_id,
                binding_sha256,
            } => RevokeRequest {
                kind: ApproverKind::Revoke,
                protocol: protocol(),
                request_id: request_id.clone(),
                approval_id: approval_id.clone(),
                binding_sha256: binding_sha256.clone(),
            }
            .encode()?,
            Self::GrantList => GrantListRequest {
                kind: ApproverKind::GrantList,
                protocol: protocol(),
            }
            .encode()?,
            Self::GrantCreate => GrantCreateRequest {
                kind: ApproverKind::GrantCreate,
                protocol: protocol(),
            }
            .encode()?,
            Self::GrantRevoke {
                grant_id,
                predicate_sha256,
            } => GrantRevokeRequest {
                kind: ApproverKind::GrantRevoke,
                protocol: protocol(),
                grant_id: grant_id.clone(),
                predicate_sha256: predicate_sha256.clone(),
            }
            .encode()?,
        };
        let bytes = json::to_canonical_bytes(&value);
        if Self::decode_frame_body(&bytes).as_ref() != Ok(self) {
            return Err(round_trip());
        }
        frame::encode(ContentType::Json, &bytes)
    }
}

fn round_trip() -> ProtocolError {
    ProtocolError::schema(
        Violation::Inconsistent,
        "",
        "an approver message does not survive its own round trip",
    )
}

impl Response {
    /// A listing.
    #[must_use]
    pub fn listed(waiting: Waiting, requests: Summaries, now_ms: Millis) -> Self {
        Self::Listed(Listed {
            kind: ApproverKind::Listed,
            protocol: protocol(),
            waiting,
            requests,
            now_ms,
        })
    }

    /// One request, shown.
    #[must_use]
    pub fn shown(request: RequestDetail) -> Self {
        Self::Shown(Box::new(request))
    }

    /// A decision, recorded.
    #[must_use]
    pub fn decided(request_id: RequestId, outcome: Outcome, approval_id: Option<Digest>) -> Self {
        Self::Decided(Decided {
            kind: ApproverKind::Decided,
            protocol: protocol(),
            request_id,
            outcome,
            approval_id,
        })
    }

    /// A revocation, recorded (M6.3.1).
    #[must_use]
    pub fn revoked(request_id: RequestId, approval_id: Digest, uses: Uses, max_uses: Uses) -> Self {
        Self::Revoked(Revoked {
            kind: ApproverKind::Revoked,
            protocol: protocol(),
            request_id,
            approval_id,
            uses,
            max_uses,
        })
    }

    /// The standing grants an approver created (M6.4).
    #[must_use]
    pub fn grants_listed(total: GrantCount, grants: GrantSummaries, now_ms: Millis) -> Self {
        Self::GrantListed(GrantListed {
            kind: ApproverKind::GrantListed,
            protocol: protocol(),
            total,
            grants,
            now_ms,
        })
    }

    /// A standing grant, revoked (M6.4).
    #[must_use]
    pub fn grant_revoked(grant_id: Digest, uses: Uses) -> Self {
        Self::GrantRevoked(GrantRevoked {
            kind: ApproverKind::GrantRevoked,
            protocol: protocol(),
            grant_id,
            uses,
        })
    }

    /// Decode one response body, strictly, refusing anything over
    /// [`MAX_RESPONSE_BODY`], any other protocol version, any undeclared
    /// member and any request. A `Decided` must say an approval exactly when
    /// it granted one.
    ///
    /// # Errors
    ///
    /// [`Malformed`].
    pub fn decode_frame_body(bytes: &[u8]) -> Result<Self, Malformed> {
        let (value, kind) = preamble(bytes, MAX_RESPONSE_BODY)?;
        let cx = &mut Cx::new();
        let inconsistent = |what: &str| {
            Malformed::Refused(ProtocolError::schema(
                Violation::Inconsistent,
                "",
                what.to_owned(),
            ))
        };
        match kind {
            ApproverKind::Listed => {
                let listed = Listed::decode(value, cx).map_err(Malformed::Refused)?;
                if usize::from(listed.waiting.get()) < listed.requests.len() {
                    return Err(inconsistent("a listing names more requests than wait"));
                }
                Ok(Self::Listed(listed))
            }
            ApproverKind::Shown => {
                let shown = Shown::decode(value, cx).map_err(Malformed::Refused)?;
                let detail = shown.request;
                let granted = detail.state == RequestState::Granted;
                if granted != detail.approval.is_some() {
                    return Err(inconsistent("an approval is shown exactly for a grant"));
                }
                if detail.decidable && detail.state != RequestState::Pending {
                    return Err(inconsistent("only a pending request is decidable"));
                }
                Ok(Self::Shown(Box::new(detail)))
            }
            ApproverKind::Decided => {
                let decided = Decided::decode(value, cx).map_err(Malformed::Refused)?;
                let granted = decided.outcome == Outcome::Granted;
                if granted != decided.approval_id.is_some() {
                    return Err(inconsistent("an approval id is named exactly for a grant"));
                }
                Ok(Self::Decided(decided))
            }
            ApproverKind::Revoked => {
                let revoked = Revoked::decode(value, cx).map_err(Malformed::Refused)?;
                if revoked.uses.get() > revoked.max_uses.get() {
                    return Err(inconsistent("a revoked approval spent more than its limit"));
                }
                Ok(Self::Revoked(revoked))
            }
            ApproverKind::Refused => {
                let refused = Refused::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::Refused(refused.code))
            }
            ApproverKind::GrantListed => {
                let listed = GrantListed::decode(value, cx).map_err(Malformed::Refused)?;
                if usize::from(listed.total.get()) < listed.grants.len() {
                    return Err(inconsistent("a listing names more grants than exist"));
                }
                if !listed.grants.iter().all(consistent) {
                    return Err(inconsistent("a listed grant is inconsistent"));
                }
                Ok(Self::GrantListed(listed))
            }
            ApproverKind::GrantRevoked => {
                let revoked = GrantRevoked::decode(value, cx).map_err(Malformed::Refused)?;
                Ok(Self::GrantRevoked(revoked))
            }
            other => Err(Malformed::Refused(ProtocolError::schema(
                Violation::Inconsistent,
                "/kind",
                format!("{} is not a response", other.as_str()),
            ))),
        }
    }

    /// This response as a complete frame, re-decoded first.
    ///
    /// # Errors
    ///
    /// The response does not survive its own round trip, or is too large.
    pub fn encode_frame(&self) -> Result<Vec<u8>, ProtocolError> {
        let value = match self {
            Self::Listed(listed) => listed.encode()?,
            Self::Shown(detail) => Shown {
                kind: ApproverKind::Shown,
                protocol: protocol(),
                request: (**detail).clone(),
            }
            .encode()?,
            Self::Decided(decided) => decided.encode()?,
            Self::Revoked(revoked) => revoked.encode()?,
            Self::GrantListed(listed) => listed.encode()?,
            Self::GrantRevoked(revoked) => revoked.encode()?,
            Self::Refused(code) => Refused {
                kind: ApproverKind::Refused,
                protocol: protocol(),
                code: *code,
            }
            .encode()?,
        };
        let bytes = json::to_canonical_bytes(&value);
        if Self::decode_frame_body(&bytes).as_ref() != Ok(self) {
            return Err(round_trip());
        }
        frame::encode(ContentType::Json, &bytes)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    use super::*;
    use crate::frame::{FrameDecoder, HEADER_LEN};

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const HASH: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn body(frame: &[u8]) -> &[u8] {
        &frame[HEADER_LEN..]
    }

    fn request(text: &str) -> Result<Request, Malformed> {
        Request::decode_frame_body(text.as_bytes())
    }

    #[test]
    fn each_request_has_one_canonical_spelling() {
        // Golden vectors: the exact bytes the client sends, and the authority
        // decodes, for each of the three operations.
        let cases = [
            (
                Request::List,
                r#"{"kind":"approver.list","protocol":1}"#.to_owned(),
            ),
            (
                Request::Show(RequestId::new(ID).unwrap()),
                format!(r#"{{"kind":"approver.show","protocol":1,"request_id":"{ID}"}}"#),
            ),
            (
                Request::Decide {
                    request_id: RequestId::new(ID).unwrap(),
                    binding_sha256: Digest::new(HASH).unwrap(),
                    decision: Verdict::Approve,
                },
                format!(
                    r#"{{"binding_sha256":"{HASH}","decision":"APPROVE","kind":"approver.decide","protocol":1,"request_id":"{ID}"}}"#
                ),
            ),
        ];
        for (request, golden) in cases {
            let frame = request.encode_frame().unwrap();
            assert_eq!(body(&frame), golden.as_bytes(), "{request:?}");
            assert_eq!(Request::decode_frame_body(golden.as_bytes()), Ok(request));
        }
    }

    #[test]
    fn a_request_claims_nothing_the_authority_decides() {
        // No approver, no level, no scope, no life, no use count, no grant:
        // each is an undeclared member, and refused.
        for extra in [
            r#""approver":"uid:2001""#,
            r#""assurance":"A2""#,
            r#""scope":"path_subtree""#,
            r#""ttl_s":86400"#,
            r#""max_uses":100"#,
            r#""standing_grant":true"#,
            r#""uid":2001"#,
            r#""tty":"/dev/pts/3""#,
            r#""remember":true"#,
        ] {
            let text = format!(
                r#"{{"binding_sha256":"{HASH}","decision":"APPROVE","kind":"approver.decide","protocol":1,"request_id":"{ID}",{extra}}}"#
            );
            assert!(
                matches!(request(&text), Err(Malformed::Refused(_))),
                "{extra} decoded"
            );
        }
    }

    #[test]
    fn a_revocation_has_one_canonical_spelling_and_claims_nothing() {
        // M6.3.1 (ADR-0082 §9): the target -- the request, its approval and
        // its binding, each as shown -- and nothing a revocation could be
        // widened or misattributed by: no revoker, approver, level, reason,
        // use count, scope or standing grant.
        let revoke = Request::Revoke {
            request_id: RequestId::new(ID).unwrap(),
            approval_id: Digest::new(HASH).unwrap(),
            binding_sha256: Digest::new(ID).unwrap(),
        };
        let golden = format!(
            r#"{{"approval_id":"{HASH}","binding_sha256":"{ID}","kind":"approver.revoke","protocol":1,"request_id":"{ID}"}}"#
        );
        let frame = revoke.encode_frame().unwrap();
        assert_eq!(body(&frame), golden.as_bytes());
        assert_eq!(Request::decode_frame_body(golden.as_bytes()), Ok(revoke));
        for extra in [
            r#""revoker":"uid:2002""#,
            r#""approver":"uid:2001""#,
            r#""assurance":"A2""#,
            r#""uid":2001"#,
            r#""reason":"x""#,
            r#""uses":0"#,
            r#""max_uses":9"#,
            r#""scope":"path_subtree""#,
            r#""standing_grant":true"#,
            r#""force":true"#,
        ] {
            let text = format!(
                r#"{{"approval_id":"{HASH}","binding_sha256":"{ID}","kind":"approver.revoke","protocol":1,"request_id":"{ID}",{extra}}}"#
            );
            assert!(
                matches!(request(&text), Err(Malformed::Refused(_))),
                "{extra} decoded"
            );
        }
        // Its answer: the approval, and the uses that stand -- never more
        // than its limit.
        let revoked = Response::revoked(
            RequestId::new(ID).unwrap(),
            Digest::new(HASH).unwrap(),
            Uses::new(1).unwrap(),
            Uses::new(2).unwrap(),
        );
        let frame = revoked.encode_frame().unwrap();
        assert_eq!(
            body(&frame),
            format!(
                r#"{{"approval_id":"{HASH}","kind":"approver.revoked","max_uses":2,"protocol":1,"request_id":"{ID}","uses":1}}"#
            )
            .as_bytes()
        );
        assert_eq!(Response::decode_frame_body(body(&frame)), Ok(revoked));
        let overspent = format!(
            r#"{{"approval_id":"{HASH}","kind":"approver.revoked","max_uses":1,"protocol":1,"request_id":"{ID}","uses":2}}"#
        );
        assert!(Response::decode_frame_body(overspent.as_bytes()).is_err());
        // A revocation is never read as a response, nor its answer as a
        // request.
        assert!(Response::decode_frame_body(golden.as_bytes()).is_err());
        assert!(Request::decode_frame_body(body(&frame)).is_err());
    }

    #[test]
    fn version_one_keeps_every_message_it_had_beside_the_revocation() {
        // M6.3.1 (ADR-0082 §9): `approver.revoke` was added to version 1
        // additively. Every message M6.3 defined keeps its exact bytes, the
        // version is still the one value, and the refusal codes a client of
        // M6.3 can receive -- every one but the four only a revocation is
        // answered with -- keep their spelling.
        assert_eq!(PROTOCOL, 1);
        for (request, golden) in [
            (
                Request::List,
                r#"{"kind":"approver.list","protocol":1}"#.to_owned(),
            ),
            (
                Request::Show(RequestId::new(ID).unwrap()),
                format!(r#"{{"kind":"approver.show","protocol":1,"request_id":"{ID}"}}"#),
            ),
            (
                Request::Decide {
                    request_id: RequestId::new(ID).unwrap(),
                    binding_sha256: Digest::new(HASH).unwrap(),
                    decision: Verdict::Deny,
                },
                format!(
                    r#"{{"binding_sha256":"{HASH}","decision":"DENY","kind":"approver.decide","protocol":1,"request_id":"{ID}"}}"#
                ),
            ),
        ] {
            assert_eq!(body(&request.encode_frame().unwrap()), golden.as_bytes());
        }
        let m6_3 = [
            "MALFORMED_REQUEST",
            "UNSUPPORTED_PROTOCOL",
            "UNKNOWN_REQUEST",
            "NOT_PENDING",
            "EXPIRED",
            "RUN_ENDED",
            "BINDING_MISMATCH",
            "UNKNOWN_APPROVER",
            "SELF_APPROVAL",
            "ASSURANCE_UNAVAILABLE",
            "UNAVAILABLE",
        ];
        let revocation = [
            "NOT_GRANTED",
            "APPROVAL_MISMATCH",
            "NOT_GRANTOR",
            "NOT_REVOCABLE",
        ];
        // M6.4 (ADR-0084 §13): the two codes only a grant operation is
        // answered with.
        let grant = ["UNKNOWN_GRANT", "PREDICATE_MISMATCH"];
        for code in m6_3.iter().chain(revocation.iter()).chain(grant.iter()) {
            let text = format!(r#"{{"code":"{code}","kind":"approver.refused","protocol":1}}"#);
            match Response::decode_frame_body(text.as_bytes()) {
                Ok(Response::Refused(decoded)) => assert_eq!(decoded.as_str(), *code),
                other => panic!("{code}: {other:?}"),
            }
        }
        assert_eq!(
            RefusalCode::ALL.len(),
            m6_3.len() + revocation.len() + grant.len(),
            "a code no decision named"
        );
    }

    #[test]
    fn every_malformed_request_is_refused_and_says_so() {
        let malformed = [
            // Not an object, not JSON, not UTF-8.
            "[]".to_owned(),
            "approve".to_owned(),
            String::from_utf8_lossy(b"{\"kind\":\"approver.list\",\"protocol\":1,\"x\":\"\xff\"}")
                .into_owned(),
            // Missing members.
            r#"{"kind":"approver.list"}"#.to_owned(),
            r#"{"protocol":1}"#.to_owned(),
            r#"{"kind":"approver.show","protocol":1}"#.to_owned(),
            format!(
                r#"{{"kind":"approver.decide","protocol":1,"request_id":"{ID}","decision":"APPROVE"}}"#
            ),
            // A duplicate member.
            r#"{"kind":"approver.list","kind":"approver.list","protocol":1}"#.to_owned(),
            // An unknown operation, a revocation naming nothing or only part
            // of its target, and a response sent as a request.
            r#"{"kind":"approver.grant","protocol":1}"#.to_owned(),
            r#"{"kind":"approver.revoke","protocol":1}"#.to_owned(),
            format!(
                r#"{{"binding_sha256":"{HASH}","kind":"approver.revoke","protocol":1,"request_id":"{ID}"}}"#
            ),
            format!(
                r#"{{"approval_id":"{}","binding_sha256":"{HASH}","kind":"approver.revoke","protocol":1,"request_id":"{ID}"}}"#,
                HASH.to_uppercase()
            ),
            r#"{"kind":"approver.refused","protocol":1,"code":"EXPIRED"}"#.to_owned(),
            r#"{"kind":"approver.revoked","protocol":1}"#.to_owned(),
            // An id that is not one: upper case, short, long, with a NUL.
            format!(
                r#"{{"kind":"approver.show","protocol":1,"request_id":"{}"}}"#,
                ID.to_uppercase()
            ),
            format!(
                r#"{{"kind":"approver.show","protocol":1,"request_id":"{}"}}"#,
                &ID[1..]
            ),
            format!(r#"{{"kind":"approver.show","protocol":1,"request_id":"{ID}0"}}"#),
            format!(
                r#"{{"kind":"approver.show","protocol":1,"request_id":"{}\u0000"}}"#,
                &ID[1..]
            ),
            // A third word for a decision, and a lower-case one.
            format!(
                r#"{{"binding_sha256":"{HASH}","decision":"ALWAYS","kind":"approver.decide","protocol":1,"request_id":"{ID}"}}"#
            ),
            format!(
                r#"{{"binding_sha256":"{HASH}","decision":"approve","kind":"approver.decide","protocol":1,"request_id":"{ID}"}}"#
            ),
            // The protocol as a string, or a float.
            r#"{"kind":"approver.list","protocol":"1"}"#.to_owned(),
            r#"{"kind":"approver.list","protocol":1.5}"#.to_owned(),
            // Nesting past the depth bound.
            format!(
                r#"{{"kind":"approver.list","protocol":1,"x":{}1{}}}"#,
                "[".repeat(40),
                "]".repeat(40)
            ),
            // Trailing bytes after the one value.
            r#"{"kind":"approver.list","protocol":1} {}"#.to_owned(),
        ];
        for text in &malformed {
            assert_eq!(
                request(text).map_err(|m| m.code()),
                Err(RefusalCode::MalformedRequest),
                "{text}"
            );
        }
        let raw_invalid_utf8 = b"{\"kind\":\"approver.list\",\"protocol\":1,\"x\":\"\xff\"}";
        assert_eq!(
            Request::decode_frame_body(raw_invalid_utf8).map_err(|m| m.code()),
            Err(RefusalCode::MalformedRequest)
        );
    }

    #[test]
    fn another_protocol_version_is_named_as_such() {
        for version in [0, 2, 65_535] {
            let text = format!(r#"{{"kind":"approver.list","protocol":{version}}}"#);
            assert_eq!(request(&text), Err(Malformed::OtherProtocol), "{version}");
            assert_eq!(
                Malformed::OtherProtocol.code(),
                RefusalCode::UnsupportedProtocol
            );
        }
    }

    #[test]
    fn a_request_over_its_bound_is_refused_unparsed() {
        let padding = "a".repeat(MAX_REQUEST_BODY);
        let text = format!(r#"{{"kind":"approver.list","protocol":1,"p":"{padding}"}}"#);
        let Err(Malformed::Refused(error)) = request(&text) else {
            panic!("decoded")
        };
        assert_eq!(error.code, ErrorCode::FrameTooLarge);
        // The bound is the header's: a decoder bounded to it refuses a frame
        // declaring more before a body byte is stored.
        let mut decoder = FrameDecoder::bounded(MAX_REQUEST_BODY);
        let declared = u32::try_from(MAX_REQUEST_BODY + 1).unwrap().to_be_bytes();
        let header = [declared[0], declared[1], declared[2], declared[3], 0x01];
        let error = decoder.feed(&header).unwrap_err();
        assert_eq!(error.code, ErrorCode::FrameTooLarge);
    }

    fn detail(state: RequestState) -> RequestDetail {
        RequestDetail {
            request_id: RequestId::new(ID).unwrap(),
            state,
            decidable: state == RequestState::Pending,
            run_id: RunId::from_uuid(
                (1_760_000_000_000_u128 << 80) | (0x7 << 76) | (0b10 << 62) | 1,
            )
            .unwrap(),
            session_id: SessionId::from_uuid(
                (1_760_000_000_000_u128 << 80) | (0x7 << 76) | (0b10 << 62) | 2,
            )
            .unwrap(),
            requester: Principal::new("uid:1001").unwrap(),
            epoch: EpochNumber::new(3).unwrap(),
            rule_id: Label::new("approve-fixture").unwrap(),
            policy_revision: Digest::new(HASH).unwrap(),
            scope: Label::new("exact_action").unwrap(),
            ttl_s: Seconds::new(600).unwrap(),
            max_uses: Uses::new(1).unwrap(),
            assurance_required: Assurance::A1,
            requested_ms: Millis::new(1_000).unwrap(),
            not_after_ms: Millis::new(601_000).unwrap(),
            decided_ms: (state != RequestState::Pending).then(|| Millis::new(2_000).unwrap()),
            binding_schema: Label::new("the-binding-schema").unwrap(),
            binding_sha256: Digest::new(HASH).unwrap(),
            binding: BindingText::new(r#"{"schema":"x"}"#).unwrap(),
            approval: (state == RequestState::Granted).then(|| ApprovalView {
                approval_id: Digest::new(ID).unwrap(),
                approver: Principal::new("uid:2001").unwrap(),
                channel: Channel::ApproverEndpoint,
                assurance: Assurance::A1,
                state: ApprovalState::Open,
                uses: Uses::new(0).unwrap(),
                max_uses: Uses::new(1).unwrap(),
                not_after_ms: Millis::new(602_000).unwrap(),
            }),
            now_ms: Millis::new(1_500).unwrap(),
        }
    }

    #[test]
    fn every_response_survives_its_round_trip() {
        let summary = Summary {
            request_id: RequestId::new(ID).unwrap(),
            run_id: detail(RequestState::Pending).run_id,
            requester: Principal::new("uid:1001").unwrap(),
            rule_id: Label::new("approve-fixture").unwrap(),
            binding_sha256: Digest::new(HASH).unwrap(),
            requested_ms: Millis::new(1).unwrap(),
            not_after_ms: Millis::new(2).unwrap(),
        };
        let responses = [
            Response::listed(
                Waiting::new(1).unwrap(),
                Summaries::new(vec![summary]).unwrap(),
                Millis::new(5).unwrap(),
            ),
            Response::listed(
                Waiting::new(0).unwrap(),
                Summaries::new(Vec::new()).unwrap(),
                Millis::new(5).unwrap(),
            ),
            Response::shown(detail(RequestState::Pending)),
            Response::shown(detail(RequestState::Granted)),
            Response::shown(detail(RequestState::Denied)),
            Response::decided(
                RequestId::new(ID).unwrap(),
                Outcome::Granted,
                Some(Digest::new(HASH).unwrap()),
            ),
            Response::decided(RequestId::new(ID).unwrap(), Outcome::Denied, None),
            Response::Refused(RefusalCode::BindingMismatch),
            Response::revoked(
                RequestId::new(ID).unwrap(),
                Digest::new(HASH).unwrap(),
                Uses::new(0).unwrap(),
                Uses::new(1).unwrap(),
            ),
            Response::Refused(RefusalCode::NotGrantor),
            Response::Refused(RefusalCode::NotRevocable),
        ];
        for response in responses {
            let frame = response.encode_frame().unwrap();
            assert_eq!(Response::decode_frame_body(body(&frame)), Ok(response));
        }
        let refused = Response::Refused(RefusalCode::NotPending)
            .encode_frame()
            .unwrap();
        assert_eq!(
            body(&refused),
            br#"{"code":"NOT_PENDING","kind":"approver.refused","protocol":1}"#
        );
    }

    #[test]
    fn an_inconsistent_response_is_refused() {
        // A grant without its approval, a denial with one, a decided request
        // called decidable, a listing longer than what waits.
        let mut granted = detail(RequestState::Granted);
        granted.approval = None;
        let mut denied = detail(RequestState::Denied);
        denied.approval = detail(RequestState::Granted).approval;
        let mut decidable = detail(RequestState::Denied);
        decidable.decidable = true;
        for bad in [granted, denied, decidable] {
            let value = Shown {
                kind: ApproverKind::Shown,
                protocol: protocol(),
                request: bad,
            }
            .encode()
            .unwrap();
            let bytes = json::to_canonical_bytes(&value);
            assert!(Response::decode_frame_body(&bytes).is_err());
        }
        let lying = Decided {
            kind: ApproverKind::Decided,
            protocol: protocol(),
            request_id: RequestId::new(ID).unwrap(),
            outcome: Outcome::Denied,
            approval_id: Some(Digest::new(HASH).unwrap()),
        };
        let bytes = json::to_canonical_bytes(&lying.encode().unwrap());
        assert!(Response::decode_frame_body(&bytes).is_err());
        // A request is never read as a response, nor a response as a request.
        assert!(Response::decode_frame_body(br#"{"kind":"approver.list","protocol":1}"#).is_err());
        assert!(
            Request::decode_frame_body(
                br#"{"kind":"approver.listed","now_ms":1,"protocol":1,"requests":[],"waiting":0}"#
            )
            .is_err()
        );
    }

    // ------------------------------------------------------------------
    // M6.4 (ADR-0084 §13): the grant operations.
    // ------------------------------------------------------------------

    fn summary() -> GrantSummary {
        GrantSummary {
            grant_id: Digest::new(ID).unwrap(),
            beneficiary: Principal::new("uid:1000").unwrap(),
            granted_by: Principal::new("uid:2001").unwrap(),
            channel: Channel::ApproverEndpoint,
            assurance: Assurance::A2,
            agent_profile: Label::new("coder").unwrap(),
            agent_profile_revision: Revision::new(1).unwrap(),
            workspace_id: Label::new("ws").unwrap(),
            rule_id: Label::new("approve-novel-exec").unwrap(),
            scope: Label::new("executable_and_argv").unwrap(),
            predicate_schema: Label::new("direwolf.standing_grant.predicate.v1").unwrap(),
            predicate_sha256: Digest::new(HASH).unwrap(),
            predicate: PredicateText::new(r#"{"schema":"x"}"#).unwrap(),
            max_taint: TaintCeiling::None,
            interactive_only: false,
            created_ms: Millis::new(1_000).unwrap(),
            not_after_ms: Millis::new(1_000 + MAX_GRANT_LIFE_MS).unwrap(),
            max_uses_total: Uses::new(20),
            max_uses_per_day: Uses::new(5),
            uses: Uses::new(3).unwrap(),
            uses_today: Uses::new(2).unwrap(),
            state: GrantState::Open,
            policy: PolicyStatus::Current,
            usable: false,
        }
    }

    #[test]
    fn each_grant_request_has_one_canonical_spelling_and_claims_nothing() {
        let cases = [
            (
                Request::GrantList,
                r#"{"kind":"grant.list","protocol":1}"#.to_owned(),
            ),
            (
                Request::GrantCreate,
                r#"{"kind":"grant.create","protocol":1}"#.to_owned(),
            ),
            (
                Request::GrantRevoke {
                    grant_id: Digest::new(ID).unwrap(),
                    predicate_sha256: Digest::new(HASH).unwrap(),
                },
                format!(
                    r#"{{"grant_id":"{ID}","kind":"grant.revoke","predicate_sha256":"{HASH}","protocol":1}}"#
                ),
            ),
        ];
        for (request, golden) in cases {
            let frame = request.encode_frame().unwrap();
            assert_eq!(body(&frame), golden.as_bytes(), "{request:?}");
            assert_eq!(Request::decode_frame_body(golden.as_bytes()), Ok(request));
        }
        // A creation carries nothing a grant could be made from, and claims
        // nothing a presence factor would prove: every member beyond its
        // kind and protocol is undeclared, and refused.
        for extra in [
            r#""assurance":"A2""#,
            r#""presence":"0000""#,
            r#""verified":true"#,
            r#""predicate":"{}""#,
            r#""beneficiary":"uid:1000""#,
            r#""not_after_ms":1"#,
            r#""max_uses_total":1"#,
            r#""scope":"executable_and_argv""#,
            r#""standing_grant":true"#,
            r#""approval_id":"x""#,
        ] {
            let text = format!(r#"{{"kind":"grant.create","protocol":1,{extra}}}"#);
            assert!(
                matches!(request(&text), Err(Malformed::Refused(_))),
                "{extra} decoded"
            );
        }
        // A revocation names its target and nothing else.
        for extra in [r#""revoker":"uid:2001""#, r#""reason":"x""#, r#""uses":0"#] {
            let text = format!(
                r#"{{"grant_id":"{ID}","kind":"grant.revoke","predicate_sha256":"{HASH}","protocol":1,{extra}}}"#
            );
            assert!(
                matches!(request(&text), Err(Malformed::Refused(_))),
                "{extra} decoded"
            );
        }
        // A response kind is never a request.
        for kind in ["grant.listed", "grant.revoked"] {
            let text = format!(r#"{{"kind":"{kind}","protocol":1}}"#);
            assert!(
                matches!(request(&text), Err(Malformed::Refused(_))),
                "{kind}"
            );
        }
    }

    /// One way a listed grant is made inconsistent.
    type Change = fn(&mut GrantSummary);

    #[test]
    fn every_grant_response_survives_its_round_trip_and_an_inconsistent_one_is_refused() {
        let listed = Response::grants_listed(
            GrantCount::new(3).unwrap(),
            GrantSummaries::new(vec![summary()]).unwrap(),
            Millis::new(5_000).unwrap(),
        );
        let empty = Response::grants_listed(
            GrantCount::new(0).unwrap(),
            GrantSummaries::new(Vec::new()).unwrap(),
            Millis::new(5_000).unwrap(),
        );
        let revoked = Response::grant_revoked(Digest::new(ID).unwrap(), Uses::new(3).unwrap());
        for response in [listed, empty, revoked] {
            let frame = response.encode_frame().unwrap();
            assert_eq!(Response::decode_frame_body(body(&frame)), Ok(response));
        }
        let bad: [(&str, Change); 8] = [
            ("a life past the cap", |s| {
                s.not_after_ms = Millis::new(1_001 + MAX_GRANT_LIFE_MS).unwrap();
            }),
            ("no life", |s| s.not_after_ms = s.created_ms),
            ("uses past the total", |s| s.uses = Uses::new(21).unwrap()),
            ("today past the day", |s| {
                s.uses_today = Uses::new(6).unwrap();
            }),
            ("usable but revoked", |s| {
                s.usable = true;
                s.state = GrantState::Revoked;
            }),
            ("usable but fenced", |s| {
                s.usable = true;
                s.policy = PolicyStatus::Fenced;
            }),
            ("an A1 grant", |s| s.assurance = Assurance::A1),
            ("a self-grant", |s| {
                s.granted_by = Principal::new("uid:1000").unwrap();
            }),
        ];
        for (what, change) in bad {
            let mut grant = summary();
            change(&mut grant);
            let response = Response::GrantListed(GrantListed {
                kind: ApproverKind::GrantListed,
                protocol: protocol(),
                total: GrantCount::new(1).unwrap(),
                grants: GrantSummaries::new(vec![grant]).unwrap(),
                now_ms: Millis::new(5_000).unwrap(),
            });
            assert!(response.encode_frame().is_err(), "{what} was sent");
        }
        let short = Response::GrantListed(GrantListed {
            kind: ApproverKind::GrantListed,
            protocol: protocol(),
            total: GrantCount::new(0).unwrap(),
            grants: GrantSummaries::new(vec![summary()]).unwrap(),
            now_ms: Millis::new(5_000).unwrap(),
        });
        assert!(short.encode_frame().is_err(), "more listed than exist");
    }

    #[test]
    fn a_principal_is_one_spelling_of_one_uid() {
        for good in ["uid:0", "uid:1001", "uid:4294967295"] {
            assert!(Principal::new(good).is_some(), "{good}");
        }
        for bad in [
            "uid:",
            "uid:01",
            "uid:4294967296",
            "user:1001",
            "uid:-1",
            "uid: 1",
            "uid:1001\n",
        ] {
            assert!(Principal::new(bad).is_none(), "{bad}");
        }
    }
}
