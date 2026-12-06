//! M6.4: standing grants ([ADR-0084], Proposed) -- a durable, bounded
//! predicate bound to one principal, one agent profile revision, one
//! workspace, one rule and one policy activation, with a life of at most 90
//! days, optional total and daily use limits, and its conditions.
//!
//! # What exists in which build
//!
//! **Creating a standing grant is an A2 act** (ADR-0078 §1) and no presence
//! factor exists (ADR-0078 OD-3), so this module is in two halves:
//!
//! | | shipped build | test builds |
//! |---|---|---|
//! | schema 17's tables, triggers and indexes | yes | yes |
//! | the predicate, its encoding, decoding and membership; limits, life, conditions | yes (no production caller yet) | yes |
//! | the activation fence at start ([`fence`]) | yes | yes |
//! | `grant.list` ([`listing`]) and the grantor's `grant.revoke` ([`revoke_standing_grant`]) | yes | yes |
//! | `grant.create` | refused `ASSURANCE_UNAVAILABLE` by the approver endpoint | refused there too |
//! | a creation, a match and a use (`grant_match.rs`) | **not compiled** | the presence fixture's |
//!
//! In a shipped build [`consider`] answers at once and reads nothing: there
//! is no presence verifier to re-verify a grant's creation, so no stored
//! row -- whatever its `assurance` says, however it got there -- is ever
//! honoured, and a launch costs nothing for a feature that cannot be used.
//! [`consume`] there is an invariant failure no launch can reach: a plan
//! never holds a grant to spend.
//!
//! # Who may write
//!
//! | write | by | when |
//! |---|---|---|
//! | a grant | `grant_match::create` | test builds only, with a presence fixture's verification |
//! | a use | `grant_match::consume` | test builds only: a launch's intent transaction, after the intent |
//! | an end `EXPIRED` | [`settle`], [`fence`], [`revoke_standing_grant`] | a grant observed past its life |
//! | an end `REVOKED` | [`revoke_standing_grant`] | its grantor's `grant.revoke`, under ADR-0064's ending section |
//! | an end `POLICY_INVALIDATED` | [`fence`] | a start that activated another policy, mode, flag set or ceiling |
//! | `EXHAUSTED` | the database | the use that reaches the total |
//!
//! TX077 keeps every other module from writing `standing_grant*`.
//!
//! [ADR-0084]: ../../../../../docs/adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "creation, matching and use are compiled into test builds only (ADR-0084 section 12); the foundations they call have no shipped caller until a presence factor exists"
    )
)]

#[cfg(unix)]
use dwk_proto::approverp;
use dwk_proto::json::{self, Object, ParseOptions, Value};
use dwk_proto::wire::guard::Address;
use dwk_proto::wire::id::{InvocationId, RunId};
use rusqlite::OptionalExtension as _;

use crate::capability::{ArgvToken, ExecutableIdentity, MethodSet, Verb};
use crate::policy::{
    ApprovalScopeKind, CanonicalAction, Origin, PolicyContext, RuleId, TaintLevel,
};
use crate::resource::fs::FileIdentity;
use crate::secret::metadata::SecretHandle;
use dwk_proto::brokerp::sandbox::AssuranceLevel;

use super::audit::{AuditEvent, Fields};
use super::binding::{self, BoundEnvironment};
use super::digest::{self, Sha256Hash};
use super::error::AuthorityError;
use super::gate;
use super::lease::to_sql;
use super::policy_state::ActiveAuthority;
use super::{CrashPoint, Work, approvals};

/// The predicate's schema: version 1 of its member set and meaning
/// (ADR-0084 §3). A changed member set is a new string, never this one
/// reread, and never `direwolf.approval.binding.v1`.
pub(crate) const PREDICATE_SCHEMA: &str = "direwolf.standing_grant.predicate.v1";

/// The longest life a standing grant has: 90 periods of 86 400 000 ms on the
/// registry clock -- 7 776 000 s -- with no calendar arithmetic (ADR-0084
/// §6). Nothing configures, raises or extends it; schema 17 states it again.
pub(crate) const MAX_STANDING_GRANT_TTL_MS: u64 = 7_776_000_000;

/// One day of the registry clock: a use's day is `used_ms / GRANT_DAY_MS`, a
/// UTC day since the epoch.
pub(crate) const GRANT_DAY_MS: u64 = 86_400_000;

/// The largest total use limit a grant may have.
pub(crate) const MAX_GRANT_USES_TOTAL: u32 = 10_000;

/// The largest daily use limit a grant may have.
pub(crate) const MAX_GRANT_USES_PER_DAY: u32 = 1_000;

/// The most exact argument vectors one `executable_and_argv` predicate
/// holds (ADR-0084 §5).
pub(crate) const MAX_ARGV_VECTORS: usize = 8;

/// The most tokens one of its vectors holds.
pub(crate) const MAX_ARGV_TOKENS: usize = 16;

/// The most members a `path_set` or a `host_and_methods` address set holds:
/// the binding's bound (ADR-0079).
pub(crate) const MAX_PREDICATE_MEMBERS: usize = binding::MAX_SET_MEMBERS;

/// The largest canonical predicate. Schema 17 and the approver protocol
/// state the same number.
pub(crate) const MAX_PREDICATE_BYTES: usize = 16 * 1024;

/// The most open grants a store holds, across every beneficiary: a creation
/// past it is refused.
pub(crate) const MAX_OPEN_GRANTS: i64 = 64;

/// The most open grants one launch examines: its beneficiary's, profile
/// revision's, workspace's and rule's, oldest first, through one index.
pub(crate) const MAX_GRANT_CANDIDATES: i64 = 16;

/// The one channel a grant's creation could arrive on (ADR-0077 OD-1).
pub(crate) const CHANNEL: &str = "APPROVER_ENDPOINT";

const _: () = assert!(MAX_PREDICATE_BYTES == dwk_proto::approverp::MAX_PREDICATE_BYTES);
const _: () = assert!(MAX_STANDING_GRANT_TTL_MS == dwk_proto::approverp::MAX_GRANT_LIFE_MS);

// ---------------------------------------------------------------------------
// The lifecycle.
// ---------------------------------------------------------------------------

/// Where a grant stands (ADR-0084 §9). Every end is terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantState {
    /// Usable while every guard holds.
    Open,
    /// Its last use was spent.
    Exhausted,
    /// Observed past its life.
    Expired,
    /// Revoked by its grantor.
    Revoked,
    /// Its activation is no longer the active one.
    PolicyInvalidated,
}

impl GrantState {
    /// The stored spelling.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Exhausted => "EXHAUSTED",
            Self::Expired => "EXPIRED",
            Self::Revoked => "REVOKED",
            Self::PolicyInvalidated => "POLICY_INVALIDATED",
        }
    }

    /// Parse the stored spelling, exactly.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        [
            Self::Open,
            Self::Exhausted,
            Self::Expired,
            Self::Revoked,
            Self::PolicyInvalidated,
        ]
        .into_iter()
        .find(|state| state.as_str() == text)
    }
}

// ---------------------------------------------------------------------------
// The predicate.
// ---------------------------------------------------------------------------

/// Why no predicate was built. Each is a refusal, never a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PredicateError {
    /// `exact_action` is never a grant's predicate (APPROVALS.md §4).
    ExactAction,
    /// A kind with no trusted producer of its membership (`path_subtree`),
    /// or one whose route is an A2 class and so cannot be created now.
    UnsupportedScope,
    /// A set that must name something names nothing.
    EmptySet,
    /// A set, a vector or a token is past its bound.
    TooManyMembers,
    /// A set names one member twice.
    DuplicateMember,
    /// A value no predicate can hold: a token outside `ArgvToken`'s grammar,
    /// a host name, port, handle or revision that is not one.
    Malformed,
    /// The canonical predicate is past [`MAX_PREDICATE_BYTES`].
    TooLarge,
}

/// The breadth of a standing grant (ADR-0084 §4). Its members are canonical
/// spellings of identities: an executable by path and SHA-256, a file by
/// device and inode, a host by name, port and every pinned address, a
/// credential by handle and revision -- never a path string, a prefix or a
/// pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantScope(Scope);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Scope {
    /// An executable with exact argument vectors (the one creatable kind).
    ExecutableAndArgv {
        path: String,
        sha256: String,
        argv: Vec<Vec<String>>,
    },
    /// One verb on a set of files (component foundation).
    PathSet {
        verb: String,
        files: Vec<(u64, u64)>,
    },
    /// A host, its port, its whole pinned address set and its methods
    /// (component foundation).
    HostAndMethods {
        host: String,
        port: u16,
        addresses: Vec<String>,
        methods: Vec<String>,
    },
    /// A credential at a revision against one origin (component foundation).
    CredentialUse {
        handle: String,
        revision: u64,
        host: String,
        port: u16,
    },
}

/// Sorted and duplicate-free, or why not.
fn unique_sorted<T: Ord>(mut members: Vec<T>, max: usize) -> Result<Vec<T>, PredicateError> {
    if members.is_empty() {
        return Err(PredicateError::EmptySet);
    }
    if members.len() > max {
        return Err(PredicateError::TooManyMembers);
    }
    members.sort();
    if members
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a == b))
    {
        return Err(PredicateError::DuplicateMember);
    }
    Ok(members)
}

/// One exact argument vector: each element a whole `ArgvToken`, in order.
fn vector(tokens: &[&str]) -> Result<Vec<String>, PredicateError> {
    if tokens.len() > MAX_ARGV_TOKENS {
        return Err(PredicateError::TooManyMembers);
    }
    tokens
        .iter()
        .map(|token| {
            ArgvToken::new(token)
                .map(|t| t.as_str().to_owned())
                .ok_or(PredicateError::Malformed)
        })
        .collect()
}

impl GrantScope {
    /// Whether a rule's scope kind can be a grant's at all: never
    /// `exact_action`, and never `path_subtree`, whose membership no
    /// producer proves.
    pub(crate) const fn kind_allowed(kind: ApprovalScopeKind) -> Result<(), PredicateError> {
        match kind {
            ApprovalScopeKind::ExactAction => Err(PredicateError::ExactAction),
            ApprovalScopeKind::PathSubtree => Err(PredicateError::UnsupportedScope),
            ApprovalScopeKind::PathSet
            | ApprovalScopeKind::ExecutableAndArgv
            | ApprovalScopeKind::HostAndMethods
            | ApprovalScopeKind::CredentialUse => Ok(()),
        }
    }

    /// An executable with at most [`MAX_ARGV_VECTORS`] exact argument
    /// vectors of at most [`MAX_ARGV_TOKENS`] tokens each.
    ///
    /// # Errors
    ///
    /// [`PredicateError`] for no vector, too many, one repeated, one too
    /// long, or a token outside `ArgvToken`'s grammar.
    pub(in crate::state) fn executable_and_argv(
        executable: &ExecutableIdentity,
        argv: &[&[&str]],
    ) -> Result<Self, PredicateError> {
        let vectors = argv
            .iter()
            .copied()
            .map(vector)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(Scope::ExecutableAndArgv {
            path: executable.path().to_string(),
            sha256: executable.digest().to_string(),
            argv: unique_sorted(vectors, MAX_ARGV_VECTORS)?,
        }))
    }

    /// One verb on a set of files, by identity (a component foundation: no
    /// grant of it can be created, ADR-0084 §4).
    ///
    /// # Errors
    ///
    /// [`PredicateError`] for no file, too many, or one repeated.
    pub(in crate::state) fn path_set(
        verb: Verb,
        files: &[FileIdentity],
    ) -> Result<Self, PredicateError> {
        let files = files.iter().map(|f| (f.device(), f.inode())).collect();
        Ok(Self(Scope::PathSet {
            verb: verb.to_string(),
            files: unique_sorted(files, MAX_PREDICATE_MEMBERS)?,
        }))
    }

    /// A decided host, its port, every address its answer pinned, and the
    /// methods (a component foundation).
    ///
    /// # Errors
    ///
    /// [`PredicateError`] for a name that is not a decided host name, port
    /// zero, no address or method, too many, or one repeated.
    pub(in crate::state) fn host_and_methods(
        host: &str,
        port: u16,
        addresses: &[Address],
        methods: MethodSet,
    ) -> Result<Self, PredicateError> {
        if !binding::host_name(host) || port == 0 {
            return Err(PredicateError::Malformed);
        }
        let addresses = addresses.iter().map(|a| binding::address(*a)).collect();
        let methods = methods
            .methods()
            .iter()
            .map(|m| m.as_str().to_owned())
            .collect();
        Ok(Self(Scope::HostAndMethods {
            host: host.to_owned(),
            port,
            addresses: unique_sorted(addresses, MAX_PREDICATE_MEMBERS)?,
            methods: unique_sorted(methods, MAX_PREDICATE_MEMBERS)?,
        }))
    }

    /// A credential at a revision against one origin (a component
    /// foundation).
    ///
    /// # Errors
    ///
    /// [`PredicateError::Malformed`] for a host that is not a decided name,
    /// port zero or revision zero.
    pub(in crate::state) fn credential_use(
        handle: &SecretHandle,
        revision: u64,
        host: &str,
        port: u16,
    ) -> Result<Self, PredicateError> {
        if !binding::host_name(host) || port == 0 || revision == 0 {
            return Err(PredicateError::Malformed);
        }
        Ok(Self(Scope::CredentialUse {
            handle: handle.as_str().to_owned(),
            revision,
            host: host.to_owned(),
            port,
        }))
    }

    /// Its kind.
    pub(crate) const fn kind(&self) -> ApprovalScopeKind {
        match self.0 {
            Scope::ExecutableAndArgv { .. } => ApprovalScopeKind::ExecutableAndArgv,
            Scope::PathSet { .. } => ApprovalScopeKind::PathSet,
            Scope::HostAndMethods { .. } => ApprovalScopeKind::HostAndMethods,
            Scope::CredentialUse { .. } => ApprovalScopeKind::CredentialUse,
        }
    }

    /// Whether a grant of this scope can be created now (ADR-0084 §4): only
    /// `executable_and_argv` -- the sandboxed `process.exec` without a
    /// credential, the one A1 route. Every filesystem verb and the
    /// `net.http` hop are decided in `Environment::Host` and `secret.use` is
    /// A2 per action, so no grant could ever answer one.
    pub(crate) const fn creatable(&self) -> Result<(), PredicateError> {
        match self.0 {
            Scope::ExecutableAndArgv { .. } => Ok(()),
            Scope::PathSet { .. } | Scope::HostAndMethods { .. } | Scope::CredentialUse { .. } => {
                Err(PredicateError::UnsupportedScope)
            }
        }
    }

    fn value(&self) -> Result<Value, PredicateError> {
        let text = |s: &str| Value::String(s.to_owned());
        let number = |n: u64| Value::String(n.to_string());
        let strings = |items: &[String]| Value::Array(items.iter().map(|s| text(s)).collect());
        let mut members: Vec<(&str, Value)> = vec![("kind", text(self.kind().as_str()))];
        match &self.0 {
            Scope::ExecutableAndArgv { path, sha256, argv } => {
                members.push((
                    "executable",
                    object(vec![("path", text(path)), ("sha256", text(sha256))])?,
                ));
                members.push((
                    "argv",
                    Value::Array(argv.iter().map(|v| strings(v)).collect()),
                ));
            }
            Scope::PathSet { verb, files } => {
                members.push(("verb", text(verb)));
                let files = files
                    .iter()
                    .map(|(device, inode)| {
                        object(vec![("device", number(*device)), ("inode", number(*inode))])
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                members.push(("files", Value::Array(files)));
            }
            Scope::HostAndMethods {
                host,
                port,
                addresses,
                methods,
            } => {
                members.push(("host", text(host)));
                members.push(("port", number(u64::from(*port))));
                members.push(("addresses", strings(addresses)));
                members.push(("methods", strings(methods)));
            }
            Scope::CredentialUse {
                handle,
                revision,
                host,
                port,
            } => {
                members.push(("handle", text(handle)));
                members.push(("revision", number(*revision)));
                members.push(("host", text(host)));
                members.push(("port", number(u64::from(*port))));
            }
        }
        object(members)
    }
}

fn object(members: Vec<(&str, Value)>) -> Result<Value, PredicateError> {
    let mut out = Object::new();
    for (key, value) in members {
        out.insert(key.to_owned(), value)
            .map_err(|_| PredicateError::Malformed)?;
    }
    Ok(Value::Object(out))
}

/// An action a grant's predicate is asked to cover, as the authority
/// resolved and decided it -- never a runtime's description of one.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Proposed<'a> {
    /// A launch: the resolved executable and its checked argv, in order.
    Exec {
        /// The executable, as resolved.
        executable: &'a ExecutableIdentity,
        /// The checked arguments.
        argv: &'a [String],
    },
    /// A file action on one object, by identity.
    File {
        /// The verb.
        verb: Verb,
        /// The object.
        file: FileIdentity,
    },
    /// A request to a host: the decided name, the port, every pinned
    /// address and the method.
    Http {
        /// The decided name.
        host: &'a str,
        /// The port.
        port: u16,
        /// The whole pinned answer.
        addresses: &'a [Address],
        /// The method.
        method: &'a str,
    },
    /// A credential's use, at its current revision, against an origin.
    Credential {
        /// The handle.
        handle: &'a SecretHandle,
        /// Its current revision.
        revision: u64,
        /// The origin's decided name.
        host: &'a str,
        /// The origin's port.
        port: u16,
    },
}

/// A standing grant's canonical predicate (ADR-0084 §3): its scope and the
/// environment it applies in, RFC 8785, and their SHA-256. Holding one
/// grants nothing.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GrantPredicate {
    scope: GrantScope,
    environment: Vec<u8>,
    canonical: Vec<u8>,
    hash: Sha256Hash,
}

impl core::fmt::Debug for GrantPredicate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "GrantPredicate({})", self.hash)
    }
}

impl GrantPredicate {
    /// The predicate for `scope` in `environment`.
    ///
    /// # Errors
    ///
    /// [`PredicateError::TooLarge`] past [`MAX_PREDICATE_BYTES`];
    /// [`PredicateError::Malformed`] for an environment the binding's
    /// encoder refuses.
    pub(in crate::state) fn new(
        scope: GrantScope,
        environment: &BoundEnvironment,
    ) -> Result<Self, PredicateError> {
        let environment = environment
            .canonical_value()
            .map_err(|_| PredicateError::Malformed)?;
        let environment_bytes = json::to_canonical_bytes(&environment);
        let value = object(vec![
            ("schema", Value::String(PREDICATE_SCHEMA.to_owned())),
            ("scope", scope.value()?),
            ("environment", environment),
        ])?;
        let canonical = json::to_canonical_bytes(&value);
        if canonical.len() > MAX_PREDICATE_BYTES {
            return Err(PredicateError::TooLarge);
        }
        let hash = digest::plain(&canonical);
        Ok(Self {
            scope,
            environment: environment_bytes,
            canonical,
            hash,
        })
    }

    /// A stored predicate, read back: strict JSON, canonical, of this
    /// schema, of the one kind a grant can be created with, every member
    /// present and no other, each value one the constructors would have
    /// built -- and hashing to `digest`. Anything else is the store's fault.
    ///
    /// # Errors
    ///
    /// [`PredicateError`] for every way the bytes fail to be one.
    pub(in crate::state) fn decode(bytes: &[u8], digest: &str) -> Result<Self, PredicateError> {
        if bytes.len() > MAX_PREDICATE_BYTES {
            return Err(PredicateError::TooLarge);
        }
        let hash = digest::plain(bytes);
        if hash.to_hex() != digest {
            return Err(PredicateError::Malformed);
        }
        let value =
            json::parse(bytes, ParseOptions::dwkp()).map_err(|_| PredicateError::Malformed)?;
        if json::to_canonical_bytes(&value) != bytes {
            return Err(PredicateError::Malformed);
        }
        let Value::Object(top) = value else {
            return Err(PredicateError::Malformed);
        };
        let members = |object: &Object, names: &[&str]| -> bool {
            object.len() == names.len() && names.iter().all(|n| object.get(n).is_some())
        };
        if !members(&top, &["schema", "scope", "environment"]) {
            return Err(PredicateError::Malformed);
        }
        let as_str = |value: Option<&Value>| match value {
            Some(Value::String(text)) => Ok(text.clone()),
            _ => Err(PredicateError::Malformed),
        };
        if as_str(top.get("schema"))? != PREDICATE_SCHEMA {
            return Err(PredicateError::Malformed);
        }
        let Some(Value::Object(scope)) = top.get("scope") else {
            return Err(PredicateError::Malformed);
        };
        if as_str(scope.get("kind"))? != ApprovalScopeKind::ExecutableAndArgv.as_str() {
            return Err(PredicateError::UnsupportedScope);
        }
        if !members(scope, &["kind", "executable", "argv"]) {
            return Err(PredicateError::Malformed);
        }
        let Some(Value::Object(executable)) = scope.get("executable") else {
            return Err(PredicateError::Malformed);
        };
        if !members(executable, &["path", "sha256"]) {
            return Err(PredicateError::Malformed);
        }
        let path = as_str(executable.get("path"))?;
        let sha256 = as_str(executable.get("sha256"))?;
        let Some(Value::Array(vectors)) = scope.get("argv") else {
            return Err(PredicateError::Malformed);
        };
        let mut argv = Vec::with_capacity(vectors.len());
        for item in vectors {
            let Value::Array(tokens) = item else {
                return Err(PredicateError::Malformed);
            };
            let tokens = tokens
                .iter()
                .map(|t| as_str(Some(t)))
                .collect::<Result<Vec<_>, _>>()?;
            let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
            argv.push(vector(&refs)?);
        }
        let sorted = unique_sorted(argv.clone(), MAX_ARGV_VECTORS)?;
        if sorted != argv || sha256.len() != 64 || !path.starts_with('/') {
            return Err(PredicateError::Malformed);
        }
        let Some(environment) = top.get("environment") else {
            return Err(PredicateError::Malformed);
        };
        let scope = GrantScope(Scope::ExecutableAndArgv { path, sha256, argv });
        let rebuilt = object(vec![
            ("schema", Value::String(PREDICATE_SCHEMA.to_owned())),
            ("scope", scope.value()?),
            ("environment", environment.clone()),
        ])?;
        if json::to_canonical_bytes(&rebuilt) != bytes {
            return Err(PredicateError::Malformed);
        }
        Ok(Self {
            scope,
            environment: json::to_canonical_bytes(environment),
            canonical: bytes.to_vec(),
            hash,
        })
    }

    /// The canonical bytes: RFC 8785, UTF-8.
    pub(crate) fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    /// `SHA256` of [`Self::canonical_bytes`].
    pub(crate) const fn hash(&self) -> Sha256Hash {
        self.hash
    }

    /// Its scope.
    pub(crate) const fn scope(&self) -> &GrantScope {
        &self.scope
    }

    /// Whether `proposed`, in `environment`, is inside this predicate: the
    /// same environment, encoded the binding's way, and membership by
    /// identity -- an executable's path **and** digest with one of the exact
    /// argument vectors, whole; a file's device and inode under the same
    /// verb; the host's name, port and **whole** pinned address set with a
    /// listed method; a credential's handle at its revision against the
    /// same origin. Never a prefix, a pattern or a part.
    pub(in crate::state) fn admits(
        &self,
        proposed: &Proposed<'_>,
        environment: &BoundEnvironment,
    ) -> bool {
        let Ok(here) = environment.canonical_value() else {
            return false;
        };
        if json::to_canonical_bytes(&here) != self.environment {
            return false;
        }
        match (&self.scope.0, proposed) {
            (
                Scope::ExecutableAndArgv { path, sha256, argv },
                Proposed::Exec {
                    executable,
                    argv: asked,
                },
            ) => {
                executable.path().to_string() == *path
                    && executable.digest().to_string() == *sha256
                    && argv.iter().any(|vector| vector.as_slice() == *asked)
            }
            // A file of another verb, or one of the set's names now another
            // object, is outside: identity, never a spelling.
            (Scope::PathSet { verb, files }, Proposed::File { verb: asked, file }) => {
                asked.to_string() == *verb && files.contains(&(file.device(), file.inode()))
            }
            (
                Scope::HostAndMethods {
                    host,
                    port,
                    addresses,
                    methods,
                },
                Proposed::Http {
                    host: asked,
                    port: asked_port,
                    addresses: pinned,
                    method,
                },
            ) => {
                let mut pinned: Vec<String> = pinned.iter().map(|a| binding::address(*a)).collect();
                pinned.sort();
                pinned.dedup();
                host.as_str() == *asked
                    && port == asked_port
                    && *addresses == pinned
                    && methods.iter().any(|m| m.as_str() == *method)
            }
            (
                Scope::CredentialUse {
                    handle,
                    revision,
                    host,
                    port,
                },
                Proposed::Credential {
                    handle: asked,
                    revision: current,
                    host: asked_host,
                    port: asked_port,
                },
            ) => {
                asked.as_str() == handle.as_str()
                    && current == revision
                    && host.as_str() == *asked_host
                    && port == asked_port
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Limits, life, conditions.
// ---------------------------------------------------------------------------

/// A grant's use limits (ADR-0084 §6): each absent or in range, zero never
/// "unlimited", the daily one never above the total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GrantLimits {
    total: Option<u32>,
    per_day: Option<u32>,
}

impl GrantLimits {
    /// The limits, or `None` for a zero, one past its maximum, or a daily
    /// limit above the total.
    pub(crate) fn new(total: Option<u32>, per_day: Option<u32>) -> Option<Self> {
        let in_range = |value: Option<u32>, max: u32| value.is_none_or(|n| (1..=max).contains(&n));
        let ordered = total.zip(per_day).is_none_or(|(total, day)| day <= total);
        (in_range(total, MAX_GRANT_USES_TOTAL)
            && in_range(per_day, MAX_GRANT_USES_PER_DAY)
            && ordered)
            .then_some(Self { total, per_day })
    }

    /// The total limit.
    pub(crate) const fn total(self) -> Option<u32> {
        self.total
    }

    /// The daily limit.
    pub(crate) const fn per_day(self) -> Option<u32> {
        self.per_day
    }

    /// Whether one more use is allowed after `uses` in all and `today`
    /// today. Checked arithmetic: a count at its type's end allows nothing.
    /// No total limit is not "unlimited": a grant's uses are its use rows,
    /// numbered at most [`MAX_GRANT_USES_TOTAL`] by the store, so that is the
    /// most any grant spends in its life.
    pub(crate) fn allows(self, uses: u32, today: u32) -> bool {
        let next = |n: u32| n.checked_add(1);
        let total = self.total.unwrap_or(MAX_GRANT_USES_TOTAL);
        next(uses).is_some_and(|n| n <= total)
            && self
                .per_day
                .is_none_or(|day| next(today).is_some_and(|n| n <= day))
    }
}

/// Why a life was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifeError {
    /// No life: zero.
    Zero,
    /// Past [`MAX_STANDING_GRANT_TTL_MS`].
    PastCap,
    /// Past the clock's range (`u64`, or the protocol's 2^53 - 1).
    Overflow,
}

/// When a grant created at `created` for `life_ms` ends: mandatory,
/// non-zero, at most the cap, checked -- never wrapped (ADR-0084 §6).
///
/// # Errors
///
/// [`LifeError`].
pub(crate) fn not_after(created: u64, life_ms: u64) -> Result<u64, LifeError> {
    if life_ms == 0 {
        return Err(LifeError::Zero);
    }
    if life_ms > MAX_STANDING_GRANT_TTL_MS {
        return Err(LifeError::PastCap);
    }
    created
        .checked_add(life_ms)
        .filter(|end| *end <= dwk_proto::approverp::Millis::MAX)
        .ok_or(LifeError::Overflow)
}

/// The registry clock's day for `ms`: a UTC day since the epoch.
pub(crate) const fn day(ms: u64) -> u64 {
    match ms.checked_div(GRANT_DAY_MS) {
        Some(day) => day,
        None => 0,
    }
}

/// A grant's conditions (ADR-0084 §7): the most a run may have taken in --
/// `NONE` by default, `LOCAL_UNVERIFIED` only explicitly, and no spelling
/// for `EXTERNAL_UNTRUSTED` -- and whether it needs an interactive run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GrantConditions {
    max_taint: TaintLevel,
    interactive_only: bool,
}

impl Default for GrantConditions {
    fn default() -> Self {
        Self {
            max_taint: TaintLevel::None,
            interactive_only: false,
        }
    }
}

impl GrantConditions {
    /// The conditions, or `None` for a ceiling of `EXTERNAL_UNTRUSTED`.
    pub(crate) fn new(max_taint: TaintLevel, interactive_only: bool) -> Option<Self> {
        (max_taint != TaintLevel::ExternalUntrusted).then_some(Self {
            max_taint,
            interactive_only,
        })
    }

    /// The taint ceiling.
    pub(crate) const fn max_taint(self) -> TaintLevel {
        self.max_taint
    }

    /// Whether an interactive run is needed.
    pub(crate) const fn interactive_only(self) -> bool {
        self.interactive_only
    }

    /// Whether a run at `taint`, of `origin`, meets them -- both read from
    /// the decision's own kernel-owned context, never a cached answer.
    pub(crate) fn hold(self, taint: TaintLevel, origin: Origin) -> bool {
        taint != TaintLevel::ExternalUntrusted
            && taint <= self.max_taint
            && (!self.interactive_only || origin.attended())
    }
}

// ---------------------------------------------------------------------------
// A stored grant.
// ---------------------------------------------------------------------------

/// Every column a stored grant is read with, in [`Stored`]'s order: a
/// literal, so that each statement reading a grant is one string fixed at
/// compile time (`concat!`), never one assembled at run time (TX006).
macro_rules! grant_columns {
    () => {
        "grant_id, beneficiary, granted_by, channel, assurance, presence_sha256, \
         agent_profile, agent_profile_revision, workspace_id, rule_id, scope, \
         predicate_schema, predicate_sha256, predicate, max_taint, interactive_only, \
         activation_id, policy_revision, created_ms, not_after_ms, max_uses_total, \
         max_uses_per_day, uses, state"
    };
}

/// One grant, by its id.
const SELECT_BY_ID: &str = concat!(
    "SELECT ",
    grant_columns!(),
    " FROM standing_grant WHERE grant_id = ?1"
);

/// Every open grant, oldest first: the activation fence's.
const SELECT_OPEN: &str = concat!(
    "SELECT ",
    grant_columns!(),
    " FROM standing_grant WHERE state = 'OPEN' ORDER BY created_ms, grant_id"
);

/// One approver's grants, oldest first, at most `?2`: a listing's.
#[cfg(unix)]
const SELECT_BY_GRANTOR: &str = concat!(
    "SELECT ",
    grant_columns!(),
    " FROM standing_grant WHERE granted_by = ?1 ORDER BY created_ms, grant_id LIMIT ?2"
);

/// A stored grant, read back and checked: a row a guard can rely on, or an
/// invariant failure -- never a row a guard half-trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) grant_id: String,
    pub(crate) beneficiary: String,
    pub(crate) granted_by: String,
    pub(crate) presence_sha256: String,
    pub(crate) agent_profile: String,
    pub(crate) agent_profile_revision: i64,
    pub(crate) workspace_id: String,
    pub(crate) rule_id: String,
    pub(crate) scope: String,
    pub(crate) predicate_sha256: String,
    pub(crate) predicate: Vec<u8>,
    pub(crate) conditions: GrantConditions,
    pub(crate) activation_id: i64,
    pub(crate) policy_revision: String,
    pub(crate) created_ms: u64,
    pub(crate) not_after_ms: u64,
    pub(crate) limits: GrantLimits,
    pub(crate) uses: u32,
    pub(crate) state: GrantState,
}

type Raw = (
    (String, String, String, String, String, String),
    (String, i64, String, String, String, String),
    (String, Vec<u8>, String, i64, i64, String),
    (i64, i64, Option<i64>, Option<i64>, i64, String),
);

fn raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<Raw> {
    Ok((
        (
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
        ),
        (
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
            row.get(10)?,
            row.get(11)?,
        ),
        (
            row.get(12)?,
            row.get(13)?,
            row.get(14)?,
            row.get(15)?,
            row.get(16)?,
            row.get(17)?,
        ),
        (
            row.get(18)?,
            row.get(19)?,
            row.get(20)?,
            row.get(21)?,
            row.get(22)?,
            row.get(23)?,
        ),
    ))
}

/// A raw row, checked: every value one schema 17 admits, its life within
/// the cap, its predicate hashing to its digest. Anything else is the
/// store's fault, never honoured and never shown.
fn checked(raw: Raw) -> Result<Stored, AuthorityError> {
    let malformed = || AuthorityError::Invariant("a stored standing grant is malformed");
    let (
        (grant_id, beneficiary, granted_by, channel, assurance, presence_sha256),
        (agent_profile, agent_profile_revision, workspace_id, rule_id, scope, schema),
        (predicate_sha256, predicate, max_taint, interactive_only, activation_id, policy_revision),
        (created_ms, not_after_ms, total, per_day, uses, state),
    ) = raw;
    if channel != CHANNEL || assurance != "A2" || schema != PREDICATE_SCHEMA {
        return Err(malformed());
    }
    if digest::plain(&predicate).to_hex() != predicate_sha256 {
        return Err(AuthorityError::Invariant(
            "a stored standing grant's predicate does not hash to its digest",
        ));
    }
    let created_ms = u64::try_from(created_ms).map_err(|_| malformed())?;
    let not_after_ms = u64::try_from(not_after_ms).map_err(|_| malformed())?;
    let life = not_after_ms.checked_sub(created_ms).ok_or_else(malformed)?;
    if life == 0 || life > MAX_STANDING_GRANT_TTL_MS {
        return Err(AuthorityError::Invariant(
            "a stored standing grant's life is past the cap",
        ));
    }
    let limit = |value: Option<i64>| -> Result<Option<u32>, AuthorityError> {
        value
            .map(|n| u32::try_from(n).map_err(|_| malformed()))
            .transpose()
    };
    let limits = GrantLimits::new(limit(total)?, limit(per_day)?).ok_or_else(malformed)?;
    let max_taint = TaintLevel::parse(&max_taint).ok_or_else(malformed)?;
    let interactive_only = match interactive_only {
        0 => false,
        1 => true,
        _ => return Err(malformed()),
    };
    let conditions = GrantConditions::new(max_taint, interactive_only).ok_or_else(malformed)?;
    Ok(Stored {
        grant_id,
        beneficiary,
        granted_by,
        presence_sha256,
        agent_profile,
        agent_profile_revision,
        workspace_id,
        rule_id,
        scope,
        predicate_sha256,
        predicate,
        conditions,
        activation_id,
        policy_revision,
        created_ms,
        not_after_ms,
        limits,
        uses: u32::try_from(uses).map_err(|_| malformed())?,
        state: GrantState::parse(&state).ok_or_else(malformed)?,
    })
}

/// One grant by id, checked; `None` for an unknown id.
pub(crate) fn stored(work: &Work<'_>, grant: &str) -> Result<Option<Stored>, AuthorityError> {
    let row = work.db(work.tx.query_row(SELECT_BY_ID, [grant], raw).optional())?;
    row.map(checked).transpose()
}

/// How many uses `grant` spent on `day`.
pub(crate) fn uses_on(work: &Work<'_>, grant: &str, day: u64) -> Result<u32, AuthorityError> {
    let count: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM standing_grant_use WHERE grant_id = ?1 AND day = ?2",
        rusqlite::params![grant, to_sql(day)?],
        |row| row.get(0),
    ))?;
    u32::try_from(count).map_err(|_| AuthorityError::Invariant("a negative count"))
}

/// End one open grant at `now`, as `state` with `reason`, audited. `false`
/// if it was not open.
fn end(
    work: &mut Work<'_>,
    grant: &Stored,
    now: u64,
    (state, reason, event): (GrantState, &'static str, AuditEvent),
) -> Result<bool, AuthorityError> {
    let ended = work.db(work.tx.execute(
        "UPDATE standing_grant SET state = ?2, ended_ms = ?3, ended_reason = ?4 \
         WHERE grant_id = ?1 AND state = 'OPEN'",
        rusqlite::params![grant.grant_id, state.as_str(), to_sql(now)?, reason],
    ))?;
    if ended != 1 {
        return Ok(false);
    }
    work.audit(event, identity_fields(grant).text("reason", reason))?;
    Ok(true)
}

/// What every `grant.*` record names of its grant: who, for what, under
/// which policy -- the predicate by its digest, never its text.
pub(crate) fn identity_fields(grant: &Stored) -> Fields {
    Fields::new()
        .text("grant_id", grant.grant_id.as_str())
        .text("beneficiary", grant.beneficiary.as_str())
        .text("agent_profile", grant.agent_profile.as_str())
        .int(
            "agent_profile_revision",
            u64::try_from(grant.agent_profile_revision).unwrap_or(0),
        )
        .text("workspace_id", grant.workspace_id.as_str())
        .text("granted_by", grant.granted_by.as_str())
        .text("channel", CHANNEL)
        .text("assurance", "A2")
        .text("rule_id", grant.rule_id.as_str())
        .text("scope", grant.scope.as_str())
        .text("predicate_sha256", grant.predicate_sha256.as_str())
        .int(
            "activation_id",
            u64::try_from(grant.activation_id).unwrap_or(0),
        )
        .text("policy_revision", grant.policy_revision.as_str())
        .int("uses", u64::from(grant.uses))
}

/// End `grant` `EXPIRED` at `now`, audited `grant.expired`: it was observed
/// past its life.
fn expire(work: &mut Work<'_>, grant: &Stored, now: u64) -> Result<bool, AuthorityError> {
    end(
        work,
        grant,
        now,
        (GrantState::Expired, "EXPIRED", AuditEvent::GrantExpired),
    )
}

/// The activation fence (ADR-0084 §8), in the start's activation
/// transaction, right after `activation` is made the active one: every open
/// grant found past its life ends `EXPIRED`, and every other open grant of
/// another activation ends `POLICY_INVALIDATED` -- never to reopen: an
/// activation id is never reused, so a policy changed back to an earlier one
/// activates a new id. Returns how many it ended. No effect is decided at a
/// start (the incarnation reaped every run before), so no ending section is
/// needed.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written, or a
/// stored grant that is malformed.
pub(crate) fn fence(work: &mut Work<'_>, activation: i64) -> Result<u64, AuthorityError> {
    let mut statement = work.db(work.tx.prepare(SELECT_OPEN))?;
    let rows = work
        .db(statement.query_map([], raw))?
        .collect::<rusqlite::Result<Vec<Raw>>>();
    drop(statement);
    let open = work
        .db(rows)?
        .into_iter()
        .map(checked)
        .collect::<Result<Vec<_>, _>>()?;
    if open.is_empty() {
        return Ok(0);
    }
    let now = approvals::advance(work)?;
    work.shared.crash(CrashPoint::GrantBeforeFence)?;
    let mut ended = 0u64;
    for grant in &open {
        let done = if now >= grant.not_after_ms {
            expire(work, grant, now)?
        } else if grant.activation_id != activation {
            end(
                work,
                grant,
                now,
                (
                    GrantState::PolicyInvalidated,
                    "POLICY_CHANGED",
                    AuditEvent::GrantPolicyInvalidated,
                ),
            )?
        } else {
            false
        };
        ended = ended.saturating_add(u64::from(done));
    }
    Ok(ended)
}

// ---------------------------------------------------------------------------
// Consideration and use: answered at once in a shipped build.
// ---------------------------------------------------------------------------

/// A sandboxed launch's facts, as the workload route decided them, for a
/// standing grant to be considered against (ADR-0084 §10).
#[derive(Debug, Clone, Copy)]
pub(crate) struct GrantAsked<'a> {
    pub(crate) run: &'a RunId,
    pub(crate) action: &'a CanonicalAction,
    pub(crate) context: &'a PolicyContext,
    pub(crate) capability_satisfied: bool,
    pub(crate) obligations_kept: bool,
    pub(crate) injects_credential: bool,
    pub(crate) executable: &'a ExecutableIdentity,
    pub(crate) args: &'a [String],
    pub(crate) environment: Option<AssuranceLevel>,
    pub(crate) tenure: Option<approvals::Tenure<'a>>,
    pub(crate) active: &'a ActiveAuthority,
}

/// One grant that passed every guard, in the launch's own transaction: the
/// grant as read, the use it would be, and what the use names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantCandidate {
    pub(crate) grant: Box<Stored>,
    pub(crate) seq: u32,
    pub(crate) day: u64,
    pub(crate) uses_today: u32,
    pub(crate) rule: RuleId,
    pub(crate) action_sha256: Sha256Hash,
}

/// What the registry found for one launch: open grants found past their
/// life (ended `EXPIRED` by [`settle`]) and, if one passed every guard, the
/// grant to spend and the context the launch is decided again in -- the
/// same context holding the cover for this action and this primary rule.
#[derive(Debug, Clone)]
pub(crate) struct GrantConsidered {
    pub(crate) context: Option<PolicyContext>,
    pub(crate) spendable: Option<GrantCandidate>,
    pub(crate) stale: Vec<String>,
}

/// Whether a standing grant may answer this launch's approval requirement,
/// and which. **In a shipped build it answers at once and reads nothing**:
/// there is no presence verifier, so no grant could be honoured (ADR-0084
/// §12). In test builds the presence fixture's registry does the matching
/// (`grant_match.rs`).
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read.
#[cfg_attr(
    not(test),
    expect(
        clippy::unnecessary_wraps,
        reason = "a shipped build answers at once; test builds read the store"
    )
)]
pub(crate) fn consider(
    work: &Work<'_>,
    asked: &GrantAsked<'_>,
) -> Result<Option<Box<GrantConsidered>>, AuthorityError> {
    #[cfg(test)]
    {
        super::grant_match::consider(work, asked)
    }
    #[cfg(not(test))]
    {
        let _ = (work, asked);
        Ok(None)
    }
}

/// End each open grant [`consider`] found past its life `EXPIRED`, in the
/// launch's own transaction, before it is denied or permitted.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written.
pub(crate) fn settle(
    work: &mut Work<'_>,
    considered: &GrantConsidered,
) -> Result<(), AuthorityError> {
    if considered.stale.is_empty() {
        return Ok(());
    }
    let now = approvals::advance(work)?;
    for id in &considered.stale {
        if let Some(grant) = stored(work, id)?
            && grant.state == GrantState::Open
            && now >= grant.not_after_ms
        {
            expire(work, &grant, now)?;
        }
    }
    Ok(())
}

/// Spend one use of the grant [`consider`] found, on the intent the launch
/// has just recorded -- in that intent's transaction, after it, so that
/// neither commits without the other. **A shipped build has no grant to
/// spend**: a plan holds one only where [`consider`] found one, which there
/// it never does, so this is an invariant failure no launch reaches.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written, or a use the
/// database refuses -- which rolls the intent back with it.
pub(crate) fn consume(
    work: &mut Work<'_>,
    considered: &GrantConsidered,
    run: &RunId,
    invocation: &InvocationId,
) -> Result<(), AuthorityError> {
    #[cfg(test)]
    {
        super::grant_match::consume(work, considered, run, invocation)
    }
    #[cfg(not(test))]
    {
        let _ = (work, considered, run, invocation);
        Err(AuthorityError::Invariant(
            "a standing grant cannot be spent in a shipped build",
        ))
    }
}

/// The action fingerprint a `grant.used` record names (ADR-0084 §16): the
/// verb, the executable's path and digest, the exact argv and the
/// environment's canonical bytes -- never the argv in the record itself.
pub(crate) fn action_fingerprint(
    executable: &ExecutableIdentity,
    argv: &[String],
    environment: &BoundEnvironment,
) -> Result<Sha256Hash, AuthorityError> {
    let env = environment
        .canonical_value()
        .map_err(|_| AuthorityError::Invariant("an environment the binding cannot encode"))?;
    let mut hash = digest::DomainHash::new(digest::STANDING_GRANT_ACTION)
        .text("process.exec")
        .text(&executable.path().to_string())
        .text(&executable.digest().to_string())
        .int(u64::try_from(argv.len()).unwrap_or(u64::MAX));
    for arg in argv {
        hash = hash.text(arg);
    }
    Ok(hash.bytes(&json::to_canonical_bytes(&env)).finish())
}

// ---------------------------------------------------------------------------
// The approver endpoint's grant operations (Unix: the endpoint is).
// ---------------------------------------------------------------------------

/// Why a grant revocation was not recorded.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantRevokeRefused {
    /// No such grant.
    UnknownGrant,
    /// The echoed predicate digest is not the grant's.
    PredicateMismatch,
    /// Another approver created it: only its grantor revokes it.
    NotGrantor,
    /// It has ended already, or was found past its life now and ended
    /// `EXPIRED`. A grant ends once.
    NotRevocable,
}

/// The refusal a grant revocation the registry did not record is answered
/// with.
#[cfg(unix)]
pub(crate) const fn revocation_refusal(refused: GrantRevokeRefused) -> approverp::RefusalCode {
    use approverp::RefusalCode as Code;
    match refused {
        GrantRevokeRefused::UnknownGrant => Code::UnknownGrant,
        GrantRevokeRefused::PredicateMismatch => Code::PredicateMismatch,
        GrantRevokeRefused::NotGrantor => Code::NotGrantor,
        GrantRevokeRefused::NotRevocable => Code::NotRevocable,
    }
}

/// The grantor's revocation (ADR-0084 §9, §13): end the grant `grant_id` at
/// the request of `revoker` -- the approver the kernel reported for the
/// connection, already checked still in the set -- once, under the ending
/// section `ending` entered before this transaction. In this transaction:
/// the grant known and its predicate hashing to its digest; the echoed
/// digest its own; the revoker its grantor; the grant `OPEN` and inside its
/// life (one found past it is ended `EXPIRED`); then `REVOKED`,
/// `REVOKED_BY_GRANTOR`, its revoker named, audited. Its uses stand; its
/// limits, life and predicate never change.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written, a stored
/// grant that is malformed, or no ending section held -- nothing is written.
#[cfg(unix)]
pub(crate) fn revoke_standing_grant(
    work: &mut Work<'_>,
    revoker: &str,
    grant_id: &str,
    predicate_echo: &str,
    ending: Option<&gate::Section>,
) -> Result<Result<u32, GrantRevokeRefused>, AuthorityError> {
    approvals::ending_held(ending, "a grant revocation outside an ending section")?;
    let now = approvals::advance(work)?;
    let Some(grant) = stored(work, grant_id)? else {
        return Ok(Err(GrantRevokeRefused::UnknownGrant));
    };
    if predicate_echo != grant.predicate_sha256 {
        return Ok(Err(GrantRevokeRefused::PredicateMismatch));
    }
    if revoker != grant.granted_by {
        return Ok(Err(GrantRevokeRefused::NotGrantor));
    }
    if grant.state != GrantState::Open {
        return Ok(Err(GrantRevokeRefused::NotRevocable));
    }
    if now >= grant.not_after_ms {
        expire(work, &grant, now)?;
        return Ok(Err(GrantRevokeRefused::NotRevocable));
    }
    work.shared.crash(CrashPoint::GrantBeforeRevoke)?;
    let ended = work.db(work.tx.execute(
        "UPDATE standing_grant SET ended_reason = 'REVOKED_BY_GRANTOR', state = 'REVOKED', \
         ended_ms = ?2, revoked_by = ?3 WHERE grant_id = ?1 AND state = 'OPEN'",
        rusqlite::params![grant.grant_id, to_sql(now)?, revoker],
    ))?;
    if ended != 1 {
        return Err(AuthorityError::Invariant(
            "an open grant was not revoked in its own transaction",
        ));
    }
    let fields = identity_fields(&grant)
        .text("revoker", revoker)
        .text("reason", "REVOKED_BY_GRANTOR");
    work.audit(AuditEvent::GrantRevoked, fields)?;
    Ok(Ok(grant.uses))
}

/// A stored value that does not fit the approver protocol: the store's, not
/// the approver's, fault -- answered with nothing.
#[cfg(unix)]
const fn unshowable() -> AuthorityError {
    AuthorityError::Invariant("a stored standing grant does not fit the approver protocol")
}

/// Whether this authority could honour `grant` now: never in a shipped
/// build, which has no presence verifier (ADR-0084 §12).
#[cfg(unix)]
fn honourable(work: &Work<'_>, grant: &Stored, now: u64, active: i64) -> bool {
    #[cfg(test)]
    {
        super::grant_match::honourable(work, grant, now, active)
    }
    #[cfg(not(test))]
    {
        let _ = (work, grant, now, active);
        false
    }
}

/// The standing grants `approver` created, oldest first, at most
/// [`approverp::MAX_GRANTS_LISTED`], and how many in all -- read-only: a
/// grant found past its life is shown `EXPIRED` and ended at its next write.
/// The narrowest visibility (ADR-0084 §13): an approver sees its own grants,
/// never another's.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read, or a stored grant
/// that is malformed or does not fit the protocol.
#[cfg(unix)]
pub(crate) fn listing(
    work: &Work<'_>,
    approver: &str,
) -> Result<approverp::Response, AuthorityError> {
    let now = approvals::clock(work)?;
    let active = work.shared.active()?.activation_id;
    let total: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM standing_grant WHERE granted_by = ?1",
        [approver],
        |row| row.get(0),
    ))?;
    let limit = i64::try_from(approverp::MAX_GRANTS_LISTED).unwrap_or(0);
    let mut statement = work.db(work.tx.prepare(SELECT_BY_GRANTOR))?;
    let rows = work
        .db(statement.query_map(rusqlite::params![approver, limit], raw))?
        .collect::<rusqlite::Result<Vec<Raw>>>();
    drop(statement);
    let mut summaries = Vec::new();
    for row in work.db(rows)? {
        let grant = checked(row)?;
        let state = match grant.state {
            GrantState::Open if now >= grant.not_after_ms => approverp::GrantState::Expired,
            GrantState::Open => approverp::GrantState::Open,
            GrantState::Exhausted => approverp::GrantState::Exhausted,
            GrantState::Expired => approverp::GrantState::Expired,
            GrantState::Revoked => approverp::GrantState::Revoked,
            GrantState::PolicyInvalidated => approverp::GrantState::PolicyInvalidated,
        };
        let policy = if grant.activation_id == active {
            approverp::PolicyStatus::Current
        } else {
            approverp::PolicyStatus::Fenced
        };
        let usable = state == approverp::GrantState::Open
            && policy == approverp::PolicyStatus::Current
            && honourable(work, &grant, now, active);
        let uses = |n: u32| approverp::Uses::new(n).ok_or_else(unshowable);
        let millis = |n: u64| approverp::Millis::new(n).ok_or_else(unshowable);
        let label = |s: &str| approverp::Label::new(s).ok_or_else(unshowable);
        let principal = |s: &str| approverp::Principal::new(s).ok_or_else(unshowable);
        let digest = |s: &str| approverp::Digest::new(s).ok_or_else(unshowable);
        let text = String::from_utf8(grant.predicate.clone()).map_err(|_| unshowable())?;
        summaries.push(approverp::GrantSummary {
            grant_id: digest(&grant.grant_id)?,
            beneficiary: principal(&grant.beneficiary)?,
            granted_by: principal(&grant.granted_by)?,
            channel: approverp::Channel::ApproverEndpoint,
            assurance: approverp::Assurance::A2,
            agent_profile: label(&grant.agent_profile)?,
            agent_profile_revision: u64::try_from(grant.agent_profile_revision)
                .ok()
                .and_then(approverp::Revision::new)
                .ok_or_else(unshowable)?,
            workspace_id: label(&grant.workspace_id)?,
            rule_id: label(&grant.rule_id)?,
            scope: label(&grant.scope)?,
            predicate_schema: label(PREDICATE_SCHEMA)?,
            predicate_sha256: digest(&grant.predicate_sha256)?,
            predicate: approverp::PredicateText::new(text).ok_or_else(unshowable)?,
            max_taint: match grant.conditions.max_taint() {
                TaintLevel::None => approverp::TaintCeiling::None,
                TaintLevel::LocalUnverified => approverp::TaintCeiling::LocalUnverified,
                TaintLevel::ExternalUntrusted => return Err(unshowable()),
            },
            interactive_only: grant.conditions.interactive_only(),
            created_ms: millis(grant.created_ms)?,
            not_after_ms: millis(grant.not_after_ms)?,
            max_uses_total: grant.limits.total().map(uses).transpose()?,
            max_uses_per_day: grant.limits.per_day().map(uses).transpose()?,
            uses: uses(grant.uses)?,
            uses_today: uses(uses_on(work, &grant.grant_id, day(now))?)?,
            state,
            policy,
            usable,
        });
    }
    Ok(approverp::Response::grants_listed(
        u16::try_from(total)
            .ok()
            .and_then(approverp::GrantCount::new)
            .ok_or_else(unshowable)?,
        approverp::GrantSummaries::new(summaries).ok_or_else(unshowable)?,
        approverp::Millis::new(now).ok_or_else(unshowable)?,
    ))
}

#[cfg(test)]
#[path = "grants_tests.rs"]
mod tests;
