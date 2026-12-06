//! [`PolicyContext`] — the facts about the *run* that policy decides on.
//!
//! # Everything here is kernel-owned
//!
//! [ADR-0028] is the load-bearing document, and its principle is one sentence:
//!
//! > Anything the kernel reads from the runtime and then decides on is
//! > authority the runtime holds.
//!
//! `taint_level`, `origin`, `privacy_class` and workspace sensitivity were all
//! runtime-writable once, and a compromised runtime could set `taint = NONE`
//! after reading a hostile page or `origin = interactive` for an unattended
//! job. So they live in `kernel.db` and are derived kernel-side.
//!
//! **This module has no `kernel.db`, and never will.** What it has is this
//! type, which is deliberately *not* reachable from the wire: no DWKP message
//! carries these fields, there is no constructor from runtime JSON, and there
//! is no generic map constructor at all. Tests build one directly. For a live
//! decision, `crate::state` builds one — in one place — from the run's
//! kernel-owned row (M3d, ADR-0039 §10). Where a value's real producer does
//! not exist yet (origin other than `api`, a rise in taint), that row holds
//! the restrictive derivation, so those values are kernel-owned but not yet
//! end-to-end proven, and saying otherwise would be claiming a control that
//! does not exist yet.
//!
//! # Two things a caller may never state
//!
//! [`StandingGrantState`] has no value a caller can make that says a grant
//! is held -- its positive variant's payload has no constructor outside the
//! authority's test builds (M6.4, ADR-0084, Proposed) -- and
//! [`PolicyContext`] has no `would_require_approval` field at all. Both are
//! explained where they are — they are the two ways an unattended denial
//! could be talked out of firing.
//!
//! [ADR-0028]: ../../../../../docs/adr/0028-policy-input-ownership.md

use core::fmt;
use std::collections::BTreeMap;

use super::RuleId;
use super::action::CanonicalAction;
use super::value::RulePath;
use crate::capability::{CanonicalPath, PrivacyClass};

/// What started the run.
///
/// The vocabulary of [`DATA_MODEL.md`] §3:
/// `origin ∈ {interactive, scheduled, channel, subagent, api}`. Unattended
/// runs are governed more strictly, which is the whole point of
/// [`Origin::attended`].
///
/// [`DATA_MODEL.md`]: ../../../../../docs/DATA_MODEL.md
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// A human asked, and is there.
    Interactive,
    /// A scheduler started it. Nobody is there.
    Scheduled,
    /// A message on a channel started it.
    Channel,
    /// A parent run spawned it.
    Subagent,
    /// A programmatic caller started it.
    Api,
}

impl Origin {
    /// Every origin, in declaration order.
    pub const ALL: [Self; 5] = [
        Self::Interactive,
        Self::Scheduled,
        Self::Channel,
        Self::Subagent,
        Self::Api,
    ];

    /// The TOML and audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Scheduled => "scheduled",
            Self::Channel => "channel",
            Self::Subagent => "subagent",
            Self::Api => "api",
        }
    }

    /// Parse the TOML spelling, exactly. No case folding: `Scheduled` is not
    /// `scheduled`, and quietly accepting it would mean a rule matching a
    /// value no kernel ever produces.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == text)
    }

    /// Whether a human could be asked right now.
    ///
    /// Only `interactive` is attended. A `subagent` run has a human somewhere
    /// above it, but not one watching *this* run, and an approval prompt that
    /// nobody sees is an approval that times out or gets clicked blind. The
    /// fail-closed reading is that everything else is unattended.
    #[must_use]
    pub const fn attended(self) -> bool {
        matches!(self, Self::Interactive)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How much of what the run holds came from somewhere it chose to reach.
///
/// The three tiers of [`CONTEXT.md`] §4, and the reason there are three rather
/// than two is written out there: a boolean taint makes every run tainted by
/// turn two, and a control users disable is not a control. A cloned repository
/// is `LOCAL_UNVERIFIED`; a page the agent followed a link to is
/// `EXTERNAL_UNTRUSTED`.
///
/// [`CONTEXT.md`]: ../../../../../docs/CONTEXT.md
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaintLevel {
    /// Operator input and system-trusted content.
    None,
    /// Workspace files and local repositories — content the operator pointed
    /// the agent at.
    LocalUnverified,
    /// Fetched pages, MCP results, downloads, email — content the agent chose
    /// to reach.
    ExternalUntrusted,
}

impl TaintLevel {
    /// Every tier, cleanest first.
    pub const ALL: [Self; 3] = [Self::None, Self::LocalUnverified, Self::ExternalUntrusted];

    /// The TOML and audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::LocalUnverified => "LOCAL_UNVERIFIED",
            Self::ExternalUntrusted => "EXTERNAL_UNTRUSTED",
        }
    }

    /// Parse the TOML spelling, exactly.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == text)
    }
}

impl fmt::Display for TaintLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a standing grant covers this action.
///
/// **No caller can say a grant is held, and that is the security property.**
/// `unless.standing_grant` suppresses `deny-approval-needed-when-unattended`
/// -- every shipped pack's postcondition -- so a value a caller could set
/// would be the unattended bypass written out in full: a compromised or
/// merely buggy caller sets `standing_grant: true` and an unattended run is
/// asked nothing. Through M6.3 the type had one variant, `Unavailable`, and
/// no value at all said a grant existed ([ADR-0038]).
///
/// M6.4 ([ADR-0084], Proposed) adds the first real one, [`Self::Covered`],
/// and keeps the property by its payload: a [`GrantCover`] names the one
/// canonical action and the one primary rule the registry matched a grant
/// for, has no public field, no `Default`, no conversion and no
/// deserialisation, and **its one constructor is compiled into the
/// authority's test builds only**. A creation of a standing grant is an A2
/// act (ADR-0078 §1) that no build can perform, so a shipped authority has
/// no value of this variant to make. And even a cover is read only in
/// phase two, for its own action and rule ([`Self::covers`]): it can keep a
/// postcondition from narrowing `REQUIRE_APPROVAL`, never widen anything.
///
/// [ADR-0038]: ../../../../../docs/adr/0038-policy-evaluation-phases-and-composition.md
/// [ADR-0084]: ../../../../../docs/adr/0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandingGrantState {
    /// No grant is held. Never satisfies `unless.standing_grant`.
    Unavailable,
    /// The approval registry matched a standing grant to one action, for one
    /// primary rule, every guard of the grant read in the launch's own
    /// transaction (M6.4). Made in the authority's test builds only.
    Covered(Box<GrantCover>),
}

impl StandingGrantState {
    /// Whether a grant covers **this** action for **this** primary rule:
    /// never for [`Self::Unavailable`], and for a cover only when both are
    /// the ones it was matched for. The one question a postcondition's
    /// `unless.standing_grant` asks.
    #[must_use]
    pub fn covers(&self, action: &CanonicalAction, primary: &RuleId) -> bool {
        match self {
            Self::Unavailable => false,
            Self::Covered(cover) => cover.action == *action && cover.rule == *primary,
        }
    }

    /// Whether any cover is held at all, for whatever action: what a record
    /// or a test may report, never what a predicate reads.
    #[must_use]
    pub const fn is_held(&self) -> bool {
        matches!(self, Self::Covered(_))
    }
}

impl fmt::Display for StandingGrantState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("no standing grant"),
            Self::Covered(cover) => write!(f, "standing grant {}", cover.grant),
        }
    }
}

/// What the approval registry matched one standing grant to: the canonical
/// action and the primary rule, and the grant's id for the record.
///
/// **Not a token.** It carries no authority of its own: it only lets phase
/// two read `unless.standing_grant` as `true` for the action and rule it
/// names, and the launch it was made for still runs only if the grant's use
/// is written with its intent (ADR-0084 §10). Its fields are private and its
/// one constructor, [`GrantCover::from_verified_grant`], exists in the
/// authority's test builds alone (TX078): a shipped build cannot make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantCover {
    action: CanonicalAction,
    rule: RuleId,
    grant: String,
}

impl GrantCover {
    /// A cover for `action` and the primary rule `rule`, from the grant
    /// `grant` the registry matched under every guard. **Test builds only**
    /// (M6.4, ADR-0084 §11): no presence factor exists, so no shipped build
    /// has a grant whose creation it could verify, and none compiles this.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_verified_grant(
        action: CanonicalAction,
        rule: RuleId,
        grant: String,
    ) -> Self {
        Self {
            action,
            rule,
            grant,
        }
    }

    /// The grant's id, for the record.
    #[must_use]
    pub fn grant(&self) -> &str {
        &self.grant
    }
}

/// A kernel configuration flag a rule may negate on.
///
/// `unless.config = "security.allow_host_execution"` in
/// [`POLICY.md`] §3's `deny-host-exec-unless-opted-in`. **Closed**: an unknown
/// key is a load error, because a rule negating on a key nothing sets is a
/// denial that silently never fires.
///
/// [`POLICY.md`]: ../../../../../docs/POLICY.md
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfigKey {
    /// `security.allow_host_execution` — whether the operator has opted in to
    /// execution outside a sandbox.
    SecurityAllowHostExecution,
}

impl ConfigKey {
    /// Every key.
    pub const ALL: [Self; 1] = [Self::SecurityAllowHostExecution];

    /// The TOML spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecurityAllowHostExecution => "security.allow_host_execution",
        }
    }

    /// Parse the TOML spelling, exactly.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == text)
    }
}

impl fmt::Display for ConfigKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The kernel configuration flags policy may read.
///
/// Operator-owned, not runtime-owned: this is the configuration file the
/// authority reads at startup, in a directory the runtime cannot write
/// ([ADR-0000](../../../../../docs/adr/0000-authority-plane-separation.md)).
/// A named field per key rather than a map, so a rule cannot negate on a key
/// nothing defines and a new key is a compile error at every site.
///
/// [`Default`] is every flag off, which is the fail-closed direction: host
/// execution is denied unless someone deliberately turned it on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ConfigFlags {
    /// `security.allow_host_execution`.
    pub security_allow_host_execution: bool,
}

impl ConfigFlags {
    /// Whether a key is set.
    #[must_use]
    pub const fn is_set(self, key: ConfigKey) -> bool {
        match key {
            ConfigKey::SecurityAllowHostExecution => self.security_allow_host_execution,
        }
    }
}

/// A symbolic root a rule-side path may hang from.
///
/// [`POLICY.md`] §3 writes `${WORKSPACE}`, `${DIREWOLF_HOME}`,
/// `${DIREWOLF_CONFIG}`, `${DIREWOLF_INSTALL}` and `~/.ssh`. **These are
/// closed symbols, not environment variables.** Nothing here reads
/// `std::env`, expands a word, looks up a home directory or consults a shell.
/// The policy engine must not be able to ask the process environment what
/// `${WORKSPACE}` means, because the process environment is not the thing that
/// pinned the workspace root — [`PathAnchors`] is, and M4's canonicaliser
/// fills it from kernel-owned state (M3d leaves every anchor unresolved).
///
/// [`POLICY.md`]: ../../../../../docs/POLICY.md
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathAnchor {
    /// `${WORKSPACE}` — the run's workspace root, pinned by `(dev, ino)` at
    /// admission and held as an open fd for the life of the run
    /// ([`POLICY.md`] §3).
    Workspace,
    /// `${DIREWOLF_HOME}` — DireWolf's own state directory.
    DirewolfHome,
    /// `${DIREWOLF_CONFIG}` — DireWolf's configuration directory, which holds
    /// the policy files themselves.
    DirewolfConfig,
    /// `${DIREWOLF_INSTALL}` — where the binaries live.
    DirewolfInstall,
    /// `~` — the operating user's home directory, for `~/.ssh` and its
    /// neighbours.
    Home,
    /// No symbol: the rule wrote an absolute path such as
    /// `/var/run/docker.sock`.
    Absolute,
}

impl PathAnchor {
    /// Every anchor that has a `${...}` or `~` spelling.
    pub const SYMBOLIC: [Self; 5] = [
        Self::Workspace,
        Self::DirewolfHome,
        Self::DirewolfConfig,
        Self::DirewolfInstall,
        Self::Home,
    ];

    /// The spelling a rule writes, or `None` for [`PathAnchor::Absolute`],
    /// which is spelled by the leading `/` of the path itself.
    #[must_use]
    pub const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Workspace => Some("${WORKSPACE}"),
            Self::DirewolfHome => Some("${DIREWOLF_HOME}"),
            Self::DirewolfConfig => Some("${DIREWOLF_CONFIG}"),
            Self::DirewolfInstall => Some("${DIREWOLF_INSTALL}"),
            Self::Home => Some("~"),
            Self::Absolute => None,
        }
    }
}

impl fmt::Display for PathAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str().unwrap_or("/"))
    }
}

/// The first component of every path in a run's **logical** namespace:
/// `/workspace` is the run's pinned workspace root ([ADR-0042]). A rule-side
/// absolute path beginning with it is written in that namespace; every other
/// absolute path names a place on the host.
///
/// The resource layer's `WORKSPACE_ANCHOR` is the same text; the state layer,
/// which may name both, tests that they agree (F-12).
///
/// [ADR-0042]: ../../../../../docs/adr/0042-m4a-canonical-filesystem-resolution.md
pub const LOGICAL_ROOT: &str = "workspace";

/// Where a **host location** a rule names lies relative to the run's
/// workspace root, as the kernel found it on the host before this decision
/// (F-12, [ADR-0066], Proposed).
///
/// Every path a live decision is about is a logical `/workspace/...` path the
/// resolver produced beneath the pinned root. A rule-side `~/.ssh` or
/// `/etc/shadow` is not in that namespace, so it is never compared with one by
/// spelling: the state layer finds both on the host, by `(device, inode)`, and
/// says how they relate. Two answers decide a `path_under` predicate; the
/// other two leave it unevaluated, which denies.
///
/// [ADR-0066]: ../../../../../docs/adr/0066-f12-host-path-anchors-are-placed-by-identity.md
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostPlacement {
    /// Neither lies inside the other: no path of this run can be under it.
    Disjoint,
    /// The workspace root lies inside it (or is it): every path of this run is
    /// under it.
    Encloses,
    /// It lies inside the workspace root, or would if it were created there:
    /// which of the run's paths are under it is not decided by this build, so
    /// a rule naming it is not evaluated.
    InsideWorkspace,
    /// Where it lies could not be established: a link loop, a name the
    /// grammar refuses, an error the kernel would not explain away.
    Unexamined,
}

impl HostPlacement {
    /// The audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disjoint => "disjoint",
            Self::Encloses => "encloses",
            Self::InsideWorkspace => "inside-workspace",
            Self::Unexamined => "unexamined",
        }
    }
}

impl fmt::Display for HostPlacement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every host-anchored rule path the state layer placed for one decision.
///
/// Keyed by the rule path itself (anchor and segments), so a rule that names
/// `~/.ssh` and one that names `~/.aws` are placed separately: whether the
/// workspace overlaps one says nothing about the other. A path with no entry
/// is unresolved and its rule is not evaluated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPlacements {
    placements: BTreeMap<RulePath, HostPlacement>,
}

impl HostPlacements {
    /// None placed yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            placements: BTreeMap::new(),
        }
    }

    /// Record where `path` lies.
    pub fn insert(&mut self, path: RulePath, placement: HostPlacement) {
        self.placements.insert(path, placement);
    }

    /// Where `path` lies, if it was placed.
    #[must_use]
    pub fn get(&self, path: &RulePath) -> Option<HostPlacement> {
        self.placements.get(path).copied()
    }

    /// Every placement, in rule-path order.
    pub fn iter(&self) -> impl Iterator<Item = (&RulePath, HostPlacement)> {
        self.placements
            .iter()
            .map(|(path, placement)| (path, *placement))
    }

    /// How many paths were placed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.placements.len()
    }

    /// Whether none was.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.placements.is_empty()
    }
}

/// What each symbolic anchor resolves to, as canonical paths.
///
/// Every field is `Option` because M3c cannot produce a [`CanonicalPath`] —
/// only `crate::resource` may, and M4's canonicaliser will live there
/// ([ADR-0037]). A default-constructed [`PathAnchors`] therefore has none, and
/// a rule needing one it does not hold is refused at *evaluation* with
/// [`Reason::UnresolvedPathAnchor`](super::Reason::UnresolvedPathAnchor) —
/// a denial with a rule id and a source line, not a predicate that quietly
/// reads as false. A deny rule that stops firing because its anchor is missing
/// is the exact failure the strict loader exists to prevent, arriving one layer
/// later.
///
/// # Two namespaces (F-12)
///
/// [`PathAnchors::host`] says which model a context is in:
///
/// * `Some(placements)` -- **the logical namespace, every live decision.** A
///   candidate is a `/workspace/...` path. `${WORKSPACE}` and an absolute
///   rule path beginning `/workspace` compare with it component by component;
///   every other rule-side path names a host location and is answered by its
///   [`HostPlacement`], or is unresolved when it has none. This is the
///   default ([`PathAnchors::empty`]): nothing placed, every host path
///   unresolved.
/// * `None` -- **one namespace**, the pure engine's own model, which its unit
///   tests and benchmark build: every anchor, `/` included, is a canonical
///   path in the candidate's own namespace and compares with it by
///   components. No live decision is made in it; on the logical namespace it
///   would compare `/etc/shadow` with `/workspace/...` by spelling and never
///   match, which is the defect F-12 found.
///
/// [ADR-0037]: ../../../../../docs/adr/0037-capability-specifications-and-canonical-authority-identities.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAnchors {
    /// `${WORKSPACE}`.
    pub workspace: Option<CanonicalPath>,
    /// `${DIREWOLF_HOME}`, in the one-namespace model only.
    pub direwolf_home: Option<CanonicalPath>,
    /// `${DIREWOLF_CONFIG}`, in the one-namespace model only.
    pub direwolf_config: Option<CanonicalPath>,
    /// `${DIREWOLF_INSTALL}`, in the one-namespace model only.
    pub direwolf_install: Option<CanonicalPath>,
    /// `~`, in the one-namespace model only.
    pub home: Option<CanonicalPath>,
    /// The logical namespace's host placements, or `None` for the
    /// one-namespace model.
    pub host: Option<HostPlacements>,
}

impl Default for PathAnchors {
    fn default() -> Self {
        Self::empty()
    }
}

impl PathAnchors {
    /// None of them. The default for a context nobody has filled in: the
    /// logical namespace with nothing placed, so every rule-side path but
    /// `${WORKSPACE}`'s is unresolved.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            workspace: None,
            direwolf_home: None,
            direwolf_config: None,
            direwolf_install: None,
            home: None,
            host: Some(HostPlacements::new()),
        }
    }

    /// The host placements, when this context is in the logical namespace.
    #[must_use]
    pub const fn host(&self) -> Option<&HostPlacements> {
        self.host.as_ref()
    }

    /// What an anchor resolves to, or `None` if this context does not hold it.
    ///
    /// [`PathAnchor::Absolute`] resolves to the filesystem root, which is not a
    /// value this type holds — it is the empty component prefix, and the
    /// matcher treats it as such. Returning `None` for it would conflate
    /// "rooted at `/`" with "missing".
    #[must_use]
    pub const fn get(&self, anchor: PathAnchor) -> Option<&CanonicalPath> {
        match anchor {
            PathAnchor::Workspace => self.workspace.as_ref(),
            PathAnchor::DirewolfHome => self.direwolf_home.as_ref(),
            PathAnchor::DirewolfConfig => self.direwolf_config.as_ref(),
            PathAnchor::DirewolfInstall => self.direwolf_install.as_ref(),
            PathAnchor::Home => self.home.as_ref(),
            PathAnchor::Absolute => None,
        }
    }
}

/// The run-level facts policy decides on.
///
/// Every field is kernel-owned ([ADR-0028]). There is **no**
/// `would_require_approval` here: see [`super::eval`] for why it is the
/// evaluator's own fact rather than an input.
///
/// [ADR-0028]: ../../../../../docs/adr/0028-policy-input-ownership.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContext {
    origin: Origin,
    taint: TaintLevel,
    privacy: PrivacyClass,
    standing_grant: StandingGrantState,
    config: ConfigFlags,
    anchors: PathAnchors,
}

impl PolicyContext {
    /// A context for a run of this origin and taint.
    ///
    /// Privacy defaults to the strictest class, configuration to every flag
    /// off, and the anchors to none — all three being the fail-closed
    /// direction, so that a caller which forgets to narrow something has not
    /// thereby widened it.
    ///
    /// [`StandingGrantState`] is not a parameter: a context starts with no
    /// grant, and only [`Self::with_standing_grant`] -- test builds only --
    /// sets one.
    #[must_use]
    pub fn new(origin: Origin, taint: TaintLevel) -> Self {
        Self {
            origin,
            taint,
            privacy: PrivacyClass::LocalOnly,
            standing_grant: StandingGrantState::Unavailable,
            config: ConfigFlags::default(),
            anchors: PathAnchors::empty(),
        }
    }

    /// The run's privacy class.
    #[must_use]
    pub const fn with_privacy(mut self, privacy: PrivacyClass) -> Self {
        self.privacy = privacy;
        self
    }

    /// The operator's configuration flags.
    #[must_use]
    pub const fn with_config(mut self, config: ConfigFlags) -> Self {
        self.config = config;
        self
    }

    /// What the symbolic path anchors resolve to.
    #[must_use]
    pub fn with_anchors(mut self, anchors: PathAnchors) -> Self {
        self.anchors = anchors;
        self
    }

    /// The same context holding the registry's cover for one action (M6.4,
    /// ADR-0084 §11). **Test builds only**, as the cover's constructor is.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_standing_grant(mut self, cover: GrantCover) -> Self {
        self.standing_grant = StandingGrantState::Covered(Box::new(cover));
        self
    }

    /// The same context with its taint raised to at least `at_least` --
    /// never lowered: the more restrictive of the two (F-17, a workload's
    /// decision once its workspace may hold what an origin sent).
    #[must_use]
    pub fn with_taint_at_least(mut self, at_least: TaintLevel) -> Self {
        self.taint = self.taint.max(at_least);
        self
    }

    /// What started the run.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// The run's taint tier.
    #[must_use]
    pub const fn taint(&self) -> TaintLevel {
        self.taint
    }

    /// The run's privacy class.
    #[must_use]
    pub const fn privacy(&self) -> PrivacyClass {
        self.privacy
    }

    /// The standing grant held for this context's decision: in a shipped
    /// build, always [`StandingGrantState::Unavailable`].
    #[must_use]
    pub const fn standing_grant(&self) -> &StandingGrantState {
        &self.standing_grant
    }

    /// The operator's configuration flags.
    #[must_use]
    pub const fn config(&self) -> ConfigFlags {
        self.config
    }

    /// What the symbolic path anchors resolve to.
    #[must_use]
    pub const fn anchors(&self) -> &PathAnchors {
        &self.anchors
    }
}

#[cfg(test)]
mod tests {
    use super::super::RuleId;
    use super::super::testing::{executable_capability, sandboxed};
    use super::{
        ConfigFlags, ConfigKey, GrantCover, Origin, PathAnchor, PathAnchors, PolicyContext,
        StandingGrantState, TaintLevel,
    };
    use crate::capability::PrivacyClass;

    #[test]
    fn the_origin_vocabulary_is_the_documented_one() {
        // DATA_MODEL.md section 3: origin in {interactive, scheduled, channel,
        // subagent, api}.
        let spellings: Vec<&str> = Origin::ALL.iter().map(|o| o.as_str()).collect();
        assert_eq!(
            spellings,
            ["interactive", "scheduled", "channel", "subagent", "api"]
        );
        for origin in Origin::ALL {
            assert_eq!(Origin::parse(origin.as_str()), Some(origin));
        }
    }

    #[test]
    fn only_an_interactive_run_is_attended() {
        assert!(Origin::Interactive.attended());
        for origin in Origin::ALL
            .into_iter()
            .filter(|o| *o != Origin::Interactive)
        {
            assert!(!origin.attended(), "{origin} has no human watching it");
        }
    }

    #[test]
    fn the_taint_vocabulary_is_the_documented_one() {
        // CONTEXT.md section 4, three tiers rather than a boolean.
        let spellings: Vec<&str> = TaintLevel::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            spellings,
            ["NONE", "LOCAL_UNVERIFIED", "EXTERNAL_UNTRUSTED"]
        );
        for taint in TaintLevel::ALL {
            assert_eq!(TaintLevel::parse(taint.as_str()), Some(taint));
        }
    }

    #[test]
    fn no_vocabulary_is_case_folded_or_guessed() {
        for bad in ["Interactive", "SCHEDULED", "cron", "", " api"] {
            assert!(Origin::parse(bad).is_none(), "{bad}");
        }
        for bad in ["none", "External_Untrusted", "TAINTED", "", "UNTRUSTED"] {
            assert!(TaintLevel::parse(bad).is_none(), "{bad}");
        }
        for bad in [
            "security.allow_host_exec",
            "SECURITY.ALLOW_HOST_EXECUTION",
            "",
        ] {
            assert!(ConfigKey::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_standing_grant_is_never_held_and_has_no_other_value() {
        // M6.4 (ADR-0084 §11): `Unavailable` covers nothing, for any action
        // or rule; a fresh context holds it; and a cover -- whose constructor
        // only test builds compile -- covers its own action and its own
        // primary rule, and nothing else.
        let exec = sandboxed(executable_capability(
            "process.exec",
            &["usr", "bin", "ruff"],
            7,
        ));
        let other = sandboxed(executable_capability(
            "process.exec",
            &["usr", "bin", "ruff"],
            8,
        ));
        let (Some(rule), Some(other_rule)) = (
            RuleId::new("approve-novel-exec"),
            RuleId::new("approve-reinterpreting-argv"),
        ) else {
            unreachable!("two well-formed rule ids")
        };
        assert!(!StandingGrantState::Unavailable.is_held());
        assert!(!StandingGrantState::Unavailable.covers(&exec, &rule));
        let fresh = PolicyContext::new(Origin::Scheduled, TaintLevel::None);
        assert_eq!(fresh.standing_grant(), &StandingGrantState::Unavailable);

        let cover = GrantCover::from_verified_grant(exec.clone(), rule.clone(), "g".to_owned());
        assert_eq!(cover.grant(), "g");
        let held = fresh.with_standing_grant(cover);
        let state = held.standing_grant();
        assert!(state.is_held());
        assert!(state.covers(&exec, &rule));
        assert!(!state.covers(&other, &rule), "another executable's digest");
        assert!(!state.covers(&exec, &other_rule), "another rule");
        let on_host = super::super::testing::on_host(executable_capability(
            "process.exec",
            &["usr", "bin", "ruff"],
            7,
        ));
        assert!(!state.covers(&on_host, &rule), "another environment");
    }

    #[test]
    fn configuration_defaults_to_off() {
        let flags = ConfigFlags::default();
        assert!(!flags.is_set(ConfigKey::SecurityAllowHostExecution));
        for key in ConfigKey::ALL {
            assert!(!flags.is_set(key), "{key} must default off");
        }
    }

    #[test]
    fn a_fresh_context_is_the_strictest_one() {
        let context = PolicyContext::new(Origin::Scheduled, TaintLevel::ExternalUntrusted);
        assert_eq!(context.privacy(), PrivacyClass::LocalOnly);
        assert!(!context.config().security_allow_host_execution);
        assert_eq!(context.anchors(), &PathAnchors::empty());
        assert!(!context.standing_grant().is_held());
    }

    #[test]
    fn an_absolute_anchor_is_not_a_missing_one() {
        let anchors = PathAnchors::empty();
        assert!(anchors.get(PathAnchor::Absolute).is_none());
        for anchor in PathAnchor::SYMBOLIC {
            assert!(anchors.get(anchor).is_none(), "{anchor} starts unset");
            assert!(anchor.as_str().is_some(), "{anchor} has a spelling");
        }
        assert_eq!(PathAnchor::Absolute.as_str(), None);
    }
}
