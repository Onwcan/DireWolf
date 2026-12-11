//! M6.5 (ADR-0085, Proposed): the hierarchical budget ledger -- typed
//! dimensions, a root per admitted run, subtractive reservations,
//! irreversible spends written with their effect's intent, and a settlement
//! that returns only what was never spent.
//!
//! | what | where | who |
//! |---|---|---|
//! | a root, from trusted configuration only | the run's admission transaction | [`allocate_root`] |
//! | a spend, charged before the effect, never refunded | the effect's intent transaction | [`charge`] (`net.http`, the sandboxed workload with its capture capacity, a `PROXY_ONLY` environment's allowance) |
//! | whether a charge fits | the deciding transaction | [`fits`] |
//! | the counts checked against the journal | every start | [`verify`] |
//! | a child reservation, its settlement | test builds only (no producer of a child exists before the agent loop) | `reserve_child_budget`, `settle_child_budget` |
//!
//! **The database holds the conservation.** A node's line per dimension
//! keeps its allocation `A` (immutable), its own spends `S`, what its open
//! children hold `C` and what its settled children consumed `T`; schema 18's
//! `CHECK`s keep `S + C + T <= A` -- the available `F = A - S - C - T` is
//! never stored -- and its triggers keep `S`, `C` and `T` equal to the
//! journal and the children they count, so no statement can write a count
//! the records do not give. The Rust side decides first and refuses cleanly;
//! the database refuses anything that would break the equation whatever
//! wrote it.
//!
//! **No unit becomes another.** Each dimension is its own line: a vector is
//! allocated, reserved and charged dimension by dimension, in one
//! transaction, all or nothing.
//!
//! **Nothing mints.** A root's allocation is the operator's configuration at
//! its run's admission, once (one root per run, created at the instant the
//! run was admitted); a reservation moves capacity from a parent's available
//! balance to a child; a settlement returns at most what the child never
//! spent, once; a spend is never deleted or decremented. A replayed
//! admission, a reconnect, a restart, a retry, a policy change, an approval
//! or a standing grant allocates nothing.
//!
//! **M6.5.1: a charge is a bound, never a measurement.** A workload is
//! charged its launch, its whole wall-clock bound and the capture capacity
//! its two streams were authorised -- the policy-narrowed per-stream bound,
//! twice -- whatever it printed; a `PROXY_ONLY` environment is charged the
//! whole upload and download allowance delegated to its broker proxy,
//! whatever crossed it. Neither is measured, so neither is refunded: not for
//! an empty stream, a failure, an `UNKNOWN` outcome, a destruction or a
//! restart. Schema 19's trigger accepts a spend only at exactly the bound
//! its intent's record holds.

use dwk_proto::wire::id::RunId;
use rusqlite::OptionalExtension as _;

use super::Work;
use super::audit::{AuditEvent, Field, Fields};
use super::crash::CrashPoint;
use super::digest::{self, DomainHash};
use super::error::AuthorityError;
use super::lease::to_sql;
use super::net_http::NetBudget;
use crate::sandbox::{SandboxConfig, WorkloadBudget};
use dwk_proto::brokerp::StreamLimit;

/// The largest amount of any dimension a line can hold: `2^62 - 1`. Any two
/// such amounts sum within SQLite's signed 64-bit `INTEGER`, so no
/// expression the triggers evaluate overflows into a `REAL`.
pub(crate) const MAX_BUDGET_UNITS: u64 = (1 << 62) - 1;
/// The capture capacity one workload's streams are at most authorised:
/// each of stdout and stderr keeps at most [`StreamLimit::MAX`] bytes.
pub(crate) const MAX_OUTPUT_PER_WORKLOAD: u64 = 2 * 131_072;
const _: () = assert!(StreamLimit::MAX == 131_072);
/// The ledger's contract a node is allocated under: schema 19's (eight
/// dimensions). A node of an older store keeps `18`, the contract it was
/// allocated under -- its new dimensions allocated zero.
pub(crate) const LEDGER_CONTRACT: i64 = 19;
/// The deepest node: a root is depth 0. Schema 18 holds the same bound.
#[cfg(test)]
pub(crate) const MAX_BUDGET_DEPTH: u8 = 3;
/// Open children one node may have at once. Schema 18 holds the same bound.
#[cfg(test)]
pub(crate) const MAX_OPEN_CHILDREN: i64 = 8;
/// Nodes one root's tree may ever hold, settled or open. Schema 18 holds
/// the same bound.
#[cfg(test)]
pub(crate) const MAX_NODES_PER_ROOT: i64 = 64;

/// A budget's dimension: a closed set, each its own unit. An unknown
/// spelling is no dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Dimension {
    /// `net.http` hops, every redirect included (count).
    NetRequests,
    /// Request bytes a hop is charged at its intent (bytes).
    NetBytesOut,
    /// Response bytes a hop is charged at its intent (bytes).
    NetBytesIn,
    /// Sandboxed workloads launched, whatever became of them (count).
    WorkloadLaunches,
    /// Wall-clock seconds, each workload charged its whole bound (seconds).
    WorkloadSeconds,
    /// M6.5.1: capture capacity a workload's streams were authorised --
    /// its final per-stream bound, for stdout and for stderr (bytes); never
    /// what it printed.
    ProcessOutputBytes,
    /// M6.5.1: the upload allowance a `PROXY_ONLY` environment's proxy was
    /// delegated, whole, at its preparation (bytes).
    ProxyBytesOut,
    /// M6.5.1: the download allowance a `PROXY_ONLY` environment's proxy was
    /// delegated, whole, at its preparation (bytes).
    ProxyBytesIn,
}

impl Dimension {
    /// Every dimension.
    pub(crate) const ALL: [Self; 8] = [
        Self::NetRequests,
        Self::NetBytesOut,
        Self::NetBytesIn,
        Self::WorkloadLaunches,
        Self::WorkloadSeconds,
        Self::ProcessOutputBytes,
        Self::ProxyBytesOut,
        Self::ProxyBytesIn,
    ];

    /// The dimensions schema 19 added: a node allocated under schema 18
    /// holds them at zero.
    #[cfg(test)]
    pub(crate) const ADDED_IN_19: [Self; 3] = [
        Self::ProcessOutputBytes,
        Self::ProxyBytesOut,
        Self::ProxyBytesIn,
    ];

    /// The spelling schema 19 admits.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NetRequests => "net_requests",
            Self::NetBytesOut => "net_bytes_out",
            Self::NetBytesIn => "net_bytes_in",
            Self::WorkloadLaunches => "workload_launches",
            Self::WorkloadSeconds => "workload_seconds",
            Self::ProcessOutputBytes => "process_output_bytes",
            Self::ProxyBytesOut => "proxy_bytes_out",
            Self::ProxyBytesIn => "proxy_bytes_in",
        }
    }

    /// A stored spelling, or `None`: an unknown dimension is refused.
    #[must_use]
    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == text)
    }

    /// The effect that may spend this dimension: a `net.http` hop the
    /// network's, a workload the workload's (its capture capacity included),
    /// a `PROXY_ONLY` environment's preparation the proxy's -- never
    /// another's.
    const fn source(self) -> Source {
        match self {
            Self::NetRequests | Self::NetBytesOut | Self::NetBytesIn => Source::NetHop,
            Self::WorkloadLaunches | Self::WorkloadSeconds | Self::ProcessOutputBytes => {
                Source::Workload
            }
            Self::ProxyBytesOut | Self::ProxyBytesIn => Source::ProxyEnvironment,
        }
    }
}

/// An amount of one dimension: nonnegative, at most [`MAX_BUDGET_UNITS`].
/// Arithmetic is checked: an overflow or an underflow is `None`, never a
/// wrap, a saturation or an unlimited budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) struct Units(u64);

impl Units {
    /// Zero.
    pub(crate) const ZERO: Self = Self(0);

    /// `value`, if it is at most [`MAX_BUDGET_UNITS`].
    #[must_use]
    pub(crate) const fn new(value: u64) -> Option<Self> {
        if value <= MAX_BUDGET_UNITS {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The amount.
    #[must_use]
    pub(crate) const fn get(self) -> u64 {
        self.0
    }

    /// `self + other`, if within the bound.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(sum) => Self::new(sum),
            None => None,
        }
    }

    /// `self - other`, if not below zero.
    #[must_use]
    pub(crate) const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(difference) => Some(Self(difference)),
            None => None,
        }
    }

    /// The stored integer: within `i64` by the bound.
    fn to_sql(self) -> Result<i64, AuthorityError> {
        to_sql(self.0)
    }

    /// A stored integer, or `None`: negative, or past the bound.
    fn from_sql(value: i64) -> Option<Self> {
        u64::try_from(value).ok().and_then(Self::new)
    }
}

/// One value per dimension, named: no index can miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PerDimension<T> {
    net_requests: T,
    net_bytes_out: T,
    net_bytes_in: T,
    workload_launches: T,
    workload_seconds: T,
    process_output_bytes: T,
    proxy_bytes_out: T,
    proxy_bytes_in: T,
}

impl<T: Copy> PerDimension<T> {
    /// The value of `dimension`.
    #[must_use]
    pub(crate) const fn get(&self, dimension: Dimension) -> T {
        match dimension {
            Dimension::NetRequests => self.net_requests,
            Dimension::NetBytesOut => self.net_bytes_out,
            Dimension::NetBytesIn => self.net_bytes_in,
            Dimension::WorkloadLaunches => self.workload_launches,
            Dimension::WorkloadSeconds => self.workload_seconds,
            Dimension::ProcessOutputBytes => self.process_output_bytes,
            Dimension::ProxyBytesOut => self.proxy_bytes_out,
            Dimension::ProxyBytesIn => self.proxy_bytes_in,
        }
    }

    const fn slot(&mut self, dimension: Dimension) -> &mut T {
        match dimension {
            Dimension::NetRequests => &mut self.net_requests,
            Dimension::NetBytesOut => &mut self.net_bytes_out,
            Dimension::NetBytesIn => &mut self.net_bytes_in,
            Dimension::WorkloadLaunches => &mut self.workload_launches,
            Dimension::WorkloadSeconds => &mut self.workload_seconds,
            Dimension::ProcessOutputBytes => &mut self.process_output_bytes,
            Dimension::ProxyBytesOut => &mut self.proxy_bytes_out,
            Dimension::ProxyBytesIn => &mut self.proxy_bytes_in,
        }
    }

    /// Every dimension, filled by `value`, or the first `None` it gives.
    fn try_from_fn(mut value: impl FnMut(Dimension) -> Option<T>) -> Option<Self> {
        Some(Self {
            net_requests: value(Dimension::NetRequests)?,
            net_bytes_out: value(Dimension::NetBytesOut)?,
            net_bytes_in: value(Dimension::NetBytesIn)?,
            workload_launches: value(Dimension::WorkloadLaunches)?,
            workload_seconds: value(Dimension::WorkloadSeconds)?,
            process_output_bytes: value(Dimension::ProcessOutputBytes)?,
            proxy_bytes_out: value(Dimension::ProxyBytesOut)?,
            proxy_bytes_in: value(Dimension::ProxyBytesIn)?,
        })
    }
}

/// An amount per dimension. A dimension never named is zero.
pub(crate) type Vector = PerDimension<Units>;

impl PerDimension<Units> {
    /// Zero in every dimension.
    pub(crate) const ZERO: Self = Self {
        net_requests: Units::ZERO,
        net_bytes_out: Units::ZERO,
        net_bytes_in: Units::ZERO,
        workload_launches: Units::ZERO,
        workload_seconds: Units::ZERO,
        process_output_bytes: Units::ZERO,
        proxy_bytes_out: Units::ZERO,
        proxy_bytes_in: Units::ZERO,
    };

    /// The vector of `pairs`, or `None`: an amount past the bound, or a
    /// dimension named twice.
    #[must_use]
    pub(crate) fn of(pairs: &[(Dimension, u64)]) -> Option<Self> {
        let mut amounts = Self::ZERO;
        let mut named = PerDimension::<bool>::default();
        for (dimension, value) in pairs {
            if named.get(*dimension) {
                return None;
            }
            *named.slot(*dimension) = true;
            *amounts.slot(*dimension) = Units::new(*value)?;
        }
        Some(amounts)
    }

    /// `self + other`, dimension by dimension, if every sum is within the
    /// bound.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn checked_add(&self, other: &Self) -> Option<Self> {
        Self::try_from_fn(|d| self.get(d).checked_add(other.get(d)))
    }

    /// `self - other`, dimension by dimension, if no difference is below
    /// zero.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn checked_sub(&self, other: &Self) -> Option<Self> {
        Self::try_from_fn(|d| self.get(d).checked_sub(other.get(d)))
    }

    /// Whether `self` holds at least `other` in **every** dimension.
    #[must_use]
    pub(crate) fn covers(&self, other: &Self) -> bool {
        Dimension::ALL.iter().all(|d| self.get(*d) >= other.get(*d))
    }

    /// The audit's spelling: each dimension that is not zero.
    fn field(&self) -> Field {
        Field::Object(
            Dimension::ALL
                .iter()
                .filter(|d| self.get(**d) != Units::ZERO)
                .map(|d| (d.as_str(), Field::Int(self.get(*d).get())))
                .collect(),
        )
    }
}

/// A root's allocation and, for its audit, the dimensions whose amount
/// was derived from the configuration rather than stated in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RootAllocation {
    /// What the root is allocated.
    pub(crate) amounts: Vector,
    /// Which amounts are a stated value's derivation (M6.5.1's defaults).
    pub(crate) derived: PerDimension<bool>,
}

/// The default capture capacity of a run: every workload its budget allows,
/// each at the most its two streams can be authorised -- so the default
/// never refuses a launch the workload count would allow.
#[must_use]
pub(crate) const fn default_output_bytes(workloads: WorkloadBudget) -> u64 {
    match workloads.workloads.checked_mul(MAX_OUTPUT_PER_WORKLOAD) {
        Some(bytes) => bytes,
        None => u64::MAX,
    }
}

/// The default proxy allowance of a run, one direction: every environment
/// the route lets a run prepare (`MAX_ENVIRONMENTS_PER_RUN`), each at the
/// allowance its proxy is delegated -- so the default never refuses an
/// environment the route's own count would allow.
#[must_use]
pub(crate) fn default_proxy_bytes(per_environment: u64) -> u64 {
    let environments = u64::try_from(super::workload::MAX_ENVIRONMENTS_PER_RUN).unwrap_or(0);
    per_environment.saturating_mul(environments)
}

/// What a root is allocated: the operator's trusted configuration, read at
/// the run's admission -- `net.http`'s budgets (ADR-0050 §10), the
/// sandbox's workload budget (ADR-0052 OD-8) and, M6.5.1, the run's capture
/// capacity and `PROXY_ONLY` allowances: stated in `[budget]`, or derived
/// from it ([`default_output_bytes`], [`default_proxy_bytes`]). With no
/// sandbox attached at admission the workload budget is OD-8's default and
/// the proxy allowances are zero: a sandbox attached later gives an
/// admitted run nothing. A configured amount past [`MAX_BUDGET_UNITS`] is
/// recorded at the bound: a narrowing, never a widening; each route still
/// holds its own ceiling as well.
#[must_use]
pub(crate) fn root_allocation(net: NetBudget, sandbox: Option<&SandboxConfig>) -> RootAllocation {
    let bounded = |value: u64| Units(value.min(MAX_BUDGET_UNITS));
    let workloads = sandbox
        .map(SandboxConfig::workload_budget)
        .unwrap_or_default();
    let stated = sandbox
        .map(SandboxConfig::run_resources)
        .unwrap_or_default();
    let output = stated.output_bytes;
    let (upload, download) = match sandbox.and_then(SandboxConfig::egress) {
        None => (Some(0), Some(0)),
        Some(_) => (stated.proxy_upload_bytes, stated.proxy_download_bytes),
    };
    let per_environment = sandbox
        .and_then(SandboxConfig::egress)
        .map_or((0, 0), |egress| {
            (egress.max_upload_bytes(), egress.max_download_bytes())
        });
    let amounts = Vector {
        net_requests: bounded(net.requests),
        net_bytes_out: bounded(net.bytes_out),
        net_bytes_in: bounded(net.bytes_in),
        workload_launches: bounded(workloads.workloads),
        workload_seconds: bounded(workloads.seconds),
        process_output_bytes: bounded(output.unwrap_or_else(|| default_output_bytes(workloads))),
        proxy_bytes_out: bounded(upload.unwrap_or_else(|| default_proxy_bytes(per_environment.0))),
        proxy_bytes_in: bounded(download.unwrap_or_else(|| default_proxy_bytes(per_environment.1))),
    };
    let mut derived = PerDimension::<bool>::default();
    *derived.slot(Dimension::ProcessOutputBytes) = output.is_none();
    *derived.slot(Dimension::ProxyBytesOut) = upload.is_none();
    *derived.slot(Dimension::ProxyBytesIn) = download.is_none();
    RootAllocation { amounts, derived }
}

/// What a `net.http` hop is charged: one request and the bytes its intent
/// was charged each way (ADR-0050 §10), or `None` past the bound.
#[must_use]
pub(crate) fn net_hop_charge(out: u64, inbound: u64) -> Option<Vector> {
    Vector::of(&[
        (Dimension::NetRequests, 1),
        (Dimension::NetBytesOut, out),
        (Dimension::NetBytesIn, inbound),
    ])
}

/// What a workload is charged: one launch, its whole wall-clock bound
/// (ADR-0052 §10) and -- M6.5.1 -- the capture capacity its two streams were
/// authorised: `stream_limit`, the final per-stream bound after policy's
/// obligations narrowed it, once for stdout and once for stderr. Never what
/// it turned out to use or print.
#[must_use]
pub(crate) fn workload_charge(wall_clock_s: u32, stream_limit: u32) -> Vector {
    Vector {
        workload_launches: Units(1),
        workload_seconds: Units(u64::from(wall_clock_s)),
        process_output_bytes: Units(u64::from(stream_limit).saturating_mul(2)),
        ..Vector::ZERO
    }
}

/// What a `PROXY_ONLY` environment is charged at its preparation (M6.5.1):
/// the whole upload and download allowance its proxy is delegated --
/// capacity handed to the broker, never bytes that crossed it. `None` past
/// the bound.
#[must_use]
pub(crate) fn proxy_allowance_charge(upload: u64, download: u64) -> Option<Vector> {
    Vector::of(&[
        (Dimension::ProxyBytesOut, upload),
        (Dimension::ProxyBytesIn, download),
    ])
}

/// A node's identity: its run, its parent's identity (`""` for a root) and
/// its reservation's key (`""` for a root).
fn node_id(run: &str, parent: &str, key: &str) -> String {
    DomainHash::new(digest::BUDGET_NODE)
        .text(run)
        .text(parent)
        .text(key)
        .finish()
        .to_hex()
}

/// One dimension of a node, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Line {
    /// `A`: what the node was allocated.
    pub(crate) allocated: Units,
    /// `S`: what the node itself spent.
    pub(crate) spent: Units,
    /// `C`: what its open children hold.
    pub(crate) delegated: Units,
    /// `T`: what its settled children consumed.
    pub(crate) consumed: Units,
}

impl Line {
    /// `F = A - S - C - T`, or `None` if the stored counts exceed the
    /// allocation -- a store the triggers would never have written.
    #[must_use]
    pub(crate) const fn available(&self) -> Option<Units> {
        match self.allocated.checked_sub(self.spent) {
            Some(after_spent) => match after_spent.checked_sub(self.delegated) {
                Some(after_children) => after_children.checked_sub(self.consumed),
                None => None,
            },
            None => None,
        }
    }
}

/// A node's lines; every dimension must be there and every count within
/// the bound, or the store is malformed.
pub(crate) fn lines(work: &Work<'_>, node: &str) -> Result<PerDimension<Line>, AuthorityError> {
    let malformed = || AuthorityError::Invariant("a budget line is malformed or missing");
    let mut statement = work.db(work.tx.prepare(
        "SELECT dimension, allocated, spent, delegated, consumed FROM budget_line \
         WHERE node_id = ?1",
    ))?;
    let rows = work
        .db(statement.query_map([node], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        }))?
        .collect::<rusqlite::Result<Vec<_>>>();
    drop(statement);
    let mut found = PerDimension::<Option<Line>>::default();
    for (dimension, allocated, spent, delegated, consumed) in work.db(rows)? {
        let dimension = Dimension::parse(&dimension).ok_or_else(malformed)?;
        let line = Line {
            allocated: Units::from_sql(allocated).ok_or_else(malformed)?,
            spent: Units::from_sql(spent).ok_or_else(malformed)?,
            delegated: Units::from_sql(delegated).ok_or_else(malformed)?,
            consumed: Units::from_sql(consumed).ok_or_else(malformed)?,
        };
        line.available().ok_or_else(malformed)?;
        if found.get(dimension).is_some() {
            return Err(malformed());
        }
        *found.slot(dimension) = Some(line);
    }
    PerDimension::try_from_fn(|d| found.get(d)).ok_or_else(malformed)
}

/// What a node has available, every dimension.
pub(crate) fn available(work: &Work<'_>, node: &str) -> Result<Vector, AuthorityError> {
    let held = lines(work, node)?;
    Vector::try_from_fn(|d| held.get(d).available())
        .ok_or(AuthorityError::Invariant("a budget line is overdrawn"))
}

/// The root a run's admission allocated, if any. A run admitted before
/// schema 18 has none -- and was reaped by the start that migrated its
/// store, so it spends nothing again.
pub(crate) fn root_of(work: &Work<'_>, run: &str) -> Result<Option<String>, AuthorityError> {
    work.db(work
        .tx
        .query_row(
            "SELECT node_id FROM budget_node WHERE run_id = ?1 AND parent_id IS NULL",
            [run],
            |row| row.get(0),
        )
        .optional())
}

/// Allocate `run`'s root, in its admission's transaction: one node, a line
/// per dimension, audited. The allocation is the caller's trusted
/// configuration ([`root_allocation`]); nothing a runtime sends reaches it.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written -- or refuses: a
/// second root for the run, a run not admitted at this instant.
pub(crate) fn allocate_root(
    work: &mut Work<'_>,
    run: &RunId,
    allocation: &RootAllocation,
) -> Result<String, AuthorityError> {
    let node = node_id(run.as_str(), "", "");
    work.shared.crash(CrashPoint::BudgetBeforeAllocate)?;
    let now = to_sql(work.now)?;
    work.db(work.tx.execute(
        "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
         reservation_key, state, created_ms, settled_ms, contract) \
         VALUES (?1, ?1, NULL, ?2, 0, 'ADMISSION', NULL, 'OPEN', ?3, NULL, ?4)",
        rusqlite::params![node, run.as_str(), now, LEDGER_CONTRACT],
    ))?;
    insert_lines(work, &node, &allocation.amounts)?;
    work.audit(
        AuditEvent::BudgetAllocated,
        Fields::new()
            .text("node_id", node.clone())
            .text("root_id", node.clone())
            .text("run_id", run.as_str())
            .text("origin", "ADMISSION")
            .text("provenance", "operator-configuration")
            .int("contract", u64::try_from(LEDGER_CONTRACT).unwrap_or(0))
            .field("allocated", allocation.amounts.field())
            .list(
                "derived",
                Dimension::ALL
                    .iter()
                    .filter(|d| allocation.derived.get(**d))
                    .map(|d| Field::Text(d.as_str().to_owned()))
                    .collect(),
            ),
    )?;
    Ok(node)
}

/// A node's lines, every dimension, opening empty.
fn insert_lines(work: &Work<'_>, node: &str, allocation: &Vector) -> Result<(), AuthorityError> {
    for d in Dimension::ALL {
        work.db(work.tx.execute(
            "INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed) \
             VALUES (?1, ?2, ?3, 0, 0, 0)",
            rusqlite::params![node, d.as_str(), allocation.get(d).to_sql()?],
        ))?;
    }
    Ok(())
}

/// Whether `charge` fits what `run`'s root has available, every dimension.
/// A run with no root fits nothing: fail closed.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read, or a malformed line.
pub(crate) fn fits(work: &Work<'_>, run: &str, charge: &Vector) -> Result<bool, AuthorityError> {
    let Some(node) = root_of(work, run)? else {
        return Ok(false);
    };
    Ok(available(work, &node)?.covers(charge))
}

/// The effect a spend is charged for: its intent's identity. The database
/// accepts a spend only on that intent, still open, of the node's run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect<'a> {
    /// A `net.http` hop's intent.
    NetHop {
        /// The request's invocation.
        invocation: &'a str,
        /// The hop's number, 1 for the request's first.
        hop: u8,
    },
    /// A sandboxed workload's intent.
    Workload {
        /// The workload's invocation.
        invocation: &'a str,
    },
    /// M6.5.1: a `PROXY_ONLY` environment's preparation intent, by the
    /// environment it prepares -- the allowance its proxy is delegated.
    ProxyEnvironment {
        /// The environment, `PREPARING`.
        environment: &'a str,
    },
}

/// Which kind of effect a spend's row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    NetHop,
    Workload,
    ProxyEnvironment,
}

impl<'a> Effect<'a> {
    const fn source(self) -> Source {
        match self {
            Self::NetHop { .. } => Source::NetHop,
            Self::Workload { .. } => Source::Workload,
            Self::ProxyEnvironment { .. } => Source::ProxyEnvironment,
        }
    }

    /// The row's source, its invocation or environment, its hop, and what
    /// the charge is a bound of, for the audit.
    fn row(
        self,
    ) -> (
        &'static str,
        Option<&'a str>,
        Option<&'a str>,
        i64,
        &'static str,
    ) {
        match self {
            Self::NetHop { invocation, hop } => (
                "NET_HOP",
                Some(invocation),
                None,
                i64::from(hop),
                "intent-bounds",
            ),
            Self::Workload { invocation } => (
                "WORKLOAD",
                Some(invocation),
                None,
                0,
                "intent-bounds-and-authorised-capture-capacity",
            ),
            Self::ProxyEnvironment { environment } => (
                "PROXY_ENVIRONMENT",
                None,
                Some(environment),
                0,
                "delegated-allowance",
            ),
        }
    }
}

/// Charge `amount` to `run`'s root for `effect`, in the effect's intent
/// transaction, after its intent: a spend row per dimension that is not
/// zero, then one audit record. Never refunded, never updated.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be written or refuses -- a run
/// with no root, an amount past what is available, a dimension the effect
/// may not spend, no open intent of the run.
pub(crate) fn charge(
    work: &mut Work<'_>,
    run: &str,
    effect: Effect<'_>,
    amount: &Vector,
) -> Result<(), AuthorityError> {
    let node = root_of(work, run)?.ok_or(AuthorityError::Invariant(
        "a run with no budget was charged",
    ))?;
    spend(work, &node, run, effect, amount)
}

fn spend(
    work: &mut Work<'_>,
    node: &str,
    run: &str,
    effect: Effect<'_>,
    amount: &Vector,
) -> Result<(), AuthorityError> {
    work.shared.crash(CrashPoint::BudgetBeforeCharge)?;
    let (source, invocation, environment, hop, basis) = effect.row();
    let now = to_sql(work.now)?;
    for d in Dimension::ALL {
        let units = amount.get(d);
        if units == Units::ZERO {
            continue;
        }
        if d.source() != effect.source() {
            return Err(AuthorityError::Invariant(
                "a budget dimension charged by another kind of effect",
            ));
        }
        work.db(work.tx.execute(
            "INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, \
             environment_id, amount, spent_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                node,
                d.as_str(),
                source,
                invocation,
                hop,
                environment,
                units.to_sql()?,
                now
            ],
        ))?;
    }
    work.audit(
        AuditEvent::BudgetSpent,
        Fields::new()
            .text("node_id", node)
            .text("run_id", run)
            .text("source", source)
            .maybe_text("invocation_id", invocation.map(str::to_owned))
            .maybe_text("environment_id", environment.map(str::to_owned))
            .int("hop", u64::try_from(hop).unwrap_or(0))
            .text("basis", basis)
            .field("charged", amount.field()),
    )
}

/// What each effect a rooted run recorded must have been charged, as SQL
/// counting the records that break it (M6.5.1): every spend on a record of
/// its node's run at exactly the bound that record holds, and every
/// workload, `net.http` hop and `PROXY_ONLY` environment of a run with a
/// root charged in full. A node allocated under schema 18 (`contract` 18)
/// was never charged capture capacity, and its environments were delegated
/// an allowance no record holds: its workloads owe two spends, its
/// environments none. A run with no root (admitted before schema 18) owes
/// nothing.
const UNCHARGED: &[(&str, &str)] = &[
    (
        "a spend names no record of its run, or not at that record's bound",
        "SELECT count(*) FROM budget_spend s JOIN budget_node n ON n.node_id = s.node_id \
         WHERE NOT ((s.source = 'WORKLOAD' AND EXISTS (SELECT 1 FROM workload w \
                     WHERE w.invocation_id = s.invocation_id AND w.run_id = n.run_id \
                     AND s.amount = CASE s.dimension WHEN 'workload_launches' THEN 1 \
                         WHEN 'workload_seconds' THEN w.wall_clock_s \
                         WHEN 'process_output_bytes' THEN 2 * w.stream_limit END)) \
                 OR (s.source = 'NET_HOP' AND EXISTS (SELECT 1 FROM net_hop h \
                     WHERE h.invocation_id = s.invocation_id AND h.hop = s.hop \
                     AND h.run_id = n.run_id \
                     AND s.amount = CASE s.dimension WHEN 'net_requests' THEN 1 \
                         WHEN 'net_bytes_out' THEN h.charge_out \
                         WHEN 'net_bytes_in' THEN h.charge_in END)) \
                 OR (s.source = 'PROXY_ENVIRONMENT' AND EXISTS (SELECT 1 FROM environment e \
                     WHERE e.environment_id = s.environment_id AND e.run_id = n.run_id \
                     AND e.network = 'PROXY_ONLY' \
                     AND s.amount = CASE s.dimension WHEN 'proxy_bytes_out' THEN e.egress_upload_bytes \
                         WHEN 'proxy_bytes_in' THEN e.egress_download_bytes END)))",
    ),
    (
        "a workload of a run with a budget was not charged in full",
        "SELECT count(*) FROM workload w JOIN budget_node r \
         ON r.run_id = w.run_id AND r.parent_id IS NULL \
         WHERE (SELECT count(*) FROM budget_spend s WHERE s.source = 'WORKLOAD' \
                AND s.invocation_id = w.invocation_id) \
               != CASE r.contract WHEN 18 THEN 2 ELSE 3 END",
    ),
    (
        "a net.http hop of a run with a budget was not charged in full",
        "SELECT count(*) FROM net_hop h JOIN budget_node r \
         ON r.run_id = h.run_id AND r.parent_id IS NULL \
         WHERE (SELECT count(*) FROM budget_spend s WHERE s.source = 'NET_HOP' \
                AND s.invocation_id = h.invocation_id AND s.hop = h.hop) \
               != 1 + (h.charge_out > 0) + (h.charge_in > 0)",
    ),
    (
        "a PROXY_ONLY environment of a run with a budget holds no allowance, or was not charged it",
        "SELECT count(*) FROM environment e JOIN budget_node r \
         ON r.run_id = e.run_id AND r.parent_id IS NULL \
         WHERE r.contract != 18 AND e.network = 'PROXY_ONLY' \
         AND (e.egress_upload_bytes IS NULL OR e.egress_download_bytes IS NULL \
              OR (SELECT count(*) FROM budget_spend s WHERE s.source = 'PROXY_ENVIRONMENT' \
                  AND s.environment_id = e.environment_id) != 2)",
    ),
    (
        "a budget allocated before schema 19 holds a dimension schema 19 added",
        "SELECT count(*) FROM budget_line l JOIN budget_node n ON n.node_id = l.node_id \
         WHERE n.contract = 18 AND l.dimension IN ('process_output_bytes', 'proxy_bytes_out', \
                                                   'proxy_bytes_in') AND l.allocated != 0",
    ),
];

/// The start's check of the ledger (ADR-0085 §13): every node with a line
/// per dimension, every line's counts equal to what its journal and its
/// children give -- and, M6.5.1, every spend on a record of its run at that
/// record's bound and every effect of a run with a budget charged in full
/// ([`UNCHARGED`]): a ledger whose sums agree but that is missing a charge
/// fails too. A difference is the store's fault and fails the start
/// closed: nothing is repaired, nothing is enlarged, no historical spend is
/// synthesised. Returns how many lines were checked.
///
/// # Errors
///
/// [`AuthorityError::Invariant`] for a line whose counts the records do not
/// give, a node missing a dimension, or an effect not charged as its
/// record's bounds require; [`AuthorityError`] for a store that cannot be
/// read.
pub(crate) fn verify(work: &Work<'_>) -> Result<u64, AuthorityError> {
    let mismatched: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM budget_line l WHERE \
         l.spent != (SELECT coalesce(sum(s.amount), 0) FROM budget_spend s \
                     WHERE s.node_id = l.node_id AND s.dimension = l.dimension) \
         OR l.delegated != (SELECT coalesce(sum(c.allocated), 0) FROM budget_line c \
                            JOIN budget_node n ON n.node_id = c.node_id \
                            WHERE n.parent_id = l.node_id AND n.state = 'OPEN' \
                            AND c.dimension = l.dimension) \
         OR l.consumed != (SELECT coalesce(sum(c.spent + c.consumed), 0) FROM budget_line c \
                           JOIN budget_node n ON n.node_id = c.node_id \
                           WHERE n.parent_id = l.node_id AND n.state = 'SETTLED' \
                           AND c.dimension = l.dimension)",
        [],
        |row| row.get(0),
    ))?;
    if mismatched != 0 {
        return Err(AuthorityError::Invariant(
            "a budget line's counts are not its records",
        ));
    }
    let incomplete: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM budget_node n WHERE \
         (SELECT count(*) FROM budget_line l WHERE l.node_id = n.node_id) != 8",
        [],
        |row| row.get(0),
    ))?;
    if incomplete != 0 {
        return Err(AuthorityError::Invariant(
            "a budget node is missing a dimension",
        ));
    }
    for (why, sql) in UNCHARGED {
        let broken: i64 = work.db(work.tx.query_row(sql, [], |row| row.get(0)))?;
        if broken != 0 {
            return Err(AuthorityError::Invariant(why));
        }
    }
    let checked: i64 =
        work.db(work
            .tx
            .query_row("SELECT count(*) FROM budget_line", [], |row| row.get(0)))?;
    Ok(u64::try_from(checked).unwrap_or(0))
}

/// Why a test-only reservation or settlement was refused.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BudgetRefused {
    /// No such node.
    UnknownNode,
    /// The parent, or the node, is not open.
    NotOpen,
    /// A child would be deeper than [`MAX_BUDGET_DEPTH`].
    TooDeep,
    /// The parent already has [`MAX_OPEN_CHILDREN`] open children.
    TooManyChildren,
    /// The tree already holds [`MAX_NODES_PER_ROOT`] nodes.
    TooManyNodes,
    /// The parent's available balance does not cover the request in every
    /// dimension.
    Insufficient,
    /// The key names a reservation of another amount.
    KeyReused,
    /// A root is not settled: it has no parent to return to.
    NotAChild,
    /// The node still has open children.
    LiveChildren,
}

/// A node's own record.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) id: String,
    pub(crate) root_id: String,
    pub(crate) parent_id: Option<String>,
    pub(crate) run_id: String,
    pub(crate) depth: u8,
    pub(crate) state: String,
}

/// A node, as stored.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read.
#[cfg(test)]
pub(crate) fn node(work: &Work<'_>, id: &str) -> Result<Option<Node>, AuthorityError> {
    work.db(work
        .tx
        .query_row(
            "SELECT node_id, root_id, parent_id, run_id, depth, state FROM budget_node \
             WHERE node_id = ?1",
            [id],
            |row| {
                Ok(Node {
                    id: row.get(0)?,
                    root_id: row.get(1)?,
                    parent_id: row.get(2)?,
                    run_id: row.get(3)?,
                    depth: u8::try_from(row.get::<_, i64>(4)?).unwrap_or(u8::MAX),
                    state: row.get(5)?,
                })
            },
        )
        .optional())
}

/// Test builds only (TX082): reserve `amount` from `parent` for a new child
/// under `key`, in one transaction -- the parent's available balance must
/// cover it in every dimension; the child's lines are inserted and the
/// database moves the same amount into the parent's `delegated`. A replay
/// of the same key and amount names the child it made and moves nothing
/// again. No production path creates a child: no producer of one exists
/// before the agent loop (ADR-0085 §5).
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written.
#[cfg(test)]
pub(crate) fn reserve_child_budget(
    work: &mut Work<'_>,
    parent: &str,
    key: &str,
    amount: &Vector,
) -> Result<Result<String, BudgetRefused>, AuthorityError> {
    let Some(up) = node(work, parent)? else {
        return Ok(Err(BudgetRefused::UnknownNode));
    };
    let child = node_id(&up.run_id, parent, key);
    if node(work, &child)?.is_some() {
        let held = lines(work, &child)?;
        let same = Dimension::ALL
            .iter()
            .all(|d| held.get(*d).allocated == amount.get(*d));
        return Ok(if same {
            Ok(child)
        } else {
            Err(BudgetRefused::KeyReused)
        });
    }
    if up.state != "OPEN" {
        return Ok(Err(BudgetRefused::NotOpen));
    }
    if up.depth >= MAX_BUDGET_DEPTH {
        return Ok(Err(BudgetRefused::TooDeep));
    }
    let count = |sql: &str, id: &str| -> Result<i64, AuthorityError> {
        work.db(work.tx.query_row(sql, [id], |row| row.get(0)))
    };
    if count(
        "SELECT count(*) FROM budget_node WHERE parent_id = ?1 AND state = 'OPEN'",
        parent,
    )? >= MAX_OPEN_CHILDREN
    {
        return Ok(Err(BudgetRefused::TooManyChildren));
    }
    if count(
        "SELECT count(*) FROM budget_node WHERE root_id = ?1",
        &up.root_id,
    )? >= MAX_NODES_PER_ROOT
    {
        return Ok(Err(BudgetRefused::TooManyNodes));
    }
    if !available(work, parent)?.covers(amount) {
        return Ok(Err(BudgetRefused::Insufficient));
    }
    work.shared.crash(CrashPoint::BudgetBeforeReserve)?;
    let now = to_sql(work.now)?;
    work.db(work.tx.execute(
        "INSERT INTO budget_node (node_id, root_id, parent_id, run_id, depth, origin, \
         reservation_key, state, created_ms, settled_ms, contract) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'RESERVATION', ?6, 'OPEN', ?7, NULL, ?8)",
        rusqlite::params![
            child,
            up.root_id,
            parent,
            up.run_id,
            i64::from(up.depth) + 1,
            key,
            now,
            LEDGER_CONTRACT
        ],
    ))?;
    insert_lines(work, &child, amount)?;
    work.audit(
        AuditEvent::BudgetReserved,
        Fields::new()
            .text("node_id", child.clone())
            .text("root_id", up.root_id.clone())
            .text("parent_id", parent)
            .text("run_id", up.run_id.clone())
            .int("depth", u64::from(up.depth) + 1)
            .field("reserved", amount.field()),
    )?;
    Ok(Ok(child))
}

/// Test builds only (TX082): settle a child once, after its own children:
/// it spends nothing more, and its parent gets back exactly what it never
/// spent -- `A - S - T`, computed here from the stored lines, never given
/// -- while what it and its descendants spent stays consumed. Returns what
/// went back.
///
/// # Errors
///
/// [`AuthorityError`] for a store that cannot be read or written.
#[cfg(test)]
pub(crate) fn settle_child_budget(
    work: &mut Work<'_>,
    child: &str,
) -> Result<Result<Vector, BudgetRefused>, AuthorityError> {
    let Some(found) = node(work, child)? else {
        return Ok(Err(BudgetRefused::UnknownNode));
    };
    let Some(parent) = found.parent_id.clone() else {
        return Ok(Err(BudgetRefused::NotAChild));
    };
    if found.state != "OPEN" {
        return Ok(Err(BudgetRefused::NotOpen));
    }
    let open_children: i64 = work.db(work.tx.query_row(
        "SELECT count(*) FROM budget_node WHERE parent_id = ?1 AND state = 'OPEN'",
        [child],
        |row| row.get(0),
    ))?;
    if open_children != 0 {
        return Ok(Err(BudgetRefused::LiveChildren));
    }
    let held = lines(work, child)?;
    let consumption = Vector::try_from_fn(|d| {
        let line = held.get(d);
        line.spent.checked_add(line.consumed)
    })
    .ok_or(AuthorityError::Invariant(
        "a budget's consumption overflows",
    ))?;
    let returned = Vector::try_from_fn(|d| held.get(d).allocated.checked_sub(consumption.get(d)))
        .ok_or(AuthorityError::Invariant(
        "a budget consumed past its allocation",
    ))?;
    work.shared.crash(CrashPoint::BudgetBeforeSettle)?;
    let now = to_sql(work.now)?;
    let changed = work.db(work.tx.execute(
        "UPDATE budget_node SET state = 'SETTLED', settled_ms = ?2 \
         WHERE node_id = ?1 AND state = 'OPEN'",
        rusqlite::params![child, now],
    ))?;
    if changed != 1 {
        return Err(AuthorityError::Invariant(
            "an open budget was not settled in its own transaction",
        ));
    }
    work.audit(
        AuditEvent::BudgetSettled,
        Fields::new()
            .text("node_id", child)
            .text("root_id", found.root_id)
            .text("parent_id", parent)
            .text("run_id", found.run_id)
            .field("returned", returned.field())
            .field("consumed", consumption.field()),
    )?;
    Ok(Ok(returned))
}

/// Test builds only: a spend on any node -- a child's, for the hierarchy's
/// evidence -- through the same journal and triggers as [`charge`].
///
/// # Errors
///
/// [`AuthorityError`] as for [`charge`].
#[cfg(test)]
pub(crate) fn charge_budget_node(
    work: &mut Work<'_>,
    id: &str,
    effect: Effect<'_>,
    amount: &Vector,
) -> Result<(), AuthorityError> {
    let found = node(work, id)?.ok_or(AuthorityError::Invariant("no such budget node"))?;
    spend(work, id, &found.run_id, effect, amount)
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
