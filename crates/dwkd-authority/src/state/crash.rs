//! Crash points: the named instants between an authority mutation and the
//! durable audit record that makes it visible.
//!
//! There is no transaction spanning `kernel.db` and `audit.log`. Every audited
//! operation therefore crosses the same sequence of windows, and a crash in any
//! of them must leave a state recovery can resolve without ambiguity. The
//! windows are named here so that tests can stop an operation *in* one — in
//! this process, or by aborting a real child process — and prove the recovery.
//!
//! ```text
//! A  BeforeTransaction          nothing has happened
//! B  BeforeCommit               rows changed, not committed
//!    ── COMMIT ─────────────────────────────────────────────────────────
//! C  AfterCommitBeforeAudit     committed; the record is only in kernel.db
//! D  MidAuditRecord             part of the record's line is in audit.log
//! E  AfterAuditWriteBeforeSync  the whole line is written, not fsynced
//! F  AfterAuditSyncBeforeMark   durable in audit.log; kernel.db not told
//! G  AfterAuditMark             reconciled
//! ```
//!
//! # Why this is not a test-only backdoor
//!
//! A hook can only **stop** an operation. [`HookAction`] has two values, and
//! neither can make an operation do anything it would not otherwise do:
//! `Continue` is the normal path and `Stop` fails closed at that point. An
//! operation stopped at `C`–`F` has committed authority the caller never
//! receives — which is the state a real crash leaves, and the state recovery
//! exists for. The authority that ran the hook marks itself poisoned, exactly
//! as a crashed process is gone.

use core::fmt;
use std::sync::Arc;

/// One of the windows above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CrashPoint {
    /// A — before the SQLite transaction begins.
    BeforeTransaction,
    /// B — the transaction has written its rows and not committed.
    BeforeCommit,
    /// C — committed; the pending audit record exists only in `kernel.db`.
    AfterCommitBeforeAudit,
    /// D — the first half of the record's line has been written to
    /// `audit.log`, the second half has not.
    MidAuditRecord,
    /// E — the whole line has been written, and not yet fsynced.
    AfterAuditWriteBeforeSync,
    /// F — `audit.log` is fsynced; `kernel.db` has not recorded that it is.
    AfterAuditSyncBeforeMark,
    /// G — `kernel.db` records the flush. The operation is complete.
    AfterAuditMark,
    /// Tool window B (M4b): the invocation's intent is durable; the checked
    /// object has not been opened for reading and nothing has been sent to the
    /// broker.
    ToolAfterIntent,
    /// Tool window C (M4b): the checked object is open for reading and proved
    /// to be the object resolved; nothing has been sent to the broker.
    ToolAfterOpen,
    /// Tool window E (M4b): the broker has answered and the outcome is not yet
    /// recorded.
    ToolAfterBroker,
    /// Tool window F (M4b): the outcome is durable and the runtime has not been
    /// answered.
    ToolAfterOutcome,
    /// Secret R1 (M4e): before the use's metadata is resolved.
    SecretBeforeMetadata,
    /// Secret R2: the metadata is resolved, inside the deciding transaction;
    /// nothing is committed.
    SecretAfterMetadata,
    /// Secret R3 (S2): the intent is durable; no backend has been read.
    SecretAfterIntent,
    /// Secret R4 (S3): the backend returned the value.
    SecretAfterBackend,
    /// Secret R5 (S4): the redaction index knows the value.
    SecretAfterRegister,
    /// Secret R6 (S5): the one-shot pipe exists and the authority's copy is
    /// zeroed; nothing has been sent.
    SecretAfterHandoff,
    /// Secret R8 (S6, S7): the broker has answered — it may have consumed the
    /// value — and the ending is not classified.
    SecretAfterBroker,
    /// Secret R10 (S8): the ending is classified and not yet durable.
    SecretBeforeOutcome,
    /// Secret S9: the outcome is durable and the caller has not been answered.
    SecretAfterOutcome,
    /// Environment W2 (M5a): the preparation's intent is durable; the broker
    /// has been told nothing.
    EnvironmentAfterIntent,
    /// Environment W4: the broker answered a preparation; the outcome is not
    /// yet durable.
    EnvironmentAfterBroker,
    /// Environment W5: the preparation's outcome is durable; the caller has
    /// not been answered.
    EnvironmentAfterOutcome,
    /// Environment W6: a destruction's intent is durable; the broker has been
    /// told nothing.
    EnvironmentDestroyAfterIntent,
    /// Environment W7: the broker answered a destruction; the outcome is not
    /// yet durable.
    EnvironmentDestroyAfterBroker,
    /// Network N1 (M5c): the broker answered a resolution; nothing about it
    /// is recorded and nothing has been decided with it.
    NetAfterResolve,
    /// Network N2: a hop's intent — and its credential's, if it carries one
    /// — is durable; nothing has been sent.
    NetAfterIntent,
    /// Network N3: the broker answered an exchange — the origin may have
    /// acted — and the hop's outcome is not yet durable.
    NetAfterBroker,
    /// Network N4: the hop's outcome is durable; the next hop is not decided
    /// and the runtime has not been answered.
    NetAfterOutcome,
    /// Workload W8 (M5d): the workload's intent is durable; the broker has
    /// been told nothing.
    WorkloadAfterIntent,
    /// Workload W9 (M5d.2): the broker answered the workload's start — its
    /// supervisor runs it — and nothing more is durable.
    WorkloadAfterStart,
    /// Workload W10: the broker answered a workload — it ran, or may have —
    /// and the outcome is not yet durable.
    WorkloadAfterBroker,
    /// Workload W11: the workload's outcome — and, when its residue or its
    /// ending is uncertain, its environment's destruction — is durable; the
    /// destruction may not have been performed.
    WorkloadAfterOutcome,
    /// Release W12 (M5d.6): a run's release and the destruction of its live
    /// environment are durable, in one transaction; the broker has been told
    /// nothing.
    ReleaseAfterIntent,
    /// Reap W13 (the M5d closeout): a lease's end -- its runs `REAPED` and
    /// the destruction of their live environments -- is durable, in one
    /// transaction; the broker has been told nothing.
    ReapAfterIntent,
    /// M6.2: inside a launch's intent transaction, after its intent and
    /// before the approval use spent on it -- neither committed.
    ApprovalBeforeUse,
    /// M6.2: inside a denied launch's transaction, before its approval
    /// request is written -- nothing of the request committed.
    ApprovalBeforeRequest,
    /// M6.2.1: a start that migrates an older store, before the migration's
    /// transaction begins -- nothing has happened.
    MigrationBeforeTransaction,
    /// M6.2.1: inside the migration's transaction, every step's schema
    /// written and the version set, nothing committed.
    MigrationAfterSchema,
    /// M6.2.1: inside the migration's transaction, its `store.migrated`
    /// record written to the store's outbox, nothing committed.
    MigrationBeforeCommit,
    /// M6.2.1: the migration committed; its record only in `kernel.db`.
    MigrationAfterCommit,
    /// M6.3.1 (ADR-0082): inside the decision transaction of a binding's
    /// third denial, its run ended and the denial written, before the fault
    /// is recorded -- nothing committed.
    ApprovalBeforeFault,
    /// M6.3.1: inside a revocation's transaction, every check held, before
    /// the approval is ended -- nothing committed.
    ApprovalBeforeRevoke,
    /// Repetition W14 (M6.3.1): a run's repetition fault -- the run
    /// `REAPED`, its third denial, its fault and the destruction of its live
    /// environment -- is durable, in one transaction; the broker has been
    /// told nothing.
    RepetitionAfterIntent,
    /// M6.4 (ADR-0084): inside a standing grant's creation transaction --
    /// the test builds' presence fixture's -- every check held, before the
    /// grant is written: nothing committed.
    GrantBeforeCreate,
    /// M6.4: inside a launch's intent transaction, after its intent and
    /// before the standing grant's use spent on it -- neither committed.
    GrantBeforeUse,
    /// M6.4: inside a grantor's revocation transaction, every check held,
    /// before the grant is ended -- nothing committed.
    GrantBeforeRevoke,
    /// M6.4: inside the start's activation transaction, the new activation
    /// written, before the earlier activation's open grants are ended --
    /// nothing committed.
    GrantBeforeFence,
    /// M6.5 (ADR-0085): inside a run's admission transaction, the run
    /// written, before its root budget -- nothing committed.
    BudgetBeforeAllocate,
    /// M6.5: inside an effect's intent transaction, after its intent and
    /// before its budget spend -- neither committed.
    BudgetBeforeCharge,
    /// M6.5: inside a child budget's reservation (test builds' hierarchy),
    /// every check held, before the child is written -- nothing committed.
    BudgetBeforeReserve,
    /// M6.5: inside a child budget's settlement (test builds' hierarchy),
    /// every check held, before it ends -- nothing committed.
    BudgetBeforeSettle,
}

impl CrashPoint {
    /// Every point, in the order an operation crosses them.
    pub const ALL: [Self; 7] = [
        Self::BeforeTransaction,
        Self::BeforeCommit,
        Self::AfterCommitBeforeAudit,
        Self::MidAuditRecord,
        Self::AfterAuditWriteBeforeSync,
        Self::AfterAuditSyncBeforeMark,
        Self::AfterAuditMark,
    ];

    /// The letter the reliability documentation uses.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::BeforeTransaction => 'A',
            Self::BeforeCommit => 'B',
            Self::AfterCommitBeforeAudit => 'C',
            Self::MidAuditRecord => 'D',
            Self::AfterAuditWriteBeforeSync => 'E',
            Self::AfterAuditSyncBeforeMark => 'F',
            Self::AfterAuditMark => 'G',
            Self::ToolAfterIntent => 'b',
            Self::ToolAfterOpen => 'c',
            Self::ToolAfterBroker => 'e',
            Self::ToolAfterOutcome => 'f',
            Self::SecretBeforeMetadata => '1',
            Self::SecretAfterMetadata => '2',
            Self::SecretAfterIntent => '3',
            Self::SecretAfterBackend => '4',
            Self::SecretAfterRegister => '5',
            Self::SecretAfterHandoff => '6',
            Self::SecretAfterBroker => '8',
            Self::SecretBeforeOutcome => '0',
            Self::SecretAfterOutcome => '9',
            Self::EnvironmentAfterIntent => 'h',
            Self::EnvironmentAfterBroker => 'i',
            Self::EnvironmentAfterOutcome => 'j',
            Self::EnvironmentDestroyAfterIntent => 'k',
            Self::EnvironmentDestroyAfterBroker => 'l',
            Self::NetAfterResolve => 'm',
            Self::NetAfterIntent => 'n',
            Self::NetAfterBroker => 'o',
            Self::NetAfterOutcome => 'p',
            Self::WorkloadAfterIntent => 'q',
            Self::WorkloadAfterStart => 't',
            Self::WorkloadAfterBroker => 'r',
            Self::WorkloadAfterOutcome => 's',
            Self::ReleaseAfterIntent => 'u',
            Self::ReapAfterIntent => 'v',
            Self::ApprovalBeforeUse => 'w',
            Self::ApprovalBeforeRequest => 'x',
            Self::MigrationBeforeTransaction => 'y',
            Self::MigrationAfterSchema => 'z',
            Self::MigrationBeforeCommit => 'H',
            Self::MigrationAfterCommit => 'I',
            Self::ApprovalBeforeFault => 'J',
            Self::ApprovalBeforeRevoke => 'K',
            Self::RepetitionAfterIntent => 'L',
            Self::GrantBeforeCreate => 'M',
            Self::GrantBeforeUse => 'N',
            Self::GrantBeforeRevoke => 'O',
            Self::GrantBeforeFence => 'P',
            Self::BudgetBeforeAllocate => 'Q',
            Self::BudgetBeforeCharge => 'R',
            Self::BudgetBeforeReserve => 'S',
            Self::BudgetBeforeSettle => 'T',
        }
    }
}

impl CrashPoint {
    /// The points between the phases of one tool invocation (M4b, ADR-0043),
    /// in the order it crosses them. Distinct from [`CrashPoint::ALL`], which
    /// every transaction crosses: these are crossed only by `ToolInvoke`, and
    /// only between its transactions — where no SQLite transaction is open.
    pub const TOOL: [Self; 4] = [
        Self::ToolAfterIntent,
        Self::ToolAfterOpen,
        Self::ToolAfterBroker,
        Self::ToolAfterOutcome,
    ];

    /// The points of one secret use (M4e, ADR-0046 §19), in order. R7 is the
    /// broker's own (`secret_after_read`), and R9 — output holding a value
    /// before it is redacted — is a process invocation's
    /// [`CrashPoint::ToolAfterBroker`].
    pub const SECRET: [Self; 9] = [
        Self::SecretBeforeMetadata,
        Self::SecretAfterMetadata,
        Self::SecretAfterIntent,
        Self::SecretAfterBackend,
        Self::SecretAfterRegister,
        Self::SecretAfterHandoff,
        Self::SecretAfterBroker,
        Self::SecretBeforeOutcome,
        Self::SecretAfterOutcome,
    ];

    /// The points of an environment's lifecycle (M5a, ADR-0047 §12), in
    /// order: W2, W4 and W5 of a preparation, W6 and W7 of a destruction.
    /// W1 (before the intent) is [`CrashPoint::BeforeCommit`]; W3 (the
    /// broker mid-preparation) is the broker's own.
    pub const ENVIRONMENT: [Self; 5] = [
        Self::EnvironmentAfterIntent,
        Self::EnvironmentAfterBroker,
        Self::EnvironmentAfterOutcome,
        Self::EnvironmentDestroyAfterIntent,
        Self::EnvironmentDestroyAfterBroker,
    ];

    /// The points of one `net.http` hop (M5c, ADR-0050 §§11, 16), in order:
    /// N1 after its resolution, N2 after its intent, N3 after the exchange,
    /// N4 after its outcome. A hop that carries a credential also crosses
    /// [`CrashPoint::SECRET`]'s points from R3 on.
    pub const NET: [Self; 4] = [
        Self::NetAfterResolve,
        Self::NetAfterIntent,
        Self::NetAfterBroker,
        Self::NetAfterOutcome,
    ];

    /// The points of one workload (M5d, ADR-0052 §9), in order: W8 after
    /// its intent, W9 after the broker answered its start (the broker's
    /// own points are inside it), W10 after its ending was collected, W11
    /// after its outcome.
    pub const WORKLOAD: [Self; 4] = [
        Self::WorkloadAfterIntent,
        Self::WorkloadAfterStart,
        Self::WorkloadAfterBroker,
        Self::WorkloadAfterOutcome,
    ];

    /// The registry's points (M6.2): inside an approved launch's intent
    /// transaction, after the intent and before the use; inside a denied
    /// launch's, before its request; and (M6.3.1, ADR-0082) inside a third
    /// denial's, before its fault, and inside a revocation's, before its
    /// end. A stop at any leaves nothing of it.
    pub const APPROVAL: [Self; 4] = [
        Self::ApprovalBeforeUse,
        Self::ApprovalBeforeRequest,
        Self::ApprovalBeforeFault,
        Self::ApprovalBeforeRevoke,
    ];

    /// The standing-grant registry's points (M6.4, ADR-0084): inside a
    /// creation's transaction before the grant, inside a launch's intent
    /// transaction before the grant's use, inside a revocation's before the
    /// end, and inside the start's activation before the fence. A stop at
    /// any leaves nothing of it.
    pub const GRANT: [Self; 4] = [
        Self::GrantBeforeCreate,
        Self::GrantBeforeUse,
        Self::GrantBeforeRevoke,
        Self::GrantBeforeFence,
    ];

    /// The budget ledger's points (M6.5, ADR-0085): inside an admission
    /// before its root, inside an effect's intent transaction before its
    /// spend, and -- the test builds' hierarchy -- inside a reservation
    /// before the child and a settlement before its end. A stop at any leaves
    /// nothing of it.
    pub const BUDGET: [Self; 4] = [
        Self::BudgetBeforeAllocate,
        Self::BudgetBeforeCharge,
        Self::BudgetBeforeReserve,
        Self::BudgetBeforeSettle,
    ];

    /// The points of a start that migrates an older store (M6.2.1), in
    /// order. The migration is one transaction: a stop at the first three
    /// leaves the store as it was, at the last the store migrated.
    pub const MIGRATION: [Self; 4] = [
        Self::MigrationBeforeTransaction,
        Self::MigrationAfterSchema,
        Self::MigrationBeforeCommit,
        Self::MigrationAfterCommit,
    ];
}

impl fmt::Display for CrashPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({self:?})", self.letter())
    }
}

/// What a hook tells the operation to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAction {
    /// Proceed normally.
    Continue,
    /// Stop here and fail closed, as if the process had died.
    Stop,
}

/// A function consulted at every crash point.
pub type CrashHook = Arc<dyn Fn(CrashPoint) -> HookAction + Send + Sync>;
