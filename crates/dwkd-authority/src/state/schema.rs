//! The `kernel.db` schema, its version, and how a store proves it has the
//! schema it claims.
//!
//! # One version source
//!
//! `PRAGMA user_version`, set inside the transaction that creates or migrates
//! the schema, so the version and the tables it describes commit together or
//! not at all. `PRAGMA application_id` marks the file as a DireWolf kernel
//! store, so a SQLite file that is something else — `runtime.db`, a user's
//! database, a store from another program — is refused rather than migrated.
//! There is no second version table to disagree with.
//!
//! # Opening a store
//!
//! | found | outcome |
//! |---|---|
//! | empty database, no id, no version, no objects | create the current schema |
//! | DireWolf id, version below current | migrate, in one transaction |
//! | DireWolf id, current version | verify |
//! | DireWolf id, version above current | **refuse**: a newer build wrote it |
//! | DireWolf id, version 0, or no id with objects | **refuse**: malformed or foreign |
//!
//! # Verification is exact
//!
//! A store claiming the current version must contain **exactly** the objects
//! this build's DDL creates — every table, index and trigger, with the same SQL
//! text — and nothing else. The expected set is not a hand-maintained list: it
//! is read back from a scratch in-memory database built from the same DDL, so
//! it cannot drift from the schema it describes. A dropped append-only trigger,
//! a missing table or an extra object is a malformed store, and it is refused.
//! A missing table is **never** recreated: that would be starting over on top
//! of whatever removed it.
//!
//! # Append-only is enforced by the database
//!
//! Security history — the audit chain's local copy, policy revisions and their
//! sources, configuration revisions, admissions, grants, withheld requests,
//! idempotency records — is guarded by `BEFORE UPDATE` and `BEFORE DELETE`
//! triggers that abort. Current state — leases, a run's lifecycle state, a
//! run's taint — changes, and its triggers constrain *how*: an epoch never
//! decreases, a new lease tenure always takes a new epoch, a released run never
//! becomes active, taint never falls. Those are properties this module's Rust
//! maintains; the triggers are the second, independent statement of them.
//!
//! Every table is `STRICT`: a column accepts only its declared type, which is
//! the database half of M3c's "no coercion".

use rusqlite::Connection;

/// `PRAGMA application_id` of a DireWolf kernel store: ASCII `DWKD`.
pub(super) const APPLICATION_ID: i64 = 0x4457_4B44;

/// The schema version this build creates and understands.
pub(super) const CURRENT_VERSION: i64 = 19;

/// Schema version 1, the first. Static text: nothing in it is assembled from a
/// value, and every value the authority stores is bound as a parameter.
pub(super) const SCHEMA_V1: &str = r"
CREATE TABLE store_meta (
    singleton    INTEGER PRIMARY KEY CHECK (singleton = 1),
    store_id     TEXT    NOT NULL CHECK (length(store_id) = 64),
    created_ms   INTEGER NOT NULL CHECK (created_ms >= 0),
    incarnation  INTEGER NOT NULL CHECK (incarnation >= 0),
    id_counter   INTEGER NOT NULL CHECK (id_counter >= 0 AND id_counter <= 4398046511103)
) STRICT;
CREATE TRIGGER store_meta_no_delete BEFORE DELETE ON store_meta
BEGIN SELECT RAISE(ABORT, 'store_meta is permanent'); END;
CREATE TRIGGER store_meta_identity_fixed BEFORE UPDATE OF singleton, store_id, created_ms ON store_meta
BEGIN SELECT RAISE(ABORT, 'the store identity is fixed'); END;
CREATE TRIGGER store_meta_counters_monotonic BEFORE UPDATE OF incarnation, id_counter ON store_meta
WHEN NEW.incarnation < OLD.incarnation OR NEW.id_counter < OLD.id_counter
BEGIN SELECT RAISE(ABORT, 'store counters never decrease'); END;

CREATE TABLE audit_head (
    singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
    seq        INTEGER NOT NULL CHECK (seq >= 0),
    hash       TEXT    NOT NULL CHECK (length(hash) = 64)
) STRICT;
CREATE TRIGGER audit_head_no_delete BEFORE DELETE ON audit_head
BEGIN SELECT RAISE(ABORT, 'audit_head is permanent'); END;
CREATE TRIGGER audit_head_advances_by_one BEFORE UPDATE ON audit_head
WHEN NEW.singleton != OLD.singleton OR NEW.seq != OLD.seq + 1
BEGIN SELECT RAISE(ABORT, 'the audit head advances one record at a time'); END;

CREATE TABLE audit_state (
    singleton     INTEGER PRIMARY KEY CHECK (singleton = 1),
    flushed_seq   INTEGER NOT NULL CHECK (flushed_seq >= 0),
    flushed_hash  TEXT    NOT NULL CHECK (length(flushed_hash) = 64)
) STRICT;
CREATE TRIGGER audit_state_no_delete BEFORE DELETE ON audit_state
BEGIN SELECT RAISE(ABORT, 'audit_state is permanent'); END;
CREATE TRIGGER audit_state_forward_only BEFORE UPDATE ON audit_state
WHEN NEW.singleton != OLD.singleton
  OR NEW.flushed_seq < OLD.flushed_seq
  OR NEW.flushed_seq > (SELECT seq FROM audit_head WHERE singleton = 1)
BEGIN SELECT RAISE(ABORT, 'the flushed mark only moves forward, and never past the head'); END;

CREATE TABLE audit_chain (
    seq     INTEGER PRIMARY KEY CHECK (seq >= 1),
    prev    TEXT    NOT NULL CHECK (length(prev) = 64),
    hash    TEXT    NOT NULL UNIQUE CHECK (length(hash) = 64),
    record  BLOB    NOT NULL
) STRICT;
CREATE TRIGGER audit_chain_no_update BEFORE UPDATE ON audit_chain
BEGIN SELECT RAISE(ABORT, 'audit_chain is append-only'); END;
CREATE TRIGGER audit_chain_no_delete BEFORE DELETE ON audit_chain
BEGIN SELECT RAISE(ABORT, 'audit_chain is append-only'); END;
CREATE TRIGGER audit_chain_extends_the_head BEFORE INSERT ON audit_chain
WHEN NEW.seq != (SELECT seq FROM audit_head WHERE singleton = 1) + 1
  OR NEW.prev != (SELECT hash FROM audit_head WHERE singleton = 1)
BEGIN SELECT RAISE(ABORT, 'an audit record must extend the head'); END;

CREATE TABLE policy_revision (
    revision        TEXT    PRIMARY KEY CHECK (length(revision) = 64),
    schema_version  INTEGER NOT NULL CHECK (schema_version >= 1),
    profile         TEXT    NOT NULL,
    source_count    INTEGER NOT NULL CHECK (source_count >= 1),
    installed_ms    INTEGER NOT NULL
) STRICT;
CREATE TRIGGER policy_revision_no_update BEFORE UPDATE ON policy_revision
BEGIN SELECT RAISE(ABORT, 'a policy revision is immutable'); END;
CREATE TRIGGER policy_revision_no_delete BEFORE DELETE ON policy_revision
BEGIN SELECT RAISE(ABORT, 'a policy revision is never deleted'); END;

CREATE TABLE policy_source (
    revision  TEXT    NOT NULL REFERENCES policy_revision(revision) ON DELETE RESTRICT,
    ordinal   INTEGER NOT NULL CHECK (ordinal >= 0),
    name      TEXT    NOT NULL,
    text      BLOB    NOT NULL,
    PRIMARY KEY (revision, ordinal),
    UNIQUE (revision, name)
) STRICT;
CREATE TRIGGER policy_source_no_update BEFORE UPDATE ON policy_source
BEGIN SELECT RAISE(ABORT, 'a policy source snapshot is immutable'); END;
CREATE TRIGGER policy_source_no_delete BEFORE DELETE ON policy_source
BEGIN SELECT RAISE(ABORT, 'a policy source snapshot is never deleted'); END;

CREATE TABLE activation (
    id                    INTEGER PRIMARY KEY CHECK (id >= 1),
    policy_revision       TEXT    NOT NULL REFERENCES policy_revision(revision) ON DELETE RESTRICT,
    mode                  TEXT    NOT NULL CHECK (mode IN ('SAFE', 'BALANCED', 'POWER')),
    allow_host_execution  INTEGER NOT NULL CHECK (allow_host_execution IN (0, 1)),
    ceiling_digest        TEXT    NOT NULL CHECK (length(ceiling_digest) = 64),
    activated_ms          INTEGER NOT NULL
) STRICT;
CREATE TRIGGER activation_no_update BEFORE UPDATE ON activation
BEGIN SELECT RAISE(ABORT, 'an activation is immutable'); END;
CREATE TRIGGER activation_no_delete BEFORE DELETE ON activation
BEGIN SELECT RAISE(ABORT, 'an activation is never deleted'); END;

CREATE TABLE activation_ceiling (
    activation_id  INTEGER NOT NULL REFERENCES activation(id) ON DELETE RESTRICT,
    ordinal        INTEGER NOT NULL CHECK (ordinal >= 0),
    capability     TEXT    NOT NULL,
    PRIMARY KEY (activation_id, ordinal)
) STRICT;
CREATE TRIGGER activation_ceiling_no_update BEFORE UPDATE ON activation_ceiling
BEGIN SELECT RAISE(ABORT, 'a ceiling is immutable'); END;
CREATE TRIGGER activation_ceiling_no_delete BEFORE DELETE ON activation_ceiling
BEGIN SELECT RAISE(ABORT, 'a ceiling is never deleted'); END;

CREATE TABLE agent_profile (
    name             TEXT    NOT NULL,
    revision         INTEGER NOT NULL CHECK (revision >= 1),
    digest           TEXT    NOT NULL CHECK (length(digest) = 64),
    privacy_default  TEXT    NOT NULL CHECK (privacy_default IN ('LOCAL_ONLY', 'VENDOR_OK', 'ANY')),
    installed_ms     INTEGER NOT NULL,
    PRIMARY KEY (name, revision)
) STRICT;
CREATE TRIGGER agent_profile_no_update BEFORE UPDATE ON agent_profile
BEGIN SELECT RAISE(ABORT, 'an agent profile revision is immutable'); END;
CREATE TRIGGER agent_profile_no_delete BEFORE DELETE ON agent_profile
BEGIN SELECT RAISE(ABORT, 'an agent profile revision is never deleted'); END;

CREATE TABLE agent_profile_capability (
    name        TEXT    NOT NULL,
    revision    INTEGER NOT NULL,
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    capability  TEXT    NOT NULL,
    PRIMARY KEY (name, revision, ordinal),
    FOREIGN KEY (name, revision) REFERENCES agent_profile(name, revision) ON DELETE RESTRICT
) STRICT;
CREATE TRIGGER agent_profile_capability_no_update BEFORE UPDATE ON agent_profile_capability
BEGIN SELECT RAISE(ABORT, 'an agent profile revision is immutable'); END;
CREATE TRIGGER agent_profile_capability_no_delete BEFORE DELETE ON agent_profile_capability
BEGIN SELECT RAISE(ABORT, 'an agent profile revision is never deleted'); END;

CREATE TABLE agent_profile_skill (
    name      TEXT    NOT NULL,
    revision  INTEGER NOT NULL,
    ordinal   INTEGER NOT NULL CHECK (ordinal >= 0),
    skill     TEXT    NOT NULL,
    PRIMARY KEY (name, revision, ordinal),
    UNIQUE (name, revision, skill),
    FOREIGN KEY (name, revision) REFERENCES agent_profile(name, revision) ON DELETE RESTRICT
) STRICT;
CREATE TRIGGER agent_profile_skill_no_update BEFORE UPDATE ON agent_profile_skill
BEGIN SELECT RAISE(ABORT, 'an agent profile revision is immutable'); END;
CREATE TRIGGER agent_profile_skill_no_delete BEFORE DELETE ON agent_profile_skill
BEGIN SELECT RAISE(ABORT, 'an agent profile revision is never deleted'); END;

CREATE TABLE skill (
    name          TEXT    NOT NULL,
    revision      INTEGER NOT NULL CHECK (revision >= 1),
    digest        TEXT    NOT NULL CHECK (length(digest) = 64),
    trust         TEXT    NOT NULL CHECK (trust IN ('SYSTEM_TRUSTED', 'USER_TRUSTED',
                      'COMMUNITY_UNVERIFIED', 'GENERATED_UNTRUSTED', 'QUARANTINED')),
    installed_ms  INTEGER NOT NULL,
    PRIMARY KEY (name, revision)
) STRICT;
CREATE TRIGGER skill_no_update BEFORE UPDATE ON skill
BEGIN SELECT RAISE(ABORT, 'a skill revision is immutable'); END;
CREATE TRIGGER skill_no_delete BEFORE DELETE ON skill
BEGIN SELECT RAISE(ABORT, 'a skill revision is never deleted'); END;

CREATE TABLE skill_capability (
    name        TEXT    NOT NULL,
    revision    INTEGER NOT NULL,
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    capability  TEXT    NOT NULL,
    PRIMARY KEY (name, revision, ordinal),
    FOREIGN KEY (name, revision) REFERENCES skill(name, revision) ON DELETE RESTRICT
) STRICT;
CREATE TRIGGER skill_capability_no_update BEFORE UPDATE ON skill_capability
BEGIN SELECT RAISE(ABORT, 'a skill revision is immutable'); END;
CREATE TRIGGER skill_capability_no_delete BEFORE DELETE ON skill_capability
BEGIN SELECT RAISE(ABORT, 'a skill revision is never deleted'); END;

CREATE TABLE workspace (
    workspace_id  TEXT    PRIMARY KEY,
    sensitivity   INTEGER NOT NULL CHECK (sensitivity IN (0, 1, 2)),
    installed_ms  INTEGER NOT NULL
) STRICT;
CREATE TRIGGER workspace_identity_fixed BEFORE UPDATE OF workspace_id, installed_ms ON workspace
BEGIN SELECT RAISE(ABORT, 'a workspace identity is fixed'); END;
CREATE TRIGGER workspace_sensitivity_only_rises BEFORE UPDATE OF sensitivity ON workspace
WHEN NEW.sensitivity < OLD.sensitivity
BEGIN SELECT RAISE(ABORT, 'workspace sensitivity only ever becomes stricter'); END;
CREATE TRIGGER workspace_no_delete BEFORE DELETE ON workspace
BEGIN SELECT RAISE(ABORT, 'a workspace record is never deleted'); END;

CREATE TABLE session_workspace (
    session_id    TEXT    PRIMARY KEY,
    workspace_id  TEXT    NOT NULL REFERENCES workspace(workspace_id) ON DELETE RESTRICT,
    bound_ms      INTEGER NOT NULL
) STRICT;
CREATE TRIGGER session_workspace_no_update BEFORE UPDATE ON session_workspace
BEGIN SELECT RAISE(ABORT, 'a session is bound to one workspace for life'); END;
CREATE TRIGGER session_workspace_no_delete BEFORE DELETE ON session_workspace
BEGIN SELECT RAISE(ABORT, 'a session binding is never deleted'); END;

CREATE TABLE session_lease (
    session_id               TEXT    PRIMARY KEY,
    epoch                    INTEGER NOT NULL CHECK (epoch >= 1 AND epoch <= 9007199254740991),
    state                    TEXT    NOT NULL CHECK (state IN ('HELD', 'RELEASED', 'INVALIDATED')),
    holder_subject           TEXT,
    holder_incarnation       INTEGER,
    holder_connection        INTEGER,
    expires_ms               INTEGER,
    last_holder_incarnation  INTEGER,
    last_holder_connection   INTEGER,
    CHECK ((state = 'HELD') = (holder_subject IS NOT NULL AND holder_incarnation IS NOT NULL
                               AND holder_connection IS NOT NULL AND expires_ms IS NOT NULL)),
    CHECK (state = 'HELD' OR (holder_subject IS NULL AND holder_incarnation IS NULL
                              AND holder_connection IS NULL AND expires_ms IS NULL))
) STRICT;
CREATE TRIGGER session_lease_epoch_never_decreases BEFORE UPDATE OF epoch ON session_lease
WHEN NEW.epoch < OLD.epoch
BEGIN SELECT RAISE(ABORT, 'a session epoch never decreases'); END;
CREATE TRIGGER session_lease_new_tenure_new_epoch BEFORE UPDATE ON session_lease
WHEN NEW.state = 'HELD'
  AND NOT (OLD.state = 'HELD'
           AND OLD.holder_incarnation IS NEW.holder_incarnation
           AND OLD.holder_connection IS NEW.holder_connection
           AND OLD.epoch = NEW.epoch)
  AND NEW.epoch <= OLD.epoch
BEGIN SELECT RAISE(ABORT, 'a new lease tenure requires a new epoch'); END;
CREATE TRIGGER session_lease_never_deleted BEFORE DELETE ON session_lease
BEGIN SELECT RAISE(ABORT, 'a session epoch counter is never deleted'); END;

CREATE TABLE run (
    run_id                  TEXT    PRIMARY KEY,
    session_id              TEXT    NOT NULL REFERENCES session_lease(session_id) ON DELETE RESTRICT,
    subject                 TEXT    NOT NULL,
    epoch                   INTEGER NOT NULL CHECK (epoch >= 1),
    agent_profile           TEXT    NOT NULL,
    agent_profile_revision  INTEGER NOT NULL,
    activation_id           INTEGER NOT NULL REFERENCES activation(id) ON DELETE RESTRICT,
    state                   TEXT    NOT NULL CHECK (state IN ('ACTIVE', 'RELEASED', 'REAPED')),
    admitted_ms             INTEGER NOT NULL,
    ended_ms                INTEGER,
    CHECK ((state = 'ACTIVE') = (ended_ms IS NULL)),
    FOREIGN KEY (agent_profile, agent_profile_revision)
        REFERENCES agent_profile(name, revision) ON DELETE RESTRICT
) STRICT;
CREATE INDEX run_by_session ON run(session_id, state);
CREATE TRIGGER run_never_resurrects BEFORE UPDATE OF state ON run
WHEN OLD.state != 'ACTIVE'
BEGIN SELECT RAISE(ABORT, 'a released run never becomes active again'); END;
CREATE TRIGGER run_admission_fixed BEFORE UPDATE OF run_id, session_id, subject, epoch,
    agent_profile, agent_profile_revision, activation_id, admitted_ms ON run
BEGIN SELECT RAISE(ABORT, 'an admission is immutable'); END;
CREATE TRIGGER run_never_deleted BEFORE DELETE ON run
BEGIN SELECT RAISE(ABORT, 'a run record is never deleted'); END;

CREATE TABLE run_skill (
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    ordinal         INTEGER NOT NULL CHECK (ordinal >= 0),
    skill           TEXT    NOT NULL,
    origin          TEXT    NOT NULL CHECK (origin IN ('BASELINE', 'REQUESTED')),
    skill_revision  INTEGER,
    trust           TEXT,
    PRIMARY KEY (run_id, ordinal),
    UNIQUE (run_id, skill),
    CHECK ((skill_revision IS NULL) = (trust IS NULL))
) STRICT;
CREATE TRIGGER run_skill_no_update BEFORE UPDATE ON run_skill
BEGIN SELECT RAISE(ABORT, 'a run''s skill set is fixed at admission'); END;
CREATE TRIGGER run_skill_no_delete BEFORE DELETE ON run_skill
BEGIN SELECT RAISE(ABORT, 'a run''s skill set is never deleted'); END;

CREATE TABLE run_grant (
    cap_id      TEXT    PRIMARY KEY,
    run_id      TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    capability  TEXT    NOT NULL,
    UNIQUE (run_id, ordinal)
) STRICT;
CREATE TRIGGER run_grant_no_update BEFORE UPDATE ON run_grant
BEGIN SELECT RAISE(ABORT, 'a grant record is immutable'); END;
CREATE TRIGGER run_grant_no_delete BEFORE DELETE ON run_grant
BEGIN SELECT RAISE(ABORT, 'a grant record is never deleted'); END;

CREATE TABLE run_withheld (
    run_id      TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    capability  TEXT    NOT NULL,
    reason      TEXT    NOT NULL CHECK (reason IN ('NOT_IN_AGENT_PROFILE', 'NOT_IN_SKILL_SET',
                    'NOT_IN_PARENT_GRANT', 'ABOVE_PROFILE_CEILING',
                    'NEEDS_CANONICAL_PATH', 'NEEDS_EXECUTABLE_IDENTITY')),
    PRIMARY KEY (run_id, ordinal)
) STRICT;
CREATE TRIGGER run_withheld_no_update BEFORE UPDATE ON run_withheld
BEGIN SELECT RAISE(ABORT, 'a withheld record is immutable'); END;
CREATE TRIGGER run_withheld_no_delete BEFORE DELETE ON run_withheld
BEGIN SELECT RAISE(ABORT, 'a withheld record is never deleted'); END;

CREATE TABLE run_policy_input (
    run_id                 TEXT    PRIMARY KEY REFERENCES run(run_id) ON DELETE RESTRICT,
    origin                 TEXT    NOT NULL CHECK (origin IN ('interactive', 'scheduled',
                               'channel', 'subagent', 'api')),
    taint                  INTEGER NOT NULL CHECK (taint IN (0, 1, 2)),
    privacy                TEXT    NOT NULL CHECK (privacy IN ('LOCAL_ONLY', 'VENDOR_OK', 'ANY')),
    workspace_id           TEXT,
    workspace_sensitivity  INTEGER CHECK (workspace_sensitivity IN (0, 1, 2)),
    CHECK ((workspace_id IS NULL) = (workspace_sensitivity IS NULL))
) STRICT;
CREATE TRIGGER run_policy_input_taint_only_rises BEFORE UPDATE OF taint ON run_policy_input
WHEN NEW.taint < OLD.taint
BEGIN SELECT RAISE(ABORT, 'taint never decreases'); END;
CREATE TRIGGER run_policy_input_fixed BEFORE UPDATE OF run_id, origin, privacy,
    workspace_id, workspace_sensitivity ON run_policy_input
BEGIN SELECT RAISE(ABORT, 'origin, privacy and workspace are fixed at admission'); END;
CREATE TRIGGER run_policy_input_no_delete BEFORE DELETE ON run_policy_input
BEGIN SELECT RAISE(ABORT, 'a run''s policy inputs are never deleted'); END;

CREATE TABLE admission_idempotency (
    subject          TEXT    NOT NULL,
    session_id       TEXT    NOT NULL,
    idempotency_key  TEXT    NOT NULL,
    request_digest   TEXT    NOT NULL CHECK (length(request_digest) = 64),
    run_id           TEXT    NOT NULL UNIQUE REFERENCES run(run_id) ON DELETE RESTRICT,
    grant_digest     TEXT    NOT NULL CHECK (length(grant_digest) = 64),
    recorded_ms      INTEGER NOT NULL,
    PRIMARY KEY (subject, session_id, idempotency_key)
) STRICT;
CREATE TRIGGER admission_idempotency_no_update BEFORE UPDATE ON admission_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is immutable'); END;
CREATE TRIGGER admission_idempotency_no_delete BEFORE DELETE ON admission_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is never deleted'); END;
";

/// Schema version 2 (M4a, ADR-0042 §8): a workspace's filesystem root.
///
/// One row per workspace that has one, written once by the operator and never
/// changed: the host path the root was opened through, and the identity the
/// directory had when it was measured — device and inode as decimal text, so
/// the whole `u64` range survives SQLite's signed integers, and the birth time
/// where the filesystem reports one. Binding a different root is a new
/// workspace, never an edit, so a live run's workspace can never be re-pointed
/// by a configuration change.
pub(super) const SCHEMA_V2: &str = r"
CREATE TABLE workspace_root (
    workspace_id  TEXT    PRIMARY KEY REFERENCES workspace(workspace_id) ON DELETE RESTRICT,
    host_path     TEXT    NOT NULL CHECK (length(CAST(host_path AS BLOB)) BETWEEN 1 AND 4096
                                          AND substr(host_path, 1, 1) = '/'),
    root_device   TEXT    NOT NULL CHECK (length(root_device) BETWEEN 1 AND 20
                                          AND root_device NOT GLOB '*[^0-9]*'),
    root_inode    TEXT    NOT NULL CHECK (length(root_inode) BETWEEN 1 AND 20
                                          AND root_inode NOT GLOB '*[^0-9]*'),
    birth_sec     INTEGER,
    birth_nsec    INTEGER CHECK (birth_nsec IS NULL OR (birth_nsec >= 0 AND birth_nsec < 1000000000)),
    installed_ms  INTEGER NOT NULL,
    CHECK ((birth_sec IS NULL) = (birth_nsec IS NULL))
) STRICT;
CREATE TRIGGER workspace_root_no_update BEFORE UPDATE ON workspace_root
BEGIN SELECT RAISE(ABORT, 'a workspace root binding is immutable; bind another root as a new workspace'); END;
CREATE TRIGGER workspace_root_no_delete BEFORE DELETE ON workspace_root
BEGIN SELECT RAISE(ABORT, 'a workspace root binding is never deleted'); END;
";

/// Schema version 3 (M4b, ADR-0043 §7): one row per tool invocation the
/// authority authorised.
///
/// The row is written in the transaction that records the intent — after the
/// path resolved and both gates allowed the action, **before the object is
/// opened for reading** and before the broker is told anything — and ended
/// exactly once: `FAILED` (`OBJECT_CHANGED`, `OBJECT_UNREADABLE`) when the
/// object can then not be opened and proved, `COMPLETED` or `FAILED` in the
/// transaction that records the broker's outcome, or `INTERRUPTED` by the next
/// incarnation's start when the process died in between. What was authorised
/// (the run, the canonical path, the byte bound, the object's device and
/// inode) is fixed at insert; how it ended is written once. So a crash between
/// intent and outcome is never silent: the next start finds the open row and
/// records that its result was never delivered.
pub(super) const SCHEMA_V3: &str = r"
CREATE TABLE tool_invocation (
    invocation_id   TEXT    PRIMARY KEY CHECK (length(invocation_id) = 30
                                               AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    tool            TEXT    NOT NULL CHECK (tool = 'fs.read'),
    canonical_path  TEXT    NOT NULL CHECK (length(CAST(canonical_path AS BLOB)) BETWEEN 10 AND 4096
                                            AND substr(canonical_path, 1, 10) = '/workspace'),
    byte_count      INTEGER NOT NULL CHECK (byte_count BETWEEN 1 AND 262144),
    object_device   TEXT    NOT NULL CHECK (length(object_device) BETWEEN 1 AND 20
                                            AND object_device NOT GLOB '*[^0-9]*'),
    object_inode    TEXT    NOT NULL CHECK (length(object_inode) BETWEEN 1 AND 20
                                            AND object_inode NOT GLOB '*[^0-9]*'),
    incarnation     INTEGER NOT NULL CHECK (incarnation >= 1),
    state           TEXT    NOT NULL CHECK (state IN ('INTENT', 'COMPLETED', 'FAILED', 'INTERRUPTED')),
    failure         TEXT    CHECK (failure IS NULL OR failure IN ('OBJECT_CHANGED',
                                   'OBJECT_UNREADABLE', 'BROKER_UNAVAILABLE',
                                   'BROKER_PROTOCOL_ERROR', 'BROKER_EXECUTION_ERROR')),
    bytes_returned  INTEGER CHECK (bytes_returned IS NULL OR bytes_returned BETWEEN 0 AND byte_count),
    intent_ms       INTEGER NOT NULL,
    ended_ms        INTEGER,
    CHECK ((state = 'INTENT') = (ended_ms IS NULL)),
    CHECK ((state = 'FAILED') = (failure IS NOT NULL)),
    CHECK ((state = 'COMPLETED') = (bytes_returned IS NOT NULL))
) STRICT;
CREATE INDEX tool_invocation_by_state ON tool_invocation(state);
CREATE TRIGGER tool_invocation_intent_fixed BEFORE UPDATE OF invocation_id, run_id, tool,
    canonical_path, byte_count, object_device, object_inode, incarnation, intent_ms
    ON tool_invocation
BEGIN SELECT RAISE(ABORT, 'an invocation''s intent is immutable'); END;
CREATE TRIGGER tool_invocation_ends_once BEFORE UPDATE OF state, failure, bytes_returned,
    ended_ms ON tool_invocation
WHEN OLD.state != 'INTENT'
BEGIN SELECT RAISE(ABORT, 'an invocation ends once'); END;
CREATE TRIGGER tool_invocation_no_delete BEFORE DELETE ON tool_invocation
BEGIN SELECT RAISE(ABORT, 'an invocation record is never deleted'); END;
";

/// Schema version 4 (M4c, ADR-0044 §7): every filesystem tool, its retry
/// class, and an outcome that may be **unknown**.
///
/// `tool_invocation` is rebuilt — SQLite cannot change a `CHECK` in place —
/// inside the migration's one transaction: the version-3 table is renamed
/// aside, the version-4 table created, every row copied (a version-3 row is an
/// `fs.read`: `RETRY_SAFE`, an existing object, completed as `READ` with the
/// bytes it returned), and the old table dropped with its triggers and index.
/// A failure anywhere rolls the whole step back (`migrate`).
///
/// What changes:
///
/// * **Eight tools, each with its fixed retry class**: `fs.move` and
///   `fs.delete` are `NON_RETRYABLE`, every other `RETRY_SAFE`. A `CHECK`
///   ties the class to the tool, so no row can claim a move is safe to repeat.
/// * **A target may be vacant** (a creating `fs.write`): then its identity
///   columns hold its parent directory's. A move's destination has its own
///   columns — the destination's canonical path and its parent's identity.
/// * **Two ambiguous endings, kept apart.** `INTERRUPTED` — the process ended
///   between intent and outcome — is only for a tool without effect (the read
///   family), where nothing can be in doubt. `UNKNOWN` — the broker may have
///   changed something and nothing proves what — is only for a tool with an
///   effect. Start-up ends an open intent `INTERRUPTED` or `UNKNOWN` by that
///   rule and **never performs it** (ADR-0044 §10).
/// * **A completion**, fixed per tool (`CREATED` or `REPLACED` for a write,
///   `APPLIED` or `ALREADY_APPLIED` for a patch, …), and the content bytes it
///   moved, which never exceed the bound decided on.
///
/// `tool_idempotency` binds a version-2 invocation's idempotency key, scoped
/// to its caller and session like `admission_idempotency`, to the one
/// invocation minted for it — in the transaction that records the intent. A
/// key names one invocation, ever: it is never deleted and never re-bound.
///
/// `tool_staging` records, **with the intent**, the one staging directory a
/// write, a patch or a delete may make (ADR-0044 §10): where it will be — the
/// checked parent directory's canonical path and identity — and the name and
/// object it concerns, so that a directory a crash leaves behind is never
/// untracked. It starts `EXPECTED` and settles once: `CLEARED` when the
/// broker's answer proves nothing is left (or nothing was sent), `REMOVED`
/// when a reclamation found it disposable and removed it, `RETAINED` — with
/// what it holds, and the held object's identity — when it may hold a
/// workspace object or is the evidence of an effect, and `FOREIGN` when the
/// name is not the broker's. A row is never deleted.
pub(super) const SCHEMA_V4: &str = r"
ALTER TABLE tool_invocation RENAME TO tool_invocation_v3;
CREATE TABLE tool_invocation (
    invocation_id       TEXT    PRIMARY KEY CHECK (length(invocation_id) = 30
                                                   AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id              TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    tool                TEXT    NOT NULL CHECK (tool IN ('fs.read', 'fs.list', 'fs.search',
                                    'fs.stat', 'fs.write', 'fs.patch', 'fs.move', 'fs.delete')),
    retry_class         TEXT    NOT NULL CHECK (retry_class IN ('RETRY_SAFE', 'NON_RETRYABLE')),
    canonical_path      TEXT    NOT NULL CHECK (length(CAST(canonical_path AS BLOB)) BETWEEN 10 AND 4096
                                                AND substr(canonical_path, 1, 10) = '/workspace'),
    object_state        TEXT    NOT NULL CHECK (object_state IN ('EXISTING', 'VACANT')),
    object_device       TEXT    NOT NULL CHECK (length(object_device) BETWEEN 1 AND 20
                                                AND object_device NOT GLOB '*[^0-9]*'),
    object_inode        TEXT    NOT NULL CHECK (length(object_inode) BETWEEN 1 AND 20
                                                AND object_inode NOT GLOB '*[^0-9]*'),
    destination_path    TEXT    CHECK (destination_path IS NULL
                                       OR (length(CAST(destination_path AS BLOB)) BETWEEN 11 AND 4096
                                           AND substr(destination_path, 1, 11) = '/workspace/')),
    destination_device  TEXT    CHECK (destination_device IS NULL
                                       OR (length(destination_device) BETWEEN 1 AND 20
                                           AND destination_device NOT GLOB '*[^0-9]*')),
    destination_inode   TEXT    CHECK (destination_inode IS NULL
                                       OR (length(destination_inode) BETWEEN 1 AND 20
                                           AND destination_inode NOT GLOB '*[^0-9]*')),
    byte_count          INTEGER NOT NULL CHECK (byte_count BETWEEN 0 AND 16777216),
    incarnation         INTEGER NOT NULL CHECK (incarnation >= 1),
    state               TEXT    NOT NULL CHECK (state IN ('INTENT', 'COMPLETED', 'FAILED',
                                                          'INTERRUPTED', 'UNKNOWN')),
    failure             TEXT    CHECK (failure IS NULL OR failure IN ('OBJECT_CHANGED',
                                       'OBJECT_UNREADABLE', 'TARGET_OCCUPIED', 'CONFLICT',
                                       'DIRECTORY_NOT_EMPTY', 'WRITE_DENIED',
                                       'ATTRIBUTES_NOT_PRESERVED', 'SHARED_DIRECTORY',
                                       'BROKER_UNAVAILABLE',
                                       'BROKER_PROTOCOL_ERROR', 'BROKER_EXECUTION_ERROR')),
    completion          TEXT,
    content_bytes       INTEGER CHECK (content_bytes IS NULL OR content_bytes BETWEEN 0 AND byte_count),
    intent_ms           INTEGER NOT NULL,
    ended_ms            INTEGER,
    CHECK ((retry_class = 'NON_RETRYABLE') = (tool IN ('fs.move', 'fs.delete'))),
    CHECK (object_state = 'EXISTING' OR tool = 'fs.write'),
    CHECK (tool != 'fs.read' OR byte_count BETWEEN 1 AND 262144),
    CHECK ((tool = 'fs.move') = (destination_path IS NOT NULL)),
    CHECK ((destination_path IS NULL) = (destination_device IS NULL)),
    CHECK ((destination_path IS NULL) = (destination_inode IS NULL)),
    CHECK ((state = 'INTENT') = (ended_ms IS NULL)),
    CHECK ((state = 'FAILED') = (failure IS NOT NULL)),
    CHECK ((state = 'COMPLETED') = (completion IS NOT NULL)),
    CHECK ((completion IS NULL) = (content_bytes IS NULL)),
    CHECK (state != 'INTERRUPTED' OR tool IN ('fs.read', 'fs.list', 'fs.search', 'fs.stat')),
    CHECK (state != 'UNKNOWN' OR tool IN ('fs.write', 'fs.patch', 'fs.move', 'fs.delete')),
    CHECK (completion IS NULL
           OR (tool = 'fs.read' AND completion = 'READ')
           OR (tool = 'fs.list' AND completion = 'LISTED')
           OR (tool = 'fs.search' AND completion = 'SEARCHED')
           OR (tool = 'fs.stat' AND completion = 'STATED')
           OR (tool = 'fs.write' AND completion IN ('CREATED', 'REPLACED'))
           OR (tool = 'fs.patch' AND completion IN ('APPLIED', 'ALREADY_APPLIED'))
           OR (tool = 'fs.move' AND completion = 'MOVED')
           OR (tool = 'fs.delete' AND completion = 'DELETED'))
) STRICT;
INSERT INTO tool_invocation (invocation_id, run_id, tool, retry_class, canonical_path,
    object_state, object_device, object_inode, destination_path, destination_device,
    destination_inode, byte_count, incarnation, state, failure, completion, content_bytes,
    intent_ms, ended_ms)
SELECT invocation_id, run_id, tool, 'RETRY_SAFE', canonical_path, 'EXISTING', object_device,
    object_inode, NULL, NULL, NULL, byte_count, incarnation, state, failure,
    CASE WHEN state = 'COMPLETED' THEN 'READ' END, bytes_returned, intent_ms, ended_ms
FROM tool_invocation_v3;
DROP TABLE tool_invocation_v3;
CREATE INDEX tool_invocation_by_state ON tool_invocation(state);
CREATE TRIGGER tool_invocation_intent_fixed BEFORE UPDATE OF invocation_id, run_id, tool,
    retry_class, canonical_path, object_state, object_device, object_inode, destination_path,
    destination_device, destination_inode, byte_count, incarnation, intent_ms
    ON tool_invocation
BEGIN SELECT RAISE(ABORT, 'an invocation''s intent is immutable'); END;
CREATE TRIGGER tool_invocation_ends_once BEFORE UPDATE OF state, failure, completion,
    content_bytes, ended_ms ON tool_invocation
WHEN OLD.state != 'INTENT'
BEGIN SELECT RAISE(ABORT, 'an invocation ends once'); END;
CREATE TRIGGER tool_invocation_no_delete BEFORE DELETE ON tool_invocation
BEGIN SELECT RAISE(ABORT, 'an invocation record is never deleted'); END;

CREATE TABLE tool_idempotency (
    subject          TEXT    NOT NULL,
    session_id       TEXT    NOT NULL,
    idempotency_key  TEXT    NOT NULL,
    request_digest   TEXT    NOT NULL CHECK (length(request_digest) = 64
                                             AND request_digest NOT GLOB '*[^0-9a-f]*'),
    invocation_id    TEXT    NOT NULL UNIQUE REFERENCES tool_invocation(invocation_id)
                                             ON DELETE RESTRICT,
    recorded_ms      INTEGER NOT NULL,
    PRIMARY KEY (subject, session_id, idempotency_key)
) STRICT;
CREATE TRIGGER tool_idempotency_no_update BEFORE UPDATE ON tool_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is immutable'); END;
CREATE TRIGGER tool_idempotency_no_delete BEFORE DELETE ON tool_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is never deleted'); END;

CREATE TABLE tool_staging (
    invocation_id   TEXT    PRIMARY KEY REFERENCES tool_invocation(invocation_id)
                                        ON DELETE RESTRICT,
    operation       TEXT    NOT NULL CHECK (operation IN ('REPLACE', 'CREATE', 'DELETE')),
    parent_path     TEXT    NOT NULL CHECK (length(CAST(parent_path AS BLOB)) BETWEEN 10 AND 4096
                                            AND substr(parent_path, 1, 10) = '/workspace'),
    parent_device   TEXT    NOT NULL CHECK (length(parent_device) BETWEEN 1 AND 20
                                            AND parent_device NOT GLOB '*[^0-9]*'),
    parent_inode    TEXT    NOT NULL CHECK (length(parent_inode) BETWEEN 1 AND 20
                                            AND parent_inode NOT GLOB '*[^0-9]*'),
    leaf            TEXT    NOT NULL CHECK (length(CAST(leaf AS BLOB)) BETWEEN 1 AND 255),
    target_device   TEXT    CHECK (target_device IS NULL
                                   OR (length(target_device) BETWEEN 1 AND 20
                                       AND target_device NOT GLOB '*[^0-9]*')),
    target_inode    TEXT    CHECK (target_inode IS NULL
                                   OR (length(target_inode) BETWEEN 1 AND 20
                                       AND target_inode NOT GLOB '*[^0-9]*')),
    state           TEXT    NOT NULL CHECK (state IN ('EXPECTED', 'CLEARED', 'REMOVED',
                                                      'RETAINED', 'FOREIGN')),
    holds           TEXT    CHECK (holds IS NULL
                                   OR holds IN ('DISPLACED', 'TAKEN', 'EVIDENCE', 'UNEXPECTED')),
    held_device     TEXT    CHECK (held_device IS NULL
                                   OR (length(held_device) BETWEEN 1 AND 20
                                       AND held_device NOT GLOB '*[^0-9]*')),
    held_inode      TEXT    CHECK (held_inode IS NULL
                                   OR (length(held_inode) BETWEEN 1 AND 20
                                       AND held_inode NOT GLOB '*[^0-9]*')),
    recorded_ms     INTEGER NOT NULL,
    settled_ms      INTEGER,
    CHECK ((operation = 'CREATE') = (target_device IS NULL)),
    CHECK ((target_device IS NULL) = (target_inode IS NULL)),
    CHECK ((state = 'EXPECTED') = (settled_ms IS NULL)),
    CHECK ((state = 'RETAINED') = (holds IS NOT NULL)),
    CHECK ((held_device IS NULL) = (held_inode IS NULL)),
    CHECK (held_device IS NULL OR state = 'RETAINED')
) STRICT;
CREATE INDEX tool_staging_by_state ON tool_staging(state);
CREATE TRIGGER tool_staging_only_for_names BEFORE INSERT ON tool_staging
WHEN (SELECT tool FROM tool_invocation WHERE invocation_id = NEW.invocation_id)
     NOT IN ('fs.write', 'fs.patch', 'fs.delete')
BEGIN SELECT RAISE(ABORT, 'only a write, a patch or a delete stages'); END;
CREATE TRIGGER tool_staging_fixed BEFORE UPDATE OF invocation_id, operation, parent_path,
    parent_device, parent_inode, leaf, target_device, target_inode, recorded_ms ON tool_staging
BEGIN SELECT RAISE(ABORT, 'a staging record''s location is immutable'); END;
CREATE TRIGGER tool_staging_settles_once BEFORE UPDATE OF state, holds, held_device,
    held_inode, settled_ms ON tool_staging
WHEN OLD.state != 'EXPECTED'
BEGIN SELECT RAISE(ABORT, 'a staging record settles once'); END;
CREATE TRIGGER tool_staging_no_delete BEFORE DELETE ON tool_staging
BEGIN SELECT RAISE(ABORT, 'a staging record is never deleted'); END;
";

/// Schema version 5 (M4d, ADR-0045 §16): the process tools' own ledger, the
/// processes the authority launched, and one idempotency namespace across
/// both ledgers.
///
/// **The filesystem ledger is not touched.** `tool_invocation`,
/// `tool_idempotency` and `tool_staging` keep their version-4 definitions
/// byte for byte: rebuilding a table other tables reference would make the
/// migrated schema's text depend on how SQLite rewrites references, and the
/// store's schema is verified exactly. The process tools get their own tables
/// instead.
///
/// * `process_invocation` — one row per `process.exec`, `process.status` or
///   `process.kill` whose plan was allowed, written with the **intent**,
///   before any descriptor that could launch or signal exists. Its rules are
///   the filesystem ledger's: the intent is fixed, it ends once, and the two
///   ambiguous endings are kept apart — `INTERRUPTED` only for
///   `process.status`, which has no effect; `UNKNOWN` only for `process.exec`
///   and `process.kill`, which do. `process.exec` and `process.kill` are
///   `NON_RETRYABLE`, `process.status` `RETRY_SAFE`, and a `CHECK` ties the
///   class to the tool.
/// * `tool_process` — one row per launch, written in the launch intent's
///   transaction (`LAUNCHING`): the stored executable identity (canonical
///   path, digest, device, inode), the working directory, the argument count
///   and digest — never the arguments themselves — the argv classification,
///   the environment profile and the output bound. The identity is immutable;
///   the broker generation is written once, when a launch is confirmed; the
///   state moves only forward (`LAUNCHING` to `RUNNING`, `EXITED`,
///   `SIGNALED`, `FAILED` or `UNKNOWN`; `RUNNING` to `EXITED`, `SIGNALED` or
///   `UNOBSERVABLE`); nothing is deleted. A status or a kill may name only a
///   process of its own run, and a launch only a process id nobody holds.
/// * `process_idempotency` — a version-3 process invocation's key, as
///   `tool_idempotency` binds a filesystem invocation's. A key is one
///   namespace across both: a trigger on each table refuses a key the other
///   already holds, so a key names one invocation, ever, whichever ledger it
///   is in.
pub(super) const SCHEMA_V5: &str = r"
CREATE TABLE process_invocation (
    invocation_id   TEXT    PRIMARY KEY CHECK (length(invocation_id) = 30
                                               AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    tool            TEXT    NOT NULL CHECK (tool IN ('process.exec', 'process.status',
                                                     'process.kill')),
    retry_class     TEXT    NOT NULL CHECK (retry_class IN ('RETRY_SAFE', 'NON_RETRYABLE')),
    process_id      TEXT    NOT NULL CHECK (length(process_id) = 30
                                            AND substr(process_id, 1, 4) = 'prc_'),
    incarnation     INTEGER NOT NULL CHECK (incarnation >= 1),
    state           TEXT    NOT NULL CHECK (state IN ('INTENT', 'COMPLETED', 'FAILED',
                                                      'INTERRUPTED', 'UNKNOWN')),
    failure         TEXT    CHECK (failure IS NULL OR failure IN ('EXECUTABLE_CHANGED',
                                   'EXEC_FAILED', 'PROCESS_TABLE_FULL',
                                   'BROKER_ENVIRONMENT_UNSAFE', 'PROCESS_UNOBSERVABLE',
                                   'OBJECT_CHANGED', 'OBJECT_UNREADABLE', 'BROKER_UNAVAILABLE',
                                   'BROKER_PROTOCOL_ERROR', 'BROKER_EXECUTION_ERROR')),
    completion      TEXT,
    output_bytes    INTEGER CHECK (output_bytes IS NULL OR output_bytes BETWEEN 0 AND 262144),
    intent_ms       INTEGER NOT NULL,
    ended_ms        INTEGER,
    CHECK ((retry_class = 'NON_RETRYABLE') = (tool IN ('process.exec', 'process.kill'))),
    CHECK ((state = 'INTENT') = (ended_ms IS NULL)),
    CHECK ((state = 'FAILED') = (failure IS NOT NULL)),
    CHECK ((state = 'COMPLETED') = (completion IS NOT NULL)),
    CHECK ((completion IS NULL) = (output_bytes IS NULL)),
    CHECK (output_bytes IS NULL OR output_bytes = 0 OR tool = 'process.status'),
    CHECK (state != 'INTERRUPTED' OR tool = 'process.status'),
    CHECK (state != 'UNKNOWN' OR tool IN ('process.exec', 'process.kill')),
    CHECK (completion IS NULL
           OR (tool = 'process.exec' AND completion = 'LAUNCHED')
           OR (tool = 'process.status' AND completion = 'OBSERVED')
           OR (tool = 'process.kill' AND completion IN ('SIGNALED', 'ALREADY_EXITED')))
) STRICT;
CREATE INDEX process_invocation_by_state ON process_invocation(state);
CREATE TRIGGER process_invocation_intent_fixed BEFORE UPDATE OF invocation_id, run_id, tool,
    retry_class, process_id, incarnation, intent_ms ON process_invocation
BEGIN SELECT RAISE(ABORT, 'an invocation''s intent is immutable'); END;
CREATE TRIGGER process_invocation_ends_once BEFORE UPDATE OF state, failure, completion,
    output_bytes, ended_ms ON process_invocation
WHEN OLD.state != 'INTENT'
BEGIN SELECT RAISE(ABORT, 'an invocation ends once'); END;
CREATE TRIGGER process_invocation_no_delete BEFORE DELETE ON process_invocation
BEGIN SELECT RAISE(ABORT, 'an invocation record is never deleted'); END;
CREATE TRIGGER process_invocation_launches_a_new_process BEFORE INSERT ON process_invocation
WHEN NEW.tool = 'process.exec'
     AND EXISTS (SELECT 1 FROM process_invocation WHERE process_id = NEW.process_id)
BEGIN SELECT RAISE(ABORT, 'a launch names a process nobody holds'); END;
CREATE TRIGGER process_invocation_names_its_runs_process BEFORE INSERT ON process_invocation
WHEN NEW.tool != 'process.exec'
     AND NOT EXISTS (SELECT 1 FROM tool_process
                     WHERE process_id = NEW.process_id AND run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a status or a kill names a process of its own run'); END;

CREATE TABLE tool_process (
    process_id           TEXT    PRIMARY KEY CHECK (length(process_id) = 30
                                                    AND substr(process_id, 1, 4) = 'prc_'),
    launch_invocation_id TEXT    NOT NULL UNIQUE REFERENCES process_invocation(invocation_id)
                                                 ON DELETE RESTRICT,
    run_id               TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    executable_path      TEXT    NOT NULL CHECK (length(CAST(executable_path AS BLOB))
                                                 BETWEEN 2 AND 4096
                                                 AND substr(executable_path, 1, 1) = '/'),
    executable_sha256    TEXT    NOT NULL CHECK (length(executable_sha256) = 64
                                                 AND executable_sha256 NOT GLOB '*[^0-9a-f]*'),
    executable_device    TEXT    NOT NULL CHECK (length(executable_device) BETWEEN 1 AND 20
                                                 AND executable_device NOT GLOB '*[^0-9]*'),
    executable_inode     TEXT    NOT NULL CHECK (length(executable_inode) BETWEEN 1 AND 20
                                                 AND executable_inode NOT GLOB '*[^0-9]*'),
    cwd_path             TEXT    NOT NULL CHECK (length(CAST(cwd_path AS BLOB)) BETWEEN 10 AND 4096
                                                 AND substr(cwd_path, 1, 10) = '/workspace'),
    arg_count            INTEGER NOT NULL CHECK (arg_count BETWEEN 0 AND 128),
    argv_sha256          TEXT    NOT NULL CHECK (length(argv_sha256) = 64
                                                 AND argv_sha256 NOT GLOB '*[^0-9a-f]*'),
    argv_safety          TEXT    NOT NULL CHECK (argv_safety IN ('SAFE', 'REINTERPRETING')),
    environment          TEXT    NOT NULL CHECK (environment = 'BASE'),
    stream_limit         INTEGER NOT NULL CHECK (stream_limit BETWEEN 1 AND 131072),
    broker_generation    TEXT    CHECK (broker_generation IS NULL
                                        OR (length(broker_generation) = 32
                                            AND broker_generation NOT GLOB '*[^0-9a-f]*')),
    state                TEXT    NOT NULL CHECK (state IN ('LAUNCHING', 'FAILED', 'UNKNOWN',
                                                           'RUNNING', 'EXITED', 'SIGNALED',
                                                           'UNOBSERVABLE')),
    exit_code            INTEGER CHECK (exit_code IS NULL OR exit_code BETWEEN 0 AND 255),
    signal               INTEGER CHECK (signal IS NULL OR signal BETWEEN 1 AND 64),
    timed_out            INTEGER NOT NULL CHECK (timed_out IN (0, 1)),
    created_ms           INTEGER NOT NULL,
    updated_ms           INTEGER NOT NULL,
    CHECK ((state IN ('LAUNCHING', 'FAILED', 'UNKNOWN')) = (broker_generation IS NULL)),
    CHECK ((state = 'EXITED') = (exit_code IS NOT NULL)),
    CHECK ((state = 'SIGNALED') = (signal IS NOT NULL)),
    CHECK (timed_out = 0 OR state = 'SIGNALED')
) STRICT;
CREATE INDEX tool_process_by_run ON tool_process(run_id);
CREATE TRIGGER tool_process_is_a_launch BEFORE INSERT ON tool_process
WHEN NEW.state != 'LAUNCHING'
     OR NOT EXISTS (SELECT 1 FROM process_invocation
                    WHERE invocation_id = NEW.launch_invocation_id AND tool = 'process.exec'
                      AND run_id = NEW.run_id AND process_id = NEW.process_id
                      AND state = 'INTENT')
BEGIN SELECT RAISE(ABORT, 'a process is recorded by its own launch intent'); END;
CREATE TRIGGER tool_process_identity_fixed BEFORE UPDATE OF process_id, launch_invocation_id,
    run_id, executable_path, executable_sha256, executable_device, executable_inode, cwd_path,
    arg_count, argv_sha256, argv_safety, environment, stream_limit, created_ms ON tool_process
BEGIN SELECT RAISE(ABORT, 'a process''s identity is immutable'); END;
CREATE TRIGGER tool_process_generation_once BEFORE UPDATE OF broker_generation ON tool_process
WHEN OLD.broker_generation IS NOT NULL AND NEW.broker_generation IS NOT OLD.broker_generation
BEGIN SELECT RAISE(ABORT, 'a process''s broker generation is written once'); END;
CREATE TRIGGER tool_process_moves_forward BEFORE UPDATE OF state ON tool_process
WHEN NOT ((OLD.state = 'LAUNCHING' AND NEW.state IN ('RUNNING', 'EXITED', 'SIGNALED',
                                                      'FAILED', 'UNKNOWN'))
          OR (OLD.state = 'RUNNING' AND NEW.state IN ('RUNNING', 'EXITED', 'SIGNALED',
                                                      'UNOBSERVABLE'))
          OR (OLD.state = NEW.state AND OLD.state IN ('EXITED', 'SIGNALED', 'UNOBSERVABLE')))
BEGIN SELECT RAISE(ABORT, 'a process''s state moves only forward'); END;
CREATE TRIGGER tool_process_ending_fixed BEFORE UPDATE OF exit_code, signal, timed_out
    ON tool_process
WHEN OLD.state IN ('EXITED', 'SIGNALED')
     AND (NEW.exit_code IS NOT OLD.exit_code OR NEW.signal IS NOT OLD.signal
          OR NEW.timed_out IS NOT OLD.timed_out)
BEGIN SELECT RAISE(ABORT, 'a process ends once'); END;
CREATE TRIGGER tool_process_no_delete BEFORE DELETE ON tool_process
BEGIN SELECT RAISE(ABORT, 'a process record is never deleted'); END;

CREATE TABLE process_idempotency (
    subject          TEXT    NOT NULL,
    session_id       TEXT    NOT NULL,
    idempotency_key  TEXT    NOT NULL,
    request_digest   TEXT    NOT NULL CHECK (length(request_digest) = 64
                                             AND request_digest NOT GLOB '*[^0-9a-f]*'),
    invocation_id    TEXT    NOT NULL UNIQUE REFERENCES process_invocation(invocation_id)
                                             ON DELETE RESTRICT,
    recorded_ms      INTEGER NOT NULL,
    PRIMARY KEY (subject, session_id, idempotency_key)
) STRICT;
CREATE TRIGGER process_idempotency_no_update BEFORE UPDATE ON process_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is immutable'); END;
CREATE TRIGGER process_idempotency_no_delete BEFORE DELETE ON process_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is never deleted'); END;
CREATE TRIGGER process_idempotency_one_namespace BEFORE INSERT ON process_idempotency
WHEN EXISTS (SELECT 1 FROM tool_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
CREATE TRIGGER tool_idempotency_one_namespace BEFORE INSERT ON tool_idempotency
WHEN EXISTS (SELECT 1 FROM process_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
";

/// Schema version 6 (M4e, ADR-0046 §20): the secret index — **handles and
/// metadata, never a value** — and the ledger of secret injections.
///
/// * `secret_revision` is the append-only history of what each handle
///   means: a new row whenever its metadata changes, is revoked or is
///   removed. The current meaning of a handle is its highest revision. No
///   column can hold a value, a prefix of one, or anything derived from one:
///   `metadata` is the operator's description of the secret (backend, entry
///   name or file path, origins, header name and prefix, modes, consumer
///   identities, environment name, rotation, sensitivity), which is not
///   secret and is designed not to be.
/// * `secret_run_binding` records which revision of each handle a run was
///   admitted with, so a handle replaced by different metadata fails closed
///   for the run (`REPLACED`) instead of silently naming a different secret.
/// * `secret_injection` is one row per logical injection: `INTENT`, durable
///   before any value is read, then exactly one of `INJECTED`, `FAILED`,
///   `UNKNOWN`. A key names one injection, ever.
/// * `secret_use` counts completed injections per handle; it never falls.
/// * `run_withheld` is rebuilt with one more cause, `NEEDS_CONFIGURED_SECRET`:
///   a `secret.use` declaration naming no configured, unrevoked handle.
pub(super) const SCHEMA_V6: &str = r"
CREATE TABLE secret_revision (
    handle           TEXT    NOT NULL CHECK (length(handle) BETWEEN 1 AND 64
                                             AND handle NOT GLOB '*[^a-z0-9._-]*'),
    revision         INTEGER NOT NULL CHECK (revision >= 1),
    state            TEXT    NOT NULL CHECK (state IN ('CONFIGURED', 'REVOKED', 'REMOVED')),
    backend          TEXT    CHECK (backend IS NULL OR backend IN ('keychain', 'age')),
    metadata         TEXT    NOT NULL CHECK (length(CAST(metadata AS BLOB)) <= 16384),
    metadata_sha256  TEXT    NOT NULL CHECK (length(metadata_sha256) = 64
                                             AND metadata_sha256 NOT GLOB '*[^0-9a-f]*'),
    recorded_ms      INTEGER NOT NULL,
    CHECK ((state = 'REMOVED') = (backend IS NULL)),
    PRIMARY KEY (handle, revision)
) STRICT;
CREATE TRIGGER secret_revision_no_update BEFORE UPDATE ON secret_revision
BEGIN SELECT RAISE(ABORT, 'a secret revision is immutable'); END;
CREATE TRIGGER secret_revision_no_delete BEFORE DELETE ON secret_revision
BEGIN SELECT RAISE(ABORT, 'a secret revision is never deleted'); END;
CREATE TRIGGER secret_revision_in_order BEFORE INSERT ON secret_revision
WHEN NEW.revision != 1 + COALESCE((SELECT max(revision) FROM secret_revision
                                   WHERE handle = NEW.handle), 0)
BEGIN SELECT RAISE(ABORT, 'secret revisions are consecutive'); END;

CREATE TABLE secret_run_binding (
    run_id    TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    handle    TEXT    NOT NULL,
    revision  INTEGER NOT NULL,
    PRIMARY KEY (run_id, handle),
    FOREIGN KEY (handle, revision) REFERENCES secret_revision(handle, revision)
        ON DELETE RESTRICT
) STRICT;
CREATE TRIGGER secret_run_binding_no_update BEFORE UPDATE ON secret_run_binding
BEGIN SELECT RAISE(ABORT, 'a secret binding is immutable'); END;
CREATE TRIGGER secret_run_binding_no_delete BEFORE DELETE ON secret_run_binding
BEGIN SELECT RAISE(ABORT, 'a secret binding is never deleted'); END;

CREATE TABLE secret_injection (
    invocation_id    TEXT    PRIMARY KEY CHECK (length(invocation_id) = 30
                                               AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id           TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    subject          TEXT    NOT NULL,
    session_id       TEXT    NOT NULL,
    idempotency_key  TEXT    NOT NULL,
    handle           TEXT    NOT NULL,
    revision         INTEGER NOT NULL,
    mode             TEXT    NOT NULL CHECK (mode IN ('egress', 'fd_at_spawn', 'env_at_spawn')),
    consumer         TEXT    NOT NULL CHECK (length(CAST(consumer AS BLOB)) BETWEEN 1 AND 4200),
    incarnation      INTEGER NOT NULL CHECK (incarnation >= 1),
    state            TEXT    NOT NULL CHECK (state IN ('INTENT', 'INJECTED', 'FAILED', 'UNKNOWN')),
    failure          TEXT    CHECK (failure IS NULL OR length(failure) BETWEEN 1 AND 64),
    intent_ms        INTEGER NOT NULL,
    ended_ms         INTEGER,
    CHECK ((state = 'INTENT') = (ended_ms IS NULL)),
    CHECK ((state = 'FAILED') = (failure IS NOT NULL)),
    UNIQUE (subject, session_id, idempotency_key),
    FOREIGN KEY (handle, revision) REFERENCES secret_revision(handle, revision)
        ON DELETE RESTRICT
) STRICT;
CREATE TRIGGER secret_injection_no_delete BEFORE DELETE ON secret_injection
BEGIN SELECT RAISE(ABORT, 'a secret injection record is never deleted'); END;
CREATE TRIGGER secret_injection_ends_once BEFORE UPDATE ON secret_injection
WHEN OLD.state != 'INTENT' OR NEW.state = 'INTENT'
     OR NEW.invocation_id != OLD.invocation_id OR NEW.handle != OLD.handle
     OR NEW.revision != OLD.revision OR NEW.mode != OLD.mode OR NEW.consumer != OLD.consumer
BEGIN SELECT RAISE(ABORT, 'a secret injection ends once, from INTENT'); END;

CREATE TABLE secret_use (
    handle        TEXT    PRIMARY KEY,
    uses          INTEGER NOT NULL CHECK (uses >= 0),
    last_used_ms  INTEGER NOT NULL
) STRICT;
CREATE TRIGGER secret_use_never_falls BEFORE UPDATE ON secret_use
WHEN NEW.uses < OLD.uses OR NEW.handle != OLD.handle
BEGIN SELECT RAISE(ABORT, 'a use count never falls'); END;
CREATE TRIGGER secret_use_no_delete BEFORE DELETE ON secret_use
BEGIN SELECT RAISE(ABORT, 'a use count is never deleted'); END;

CREATE TABLE run_withheld_v6 (
    run_id      TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    ordinal     INTEGER NOT NULL CHECK (ordinal >= 0),
    capability  TEXT    NOT NULL,
    reason      TEXT    NOT NULL CHECK (reason IN ('NOT_IN_AGENT_PROFILE', 'NOT_IN_SKILL_SET',
                    'NOT_IN_PARENT_GRANT', 'ABOVE_PROFILE_CEILING',
                    'NEEDS_CANONICAL_PATH', 'NEEDS_EXECUTABLE_IDENTITY',
                    'NEEDS_CONFIGURED_SECRET')),
    PRIMARY KEY (run_id, ordinal)
) STRICT;
INSERT INTO run_withheld_v6 (run_id, ordinal, capability, reason)
    SELECT run_id, ordinal, capability, reason FROM run_withheld;
DROP TRIGGER run_withheld_no_update;
DROP TRIGGER run_withheld_no_delete;
DROP TABLE run_withheld;
ALTER TABLE run_withheld_v6 RENAME TO run_withheld;
CREATE TRIGGER run_withheld_no_update BEFORE UPDATE ON run_withheld
BEGIN SELECT RAISE(ABORT, 'a withheld record is immutable'); END;
CREATE TRIGGER run_withheld_no_delete BEFORE DELETE ON run_withheld
BEGIN SELECT RAISE(ABORT, 'a withheld record is never deleted'); END;
";

/// Schema version 7 (M5a, ADR-0047 §11): one row per execution environment.
///
/// The row is written **before** the broker is told anything — the intent,
/// `PREPARING`, with the environment's whole specification — and moves only
/// forward:
///
/// | from | to |
/// |---|---|
/// | `PREPARING` | `READY` (measured clean), `REFUSED` (provably none left), `UNKNOWN` (may exist), `DESTROYING` (kept by the broker but not usable) |
/// | `READY` | `DESTROYING`, `LOST` (reconciliation found it gone) |
/// | `UNKNOWN` | `DESTROYING`, `DESTROYED`, `LOST` |
/// | `DESTROYING` | `DESTROYING`, `DESTROYED`, `LOST` |
///
/// `REFUSED`, `DESTROYED` and `LOST` are final. The identity and the intent
/// never change, a container once known never changes, and a run has at most
/// one environment that is not final — the partial unique index is the
/// database's own statement of "one environment per run".
pub(super) const SCHEMA_V7: &str = r"
CREATE TABLE environment (
    environment_id  TEXT    PRIMARY KEY CHECK (length(environment_id) = 30
                                               AND substr(environment_id, 1, 4) = 'env_'),
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    profile         TEXT    NOT NULL CHECK (profile IN ('OCI_STRICT')),
    network         TEXT    NOT NULL CHECK (network IN ('NO_NETWORK', 'PROXY_ONLY')),
    image           TEXT    NOT NULL CHECK (length(image) = 71 AND substr(image, 1, 7) = 'sha256:'
                                            AND substr(image, 8) NOT GLOB '*[^0-9a-f]*'),
    probe_sha256    TEXT    NOT NULL CHECK (length(probe_sha256) = 64
                                            AND probe_sha256 NOT GLOB '*[^0-9a-f]*'),
    declared        TEXT    NOT NULL CHECK (declared IN ('NONE', 'PROCESS_ISOLATION',
                                            'CONTAINER_ISOLATION', 'VM_ISOLATION')),
    measured        TEXT    CHECK (measured IS NULL OR measured IN ('NONE', 'PROCESS_ISOLATION',
                                            'CONTAINER_ISOLATION', 'VM_ISOLATION')),
    effective       TEXT    CHECK (effective IS NULL OR effective IN ('NONE', 'PROCESS_ISOLATION',
                                            'CONTAINER_ISOLATION', 'VM_ISOLATION')),
    container       TEXT    CHECK (container IS NULL OR (length(container) = 64
                                                         AND container NOT GLOB '*[^0-9a-f]*')),
    state           TEXT    NOT NULL CHECK (state IN ('PREPARING', 'READY', 'REFUSED',
                                            'DESTROYING', 'DESTROYED', 'LOST', 'UNKNOWN')),
    failure         TEXT    CHECK (failure IS NULL OR (length(failure) BETWEEN 1 AND 64
                                                       AND failure NOT GLOB '*[^A-Z0-9_]*')),
    incarnation     INTEGER NOT NULL CHECK (incarnation >= 1),
    intent_ms       INTEGER NOT NULL,
    ended_ms        INTEGER,
    CHECK ((state IN ('REFUSED', 'DESTROYED', 'LOST')) = (ended_ms IS NOT NULL)),
    CHECK (state != 'READY' OR (container IS NOT NULL AND effective IS NOT NULL)),
    CHECK (state != 'REFUSED' OR failure IS NOT NULL)
) STRICT;
CREATE UNIQUE INDEX environment_one_live_per_run ON environment(run_id)
    WHERE state IN ('PREPARING', 'READY', 'DESTROYING', 'UNKNOWN');
CREATE INDEX environment_by_state ON environment(state);
CREATE TRIGGER environment_no_delete BEFORE DELETE ON environment
BEGIN SELECT RAISE(ABORT, 'an environment record is never deleted'); END;
CREATE TRIGGER environment_intent_fixed BEFORE UPDATE OF environment_id, run_id, profile, network,
    image, probe_sha256, declared, incarnation, intent_ms ON environment
BEGIN SELECT RAISE(ABORT, 'an environment''s identity and intent are fixed'); END;
CREATE TRIGGER environment_container_fixed BEFORE UPDATE OF container ON environment
WHEN OLD.container IS NOT NULL AND NEW.container IS NOT OLD.container
BEGIN SELECT RAISE(ABORT, 'an environment''s container, once known, is fixed'); END;
CREATE TRIGGER environment_moves_forward BEFORE UPDATE OF state ON environment
WHEN NOT ((OLD.state = 'PREPARING' AND NEW.state IN ('READY', 'REFUSED', 'UNKNOWN', 'DESTROYING'))
       OR (OLD.state = 'READY' AND NEW.state IN ('DESTROYING', 'LOST'))
       OR (OLD.state = 'UNKNOWN' AND NEW.state IN ('DESTROYING', 'DESTROYED', 'LOST'))
       OR (OLD.state = 'DESTROYING' AND NEW.state IN ('DESTROYING', 'DESTROYED', 'LOST')))
BEGIN SELECT RAISE(ABORT, 'an environment moves only forward through its lifecycle'); END;
";

/// Schema version 8 (M5c, ADR-0050 §11): `net.http`'s ledger.
///
/// * `net_request` is one row per invocation: the intent — method, origin,
///   the SHA-256 of the canonical URL (never the URL: its path and query may
///   hold anything), whether a credential handle was named — durable before
///   anything is resolved for an effect, then exactly one ending. Its key is
///   bound in `net_idempotency`, in the same namespace as every other tool's.
/// * `net_hop` is one row per hop, written **before** the broker is asked to
///   perform it: the hop's origin, method, URL digest, the addresses the guard
///   pinned, the credential's injection if one is attached, and the budget it
///   is charged — then exactly one ending. Hops are consecutive. A hop that
///   reached a TLS handshake (`tls_established`) is what makes its origin
///   *seen* by the run: destination novelty is a fact the ledger proves.
/// * Budgets are sums over a run's hops (`charge_out`, `charge_in`, one
///   request each, distinct origins): charged at the intent, in the same
///   transaction, never refunded — a crash, a failure or an `UNKNOWN` ending
///   keeps what it was charged.
///
/// No column can hold a URL path or query, a header value, a body, an
/// address the runtime chose, or a credential value.
pub(super) const SCHEMA_V8: &str = r"
CREATE TABLE net_request (
    invocation_id     TEXT    PRIMARY KEY CHECK (length(invocation_id) = 30
                                                 AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id            TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    method            TEXT    NOT NULL CHECK (method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH',
                                                         'DELETE', 'OPTIONS')),
    host              TEXT    NOT NULL CHECK (length(host) BETWEEN 1 AND 253
                                              AND host NOT GLOB '*[^a-z0-9.-]*'),
    port              INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    url_sha256        TEXT    NOT NULL CHECK (length(url_sha256) = 64
                                              AND url_sha256 NOT GLOB '*[^0-9a-f]*'),
    credential_handle TEXT    CHECK (credential_handle IS NULL
                                     OR (length(credential_handle) BETWEEN 1 AND 64
                                         AND credential_handle NOT GLOB '*[^a-z0-9._-]*')),
    follow_redirects  INTEGER NOT NULL CHECK (follow_redirects IN (0, 1)),
    incarnation       INTEGER NOT NULL CHECK (incarnation >= 1),
    state             TEXT    NOT NULL CHECK (state IN ('INTENT', 'COMPLETED', 'FAILED',
                                                        'UNKNOWN')),
    failure           TEXT    CHECK (failure IS NULL OR (length(failure) BETWEEN 1 AND 64
                                                         AND failure NOT GLOB '*[^A-Z0-9_]*')),
    final_status      INTEGER CHECK (final_status IS NULL OR final_status BETWEEN 100 AND 599),
    hops              INTEGER CHECK (hops IS NULL OR hops BETWEEN 1 AND 6),
    redirect_ended    TEXT    CHECK (redirect_ended IS NULL
                                     OR (length(redirect_ended) BETWEEN 1 AND 64
                                         AND redirect_ended NOT GLOB '*[^A-Z0-9_]*')),
    intent_ms         INTEGER NOT NULL,
    ended_ms          INTEGER,
    CHECK ((state = 'INTENT') = (ended_ms IS NULL)),
    CHECK (state != 'FAILED' OR failure IS NOT NULL),
    CHECK (state IN ('FAILED', 'UNKNOWN') OR failure IS NULL),
    CHECK ((state = 'COMPLETED') = (final_status IS NOT NULL)),
    CHECK (state != 'COMPLETED' OR hops IS NOT NULL),
    CHECK (redirect_ended IS NULL OR state = 'COMPLETED')
) STRICT;
CREATE INDEX net_request_by_state ON net_request(state);
CREATE TRIGGER net_request_intent_fixed BEFORE UPDATE OF invocation_id, run_id, method, host,
    port, url_sha256, credential_handle, follow_redirects, incarnation, intent_ms ON net_request
BEGIN SELECT RAISE(ABORT, 'a request''s intent is immutable'); END;
CREATE TRIGGER net_request_ends_once BEFORE UPDATE OF state, failure, final_status, hops,
    redirect_ended, ended_ms ON net_request
WHEN OLD.state != 'INTENT' OR NEW.state = 'INTENT'
BEGIN SELECT RAISE(ABORT, 'a request ends once, from INTENT'); END;
CREATE TRIGGER net_request_no_delete BEFORE DELETE ON net_request
BEGIN SELECT RAISE(ABORT, 'a request record is never deleted'); END;

CREATE TABLE net_hop (
    invocation_id    TEXT    NOT NULL REFERENCES net_request(invocation_id) ON DELETE RESTRICT,
    hop              INTEGER NOT NULL CHECK (hop BETWEEN 1 AND 6),
    run_id           TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    method           TEXT    NOT NULL CHECK (method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH',
                                                        'DELETE', 'OPTIONS')),
    host             TEXT    NOT NULL CHECK (length(host) BETWEEN 1 AND 253
                                             AND host NOT GLOB '*[^a-z0-9.-]*'),
    port             INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    url_sha256       TEXT    NOT NULL CHECK (length(url_sha256) = 64
                                             AND url_sha256 NOT GLOB '*[^0-9a-f]*'),
    addresses        TEXT    NOT NULL CHECK (length(addresses) BETWEEN 8 AND 528
                                             AND addresses NOT GLOB '*[^0-9a-f,]*'),
    injection_id     TEXT    UNIQUE REFERENCES secret_injection(invocation_id)
                                    ON DELETE RESTRICT,
    charge_out       INTEGER NOT NULL CHECK (charge_out >= 0),
    charge_in        INTEGER NOT NULL CHECK (charge_in >= 0),
    incarnation      INTEGER NOT NULL CHECK (incarnation >= 1),
    state            TEXT    NOT NULL CHECK (state IN ('INTENT', 'COMPLETED', 'FAILED',
                                                       'UNKNOWN')),
    disposition      TEXT    CHECK (disposition IS NULL
                                    OR (length(disposition) BETWEEN 1 AND 64
                                        AND disposition NOT GLOB '*[^A-Z0-9_]*')),
    status           INTEGER CHECK (status IS NULL OR status BETWEEN 100 AND 599),
    tls_established  INTEGER NOT NULL CHECK (tls_established IN (0, 1)),
    bytes_sent       INTEGER CHECK (bytes_sent IS NULL OR bytes_sent >= 0),
    bytes_received   INTEGER CHECK (bytes_received IS NULL OR bytes_received >= 0),
    intent_ms        INTEGER NOT NULL,
    ended_ms         INTEGER,
    PRIMARY KEY (invocation_id, hop),
    CHECK ((state = 'INTENT') = (ended_ms IS NULL)),
    CHECK ((state = 'INTENT') = (disposition IS NULL)),
    CHECK (state != 'COMPLETED' OR (status IS NOT NULL AND tls_established = 1)),
    CHECK (state != 'INTENT' OR tls_established = 0)
) STRICT;
CREATE INDEX net_hop_by_run_origin ON net_hop(run_id, host, port);
CREATE INDEX net_hop_by_state ON net_hop(state);
CREATE TRIGGER net_hop_in_order BEFORE INSERT ON net_hop
WHEN NEW.hop != 1 + COALESCE((SELECT max(hop) FROM net_hop
                              WHERE invocation_id = NEW.invocation_id), 0)
     OR NOT EXISTS (SELECT 1 FROM net_request WHERE invocation_id = NEW.invocation_id
                    AND run_id = NEW.run_id AND state = 'INTENT')
     OR EXISTS (SELECT 1 FROM net_hop WHERE invocation_id = NEW.invocation_id
                AND state = 'INTENT')
BEGIN SELECT RAISE(ABORT, 'a hop follows the last, of an open request, one at a time'); END;
CREATE TRIGGER net_hop_intent_fixed BEFORE UPDATE OF invocation_id, hop, run_id, method, host,
    port, url_sha256, addresses, injection_id, charge_out, charge_in, incarnation, intent_ms
    ON net_hop
BEGIN SELECT RAISE(ABORT, 'a hop''s intent is immutable'); END;
CREATE TRIGGER net_hop_ends_once BEFORE UPDATE OF state, disposition, status, tls_established,
    bytes_sent, bytes_received, ended_ms ON net_hop
WHEN OLD.state != 'INTENT' OR NEW.state = 'INTENT'
BEGIN SELECT RAISE(ABORT, 'a hop ends once, from INTENT'); END;
CREATE TRIGGER net_hop_no_delete BEFORE DELETE ON net_hop
BEGIN SELECT RAISE(ABORT, 'a hop record is never deleted'); END;

CREATE TABLE net_idempotency (
    subject          TEXT    NOT NULL,
    session_id       TEXT    NOT NULL,
    idempotency_key  TEXT    NOT NULL,
    request_digest   TEXT    NOT NULL CHECK (length(request_digest) = 64
                                             AND request_digest NOT GLOB '*[^0-9a-f]*'),
    invocation_id    TEXT    NOT NULL UNIQUE REFERENCES net_request(invocation_id)
                                             ON DELETE RESTRICT,
    recorded_ms      INTEGER NOT NULL,
    PRIMARY KEY (subject, session_id, idempotency_key)
) STRICT;
CREATE TRIGGER net_idempotency_no_update BEFORE UPDATE ON net_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is immutable'); END;
CREATE TRIGGER net_idempotency_no_delete BEFORE DELETE ON net_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is never deleted'); END;
CREATE TRIGGER net_idempotency_one_namespace BEFORE INSERT ON net_idempotency
WHEN EXISTS (SELECT 1 FROM tool_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
     OR EXISTS (SELECT 1 FROM process_idempotency WHERE subject = NEW.subject
                AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
CREATE TRIGGER tool_idempotency_not_a_request BEFORE INSERT ON tool_idempotency
WHEN EXISTS (SELECT 1 FROM net_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
CREATE TRIGGER process_idempotency_not_a_request BEFORE INSERT ON process_idempotency
WHEN EXISTS (SELECT 1 FROM net_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
";

/// Schema version 9 (M5d.1, ADR-0052 §4): the workload ledger.
///
/// One row per workload invocation, written **before** the broker is told
/// anything — the intent, `LAUNCHING`: the run and its environment, the
/// executable's path in the image and its pinned SHA-256, the arguments'
/// digest (never the arguments), the bounds charged — then exactly one
/// ending: `COMPLETED` (it exited, was killed or outran its wall clock, and
/// what `reap` found after it), `FAILED` (refused, provably nothing ran) or
/// `UNKNOWN`. A run's workload budget is read from its rows and never
/// refunded. A workload is admitted only in its own run's `READY`
/// environment, and an environment runs one workload at a time — the
/// database's own statements of both. Its key is bound once per run; the
/// shared idempotency namespace joins it with the public route (M5d.2).
///
/// No column can hold an argument, an environment variable, a byte of
/// output or a secret value.
pub(super) const SCHEMA_V9: &str = r"
CREATE TABLE workload (
    invocation_id     TEXT    PRIMARY KEY CHECK (length(invocation_id) = 30
                                                 AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id            TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    environment_id    TEXT    NOT NULL REFERENCES environment(environment_id) ON DELETE RESTRICT,
    idempotency_key   TEXT    NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    request_digest    TEXT    NOT NULL CHECK (length(request_digest) = 64
                                              AND request_digest NOT GLOB '*[^0-9a-f]*'),
    executable_path   TEXT    NOT NULL CHECK (length(executable_path) BETWEEN 2 AND 255
                                              AND substr(executable_path, 1, 1) = '/'),
    executable_sha256 TEXT    NOT NULL CHECK (length(executable_sha256) = 64
                                              AND executable_sha256 NOT GLOB '*[^0-9a-f]*'),
    arg_count         INTEGER NOT NULL CHECK (arg_count BETWEEN 0 AND 128),
    argv_sha256       TEXT    NOT NULL CHECK (length(argv_sha256) = 64
                                              AND argv_sha256 NOT GLOB '*[^0-9a-f]*'),
    stream_limit      INTEGER NOT NULL CHECK (stream_limit BETWEEN 1 AND 131072),
    wall_clock_s      INTEGER NOT NULL CHECK (wall_clock_s BETWEEN 1 AND 600),
    incarnation       INTEGER NOT NULL CHECK (incarnation >= 1),
    state             TEXT    NOT NULL CHECK (state IN ('LAUNCHING', 'COMPLETED', 'FAILED',
                                                        'UNKNOWN')),
    failure           TEXT    CHECK (failure IS NULL OR (length(failure) BETWEEN 1 AND 64
                                                         AND failure NOT GLOB '*[^A-Z0-9_]*')),
    ending            TEXT    CHECK (ending IS NULL OR ending IN ('EXITED', 'KILLED', 'TIMED_OUT',
                                     'ENVIRONMENT_GONE', 'RUNTIME_UNAVAILABLE', 'UNOBSERVABLE')),
    exit_code         INTEGER CHECK (exit_code IS NULL OR exit_code BETWEEN 0 AND 255),
    signal            INTEGER CHECK (signal IS NULL OR signal BETWEEN 1 AND 64),
    stdout_bytes      INTEGER CHECK (stdout_bytes IS NULL OR stdout_bytes >= 0),
    stderr_bytes      INTEGER CHECK (stderr_bytes IS NULL OR stderr_bytes >= 0),
    output_truncated  INTEGER CHECK (output_truncated IS NULL OR output_truncated IN (0, 1)),
    residue           TEXT    CHECK (residue IS NULL OR residue IN ('PASS', 'FAIL',
                                                                    'UNOBSERVABLE')),
    elapsed_ms        INTEGER CHECK (elapsed_ms IS NULL OR elapsed_ms >= 0),
    intent_ms         INTEGER NOT NULL,
    ended_ms          INTEGER,
    UNIQUE (run_id, idempotency_key),
    CHECK ((state = 'LAUNCHING') = (ended_ms IS NULL)),
    CHECK (state != 'LAUNCHING' OR (failure IS NULL AND ending IS NULL AND residue IS NULL)),
    CHECK (state != 'FAILED' OR (failure IS NOT NULL AND ending IS NULL AND residue IS NULL)),
    CHECK (state != 'COMPLETED' OR (failure IS NULL AND residue IS NOT NULL
                                    AND ending IN ('EXITED', 'KILLED', 'TIMED_OUT'))),
    CHECK (state != 'UNKNOWN' OR failure IS NOT NULL),
    CHECK ((exit_code IS NOT NULL) = (ending IS 'EXITED')),
    CHECK ((signal IS NOT NULL) = (ending IS 'KILLED'))
) STRICT;
CREATE UNIQUE INDEX workload_one_at_a_time ON workload(environment_id)
    WHERE state = 'LAUNCHING';
CREATE INDEX workload_by_run ON workload(run_id);
CREATE INDEX workload_by_state ON workload(state);
CREATE TRIGGER workload_in_a_ready_environment BEFORE INSERT ON workload
WHEN NOT EXISTS (SELECT 1 FROM environment WHERE environment_id = NEW.environment_id
                 AND run_id = NEW.run_id AND state = 'READY')
BEGIN SELECT RAISE(ABORT, 'a workload runs only in its own run''s READY environment'); END;
CREATE TRIGGER workload_intent_fixed BEFORE UPDATE OF invocation_id, run_id, environment_id,
    idempotency_key, request_digest, executable_path, executable_sha256, arg_count, argv_sha256,
    stream_limit, wall_clock_s, incarnation, intent_ms ON workload
BEGIN SELECT RAISE(ABORT, 'a workload''s intent is immutable'); END;
CREATE TRIGGER workload_ends_once BEFORE UPDATE OF state, failure, ending, exit_code, signal,
    stdout_bytes, stderr_bytes, output_truncated, residue, elapsed_ms, ended_ms ON workload
WHEN OLD.state != 'LAUNCHING' OR NEW.state = 'LAUNCHING'
BEGIN SELECT RAISE(ABORT, 'a workload ends once, from LAUNCHING'); END;
CREATE TRIGGER workload_no_delete BEFORE DELETE ON workload
BEGIN SELECT RAISE(ABORT, 'a workload record is never deleted'); END;
";

/// Schema version 10 (M5d.2, ADR-0052 §§2, 4): the public route's two
/// statements.
///
/// * `workload_idempotency` binds a public `process.exec`'s key to the
///   workload it began, **in the one namespace every tool shares**: a key
///   bound by a file operation, a host process, a request or a workload is
///   bound for all of them, in the database's own words (the triggers below
///   and their counterparts on the three earlier ledgers).
/// * `run_image` is what a run's grants were resolved against when it was
///   admitted with an execution environment configured (OD-9): the image, by
///   content digest, and the digest of the operator's manifest. A concrete
///   `process.exec:<path>` grant of such a run names the manifest's
///   executable in that image, and a workload of the run is admitted only in
///   an environment of that image.
///
/// No column can hold an argument, a byte of output or a secret value.
pub(super) const SCHEMA_V10: &str = r"
CREATE TABLE workload_idempotency (
    subject          TEXT    NOT NULL,
    session_id       TEXT    NOT NULL,
    idempotency_key  TEXT    NOT NULL,
    request_digest   TEXT    NOT NULL CHECK (length(request_digest) = 64
                                             AND request_digest NOT GLOB '*[^0-9a-f]*'),
    invocation_id    TEXT    NOT NULL UNIQUE REFERENCES workload(invocation_id)
                                             ON DELETE RESTRICT,
    recorded_ms      INTEGER NOT NULL,
    PRIMARY KEY (subject, session_id, idempotency_key)
) STRICT;
CREATE TRIGGER workload_idempotency_no_update BEFORE UPDATE ON workload_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is immutable'); END;
CREATE TRIGGER workload_idempotency_no_delete BEFORE DELETE ON workload_idempotency
BEGIN SELECT RAISE(ABORT, 'an idempotency record is never deleted'); END;
CREATE TRIGGER workload_idempotency_one_namespace BEFORE INSERT ON workload_idempotency
WHEN EXISTS (SELECT 1 FROM tool_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
     OR EXISTS (SELECT 1 FROM process_idempotency WHERE subject = NEW.subject
                AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
     OR EXISTS (SELECT 1 FROM net_idempotency WHERE subject = NEW.subject
                AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
CREATE TRIGGER tool_idempotency_not_a_workload BEFORE INSERT ON tool_idempotency
WHEN EXISTS (SELECT 1 FROM workload_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
CREATE TRIGGER process_idempotency_not_a_workload BEFORE INSERT ON process_idempotency
WHEN EXISTS (SELECT 1 FROM workload_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;
CREATE TRIGGER net_idempotency_not_a_workload BEFORE INSERT ON net_idempotency
WHEN EXISTS (SELECT 1 FROM workload_idempotency WHERE subject = NEW.subject
             AND session_id = NEW.session_id AND idempotency_key = NEW.idempotency_key)
BEGIN SELECT RAISE(ABORT, 'an idempotency key names one invocation'); END;

CREATE TABLE run_image (
    run_id           TEXT    PRIMARY KEY REFERENCES run(run_id) ON DELETE RESTRICT,
    image            TEXT    NOT NULL CHECK (length(image) = 71 AND substr(image, 1, 7) = 'sha256:'
                                             AND substr(image, 8) NOT GLOB '*[^0-9a-f]*'),
    manifest_sha256  TEXT    NOT NULL CHECK (length(manifest_sha256) = 64
                                             AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    recorded_ms      INTEGER NOT NULL
) STRICT;
CREATE TRIGGER run_image_no_update BEFORE UPDATE ON run_image
BEGIN SELECT RAISE(ABORT, 'a run''s image binding is fixed'); END;
CREATE TRIGGER run_image_no_delete BEFORE DELETE ON run_image
BEGIN SELECT RAISE(ABORT, 'a run''s image binding is never deleted'); END;
CREATE TRIGGER workload_in_its_runs_image BEFORE INSERT ON workload
WHEN EXISTS (SELECT 1 FROM run_image WHERE run_id = NEW.run_id)
     AND NOT EXISTS (SELECT 1 FROM run_image JOIN environment
                     ON environment.run_id = run_image.run_id
                     AND environment.image = run_image.image
                     WHERE run_image.run_id = NEW.run_id
                     AND environment.environment_id = NEW.environment_id)
BEGIN SELECT RAISE(ABORT, 'a workload runs only in the image its run was admitted against'); END;
";

/// Schema version 11 (M5d.3, ADR-0052 §7): a workload's secret.
///
/// `workload_secret` links a sandboxed workload to the one spawn injection
/// it consumes -- a `secret_injection` row of mode `fd_at_spawn` or
/// `env_at_spawn`, recorded in the workload's own intent transaction -- so a
/// restart that finds the workload `LAUNCHING` finds its use open too, and
/// ends both `UNKNOWN`. A link is made once, at both intents, and never
/// changed or removed. No column can hold a value, a prefix of one, its
/// length or anything derived from it.
pub(super) const SCHEMA_V11: &str = r"
CREATE TABLE workload_secret (
    workload_invocation_id   TEXT    PRIMARY KEY REFERENCES workload(invocation_id)
                                                 ON DELETE RESTRICT,
    injection_invocation_id  TEXT    NOT NULL UNIQUE REFERENCES secret_injection(invocation_id)
                                                 ON DELETE RESTRICT,
    recorded_ms              INTEGER NOT NULL
) STRICT;
CREATE TRIGGER workload_secret_no_update BEFORE UPDATE ON workload_secret
BEGIN SELECT RAISE(ABORT, 'a workload''s secret is fixed'); END;
CREATE TRIGGER workload_secret_no_delete BEFORE DELETE ON workload_secret
BEGIN SELECT RAISE(ABORT, 'a workload''s secret is never unlinked'); END;
CREATE TRIGGER workload_secret_at_both_intents BEFORE INSERT ON workload_secret
WHEN NOT EXISTS (SELECT 1 FROM workload WHERE invocation_id = NEW.workload_invocation_id
                 AND state = 'LAUNCHING')
     OR NOT EXISTS (SELECT 1 FROM secret_injection
                    WHERE invocation_id = NEW.injection_invocation_id
                    AND state = 'INTENT' AND mode IN ('fd_at_spawn', 'env_at_spawn'))
BEGIN SELECT RAISE(ABORT, 'a workload''s secret is a spawn use, linked at both intents'); END;
";

/// Schema version 12 (F-17, ADR-0061, Proposed): a workload's egress.
///
/// `workload_egress` is a sandboxed workload's egress authorisation --
/// decided by both gates in its intent's transaction, recorded there, and
/// settled once with its outcome (or by the restart that finds it
/// interrupted): `REPORTED` from the broker's report, `NOTHING_RAN`, or
/// `UNCERTAIN`. Nothing in it is changed after it is settled, and nothing is
/// deleted. `tunnel_reach` is a run's tunnels' reach (certain or not), which
/// later tunnel decisions read as novelty; `workspace_exposure` a workspace
/// root's exposure to what an origin sent (certain or not), which every later
/// workload on the root starts with. Neither is ever updated or deleted: no
/// recovery restores a less restrictive decision.
pub(super) const SCHEMA_V12: &str = r"
CREATE TABLE workload_egress (
    invocation_id         TEXT    PRIMARY KEY REFERENCES workload(invocation_id)
                                              ON DELETE RESTRICT,
    run_id                TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    root_device           TEXT    NOT NULL CHECK (length(root_device) BETWEEN 1 AND 20
                                                  AND root_device NOT GLOB '*[^0-9]*'),
    root_inode            TEXT    NOT NULL CHECK (length(root_inode) BETWEEN 1 AND 20
                                                  AND root_inode NOT GLOB '*[^0-9]*'),
    authorisation         TEXT    NOT NULL CHECK (length(authorisation) BETWEEN 2 AND 131072),
    authorisation_sha256  TEXT    NOT NULL CHECK (length(authorisation_sha256) = 64
                                                  AND authorisation_sha256 NOT GLOB '*[^0-9a-f]*'),
    decisions             TEXT    NOT NULL,
    context_sha256        TEXT    NOT NULL CHECK (length(context_sha256) = 64
                                                  AND context_sha256 NOT GLOB '*[^0-9a-f]*'),
    allows_anything       INTEGER NOT NULL CHECK (allows_anything IN (0, 1)),
    exposed_at_start      INTEGER NOT NULL CHECK (exposed_at_start IN (0, 1)),
    settled               TEXT    CHECK (settled IS NULL
                                         OR settled IN ('REPORTED', 'NOTHING_RAN', 'UNCERTAIN')),
    exposed               INTEGER CHECK (exposed IS NULL OR exposed IN (0, 1)),
    report                TEXT,
    recorded_ms           INTEGER NOT NULL,
    settled_ms            INTEGER,
    CHECK ((settled IS NULL) = (exposed IS NULL) AND (settled IS NULL) = (settled_ms IS NULL)),
    CHECK (report IS NULL OR settled = 'REPORTED')
) STRICT;
CREATE INDEX workload_egress_by_root ON workload_egress(root_device, root_inode);
CREATE TRIGGER workload_egress_at_its_intent BEFORE INSERT ON workload_egress
WHEN NOT EXISTS (SELECT 1 FROM workload WHERE invocation_id = NEW.invocation_id
                 AND run_id = NEW.run_id AND state = 'LAUNCHING')
     OR NEW.settled IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'a workload''s egress is decided at its intent, unsettled'); END;
CREATE TRIGGER workload_egress_settled_once BEFORE UPDATE ON workload_egress
WHEN OLD.settled IS NOT NULL OR NEW.settled IS NULL
     OR NEW.invocation_id IS NOT OLD.invocation_id OR NEW.run_id IS NOT OLD.run_id
     OR NEW.root_device IS NOT OLD.root_device OR NEW.root_inode IS NOT OLD.root_inode
     OR NEW.authorisation IS NOT OLD.authorisation
     OR NEW.authorisation_sha256 IS NOT OLD.authorisation_sha256
     OR NEW.decisions IS NOT OLD.decisions OR NEW.context_sha256 IS NOT OLD.context_sha256
     OR NEW.allows_anything IS NOT OLD.allows_anything
     OR NEW.exposed_at_start IS NOT OLD.exposed_at_start
     OR NEW.recorded_ms IS NOT OLD.recorded_ms
BEGIN SELECT RAISE(ABORT, 'a workload''s egress is fixed, and settled once'); END;
CREATE TRIGGER workload_egress_no_delete BEFORE DELETE ON workload_egress
BEGIN SELECT RAISE(ABORT, 'a workload''s egress is never deleted'); END;

CREATE TABLE tunnel_reach (
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    host            TEXT    NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    invocation_id   TEXT    NOT NULL REFERENCES workload_egress(invocation_id)
                                        ON DELETE RESTRICT,
    certain         INTEGER NOT NULL CHECK (certain IN (0, 1)),
    recorded_ms     INTEGER NOT NULL,
    PRIMARY KEY (run_id, host, port, invocation_id)
) STRICT;
CREATE TRIGGER tunnel_reach_no_update BEFORE UPDATE ON tunnel_reach
BEGIN SELECT RAISE(ABORT, 'a tunnel''s reach is a fact'); END;
CREATE TRIGGER tunnel_reach_no_delete BEFORE DELETE ON tunnel_reach
BEGIN SELECT RAISE(ABORT, 'a tunnel''s reach is never forgotten'); END;

CREATE TABLE workspace_exposure (
    root_device     TEXT    NOT NULL CHECK (length(root_device) BETWEEN 1 AND 20
                                            AND root_device NOT GLOB '*[^0-9]*'),
    root_inode      TEXT    NOT NULL CHECK (length(root_inode) BETWEEN 1 AND 20
                                            AND root_inode NOT GLOB '*[^0-9]*'),
    invocation_id   TEXT    NOT NULL REFERENCES workload_egress(invocation_id)
                                        ON DELETE RESTRICT,
    certain         INTEGER NOT NULL CHECK (certain IN (0, 1)),
    recorded_ms     INTEGER NOT NULL,
    PRIMARY KEY (root_device, root_inode, invocation_id)
) STRICT;
CREATE TRIGGER workspace_exposure_no_update BEFORE UPDATE ON workspace_exposure
BEGIN SELECT RAISE(ABORT, 'a workspace''s exposure is a fact'); END;
CREATE TRIGGER workspace_exposure_no_delete BEFORE DELETE ON workspace_exposure
BEGIN SELECT RAISE(ABORT, 'a workspace''s exposure is never forgotten'); END;
";

/// Schema version 13 (F-01, ADR-0062, Proposed): taint that follows the
/// content a run receives.
///
/// `workspace_taint` marks a workspace root that a run holding external
/// content changed -- an fs mutation, a workload or a host process it
/// launched there -- recorded before the effect, and only by a run whose
/// taint is `EXTERNAL_UNTRUSTED`. With ADR-0061's `workspace_exposure` it is
/// what makes a root exposed: whatever a run receives from such a root is
/// `EXTERNAL_UNTRUSTED`. `run_taint_evidence` is each run's taint history:
/// one row per rise, and one per external receipt that adds to what the run's
/// taint rests on -- each with its cause, its basis (confirmed origin bytes,
/// a network response, a tainted run's effect, an uncertain settlement, a
/// workload still running, local content) and its sources. A run's taint
/// rises only with a row that says why (`run_policy_input_taint_has_evidence`),
/// and the rows chain in order. `run_taint_in_flight` names the workloads a
/// possible-exposure row rested on, so that a possibility later settled
/// without exposure is never taken for content received. A run whose taint
/// rose before this version has one `BEFORE_EVIDENCE` row. Nothing here is
/// updated or deleted.
pub(super) const SCHEMA_V13: &str = r"
CREATE TABLE workspace_taint (
    root_device     TEXT    NOT NULL CHECK (length(root_device) BETWEEN 1 AND 20
                                            AND root_device NOT GLOB '*[^0-9]*'),
    root_inode      TEXT    NOT NULL CHECK (length(root_inode) BETWEEN 1 AND 20
                                            AND root_inode NOT GLOB '*[^0-9]*'),
    invocation_id   TEXT    NOT NULL CHECK (length(invocation_id) = 30
                                            AND substr(invocation_id, 1, 4) = 'inv_'),
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    tool            TEXT    NOT NULL CHECK (tool IN ('fs.write', 'fs.patch', 'fs.move',
                                                     'fs.delete', 'process.exec', 'workload')),
    recorded_ms     INTEGER NOT NULL,
    PRIMARY KEY (root_device, root_inode, invocation_id)
) STRICT;
CREATE TRIGGER workspace_taint_by_an_external_run BEFORE INSERT ON workspace_taint
WHEN (SELECT taint FROM run_policy_input WHERE run_id = NEW.run_id) IS NOT 2
BEGIN SELECT RAISE(ABORT, 'only a run holding external content taints a workspace'); END;
CREATE TRIGGER workspace_taint_no_update BEFORE UPDATE ON workspace_taint
BEGIN SELECT RAISE(ABORT, 'a workspace''s taint is a fact'); END;
CREATE TRIGGER workspace_taint_no_delete BEFORE DELETE ON workspace_taint
BEGIN SELECT RAISE(ABORT, 'a workspace''s taint is never forgotten'); END;

CREATE TABLE run_taint_evidence (
    run_id          TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    seq             INTEGER NOT NULL CHECK (seq >= 1),
    from_taint      INTEGER NOT NULL CHECK (from_taint IN (0, 1, 2)),
    to_taint        INTEGER NOT NULL CHECK (to_taint IN (1, 2)),
    cause           TEXT    NOT NULL CHECK (cause IN ('tool_result', 'artifact_read',
                                'memory_retrieval', 'workload_reached', 'workload_uncertain',
                                'root_exposed', 'workload_interrupted', 'before_evidence')),
    basis           TEXT    NOT NULL CHECK (basis IN ('NETWORK_RESPONSE', 'ORIGIN_BYTES',
                                'EXTERNAL_RUN_EFFECT', 'UNCERTAIN', 'IN_FLIGHT',
                                'LOCAL_CONTENT', 'TRUSTED_CALLER', 'BEFORE_EVIDENCE')),
    invocation_id   TEXT    CHECK (invocation_id IS NULL OR (length(invocation_id) = 30
                                   AND substr(invocation_id, 1, 4) = 'inv_')),
    root_device     TEXT    CHECK (root_device IS NULL OR (length(root_device) BETWEEN 1 AND 20
                                   AND root_device NOT GLOB '*[^0-9]*')),
    root_inode      TEXT    CHECK (root_inode IS NULL OR (length(root_inode) BETWEEN 1 AND 20
                                   AND root_inode NOT GLOB '*[^0-9]*')),
    sources         TEXT    NOT NULL CHECK (length(sources) BETWEEN 2 AND 4096),
    recorded_ms     INTEGER NOT NULL,
    PRIMARY KEY (run_id, seq),
    CHECK (to_taint > from_taint OR to_taint = 2),
    CHECK ((root_device IS NULL) = (root_inode IS NULL)),
    CHECK ((basis = 'LOCAL_CONTENT') = (to_taint = 1)
           OR basis IN ('TRUSTED_CALLER', 'BEFORE_EVIDENCE')),
    CHECK ((basis = 'BEFORE_EVIDENCE') = (cause = 'before_evidence'))
) STRICT;
CREATE TRIGGER run_taint_evidence_in_order BEFORE INSERT ON run_taint_evidence
WHEN NEW.seq IS NOT (SELECT COALESCE(max(seq), 0) + 1 FROM run_taint_evidence
                     WHERE run_id = NEW.run_id)
     OR NOT EXISTS (SELECT 1 FROM run_policy_input WHERE run_id = NEW.run_id)
     OR (NEW.basis IS NOT 'BEFORE_EVIDENCE'
         AND NEW.from_taint IS NOT (SELECT taint FROM run_policy_input
                                    WHERE run_id = NEW.run_id))
BEGIN SELECT RAISE(ABORT, 'a run''s taint evidence is its taint''s history, in order'); END;
CREATE TRIGGER run_taint_evidence_no_update BEFORE UPDATE ON run_taint_evidence
BEGIN SELECT RAISE(ABORT, 'a run''s taint evidence is a fact'); END;
CREATE TRIGGER run_taint_evidence_no_delete BEFORE DELETE ON run_taint_evidence
BEGIN SELECT RAISE(ABORT, 'a run''s taint evidence is never forgotten'); END;
CREATE TRIGGER run_policy_input_taint_has_evidence BEFORE UPDATE OF taint ON run_policy_input
WHEN NEW.taint IS NOT (SELECT max(to_taint) FROM run_taint_evidence WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a run''s taint rises only with the evidence that raised it'); END;

CREATE TABLE run_taint_in_flight (
    run_id          TEXT    NOT NULL,
    seq             INTEGER NOT NULL,
    invocation_id   TEXT    NOT NULL REFERENCES workload_egress(invocation_id)
                                        ON DELETE RESTRICT,
    PRIMARY KEY (run_id, seq, invocation_id),
    FOREIGN KEY (run_id, seq) REFERENCES run_taint_evidence(run_id, seq) ON DELETE RESTRICT
) STRICT;
CREATE TRIGGER run_taint_in_flight_of_a_possibility BEFORE INSERT ON run_taint_in_flight
WHEN NOT EXISTS (SELECT 1 FROM run_taint_evidence WHERE run_id = NEW.run_id
                 AND seq = NEW.seq AND basis = 'IN_FLIGHT')
BEGIN SELECT RAISE(ABORT, 'a workload in flight is the source of a possibility only'); END;
CREATE TRIGGER run_taint_in_flight_no_update BEFORE UPDATE ON run_taint_in_flight
BEGIN SELECT RAISE(ABORT, 'a possibility''s source is a fact'); END;
CREATE TRIGGER run_taint_in_flight_no_delete BEFORE DELETE ON run_taint_in_flight
BEGIN SELECT RAISE(ABORT, 'a possibility''s source is never forgotten'); END;

INSERT INTO run_taint_evidence (run_id, seq, from_taint, to_taint, cause, basis,
    invocation_id, root_device, root_inode, sources, recorded_ms)
SELECT run_id, 1, 0, taint, 'before_evidence', 'BEFORE_EVIDENCE', NULL, NULL, NULL, '{}', 0
FROM run_policy_input WHERE taint > 0;
";

/// Schema version 14 (F-18, ADR-0063, Proposed): who may hold a session,
/// use a workspace and run under an agent profile.
///
/// **The migration grants nothing.** `session_owner`, `session_delegate`,
/// `workspace_principal` and `profile_principal` start empty: a lease holder,
/// a run's subject or a profile's past use is never evidence of authority,
/// because any of them may be the takeover this version exists to stop.
/// What a store's history shows is copied, once, into
/// `ownership_observation` -- per session, profile and workspace, every
/// subject seen and whether more than one was (`ambiguous`) -- and no
/// authorization decision reads it. `legacy_session` names every session the
/// store held before this version; such a session is never its first
/// acquirer's, and only an operator's declaration (or the single-principal
/// adoption) gives it an owner. Both tables are closed by their own triggers
/// once the migration has filled them.
///
/// A grant is revoked once and never deleted; a re-grant is a new row. A
/// session's owner is fixed. A session is bound to a workspace only with its
/// owner, a principal of that workspace; a delegate of a bound session is one
/// too. A workspace has a second principal only once the operator has
/// acknowledged that its root is shared. `ownership_revocation` records each
/// revocation and the runs it reaped, from which its completion is read.
pub(super) const SCHEMA_V14: &str = r"
CREATE TABLE legacy_session (
    session_id    TEXT    PRIMARY KEY,
    workspace_id  TEXT
) STRICT;
INSERT INTO legacy_session (session_id, workspace_id)
SELECT s.session_id,
       (SELECT w.workspace_id FROM session_workspace w WHERE w.session_id = s.session_id)
FROM (SELECT session_id FROM session_lease UNION SELECT session_id FROM session_workspace) s;
CREATE TRIGGER legacy_session_closed BEFORE INSERT ON legacy_session
BEGIN SELECT RAISE(ABORT, 'the sessions before ownership are the migration''s to name'); END;
CREATE TRIGGER legacy_session_no_update BEFORE UPDATE ON legacy_session
BEGIN SELECT RAISE(ABORT, 'a legacy session is a fact'); END;
CREATE TRIGGER legacy_session_no_delete BEFORE DELETE ON legacy_session
BEGIN SELECT RAISE(ABORT, 'a legacy session is never forgotten'); END;

CREATE TABLE ownership_observation (
    resource_kind  TEXT    NOT NULL CHECK (resource_kind IN ('SESSION', 'PROFILE', 'WORKSPACE')),
    resource       TEXT    NOT NULL,
    subject        TEXT    NOT NULL,
    source         TEXT    NOT NULL CHECK (source IN ('LEASE_HOLDER', 'RUN_SUBJECT')),
    occurrences    INTEGER NOT NULL CHECK (occurrences >= 1),
    first_ms       INTEGER,
    last_ms        INTEGER,
    ambiguous      INTEGER NOT NULL CHECK (ambiguous IN (0, 1)),
    PRIMARY KEY (resource_kind, resource, subject, source)
) STRICT;
INSERT INTO ownership_observation (resource_kind, resource, subject, source, occurrences,
    first_ms, last_ms, ambiguous)
SELECT 'SESSION', session_id, holder_subject, 'LEASE_HOLDER', 1, NULL, NULL, 0
FROM session_lease WHERE holder_subject IS NOT NULL;
INSERT INTO ownership_observation (resource_kind, resource, subject, source, occurrences,
    first_ms, last_ms, ambiguous)
SELECT 'SESSION', session_id, subject, 'RUN_SUBJECT', count(*), min(admitted_ms),
       max(admitted_ms), 0
FROM run GROUP BY session_id, subject;
INSERT INTO ownership_observation (resource_kind, resource, subject, source, occurrences,
    first_ms, last_ms, ambiguous)
SELECT 'PROFILE', agent_profile, subject, 'RUN_SUBJECT', count(*), min(admitted_ms),
       max(admitted_ms), 0
FROM run GROUP BY agent_profile, subject;
INSERT INTO ownership_observation (resource_kind, resource, subject, source, occurrences,
    first_ms, last_ms, ambiguous)
SELECT 'WORKSPACE', p.workspace_id, r.subject, 'RUN_SUBJECT', count(*), min(r.admitted_ms),
       max(r.admitted_ms), 0
FROM run r JOIN run_policy_input p ON p.run_id = r.run_id WHERE p.workspace_id IS NOT NULL
GROUP BY p.workspace_id, r.subject;
UPDATE ownership_observation SET ambiguous = 1
WHERE (resource_kind, resource) IN (SELECT resource_kind, resource FROM ownership_observation
                                    GROUP BY resource_kind, resource
                                    HAVING count(DISTINCT subject) > 1);
CREATE TRIGGER ownership_observation_closed BEFORE INSERT ON ownership_observation
BEGIN SELECT RAISE(ABORT, 'what history showed is the migration''s to record'); END;
CREATE TRIGGER ownership_observation_no_update BEFORE UPDATE ON ownership_observation
BEGIN SELECT RAISE(ABORT, 'an observation is a fact, and never authority'); END;
CREATE TRIGGER ownership_observation_no_delete BEFORE DELETE ON ownership_observation
BEGIN SELECT RAISE(ABORT, 'an observation is never forgotten'); END;

CREATE TABLE workspace_root_share (
    workspace_id     TEXT    PRIMARY KEY REFERENCES workspace(workspace_id) ON DELETE RESTRICT,
    acknowledged_ms  INTEGER NOT NULL
) STRICT;
CREATE TRIGGER workspace_root_share_no_update BEFORE UPDATE ON workspace_root_share
BEGIN SELECT RAISE(ABORT, 'an acknowledgement is a fact'); END;
CREATE TRIGGER workspace_root_share_no_delete BEFORE DELETE ON workspace_root_share
BEGIN SELECT RAISE(ABORT, 'an acknowledgement is never withdrawn'); END;

CREATE TABLE workspace_principal (
    grant_id      INTEGER PRIMARY KEY CHECK (grant_id >= 1),
    workspace_id  TEXT    NOT NULL REFERENCES workspace(workspace_id) ON DELETE RESTRICT,
    subject       TEXT    NOT NULL CHECK (length(subject) BETWEEN 5 AND 14
                                          AND substr(subject, 1, 4) = 'uid:'
                                          AND substr(subject, 5) NOT GLOB '*[^0-9]*'),
    granted_ms    INTEGER NOT NULL,
    revoked_ms    INTEGER,
    CHECK (revoked_ms IS NULL OR revoked_ms >= granted_ms)
) STRICT;
CREATE UNIQUE INDEX workspace_principal_active ON workspace_principal(workspace_id, subject)
WHERE revoked_ms IS NULL;
CREATE TRIGGER workspace_principal_shared_once_acknowledged BEFORE INSERT ON workspace_principal
WHEN NEW.revoked_ms IS NOT NULL
  OR (EXISTS (SELECT 1 FROM workspace_principal WHERE workspace_id = NEW.workspace_id
              AND revoked_ms IS NULL AND subject IS NOT NEW.subject)
      AND NOT EXISTS (SELECT 1 FROM workspace_root_share WHERE workspace_id = NEW.workspace_id))
BEGIN SELECT RAISE(ABORT, 'a workspace has a second principal only once its sharing is acknowledged'); END;
CREATE TRIGGER workspace_principal_revoked_once BEFORE UPDATE ON workspace_principal
WHEN OLD.revoked_ms IS NOT NULL OR NEW.revoked_ms IS NULL
  OR NEW.grant_id IS NOT OLD.grant_id OR NEW.workspace_id IS NOT OLD.workspace_id
  OR NEW.subject IS NOT OLD.subject OR NEW.granted_ms IS NOT OLD.granted_ms
BEGIN SELECT RAISE(ABORT, 'a grant is fixed; it is only ever revoked, once'); END;
CREATE TRIGGER workspace_principal_no_delete BEFORE DELETE ON workspace_principal
BEGIN SELECT RAISE(ABORT, 'a grant is never deleted'); END;

CREATE TABLE profile_principal (
    grant_id     INTEGER PRIMARY KEY CHECK (grant_id >= 1),
    profile      TEXT    NOT NULL CHECK (length(profile) BETWEEN 1 AND 64),
    subject      TEXT    NOT NULL CHECK (length(subject) BETWEEN 5 AND 14
                                         AND substr(subject, 1, 4) = 'uid:'
                                         AND substr(subject, 5) NOT GLOB '*[^0-9]*'),
    granted_ms   INTEGER NOT NULL,
    revoked_ms   INTEGER,
    CHECK (revoked_ms IS NULL OR revoked_ms >= granted_ms)
) STRICT;
CREATE UNIQUE INDEX profile_principal_active ON profile_principal(profile, subject)
WHERE revoked_ms IS NULL;
CREATE TRIGGER profile_principal_of_an_installed_profile BEFORE INSERT ON profile_principal
WHEN NEW.revoked_ms IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM agent_profile WHERE name = NEW.profile)
BEGIN SELECT RAISE(ABORT, 'a profile principal names an installed profile'); END;
CREATE TRIGGER profile_principal_revoked_once BEFORE UPDATE ON profile_principal
WHEN OLD.revoked_ms IS NOT NULL OR NEW.revoked_ms IS NULL
  OR NEW.grant_id IS NOT OLD.grant_id OR NEW.profile IS NOT OLD.profile
  OR NEW.subject IS NOT OLD.subject OR NEW.granted_ms IS NOT OLD.granted_ms
BEGIN SELECT RAISE(ABORT, 'a grant is fixed; it is only ever revoked, once'); END;
CREATE TRIGGER profile_principal_no_delete BEFORE DELETE ON profile_principal
BEGIN SELECT RAISE(ABORT, 'a grant is never deleted'); END;

CREATE TABLE session_owner (
    session_id   TEXT    PRIMARY KEY CHECK (length(session_id) = 30
                                            AND substr(session_id, 1, 4) = 'ses_'),
    subject      TEXT    NOT NULL CHECK (length(subject) BETWEEN 5 AND 14
                                         AND substr(subject, 1, 4) = 'uid:'
                                         AND substr(subject, 5) NOT GLOB '*[^0-9]*'),
    basis        TEXT    NOT NULL CHECK (basis IN ('OPERATOR', 'FIRST_ACQUIRER', 'ADOPTED')),
    recorded_ms  INTEGER NOT NULL,
    revoked_ms   INTEGER,
    CHECK (revoked_ms IS NULL OR revoked_ms >= recorded_ms)
) STRICT;
CREATE TRIGGER session_owner_by_its_basis BEFORE INSERT ON session_owner
WHEN NEW.revoked_ms IS NOT NULL
  OR (NEW.basis = 'FIRST_ACQUIRER'
      AND (EXISTS (SELECT 1 FROM legacy_session WHERE session_id = NEW.session_id)
           OR EXISTS (SELECT 1 FROM session_workspace WHERE session_id = NEW.session_id)
           OR EXISTS (SELECT 1 FROM session_lease WHERE session_id = NEW.session_id)))
  OR (NEW.basis = 'ADOPTED'
      AND NOT EXISTS (SELECT 1 FROM legacy_session WHERE session_id = NEW.session_id))
BEGIN SELECT RAISE(ABORT, 'only a new, unbound session is its first acquirer''s; a legacy one is declared'); END;
CREATE TRIGGER session_owner_a_principal_of_its_workspace BEFORE INSERT ON session_owner
WHEN EXISTS (SELECT 1 FROM session_workspace w WHERE w.session_id = NEW.session_id
             AND NOT EXISTS (SELECT 1 FROM workspace_principal p
                             WHERE p.workspace_id = w.workspace_id AND p.subject = NEW.subject
                               AND p.revoked_ms IS NULL))
BEGIN SELECT RAISE(ABORT, 'a bound session''s owner is a principal of its workspace'); END;
CREATE TRIGGER session_owner_fixed BEFORE UPDATE ON session_owner
WHEN OLD.revoked_ms IS NOT NULL OR NEW.revoked_ms IS NULL
  OR NEW.session_id IS NOT OLD.session_id OR NEW.subject IS NOT OLD.subject
  OR NEW.basis IS NOT OLD.basis OR NEW.recorded_ms IS NOT OLD.recorded_ms
BEGIN SELECT RAISE(ABORT, 'a session''s owner is fixed; it is only ever revoked, once'); END;
CREATE TRIGGER session_owner_no_delete BEFORE DELETE ON session_owner
BEGIN SELECT RAISE(ABORT, 'a session''s owner is never deleted'); END;
CREATE TRIGGER session_workspace_bound_with_its_owner BEFORE INSERT ON session_workspace
WHEN NOT EXISTS (SELECT 1 FROM session_owner o JOIN workspace_principal p ON p.subject = o.subject
                 WHERE o.session_id = NEW.session_id AND o.revoked_ms IS NULL
                   AND p.workspace_id = NEW.workspace_id AND p.revoked_ms IS NULL)
BEGIN SELECT RAISE(ABORT, 'a session is bound with its owner, a principal of the workspace'); END;

CREATE TABLE session_delegate (
    grant_id     INTEGER PRIMARY KEY CHECK (grant_id >= 1),
    session_id   TEXT    NOT NULL REFERENCES session_owner(session_id) ON DELETE RESTRICT,
    subject      TEXT    NOT NULL CHECK (length(subject) BETWEEN 5 AND 14
                                         AND substr(subject, 1, 4) = 'uid:'
                                         AND substr(subject, 5) NOT GLOB '*[^0-9]*'),
    granted_ms   INTEGER NOT NULL,
    revoked_ms   INTEGER,
    CHECK (revoked_ms IS NULL OR revoked_ms >= granted_ms)
) STRICT;
CREATE UNIQUE INDEX session_delegate_active ON session_delegate(session_id, subject)
WHERE revoked_ms IS NULL;
CREATE TRIGGER session_delegate_of_a_standing_owner BEFORE INSERT ON session_delegate
WHEN NEW.revoked_ms IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM session_owner WHERE session_id = NEW.session_id
                 AND revoked_ms IS NULL AND subject IS NOT NEW.subject)
  OR EXISTS (SELECT 1 FROM session_workspace w WHERE w.session_id = NEW.session_id
             AND NOT EXISTS (SELECT 1 FROM workspace_principal p
                             WHERE p.workspace_id = w.workspace_id AND p.subject = NEW.subject
                               AND p.revoked_ms IS NULL))
BEGIN SELECT RAISE(ABORT, 'a delegate is another principal of a session whose owner stands'); END;
CREATE TRIGGER session_delegate_revoked_once BEFORE UPDATE ON session_delegate
WHEN OLD.revoked_ms IS NOT NULL OR NEW.revoked_ms IS NULL
  OR NEW.grant_id IS NOT OLD.grant_id OR NEW.session_id IS NOT OLD.session_id
  OR NEW.subject IS NOT OLD.subject OR NEW.granted_ms IS NOT OLD.granted_ms
BEGIN SELECT RAISE(ABORT, 'a grant is fixed; it is only ever revoked, once'); END;
CREATE TRIGGER session_delegate_no_delete BEFORE DELETE ON session_delegate
BEGIN SELECT RAISE(ABORT, 'a grant is never deleted'); END;

CREATE TABLE ownership_revocation (
    revocation_id       INTEGER PRIMARY KEY CHECK (revocation_id >= 1),
    kind                TEXT    NOT NULL CHECK (kind IN ('SESSION_OWNER', 'SESSION_DELEGATE',
                                                         'WORKSPACE_PRINCIPAL',
                                                         'PROFILE_PRINCIPAL')),
    resource            TEXT    NOT NULL CHECK (length(resource) BETWEEN 1 AND 64),
    subject             TEXT    NOT NULL CHECK (length(subject) BETWEEN 5 AND 14
                                                AND substr(subject, 1, 4) = 'uid:'
                                                AND substr(subject, 5) NOT GLOB '*[^0-9]*'),
    leases_invalidated  INTEGER NOT NULL CHECK (leases_invalidated >= 0),
    runs_reaped         INTEGER NOT NULL CHECK (runs_reaped >= 0),
    revoked_ms          INTEGER NOT NULL
) STRICT;
CREATE TRIGGER ownership_revocation_no_update BEFORE UPDATE ON ownership_revocation
BEGIN SELECT RAISE(ABORT, 'a revocation is a fact'); END;
CREATE TRIGGER ownership_revocation_no_delete BEFORE DELETE ON ownership_revocation
BEGIN SELECT RAISE(ABORT, 'a revocation is never forgotten'); END;

CREATE TABLE ownership_revocation_run (
    revocation_id  INTEGER NOT NULL REFERENCES ownership_revocation(revocation_id)
                                       ON DELETE RESTRICT,
    run_id         TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    PRIMARY KEY (revocation_id, run_id)
) STRICT;
CREATE TRIGGER ownership_revocation_run_reaped BEFORE INSERT ON ownership_revocation_run
WHEN (SELECT state FROM run WHERE run_id = NEW.run_id) IS NOT 'REAPED'
BEGIN SELECT RAISE(ABORT, 'a revocation names the runs it reaped'); END;
CREATE TRIGGER ownership_revocation_run_no_update BEFORE UPDATE ON ownership_revocation_run
BEGIN SELECT RAISE(ABORT, 'a revocation''s runs are a fact'); END;
CREATE TRIGGER ownership_revocation_run_no_delete BEFORE DELETE ON ownership_revocation_run
BEGIN SELECT RAISE(ABORT, 'a revocation''s runs are never forgotten'); END;
";

/// Schema version 15 (M6.2, ADR-0080, Proposed): the approval registry --
/// requests, the approvals decided on them, and each use.
///
/// **The migration grants nothing.** Every table starts empty but the
/// registry's clock, whose high-water mark starts at zero: no history of a
/// store -- a run, a lease, a past `REQUIRE_APPROVAL` -- is an approval.
///
/// What the database itself holds, beside what the registry's Rust checks:
///
/// * A request is its run's own: its requester, session and epoch are the
///   run's, and the run is `ACTIVE`, when it is recorded. It is immutable but
///   for its one decision (`PENDING` to `GRANTED`, `DENIED` or `EXPIRED`), and
///   a run holds at most one pending request per binding.
/// * An approval is decided on a pending, unexpired request of a run still
///   `ACTIVE`; never by its requester; with the request's use limit; within
///   the request's TTL; at no lower assurance than the request needs. It starts `OPEN` with no use,
///   and ends once: `EXHAUSTED`, `EXPIRED` or `REVOKED`.
/// * A use spends an `OPEN`, unexpired approval of its own run, names the
///   workload intent it was spent on -- an intent that exists, in the same
///   run -- and is counted by the database: an approval's `uses` is the count
///   of its use rows, no update can say otherwise, and the use that reaches
///   `max_uses` ends it `EXHAUSTED`. A use is recorded after its intent, in
///   the intent's transaction, so neither commits without the other.
/// * The registry's clock only rises: an instant it has passed is never
///   current again, whatever the host clock says afterwards.
///
/// Nothing is ever deleted.
pub(super) const SCHEMA_V15: &str = r"
CREATE TABLE approval_clock (
    singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
    high_water_ms  INTEGER NOT NULL CHECK (high_water_ms >= 0)
) STRICT;
INSERT INTO approval_clock (singleton, high_water_ms) VALUES (1, 0);
CREATE TRIGGER approval_clock_no_delete BEFORE DELETE ON approval_clock
BEGIN SELECT RAISE(ABORT, 'the approval clock is permanent'); END;
CREATE TRIGGER approval_clock_only_rises BEFORE UPDATE ON approval_clock
WHEN NEW.singleton != OLD.singleton OR NEW.high_water_ms < OLD.high_water_ms
BEGIN SELECT RAISE(ABORT, 'the approval clock never falls'); END;

CREATE TABLE approval_request (
    request_id          TEXT    PRIMARY KEY CHECK (length(request_id) = 64
                                                   AND request_id NOT GLOB '*[^0-9a-f]*'),
    run_id              TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    session_id          TEXT    NOT NULL,
    requester           TEXT    NOT NULL CHECK (length(requester) BETWEEN 5 AND 14
                                                AND substr(requester, 1, 4) = 'uid:'
                                                AND substr(requester, 5) NOT GLOB '*[^0-9]*'),
    epoch               INTEGER NOT NULL CHECK (epoch >= 1),
    incarnation         INTEGER NOT NULL CHECK (incarnation >= 1),
    idempotency_key     TEXT    NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    binding_schema      TEXT    NOT NULL CHECK (binding_schema = 'direwolf.approval.binding.v1'),
    binding_sha256      TEXT    NOT NULL CHECK (length(binding_sha256) = 64
                                                AND binding_sha256 NOT GLOB '*[^0-9a-f]*'),
    binding             BLOB    NOT NULL CHECK (length(binding) BETWEEN 2 AND 1048576),
    scope               TEXT    NOT NULL CHECK (scope IN ('exact_action', 'path_set',
                                        'executable_and_argv', 'path_subtree',
                                        'host_and_methods', 'credential_use')),
    ttl_s               INTEGER NOT NULL CHECK (ttl_s BETWEEN 1 AND 86400),
    max_uses            INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    assurance_required  TEXT    NOT NULL CHECK (assurance_required IN ('A1', 'A2')),
    policy_revision     TEXT    NOT NULL CHECK (length(policy_revision) = 64
                                                AND policy_revision NOT GLOB '*[^0-9a-f]*'),
    rule_id             TEXT    NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
    requested_ms        INTEGER NOT NULL CHECK (requested_ms >= 0),
    not_after_ms        INTEGER NOT NULL CHECK (not_after_ms > requested_ms),
    state               TEXT    NOT NULL CHECK (state IN ('PENDING', 'GRANTED', 'DENIED',
                                                          'EXPIRED')),
    decided_ms          INTEGER,
    CHECK ((state = 'PENDING') = (decided_ms IS NULL))
) STRICT;
CREATE UNIQUE INDEX approval_request_one_pending ON approval_request(run_id, binding_sha256)
WHERE state = 'PENDING';
CREATE INDEX approval_request_by_run ON approval_request(run_id, state);
CREATE TRIGGER approval_request_no_delete BEFORE DELETE ON approval_request
BEGIN SELECT RAISE(ABORT, 'an approval request is never deleted'); END;
CREATE TRIGGER approval_request_fixed BEFORE UPDATE OF request_id, run_id, session_id,
    requester, epoch, incarnation, idempotency_key, binding_schema, binding_sha256, binding,
    scope, ttl_s, max_uses, assurance_required, policy_revision, rule_id, requested_ms,
    not_after_ms ON approval_request
BEGIN SELECT RAISE(ABORT, 'an approval request is immutable'); END;
CREATE TRIGGER approval_request_decided_once BEFORE UPDATE OF state, decided_ms
ON approval_request
WHEN OLD.state != 'PENDING' OR NEW.state = 'PENDING' OR NEW.decided_ms IS NULL
BEGIN SELECT RAISE(ABORT, 'an approval request is decided once'); END;
CREATE TRIGGER approval_request_its_runs_own BEFORE INSERT ON approval_request
WHEN NEW.state != 'PENDING'
  OR NOT EXISTS (SELECT 1 FROM run WHERE run_id = NEW.run_id AND state = 'ACTIVE'
                 AND subject = NEW.requester AND session_id = NEW.session_id
                 AND epoch = NEW.epoch)
BEGIN SELECT RAISE(ABORT, 'an approval request is a pending request of an active run''s own'); END;

CREATE TABLE approval (
    approval_id   TEXT    PRIMARY KEY CHECK (length(approval_id) = 64
                                             AND approval_id NOT GLOB '*[^0-9a-f]*'),
    request_id    TEXT    NOT NULL UNIQUE REFERENCES approval_request(request_id)
                                          ON DELETE RESTRICT,
    approver      TEXT    NOT NULL CHECK (length(approver) BETWEEN 5 AND 14
                                          AND substr(approver, 1, 4) = 'uid:'
                                          AND substr(approver, 5) NOT GLOB '*[^0-9]*'),
    channel       TEXT    NOT NULL CHECK (channel = 'APPROVER_ENDPOINT'),
    assurance     TEXT    NOT NULL CHECK (assurance IN ('A1', 'A2')),
    granted_ms    INTEGER NOT NULL CHECK (granted_ms >= 0),
    not_after_ms  INTEGER NOT NULL CHECK (not_after_ms > granted_ms
                                          AND not_after_ms - granted_ms <= 86400000),
    max_uses      INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    uses          INTEGER NOT NULL CHECK (uses >= 0 AND uses <= max_uses),
    state         TEXT    NOT NULL CHECK (state IN ('OPEN', 'EXHAUSTED', 'EXPIRED', 'REVOKED')),
    ended_ms      INTEGER,
    ended_reason  TEXT    CHECK (ended_reason IS NULL OR (length(ended_reason) BETWEEN 1 AND 64
                                                          AND ended_reason NOT GLOB '*[^A-Z0-9_]*')),
    CHECK ((state = 'OPEN') = (ended_ms IS NULL)),
    CHECK ((state = 'OPEN') = (ended_reason IS NULL)),
    CHECK (state != 'EXHAUSTED' OR uses = max_uses)
) STRICT;
CREATE TRIGGER approval_no_delete BEFORE DELETE ON approval
BEGIN SELECT RAISE(ABORT, 'an approval is never deleted'); END;
CREATE TRIGGER approval_fixed BEFORE UPDATE OF approval_id, request_id, approver, channel,
    assurance, granted_ms, not_after_ms, max_uses ON approval
BEGIN SELECT RAISE(ABORT, 'an approval is immutable but for its uses and its end'); END;
CREATE TRIGGER approval_decided_on_a_pending_request BEFORE INSERT ON approval
WHEN NEW.uses != 0 OR NEW.state != 'OPEN'
  OR NOT EXISTS (SELECT 1 FROM approval_request r WHERE r.request_id = NEW.request_id
                 AND r.state = 'PENDING' AND NEW.granted_ms < r.not_after_ms
                 AND NEW.max_uses = r.max_uses
                 AND NEW.not_after_ms - NEW.granted_ms <= r.ttl_s * 1000
                 AND (r.assurance_required = 'A1' OR NEW.assurance = 'A2')
                 AND EXISTS (SELECT 1 FROM run WHERE run_id = r.run_id AND state = 'ACTIVE'))
BEGIN SELECT RAISE(ABORT, 'an approval is decided once, on a pending request, within its bounds'); END;
CREATE TRIGGER approval_never_by_its_requester BEFORE INSERT ON approval
WHEN NEW.approver = (SELECT requester FROM approval_request WHERE request_id = NEW.request_id)
BEGIN SELECT RAISE(ABORT, 'an approver never approves its own request'); END;
CREATE TRIGGER approval_uses_are_its_records BEFORE UPDATE OF uses ON approval
WHEN NEW.uses != (SELECT count(*) FROM approval_use WHERE approval_id = NEW.approval_id)
BEGIN SELECT RAISE(ABORT, 'an approval''s uses are its use records'); END;
CREATE TRIGGER approval_ends_once BEFORE UPDATE OF state, ended_ms, ended_reason ON approval
WHEN OLD.state != 'OPEN'
BEGIN SELECT RAISE(ABORT, 'an approval ends once'); END;

CREATE TABLE approval_use (
    approval_id    TEXT    NOT NULL REFERENCES approval(approval_id) ON DELETE RESTRICT,
    seq            INTEGER NOT NULL CHECK (seq BETWEEN 1 AND 1000),
    invocation_id  TEXT    NOT NULL UNIQUE REFERENCES workload(invocation_id) ON DELETE RESTRICT,
    run_id         TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    action_sha256  TEXT    NOT NULL CHECK (length(action_sha256) = 64
                                           AND action_sha256 NOT GLOB '*[^0-9a-f]*'),
    used_ms        INTEGER NOT NULL CHECK (used_ms >= 0),
    PRIMARY KEY (approval_id, seq)
) STRICT;
CREATE TRIGGER approval_use_no_update BEFORE UPDATE ON approval_use
BEGIN SELECT RAISE(ABORT, 'an approval use is immutable'); END;
CREATE TRIGGER approval_use_no_delete BEFORE DELETE ON approval_use
BEGIN SELECT RAISE(ABORT, 'an approval use is never deleted'); END;
CREATE TRIGGER approval_use_spends_an_open_approval_of_its_run BEFORE INSERT ON approval_use
WHEN NOT EXISTS (SELECT 1 FROM approval a JOIN approval_request r ON r.request_id = a.request_id
                 WHERE a.approval_id = NEW.approval_id AND a.state = 'OPEN'
                 AND NEW.seq = a.uses + 1 AND NEW.used_ms < a.not_after_ms
                 AND r.run_id = NEW.run_id AND r.binding_sha256 = NEW.action_sha256)
  OR NOT EXISTS (SELECT 1 FROM workload WHERE invocation_id = NEW.invocation_id
                 AND run_id = NEW.run_id AND state = 'LAUNCHING')
BEGIN SELECT RAISE(ABORT, 'an approval use spends an open approval of its own run, once, on its intent'); END;
CREATE TRIGGER approval_use_counts AFTER INSERT ON approval_use
BEGIN
UPDATE approval SET uses = uses + 1,
    state = CASE WHEN uses + 1 = max_uses THEN 'EXHAUSTED' ELSE state END,
    ended_ms = CASE WHEN uses + 1 = max_uses THEN NEW.used_ms ELSE ended_ms END,
    ended_reason = CASE WHEN uses + 1 = max_uses THEN 'EXHAUSTED' ELSE ended_reason END
WHERE approval_id = NEW.approval_id;
END;
";

/// Schema version 16 (M6.3.1, ADR-0082, Proposed): approval fatigue -- the
/// repetition fault that ends a run, and the indexes the request rate and
/// the denial count read.
///
/// **The migration grants nothing.** `run_fault` starts empty; no request,
/// approval or use changes, and schema 15's tables keep their meaning.
///
/// What the database itself holds, beside what the registry's Rust checks:
///
/// * A binding's third explicit denial in a run is recorded only once its
///   run is no longer `ACTIVE`: the decision that records it ends the run in
///   the same transaction, before it records the denial, so a committed
///   third denial never leaves the run's authority usable.
/// * A fault is its run's one: it names a run ended `REAPED` at the fault's
///   instant, the request whose denial was the third, and exactly as many
///   `DENIED` requests of that binding in that run as it counts. It is never
///   updated or deleted.
///
/// The indexes bound the two fatigue queries -- the run's requests in the
/// rate window, a binding's denials in a run -- by what they count, not by
/// the run's history.
pub(super) const SCHEMA_V16: &str = r"
CREATE INDEX approval_request_by_run_time ON approval_request(run_id, requested_ms);
CREATE INDEX approval_request_by_binding ON approval_request(run_id, binding_sha256, state);
CREATE TRIGGER approval_request_third_denial_ends_its_run BEFORE UPDATE OF state
ON approval_request
WHEN NEW.state = 'DENIED'
  AND (SELECT count(*) FROM approval_request d WHERE d.run_id = NEW.run_id
       AND d.binding_sha256 = NEW.binding_sha256 AND d.state = 'DENIED') >= 2
  AND EXISTS (SELECT 1 FROM run WHERE run_id = NEW.run_id AND state = 'ACTIVE')
BEGIN SELECT RAISE(ABORT, 'a binding''s third denial ends its run first'); END;

CREATE TABLE run_fault (
    run_id          TEXT    PRIMARY KEY REFERENCES run(run_id) ON DELETE RESTRICT,
    fault           TEXT    NOT NULL CHECK (fault = 'REPETITION'),
    binding_sha256  TEXT    NOT NULL CHECK (length(binding_sha256) = 64
                                            AND binding_sha256 NOT GLOB '*[^0-9a-f]*'),
    denials         INTEGER NOT NULL CHECK (denials = 3),
    request_id      TEXT    NOT NULL UNIQUE REFERENCES approval_request(request_id)
                                            ON DELETE RESTRICT,
    faulted_ms      INTEGER NOT NULL CHECK (faulted_ms >= 0)
) STRICT;
CREATE TRIGGER run_fault_no_update BEFORE UPDATE ON run_fault
BEGIN SELECT RAISE(ABORT, 'a run''s fault is immutable'); END;
CREATE TRIGGER run_fault_no_delete BEFORE DELETE ON run_fault
BEGIN SELECT RAISE(ABORT, 'a run''s fault is never deleted'); END;
CREATE TRIGGER run_fault_ends_its_run_on_its_third_denial BEFORE INSERT ON run_fault
WHEN NOT EXISTS (SELECT 1 FROM run WHERE run_id = NEW.run_id AND state = 'REAPED'
                 AND ended_ms = NEW.faulted_ms)
  OR NOT EXISTS (SELECT 1 FROM approval_request WHERE request_id = NEW.request_id
                 AND run_id = NEW.run_id AND binding_sha256 = NEW.binding_sha256
                 AND state = 'DENIED')
  OR (SELECT count(*) FROM approval_request WHERE run_id = NEW.run_id
      AND binding_sha256 = NEW.binding_sha256 AND state = 'DENIED') != NEW.denials
BEGIN SELECT RAISE(ABORT, 'a repetition fault ends its run on its binding''s third denial'); END;
";

/// Schema version 17 (M6.4, ADR-0084, Proposed): standing grants -- a
/// durable, bounded predicate bound to one principal, one agent profile
/// revision, one workspace, one rule and one policy activation, and each
/// use of it.
///
/// **The migration grants nothing.** Both tables start empty; no request,
/// approval, use or policy `ALLOW` of an older store is read into them; and
/// nothing of schema 16 changes but one guard added to `approval_use` (an
/// intent a grant has spent is not spent again by an approval).
///
/// What the database itself holds, beside what the registry's Rust checks:
///
/// * A grant is created `OPEN`, unused, under the latest activation and its
///   revision, by an approver who is never its beneficiary, at `A2` -- the
///   only level the column admits -- with a life of at most 90 days of the
///   registry clock (7 776 000 000 ms), a total limit of 1..=10 000 or none,
///   a daily limit of 1..=1 000 or none and never above the total. Every
///   member but its uses and its end is immutable; it ends once --
///   `EXHAUSTED`, `EXPIRED`, `REVOKED` (by a named revoker) or
///   `POLICY_INVALIDATED` -- and is never deleted.
/// * A use spends an `OPEN` grant inside its life, as its next sequence,
///   within its day's limit, for an `ACTIVE` run of its beneficiary under its
///   profile revision, workspace and activation, on that run's `LAUNCHING`
///   intent -- an intent no approval has spent; the database counts it, and
///   the use that reaches the total ends the grant `EXHAUSTED`. A use is
///   never updated or deleted: no refund.
/// * An approval use on an intent a grant has spent is refused: one
///   invocation, one authority.
pub(super) const SCHEMA_V17: &str = r"
CREATE TABLE standing_grant (
    grant_id                TEXT    PRIMARY KEY CHECK (length(grant_id) = 64
                                                       AND grant_id NOT GLOB '*[^0-9a-f]*'),
    beneficiary             TEXT    NOT NULL CHECK (length(beneficiary) BETWEEN 5 AND 14
                                                    AND substr(beneficiary, 1, 4) = 'uid:'
                                                    AND substr(beneficiary, 5) NOT GLOB '*[^0-9]*'),
    granted_by              TEXT    NOT NULL CHECK (length(granted_by) BETWEEN 5 AND 14
                                                    AND substr(granted_by, 1, 4) = 'uid:'
                                                    AND substr(granted_by, 5) NOT GLOB '*[^0-9]*'),
    channel                 TEXT    NOT NULL CHECK (channel = 'APPROVER_ENDPOINT'),
    assurance               TEXT    NOT NULL CHECK (assurance = 'A2'),
    presence_sha256         TEXT    NOT NULL CHECK (length(presence_sha256) = 64
                                                    AND presence_sha256 NOT GLOB '*[^0-9a-f]*'),
    agent_profile           TEXT    NOT NULL CHECK (length(agent_profile) BETWEEN 1 AND 64),
    agent_profile_revision  INTEGER NOT NULL CHECK (agent_profile_revision >= 1),
    workspace_id            TEXT    NOT NULL REFERENCES workspace(workspace_id) ON DELETE RESTRICT,
    rule_id                 TEXT    NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
    scope                   TEXT    NOT NULL CHECK (scope = 'executable_and_argv'),
    predicate_schema        TEXT    NOT NULL CHECK (predicate_schema =
                                                    'direwolf.standing_grant.predicate.v1'),
    predicate_sha256        TEXT    NOT NULL CHECK (length(predicate_sha256) = 64
                                                    AND predicate_sha256 NOT GLOB '*[^0-9a-f]*'),
    predicate               BLOB    NOT NULL CHECK (length(predicate) BETWEEN 2 AND 16384),
    max_taint               TEXT    NOT NULL CHECK (max_taint IN ('NONE', 'LOCAL_UNVERIFIED')),
    interactive_only        INTEGER NOT NULL CHECK (interactive_only IN (0, 1)),
    activation_id           INTEGER NOT NULL REFERENCES activation(id) ON DELETE RESTRICT,
    policy_revision         TEXT    NOT NULL REFERENCES policy_revision(revision)
                                             ON DELETE RESTRICT,
    created_ms              INTEGER NOT NULL CHECK (created_ms >= 0),
    not_after_ms            INTEGER NOT NULL CHECK (not_after_ms > created_ms
                                                    AND not_after_ms - created_ms <= 7776000000),
    max_uses_total          INTEGER CHECK (max_uses_total IS NULL
                                           OR max_uses_total BETWEEN 1 AND 10000),
    max_uses_per_day        INTEGER CHECK (max_uses_per_day IS NULL
                                           OR max_uses_per_day BETWEEN 1 AND 1000),
    uses                    INTEGER NOT NULL CHECK (uses >= 0
                                                    AND (max_uses_total IS NULL
                                                         OR uses <= max_uses_total)),
    state                   TEXT    NOT NULL CHECK (state IN ('OPEN', 'EXHAUSTED', 'EXPIRED',
                                                              'REVOKED', 'POLICY_INVALIDATED')),
    ended_ms                INTEGER,
    ended_reason            TEXT    CHECK (ended_reason IS NULL
                                           OR (length(ended_reason) BETWEEN 1 AND 64
                                               AND ended_reason NOT GLOB '*[^A-Z0-9_]*')),
    revoked_by              TEXT    CHECK (revoked_by IS NULL
                                           OR (length(revoked_by) BETWEEN 5 AND 14
                                               AND substr(revoked_by, 1, 4) = 'uid:'
                                               AND substr(revoked_by, 5) NOT GLOB '*[^0-9]*')),
    CHECK (beneficiary != granted_by),
    CHECK (max_uses_per_day IS NULL OR max_uses_total IS NULL
           OR max_uses_per_day <= max_uses_total),
    CHECK ((state = 'OPEN') = (ended_ms IS NULL)),
    CHECK ((state = 'OPEN') = (ended_reason IS NULL)),
    CHECK ((state = 'REVOKED') = (revoked_by IS NOT NULL)),
    CHECK (state != 'EXHAUSTED' OR (max_uses_total IS NOT NULL AND uses = max_uses_total)),
    CHECK (state != 'EXPIRED' OR ended_ms >= not_after_ms),
    FOREIGN KEY (agent_profile, agent_profile_revision)
        REFERENCES agent_profile(name, revision) ON DELETE RESTRICT
) STRICT;
CREATE INDEX standing_grant_by_beneficiary ON standing_grant(beneficiary, agent_profile,
    agent_profile_revision, workspace_id, rule_id, state);
CREATE INDEX standing_grant_by_activation ON standing_grant(activation_id, state);
CREATE INDEX standing_grant_by_grantor ON standing_grant(granted_by, created_ms);
CREATE TRIGGER standing_grant_no_delete BEFORE DELETE ON standing_grant
BEGIN SELECT RAISE(ABORT, 'a standing grant is never deleted'); END;
CREATE TRIGGER standing_grant_fixed BEFORE UPDATE OF grant_id, beneficiary, granted_by, channel,
    assurance, presence_sha256, agent_profile, agent_profile_revision, workspace_id, rule_id,
    scope, predicate_schema, predicate_sha256, predicate, max_taint, interactive_only,
    activation_id, policy_revision, created_ms, not_after_ms, max_uses_total, max_uses_per_day
ON standing_grant
BEGIN SELECT RAISE(ABORT, 'a standing grant is immutable but for its uses and its end'); END;
CREATE TRIGGER standing_grant_created_open BEFORE INSERT ON standing_grant
WHEN NEW.uses != 0 OR NEW.state != 'OPEN' OR NEW.ended_ms IS NOT NULL
  OR NEW.ended_reason IS NOT NULL OR NEW.revoked_by IS NOT NULL
  OR NEW.activation_id IS NOT (SELECT max(id) FROM activation)
  OR NEW.policy_revision IS NOT (SELECT policy_revision FROM activation
                                 WHERE id = NEW.activation_id)
BEGIN SELECT RAISE(ABORT, 'a standing grant starts open and unused, under the active policy'); END;
CREATE TRIGGER standing_grant_uses_are_its_records BEFORE UPDATE OF uses ON standing_grant
WHEN NEW.uses != (SELECT count(*) FROM standing_grant_use WHERE grant_id = NEW.grant_id)
BEGIN SELECT RAISE(ABORT, 'a standing grant''s uses are its use records'); END;
CREATE TRIGGER standing_grant_ends_once BEFORE UPDATE OF state, ended_ms, ended_reason,
    revoked_by ON standing_grant
WHEN OLD.state != 'OPEN'
BEGIN SELECT RAISE(ABORT, 'a standing grant ends once'); END;

CREATE TABLE standing_grant_use (
    grant_id       TEXT    NOT NULL REFERENCES standing_grant(grant_id) ON DELETE RESTRICT,
    seq            INTEGER NOT NULL CHECK (seq BETWEEN 1 AND 10000),
    day            INTEGER NOT NULL CHECK (day >= 0),
    invocation_id  TEXT    NOT NULL UNIQUE REFERENCES workload(invocation_id) ON DELETE RESTRICT,
    run_id         TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    action_sha256  TEXT    NOT NULL CHECK (length(action_sha256) = 64
                                           AND action_sha256 NOT GLOB '*[^0-9a-f]*'),
    used_ms        INTEGER NOT NULL CHECK (used_ms >= 0),
    CHECK (day = used_ms / 86400000),
    PRIMARY KEY (grant_id, seq)
) STRICT;
CREATE INDEX standing_grant_use_by_day ON standing_grant_use(grant_id, day);
CREATE TRIGGER standing_grant_use_no_update BEFORE UPDATE ON standing_grant_use
BEGIN SELECT RAISE(ABORT, 'a standing grant use is immutable'); END;
CREATE TRIGGER standing_grant_use_no_delete BEFORE DELETE ON standing_grant_use
BEGIN SELECT RAISE(ABORT, 'a standing grant use is never deleted'); END;
CREATE TRIGGER standing_grant_use_spends_an_open_grant BEFORE INSERT ON standing_grant_use
WHEN NOT EXISTS (SELECT 1 FROM standing_grant g
                 JOIN run r ON r.run_id = NEW.run_id
                 JOIN session_workspace w ON w.session_id = r.session_id
                 WHERE g.grant_id = NEW.grant_id AND g.state = 'OPEN'
                 AND NEW.seq = g.uses + 1
                 AND NEW.used_ms >= g.created_ms AND NEW.used_ms < g.not_after_ms
                 AND r.state = 'ACTIVE' AND r.subject = g.beneficiary
                 AND r.agent_profile = g.agent_profile
                 AND r.agent_profile_revision = g.agent_profile_revision
                 AND r.activation_id = g.activation_id
                 AND w.workspace_id = g.workspace_id
                 AND (g.max_uses_per_day IS NULL
                      OR (SELECT count(*) FROM standing_grant_use u
                          WHERE u.grant_id = g.grant_id AND u.day = NEW.day)
                         < g.max_uses_per_day))
  OR NOT EXISTS (SELECT 1 FROM workload l WHERE l.invocation_id = NEW.invocation_id
                 AND l.run_id = NEW.run_id AND l.state = 'LAUNCHING')
  OR EXISTS (SELECT 1 FROM approval_use a WHERE a.invocation_id = NEW.invocation_id)
BEGIN SELECT RAISE(ABORT, 'a standing grant use spends an open grant of its beneficiary''s run, within its limits, once, on its intent'); END;
CREATE TRIGGER standing_grant_use_counts AFTER INSERT ON standing_grant_use
BEGIN
UPDATE standing_grant SET uses = uses + 1,
    state = CASE WHEN max_uses_total IS NOT NULL AND uses + 1 = max_uses_total
                 THEN 'EXHAUSTED' ELSE state END,
    ended_ms = CASE WHEN max_uses_total IS NOT NULL AND uses + 1 = max_uses_total
                    THEN NEW.used_ms ELSE ended_ms END,
    ended_reason = CASE WHEN max_uses_total IS NOT NULL AND uses + 1 = max_uses_total
                        THEN 'EXHAUSTED' ELSE ended_reason END
WHERE grant_id = NEW.grant_id;
END;
CREATE TRIGGER approval_use_not_on_a_grants_intent BEFORE INSERT ON approval_use
WHEN EXISTS (SELECT 1 FROM standing_grant_use WHERE invocation_id = NEW.invocation_id)
BEGIN SELECT RAISE(ABORT, 'an invocation spends one authority: a standing grant spent it'); END;
";

/// Schema version 18 (M6.5, ADR-0085, Proposed): the hierarchical budget
/// ledger -- a node per budget (a run's root, or a child reserved from a
/// parent), a line per node and dimension, and the journal of spends.
///
/// **The migration allocates nothing.** All three tables start empty: no
/// run of an older store is given a root, so none is refilled -- every run
/// an older store held is reaped by the start that migrates it, and a run
/// with no root fits no charge. Nothing of schema 17 changes.
///
/// What the database itself holds, beside what the ledger's Rust checks:
///
/// * **Conservation.** A line keeps its allocation `A` (immutable), its own
///   spends `S`, what its open children hold `C` and what its settled
///   children consumed `T`, each an integer of `0..=2^62-1`, and
///   `S + C + T <= A` -- written as subtractions of values no larger than
///   `A`, so no expression overflows into a `REAL`. The available balance
///   `A - S - C - T` is never stored.
/// * **The counts are the records.** `S` is the sum of the line's spends, `C`
///   the sum of its open children's allocations, `T` the sum of its settled
///   children's `S + T`; triggers write them and refuse any other value. A
///   spend is never updated or deleted: no refund.
/// * **Roots from admissions only.** A root is created `OPEN` for an
///   `ACTIVE` run at the instant it was admitted, one per run, and is never
///   settled.
/// * **Children from open parents only.** A child is created `OPEN` under an
///   `OPEN` parent of its own root and run, one level deeper, at most 3
///   levels below the root, with at most 8 open siblings and 64 nodes in its
///   tree; its lines open empty, each dimension its parent's; a parent's
///   available balance must cover them, or the insert is refused.
/// * **One settlement.** A child settles once, after every child of its own;
///   its parent's `C` and `T` are recomputed in the same statement. No node
///   is reopened, re-parented or deleted.
/// * **A spend on its intent.** A spend names an `OPEN` node of an `ACTIVE`
///   run, a dimension of its effect's kind, and that run's open intent: a
///   `net.http` hop in `INTENT`, a workload `LAUNCHING`.
pub(super) const SCHEMA_V18: &str = r"
CREATE TABLE budget_node (
    node_id          TEXT    PRIMARY KEY CHECK (length(node_id) = 64
                                                AND node_id NOT GLOB '*[^0-9a-f]*'),
    root_id          TEXT    NOT NULL REFERENCES budget_node(node_id) ON DELETE RESTRICT,
    parent_id        TEXT    REFERENCES budget_node(node_id) ON DELETE RESTRICT,
    run_id           TEXT    NOT NULL REFERENCES run(run_id) ON DELETE RESTRICT,
    depth            INTEGER NOT NULL CHECK (depth BETWEEN 0 AND 3),
    origin           TEXT    NOT NULL CHECK (origin IN ('ADMISSION', 'RESERVATION')),
    reservation_key  TEXT    CHECK (reservation_key IS NULL
                                    OR length(reservation_key) BETWEEN 1 AND 128),
    state            TEXT    NOT NULL CHECK (state IN ('OPEN', 'SETTLED')),
    created_ms       INTEGER NOT NULL CHECK (created_ms >= 0),
    settled_ms       INTEGER CHECK (settled_ms IS NULL OR settled_ms >= created_ms),
    CHECK ((parent_id IS NULL) = (depth = 0)),
    CHECK ((parent_id IS NULL) = (origin = 'ADMISSION')),
    CHECK ((parent_id IS NULL) = (root_id = node_id)),
    CHECK ((parent_id IS NULL) = (reservation_key IS NULL)),
    CHECK ((state = 'SETTLED') = (settled_ms IS NOT NULL)),
    CHECK (parent_id IS NOT NULL OR state = 'OPEN'),
    UNIQUE (parent_id, reservation_key)
) STRICT;
CREATE UNIQUE INDEX budget_one_root_per_run ON budget_node(run_id) WHERE parent_id IS NULL;
CREATE INDEX budget_node_children ON budget_node(parent_id, state);
CREATE INDEX budget_node_tree ON budget_node(root_id);
CREATE TRIGGER budget_node_no_delete BEFORE DELETE ON budget_node
BEGIN SELECT RAISE(ABORT, 'a budget is never deleted'); END;
CREATE TRIGGER budget_node_fixed BEFORE UPDATE OF node_id, root_id, parent_id, run_id, depth,
    origin, reservation_key, created_ms ON budget_node
BEGIN SELECT RAISE(ABORT, 'a budget is immutable but for its settlement'); END;
CREATE TRIGGER budget_root_admitted BEFORE INSERT ON budget_node
WHEN NEW.parent_id IS NULL AND (NEW.state != 'OPEN'
  OR NOT EXISTS (SELECT 1 FROM run r WHERE r.run_id = NEW.run_id AND r.state = 'ACTIVE'
                 AND r.admitted_ms = NEW.created_ms))
BEGIN SELECT RAISE(ABORT, 'a root budget is allocated with its run''s admission'); END;
CREATE TRIGGER budget_child_reserved BEFORE INSERT ON budget_node
WHEN NEW.parent_id IS NOT NULL AND (NEW.state != 'OPEN'
  OR NOT EXISTS (SELECT 1 FROM budget_node p JOIN run r ON r.run_id = p.run_id
                 WHERE p.node_id = NEW.parent_id AND p.state = 'OPEN'
                 AND p.root_id = NEW.root_id AND p.run_id = NEW.run_id
                 AND p.depth + 1 = NEW.depth AND r.state = 'ACTIVE')
  OR (SELECT count(*) FROM budget_node c WHERE c.parent_id = NEW.parent_id
      AND c.state = 'OPEN') >= 8
  OR (SELECT count(*) FROM budget_node t WHERE t.root_id = NEW.root_id) >= 64)
BEGIN SELECT RAISE(ABORT, 'a child budget is reserved from an open parent of its tree, within its bounds'); END;
CREATE TRIGGER budget_node_settles_once BEFORE UPDATE OF state, settled_ms ON budget_node
WHEN OLD.state != 'OPEN' OR NEW.state != 'SETTLED' OR NEW.parent_id IS NULL
  OR EXISTS (SELECT 1 FROM budget_node c WHERE c.parent_id = NEW.node_id AND c.state = 'OPEN')
BEGIN SELECT RAISE(ABORT, 'a child budget settles once, after its own children'); END;

CREATE TABLE budget_line (
    node_id    TEXT    NOT NULL REFERENCES budget_node(node_id) ON DELETE RESTRICT,
    dimension  TEXT    NOT NULL CHECK (dimension IN ('net_requests', 'net_bytes_out',
                                                     'net_bytes_in', 'workload_launches',
                                                     'workload_seconds')),
    allocated  INTEGER NOT NULL CHECK (allocated BETWEEN 0 AND 4611686018427387903),
    spent      INTEGER NOT NULL CHECK (spent BETWEEN 0 AND allocated),
    delegated  INTEGER NOT NULL CHECK (delegated BETWEEN 0 AND allocated - spent),
    consumed   INTEGER NOT NULL CHECK (consumed BETWEEN 0 AND allocated - spent - delegated),
    PRIMARY KEY (node_id, dimension)
) STRICT;
CREATE TRIGGER budget_line_no_delete BEFORE DELETE ON budget_line
BEGIN SELECT RAISE(ABORT, 'a budget line is never deleted'); END;
CREATE TRIGGER budget_line_fixed BEFORE UPDATE OF node_id, dimension, allocated ON budget_line
BEGIN SELECT RAISE(ABORT, 'a budget''s allocation is immutable'); END;
CREATE TRIGGER budget_line_opens_empty BEFORE INSERT ON budget_line
WHEN NEW.spent != 0 OR NEW.delegated != 0 OR NEW.consumed != 0
  OR NOT EXISTS (SELECT 1 FROM budget_node n WHERE n.node_id = NEW.node_id AND n.state = 'OPEN'
                 AND NOT EXISTS (SELECT 1 FROM budget_spend s WHERE s.node_id = n.node_id)
                 AND NOT EXISTS (SELECT 1 FROM budget_node c WHERE c.parent_id = n.node_id)
                 AND (n.parent_id IS NULL
                      OR EXISTS (SELECT 1 FROM budget_line pl WHERE pl.node_id = n.parent_id
                                 AND pl.dimension = NEW.dimension)))
BEGIN SELECT RAISE(ABORT, 'a budget line opens empty, with its node, of its parent''s dimensions'); END;
CREATE TRIGGER budget_line_reserved AFTER INSERT ON budget_line
WHEN (SELECT parent_id FROM budget_node WHERE node_id = NEW.node_id) IS NOT NULL
BEGIN
  UPDATE budget_line SET delegated = (
      SELECT coalesce(sum(c.allocated), 0) FROM budget_line c
      JOIN budget_node n ON n.node_id = c.node_id
      WHERE n.parent_id = budget_line.node_id AND n.state = 'OPEN'
      AND c.dimension = budget_line.dimension)
  WHERE node_id = (SELECT parent_id FROM budget_node WHERE node_id = NEW.node_id)
  AND dimension = NEW.dimension;
END;
CREATE TRIGGER budget_line_counts_are_its_records BEFORE UPDATE OF spent, delegated, consumed
ON budget_line
WHEN (SELECT state FROM budget_node WHERE node_id = NEW.node_id) != 'OPEN'
  OR NEW.spent != (SELECT coalesce(sum(s.amount), 0) FROM budget_spend s
                   WHERE s.node_id = NEW.node_id AND s.dimension = NEW.dimension)
  OR NEW.delegated != (SELECT coalesce(sum(c.allocated), 0) FROM budget_line c
                       JOIN budget_node n ON n.node_id = c.node_id
                       WHERE n.parent_id = NEW.node_id AND n.state = 'OPEN'
                       AND c.dimension = NEW.dimension)
  OR NEW.consumed != (SELECT coalesce(sum(c.spent + c.consumed), 0) FROM budget_line c
                      JOIN budget_node n ON n.node_id = c.node_id
                      WHERE n.parent_id = NEW.node_id AND n.state = 'SETTLED'
                      AND c.dimension = NEW.dimension)
BEGIN SELECT RAISE(ABORT, 'a budget line''s counts are its records'); END;
CREATE TRIGGER budget_node_settled AFTER UPDATE OF state ON budget_node
WHEN NEW.state = 'SETTLED'
BEGIN
  UPDATE budget_line SET
    delegated = (SELECT coalesce(sum(c.allocated), 0) FROM budget_line c
                 JOIN budget_node n ON n.node_id = c.node_id
                 WHERE n.parent_id = budget_line.node_id AND n.state = 'OPEN'
                 AND c.dimension = budget_line.dimension),
    consumed = (SELECT coalesce(sum(c.spent + c.consumed), 0) FROM budget_line c
                JOIN budget_node n ON n.node_id = c.node_id
                WHERE n.parent_id = budget_line.node_id AND n.state = 'SETTLED'
                AND c.dimension = budget_line.dimension)
  WHERE node_id = NEW.parent_id;
END;

CREATE TABLE budget_spend (
    node_id        TEXT    NOT NULL,
    dimension      TEXT    NOT NULL,
    source         TEXT    NOT NULL CHECK (source IN ('NET_HOP', 'WORKLOAD')),
    invocation_id  TEXT    NOT NULL CHECK (length(invocation_id) BETWEEN 1 AND 64),
    hop            INTEGER NOT NULL,
    amount         INTEGER NOT NULL CHECK (amount BETWEEN 1 AND 4611686018427387903),
    spent_ms       INTEGER NOT NULL CHECK (spent_ms >= 0),
    PRIMARY KEY (source, invocation_id, hop, dimension),
    FOREIGN KEY (node_id, dimension) REFERENCES budget_line(node_id, dimension)
        ON DELETE RESTRICT,
    CHECK ((source = 'NET_HOP' AND hop BETWEEN 1 AND 6
            AND dimension IN ('net_requests', 'net_bytes_out', 'net_bytes_in'))
           OR (source = 'WORKLOAD' AND hop = 0
               AND dimension IN ('workload_launches', 'workload_seconds')))
) STRICT;
CREATE INDEX budget_spend_by_line ON budget_spend(node_id, dimension);
CREATE TRIGGER budget_spend_no_update BEFORE UPDATE ON budget_spend
BEGIN SELECT RAISE(ABORT, 'a budget spend is immutable'); END;
CREATE TRIGGER budget_spend_no_delete BEFORE DELETE ON budget_spend
BEGIN SELECT RAISE(ABORT, 'a budget spend is never deleted'); END;
CREATE TRIGGER budget_spend_on_its_intent BEFORE INSERT ON budget_spend
WHEN NOT EXISTS (SELECT 1 FROM budget_node n JOIN run r ON r.run_id = n.run_id
                 WHERE n.node_id = NEW.node_id AND n.state = 'OPEN' AND r.state = 'ACTIVE')
  OR (NEW.source = 'WORKLOAD'
      AND NOT EXISTS (SELECT 1 FROM workload w JOIN budget_node n ON n.node_id = NEW.node_id
                      WHERE w.invocation_id = NEW.invocation_id AND w.run_id = n.run_id
                      AND w.state = 'LAUNCHING'))
  OR (NEW.source = 'NET_HOP'
      AND NOT EXISTS (SELECT 1 FROM net_hop h JOIN budget_node n ON n.node_id = NEW.node_id
                      WHERE h.invocation_id = NEW.invocation_id AND h.hop = NEW.hop
                      AND h.run_id = n.run_id AND h.state = 'INTENT'))
BEGIN SELECT RAISE(ABORT, 'a budget spend is charged to an open budget of an active run, on its open intent'); END;
CREATE TRIGGER budget_spend_counts AFTER INSERT ON budget_spend
BEGIN
  UPDATE budget_line SET spent = spent + NEW.amount
  WHERE node_id = NEW.node_id AND dimension = NEW.dimension;
END;
";

/// Schema version 19 (M6.5.1, ADR-0085, Proposed): the ledger's three new
/// dimensions -- a workload's authorised capture capacity and a
/// `PROXY_ONLY` environment's upload and download allowances -- and the
/// environment's preparation as a spend's source.
///
/// * **The environment records its allowance.** A `PROXY_ONLY` environment
///   inserted from now on holds the upload and download allowance its proxy
///   is delegated, immutable; a `NO_NETWORK` one holds none. An environment
///   of an older store keeps `NULL`: no allowance is invented for it.
/// * **A node records its contract.** `contract` is the ledger's contract a
///   node was allocated under: `18` for every node an older store held,
///   `19` for every node allocated from now on (a trigger refuses any
///   other), and never changed.
/// * **Eight dimensions.** `budget_line` and `budget_spend` are rebuilt --
///   their `CHECK`s name the dimensions and the sources -- by copying every
///   row out, recreating both tables, copying every row back before any
///   trigger exists, then recreating the triggers: no row, count or
///   allocation changes. Every node an older store held gets a line of each
///   new dimension allocated **zero**: no admitted run is given capacity it
///   was never allocated, and no historical capture or proxy use is
///   reconstructed.
/// * **A spend's environment.** A `PROXY_ENVIRONMENT` spend names the
///   environment it was charged for (`environment_id`, a foreign key) and
///   no invocation; every other spend names its invocation and no
///   environment. One spend per intent, hop and dimension, or per
///   environment and dimension.
/// * **A spend at its bound.** A spend is accepted only on its effect's
///   open intent of its node's run, at exactly the bound that intent's
///   record holds: a workload's launch `1`, its `wall_clock_s`, its
///   `2 * stream_limit`; a hop's request `1`, its `charge_out`, its
///   `charge_in`; a `PREPARING` `PROXY_ONLY` environment's two allowances.
///   An intent's existence does not admit an arbitrary amount.
pub(super) const SCHEMA_V19: &str = r"
ALTER TABLE environment ADD COLUMN egress_upload_bytes INTEGER
    CHECK (egress_upload_bytes IS NULL
           OR (network = 'PROXY_ONLY' AND egress_upload_bytes BETWEEN 1 AND 17179869184));
ALTER TABLE environment ADD COLUMN egress_download_bytes INTEGER
    CHECK (egress_download_bytes IS NULL
           OR (network = 'PROXY_ONLY' AND egress_download_bytes BETWEEN 1 AND 17179869184));
CREATE TRIGGER environment_allowance_recorded BEFORE INSERT ON environment
WHEN (NEW.network = 'PROXY_ONLY') != (NEW.egress_upload_bytes IS NOT NULL)
  OR (NEW.network = 'PROXY_ONLY') != (NEW.egress_download_bytes IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'a PROXY_ONLY environment records the allowance its proxy is delegated, and no other does'); END;
CREATE TRIGGER environment_allowance_fixed BEFORE UPDATE OF egress_upload_bytes,
    egress_download_bytes ON environment
BEGIN SELECT RAISE(ABORT, 'an environment''s delegated allowance is fixed'); END;

ALTER TABLE budget_node ADD COLUMN contract INTEGER NOT NULL DEFAULT 18
    CHECK (contract IN (18, 19));
CREATE TRIGGER budget_node_contract BEFORE INSERT ON budget_node
WHEN NEW.contract != 19
BEGIN SELECT RAISE(ABORT, 'a budget is allocated under this build''s contract'); END;
CREATE TRIGGER budget_node_contract_fixed BEFORE UPDATE OF contract ON budget_node
BEGIN SELECT RAISE(ABORT, 'a budget''s contract is fixed'); END;

CREATE TEMP TABLE budget_line_18 AS
    SELECT node_id, dimension, allocated, spent, delegated, consumed FROM budget_line;
CREATE TEMP TABLE budget_spend_18 AS
    SELECT node_id, dimension, source, invocation_id, hop, amount, spent_ms FROM budget_spend;
DROP TABLE budget_spend;
DROP TABLE budget_line;

CREATE TABLE budget_line (
    node_id    TEXT    NOT NULL REFERENCES budget_node(node_id) ON DELETE RESTRICT,
    dimension  TEXT    NOT NULL CHECK (dimension IN ('net_requests', 'net_bytes_out',
                                                     'net_bytes_in', 'workload_launches',
                                                     'workload_seconds', 'process_output_bytes',
                                                     'proxy_bytes_out', 'proxy_bytes_in')),
    allocated  INTEGER NOT NULL CHECK (allocated BETWEEN 0 AND 4611686018427387903),
    spent      INTEGER NOT NULL CHECK (spent BETWEEN 0 AND allocated),
    delegated  INTEGER NOT NULL CHECK (delegated BETWEEN 0 AND allocated - spent),
    consumed   INTEGER NOT NULL CHECK (consumed BETWEEN 0 AND allocated - spent - delegated),
    PRIMARY KEY (node_id, dimension)
) STRICT;
INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed)
    SELECT node_id, dimension, allocated, spent, delegated, consumed FROM temp.budget_line_18;
INSERT INTO budget_line (node_id, dimension, allocated, spent, delegated, consumed)
    SELECT n.node_id, d.dimension, 0, 0, 0, 0 FROM budget_node n
    CROSS JOIN (SELECT 'process_output_bytes' AS dimension UNION ALL SELECT 'proxy_bytes_out'
                UNION ALL SELECT 'proxy_bytes_in') d;

CREATE TABLE budget_spend (
    node_id         TEXT    NOT NULL,
    dimension       TEXT    NOT NULL,
    source          TEXT    NOT NULL CHECK (source IN ('NET_HOP', 'WORKLOAD',
                                                       'PROXY_ENVIRONMENT')),
    invocation_id   TEXT    CHECK (invocation_id IS NULL
                                   OR length(invocation_id) BETWEEN 1 AND 64),
    hop             INTEGER NOT NULL,
    environment_id  TEXT    REFERENCES environment(environment_id) ON DELETE RESTRICT,
    amount          INTEGER NOT NULL CHECK (amount BETWEEN 1 AND 4611686018427387903),
    spent_ms        INTEGER NOT NULL CHECK (spent_ms >= 0),
    FOREIGN KEY (node_id, dimension) REFERENCES budget_line(node_id, dimension)
        ON DELETE RESTRICT,
    CHECK ((source = 'PROXY_ENVIRONMENT') = (environment_id IS NOT NULL)),
    CHECK ((source = 'PROXY_ENVIRONMENT') = (invocation_id IS NULL)),
    CHECK ((source = 'NET_HOP' AND hop BETWEEN 1 AND 6
            AND dimension IN ('net_requests', 'net_bytes_out', 'net_bytes_in'))
           OR (source = 'WORKLOAD' AND hop = 0
               AND dimension IN ('workload_launches', 'workload_seconds',
                                 'process_output_bytes'))
           OR (source = 'PROXY_ENVIRONMENT' AND hop = 0
               AND dimension IN ('proxy_bytes_out', 'proxy_bytes_in')))
) STRICT;
INSERT INTO budget_spend (node_id, dimension, source, invocation_id, hop, environment_id,
                          amount, spent_ms)
    SELECT node_id, dimension, source, invocation_id, hop, NULL, amount, spent_ms
    FROM temp.budget_spend_18;
DROP TABLE temp.budget_spend_18;
DROP TABLE temp.budget_line_18;

CREATE TRIGGER budget_line_no_delete BEFORE DELETE ON budget_line
BEGIN SELECT RAISE(ABORT, 'a budget line is never deleted'); END;
-- schema 19
CREATE TRIGGER budget_line_fixed BEFORE UPDATE OF node_id, dimension, allocated ON budget_line
BEGIN SELECT RAISE(ABORT, 'a budget''s allocation is immutable'); END;
-- schema 19
CREATE TRIGGER budget_line_opens_empty BEFORE INSERT ON budget_line
WHEN NEW.spent != 0 OR NEW.delegated != 0 OR NEW.consumed != 0
  OR NOT EXISTS (SELECT 1 FROM budget_node n WHERE n.node_id = NEW.node_id AND n.state = 'OPEN'
                 AND NOT EXISTS (SELECT 1 FROM budget_spend s WHERE s.node_id = n.node_id)
                 AND NOT EXISTS (SELECT 1 FROM budget_node c WHERE c.parent_id = n.node_id)
                 AND (n.parent_id IS NULL
                      OR EXISTS (SELECT 1 FROM budget_line pl WHERE pl.node_id = n.parent_id
                                 AND pl.dimension = NEW.dimension)))
BEGIN SELECT RAISE(ABORT, 'a budget line opens empty, with its node, of its parent''s dimensions'); END;
-- schema 19
CREATE TRIGGER budget_line_reserved AFTER INSERT ON budget_line
WHEN (SELECT parent_id FROM budget_node WHERE node_id = NEW.node_id) IS NOT NULL
BEGIN
  UPDATE budget_line SET delegated = (
      SELECT coalesce(sum(c.allocated), 0) FROM budget_line c
      JOIN budget_node n ON n.node_id = c.node_id
      WHERE n.parent_id = budget_line.node_id AND n.state = 'OPEN'
      AND c.dimension = budget_line.dimension)
  WHERE node_id = (SELECT parent_id FROM budget_node WHERE node_id = NEW.node_id)
  AND dimension = NEW.dimension;
END;
-- schema 19
CREATE TRIGGER budget_line_counts_are_its_records BEFORE UPDATE OF spent, delegated, consumed
ON budget_line
WHEN (SELECT state FROM budget_node WHERE node_id = NEW.node_id) != 'OPEN'
  OR NEW.spent != (SELECT coalesce(sum(s.amount), 0) FROM budget_spend s
                   WHERE s.node_id = NEW.node_id AND s.dimension = NEW.dimension)
  OR NEW.delegated != (SELECT coalesce(sum(c.allocated), 0) FROM budget_line c
                       JOIN budget_node n ON n.node_id = c.node_id
                       WHERE n.parent_id = NEW.node_id AND n.state = 'OPEN'
                       AND c.dimension = NEW.dimension)
  OR NEW.consumed != (SELECT coalesce(sum(c.spent + c.consumed), 0) FROM budget_line c
                      JOIN budget_node n ON n.node_id = c.node_id
                      WHERE n.parent_id = NEW.node_id AND n.state = 'SETTLED'
                      AND c.dimension = NEW.dimension)
BEGIN SELECT RAISE(ABORT, 'a budget line''s counts are its records'); END;
-- schema 19

CREATE UNIQUE INDEX budget_spend_once_per_intent
    ON budget_spend(source, invocation_id, hop, dimension) WHERE invocation_id IS NOT NULL;
CREATE UNIQUE INDEX budget_spend_once_per_environment
    ON budget_spend(environment_id, dimension) WHERE environment_id IS NOT NULL;
CREATE INDEX budget_spend_by_line ON budget_spend(node_id, dimension);
CREATE TRIGGER budget_spend_no_update BEFORE UPDATE ON budget_spend
BEGIN SELECT RAISE(ABORT, 'a budget spend is immutable'); END;
-- schema 19
CREATE TRIGGER budget_spend_no_delete BEFORE DELETE ON budget_spend
BEGIN SELECT RAISE(ABORT, 'a budget spend is never deleted'); END;
-- schema 19
CREATE TRIGGER budget_spend_on_its_intent BEFORE INSERT ON budget_spend
WHEN NOT EXISTS (SELECT 1 FROM budget_node n JOIN run r ON r.run_id = n.run_id
                 WHERE n.node_id = NEW.node_id AND n.state = 'OPEN' AND r.state = 'ACTIVE')
  OR (NEW.source = 'WORKLOAD'
      AND NOT EXISTS (SELECT 1 FROM workload w JOIN budget_node n ON n.node_id = NEW.node_id
                      WHERE w.invocation_id = NEW.invocation_id AND w.run_id = n.run_id
                      AND w.state = 'LAUNCHING'
                      AND NEW.amount = CASE NEW.dimension
                          WHEN 'workload_launches' THEN 1
                          WHEN 'workload_seconds' THEN w.wall_clock_s
                          WHEN 'process_output_bytes' THEN 2 * w.stream_limit END))
  OR (NEW.source = 'NET_HOP'
      AND NOT EXISTS (SELECT 1 FROM net_hop h JOIN budget_node n ON n.node_id = NEW.node_id
                      WHERE h.invocation_id = NEW.invocation_id AND h.hop = NEW.hop
                      AND h.run_id = n.run_id AND h.state = 'INTENT'
                      AND NEW.amount = CASE NEW.dimension
                          WHEN 'net_requests' THEN 1
                          WHEN 'net_bytes_out' THEN h.charge_out
                          WHEN 'net_bytes_in' THEN h.charge_in END))
  OR (NEW.source = 'PROXY_ENVIRONMENT'
      AND NOT EXISTS (SELECT 1 FROM environment e JOIN budget_node n ON n.node_id = NEW.node_id
                      WHERE e.environment_id = NEW.environment_id AND e.run_id = n.run_id
                      AND e.state = 'PREPARING' AND e.network = 'PROXY_ONLY'
                      AND NEW.amount = CASE NEW.dimension
                          WHEN 'proxy_bytes_out' THEN e.egress_upload_bytes
                          WHEN 'proxy_bytes_in' THEN e.egress_download_bytes END))
BEGIN SELECT RAISE(ABORT, 'a budget spend is charged to an open budget of an active run, on its open intent, at its bound'); END;
-- schema 19
CREATE TRIGGER budget_spend_counts AFTER INSERT ON budget_spend
BEGIN
  UPDATE budget_line SET spent = spent + NEW.amount
  WHERE node_id = NEW.node_id AND dimension = NEW.dimension;
END;
-- schema 19
";

/// One step from a version to the next.
#[derive(Debug, Clone, Copy)]
pub(super) struct Migration {
    /// The version this step produces.
    pub(super) to: i64,
    /// Its DDL. Static text.
    pub(super) sql: &'static str,
}

/// Every migration this build knows, in order. Version 0 is "no schema".
pub(super) const MIGRATIONS: &[Migration] = &[
    Migration {
        to: 1,
        sql: SCHEMA_V1,
    },
    Migration {
        to: 2,
        sql: SCHEMA_V2,
    },
    Migration {
        to: 3,
        sql: SCHEMA_V3,
    },
    Migration {
        to: 4,
        sql: SCHEMA_V4,
    },
    Migration {
        to: 5,
        sql: SCHEMA_V5,
    },
    Migration {
        to: 6,
        sql: SCHEMA_V6,
    },
    Migration {
        to: 7,
        sql: SCHEMA_V7,
    },
    Migration {
        to: 8,
        sql: SCHEMA_V8,
    },
    Migration {
        to: 9,
        sql: SCHEMA_V9,
    },
    Migration {
        to: 10,
        sql: SCHEMA_V10,
    },
    Migration {
        to: 11,
        sql: SCHEMA_V11,
    },
    Migration {
        to: 12,
        sql: SCHEMA_V12,
    },
    Migration {
        to: 13,
        sql: SCHEMA_V13,
    },
    Migration {
        to: 14,
        sql: SCHEMA_V14,
    },
    Migration {
        to: 15,
        sql: SCHEMA_V15,
    },
    Migration {
        to: 16,
        sql: SCHEMA_V16,
    },
    Migration {
        to: 17,
        sql: SCHEMA_V17,
    },
    Migration {
        to: 18,
        sql: SCHEMA_V18,
    },
    Migration {
        to: 19,
        sql: SCHEMA_V19,
    },
];

/// What an opened file turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// An empty database: no id, no version, no objects.
    Empty,
    /// A DireWolf store at an older version.
    Older(i64),
    /// A DireWolf store at this build's version.
    Current,
}

/// Why a file cannot be used as this build's store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ShapeError {
    /// Not a DireWolf store.
    Foreign,
    /// Written by a newer build.
    Future(i64),
    /// A DireWolf id with a version that no build ever wrote.
    Malformed(String),
}

/// Read the id, the version and the object count, and decide.
pub(super) fn classify(conn: &Connection) -> rusqlite::Result<Result<Shape, ShapeError>> {
    let id: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let objects: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
        [],
        |row| row.get(0),
    )?;
    Ok(decide(id, version, objects))
}

fn decide(id: i64, version: i64, objects: i64) -> Result<Shape, ShapeError> {
    if id == 0 && version == 0 {
        return if objects == 0 {
            Ok(Shape::Empty)
        } else {
            Err(ShapeError::Foreign)
        };
    }
    if id != APPLICATION_ID {
        return Err(ShapeError::Foreign);
    }
    if version > CURRENT_VERSION {
        return Err(ShapeError::Future(version));
    }
    if version == CURRENT_VERSION {
        return Ok(Shape::Current);
    }
    if version < 1 {
        return Err(ShapeError::Malformed(format!(
            "a DireWolf application id with schema version {version}"
        )));
    }
    Ok(Shape::Older(version))
}

/// Apply every migration after `from`, inside the caller's transaction, and
/// stamp the result. The caller commits or, on any error, rolls back — so a
/// failed migration leaves the store exactly as it was.
pub(super) fn migrate(
    tx: &Connection,
    from: i64,
    migrations: &[Migration],
) -> rusqlite::Result<i64> {
    let mut version = from;
    for step in migrations.iter().filter(|m| m.to > from) {
        tx.execute_batch(step.sql)?;
        version = step.to;
    }
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", version)?;
    Ok(version)
}

/// A schema object: `(type, name, tbl_name, sql)`.
type Object = (String, String, String, Option<String>);

fn objects(conn: &Connection) -> rusqlite::Result<Vec<Object>> {
    let mut statement = conn.prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema \
         WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY type, name",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    rows.collect()
}

/// Compare a store's schema with the one this build's DDL produces, object by
/// object and byte by byte. Returns a description of the first difference.
pub(super) fn verify_exact(conn: &Connection) -> rusqlite::Result<Result<(), String>> {
    let reference = Connection::open_in_memory()?;
    for step in MIGRATIONS {
        reference.execute_batch(step.sql)?;
    }
    let expected = objects(&reference)?;
    let found = objects(conn)?;
    for object in &expected {
        if !found.contains(object) {
            return Ok(Err(format!(
                "the {} `{}` is missing or differs from this build's definition",
                object.0, object.1
            )));
        }
    }
    for object in &found {
        if !expected.contains(object) {
            return Ok(Err(format!(
                "the {} `{}` is not part of this build's schema",
                object.0, object.1
            )));
        }
    }
    Ok(Ok(()))
}

/// `PRAGMA quick_check`: `Ok(Ok(()))` when SQLite reports exactly `ok`.
pub(super) fn quick_check(conn: &Connection) -> rusqlite::Result<Result<(), String>> {
    let mut statement = conn.prepare("PRAGMA quick_check")?;
    let rows: Vec<String> = statement
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if rows.len() == 1 && rows.first().map(String::as_str) == Some("ok") {
        Ok(Ok(()))
    } else {
        Ok(Err(rows.join("; ")))
    }
}

/// `PRAGMA foreign_key_check`: `Ok(Ok(()))` when no row violates a foreign key.
pub(super) fn foreign_key_check(conn: &Connection) -> rusqlite::Result<Result<(), String>> {
    let mut statement = conn.prepare("PRAGMA foreign_key_check")?;
    let violations: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    if violations.is_empty() {
        Ok(Ok(()))
    } else {
        Ok(Err(format!(
            "foreign key violations in: {}",
            violations.join(", ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        APPLICATION_ID, CURRENT_VERSION, MIGRATIONS, Migration, SCHEMA_V1, SCHEMA_V2, SCHEMA_V3,
        SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11,
        SCHEMA_V12, SCHEMA_V13, SCHEMA_V14, SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18,
        SCHEMA_V19, Shape, ShapeError, decide, migrate, verify_exact,
    };
    use rusqlite::Connection;

    #[test]
    fn every_shape_of_file_is_decided_and_only_an_empty_one_is_created() {
        assert_eq!(decide(0, 0, 0), Ok(Shape::Empty));
        assert_eq!(
            decide(0, 0, 3),
            Err(ShapeError::Foreign),
            "someone's tables"
        );
        assert_eq!(
            decide(7, 1, 3),
            Err(ShapeError::Foreign),
            "another program's id"
        );
        assert_eq!(
            decide(APPLICATION_ID, CURRENT_VERSION, 30),
            Ok(Shape::Current)
        );
        assert_eq!(
            decide(APPLICATION_ID, CURRENT_VERSION + 1, 30),
            Err(ShapeError::Future(CURRENT_VERSION + 1))
        );
        assert!(matches!(
            decide(APPLICATION_ID, 0, 30),
            Err(ShapeError::Malformed(_))
        ));
        assert!(matches!(
            decide(APPLICATION_ID, -1, 30),
            Err(ShapeError::Malformed(_))
        ));
    }

    #[test]
    fn the_schema_is_strict_and_verifies_against_itself() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            unreachable!("a transaction")
        };
        assert_eq!(migrate(&tx, 0, MIGRATIONS).ok(), Some(CURRENT_VERSION));
        assert!(tx.commit().is_ok());
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        // STRICT: a text in an integer column is refused, not coerced.
        let refused = conn.execute(
            "INSERT INTO workspace (workspace_id, sensitivity, installed_ms) VALUES ('w', 'high', 0)",
            [],
        );
        assert!(refused.is_err(), "STRICT tables must refuse a coercion");
    }

    #[test]
    fn a_dropped_trigger_is_a_malformed_store() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        assert!(conn.execute_batch(SCHEMA_V1).is_ok());
        assert!(conn.execute_batch(SCHEMA_V2).is_ok());
        assert!(conn.execute_batch(SCHEMA_V3).is_ok());
        assert!(conn.execute_batch(SCHEMA_V4).is_ok());
        assert!(conn.execute_batch(SCHEMA_V5).is_ok());
        assert!(conn.execute_batch(SCHEMA_V6).is_ok());
        assert!(conn.execute_batch(SCHEMA_V7).is_ok());
        assert!(conn.execute_batch(SCHEMA_V8).is_ok());
        assert!(conn.execute_batch(SCHEMA_V9).is_ok());
        assert!(conn.execute_batch(SCHEMA_V10).is_ok());
        assert!(conn.execute_batch(SCHEMA_V11).is_ok());
        assert!(conn.execute_batch(SCHEMA_V12).is_ok());
        assert!(conn.execute_batch(SCHEMA_V13).is_ok());
        assert!(conn.execute_batch(SCHEMA_V14).is_ok());
        assert!(conn.execute_batch(SCHEMA_V15).is_ok());
        assert!(conn.execute_batch(SCHEMA_V16).is_ok());
        assert!(conn.execute_batch(SCHEMA_V17).is_ok());
        assert!(conn.execute_batch(SCHEMA_V18).is_ok());
        assert!(conn.execute_batch(SCHEMA_V19).is_ok());
        assert!(
            conn.execute_batch("DROP TRIGGER run_never_resurrects")
                .is_ok()
        );
        let Ok(Err(why)) = verify_exact(&conn) else {
            unreachable!("a dropped trigger must be detected")
        };
        assert!(why.contains("run_never_resurrects"), "{why}");
    }

    #[test]
    fn an_extra_object_is_a_malformed_store() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        assert!(conn.execute_batch(SCHEMA_V1).is_ok());
        assert!(conn.execute_batch(SCHEMA_V2).is_ok());
        assert!(conn.execute_batch(SCHEMA_V3).is_ok());
        assert!(conn.execute_batch(SCHEMA_V4).is_ok());
        assert!(conn.execute_batch(SCHEMA_V5).is_ok());
        assert!(conn.execute_batch(SCHEMA_V6).is_ok());
        assert!(conn.execute_batch(SCHEMA_V7).is_ok());
        assert!(conn.execute_batch(SCHEMA_V8).is_ok());
        assert!(conn.execute_batch(SCHEMA_V9).is_ok());
        assert!(conn.execute_batch(SCHEMA_V10).is_ok());
        assert!(conn.execute_batch(SCHEMA_V11).is_ok());
        assert!(conn.execute_batch(SCHEMA_V12).is_ok());
        assert!(conn.execute_batch(SCHEMA_V13).is_ok());
        assert!(conn.execute_batch(SCHEMA_V14).is_ok());
        assert!(conn.execute_batch(SCHEMA_V15).is_ok());
        assert!(conn.execute_batch(SCHEMA_V16).is_ok());
        assert!(conn.execute_batch(SCHEMA_V17).is_ok());
        assert!(conn.execute_batch(SCHEMA_V18).is_ok());
        assert!(conn.execute_batch(SCHEMA_V19).is_ok());
        assert!(
            conn.execute_batch("CREATE TABLE backdoor (x INTEGER)")
                .is_ok()
        );
        let Ok(Err(why)) = verify_exact(&conn) else {
            unreachable!("an extra table must be detected")
        };
        assert!(why.contains("backdoor"), "{why}");
    }

    #[test]
    fn a_failed_migration_rolls_back_completely() {
        // A future step that fails half way: the schema, the version and the
        // application id must all be exactly what they were before it began.
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert!(migrate(&tx, 0, MIGRATIONS).is_ok());
            assert!(tx.commit().is_ok());
        }
        let mut failing = MIGRATIONS.to_vec();
        failing.push(Migration {
            to: CURRENT_VERSION + 1,
            sql: "CREATE TABLE added_by_the_future (x INTEGER) STRICT; \
                  THIS IS NOT SQL;",
        });
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert!(
                migrate(&tx, CURRENT_VERSION, &failing).is_err(),
                "the step must fail"
            );
            // Dropped without commit: rolled back.
        }
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(version, CURRENT_VERSION, "the version did not move");
        assert_eq!(
            verify_exact(&conn).ok(),
            Some(Ok(())),
            "no half-applied table"
        );
    }

    #[test]
    fn a_version_one_store_migrates_to_the_current_schema_exactly() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Some(first) = MIGRATIONS.first() else {
            unreachable!("version 1 exists")
        };
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 0, &[*first]).ok(), Some(1));
            assert!(tx.commit().is_ok());
        }
        assert!(
            matches!(verify_exact(&conn), Ok(Err(_))),
            "a v1 store is not a v2 store"
        );
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 1, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
    }

    /// A store at exactly `version`, foreign keys off: the rows these tests
    /// insert name runs that do not exist. Foreign keys are the store's
    /// configuration (`db::configure` turns them on), not what they measure.
    fn store_at(version: i64) -> Connection {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let steps: Vec<Migration> = MIGRATIONS
            .iter()
            .copied()
            .filter(|m| m.to <= version)
            .collect();
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 0, &steps).ok(), Some(version));
            assert!(tx.commit().is_ok());
        }
        assert!(conn.pragma_update(None, "foreign_keys", false).is_ok());
        conn
    }

    #[test]
    fn an_invocation_intent_is_fixed_and_ends_exactly_once() {
        // The version-3 rules, which the version-4 table keeps.
        let conn = store_at(3);
        let insert = |id: &str, path: &str, count: i64, state: &str| {
            conn.execute(
                "INSERT INTO tool_invocation (invocation_id, run_id, tool, canonical_path, \
                 byte_count, object_device, object_inode, incarnation, state, failure, \
                 bytes_returned, intent_ms, ended_ms) \
                 VALUES (?1, 'run_x', 'fs.read', ?2, ?3, '2049', '12', 1, ?4, NULL, NULL, 0, NULL)",
                rusqlite::params![id, path, count, state],
            )
        };
        let id = "inv_01M24BB8G3E0A851TRWE3M8FZF";
        assert!(insert(id, "/workspace/a", 4, "INTENT").is_ok());
        for (bad_id, path, count, state) in [
            ("inv_short", "/workspace/a", 4, "INTENT"),
            (
                "cap_01M24BB8G3E0A851TRWE3M8FZG",
                "/workspace/a",
                4,
                "INTENT",
            ),
            ("inv_01M24BB8G3E0A851TRWE3M8FZG", "/etc/passwd", 4, "INTENT"),
            (
                "inv_01M24BB8G3E0A851TRWE3M8FZG",
                "/workspace/a",
                0,
                "INTENT",
            ),
            (
                "inv_01M24BB8G3E0A851TRWE3M8FZG",
                "/workspace/a",
                262_145,
                "INTENT",
            ),
            (
                "inv_01M24BB8G3E0A851TRWE3M8FZG",
                "/workspace/a",
                4,
                "COMPLETED",
            ),
        ] {
            assert!(
                insert(bad_id, path, count, state).is_err(),
                "{bad_id} {path} {count} {state}"
            );
        }
        let ended = |sql: &str| conn.execute(sql, []);
        assert!(ended("UPDATE tool_invocation SET canonical_path = '/workspace/b'").is_err());
        assert!(ended("UPDATE tool_invocation SET object_inode = '13'").is_err());
        assert!(
            ended(
                "UPDATE tool_invocation SET state = 'COMPLETED', bytes_returned = 5, ended_ms = 1"
            )
            .is_err(),
            "more bytes than the bound"
        );
        assert!(
            ended(
                "UPDATE tool_invocation SET state = 'COMPLETED', bytes_returned = 4, ended_ms = 1"
            )
            .is_ok()
        );
        assert!(
            ended("UPDATE tool_invocation SET state = 'INTERRUPTED', bytes_returned = NULL, ended_ms = 2")
                .is_err(),
            "an ended invocation ends once"
        );
        assert!(ended("DELETE FROM tool_invocation").is_err());
    }

    /// A version-3 invocation: `(n, state, failure, bytes returned, ended)`.
    type V3Row<'a> = (u8, &'a str, Option<&'a str>, Option<i64>, Option<i64>);

    /// An invocation id, the `n`th.
    fn inv(n: u8) -> String {
        format!("inv_01M24BB8G3E0A851TRWE3M8FZ{}", char::from(b'A' + n))
    }

    /// Every version-4 invocation row, spelled out.
    fn v4_rows(conn: &Connection) -> Vec<String> {
        let Ok(mut statement) = conn.prepare(
            "SELECT invocation_id, tool, retry_class, object_state, state, failure, completion, \
             content_bytes, ended_ms FROM tool_invocation ORDER BY invocation_id",
        ) else {
            unreachable!("the version-4 table")
        };
        let Ok(rows) = statement
            .query_map([], |row| {
                let text = |i| row.get::<_, String>(i);
                Ok(format!(
                    "{} {} {} {} {} {:?} {:?} {:?} {:?}",
                    text(0)?,
                    text(1)?,
                    text(2)?,
                    text(3)?,
                    text(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                ))
            })
            .and_then(Iterator::collect::<rusqlite::Result<Vec<String>>>)
        else {
            unreachable!("the rows read back")
        };
        rows
    }

    #[test]
    fn a_version_three_store_migrates_with_every_invocation_it_holds() {
        let conn = store_at(3);
        let rows: [V3Row<'_>; 4] = [
            (0, "INTENT", None, None, None),
            (1, "COMPLETED", None, Some(3), Some(1)),
            (2, "FAILED", Some("OBJECT_CHANGED"), None, Some(1)),
            (3, "INTERRUPTED", None, None, Some(2)),
        ];
        for (n, state, failure, bytes, ended) in rows {
            let inserted = conn.execute(
                "INSERT INTO tool_invocation (invocation_id, run_id, tool, canonical_path, \
                 byte_count, object_device, object_inode, incarnation, state, failure, \
                 bytes_returned, intent_ms, ended_ms) VALUES (?1, 'run_x', 'fs.read', \
                 '/workspace/a', 4, '2049', '12', 1, ?2, ?3, ?4, 0, ?5)",
                rusqlite::params![inv(n), state, failure, bytes, ended],
            );
            assert!(inserted.is_ok(), "{n}");
        }
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            let four: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 4).collect();
            assert_eq!(migrate(&tx, 3, &four).ok(), Some(4));
            assert!(tx.commit().is_ok());
        }
        let head = |n: u8| format!("{} fs.read RETRY_SAFE EXISTING", inv(n));
        assert_eq!(
            v4_rows(&conn),
            [
                format!("{} INTENT None None None None", head(0)),
                format!("{} COMPLETED None Some(\"READ\") Some(3) Some(1)", head(1)),
                format!(
                    "{} FAILED Some(\"OBJECT_CHANGED\") None None Some(1)",
                    head(2)
                ),
                format!("{} INTERRUPTED None None None Some(2)", head(3)),
            ]
        );
        // The old table, its index and its triggers are gone, and the new
        // triggers hold.
        let old: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE sql LIKE '%tool_invocation_v3%'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(-1);
        assert_eq!(old, 0);
        let end = |state: &str| {
            conn.execute(
                "UPDATE tool_invocation SET state = ?2, ended_ms = 3 WHERE invocation_id = ?1",
                [inv(0), state.to_owned()],
            )
        };
        assert!(end("UNKNOWN").is_err(), "a read is never UNKNOWN");
        assert!(end("INTERRUPTED").is_ok());
        assert!(conn.execute("DELETE FROM tool_invocation", []).is_err());
    }

    /// Insert an open version-4 invocation.
    fn v4_insert(
        conn: &Connection,
        n: u8,
        (tool, class, object): (&str, &str, &str),
        destination: Option<&str>,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO tool_invocation (invocation_id, run_id, tool, retry_class, \
             canonical_path, object_state, object_device, object_inode, destination_path, \
             destination_device, destination_inode, byte_count, incarnation, state, failure, \
             completion, content_bytes, intent_ms, ended_ms) VALUES (?1, 'run_x', ?2, ?3, \
             '/workspace/a', ?4, '2049', '12', ?5, ?6, ?6, 4, 1, 'INTENT', NULL, NULL, NULL, \
             0, NULL)",
            rusqlite::params![
                inv(n),
                tool,
                class,
                object,
                destination,
                destination.map(|_| "7")
            ],
        )
    }

    /// A version-4 store holding an open write (vacant), move, delete and
    /// patch: invocations 0 to 3.
    fn v4_with_four() -> Connection {
        let conn = store_at(4);
        let dest = Some("/workspace/b");
        for (n, row, destination) in [
            (0, ("fs.write", "RETRY_SAFE", "VACANT"), None),
            (1, ("fs.move", "NON_RETRYABLE", "EXISTING"), dest),
            (2, ("fs.delete", "NON_RETRYABLE", "EXISTING"), None),
            (3, ("fs.patch", "RETRY_SAFE", "EXISTING"), None),
        ] {
            assert!(v4_insert(&conn, n, row, destination).is_ok(), "{n}");
        }
        conn
    }

    #[test]
    fn the_retry_class_and_the_target_are_bound_to_the_tool() {
        let conn = v4_with_four();
        let dest = Some("/workspace/b");
        for (n, row, destination, why) in [
            (
                4,
                ("fs.move", "RETRY_SAFE", "EXISTING"),
                dest,
                "a move is never retry-safe",
            ),
            (
                5,
                ("fs.delete", "RETRY_SAFE", "EXISTING"),
                None,
                "a delete is never retry-safe",
            ),
            (
                6,
                ("fs.write", "NON_RETRYABLE", "EXISTING"),
                None,
                "a write is retry-safe",
            ),
            (
                7,
                ("fs.delete", "NON_RETRYABLE", "VACANT"),
                None,
                "only a write creates",
            ),
            (
                8,
                ("fs.move", "NON_RETRYABLE", "EXISTING"),
                None,
                "a move has a destination",
            ),
            (
                9,
                ("fs.write", "RETRY_SAFE", "EXISTING"),
                dest,
                "only a move has one",
            ),
            (
                10,
                ("fs.move", "NON_RETRYABLE", "EXISTING"),
                Some("/workspace"),
                "never the root",
            ),
            (
                11,
                ("fs.mkdir", "RETRY_SAFE", "EXISTING"),
                None,
                "no such tool",
            ),
        ] {
            assert!(v4_insert(&conn, n, row, destination).is_err(), "{why}");
        }
    }

    #[test]
    fn an_ending_is_bound_to_the_tool_and_written_once() {
        let conn = v4_with_four();
        // `(state, failure, completion, content_bytes)`, all bound: the SQL is
        // static (TX006).
        let end = |n: u8,
                   (state, failure, completion, bytes): (
            &str,
            Option<&str>,
            Option<&str>,
            Option<i64>,
        )| {
            conn.execute(
                "UPDATE tool_invocation SET state = ?2, failure = ?3, completion = ?4,                  content_bytes = ?5, ended_ms = 1 WHERE invocation_id = ?1",
                rusqlite::params![inv(n), state, failure, completion, bytes],
            )
        };
        let completed = |class, bytes| ("COMPLETED", None, Some(class), Some(bytes));
        let failed = |why| ("FAILED", Some(why), None, None);
        assert!(
            end(3, ("INTERRUPTED", None, None, None)).is_err(),
            "a patch has an effect"
        );
        assert!(
            end(3, completed("MOVED", 4)).is_err(),
            "not a patch's completion"
        );
        assert!(end(3, completed("APPLIED", 5)).is_err(), "over the bound");
        assert!(end(3, completed("ALREADY_APPLIED", 0)).is_ok());
        assert!(end(1, ("UNKNOWN", None, None, None)).is_ok());
        assert!(
            end(1, completed("MOVED", 0)).is_err(),
            "an unknown outcome is never rewritten"
        );
        assert!(end(2, failed("DIRECTORY_NOT_EMPTY")).is_ok());
        assert!(
            end(0, failed("OUTCOME_UNKNOWN")).is_err(),
            "unknown is a state, not a failure"
        );
    }

    #[test]
    fn a_tool_key_names_one_invocation_for_ever() {
        let conn = v4_with_four();
        let key = |key: &str, n: u8| {
            conn.execute(
                "INSERT INTO tool_idempotency (subject, session_id, idempotency_key, \
                 request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', ?1, \
                 ?2, ?3, 0)",
                rusqlite::params![key, "ab".repeat(32), inv(n)],
            )
        };
        assert!(key("k1", 0).is_ok());
        assert!(key("k1", 1).is_err(), "a key names one invocation");
        assert!(key("k2", 0).is_err(), "an invocation has one key");
        assert!(
            conn.execute("UPDATE tool_idempotency SET idempotency_key = 'k3'", [])
                .is_err()
        );
        assert!(conn.execute("DELETE FROM tool_idempotency", []).is_err());
    }

    /// A version-5 store holding one launch intent — `process.exec`,
    /// invocation 0, process `prc(0)` — and its `LAUNCHING` process row.
    fn prc(n: u8) -> String {
        format!("prc_01M24BB8G3E0A851TRWE3M8FZ{}", char::from(b'A' + n))
    }

    fn process_intent(
        conn: &Connection,
        n: u8,
        (tool, class, process): (&str, &str, &str),
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO process_invocation (invocation_id, run_id, tool, retry_class, \
             process_id, incarnation, state, failure, completion, output_bytes, intent_ms, \
             ended_ms) VALUES (?1, 'run_x', ?2, ?3, ?4, 1, 'INTENT', NULL, NULL, NULL, 0, NULL)",
            rusqlite::params![inv(n), tool, class, process],
        )
    }

    fn process_row(conn: &Connection, n: u8, run: &str, state: &str) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO tool_process (process_id, launch_invocation_id, run_id, \
             executable_path, executable_sha256, executable_device, executable_inode, cwd_path, \
             arg_count, argv_sha256, argv_safety, environment, stream_limit, broker_generation, \
             state, exit_code, signal, timed_out, created_ms, updated_ms) VALUES (?1, ?2, ?3, \
             '/usr/bin/git', ?4, '2049', '77', '/workspace', 1, ?4, 'SAFE', 'BASE', 131072, NULL, \
             ?5, NULL, NULL, 0, 0, 0)",
            rusqlite::params![prc(n), inv(n), run, "ab".repeat(32), state],
        )
    }

    fn v5_with_a_launch() -> Connection {
        let conn = store_at(5);
        assert!(process_intent(&conn, 0, ("process.exec", "NON_RETRYABLE", &prc(0))).is_ok());
        assert!(process_row(&conn, 0, "run_x", "LAUNCHING").is_ok());
        conn
    }

    #[test]
    fn a_version_four_store_migrates_to_the_current_version_and_keeps_its_filesystem_ledger() {
        let conn = v4_with_four();
        let before = v4_rows(&conn);
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 4, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        assert_eq!(
            verify_exact(&conn).ok(),
            Some(Ok(())),
            "exactly the current version"
        );
        assert_eq!(v4_rows(&conn), before, "the filesystem ledger is untouched");
    }

    #[test]
    fn a_version_five_store_migrates_to_six_keeping_its_ledgers_and_its_withheld_reasons() {
        // M4e (ADR-0046 §20): v6 adds the secret tables and widens
        // run_withheld's reasons by rebuilding the table. A v5 store's rows
        // survive, in one transaction; the new tables start empty.
        let conn = v5_with_a_launch();
        let withheld = conn.execute(
            "INSERT INTO run_withheld (run_id, ordinal, capability, reason) \
             VALUES ('run_x', 0, 'process.exec:/usr/bin/git', 'NEEDS_EXECUTABLE_IDENTITY')",
            [],
        );
        assert_eq!(withheld.ok(), Some(1));
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        let before = (
            count("SELECT count(*) FROM process_invocation"),
            count("SELECT count(*) FROM tool_process"),
            count("SELECT count(*) FROM run_withheld"),
        );
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 5, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 6) };
        assert_eq!(
            verify_exact(&conn).ok(),
            Some(Ok(())),
            "exactly the current version"
        );
        let after = (
            count("SELECT count(*) FROM process_invocation"),
            count("SELECT count(*) FROM tool_process"),
            count("SELECT count(*) FROM run_withheld"),
        );
        assert_eq!(after, before, "every v5 row survives");
        for sql in [
            "SELECT count(*) FROM secret_revision",
            "SELECT count(*) FROM secret_run_binding",
            "SELECT count(*) FROM secret_injection",
            "SELECT count(*) FROM secret_use",
        ] {
            assert_eq!(count(sql), Some(0), "{sql}");
        }
        // The widened reason is accepted now; an unknown one still is not.
        let secret = conn.execute(
            "INSERT INTO run_withheld (run_id, ordinal, capability, reason) \
             VALUES ('run_x', 1, 'secret.use:api-token', 'NEEDS_CONFIGURED_SECRET')",
            [],
        );
        assert_eq!(secret.ok(), Some(1));
        let unknown = conn.execute(
            "INSERT INTO run_withheld (run_id, ordinal, capability, reason) \
             VALUES ('run_x', 2, 'secret.use:x', 'NEEDS_A_VALUE')",
            [],
        );
        assert!(unknown.is_err());
        // The rebuilt table keeps its immutability.
        assert!(conn.execute("DELETE FROM run_withheld", []).is_err());
    }

    #[test]
    fn a_process_intent_binds_its_class_its_process_and_its_run() {
        let conn = v5_with_a_launch();
        for (n, row, why) in [
            (
                1,
                ("process.exec", "RETRY_SAFE", prc(1)),
                "a launch is never retry-safe",
            ),
            (
                2,
                ("process.kill", "RETRY_SAFE", prc(0)),
                "a kill is never retry-safe",
            ),
            (
                3,
                ("process.status", "NON_RETRYABLE", prc(0)),
                "a status is retry-safe",
            ),
            (
                4,
                ("process.spawn", "NON_RETRYABLE", prc(4)),
                "no such tool",
            ),
            (
                5,
                ("process.exec", "NON_RETRYABLE", prc(0)),
                "a launch names a new process",
            ),
            (
                6,
                ("process.status", "RETRY_SAFE", prc(6)),
                "a status names a known process",
            ),
            (
                7,
                ("process.kill", "NON_RETRYABLE", "pid_1234".to_owned()),
                "a handle, never a pid",
            ),
        ] {
            assert!(
                process_intent(&conn, n, (row.0, row.1, &row.2)).is_err(),
                "{why}"
            );
        }
        assert!(process_intent(&conn, 8, ("process.status", "RETRY_SAFE", &prc(0))).is_ok());
        assert!(process_intent(&conn, 9, ("process.kill", "NON_RETRYABLE", &prc(0))).is_ok());
        // Another run's process is not this run's to observe.
        let other = conn.execute(
            "INSERT INTO process_invocation (invocation_id, run_id, tool, retry_class, \
             process_id, incarnation, state, intent_ms) VALUES (?1, 'run_y', 'process.status', \
             'RETRY_SAFE', ?2, 1, 'INTENT', 0)",
            rusqlite::params![inv(10), prc(0)],
        );
        assert!(other.is_err(), "a status names a process of its own run");
    }

    #[test]
    fn a_process_is_recorded_by_its_own_launch_and_moves_only_forward() {
        let conn = v5_with_a_launch();
        assert!(
            process_row(&conn, 0, "run_x", "LAUNCHING").is_err(),
            "one process per launch"
        );
        assert!(process_intent(&conn, 1, ("process.status", "RETRY_SAFE", &prc(0))).is_ok());
        assert!(
            process_row(&conn, 1, "run_x", "LAUNCHING").is_err(),
            "a status intent records no process"
        );
        let update = |sql: &str| conn.execute(sql, []);
        assert!(update("UPDATE tool_process SET executable_sha256 = '00'").is_err());
        assert!(update("UPDATE tool_process SET argv_sha256 = argv_sha256").is_err());
        assert!(
            update("UPDATE tool_process SET state = 'RUNNING'").is_err(),
            "a running process has a generation"
        );
        let generation = "0123456789abcdef0123456789abcdef";
        assert!(
            conn.execute(
                "UPDATE tool_process SET state = 'RUNNING', broker_generation = ?1",
                [generation],
            )
            .is_ok()
        );
        assert!(
            update(
                "UPDATE tool_process SET broker_generation = 'ffffffffffffffffffffffffffffffff'"
            )
            .is_err(),
            "the generation is written once"
        );
        assert!(
            update("UPDATE tool_process SET state = 'LAUNCHING', broker_generation = NULL")
                .is_err()
        );
        assert!(update("UPDATE tool_process SET state = 'EXITED', exit_code = 3").is_ok());
        assert!(
            update("UPDATE tool_process SET exit_code = 4").is_err(),
            "it ends once"
        );
        assert!(update("UPDATE tool_process SET state = 'RUNNING', exit_code = NULL").is_err());
        assert!(update("DELETE FROM tool_process").is_err());
    }

    #[test]
    fn a_process_ending_is_bound_to_its_tool_and_written_once() {
        let conn = v5_with_a_launch();
        assert!(process_intent(&conn, 1, ("process.status", "RETRY_SAFE", &prc(0))).is_ok());
        let end = |n: u8,
                   (state, failure, completion, bytes): (
            &str,
            Option<&str>,
            Option<&str>,
            Option<i64>,
        )| {
            conn.execute(
                "UPDATE process_invocation SET state = ?2, failure = ?3, completion = ?4, \
                 output_bytes = ?5, ended_ms = 1 WHERE invocation_id = ?1",
                rusqlite::params![inv(n), state, failure, completion, bytes],
            )
        };
        assert!(
            end(0, ("INTERRUPTED", None, None, None)).is_err(),
            "a launch has an effect"
        );
        assert!(
            end(1, ("UNKNOWN", None, None, None)).is_err(),
            "a status has none"
        );
        assert!(end(0, ("COMPLETED", None, Some("OBSERVED"), Some(0))).is_err());
        assert!(
            end(0, ("COMPLETED", None, Some("LAUNCHED"), Some(7))).is_err(),
            "no output"
        );
        assert!(end(1, ("COMPLETED", None, Some("OBSERVED"), Some(262_145))).is_err());
        assert!(end(1, ("COMPLETED", None, Some("OBSERVED"), Some(262_144))).is_ok());
        assert!(end(0, ("FAILED", Some("EXEC_FAILED"), None, None)).is_ok());
        assert!(
            end(0, ("UNKNOWN", None, None, None)).is_err(),
            "an ending is never rewritten"
        );
        assert!(conn.execute("DELETE FROM process_invocation", []).is_err());
    }

    #[test]
    fn an_idempotency_key_is_one_namespace_across_both_ledgers() {
        let conn = v5_with_a_launch();
        assert!(v4_insert(&conn, 5, ("fs.delete", "NON_RETRYABLE", "EXISTING"), None).is_ok());
        let bind = |table: &str, key: &str, n: u8| {
            let sql = match table {
                "tool" => {
                    "INSERT INTO tool_idempotency (subject, session_id, idempotency_key, \
                     request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', \
                     ?1, ?2, ?3, 0)"
                }
                _ => {
                    "INSERT INTO process_idempotency (subject, session_id, idempotency_key, \
                     request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', \
                     ?1, ?2, ?3, 0)"
                }
            };
            conn.execute(sql, rusqlite::params![key, "ab".repeat(32), inv(n)])
        };
        assert!(bind("process", "k1", 0).is_ok());
        assert!(
            bind("tool", "k1", 5).is_err(),
            "a process key is not free for a file"
        );
        assert!(bind("tool", "k2", 5).is_ok());
        assert!(bind("process", "k2", 0).is_err(), "and the reverse");
        assert!(
            conn.execute("UPDATE process_idempotency SET idempotency_key = 'k9'", [])
                .is_err()
        );
        assert!(conn.execute("DELETE FROM process_idempotency", []).is_err());
    }

    #[test]
    fn a_workspace_root_binding_is_immutable_and_bounded() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        assert!(conn.execute_batch(SCHEMA_V1).is_ok());
        assert!(conn.execute_batch(SCHEMA_V2).is_ok());
        assert!(
            conn.execute(
                "INSERT INTO workspace (workspace_id, sensitivity, installed_ms) VALUES ('w', 0, 0)",
                [],
            )
            .is_ok()
        );
        let insert = |path: &str, device: &str, inode: &str| {
            conn.execute(
                "INSERT INTO workspace_root (workspace_id, host_path, root_device, root_inode, \
                 birth_sec, birth_nsec, installed_ms) VALUES ('w', ?1, ?2, ?3, NULL, NULL, 0)",
                rusqlite::params![path, device, inode],
            )
        };
        assert!(insert("relative", "1", "2").is_err(), "not absolute");
        assert!(insert("/srv/w", "-1", "2").is_err(), "not a decimal u64");
        assert!(insert("/srv/w", "1", "18446744073709551615").is_ok());
        assert!(
            conn.execute("UPDATE workspace_root SET host_path = '/elsewhere'", [])
                .is_err(),
            "a binding is never re-pointed"
        );
        assert!(
            conn.execute("DELETE FROM workspace_root", []).is_err(),
            "a binding is never removed"
        );
    }

    const ENV: &str = "env_01M24BB8G3E0A851TRWE3M8FZF";

    fn environment(conn: &Connection, id: &str, run: &str, state: &str) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO environment (environment_id, run_id, profile, network, image, \
             probe_sha256, declared, measured, effective, container, state, failure, \
             incarnation, intent_ms, ended_ms) \
             VALUES (?1, ?2, 'OCI_STRICT', 'NO_NETWORK', ?3, ?4, \
             'CONTAINER_ISOLATION', NULL, NULL, NULL, ?5, NULL, 1, 0, NULL)",
            rusqlite::params![
                id,
                run,
                format!("sha256:{}", "a".repeat(64)),
                "b".repeat(64),
                state
            ],
        )
    }

    #[test]
    fn an_environment_moves_only_forward_and_a_run_has_one_live_one() {
        let conn = store_at(7);
        assert!(environment(&conn, ENV, "run_a", "PREPARING").is_ok());
        // A tag, a short digest, an unknown state, a second live environment
        // for the same run: refused by the store itself.
        let other = "env_01M24BB8G3E0A851TRWE3M8FZG";
        assert!(
            environment(&conn, other, "run_a", "PREPARING").is_err(),
            "one per run"
        );
        assert!(environment(&conn, other, "run_b", "RUNNING").is_err());
        assert!(
            conn.execute(
                "INSERT INTO environment (environment_id, run_id, profile, network, image, \
                 probe_sha256, declared, state, incarnation, intent_ms) VALUES \
                 ('env_01M24BB8G3E0A851TRWE3M8FZH', 'run_c', 'OCI_STRICT', \
                 'NO_NETWORK', 'alpine:3', ?1, 'NONE', 'PREPARING', 1, 0)",
                [&"b".repeat(64)],
            )
            .is_err(),
            "a tag is not an image"
        );
        let set = |sql: &str| conn.execute(sql, []);
        // READY needs a container and a level.
        assert!(set("UPDATE environment SET state = 'READY'").is_err());
        let container = "c".repeat(64);
        assert!(
            conn.execute(
                "UPDATE environment SET state = 'READY', container = ?1, \
                 measured = 'CONTAINER_ISOLATION', effective = 'CONTAINER_ISOLATION'",
                [&container],
            )
            .is_ok()
        );
        // Never back, never re-pointed, never re-specified.
        assert!(set("UPDATE environment SET state = 'PREPARING'").is_err());
        assert!(set("UPDATE environment SET container = 'dddd'").is_err());
        assert!(set("UPDATE environment SET image = 'x'").is_err());
        assert!(set("UPDATE environment SET network = 'PROXY_ONLY'").is_err());
        assert!(set("UPDATE environment SET state = 'DESTROYING'").is_ok());
        // While it is being destroyed, the run still has it.
        assert!(environment(&conn, other, "run_a", "PREPARING").is_err());
        assert!(set("UPDATE environment SET state = 'DESTROYED', ended_ms = 5").is_ok());
        // Final.
        assert!(set("UPDATE environment SET state = 'DESTROYING', ended_ms = NULL").is_err());
        assert!(set("DELETE FROM environment").is_err());
        // The run may have a new one now.
        assert!(environment(&conn, other, "run_a", "PREPARING").is_ok());
        assert!(
            set("UPDATE environment SET state = 'REFUSED', ended_ms = 6 WHERE environment_id = 'env_01M24BB8G3E0A851TRWE3M8FZG'")
                .is_err(),
            "a refusal names its failure"
        );
    }

    #[test]
    fn a_version_six_store_migrates_to_seven_with_no_environment() {
        let conn = store_at(6);
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 6, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 7) };
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let count: i64 = conn
            .query_row("SELECT count(*) FROM environment", [], |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(count, 0);
    }

    fn workload(
        conn: &Connection,
        (id, run, environment): (u8, &str, &str),
        key: &str,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO workload (invocation_id, run_id, environment_id, idempotency_key, \
             request_digest, executable_path, executable_sha256, arg_count, argv_sha256, \
             stream_limit, wall_clock_s, incarnation, state, intent_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, '/usr/bin/x', ?6, 0, ?7, 4096, 30, 1, 'LAUNCHING', 0)",
            rusqlite::params![
                inv(id),
                run,
                environment,
                key,
                "ab".repeat(32),
                "cd".repeat(32),
                "ef".repeat(32)
            ],
        )
    }

    #[test]
    fn a_version_eight_store_migrates_to_nine_and_a_workload_needs_its_ready_environment() {
        // M5d.1 (ADR-0052 §4): v9 adds the workload ledger. A v8 store's rows
        // survive and the new table starts empty.
        let conn = store_at(8);
        assert!(environment(&conn, ENV, "run_a", "PREPARING").is_ok());
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 8, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 9) };
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        assert_eq!(count("SELECT count(*) FROM environment"), Some(1));
        assert_eq!(count("SELECT count(*) FROM workload"), Some(0));
        // Static statements, the row they act on bound as a parameter.
        let on = |sql: &str, id: &str| conn.execute(sql, [id]);
        // Not READY, another run's, or unknown: no workload.
        assert!(
            workload(&conn, (0, "run_a", ENV), "k").is_err(),
            "preparing"
        );
        assert!(
            conn.execute(
                "UPDATE environment SET state = 'READY', container = ?1, \
                 effective = 'CONTAINER_ISOLATION'",
                ["c".repeat(64)],
            )
            .is_ok()
        );
        assert!(
            workload(&conn, (0, "run_b", ENV), "k").is_err(),
            "another run's"
        );
        assert!(
            workload(&conn, (0, "run_a", "env_01M24BB8G3E0A851TRWE3M8FZZ"), "k").is_err(),
            "no such environment"
        );
        assert!(workload(&conn, (0, "run_a", ENV), "k").is_ok());
        // One at a time per environment, one key per run.
        assert!(
            workload(&conn, (1, "run_a", ENV), "k2").is_err(),
            "one at a time"
        );
        let first = inv(0);
        assert!(
            on(
                "UPDATE workload SET state = 'COMPLETED', ending = 'EXITED', exit_code = 0, \
                 residue = 'PASS', stdout_bytes = 0, stderr_bytes = 0, output_truncated = 0, \
                 elapsed_ms = 5, ended_ms = 9 WHERE invocation_id = ?1",
                &first,
            )
            .is_ok()
        );
        assert!(
            workload(&conn, (1, "run_a", ENV), "k").is_err(),
            "the key is bound"
        );
        assert!(workload(&conn, (1, "run_a", ENV), "k2").is_ok());
        // It ends once; its intent never changes; it is never deleted.
        for bad in [
            "UPDATE workload SET state = 'UNKNOWN', failure = 'X' WHERE invocation_id = ?1",
            "UPDATE workload SET wall_clock_s = 600 WHERE invocation_id = ?1",
            "UPDATE workload SET argv_sha256 = '0000000000000000000000000000000000000000000000000000000000000000' \
             WHERE invocation_id = ?1",
            "DELETE FROM workload WHERE invocation_id = ?1",
        ] {
            assert!(on(bad, &first).is_err(), "{bad}");
        }
        // An ending fits its state: an exit code only for an exit, a signal
        // only for a kill, an ending a completion cannot have refused, a
        // failure with no reason refused.
        let second = inv(1);
        for bad in [
            "UPDATE workload SET state = 'COMPLETED', ending = 'KILLED', exit_code = 1, \
             residue = 'PASS', ended_ms = 9 WHERE invocation_id = ?1",
            "UPDATE workload SET state = 'COMPLETED', ending = 'EXITED', residue = 'PASS', \
             ended_ms = 9 WHERE invocation_id = ?1",
            "UPDATE workload SET state = 'COMPLETED', ending = 'UNOBSERVABLE', residue = 'PASS', \
             ended_ms = 9 WHERE invocation_id = ?1",
            "UPDATE workload SET state = 'COMPLETED', ending = 'EXITED', exit_code = 0, \
             ended_ms = 9 WHERE invocation_id = ?1",
            "UPDATE workload SET state = 'FAILED', ended_ms = 9 WHERE invocation_id = ?1",
            "UPDATE workload SET state = 'UNKNOWN', ended_ms = 9 WHERE invocation_id = ?1",
            "UPDATE workload SET state = 'FAILED', failure = 'X', ending = 'EXITED', \
             exit_code = 0, ended_ms = 9 WHERE invocation_id = ?1",
        ] {
            assert!(on(bad, &second).is_err(), "{bad}");
        }
        assert!(
            on(
                "UPDATE workload SET state = 'UNKNOWN', failure = 'WORKLOAD_UNCONFIRMED', \
                 ending = 'UNOBSERVABLE', residue = 'UNOBSERVABLE', ended_ms = 9 \
                 WHERE invocation_id = ?1",
                &second,
            )
            .is_ok()
        );
    }

    #[test]
    fn a_version_ten_store_migrates_to_eleven_and_links_a_workload_to_one_spawn_use() {
        // M5d.3 (ADR-0052 §7): v11 links a sandboxed workload to the spawn
        // injection it consumes. A v10 store's rows survive; the link table
        // starts empty.
        let conn = store_at(10);
        assert!(environment(&conn, ENV, "run_a", "PREPARING").is_ok());
        assert!(
            conn.execute(
                "UPDATE environment SET state = 'READY', container = ?1,                  effective = 'CONTAINER_ISOLATION'",
                ["c".repeat(64)],
            )
            .is_ok()
        );
        assert!(workload(&conn, (0, "run_a", ENV), "k0").is_ok());
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 10, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        assert_eq!(count("SELECT count(*) FROM workload"), Some(1));
        assert_eq!(count("SELECT count(*) FROM workload_secret"), Some(0));
        assert!(
            conn.execute(
                "INSERT INTO secret_revision (handle, revision, state, backend, metadata, \
                 metadata_sha256, recorded_ms) VALUES ('deploy-key', 1, 'CONFIGURED', \
                 'keychain', '{}', ?1, 0)",
                ["ab".repeat(32)],
            )
            .is_ok()
        );
        let injection = |n: u8, mode: &str, key: &str| {
            conn.execute(
                "INSERT INTO secret_injection (invocation_id, run_id, subject, session_id, \
                 idempotency_key, handle, revision, mode, consumer, incarnation, state, \
                 failure, intent_ms, ended_ms) VALUES (?1, 'run_a', 'uid:1000', 'ses_x', ?2, \
                 'deploy-key', 1, ?3, '/usr/bin/git@ab', 1, 'INTENT', NULL, 0, NULL)",
                rusqlite::params![inv(n), key, mode],
            )
        };
        let link = |workload: u8, injection: u8| {
            conn.execute(
                "INSERT INTO workload_secret (workload_invocation_id, injection_invocation_id, \
                 recorded_ms) VALUES (?1, ?2, 0)",
                [inv(workload), inv(injection)],
            )
        };
        assert!(injection(1, "fd_at_spawn", "a:secret").is_ok());
        assert!(injection(2, "egress", "b:1").is_ok());
        assert!(injection(3, "env_at_spawn", "c:secret").is_ok());
        // Only a spawn use, and only one per workload and per use.
        assert!(link(0, 2).is_err(), "an egress use is no workload's");
        assert!(link(0, 1).is_ok());
        assert!(link(0, 3).is_err(), "a second secret for one workload");
        // One launch at a time per environment: the first ends, then another.
        assert!(
            conn.execute(
                "UPDATE workload SET state = 'FAILED', failure = 'X', ended_ms = 9                  WHERE invocation_id = ?1",
                [inv(0)],
            )
            .is_ok()
        );
        assert!(workload(&conn, (4, "run_a", ENV), "k4").is_ok());
        assert!(link(4, 1).is_err(), "one use for two workloads");
        // Only at both intents: an ended use or workload links nothing.
        assert!(
            conn.execute(
                "UPDATE secret_injection SET state = 'UNKNOWN', ended_ms = 9 \
                 WHERE invocation_id = ?1",
                [inv(3)],
            )
            .is_ok()
        );
        assert!(link(4, 3).is_err(), "an ended use");
        // Fixed, never removed.
        for bad in [
            "UPDATE workload_secret SET recorded_ms = 1",
            "DELETE FROM workload_secret",
        ] {
            assert!(conn.execute(bad, []).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_version_nine_store_migrates_to_ten_one_namespace_and_one_image() {
        // M5d.2 (ADR-0052 §§2, 4): v10 joins a workload's key to the shared
        // namespace and binds a run to its image. A v9 store's rows survive;
        // the new tables start empty, and a run with no binding is unchanged.
        let conn = store_at(9);
        assert!(environment(&conn, ENV, "run_a", "PREPARING").is_ok());
        assert!(
            conn.execute(
                "UPDATE environment SET state = 'READY', container = ?1, \
                 effective = 'CONTAINER_ISOLATION'",
                ["c".repeat(64)],
            )
            .is_ok()
        );
        assert!(workload(&conn, (0, "run_a", ENV), "k0").is_ok());
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 9, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 10) };
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        assert_eq!(count("SELECT count(*) FROM workload"), Some(1));
        assert_eq!(count("SELECT count(*) FROM workload_idempotency"), Some(0));
        assert_eq!(count("SELECT count(*) FROM run_image"), Some(0));
        // One namespace: a workload's key is bound for every tool, and every
        // tool's for a workload.
        let bind = |table: &str, key: &str, n: u8| {
            let sql = format!(
                "INSERT INTO {table}_idempotency (subject, session_id, idempotency_key, \
                 request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', \
                 ?1, ?2, ?3, 0)"
            );
            conn.execute(&sql, rusqlite::params![key, "ab".repeat(32), inv(n)])
        };
        assert!(bind("workload", "w1", 0).is_ok());
        for table in ["tool", "process", "net"] {
            assert!(
                bind(table, "w1", 9).is_err(),
                "a workload's key is free for {table}"
            );
        }
        for (n, table) in [(1, "tool"), (2, "process"), (3, "net")] {
            let key = format!("{table}-key");
            assert!(bind(table, &key, n).is_ok(), "{table}");
            assert!(
                bind("workload", &key, 0).is_err(),
                "a {table} key is free for a workload"
            );
        }
        // Immutable, never deleted.
        for bad in [
            "UPDATE workload_idempotency SET request_digest = 'x'",
            "DELETE FROM workload_idempotency",
        ] {
            assert!(conn.execute(bad, []).is_err(), "{bad}");
        }
        // A run bound to one image runs no workload in an environment of
        // another; one bound to its environment's image does.
        let image = |digit: char| format!("sha256:{}", digit.to_string().repeat(64));
        let bound = |run: &str, digit: char| {
            conn.execute(
                "INSERT INTO run_image (run_id, image, manifest_sha256, recorded_ms) \
                 VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![run, image(digit), "ab".repeat(32)],
            )
        };
        let completed = |n: u8| {
            conn.execute(
                "UPDATE workload SET state = 'FAILED', failure = 'X', ended_ms = 9 \
                 WHERE invocation_id = ?1",
                [inv(n)],
            )
        };
        assert!(completed(0).is_ok());
        assert!(bound("run_a", '9').is_ok());
        assert!(
            workload(&conn, (4, "run_a", ENV), "k4").is_err(),
            "an environment of another image"
        );
        for bad in [
            "UPDATE run_image SET image = 'sha256:0'",
            "DELETE FROM run_image",
        ] {
            assert!(conn.execute(bad, []).is_err(), "{bad}");
        }
        // Another run, bound to its own environment's image: it runs.
        let own = "env_01M24BB8G3E0A851TRWE3M8FZH";
        assert!(environment(&conn, own, "run_c", "PREPARING").is_ok());
        assert!(
            conn.execute(
                "UPDATE environment SET state = 'READY', container = ?1,                  effective = 'CONTAINER_ISOLATION' WHERE environment_id = ?2",
                rusqlite::params!["d".repeat(64), own],
            )
            .is_ok()
        );
        assert!(bound("run_c", 'a').is_ok());
        assert!(workload(&conn, (5, "run_c", own), "k5").is_ok());
    }

    #[test]
    fn a_version_seven_store_migrates_to_eight_and_a_key_stays_one_namespace() {
        // M5c (ADR-0050 §11): v8 adds the net.http ledger. A v7 store's rows
        // survive and the new tables start empty; a key bound by a request is
        // not free for any other tool, and the reverse.
        let conn = store_at(7);
        assert!(environment(&conn, ENV, "run_a", "PREPARING").is_ok());
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 7, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 8) };
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        assert_eq!(count("SELECT count(*) FROM environment"), Some(1));
        for sql in [
            "SELECT count(*) FROM net_request",
            "SELECT count(*) FROM net_hop",
            "SELECT count(*) FROM net_idempotency",
        ] {
            assert_eq!(count(sql), Some(0), "{sql}");
        }
        let bind = |table: &str, key: &str, n: u8| {
            let sql = match table {
                "net" => {
                    "INSERT INTO net_idempotency (subject, session_id, idempotency_key, \
                     request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', \
                     ?1, ?2, ?3, 0)"
                }
                "tool" => {
                    "INSERT INTO tool_idempotency (subject, session_id, idempotency_key, \
                     request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', \
                     ?1, ?2, ?3, 0)"
                }
                _ => {
                    "INSERT INTO process_idempotency (subject, session_id, idempotency_key, \
                     request_digest, invocation_id, recorded_ms) VALUES ('uid:1000', 'ses_x', \
                     ?1, ?2, ?3, 0)"
                }
            };
            conn.execute(sql, rusqlite::params![key, "ab".repeat(32), inv(n)])
        };
        assert!(bind("net", "k1", 0).is_ok());
        assert!(
            bind("tool", "k1", 1).is_err(),
            "a request's key is not free for a file"
        );
        assert!(
            bind("process", "k1", 2).is_err(),
            "a request's key is not free for a process"
        );
        assert!(bind("tool", "k2", 3).is_ok());
        assert!(bind("process", "k3", 4).is_ok());
        assert!(
            bind("net", "k2", 5).is_err(),
            "a file's key is not free for a request"
        );
        assert!(
            bind("net", "k3", 6).is_err(),
            "a process's key is not free for a request"
        );
        assert!(bind("net", "k4", 7).is_ok());
    }

    #[test]
    fn a_version_twelve_store_migrates_to_thirteen_and_taint_rises_only_with_its_evidence() {
        // F-01 (ADR-0062, Proposed): v13 adds a workspace's taint marks and
        // each run's taint evidence. A v12 store's rows survive; a run whose
        // taint rose before has exactly one `BEFORE_EVIDENCE` row; nothing
        // new is updated or deleted; a run's taint rises only with the row
        // that says why, in order; and only a run holding external content
        // marks a workspace.
        let conn = store_at(12);
        let input = |run: &str, taint: i64| {
            conn.execute(
                "INSERT INTO run_policy_input (run_id, origin, taint, privacy, workspace_id, \
                 workspace_sensitivity) VALUES (?1, 'api', ?2, 'ANY', NULL, NULL)",
                rusqlite::params![run, taint],
            )
        };
        assert!(input("run_a", 2).is_ok());
        assert!(input("run_b", 0).is_ok());
        assert!(input("run_c", 1).is_ok());
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 12, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 13) };
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let text = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, String>(0)).ok();
        assert_eq!(
            text(
                "SELECT group_concat(run_id || ':' || from_taint || '>' || to_taint || ':' \
                 || basis, ' ') FROM (SELECT * FROM run_taint_evidence ORDER BY run_id)"
            )
            .as_deref(),
            Some("run_a:0>2:BEFORE_EVIDENCE run_c:0>1:BEFORE_EVIDENCE"),
            "one row for each run whose taint rose before"
        );
        let evidence = |run: &str, seq: i64, (from, to): (i64, i64), basis: &str| {
            let cause = if basis == "LOCAL_CONTENT" {
                "tool_result"
            } else {
                "root_exposed"
            };
            conn.execute(
                "INSERT INTO run_taint_evidence (run_id, seq, from_taint, to_taint, cause, \
                 basis, invocation_id, root_device, root_inode, sources, recorded_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, '7', '9', '{}', 1)",
                rusqlite::params![run, seq, from, to, cause, basis],
            )
        };
        let taint = |run: &str, to: i64| {
            conn.execute(
                "UPDATE run_policy_input SET taint = ?2 WHERE run_id = ?1",
                rusqlite::params![run, to],
            )
        };
        // No rise without its evidence.
        assert!(taint("run_b", 2).is_err(), "a rise with no evidence");
        // Out of order, from a taint the run does not have, or a local basis
        // for an external taint: refused.
        assert!(evidence("run_b", 2, (0, 2), "ORIGIN_BYTES").is_err());
        assert!(evidence("run_b", 1, (1, 2), "ORIGIN_BYTES").is_err());
        assert!(evidence("run_b", 1, (0, 2), "LOCAL_CONTENT").is_err());
        assert!(evidence("run_b", 1, (0, 1), "ORIGIN_BYTES").is_err());
        assert!(evidence("run_b", 1, (0, 2), "ORIGIN_BYTES").is_ok());
        assert!(
            taint("run_b", 1).is_err(),
            "not the taint the evidence says"
        );
        assert!(taint("run_b", 2).is_ok());
        // A receipt that adds to an external run's basis, without a rise.
        assert!(evidence("run_a", 2, (2, 2), "IN_FLIGHT").is_ok());
        assert!(
            evidence("run_c", 2, (1, 1), "LOCAL_CONTENT").is_err(),
            "a local receipt with no rise is not evidence"
        );
        // The workloads a possibility rested on: an `IN_FLIGHT` row's only.
        let in_flight = |run: &str, seq: i64| {
            conn.execute(
                "INSERT INTO run_taint_in_flight (run_id, seq, invocation_id) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![run, seq, inv(0)],
            )
        };
        assert!(in_flight("run_b", 1).is_err(), "not a possibility");
        assert!(in_flight("run_a", 2).is_ok());
        // Only a run holding external content marks a workspace.
        let mark = |run: &str, n: u8| {
            conn.execute(
                "INSERT INTO workspace_taint (root_device, root_inode, invocation_id, run_id, \
                 tool, recorded_ms) VALUES ('7', '9', ?1, ?2, 'fs.write', 1)",
                rusqlite::params![inv(n), run],
            )
        };
        assert!(mark("run_c", 1).is_err(), "a local run marks nothing");
        assert!(mark("run_b", 2).is_ok());
        assert!(mark("run_a", 3).is_ok());
        // Facts: never updated, never deleted; taint still never falls.
        for bad in [
            "UPDATE workspace_taint SET tool = 'fs.delete'",
            "DELETE FROM workspace_taint",
            "UPDATE run_taint_evidence SET basis = 'UNCERTAIN'",
            "DELETE FROM run_taint_evidence",
            "UPDATE run_taint_in_flight SET seq = 1",
            "DELETE FROM run_taint_in_flight",
            "UPDATE run_policy_input SET taint = 0 WHERE run_id = 'run_b'",
        ] {
            assert!(conn.execute(bad, []).is_err(), "{bad}");
        }
    }

    /// A session id the schema accepts: `ses_` and 26 characters.
    fn ses(c: char) -> String {
        format!("ses_{}", String::from(c).repeat(26))
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one migration, then every rule its version adds, in the order they apply"
    )]
    fn a_version_thirteen_store_migrates_to_fourteen_and_its_history_grants_nothing() {
        // F-18 (ADR-0063, Proposed): v14's ownership records start empty.
        // What a v13 store's history shows -- a lease holder, the subjects
        // of its runs, the profiles and workspaces they used, and where two
        // subjects met -- is copied once into `ownership_observation`; the
        // sessions it held are legacy, never their first acquirer's.
        let conn = store_at(13);
        let (a, b, c) = (ses('a'), ses('b'), ses('c'));
        let run = |id: &str, session: &str, subject: &str, profile: &str, ms: i64| {
            conn.execute(
                "INSERT INTO run (run_id, session_id, subject, epoch, agent_profile, \
                 agent_profile_revision, activation_id, state, admitted_ms, ended_ms) \
                 VALUES (?1, ?2, ?3, 1, ?4, 1, 1, 'REAPED', ?5, ?5)",
                rusqlite::params![id, session, subject, profile, ms],
            )
        };
        assert!(
            conn.execute_batch(&format!(
                "INSERT INTO workspace (workspace_id, sensitivity, installed_ms) VALUES ('ws', 1, 0);
                 INSERT INTO session_lease (session_id, epoch, state, holder_subject,
                     holder_incarnation, holder_connection, expires_ms)
                     VALUES ('{a}', 3, 'HELD', 'uid:1000', 1, 1, 99);
                 INSERT INTO session_lease (session_id, epoch, state) VALUES ('{b}', 7, 'RELEASED');
                 INSERT INTO session_workspace (session_id, workspace_id, bound_ms)
                     VALUES ('{c}', 'ws', 0);"
            ))
            .is_ok()
        );
        assert!(run("run_1", &a, "uid:1000", "researcher", 10).is_ok());
        assert!(run("run_2", &b, "uid:1000", "researcher", 20).is_ok());
        assert!(run("run_3", &b, "uid:2000", "coder", 30).is_ok());
        assert!(
            conn.execute(
                "INSERT INTO run_policy_input (run_id, origin, taint, privacy, workspace_id, \
                 workspace_sensitivity) VALUES ('run_3', 'api', 0, 'ANY', 'ws', 1)",
                [],
            )
            .is_ok()
        );
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 13, MIGRATIONS).ok(), Some(CURRENT_VERSION));
            assert!(tx.commit().is_ok());
        }
        const { assert!(CURRENT_VERSION >= 14) };
        assert_eq!(verify_exact(&conn).ok(), Some(Ok(())));
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        let text = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, String>(0)).ok();
        // Nothing is granted.
        for table in [
            "SELECT count(*) FROM session_owner",
            "SELECT count(*) FROM session_delegate",
            "SELECT count(*) FROM workspace_principal",
            "SELECT count(*) FROM profile_principal",
            "SELECT count(*) FROM workspace_root_share",
            "SELECT count(*) FROM ownership_revocation",
        ] {
            assert_eq!(count(table), Some(0), "{table}");
        }
        // Every session the store held is legacy; the bound one says where.
        assert_eq!(
            text(
                "SELECT group_concat(substr(session_id, 5, 1) || ':' || \
                 coalesce(workspace_id, '-'), ' ') FROM \
                 (SELECT * FROM legacy_session ORDER BY session_id)"
            )
            .as_deref(),
            Some("a:- b:- c:ws")
        );
        // What history showed, and where two subjects met.
        assert_eq!(
            text(
                "SELECT group_concat(resource_kind || '/' || resource || '/' || subject || '/' \
                 || source || '/' || occurrences || '/' || ambiguous, ' ') FROM \
                 (SELECT * FROM ownership_observation \
                  ORDER BY resource_kind, resource, subject, source)"
            )
            .map(|t| t.replace(&a, "A").replace(&b, "B")),
            Some(
                "PROFILE/coder/uid:2000/RUN_SUBJECT/1/0 \
                 PROFILE/researcher/uid:1000/RUN_SUBJECT/2/0 \
                 SESSION/A/uid:1000/LEASE_HOLDER/1/0 SESSION/A/uid:1000/RUN_SUBJECT/1/0 \
                 SESSION/B/uid:1000/RUN_SUBJECT/1/1 SESSION/B/uid:2000/RUN_SUBJECT/1/1 \
                 WORKSPACE/ws/uid:2000/RUN_SUBJECT/1/0"
                    .to_owned()
            )
        );
        // Both are closed: the migration named them, and nothing else may.
        assert!(
            conn.execute(
                "INSERT INTO legacy_session (session_id) VALUES (?1)",
                [ses('d')]
            )
            .is_err()
        );
        for bad in [
            "UPDATE legacy_session SET workspace_id = NULL",
            "DELETE FROM legacy_session",
            "INSERT INTO ownership_observation (resource_kind, resource, subject, source, \
             occurrences, ambiguous) VALUES ('SESSION', 'x', 'uid:1', 'RUN_SUBJECT', 1, 0)",
            "UPDATE ownership_observation SET ambiguous = 0",
            "DELETE FROM ownership_observation",
        ] {
            assert!(conn.execute(bad, []).is_err(), "{bad}");
        }
        let owner = |session: &str, subject: &str, basis: &str| {
            conn.execute(
                "INSERT INTO session_owner (session_id, subject, basis, recorded_ms) \
                 VALUES (?1, ?2, ?3, 5)",
                rusqlite::params![session, subject, basis],
            )
        };
        // A legacy session is never its first acquirer's; adoption is for
        // legacy sessions only; a new, unbound one with no lease row is.
        assert!(owner(&a, "uid:1000", "FIRST_ACQUIRER").is_err());
        assert!(owner(&ses('d'), "uid:1000", "ADOPTED").is_err());
        assert!(owner(&ses('d'), "uid:1000", "FIRST_ACQUIRER").is_ok());
        assert!(owner(&ses('e'), "root", "OPERATOR").is_err(), "a uid key");
        // A bound session's owner is a principal of its workspace.
        assert!(owner(&c, "uid:1000", "OPERATOR").is_err());
        let principal = |subject: &str| {
            conn.execute(
                "INSERT INTO workspace_principal (workspace_id, subject, granted_ms) \
                 VALUES ('ws', ?1, 1)",
                [subject],
            )
        };
        assert!(principal("uid:1000").is_ok());
        assert!(owner(&c, "uid:1000", "OPERATOR").is_ok());
        // A second principal of a workspace only once its sharing is
        // acknowledged; one active grant per subject.
        assert!(principal("uid:2000").is_err());
        assert!(
            conn.execute(
                "INSERT INTO workspace_root_share (workspace_id, acknowledged_ms) \
                 VALUES ('ws', 2)",
                [],
            )
            .is_ok()
        );
        assert!(principal("uid:2000").is_ok());
        assert!(principal("uid:2000").is_err(), "one active grant");
        // A session is bound only with its owner, a principal there.
        let bind = |session: &str| {
            conn.execute(
                "INSERT INTO session_workspace (session_id, workspace_id, bound_ms) \
                 VALUES (?1, 'ws', 3)",
                [session],
            )
        };
        assert!(bind(&ses('f')).is_err(), "no owner");
        assert!(bind(&ses('d')).is_ok());
        // A delegate: another principal, of a standing owner.
        let delegate = |session: &str, subject: &str| {
            conn.execute(
                "INSERT INTO session_delegate (session_id, subject, granted_ms) \
                 VALUES (?1, ?2, 4)",
                rusqlite::params![session, subject],
            )
        };
        assert!(delegate(&ses('d'), "uid:1000").is_err(), "the owner");
        assert!(delegate(&ses('d'), "uid:3000").is_err(), "not a principal");
        assert!(delegate(&ses('d'), "uid:2000").is_ok());
        // A profile principal names an installed profile.
        assert!(
            conn.execute(
                "INSERT INTO profile_principal (profile, subject, granted_ms) \
                 VALUES ('nobody-installed', 'uid:1000', 1)",
                [],
            )
            .is_err()
        );
        // Revoked once, fixed otherwise, never deleted.
        assert!(
            conn.execute(
                "UPDATE session_delegate SET revoked_ms = 9 WHERE subject = 'uid:2000'",
                []
            )
            .is_ok()
        );
        assert!(
            delegate(&ses('d'), "uid:2000").is_ok(),
            "a re-grant is a new row"
        );
        for bad in [
            "UPDATE session_delegate SET revoked_ms = 10 WHERE revoked_ms = 9",
            "UPDATE session_delegate SET revoked_ms = NULL WHERE revoked_ms = 9",
            "UPDATE session_owner SET subject = 'uid:2000'",
            "DELETE FROM session_owner",
            "DELETE FROM session_delegate",
            "UPDATE workspace_principal SET subject = 'uid:4000'",
            "DELETE FROM workspace_principal",
            "DELETE FROM workspace_root_share",
            "INSERT INTO ownership_revocation_run (revocation_id, run_id) VALUES (1, 'run_x')",
        ] {
            assert!(conn.execute(bad, []).is_err(), "{bad}");
        }
    }

    /// M6.2 (ADR-0080): version 15 adds the approval registry, empty, to a
    /// version-14 store -- the migration grants nothing -- and the
    /// database refuses an approval with no pending request and a clock that
    /// falls.
    #[test]
    fn version_15_adds_an_empty_registry_and_grants_nothing() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            unreachable!("a transaction")
        };
        let fourteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 14).collect();
        assert_eq!(migrate(&tx, 0, &fourteen).ok(), Some(14));
        assert_eq!(migrate(&tx, 14, MIGRATIONS).ok(), Some(CURRENT_VERSION));
        const { assert!(CURRENT_VERSION >= 15) };
        let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        for sql in [
            "SELECT count(*) FROM approval_request",
            "SELECT count(*) FROM approval",
            "SELECT count(*) FROM approval_use",
        ] {
            assert_eq!(count(sql), Some(0), "{sql}: nothing is inherited");
        }
        assert_eq!(count("SELECT high_water_ms FROM approval_clock"), Some(0));
        assert!(
            tx.execute("UPDATE approval_clock SET high_water_ms = 5", [])
                .is_ok(),
            "the clock rises"
        );
        assert!(
            tx.execute("UPDATE approval_clock SET high_water_ms = 4", [])
                .is_err(),
            "the clock never falls"
        );
        assert!(
            tx.execute("DELETE FROM approval_clock", []).is_err(),
            "the clock is kept"
        );
        assert!(
            tx.execute(
                "INSERT INTO approval (approval_id, request_id, approver, channel, assurance,                  granted_ms, not_after_ms, max_uses, uses, state) VALUES                  (?1, ?1, 'uid:2001', 'APPROVER_ENDPOINT', 'A1', 1, 2, 1, 0, 'OPEN')",
                ["a".repeat(64)],
            )
            .is_err(),
            "no approval without a pending request"
        );
        assert_eq!(verify_exact(&tx).ok(), Some(Ok(())));
    }

    /// M6.2: a version-15 migration that fails part-way -- the store holds an
    /// object named like the registry's last table -- leaves the store at 14
    /// with none of the registry: one transaction, rolled back whole.
    #[test]
    fn a_version_15_migration_that_fails_midway_leaves_none_of_it() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let fourteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 14).collect();
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 0, &fourteen).ok(), Some(14));
            assert!(
                tx.execute_batch("CREATE TABLE approval_use (x INTEGER) STRICT;")
                    .is_ok()
            );
            assert!(tx.commit().is_ok());
        }
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert!(migrate(&tx, 14, MIGRATIONS).is_err(), "the step must fail");
            // Dropped without commit: rolled back.
        }
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(version, 14, "the version did not move");
        let registry = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name IN \
                 ('approval_clock', 'approval_request', 'approval')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok();
        assert_eq!(registry, Some(0), "nothing of version 15 remains");
    }

    /// M6.3.1 (ADR-0082): version 16 adds the fault record, empty, and the
    /// fatigue queries' indexes to a version-15 store -- the migration grants
    /// nothing and changes no request, approval or use -- and the database
    /// refuses a fault whose run, request or denials are not there.
    #[test]
    fn version_16_adds_an_empty_fault_record_and_grants_nothing() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            unreachable!("a transaction")
        };
        let fifteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 15).collect();
        assert_eq!(migrate(&tx, 0, &fifteen).ok(), Some(15));
        assert_eq!(migrate(&tx, 15, MIGRATIONS).ok(), Some(CURRENT_VERSION));
        const { assert!(CURRENT_VERSION >= 16) };
        let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        for sql in [
            "SELECT count(*) FROM run_fault",
            "SELECT count(*) FROM approval_request",
            "SELECT count(*) FROM approval",
            "SELECT count(*) FROM approval_use",
        ] {
            assert_eq!(count(sql), Some(0), "{sql}: nothing is inherited");
        }
        assert_eq!(
            count(
                "SELECT count(*) FROM sqlite_schema WHERE name IN \
                 ('approval_request_by_run_time', 'approval_request_by_binding', \
                 'approval_request_third_denial_ends_its_run', \
                 'run_fault_ends_its_run_on_its_third_denial')"
            ),
            Some(4)
        );
        let id = "a".repeat(64);
        assert!(
            tx.execute(
                "INSERT INTO run_fault (run_id, fault, binding_sha256, denials, request_id, \
                 faulted_ms) VALUES ('run_x', 'REPETITION', ?1, 3, ?1, 1)",
                [&id],
            )
            .is_err(),
            "no fault without its run, its request and its denials"
        );
        for (fault, denials) in [("FAILED", 3), ("REPETITION", 2), ("REPETITION", 4)] {
            assert!(
                tx.execute(
                    "INSERT INTO run_fault (run_id, fault, binding_sha256, denials, request_id, \
                     faulted_ms) VALUES ('run_x', ?1, ?2, ?3, ?2, 1)",
                    rusqlite::params![fault, &id, denials],
                )
                .is_err(),
                "{fault} after {denials} denials"
            );
        }
        assert_eq!(verify_exact(&tx).ok(), Some(Ok(())));
    }

    /// M6.3.1: a version-16 migration that fails part-way -- the store holds
    /// an object named like the fault record -- leaves the store at 15 with
    /// none of version 16: one transaction, rolled back whole.
    #[test]
    fn a_version_16_migration_that_fails_midway_leaves_none_of_it() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let fifteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 15).collect();
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 0, &fifteen).ok(), Some(15));
            assert!(
                tx.execute_batch("CREATE TABLE run_fault (x INTEGER) STRICT;")
                    .is_ok()
            );
            assert!(tx.commit().is_ok());
        }
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert!(migrate(&tx, 15, MIGRATIONS).is_err(), "the step must fail");
        }
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(version, 15, "the version did not move");
        let added = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name IN \
                 ('approval_request_by_run_time', 'approval_request_by_binding', \
                 'approval_request_third_denial_ends_its_run')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok();
        assert_eq!(added, Some(0), "nothing of version 16 remains");
    }

    /// A store at version 17 with what a grant names: one policy revision and
    /// its activation, one installed profile revision and one workspace. The
    /// use record's guards need a real run and intent: the route tests hold
    /// them (`state/grant_route_tests.rs`).
    fn seventeen(tx: &rusqlite::Transaction<'_>) {
        assert_eq!(migrate(tx, 0, MIGRATIONS).ok(), Some(CURRENT_VERSION));
        let revision = "b".repeat(64);
        for sql in [
            format!(
                "INSERT INTO policy_revision (revision, schema_version, profile, source_count, \
                 installed_ms) VALUES ('{revision}', 1, 'm64', 1, 0)"
            ),
            format!(
                "INSERT INTO activation (id, policy_revision, mode, allow_host_execution, \
                 ceiling_digest, activated_ms) VALUES (1, '{revision}', 'BALANCED', 0, '{}', 0)",
                "c".repeat(64)
            ),
            format!(
                "INSERT INTO agent_profile (name, revision, digest, privacy_default, \
                 installed_ms) VALUES ('coder', 1, '{}', 'LOCAL_ONLY', 0)",
                "d".repeat(64)
            ),
            "INSERT INTO workspace (workspace_id, sensitivity, installed_ms) VALUES ('ws', 1, 0)"
                .to_owned(),
        ] {
            assert!(tx.execute(&sql, []).is_ok(), "{sql}");
        }
    }

    /// The `standing_grant` insert the tests vary: `overrides` replace the
    /// named columns' SQL literals.
    fn grant_insert(overrides: &[(&str, String)]) -> String {
        let mut columns: Vec<(&str, String)> = vec![
            ("grant_id", format!("'{}'", "e".repeat(64))),
            ("beneficiary", "'uid:1000'".to_owned()),
            ("granted_by", "'uid:2001'".to_owned()),
            ("channel", "'APPROVER_ENDPOINT'".to_owned()),
            ("assurance", "'A2'".to_owned()),
            ("presence_sha256", format!("'{}'", "f".repeat(64))),
            ("agent_profile", "'coder'".to_owned()),
            ("agent_profile_revision", "1".to_owned()),
            ("workspace_id", "'ws'".to_owned()),
            ("rule_id", "'approve-novel-exec'".to_owned()),
            ("scope", "'executable_and_argv'".to_owned()),
            (
                "predicate_schema",
                "'direwolf.standing_grant.predicate.v1'".to_owned(),
            ),
            ("predicate_sha256", format!("'{}'", "a".repeat(64))),
            ("predicate", "X'7b7d'".to_owned()),
            ("max_taint", "'NONE'".to_owned()),
            ("interactive_only", "0".to_owned()),
            ("activation_id", "1".to_owned()),
            ("policy_revision", format!("'{}'", "b".repeat(64))),
            ("created_ms", "1000".to_owned()),
            ("not_after_ms", "2000".to_owned()),
            ("max_uses_total", "NULL".to_owned()),
            ("max_uses_per_day", "NULL".to_owned()),
            ("uses", "0".to_owned()),
            ("state", "'OPEN'".to_owned()),
        ];
        for (name, value) in overrides {
            let Some(slot) = columns.iter_mut().find(|(column, _)| column == name) else {
                unreachable!("{name} is a column")
            };
            slot.1.clone_from(value);
        }
        let names: Vec<&str> = columns.iter().map(|(name, _)| *name).collect();
        let values: Vec<&str> = columns.iter().map(|(_, value)| value.as_str()).collect();
        format!(
            "INSERT INTO standing_grant ({}) VALUES ({})",
            names.join(", "),
            values.join(", ")
        )
    }

    /// M6.4 (ADR-0084 §15): version 17 adds the standing-grant registry,
    /// empty -- the migration grants nothing -- and the database refuses
    /// every grant no guard would write: an A1 grant, a self-grant, a life
    /// past 90 days or of none, a zero or inverted limit, a grant under an
    /// earlier activation, a grant that does not start open and unused; and
    /// it keeps an ended grant ended and every member fixed.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn version_17_adds_an_empty_grant_registry_and_refuses_what_no_guard_writes() {
        let Ok(mut conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        assert!(conn.pragma_update(None, "foreign_keys", true).is_ok());
        let Ok(tx) = conn.transaction() else {
            unreachable!("a transaction")
        };
        seventeen(&tx);
        let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        for sql in [
            "SELECT count(*) FROM standing_grant",
            "SELECT count(*) FROM standing_grant_use",
        ] {
            assert_eq!(count(sql), Some(0), "{sql}: nothing is inherited");
        }
        let refused: [(&str, &[(&str, String)]); 14] = [
            ("an A1 grant", &[("assurance", "'A1'".to_owned())]),
            ("a self-grant", &[("granted_by", "'uid:1000'".to_owned())]),
            (
                "a life past the cap",
                &[("not_after_ms", "7776001001".to_owned())],
            ),
            ("no life", &[("not_after_ms", "1000".to_owned())]),
            ("a zero total", &[("max_uses_total", "0".to_owned())]),
            ("a zero day", &[("max_uses_per_day", "0".to_owned())]),
            (
                "a day above the total",
                &[
                    ("max_uses_total", "3".to_owned()),
                    ("max_uses_per_day", "4".to_owned()),
                ],
            ),
            ("an exact action", &[("scope", "'exact_action'".to_owned())]),
            ("a subtree", &[("scope", "'path_subtree'".to_owned())]),
            (
                "an external taint ceiling",
                &[("max_taint", "'EXTERNAL_UNTRUSTED'".to_owned())],
            ),
            ("a used start", &[("uses", "1".to_owned())]),
            ("a revoked start", &[("state", "'REVOKED'".to_owned())]),
            (
                "another revision",
                &[("policy_revision", format!("'{}'", "9".repeat(64)))],
            ),
            (
                "an unknown activation",
                &[("activation_id", "2".to_owned())],
            ),
        ];
        for (what, overrides) in refused {
            assert!(
                tx.execute(&grant_insert(overrides), []).is_err(),
                "{what} was written"
            );
        }
        // Exactly the cap is a life; one past is not (above).
        assert!(
            tx.execute(
                &grant_insert(&[("not_after_ms", "7776001000".to_owned())]),
                []
            )
            .is_ok(),
            "exactly 90 days is a life"
        );
        let id = "e".repeat(64);
        for (what, sql) in [
            (
                "a widened life",
                "UPDATE standing_grant SET not_after_ms = 7776001001",
            ),
            (
                "a new beneficiary",
                "UPDATE standing_grant SET beneficiary = 'uid:3000'",
            ),
            (
                "a new predicate",
                "UPDATE standing_grant SET predicate = X'7b207d'",
            ),
            (
                "a raised limit",
                "UPDATE standing_grant SET max_uses_total = 5",
            ),
            (
                "a use without its record",
                "UPDATE standing_grant SET uses = 1",
            ),
            ("a deletion", "DELETE FROM standing_grant"),
            (
                "a revocation with no revoker",
                "UPDATE standing_grant SET state = 'REVOKED', ended_ms = 5, \
                 ended_reason = 'REVOKED_BY_GRANTOR'",
            ),
            (
                "an expiry before its end",
                "UPDATE standing_grant SET state = 'EXPIRED', ended_ms = 5, \
                 ended_reason = 'EXPIRED'",
            ),
        ] {
            assert!(tx.execute(sql, []).is_err(), "{what} was written");
        }
        assert!(
            tx.execute(
                "UPDATE standing_grant SET state = 'POLICY_INVALIDATED', ended_ms = 5, \
                 ended_reason = 'POLICY_CHANGED' WHERE grant_id = ?1",
                [&id],
            )
            .is_ok(),
            "a grant ends"
        );
        assert!(
            tx.execute(
                "UPDATE standing_grant SET state = 'OPEN', ended_ms = NULL, ended_reason = NULL",
                []
            )
            .is_err(),
            "an ended grant never reopens"
        );
        assert!(
            tx.execute("UPDATE standing_grant SET ended_reason = 'EXPIRED'", [])
                .is_err(),
            "an end is written once"
        );
        assert_eq!(verify_exact(&tx).ok(), Some(Ok(())));
    }

    /// M6.4: a version-17 migration that fails part-way -- the store holds an
    /// object named like the use record -- leaves the store at 16 with none
    /// of version 17: one transaction, rolled back whole.
    #[test]
    fn a_version_17_migration_that_fails_midway_leaves_none_of_it() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let sixteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 16).collect();
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 0, &sixteen).ok(), Some(16));
            assert!(
                tx.execute_batch("CREATE TABLE standing_grant_use (x INTEGER) STRICT;")
                    .is_ok()
            );
            assert!(tx.commit().is_ok());
        }
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert!(migrate(&tx, 16, MIGRATIONS).is_err(), "the step must fail");
        }
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(version, 16, "the version did not move");
        let added = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name IN \
                 ('standing_grant', 'standing_grant_by_beneficiary', \
                 'approval_use_not_on_a_grants_intent')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok();
        assert_eq!(added, Some(0), "nothing of version 17 remains");
    }

    /// M6.4: a version-16 store migrates to 17 with every row it held and
    /// nothing granted.
    #[test]
    fn version_17_migrates_a_version_16_store_and_grants_nothing() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            unreachable!("a transaction")
        };
        let sixteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 16).collect();
        assert_eq!(migrate(&tx, 0, &sixteen).ok(), Some(16));
        assert_eq!(migrate(&tx, 16, MIGRATIONS).ok(), Some(CURRENT_VERSION));
        // Since M6.5.1 the ladder goes on to 19; what 17 added is as it was.
        assert_eq!(CURRENT_VERSION, 19);
        let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        assert_eq!(count("SELECT count(*) FROM standing_grant"), Some(0));
        assert_eq!(count("SELECT count(*) FROM standing_grant_use"), Some(0));
        assert_eq!(
            count(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('run_fault', \
                 'approval_request_third_denial_ends_its_run', 'approval_use_counts')"
            ),
            Some(3),
            "schema 16's objects are kept"
        );
        assert_eq!(verify_exact(&tx).ok(), Some(Ok(())));
    }

    /// M6.5 (ADR-0085 §12): a version-17 store migrates to 18 with every
    /// object and row it held, and the ledger's three tables empty -- no run
    /// of the older store is allocated a root.
    #[test]
    fn version_18_migrates_a_version_17_store_and_allocates_nothing() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            unreachable!("a transaction")
        };
        let seventeen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 17).collect();
        assert_eq!(migrate(&tx, 0, &seventeen).ok(), Some(17));
        assert_eq!(migrate(&tx, 17, MIGRATIONS).ok(), Some(CURRENT_VERSION));
        // Since M6.5.1 the ladder goes on to 19, which allocates nothing either.
        assert_eq!(CURRENT_VERSION, 19);
        let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        for (table, sql) in [
            ("budget_node", "SELECT count(*) FROM budget_node"),
            ("budget_line", "SELECT count(*) FROM budget_line"),
            ("budget_spend", "SELECT count(*) FROM budget_spend"),
        ] {
            assert_eq!(count(sql), Some(0), "{table} starts empty");
        }
        assert_eq!(
            count(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('standing_grant', \
                 'standing_grant_use', 'approval_use_not_on_a_grants_intent')"
            ),
            Some(3),
            "schema 17's objects are kept"
        );
        assert_eq!(verify_exact(&tx).ok(), Some(Ok(())));
    }

    /// M6.5.1 (ADR-0085, Proposed): a version-18 store migrates to 19 --
    /// the environment gains its allowance, a node its contract, a line and
    /// a spend their new dimensions and source -- with every object of 18
    /// rebuilt to its definition and nothing allocated; and a store that
    /// cannot be migrated is left exactly as it was.
    #[test]
    fn version_19_migrates_a_version_18_store_and_allocates_nothing() {
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            unreachable!("a transaction")
        };
        let eighteen: Vec<Migration> = MIGRATIONS.iter().copied().filter(|m| m.to <= 18).collect();
        assert_eq!(migrate(&tx, 0, &eighteen).ok(), Some(18));
        assert_eq!(migrate(&tx, 18, MIGRATIONS).ok(), Some(19));
        let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0)).ok();
        for (table, sql) in [
            ("budget_node", "SELECT count(*) FROM budget_node"),
            ("budget_line", "SELECT count(*) FROM budget_line"),
            ("budget_spend", "SELECT count(*) FROM budget_spend"),
        ] {
            assert_eq!(count(sql), Some(0), "{table} allocates nothing");
        }
        assert_eq!(
            count(
                "SELECT count(*) FROM pragma_table_info('environment') WHERE name IN \
                 ('egress_upload_bytes', 'egress_download_bytes')"
            ),
            Some(2)
        );
        assert_eq!(
            count("SELECT count(*) FROM pragma_table_info('budget_node') WHERE name = 'contract'"),
            Some(1)
        );
        assert_eq!(
            count(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('budget_line_counts_are_its_records', \
                 'budget_spend_on_its_intent', 'budget_spend_once_per_environment', \
                 'environment_allowance_recorded', 'budget_node_contract')"
            ),
            Some(5),
            "every object of schema 19, schema 18's rebuilt ones with them"
        );
        assert_eq!(
            count("SELECT count(*) FROM sqlite_temp_schema"),
            Some(0),
            "the migration's copies are gone"
        );
        assert_eq!(verify_exact(&tx).ok(), Some(Ok(())));
        drop(tx);
        // A step past 19 that fails half way leaves 19 as it was.
        let Ok(conn) = Connection::open_in_memory() else {
            unreachable!("in-memory SQLite")
        };
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            assert_eq!(migrate(&tx, 0, &eighteen).ok(), Some(18));
            assert!(tx.commit().is_ok());
        }
        {
            let Ok(tx) = conn.unchecked_transaction() else {
                unreachable!("a transaction")
            };
            let Some(nineteen) = MIGRATIONS.iter().copied().find(|m| m.to == 19) else {
                unreachable!("schema 19 is a step")
            };
            let failing = [
                nineteen,
                Migration {
                    to: 20,
                    sql: "CREATE TABLE half (x INTEGER); SELECT no_such_function();",
                },
            ];
            assert!(migrate(&tx, 18, &failing).is_err(), "the step must fail");
        }
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap_or(-1);
        assert_eq!(version, 18, "the version did not move");
        let added = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('budget_node') WHERE name = 'contract'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok();
        assert_eq!(added, Some(0), "nothing of version 19 remains");
    }
}
