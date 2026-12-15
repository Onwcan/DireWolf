//! The public sandboxed `process.exec`'s state machine in this crate's unit
//! tests (M5d.2, ADR-0052 §§2, 4, 8, 9, OD-9): a real authority — a store, a
//! policy, runs admitted over the in-process DWKP dispatcher — and an
//! **in-process fake broker** that prepares, measures, lists and destroys
//! environments and starts and collects workloads from a script, recording
//! what it was asked and what was durable when it was. A fake runs nothing
//! and contains nothing, and these tests do not claim it does: they prove
//! what the authority routes, decides, records, refuses, parks, settles and
//! never repeats. Containment is `make sandbox-workload-evidence`'s, on a
//! real runtime.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dwk_proto::brokerp::sandbox::{
    ContainerRef, ContainerRole, ImageId, InvariantCheck, InvariantChecks, Milliseconds,
    NetworkTopology, RuntimeVersion, SandboxInvariant, Verdict,
};
use dwk_proto::brokerp::workload::{ProcessCount, WorkloadEnding, WorkloadRunDone, WorkloadSpec};
use dwk_proto::brokerp::{
    BrokerGeneration, BrokerRefusal, ContainerState, DestroyState, EnvironmentDestroyDone,
    EnvironmentListDone, EnvironmentMeasureDone, EnvironmentMeasurement, EnvironmentPrepareDone,
    Indeterminate, OwnedEnvironment, OwnedEnvironments, ProcessStreamSnapshot,
};
use dwk_proto::dwkp::sandboxops::{
    ExecLaunch, ExecutionAssurance, ResidueVerdict, SandboxEnding, SandboxedExecResult,
    ToolFailureReasonV5 as F, ToolPlanV5, ToolRefusalReasonV5 as R,
};
use dwk_proto::dwkp::{self, DwkpBody, DwkpMessage};
use dwk_proto::wire::id::{EnvironmentId, InvocationId, RunId, SessionId, encode_uuid};
use dwk_proto::wire::scalar::{
    ActionEnvironment, AgentProfileName, ByteCount, DecisionEffect, Epoch, ProcessDecisionReason,
    StreamContent,
};

use dwk_proto::brokerp::egress::{
    EgressCountList, EgressCountValue, WorkloadEgress, WorkloadEgressReport,
    WorkloadEgressTargetReport, WorkloadEgressTargetReports,
};
use sha2::Digest as _;

use super::{Dispatched, Parked};
use crate::broker::{
    BrokerDelivery, BrokerError, BrokerFailure, BrokerOrder, Collected, EffectBroker, Operation,
    Unreachable,
};
use crate::capability::PrivacyClass;
use crate::sandbox::{SandboxConfig, WorkloadBudget, WorkspaceSetting};
use crate::scratch::Scratch;
use crate::state::{
    AgentProfileSpec, AuthenticatedSubject, Authority, CallerContext, CrashHook, CrashPoint,
    HookAction, ManualClock, Mode, PolicySet, PolicySource, Reply, StartOptions, StartupConfig,
    WorkspaceId, WorkspaceSensitivity,
};

const START_MS: u64 = 1_760_000_000_000;

static NEXT_MESSAGE: AtomicU64 = AtomicU64::new(0);

/// The image every test but the image-change one is configured with.
const IMAGE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_IMAGE: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const PROBE: &str = "3333333333333333333333333333333333333333333333333333333333333333";
/// The manifest's executables and their pinned digests.
const FIXTURE: &str = "/opt/tools/fixture";
const FIXTURE_SHA: &str = "abababababababababababababababababababababababababababababababab";
const HYGIENIC: &str = "/opt/tools/hygienic";
const CAPPED: &str = "/opt/tools/capped";
/// A host executable the manifest also names, under the manifest's digest.
const TRUE: &str = "/usr/bin/true";
/// Balanced's known tools, in the image.
const GIT: &str = "/usr/bin/git";
const PYTEST: &str = "/usr/local/bin/pytest";
const CARGO: &str = "/usr/bin/cargo";
const NPM: &str = "/usr/bin/npm";
const TRUE_IN_IMAGE_SHA: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

/// Sandbox rules only, and a default deny: **not** a shipped pack.
const POLICY: &str = r#"schema_version = 1

[meta]
name = "m5d2"

[[rule]]
id = "hygiene"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["hygienic", "git", "pytest", "cargo", "npm"]
obligations = ["workspace_exec_hygiene"]

[[rule]]
id = "capped"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"
when.executable_in = ["capped"]
obligations = ["max_output_bytes=64"]

[[rule]]
id = "allow-sandbox-exec"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"

[[rule]]
id = "allow-fs"
effect = "ALLOW"
when.verb = ["fs.read", "fs.stat"]

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"
"#;

fn uuid(n: u64) -> u128 {
    let ts = u128::from(START_MS);
    let n = u128::from(n);
    (ts << 80) | (0x7 << 76) | ((n & 0x0fff) << 64) | (0b10 << 62) | (n & ((1 << 62) - 1))
}

fn decode(json: &str) -> DwkpMessage {
    dwkp::decode_body(json.as_bytes()).unwrap_or_else(|e| panic!("decodes: {e}\n{json}"))
}

fn generation(c: char) -> BrokerGeneration {
    BrokerGeneration::new(c.to_string().repeat(32)).unwrap()
}

fn passing() -> EnvironmentMeasurement {
    EnvironmentMeasurement {
        checks: InvariantChecks::new(
            SandboxInvariant::ALL
                .iter()
                .map(|invariant| InvariantCheck {
                    invariant: *invariant,
                    verdict: Verdict::Pass,
                })
                .collect(),
        )
        .unwrap(),
        runtime_version: RuntimeVersion::new("29.8.2".to_owned()),
        measure_ms: Milliseconds::new(5).unwrap(),
    }
}

fn snapshot(bytes: &[u8], observed: u64) -> ProcessStreamSnapshot {
    ProcessStreamSnapshot {
        content: StreamContent::from_bytes(bytes).unwrap(),
        observed: ByteCount::new(observed).unwrap(),
        truncated: observed > u64::try_from(bytes.len()).unwrap(),
    }
}

/// A run that ended as `ending` says, boxed as the link delivers it.
#[allow(clippy::unnecessary_box_returns, reason = "the delivery's own shape")]
fn ran(ending: WorkloadEnding, stdout: &[u8], residue: Verdict) -> Box<WorkloadRunDone> {
    let observed = u64::try_from(stdout.len()).unwrap();
    Box::new(WorkloadRunDone {
        ending,
        exit_code: (ending == WorkloadEnding::Exited)
            .then(|| dwk_proto::wire::scalar::ExitCode::new(3).unwrap()),
        signal: (ending == WorkloadEnding::Killed)
            .then(|| dwk_proto::wire::scalar::SignalNumber::new(9).unwrap()),
        stdout: snapshot(stdout, observed),
        stderr: snapshot(b"", 0),
        elapsed_ms: Milliseconds::new(42).unwrap(),
        residue,
        ended_processes: ProcessCount::new(2).unwrap(),
        remaining_processes: ProcessCount::new(u32::from(residue == Verdict::Fail)).unwrap(),
        redactions: None,
    })
}

type Answer = Result<BrokerDelivery, BrokerError>;

/// What a secret-bearing start handed the fake (M5d.3): the secret as
/// the launcher would be told it, the digest and length of what its pipe
/// held, and what was durable when it arrived.
#[derive(Debug, Clone)]
struct SecretAsked {
    invocation: InvocationId,
    secret: dwk_proto::brokerp::workload::WorkloadSecret,
    digest: [u8; 32],
    len: usize,
    /// `secret_injection` rows open (`INTENT`) when the order arrived.
    intents: i64,
    /// Workload rows `LAUNCHING` when it arrived.
    launching: i64,
}

/// What the fake was asked, beside the operation's name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    operation: &'static str,
    invocation: InvocationId,
    workload: Option<WorkloadSpec>,
    generation: Option<BrokerGeneration>,
    /// Workload rows `LAUNCHING` when the order arrived: a start's intent
    /// is durable before it is sent.
    launching: i64,
    /// Workspace taint marks when the order arrived (F-01): a tainted run's
    /// mark is durable before its effect is sent.
    marks: i64,
    /// Runs `ACTIVE` when the order arrived (F-02): an effect reaches the
    /// broker only while the run it was decided for still holds authority.
    active_runs: i64,
}

#[derive(Debug, Default)]
struct Fake {
    /// The environments it holds: id, run, container, image.
    live: Mutex<Vec<(EnvironmentId, RunId, ContainerRef, ImageId)>>,
    starts: Mutex<VecDeque<Answer>>,
    collects: Mutex<VecDeque<Answer>>,
    /// Whether each preparation, in order, is kept; then every one is.
    prepares: Mutex<VecDeque<bool>>,
    /// Failures the next preparations end in, before any answer: a
    /// deadline that expired after the order left, say.
    prepare_errors: Mutex<VecDeque<BrokerError>>,
    asked: Mutex<Vec<Asked>>,
    store: Mutex<Option<PathBuf>>,
    containers: AtomicU64,
    /// Every secret-bearing start, in order (M5d.3).
    secrets: Mutex<Vec<SecretAsked>>,
    /// How the next writes end (M5d.4); then each is a clean creation.
    writes: Mutex<VecDeque<Answer>>,
    /// How the next reclamations end (M5d.4); then each finds nothing.
    reclaims: Mutex<VecDeque<Answer>>,
    /// How the next destructions end (M5d.6), and whether the fake removed
    /// the environment before that answer; then each removes it, answered.
    destroys: Mutex<VecDeque<(bool, Answer)>>,
    /// Every destruction ordered: the environment, its run, the container it
    /// named, and the environment's and the run's recorded states when the
    /// order arrived (M5d.6).
    destroyed: Mutex<Vec<Destroyed>>,
    /// Done once while the next preparation is in the broker's hands (M5d.6):
    /// what another handle onto the store does meanwhile.
    during_prepare: Mutex<Option<Meanwhile>>,
    /// Every start's egress authorisation, in order (F-17).
    egresses: Mutex<Vec<(InvocationId, Option<WorkloadEgress>)>>,
    /// Every preparation's egress grant, in order (M6.5.1): what each
    /// environment's proxy was delegated.
    grants: Mutex<
        Vec<(
            EnvironmentId,
            Option<dwk_proto::brokerp::egress::EgressGrant>,
        )>,
    >,
}

/// One destruction the fake was ordered to perform (M5d.6).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Destroyed {
    environment: EnvironmentId,
    run: RunId,
    container: Option<ContainerRef>,
    /// `environment.state` and `run.state` when the order arrived.
    states: (String, String),
}

/// What another handle does while a preparation is in the broker's hands.
struct Meanwhile(Box<dyn FnOnce() + Send>);

impl std::fmt::Debug for Meanwhile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Meanwhile")
    }
}

impl Fake {
    /// An environment's and its run's recorded states, as the store says now.
    fn states_of(&self, environment: &EnvironmentId) -> (String, String) {
        self.store.lock().unwrap().as_ref().map_or_else(
            || (String::new(), String::new()),
            |db| {
                rusqlite::Connection::open(db)
                    .unwrap()
                    .query_row(
                        "SELECT e.state, r.state FROM environment e JOIN run r \
                         ON r.run_id = e.run_id WHERE e.environment_id = ?1",
                        [environment.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap()
            },
        )
    }

    fn launching(&self) -> i64 {
        self.store.lock().unwrap().as_ref().map_or(0, |db| {
            rusqlite::Connection::open(db)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM workload WHERE state = 'LAUNCHING'",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        })
    }

    /// Workspace taint marks the store holds now (F-01).
    fn marks(&self) -> i64 {
        self.store.lock().unwrap().as_ref().map_or(0, |db| {
            rusqlite::Connection::open(db)
                .unwrap()
                .query_row("SELECT count(*) FROM workspace_taint", [], |row| row.get(0))
                .unwrap()
        })
    }

    /// Runs the store holds `ACTIVE` now (F-02).
    fn active_runs(&self) -> i64 {
        self.store.lock().unwrap().as_ref().map_or(0, |db| {
            rusqlite::Connection::open(db)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM run WHERE state = 'ACTIVE'",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        })
    }

    fn intents(&self) -> i64 {
        self.store.lock().unwrap().as_ref().map_or(0, |db| {
            rusqlite::Connection::open(db)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM secret_injection WHERE state = 'INTENT'",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        })
    }

    /// Whether `invocation` was started with a secret.
    fn secret_bearing(&self, invocation: &InvocationId) -> bool {
        self.secrets
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.invocation == *invocation)
    }

    fn record(
        &self,
        operation: &'static str,
        invocation: InvocationId,
        (workload, generation): (Option<WorkloadSpec>, Option<BrokerGeneration>),
    ) {
        let launching = self.launching();
        let marks = self.marks();
        let active_runs = self.active_runs();
        self.asked.lock().unwrap().push(Asked {
            operation,
            invocation,
            workload,
            generation,
            launching,
            marks,
            active_runs,
        });
    }

    fn operations(&self) -> Vec<&'static str> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.operation)
            .collect()
    }

    fn asked_for(&self, operation: &str) -> Vec<Asked> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.operation == operation)
            .cloned()
            .collect()
    }

    fn then_start(&self, answer: Answer) {
        self.starts.lock().unwrap().push_back(answer);
    }

    fn then_collect(&self, answer: Answer) {
        self.collects.lock().unwrap().push_back(answer);
    }

    /// The egress authorisation `invocation` was started with (F-17).
    fn egress_of(&self, invocation: &InvocationId) -> Option<WorkloadEgress> {
        self.egresses
            .lock()
            .unwrap()
            .iter()
            .find(|(i, _)| i == invocation)
            .and_then(|(_, e)| e.clone())
    }

    /// Every start's egress authorisation, in order (F-17).
    fn egresses(&self) -> Vec<Option<WorkloadEgress>> {
        self.egresses
            .lock()
            .unwrap()
            .iter()
            .map(|(_, e)| e.clone())
            .collect()
    }

    fn running(&self, times: usize) {
        for _ in 0..times {
            self.then_collect(Ok(BrokerDelivery::WorkloadCollected(Collected::Running)));
        }
    }
}

impl EffectBroker for Fake {
    fn perform(&self, order: BrokerOrder) -> Result<BrokerDelivery, BrokerError> {
        let (invocation, operation) = order.into_parts();
        match operation {
            Operation::EnvironmentList { .. } => {
                self.record("environment.list", invocation, (None, None));
                let environments = self
                    .live
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(environment, run, container, image)| OwnedEnvironment {
                        container: container.clone(),
                        state: ContainerState::Running,
                        image: Some(image.clone()),
                        environment_id: Some(environment.clone()),
                        run_id: Some(run.clone()),
                        role: Some(ContainerRole::Environment),
                        labels_exact: true,
                    })
                    .collect();
                Ok(BrokerDelivery::EnvironmentListed(EnvironmentListDone {
                    environments: OwnedEnvironments::new(environments).unwrap(),
                    complete: true,
                }))
            }
            Operation::EnvironmentPrepare { spec, .. } => {
                self.record("environment.prepare", invocation, (None, None));
                self.grants
                    .lock()
                    .unwrap()
                    .push((spec.environment_id.clone(), spec.egress.clone()));
                if let Some(error) = self.prepare_errors.lock().unwrap().pop_front() {
                    return Err(error);
                }
                let meanwhile = self.during_prepare.lock().unwrap().take();
                if let Some(Meanwhile(act)) = meanwhile {
                    act();
                }
                let n = self.containers.fetch_add(1, Ordering::SeqCst);
                let container = ContainerRef::new(format!("{n:064x}")).unwrap();
                if !self.prepares.lock().unwrap().pop_front().unwrap_or(true) {
                    // Refused and removed: nothing remains.
                    return Ok(BrokerDelivery::EnvironmentPrepared(
                        EnvironmentPrepareDone {
                            container: None,
                            retained: false,
                            measurement: None,
                            prepare_ms: Milliseconds::new(7).unwrap(),
                        },
                    ));
                }
                self.live.lock().unwrap().push((
                    spec.environment_id.clone(),
                    spec.run_id.clone(),
                    container.clone(),
                    spec.image.clone(),
                ));
                Ok(BrokerDelivery::EnvironmentPrepared(
                    EnvironmentPrepareDone {
                        container: Some(container),
                        retained: true,
                        measurement: Some(passing()),
                        prepare_ms: Milliseconds::new(7).unwrap(),
                    },
                ))
            }
            Operation::EnvironmentMeasure { .. } => {
                self.record("environment.measure", invocation, (None, None));
                Ok(BrokerDelivery::EnvironmentMeasured(
                    EnvironmentMeasureDone {
                        state: ContainerState::Running,
                        measurement: Some(passing()),
                        egress: None,
                    },
                ))
            }
            Operation::EnvironmentDestroy {
                environment,
                container,
                ..
            } => {
                self.record("environment.destroy", invocation, (None, None));
                let states = self.states_of(&environment.0);
                self.destroyed.lock().unwrap().push(Destroyed {
                    environment: environment.0.clone(),
                    run: environment.1.clone(),
                    container: container.clone(),
                    states,
                });
                if let Some((removed, answer)) = self.destroys.lock().unwrap().pop_front() {
                    if removed {
                        self.live
                            .lock()
                            .unwrap()
                            .retain(|(id, ..)| *id != environment.0);
                    }
                    return answer;
                }
                self.live
                    .lock()
                    .unwrap()
                    .retain(|(id, ..)| *id != environment.0);
                Ok(BrokerDelivery::EnvironmentDestroyed(
                    EnvironmentDestroyDone {
                        state: if container.is_some() {
                            DestroyState::Removed
                        } else {
                            DestroyState::AlreadyGone
                        },
                        container,
                        destroy_ms: Milliseconds::new(3).unwrap(),
                        egress: None,
                    },
                ))
            }
            Operation::WorkloadStart {
                workload, egress, ..
            } => {
                self.egresses
                    .lock()
                    .unwrap()
                    .push((invocation.clone(), egress));
                self.record("workload.start", invocation, (Some(workload), None));
                self.starts
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(BrokerDelivery::WorkloadStarted(generation('a'))))
            }
            // A secret-bearing start (M5d.3): the pipe read once, its
            // digest kept, never its bytes.
            Operation::WorkloadSecretStart {
                workload,
                secret,
                pipe,
                ..
            } => {
                use std::io::Read as _;
                let mut bytes = zeroize::Zeroizing::new(Vec::new());
                std::io::PipeReader::from(pipe.into_transfer_descriptor())
                    .read_to_end(&mut bytes)
                    .unwrap();
                let asked = SecretAsked {
                    invocation: invocation.clone(),
                    secret,
                    digest: sha2::Sha256::digest(&*bytes).into(),
                    len: bytes.len(),
                    intents: self.intents(),
                    launching: self.launching(),
                };
                self.secrets.lock().unwrap().push(asked);
                self.record("workload.secret_start", invocation, (Some(workload), None));
                self.starts
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(BrokerDelivery::WorkloadStarted(generation('a'))))
            }
            Operation::WorkloadCollect { generation, .. } => {
                let secret_bearing = self.secret_bearing(&invocation);
                // What its tunnels did: nothing, by default (F-17).
                let report = self
                    .egress_of(&invocation)
                    .map(|egress| Box::new(egress_report(&egress, &[])));
                self.record("workload.collect", invocation, (None, Some(generation)));
                self.collects
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| {
                        let mut done = ran(WorkloadEnding::Exited, b"hello", Verdict::Pass);
                        if secret_bearing {
                            done.redactions = dwk_proto::brokerp::workload::RedactionCount::new(0);
                        }
                        Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                            done, report,
                        )))
                    })
            }
            // A file operation's, for the shared key namespace's tests.
            Operation::Stat { .. } => {
                self.record("fs.stat", invocation, (None, None));
                Ok(BrokerDelivery::Stat(crate::broker::StatDelivery {
                    kind: dwk_proto::wire::scalar::StatKind::Directory,
                    size: 4096,
                    link_count: 2,
                    mode: 0o755,
                }))
            }
            // A name change and a reclamation (M5d.4), for the workspace's
            // exclusion: the fake performs nothing.
            Operation::Write { .. } => {
                self.record("fs.write", invocation, (None, None));
                self.writes
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Ok(BrokerDelivery::Write {
                        created: true,
                        debris: false,
                    }))
            }
            Operation::Reclaim { .. } => {
                self.record("fs.reclaim", invocation, (None, None));
                self.reclaims
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Ok(BrokerDelivery::Reclaim {
                        state: dwk_proto::brokerp::ReclaimState::Absent,
                        holds: None,
                        held: None,
                    }))
            }
            other => panic!("not a sandbox operation: {}", other.name()),
        }
    }
}

struct Fixture {
    scratch: Scratch,
    authority: Option<Authority>,
    fake: Arc<Fake>,
    clock: Arc<ManualClock>,
    caller: Option<CallerContext>,
    session: SessionId,
    epoch: Epoch,
    config: StartupConfig,
    /// The runtime's uid: 1000, unless a test needs it apart from this
    /// process's own (M6.3's approver endpoint authenticates by the kernel's
    /// report, and an approver is never the requester).
    runtime: u32,
}

/// What every fixture's operator profile declares, unless a test asks for
/// more.
const DECLARED: &[&str] = &["process.exec:*", "fs.read:*", "fs.stat:*"];

/// Every destination this module's workloads are granted, named for both
/// paths in the operator's egress allowlist (F-06 OF-2, ADR-0073): F-17's
/// cells, taint and exposure show nothing unless a destination is past
/// the ceiling. The ceiling's own tests set their own list.
const DESTINATIONS: &[&str] = &[
    "allowed.example.com",
    "blocked.example.com",
    "captured.example.com",
    "counted.example.com",
    "other.example.com",
];

fn startup(policy: PolicySet, declared: &[&str]) -> StartupConfig {
    use std::fmt::Write as _;
    let mut config = StartupConfig::new(
        policy,
        Mode::Balanced,
        declared.iter().map(|c| (*c).to_owned()).collect(),
    );
    let mut text = "schema_version = 1\n".to_owned();
    for (n, host) in DESTINATIONS.iter().enumerate() {
        let _ = write!(
            text,
            "[[destination]]\nname = \"d{n}\"\nhost = \"{host}\"\nport = 443\n\
             scope = [\"net_http\", \"workload\"]\npurpose = \"tests\"\n"
        );
    }
    config.egress = crate::state::egress_allowlist::EgressAllowlist::parse(&text).unwrap();
    config
}

fn custom() -> PolicySet {
    PolicySet {
        profile: "m5d2".to_owned(),
        sources: vec![PolicySource {
            name: "m5d2.toml".to_owned(),
            text: POLICY.to_owned(),
        }],
    }
}

fn stop_at(point: CrashPoint) -> CrashHook {
    Arc::new(move |at| {
        if at == point {
            HookAction::Stop
        } else {
            HookAction::Continue
        }
    })
}

fn sandbox(image: &str, manifest: &[(&str, &str)]) -> SandboxConfig {
    SandboxConfig::new(
        TRUE,
        "/run/dw-fake-runtime.sock",
        image,
        PROBE,
        NetworkTopology::NoNetwork,
        WorkspaceSetting::UnverifiedEvidence,
    )
    .unwrap()
    .with_workloads(manifest, WorkloadBudget::default())
    .unwrap()
}

fn manifest() -> Vec<(&'static str, &'static str)> {
    vec![
        (FIXTURE, FIXTURE_SHA),
        (HYGIENIC, FIXTURE_SHA),
        (CAPPED, FIXTURE_SHA),
        (TRUE, TRUE_IN_IMAGE_SHA),
        (GIT, FIXTURE_SHA),
        (PYTEST, FIXTURE_SHA),
        (CARGO, FIXTURE_SHA),
        (NPM, FIXTURE_SHA),
    ]
}

impl Fixture {
    fn new(policy: PolicySet) -> Self {
        Self::with(policy, None)
    }

    /// A fixture whose authority stops at `hook`'s point.
    fn with(policy: PolicySet, hook: Option<CrashHook>) -> Self {
        Self::with_declared(policy, hook, DECLARED)
    }

    /// A fixture whose operator profile, and ceiling, declare `declared`.
    fn with_declared(policy: PolicySet, hook: Option<CrashHook>, declared: &[&str]) -> Self {
        Self::with_declared_in(Scratch::new("workload-route"), policy, hook, declared)
    }

    /// [`Fixture::with_declared`] in `scratch`: a directory of the caller's
    /// (M6.2.1's real-process crash children build in the supervisor's).
    fn with_declared_in(
        scratch: Scratch,
        policy: PolicySet,
        hook: Option<CrashHook>,
        declared: &[&str],
    ) -> Self {
        Self::with_declared_in_as(scratch, policy, hook, declared, 1000)
    }

    /// [`Fixture::with_declared_in`], the runtime's uid `runtime`.
    fn with_declared_in_as(
        scratch: Scratch,
        policy: PolicySet,
        hook: Option<CrashHook>,
        declared: &[&str],
        runtime: u32,
    ) -> Self {
        let root = scratch.path().join("ws");
        std::fs::create_dir_all(&root).unwrap();
        let fake = Arc::new(Fake::default());
        let clock = Arc::new(ManualClock::new(START_MS));
        let config = startup(policy, declared);
        let mut fx = Self {
            scratch,
            authority: None,
            fake,
            clock,
            caller: None,
            session: SessionId::from_uuid(uuid(1)).unwrap(),
            epoch: Epoch::new(1).unwrap(),
            config,
            runtime,
        };
        fx.start(hook);
        *fx.fake.store.lock().unwrap() = Some(fx.state().join("kernel.db"));
        let workspace = WorkspaceId::new("ws").unwrap();
        let session = fx.session.clone();
        {
            let mut operator = fx.authority().operator();
            operator
                .install_agent_profile(&AgentProfileSpec {
                    name: AgentProfileName::new("operator").unwrap(),
                    declared: declared.iter().map(|c| (*c).to_owned()).collect(),
                    baseline_skills: Vec::new(),
                    privacy_default: PrivacyClass::Any,
                })
                .unwrap();
            operator
                .install_workspace(&workspace, WorkspaceSensitivity::Private)
                .unwrap();
            operator
                .install_workspace_root(&workspace, root.to_str().unwrap())
                .unwrap();
            // F-18: the operator's explicit declarations, in order.
            operator
                .grant_workspace_principal(&workspace, AuthenticatedSubject::unix_uid(runtime))
                .unwrap();
            operator
                .grant_profile_principal(
                    &AgentProfileName::new("operator").unwrap(),
                    AuthenticatedSubject::unix_uid(runtime),
                )
                .unwrap();
            operator
                .declare_session_owner(&session, AuthenticatedSubject::unix_uid(runtime))
                .unwrap();
            operator
                .bind_session_workspace(&session, &workspace)
                .unwrap();
        }
        fx.lease();
        fx
    }

    /// A new incarnation on the store a fixture left in `scratch` -- installed
    /// already, so nothing is installed again -- its clock at `now_ms`
    /// (M6.2.1's recovery children). Its image is not attached and it holds
    /// no lease: the caller attaches and leases, as [`Fixture::restart`] does.
    fn reopen(scratch: Scratch, policy: PolicySet, now_ms: u64) -> Self {
        let mut fx = Self {
            scratch,
            authority: None,
            fake: Arc::new(Fake::default()),
            clock: Arc::new(ManualClock::new(now_ms)),
            caller: None,
            session: SessionId::from_uuid(uuid(1)).unwrap(),
            epoch: Epoch::new(1).unwrap(),
            config: startup(policy, DECLARED),
            runtime: 1000,
        };
        fx.start(None);
        *fx.fake.store.lock().unwrap() = Some(fx.state().join("kernel.db"));
        fx
    }

    fn start(&mut self, hook: Option<CrashHook>) {
        drop(self.authority.take());
        let broker: Arc<dyn EffectBroker> = self.fake.clone();
        let clock: Arc<dyn crate::state::Clock> = self.clock.clone();
        let (authority, _) = Authority::start(
            &self.state(),
            &self.config,
            StartOptions {
                clock,
                crash_hook: hook,
                broker: Some(broker),
            },
        )
        .unwrap();
        self.authority = Some(authority);
    }

    /// A new incarnation, after a crash: the same store, a new holder.
    fn restart(&mut self, image: Option<&str>) {
        self.start(None);
        if let Some(image) = image {
            self.attach(image);
        }
        self.clock.advance(1);
        self.lease();
    }

    fn lease(&mut self) {
        let runtime = self.runtime;
        let caller = self
            .authority()
            .connect(AuthenticatedSubject::unix_uid(runtime));
        let session = self.session.clone();
        let Reply::Done(epoch) = self.authority().acquire_lease(&caller, &session).unwrap() else {
            panic!("a lease")
        };
        self.caller = Some(caller);
        self.epoch = epoch;
    }

    fn attach(&mut self, image: &str) {
        self.authority()
            .attach_sandbox(sandbox(image, &manifest()))
            .unwrap();
    }

    fn authority(&mut self) -> &mut Authority {
        self.authority.as_mut().unwrap()
    }

    fn state(&self) -> PathBuf {
        self.scratch.path().join("state")
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.state().join("kernel.db")).unwrap()
    }

    fn one(&self, sql: &str) -> String {
        self.db().query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        self.db().query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn events(&self) -> Vec<String> {
        crate::state::read_audit_log(&self.state().join("audit.log"))
            .unwrap()
            .iter()
            .map(|r| r.event().to_owned())
            .collect()
    }

    fn run(&mut self, key: &str, requested: &[&str]) -> RunId {
        let caps: Vec<String> = requested.iter().map(|c| format!("\"{c}\"")).collect();
        let message = decode(&format!(
            r#"{{"v":1,"id":"msg_{id}","type":"request","schema":"direwolf.run.admit","schema_version":1,"ts":"2026-10-18T10:00:01.000Z","session_id":"{session}","epoch":{epoch},"idempotency_key":"{key}","payload":{{"agent_profile":"operator","skills":[],"requested_capabilities":[{caps}]}}}}"#,
            id = encode_uuid(uuid(10_000 + NEXT_MESSAGE.fetch_add(1, Ordering::SeqCst))),
            session = self.session.as_str(),
            epoch = self.epoch.get(),
            caps = caps.join(","),
        ));
        let caller = self.caller.unwrap();
        match self.authority().admit_run(&caller, &message).unwrap() {
            Reply::Done(admission) => admission.run_id().clone(),
            Reply::Refused(why) => panic!("admitted: {why:?}"),
        }
    }

    /// The run's environment, prepared and `READY`.
    fn ready(&mut self, run: &RunId) -> EnvironmentId {
        let reply = self.authority().environment_prepare(run).unwrap();
        let crate::state::EnvironmentReply::Ready { report, .. } = reply else {
            panic!("ready: {reply:?}")
        };
        report.environment
    }

    fn message(
        &self,
        run: &RunId,
        version: u8,
        schema: &str,
        key: Option<&str>,
        payload: &str,
    ) -> DwkpMessage {
        let n = NEXT_MESSAGE.fetch_add(1, Ordering::SeqCst);
        decode(&format!(
            r#"{{"v":1,"id":"msg_{id}","type":"request","schema":"{schema}","schema_version":{version},"ts":"2026-10-18T10:00:02.000Z","session_id":"{session}","run_id":"{run}","epoch":{epoch}{key},"payload":{payload}}}"#,
            id = encode_uuid(uuid(20_000 + n)),
            session = self.session.as_str(),
            run = run.as_str(),
            epoch = self.epoch.get(),
            key = key.map_or_else(String::new, |k| format!(r#","idempotency_key":"{k}""#)),
        ))
    }

    /// A version-5 `process.exec`, as the server would dispatch it.
    fn exec(&mut self, run: &RunId, key: &str, call: &str) -> Dispatched {
        let message = self.message(
            run,
            5,
            "direwolf.tool.invoke",
            Some(key),
            &format!(r#"{{"process_exec":{call}}}"#),
        );
        let caller = self.caller.unwrap();
        self.authority()
            .dispatch_parkable(&caller, &message)
            .unwrap()
    }

    fn preview(&mut self, run: &RunId, call: &str) -> DwkpBody {
        let message = self.message(
            run,
            5,
            "direwolf.tool.preview",
            None,
            &format!(r#"{{"process_exec":{call}}}"#),
        );
        let caller = self.caller.unwrap();
        self.authority().dispatch(&caller, &message).unwrap()
    }

    /// Any request, answered.
    fn ask(&mut self, message: &DwkpMessage) -> DwkpBody {
        let caller = self.caller.unwrap();
        self.authority().dispatch(&caller, message).unwrap()
    }

    /// Collect a parked launch until it is answered.
    fn settle(&mut self, mut parked: Box<Parked>) -> DwkpBody {
        for _ in 0..100 {
            if let Some(body) = self.authority().resume(&mut parked).unwrap() {
                return body;
            }
        }
        panic!("never ended")
    }

    /// A launch that must have been answered at once.
    fn answered(&mut self, run: &RunId, key: &str, call: &str) -> DwkpBody {
        match self.exec(run, key, call) {
            Dispatched::Answer(body) => body,
            Dispatched::Parked(_) => panic!("parked"),
        }
    }

    /// A launch run to its answer.
    fn ran(&mut self, run: &RunId, key: &str, call: &str) -> DwkpBody {
        match self.exec(run, key, call) {
            Dispatched::Answer(body) => body,
            Dispatched::Parked(parked) => self.settle(parked),
        }
    }
}

fn fixture() -> Fixture {
    let mut fx = Fixture::new(custom());
    fx.attach(IMAGE);
    fx
}

fn call(executable: &str, args: &[&str]) -> String {
    let args: Vec<String> = args.iter().map(|a| format!("\"{a}\"")).collect();
    format!(
        r#"{{"executable":"{executable}","args":[{}]}}"#,
        args.join(",")
    )
}

fn result(body: &DwkpBody) -> (&ToolPlanV5, &SandboxedExecResult) {
    match body {
        DwkpBody::ToolResultV5(r) => (&r.plan, r.output.process_exec_sandboxed.as_ref().unwrap()),
        other => panic!("not a sandboxed result: {other:?}"),
    }
}

fn refused(body: &DwkpBody) -> R {
    match body {
        DwkpBody::ToolRefusedV5(r) => r.reason,
        other => panic!("not refused: {other:?}"),
    }
}

fn denied(body: &DwkpBody) -> (ActionEnvironment, ProcessDecisionReason, String) {
    match body {
        DwkpBody::ToolDeniedV5(d) => {
            let action = &d.plan.actions.as_slice()[0];
            let decision = action
                .workload
                .as_ref()
                .map(|w| (w.decision.reason, w.decision.rule_id.as_str().to_owned()))
                .or_else(|| {
                    action
                        .process
                        .as_ref()
                        .map(|p| (p.decision.reason, p.decision.rule_id.as_str().to_owned()))
                })
                .unwrap();
            (d.plan.environment, decision.0, decision.1)
        }
        other => panic!("not denied: {other:?}"),
    }
}

fn failed(body: &DwkpBody) -> (F, Option<bool>) {
    match body {
        DwkpBody::ToolFailedV5(f) => (f.reason, f.environment_destroyed),
        other => panic!("not failed: {other:?}"),
    }
}

/// One line of `make sandbox-workload-evidence`'s in-process half, printed
/// only after the assertions before it held. A fake broker: not containment.
fn evidence(case: &str, outcome: &str) {
    println!(
        "WORKLOAD-EVIDENCE {{\"suite\":\"authority-public-exec\",\"case\":\"{case}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

const GRANT: &str = "process.exec:*";

#[test]
fn a_sandboxed_exec_is_started_parked_collected_and_says_where_and_how_it_ran() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT, "fs.stat:*"]);
    let environment = fx.ready(&run);
    fx.fake.running(3);
    let Dispatched::Parked(mut parked) = fx.exec(&run, "k1", &call(FIXTURE, &["--flag", "a b"]))
    else {
        panic!("a running launch is parked")
    };
    // Started once, its intent durable before the broker heard of it.
    let starts = fx.fake.asked_for("workload.start");
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].launching, 1, "the intent precedes the start");
    let spec = starts[0].workload.clone().unwrap();
    assert_eq!(spec.executable.as_str(), FIXTURE);
    assert_eq!(spec.executable_sha256.as_str(), FIXTURE_SHA);
    let args: Vec<&str> = spec
        .args
        .iter()
        .map(dwk_proto::wire::scalar::ProcessArg::as_str)
        .collect();
    assert_eq!(args, ["--flag", "a b"]);
    assert_eq!(spec.wall_clock.get(), 600);
    assert_eq!(spec.stream_limit.get(), 131_072);
    evidence("public-exec-routed-to-sandbox", "workload.start");
    // While it runs, the authority answers other requests.
    let stat = fx.message(
        &run,
        4,
        "direwolf.tool.invoke",
        Some("stat-1"),
        r#"{"fs_stat":{"path":"/workspace"}}"#,
    );
    assert!(
        matches!(fx.ask(&stat), DwkpBody::ToolResultV4(_)),
        "a parked launch holds nothing up"
    );
    evidence("parked-launch-blocks-no-request", "answered");
    for _ in 0..3 {
        assert_eq!(fx.authority().resume(&mut parked).unwrap(), None);
    }
    let body = fx.authority().resume(&mut parked).unwrap().unwrap();
    // Every collection named the start's invocation and generation.
    let collects = fx.fake.asked_for("workload.collect");
    assert_eq!(collects.len(), 4);
    assert!(
        collects
            .iter()
            .all(|c| c.invocation == starts[0].invocation && c.generation == Some(generation('a')))
    );
    let (plan, out) = result(&body);
    assert_eq!(plan.environment, ActionEnvironment::Sandbox);
    assert_eq!(plan.effect, DecisionEffect::Allow);
    let action = plan.actions.as_slice()[0].workload.as_ref().unwrap();
    assert_eq!(action.environment_id.as_ref(), Some(&environment));
    assert_eq!(action.executable.image.as_str(), IMAGE);
    assert_eq!(action.decision.rule_id.as_str(), "allow-sandbox-exec");
    assert_eq!(action.launch, ExecLaunch::Direct);
    assert_eq!(out.environment_id, environment);
    assert_eq!(out.assurance, ExecutionAssurance::ContainerIsolation);
    assert_eq!(out.executable.image.as_str(), IMAGE);
    assert_eq!(out.executable.path.as_str(), FIXTURE);
    assert_eq!(out.executable.sha256.as_str(), FIXTURE_SHA);
    assert_eq!(out.ending, SandboxEnding::Exited);
    assert_eq!(
        out.exit_code.map(dwk_proto::wire::scalar::ExitCode::get),
        Some(3)
    );
    assert_eq!(out.stdout.content.to_bytes(), b"hello");
    assert_eq!(out.stdout.observed.get(), 5);
    assert!(!out.stdout.truncated);
    assert_eq!(out.residue, ResidueVerdict::Pass);
    assert_eq!(out.ended_processes.get(), 2);
    assert!(!out.environment_destroyed);
    evidence(
        "public-exec-result-names-environment-level-identity",
        "complete",
    );
    assert_eq!(
        fx.one("SELECT state FROM workload WHERE idempotency_key = 'k1'"),
        "COMPLETED"
    );
    assert_eq!(fx.count("SELECT count(*) FROM workload_idempotency"), 1);
    let events = fx.events();
    let intent = events
        .iter()
        .position(|e| e == "workload.intent_recorded")
        .unwrap();
    let outcome = events.iter().position(|e| e == "workload.outcome").unwrap();
    assert!(intent < outcome);
}

#[test]
fn the_authority_prepares_the_environment_a_permitted_launch_needs_and_nothing_falls_back() {
    // No sandbox attached: version 4's host path, refused by the floor.
    let mut fx = Fixture::new(custom());
    let run = fx.run("r1", &[GRANT]);
    let body = fx.answered(&run, "k1", &call(TRUE, &[]));
    let (environment, reason, _) = denied(&body);
    assert_eq!(environment, ActionEnvironment::Host);
    assert_eq!(reason, ProcessDecisionReason::HostExecutionDisabled);
    assert!(fx.fake.operations().is_empty());
    evidence("no-sandbox-host-floor-denies", "HOST_EXECUTION_DISABLED");

    // A sandbox, and no environment for the run yet: the authority prepares
    // one -- recorded and measured -- and the launch runs there.
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let body = fx.ran(&run, "k1", &call(FIXTURE, &[]));
    let (plan, out) = result(&body);
    assert_eq!(plan.environment, ActionEnvironment::Sandbox);
    assert_eq!(
        fx.fake.operations(),
        [
            "environment.list",
            "environment.prepare",
            "workload.start",
            "workload.collect"
        ]
    );
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM environment WHERE environment_id = '{}'",
            out.environment_id.as_str()
        )),
        "READY"
    );
    evidence("environment-prepared-by-the-authority", "READY");
    // The next launch reuses it.
    let _ = fx.ran(&run, "k2", &call(FIXTURE, &[]));
    assert_eq!(fx.fake.asked_for("environment.prepare").len(), 1);
    // A destroyed one is replaced, not routed around.
    fx.authority()
        .environment_destroy(&out.environment_id)
        .unwrap();
    let body = fx.ran(&run, "k3", &call(FIXTURE, &[]));
    let (_, again) = result(&body);
    assert_ne!(again.environment_id, out.environment_id);
    assert_eq!(fx.fake.asked_for("environment.prepare").len(), 2);
    evidence("destroyed-environment-replaced-no-fallback", "prepared");

    // A denied launch prepares nothing and names no environment.
    let mut fx = fixture();
    let bare = fx.run("r1", &["fs.read:*"]);
    let body = fx.answered(&bare, "d1", &call(FIXTURE, &[]));
    let DwkpBody::ToolDeniedV5(denial) = &body else {
        panic!("denied: {body:?}")
    };
    let action = denial.plan.actions.as_slice()[0].workload.as_ref().unwrap();
    assert_eq!(action.environment_id, None);
    assert_eq!(action.decision.reason, ProcessDecisionReason::NoCapability);
    assert!(fx.fake.asked_for("environment.prepare").is_empty());
    assert_eq!(fx.count("SELECT count(*) FROM environment"), 0);
    evidence("denied-launch-prepares-nothing", "NO_CAPABILITY");
}

#[test]
fn an_environment_that_cannot_be_prepared_refuses_and_its_attempts_are_bounded() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.fake.prepares.lock().unwrap().extend([false; 16]);
    let body = fx.answered(&run, "p1", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::EnvironmentUnavailable);
    assert!(fx.fake.asked_for("workload.start").is_empty());
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 0);
    evidence(
        "unpreparable-environment-refused-no-fallback",
        "ENVIRONMENT_UNAVAILABLE",
    );
    // Every attempt is an environment of the run: at most eight, ever.
    let max = usize::try_from(super::super::workload::MAX_ENVIRONMENTS_PER_RUN).unwrap();
    for n in 1..max {
        let body = fx.answered(&run, &format!("p{}", n + 1), &call(FIXTURE, &[]));
        assert_eq!(refused(&body), R::EnvironmentUnavailable, "{n}");
    }
    let body = fx.answered(&run, "p-last", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::BudgetExhausted);
    assert_eq!(fx.fake.asked_for("environment.prepare").len(), max);
    evidence("environment-attempts-bounded", "BUDGET_EXHAUSTED");
}

#[test]
fn a_preparation_past_its_deadline_is_unknown_refused_and_never_on_the_host() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    // The deadline expired after the order left: nothing proves whether a
    // container exists.
    fx.fake
        .prepare_errors
        .lock()
        .unwrap()
        .push_back(BrokerError::after_sending(BrokerFailure::Unreachable(
            Unreachable::Timeout,
        )));
    let body = fx.answered(&run, "t1", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::EnvironmentUnavailable);
    assert!(fx.fake.asked_for("workload.start").is_empty());
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 0);
    assert_eq!(
        fx.count("SELECT count(*) FROM environment WHERE state = 'UNKNOWN'"),
        1
    );
    evidence(
        "preparation-timeout-unknown-refused",
        "ENVIRONMENT_UNAVAILABLE",
    );
    // The run's next launch is refused at once: the uncertain environment
    // is its one, and no second broker exchange is made for it.
    let prepares = fx.fake.asked_for("environment.prepare").len();
    let body = fx.answered(&run, "t2", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::EnvironmentNotReady);
    assert_eq!(fx.fake.asked_for("environment.prepare").len(), prepares);
    // Another run's launch first ends it -- its destruction is its only end
    // -- then prepares its own and runs there.
    let other = fx.run("r2", &[GRANT]);
    let body = fx.ran(&other, "o1", &call(FIXTURE, &[]));
    let (_, out) = result(&body);
    assert_eq!(out.residue, ResidueVerdict::Pass);
    assert_eq!(fx.fake.asked_for("environment.destroy").len(), 1);
    assert_eq!(
        fx.count("SELECT count(*) FROM environment WHERE state = 'UNKNOWN'"),
        0
    );
    let operations = fx.fake.operations();
    let first_destroy = operations.iter().position(|o| *o == "environment.destroy");
    let last_prepare = operations.iter().rposition(|o| *o == "environment.prepare");
    assert!(first_destroy < last_prepare, "{operations:?}");
    evidence(
        "uncertain-environment-reclaimed-before-another",
        "destroyed",
    );
}

#[test]
fn an_ended_runs_environment_is_reclaimed_and_live_environments_are_bounded() {
    let mut fx = fixture();
    // A lease's end reaps its runs and records each one's environment
    // DESTROYING at once; the request removes at most one (the M5d closeout,
    // ADR-0052 §8), and the next preparation reclaims what is still pending.
    let mut ended = Vec::new();
    for (n, key) in [("r1", "a1"), ("r1b", "a2")] {
        let run = fx.run(n, &[GRANT]);
        let body = fx.ran(&run, key, &call(FIXTURE, &[]));
        ended.push((run, result(&body).1.environment_id.clone()));
    }
    let (caller, session, epoch) = (fx.caller.unwrap(), fx.session.clone(), fx.epoch);
    assert!(matches!(
        fx.authority()
            .release_lease(&caller, &session, epoch)
            .unwrap(),
        Reply::Done(())
    ));
    let state_of = |fx: &Fixture, environment: &EnvironmentId| {
        fx.one(&format!(
            "SELECT state || ':' || failure FROM environment WHERE environment_id = '{}'",
            environment.as_str()
        ))
    };
    let mut states: Vec<String> = ended.iter().map(|(_, e)| state_of(&fx, e)).collect();
    states.sort();
    assert_eq!(states, ["DESTROYED:REAPED", "DESTROYING:REAPED"]);
    for (run, _) in &ended {
        assert_eq!(
            fx.one(&format!(
                "SELECT state FROM run WHERE run_id = '{}'",
                run.as_str()
            )),
            "REAPED"
        );
    }
    assert_eq!(fx.fake.asked_for("environment.destroy").len(), 1);
    fx.lease();
    let second = fx.run("r2", &[GRANT]);
    let _ = fx.ran(&second, "b1", &call(FIXTURE, &[]));
    for (_, environment) in &ended {
        assert_eq!(state_of(&fx, environment), "DESTROYED:REAPED");
    }
    assert_eq!(fx.fake.asked_for("environment.destroy").len(), 2);
    evidence("ended-runs-environment-reclaimed", "destroyed");
    // Live environments are bounded across runs: with as many as the broker
    // supervises, another launch is refused before anything is prepared.
    let max = usize::try_from(super::super::workload::MAX_LIVE_ENVIRONMENTS).unwrap();
    let mut runs = Vec::new();
    for n in 1..max {
        let run = fx.run(&format!("f{n}"), &[GRANT]);
        fx.ready(&run);
        runs.push(run);
    }
    assert_eq!(
        fx.count(
            "SELECT count(*) FROM environment \
             WHERE state IN ('PREPARING', 'READY', 'DESTROYING', 'UNKNOWN')"
        ),
        i64::try_from(max).unwrap()
    );
    let extra = fx.run("x1", &[GRANT]);
    let prepares = fx.fake.asked_for("environment.prepare").len();
    let workloads = fx.count("SELECT count(*) FROM workload");
    let body = fx.answered(&extra, "x1", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::BudgetExhausted);
    assert_eq!(fx.fake.asked_for("environment.prepare").len(), prepares);
    assert_eq!(fx.count("SELECT count(*) FROM workload"), workloads);
    evidence("live-environments-bounded", "BUDGET_EXHAUSTED");
    // One of them ends: the next launch reclaims it and runs.
    let (caller, epoch) = (fx.caller.unwrap(), fx.epoch);
    let freed = runs.pop().unwrap();
    assert!(matches!(
        fx.authority()
            .release_run(&caller, &session, &freed, epoch)
            .unwrap(),
        Reply::Done(())
    ));
    let body = fx.ran(&extra, "x2", &call(FIXTURE, &[]));
    let (_, out) = result(&body);
    assert_eq!(out.residue, ResidueVerdict::Pass);
    evidence("live-environment-freed-by-an-ended-run", "ran");
}

#[test]
fn nothing_the_call_says_moves_the_launch_and_its_bounds_only_narrow() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let refusal = |fx: &mut Fixture, key: &str, call: &str| refused(&fx.answered(&run, key, call));
    assert_eq!(
        refusal(
            &mut fx,
            "c1",
            r#"{"executable":"/opt/tools/fixture","args":[],"cwd":"/workspace/src"}"#
        ),
        R::WorkingDirectoryUnsupported
    );
    evidence(
        "cwd-other-than-workspace-refused",
        "WORKING_DIRECTORY_UNSUPPORTED",
    );
    assert_eq!(
        refusal(&mut fx, "c2", &call("/opt/tools/not-in-manifest", &[])),
        R::ExecutableNotInImage
    );
    assert_eq!(
        refusal(&mut fx, "c3", &call("/usr/bin/env", &[])),
        R::ExecutableNotInImage
    );
    evidence(
        "executable-not-in-manifest-refused",
        "EXECUTABLE_NOT_IN_IMAGE",
    );
    assert!(fx.fake.asked_for("workload.start").is_empty());
    // A narrowing is honoured; the workspace root is the one directory.
    let body = fx.ran(
        &run,
        "c4",
        r#"{"executable":"/opt/tools/fixture","args":[],"cwd":"/workspace","timeout_seconds":7,"max_stream_bytes":512}"#,
    );
    let (plan, _) = result(&body);
    let action = plan.actions.as_slice()[0].workload.as_ref().unwrap();
    assert_eq!(action.timeout_seconds.get(), 7);
    assert_eq!(action.max_stream_bytes.get(), 512);
    let spec = fx.fake.asked_for("workload.start")[0]
        .workload
        .clone()
        .unwrap();
    assert_eq!(spec.wall_clock.get(), 7);
    assert_eq!(spec.stream_limit.get(), 512);
    evidence("narrowed-bounds-honoured", "7s-512B");
    // A policy cap narrows further, never widens.
    let body = fx.ran(&run, "c5", &call(CAPPED, &[]));
    let (plan, _) = result(&body);
    let action = plan.actions.as_slice()[0].workload.as_ref().unwrap();
    assert_eq!(action.max_stream_bytes.get(), 32);
    evidence("policy-cap-narrows-stream-bound", "32B");
}

#[test]
fn one_key_names_one_invocation_across_every_tool_and_a_launch_is_never_run_twice() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT, "fs.stat:*"]);
    fx.ready(&run);
    fx.fake.running(2);
    let Dispatched::Parked(parked) = fx.exec(&run, "k1", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    // A concurrent duplicate, while the first runs: refused, nothing started.
    let body = fx.answered(&run, "k1", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::IdempotencyKeyReused);
    evidence("concurrent-duplicate-key-refused", "IDEMPOTENCY_KEY_REUSED");
    // Another key, the same environment: one at a time.
    let body = fx.answered(&run, "k2", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::EnvironmentBusy);
    evidence("second-launch-while-running-refused", "ENVIRONMENT_BUSY");
    // The workload's key is bound for a file operation too.
    let stat = fx.message(
        &run,
        4,
        "direwolf.tool.invoke",
        Some("k1"),
        r#"{"fs_stat":{"path":"/workspace"}}"#,
    );
    match fx.ask(&stat) {
        DwkpBody::ToolRefusedV4(r) => assert_eq!(r.reason.as_str(), "IDEMPOTENCY_KEY_REUSED"),
        other => panic!("not refused: {other:?}"),
    }
    let _ = fx.settle(parked);
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1);
    // A file operation's key is bound for a launch.
    let stat = fx.message(
        &run,
        4,
        "direwolf.tool.invoke",
        Some("f1"),
        r#"{"fs_stat":{"path":"/workspace"}}"#,
    );
    assert!(matches!(fx.ask(&stat), DwkpBody::ToolResultV4(_)));
    let body = fx.answered(&run, "f1", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::IdempotencyKeyReused);
    // And once ended, the same key is still never run again.
    let body = fx.answered(&run, "k1", &call(FIXTURE, &[]));
    assert_eq!(refused(&body), R::IdempotencyKeyReused);
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1);
    evidence("key-one-namespace-every-tool", "IDEMPOTENCY_KEY_REUSED");
}

#[test]
fn a_preview_decides_where_it_would_run_and_runs_or_prepares_nothing() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    // No environment yet: the plan, with none named -- and none prepared.
    let body = fx.preview(&run, &call(FIXTURE, &[]));
    let DwkpBody::ToolPreviewedV5(preview) = body else {
        panic!("previewed: {body:?}")
    };
    let action = preview.plan.actions.as_slice()[0]
        .workload
        .as_ref()
        .unwrap();
    assert_eq!(action.environment_id, None);
    assert_eq!(preview.plan.effect, DecisionEffect::Allow);
    assert!(fx.fake.asked_for("environment.prepare").is_empty());
    let environment = fx.ready(&run);
    let body = fx.preview(&run, &call(FIXTURE, &[]));
    let DwkpBody::ToolPreviewedV5(preview) = body else {
        panic!("previewed: {body:?}")
    };
    assert_eq!(preview.plan.environment, ActionEnvironment::Sandbox);
    let action = preview.plan.actions.as_slice()[0]
        .workload
        .as_ref()
        .unwrap();
    assert_eq!(action.environment_id.as_ref(), Some(&environment));
    assert_eq!(
        action.assurance,
        Some(ExecutionAssurance::ContainerIsolation)
    );
    assert!(fx.fake.asked_for("workload.start").is_empty());
    assert_eq!(fx.count("SELECT count(*) FROM workload"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM workload_idempotency"), 0);
    evidence("preview-decides-runs-nothing", "SANDBOX");
}

#[test]
fn workspace_exec_hygiene_is_kept_by_the_trusted_launcher_or_denied() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    // Kept: the launcher starts it, and the plan says so.
    let body = fx.ran(&run, "h1", &call(HYGIENIC, &["a"]));
    let (plan, _) = result(&body);
    let action = plan.actions.as_slice()[0].workload.as_ref().unwrap();
    assert_eq!(action.launch, ExecLaunch::Hygiene);
    assert_eq!(action.decision.rule_id.as_str(), "hygiene");
    let start = fx.fake.asked_for("workload.start").pop().unwrap();
    let spec = start.workload.unwrap();
    assert_eq!(
        spec.launch,
        dwk_proto::brokerp::workload::WorkloadLaunch::Hygiene
    );
    evidence("hygiene-kept-by-the-launcher", "HYGIENE");
    // pytest: its cache disabled first, then exactly the call's arguments.
    let body = fx.ran(&run, "h2", &call(PYTEST, &["-q", "tests"]));
    let (plan, _) = result(&body);
    let action = plan.actions.as_slice()[0].workload.as_ref().unwrap();
    assert_eq!(action.arg_count.get(), 4);
    let spec = fx
        .fake
        .asked_for("workload.start")
        .pop()
        .unwrap()
        .workload
        .unwrap();
    let args: Vec<&str> = spec
        .args
        .iter()
        .map(dwk_proto::wire::scalar::ProcessArg::as_str)
        .collect();
    assert_eq!(args, ["-p", "no:cacheprovider", "-q", "tests"]);
    evidence("hygiene-pytest-cache-disabled-first", "-p no:cacheprovider");
    // Undone by the call's own arguments, or no real-tool evidence: denied.
    let starts = fx.fake.asked_for("workload.start").len();
    for (key, executable, args) in [
        ("u1", GIT, &["-c", "core.pager=less", "log"][..]),
        ("u2", PYTEST, &["-p", "cacheprovider"]),
        ("u3", CARGO, &["build"]),
        // npm has a profile (ADR-0054); a subcommand it does not keep is refused.
        ("u4", NPM, &["run", "build"]),
    ] {
        let body = fx.answered(&run, key, &call(executable, args));
        let (environment, reason, rule) = denied(&body);
        assert_eq!(environment, ActionEnvironment::Sandbox, "{executable}");
        assert_eq!(
            reason,
            ProcessDecisionReason::ObligationUnenforceable,
            "{executable}"
        );
        assert_eq!(rule, "hygiene");
    }
    assert_eq!(fx.fake.asked_for("workload.start").len(), starts);
    evidence(
        "hygiene-undone-or-unevidenced-denied",
        "OBLIGATION_UNENFORCEABLE",
    );
}

#[test]
fn the_shipped_packs_sandbox_rules_run_with_hygiene_kept_or_deny_honestly() {
    // (pack, executable, args, what happens, the rule that decided it)
    for (pack, executable, args, runs, want, want_rule) in [
        // A known tool runs, its hygiene kept by the launcher.
        (
            "balanced",
            GIT,
            &["status"][..],
            true,
            None,
            "allow-known-tools",
        ),
        // A known tool whose hygiene has no real-tool evidence yet: denied.
        (
            "balanced",
            CARGO,
            &["build"],
            false,
            Some(ProcessDecisionReason::ObligationUnenforceable),
            "allow-known-tools",
        ),
        // An unknown one needs an approval, which an unattended run cannot
        // get before M6.
        (
            "balanced",
            TRUE,
            &[],
            false,
            Some(ProcessDecisionReason::DeniedByRule),
            "deny-approval-needed-when-unattended",
        ),
        ("power", TRUE, &[], true, None, "allow-sandbox-exec"),
    ] {
        let mut fx = Fixture::new(PolicySet::shipped(pack).unwrap());
        fx.attach(IMAGE);
        let run = fx.run("r1", &[GRANT]);
        fx.ready(&run);
        let body = fx.ran(&run, "s1", &call(executable, args));
        if runs {
            let (plan, _) = result(&body);
            let action = plan.actions.as_slice()[0].workload.as_ref().unwrap();
            assert_eq!(action.decision.rule_id.as_str(), want_rule, "{pack}");
            assert_eq!(action.launch, ExecLaunch::Hygiene, "{pack} {executable}");
            assert_eq!(fx.fake.asked_for("workload.start").len(), 1, "{pack}");
            evidence(&format!("shipped-{pack}-{want_rule}-runs"), "HYGIENE");
        } else {
            let (environment, reason, rule) = denied(&body);
            assert_eq!(environment, ActionEnvironment::Sandbox, "{pack}");
            assert_eq!(Some(reason), want, "{pack} {executable} {rule}");
            assert_eq!(rule, want_rule, "{pack} {executable}");
            assert!(fx.fake.asked_for("workload.start").is_empty(), "{pack}");
            assert_eq!(fx.count("SELECT count(*) FROM workload"), 0);
            evidence(&format!("shipped-{pack}-{rule}-denied"), reason.as_str());
        }
    }
}

#[test]
fn od9_a_concrete_grant_means_the_manifests_executable_in_the_runs_image() {
    let mut fx = fixture();
    // Resolved against the manifest: covers the image's executable.
    let concrete = format!("process.exec:{FIXTURE}");
    let run = fx.run("r1", &[&concrete]);
    fx.ready(&run);
    let body = fx.ran(&run, "o1", &call(FIXTURE, &[]));
    let _ = result(&body);
    assert_eq!(
        fx.one("SELECT capability FROM run_grant WHERE capability LIKE 'process.exec:%'"),
        format!("process.exec:{FIXTURE}@{FIXTURE_SHA}")
    );
    assert_eq!(fx.count("SELECT count(*) FROM run_image"), 1);
    assert_eq!(fx.one("SELECT image FROM run_image"), IMAGE);
    evidence("od9-concrete-grant-resolved-against-manifest", "covers");
    // It covers nothing else.
    let body = fx.answered(&run, "o2", &call(CAPPED, &[]));
    let (_, reason, _) = denied(&body);
    assert_eq!(reason, ProcessDecisionReason::NoCapability);
    // A path the manifest does not name, or another pinned digest: withheld.
    let run2 = fx.run(
        "r2",
        &[
            "process.exec:/opt/tools/absent",
            &format!("process.exec:{FIXTURE}@{TRUE_IN_IMAGE_SHA}"),
        ],
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM run_grant WHERE run_id = '{}' AND capability LIKE 'process.exec:%'",
            run2.as_str()
        )),
        0
    );
    evidence("od9-unmanifested-grant-withheld", "withheld");
}

#[test]
fn od9_a_host_resolved_grant_covers_no_image_executable() {
    // Admitted before an execution environment was configured: the grant
    // means the host's file, whose digest is not the manifest's.
    let mut fx = Fixture::new(custom());
    let concrete = format!("process.exec:{TRUE}");
    let run = fx.run("r1", &[&concrete]);
    let host = fx.one("SELECT capability FROM run_grant WHERE capability LIKE 'process.exec:%'");
    // The host's canonical file, whichever it is, and its own digest.
    assert!(host.starts_with("process.exec:/usr/"), "{host}");
    assert!(!host.ends_with(TRUE_IN_IMAGE_SHA));
    fx.attach(IMAGE);
    fx.ready(&run);
    let body = fx.answered(&run, "h1", &call(TRUE, &[]));
    let (environment, reason, _) = denied(&body);
    assert_eq!(environment, ActionEnvironment::Sandbox);
    assert_eq!(reason, ProcessDecisionReason::NoCapability);
    assert!(fx.fake.asked_for("workload.start").is_empty());
    evidence("od9-host-resolved-grant-covers-nothing", "NO_CAPABILITY");
}

/// A run never outlives its incarnation and an incarnation attaches one
/// configuration, so a run bound to another image than its environment's,
/// or to another manifest than the authority's, is never produced by the
/// authority itself. The binding is planted in the store -- the one row a
/// test writes -- to prove the guard that stands behind that, before the
/// database's own trigger would.
#[test]
fn od9_a_run_bound_to_another_image_or_manifest_runs_nothing() {
    for (case, image, planted) in [
        ("image", OTHER_IMAGE, None),
        ("manifest", IMAGE, Some("ef".repeat(32))),
    ] {
        let mut fx = Fixture::new(custom());
        let run = fx.run("r1", &[GRANT]);
        let bound = planted.unwrap_or_else(|| {
            super::super::workload::ImageBinding::of(&sandbox(IMAGE, &manifest())).manifest_sha256
        });
        fx.db()
            .execute(
                "INSERT INTO run_image (run_id, image, manifest_sha256, recorded_ms)                  VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![run.as_str(), image, bound],
            )
            .unwrap();
        fx.attach(IMAGE);
        fx.ready(&run);
        let body = fx.answered(&run, "i1", &call(FIXTURE, &[]));
        assert_eq!(refused(&body), R::ImageChanged, "{case}");
        assert!(fx.fake.asked_for("workload.start").is_empty());
        assert_eq!(fx.count("SELECT count(*) FROM workload"), 0);
        evidence(&format!("od9-{case}-changed-refused"), "IMAGE_CHANGED");
    }
}

#[test]
fn an_uncertain_collection_is_unknown_and_costs_the_environment() {
    for (case, answer) in [
        (
            "indeterminate",
            Err(BrokerError::after_sending(BrokerFailure::Indeterminate(
                Indeterminate::WorkloadUnconfirmed,
            ))),
        ),
        (
            "unreachable",
            Err(BrokerError::before_sending(BrokerFailure::Unreachable(
                Unreachable::Connect,
            ))),
        ),
        (
            // A refusal of the collection says nothing of the workload.
            "collection-refused",
            Err(BrokerError::after_sending(BrokerFailure::Refused(
                BrokerRefusal::ChannelMismatch,
            ))),
        ),
        (
            "environment-gone",
            Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
                ran(WorkloadEnding::EnvironmentGone, b"", Verdict::Unobservable),
                None,
            ))),
        ),
    ] {
        let mut fx = fixture();
        let run = fx.run("r1", &[GRANT]);
        let environment = fx.ready(&run);
        fx.fake.running(1);
        fx.fake.then_collect(answer);
        let body = fx.ran(&run, "u1", &call(FIXTURE, &[]));
        let (reason, destroyed) = failed(&body);
        assert_eq!(reason, F::OutcomeUnknown, "{case}");
        assert_eq!(destroyed, Some(true), "{case}");
        assert_eq!(
            fx.one("SELECT state FROM workload WHERE idempotency_key = 'u1'"),
            "UNKNOWN"
        );
        assert_eq!(
            fx.one(&format!(
                "SELECT state FROM environment WHERE environment_id = '{}'",
                environment.as_str()
            )),
            "DESTROYED",
            "{case}"
        );
        assert!(fx.fake.operations().contains(&"environment.destroy"));
        evidence(
            &format!("collection-{case}-unknown-destroyed"),
            "OUTCOME_UNKNOWN",
        );
    }
}

#[test]
fn a_run_that_never_began_or_a_refused_start_fails_and_runs_nothing() {
    // The supervisor could not start the runtime's client after answering.
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let environment = fx.ready(&run);
    fx.fake
        .then_collect(Ok(BrokerDelivery::WorkloadCollected(Collected::NeverRan(
            BrokerRefusal::ExecSetupFailed,
            None,
        ))));
    let body = fx.ran(&run, "n1", &call(FIXTURE, &[]));
    let (reason, destroyed) = failed(&body);
    assert_eq!(reason, F::BrokerExecutionError);
    assert_eq!(destroyed, Some(false));
    assert_eq!(
        fx.one("SELECT state FROM workload WHERE idempotency_key = 'n1'"),
        "FAILED"
    );
    evidence("never-ran-failed-kept", "FAILED");
    // A start refused for the executable's bytes, or a drifted environment.
    for (refusal, expected, destroys) in [
        (BrokerRefusal::DigestMismatch, F::ExecutableChanged, false),
        (
            BrokerRefusal::EnvironmentNotClean,
            F::EnvironmentNotClean,
            true,
        ),
        (BrokerRefusal::WorkloadInUse, F::BrokerExecutionError, false),
    ] {
        let mut fx = fixture();
        let run = fx.run("r1", &[GRANT]);
        fx.ready(&run);
        fx.fake
            .then_start(Err(BrokerError::after_sending(BrokerFailure::Refused(
                refusal,
            ))));
        let body = fx.answered(&run, "s1", &call(FIXTURE, &[]));
        let (reason, destroyed) = failed(&body);
        assert_eq!(reason, expected, "{refusal:?}");
        assert_eq!(destroyed, Some(destroys), "{refusal:?}");
        assert!(fx.fake.asked_for("workload.collect").is_empty());
        evidence(
            &format!("start-refused-{}", refusal.as_str().to_lowercase()),
            expected.as_str(),
        );
    }
    let _ = environment;
}

#[test]
fn a_residue_not_proved_clean_is_answered_and_takes_the_environment_down() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let environment = fx.ready(&run);
    fx.fake
        .then_collect(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
            ran(WorkloadEnding::TimedOut, b"partial", Verdict::Fail),
            None,
        ))));
    let body = fx.ran(&run, "r1", &call(FIXTURE, &[]));
    let (_, out) = result(&body);
    assert_eq!(out.ending, SandboxEnding::TimedOut);
    assert_eq!(out.residue, ResidueVerdict::Fail);
    assert!(out.environment_destroyed);
    assert_eq!(
        fx.one(&format!(
            "SELECT state FROM environment WHERE environment_id = '{}'",
            environment.as_str()
        )),
        "DESTROYED"
    );
    evidence("residue-fail-environment-destroyed", "destroyed");
}

/// W8–W11 (ADR-0052 §9) through the public route: a crash at each window,
/// then a restart -- the workload `UNKNOWN` (or its outcome kept), its
/// environment destroyed because nothing proves it quiet, and the key never
/// run again. Since the M5d closeout the restart destroys a clean one too
/// (W11): the restart reaps its run, which can never use it again.
#[test]
fn a_crash_in_every_window_of_the_public_route_is_never_run_again() {
    for (point, state, why) in [
        (
            CrashPoint::WorkloadAfterIntent,
            "UNKNOWN",
            "WORKLOAD_INTERRUPTED",
        ),
        (
            CrashPoint::WorkloadAfterStart,
            "UNKNOWN",
            "WORKLOAD_INTERRUPTED",
        ),
        (
            CrashPoint::WorkloadAfterBroker,
            "UNKNOWN",
            "WORKLOAD_INTERRUPTED",
        ),
        (CrashPoint::WorkloadAfterOutcome, "COMPLETED", "REAPED"),
    ] {
        let mut fx = Fixture::with(custom(), Some(stop_at(point)));
        fx.attach(IMAGE);
        let run = fx.run("r1", &[GRANT]);
        let environment = fx.ready(&run);
        let message = fx.message(
            &run,
            5,
            "direwolf.tool.invoke",
            Some("w1"),
            &format!(r#"{{"process_exec":{}}}"#, call(FIXTURE, &[])),
        );
        let caller = fx.caller.unwrap();
        let stopped = match fx.authority().dispatch_parkable(&caller, &message) {
            Err(_) => true,
            Ok(Dispatched::Parked(mut parked)) => {
                (0..10).any(|_| fx.authority().resume(&mut parked).is_err())
            }
            Ok(Dispatched::Answer(body)) => panic!("{point}: answered {body:?}"),
        };
        assert!(stopped, "{point}: the hook stopped it");
        let starts = fx.fake.asked_for("workload.start").len();
        fx.restart(Some(IMAGE));
        assert_eq!(
            fx.one("SELECT state FROM workload WHERE idempotency_key = 'w1'"),
            state,
            "{point}"
        );
        assert_eq!(
            fx.one(&format!(
                "SELECT state || ':' || failure FROM environment WHERE environment_id = '{}'",
                environment.as_str()
            )),
            format!("DESTROYED:{why}"),
            "{point}"
        );
        // The retry of the same key, after the restart: refused, never run.
        // The run is fenced by the new epoch; a run of the new one asks.
        let run = fx.run("r2", &[GRANT]);
        let message = fx.message(
            &run,
            5,
            "direwolf.tool.invoke",
            Some("w1"),
            &format!(r#"{{"process_exec":{}}}"#, call(FIXTURE, &[])),
        );
        assert_eq!(
            refused(&fx.ask(&message)),
            R::IdempotencyKeyReused,
            "{point}"
        );
        assert_eq!(fx.fake.asked_for("workload.start").len(), starts, "{point}");
        evidence(
            &format!("crash-{}-public-route", point.letter()),
            &format!("{state}-never-rerun"),
        );
    }
}

#[test]
fn the_broker_is_asked_only_what_the_authority_decided() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let hostile = [
        "--user",
        "0",
        "--privileged",
        "-e",
        "LD_PRELOAD=/x",
        "$(id)",
        "--workdir",
        "/",
    ];
    let _ = fx.ran(&run, "a1", &call(FIXTURE, &hostile));
    let spec = fx.fake.asked_for("workload.start")[0]
        .workload
        .clone()
        .unwrap();
    let args: Vec<&str> = spec
        .args
        .iter()
        .map(dwk_proto::wire::scalar::ProcessArg::as_str)
        .collect();
    // Exactly the arguments, as data; nothing else rides in the start.
    assert_eq!(args, hostile);
    assert_eq!(spec.executable.as_str(), FIXTURE);
    evidence("hostile-arguments-are-data", "exact");
}

// A sandboxed launch's credential (M5d.3): this fake, and real keyring values.
#[path = "workload_secret_tests.rs"]
mod secret;

/// M5d.4: the workspace contract on the authority's side.
#[path = "workspace_route_tests.rs"]
mod workspace;

/// M5d.6: a run's release ends its environment.
#[path = "release_route_tests.rs"]
mod release;

/// F-01: taint that follows the content a run receives.
#[path = "taint_route_tests.rs"]
mod taint;

/// M6.1: the approval binding, built from the real authority's records.
#[path = "binding_route_tests.rs"]
mod binding;

/// M6.2: the approval registry -- requests, decisions, atomic use.
#[path = "approval_route_tests.rs"]
mod approval;

/// M6.4 (ADR-0084, Proposed): standing grants through the real route, with
/// the test builds' presence fixture -- creation, use with the intent, the
/// limits, the fence, the grantor's revocation, and the crash children.
#[path = "grant_route_tests.rs"]
mod grant;

/// M6.5 (ADR-0085, Proposed): the hierarchical budget ledger through the
/// real route -- roots at admission, spends with their intents, the test
/// builds' hierarchy, the generated sequences, the races, and the crash
/// children.
#[path = "budget_route_tests.rs"]
mod budget;

/// M6.5.1 (ADR-0085, Proposed): the ledger's new dimensions through the
/// real routes -- a workload's capture capacity at its policy-narrowed
/// bound, a `PROXY_ONLY` environment's allowance at its preparation --
/// schema 19's migration and its checks, the races and the crash children.
#[path = "budget_resource_tests.rs"]
mod budget_resources;

/// M6.3.2 (ADR-0083, ADR-0052 §8): a launch still running when the server
/// stops in order is dropped by the worker -- never waited for, never
/// started again, its connection answered "stopped" -- and is `UNKNOWN` at
/// the next start, its environment destroyed: the stop adds no ending of
/// its own, and admits no effect.
#[test]
fn m6_3_2_a_launch_parked_at_the_stop_is_dropped_unknown_and_never_run_again() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    let environment = fx.ready(&run);
    // The workload runs on for longer than any stop would wait.
    fx.fake.running(1_000_000);
    let message = fx.message(
        &run,
        5,
        "direwolf.tool.invoke",
        Some("p1"),
        &format!(r#"{{"process_exec":{}}}"#, call(FIXTURE, &[])),
    );
    let caller = fx.caller.unwrap();
    let worker = crate::server::testing::worker(fx.authority().handle().unwrap());
    let answered = worker.dispatch(caller, message);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while fx.fake.asked_for("workload.start").is_empty() {
        assert!(std::time::Instant::now() < deadline, "never started");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let started = std::time::Instant::now();
    let report = worker.stop();
    assert!(report.complete(), "{report:?}");
    assert_eq!(report.abandoned_launches, 1, "dropped, not waited for");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the stop did not wait for the workload"
    );
    assert_eq!(
        answered
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap(),
        None,
        "its connection reads the server as stopped"
    );
    assert_eq!(fx.fake.asked_for("workload.start").len(), 1, "started once");
    fx.restart(Some(IMAGE));
    assert_eq!(
        fx.one("SELECT state FROM workload WHERE idempotency_key = 'p1'"),
        "UNKNOWN"
    );
    assert_eq!(
        fx.one(&format!(
            "SELECT state || ':' || failure FROM environment WHERE environment_id = '{}'",
            environment.as_str()
        )),
        "DESTROYED:WORKLOAD_INTERRUPTED"
    );
    assert_eq!(
        fx.fake.asked_for("workload.start").len(),
        1,
        "never started again"
    );
    shutdown_evidence("parked-launch-dropped-unknown", "UNKNOWN-never-rerun");
}

/// One M6.3.2 evidence line (`make authority-shutdown-evidence`), printed
/// after the case's assertions: the real worker on a real authority and
/// store, its broker a fake one -- `component`, a complete stop.
fn shutdown_evidence(case: &str, outcome: &str) {
    println!(
        "SHUTDOWN-EVIDENCE {{\"suite\":\"authority-shutdown\",\"case\":\"{case}\",\"level\":\
         \"component\",\"stop\":\"complete\",\"outcome\":\"{outcome}\"}}"
    );
}

/// M6.3.2 (ADR-0083 §2-§3): a connection's request and a new connection's
/// holder, queued while the worker is in a job and the stop already asked
/// for, are taken after the cut-off and refused unbegun: no launch started,
/// no lease, no holder; the request's connection reads the server as stopped.
#[test]
fn m6_3_2_a_request_and_a_holder_queued_behind_the_stop_are_refused_unbegun() {
    let mut fx = fixture();
    let run = fx.run("r1", &[GRANT]);
    fx.ready(&run);
    let message = fx.message(
        &run,
        5,
        "direwolf.tool.invoke",
        Some("c1"),
        &format!(r#"{{"process_exec":{}}}"#, call(FIXTURE, &[])),
    );
    let caller = fx.caller.unwrap();
    let subject = AuthenticatedSubject::unix_uid(fx.runtime);
    let worker = crate::server::testing::worker(fx.authority().handle().unwrap());
    let release = worker.hold();
    worker.request_stop();
    let dispatched = worker.queue_dispatch(caller, message);
    let connected = worker.queue_connect(subject);
    let _ = release.send(());
    let report = worker.stop();
    assert!(report.complete(), "{report:?}");
    assert!(
        dispatched
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap()
            .is_err(),
        "the request was answered as stopped, not dispatched"
    );
    assert!(
        connected
            .recv_timeout(std::time::Duration::from_secs(20))
            .is_err(),
        "no holder was minted"
    );
    assert!(
        fx.fake.asked_for("workload.start").is_empty(),
        "nothing started"
    );
    assert_eq!(
        fx.count("SELECT count(*) FROM workload WHERE idempotency_key = 'c1'"),
        0,
        "no intent recorded"
    );
    shutdown_evidence("cutoff-refuses-dispatch", "STOPPED");
    shutdown_evidence("cutoff-refuses-holder", "none");
}

/// M6.3: the approver endpoint's operations -- list, show, decide -- on the
/// real registry, and through the real endpoint and worker.
#[path = "approver_route_tests.rs"]
mod approver;

/// M6.3.1: approval fatigue and revocation -- the per-run request rate, the
/// repetition fault and the grantor's revocation -- on the real registry,
/// and through the real endpoint and worker.
#[path = "hardening_route_tests.rs"]
mod hardening;

/// F-18: a revocation's two phases.
#[path = "ownership_route_tests.rs"]
mod ownership;

/// F-02: an authority's end, serialised with every effect already decided.
#[path = "concurrency_route_tests.rs"]
mod concurrency;

/// M6.7: cross-boundary adversarial evidence -- approvals, standing grants
/// and the budget ledger held together in one authority context.
#[path = "adversarial_route_tests.rs"]
mod adversarial;

// ===========================================================================
// F-17 (ADR-0061, Proposed): a workload's egress, decided by both gates at
// its launch, recorded with its intent, settled with its outcome.
// ===========================================================================

/// What a fake broker's report says: the destinations named reached, with
/// these bytes back; nothing else. Consistent with `egress` whenever every
/// destination named is one some cell allows.
fn egress_report(egress: &WorkloadEgress, reached: &[(&str, u64)]) -> WorkloadEgressReport {
    let none = || EgressCountList::new(Vec::new()).unwrap();
    let targets = egress
        .targets
        .iter()
        .map(|t| {
            let down = reached
                .iter()
                .find(|(host, _)| *host == t.host.as_str())
                .map(|(_, down)| *down);
            WorkloadEgressTargetReport {
                reached: down.is_some(),
                dispositions: none(),
                bytes_upstream: ByteCount::new(0).unwrap(),
                bytes_downstream: ByteCount::new(down.unwrap_or(0)).unwrap(),
                addresses: dwk_proto::brokerp::egress::EgressAddressUses::new(Vec::new()).unwrap(),
                addresses_omitted: EgressCountValue::new(0).unwrap(),
            }
        })
        .collect();
    WorkloadEgressReport {
        exposed: !reached.is_empty(),
        targets: WorkloadEgressTargetReports::new(targets).unwrap(),
        unattributed: none(),
    }
}

const EGRESS_POLICY: &str = r#"schema_version = 1

[meta]
name = "f17"

[[rule]]
id = "allow-sandbox-exec"
effect = "ALLOW"
when.verb = "process.exec"
when.environment = "sandbox"

[[rule]]
id = "deny-blocked-host"
effect = "DENY"
reason = "PROFILE_CEILING"
when.verb = ["network.https"]
when.host_matches = ["blocked.example.com"]

[[rule]]
id = "allow-captured-host"
effect = "ALLOW"
when.verb = ["network.https"]
when.host_matches = ["captured.example.com"]
obligations = ["require_artifact_capture"]

[[rule]]
id = "approve-egress-when-tainted"
effect = "REQUIRE_APPROVAL"
reason = "UNTRUSTED_CONTENT_IN_RUN"
when.verb = ["network.https"]
when.taint_level = ["EXTERNAL_UNTRUSTED"]
when.destination_novel = true
approval.scope = "exact_action"
approval.ttl = "10m"
approval.max_uses = 1

[[rule]]
id = "deny-internal-ranges"
effect = "DENY"
reason = "SANDBOX_ESCAPE_VECTOR"
when.verb = ["network.https"]
when.ip_in = ["10.0.0.0/8"]

[[rule]]
id = "allow-https-egress"
effect = "ALLOW"
when.verb = ["network.https"]
when.environment = "sandbox"
obligations = ["max_output_bytes=4096"]

[[rule]]
id = "allow-fs"
effect = "ALLOW"
when.verb = ["fs.read", "fs.stat"]

[[rule]]
id = "default"
effect = "DENY"
reason = "NO_MATCHING_RULE"

[[postcondition]]
id = "deny-approval-needed-when-unattended"
effect = "DENY"
reason = "NO_HUMAN_AVAILABLE"
when.provisional_effect = ["REQUIRE_APPROVAL"]
when.origin = ["scheduled", "channel", "subagent", "api"]
unless.standing_grant = true
"#;

const ALLOWED: &str = "network.https:allowed.example.com";
const BLOCKED: &str = "network.https:blocked.example.com";
/// A host whose one allowing rule asks what no tunnel can keep.
const CAPTURED: &str = "network.https:captured.example.com";

fn egress_policy() -> PolicySet {
    PolicySet {
        profile: "f17".to_owned(),
        sources: vec![PolicySource {
            name: "f17.toml".to_owned(),
            text: EGRESS_POLICY.to_owned(),
        }],
    }
}

fn proxy_sandbox(image: &str) -> SandboxConfig {
    SandboxConfig::proxy_only(
        TRUE,
        "/run/dw-fake-runtime.sock",
        image,
        PROBE,
        crate::sandbox::EgressConfig::new(&"c".repeat(64), 8, 1 << 30, 1 << 30).unwrap(),
        WorkspaceSetting::UnverifiedEvidence,
    )
    .unwrap()
    .with_workloads(&manifest(), WorkloadBudget::default())
    .unwrap()
}

/// A `PROXY_ONLY` fixture under the F-17 policy, its profile declaring HTTPS.
fn proxy_fixture_with(hook: Option<CrashHook>) -> Fixture {
    let mut declared = DECLARED.to_vec();
    declared.push("network.https:*");
    let mut fx = Fixture::with_declared(egress_policy(), hook, &declared);
    fx.authority().attach_sandbox(proxy_sandbox(IMAGE)).unwrap();
    fx
}

fn proxy_fixture() -> Fixture {
    proxy_fixture_with(None)
}

/// The cell's allowed pieces: v4 in no range, v6 in no range, 10.0.0.0/8.
fn pieces(cell: &dwk_proto::brokerp::egress::EgressCell) -> [bool; 3] {
    [
        cell.allowed.get(0),
        cell.allowed.get(1),
        cell.allowed.get(2),
    ]
}

fn destination<'a>(
    egress: &'a WorkloadEgress,
    host: &str,
) -> &'a dwk_proto::brokerp::egress::WorkloadEgressTarget {
    egress
        .targets
        .iter()
        .find(|t| t.host.as_str() == host)
        .unwrap()
}

/// F-06 (ADR-0071): a rule requiring `destination_allowlisted` decides a
/// workload's tunnels by the operator's allowlist for the `workload` path --
/// at launch, every cell, nothing else changed.
#[test]
fn f06_a_workload_reaches_only_what_the_operator_allowlisted_for_workloads() {
    let rule = "when.environment = \"sandbox\"\nobligations = [\"max_output_bytes=4096\"]";
    assert_eq!(EGRESS_POLICY.matches(rule).count(), 1);
    let policy = PolicySet {
        profile: "f17".to_owned(),
        sources: vec![PolicySource {
            name: "f17.toml".to_owned(),
            text: EGRESS_POLICY.replace(
                rule,
                "when.environment = \"sandbox\"\nwhen.destination_allowlisted = true\n\
                 obligations = [\"max_output_bytes=4096\"]",
            ),
        }],
    };
    let entry = |scope: &str| {
        crate::state::egress_allowlist::EgressAllowlist::parse(&format!(
            "schema_version = 1\n[[destination]]\nname = \"allowed\"\n\
             host = \"allowed.example.com\"\nport = 443\nscope = [\"{scope}\"]\n\
             purpose = \"F-06\"\n"
        ))
        .unwrap()
    };
    let decide = |list: crate::state::egress_allowlist::EgressAllowlist| {
        let mut declared = DECLARED.to_vec();
        declared.push("network.https:*");
        let mut fx = Fixture::with_declared(policy.clone(), None, &declared);
        fx.config.egress = list;
        fx.start(None);
        fx.authority().attach_sandbox(proxy_sandbox(IMAGE)).unwrap();
        fx.clock.advance(1);
        fx.lease();
        let run = fx.run("r1", &[GRANT, ALLOWED, "network.https:other.example.com"]);
        fx.ready(&run);
        let body = fx.ran(&run, "k1", &call(FIXTURE, &[]));
        let (_, out) = result(&body);
        assert_eq!(out.ending, SandboxEnding::Exited);
        let egresses = fx.fake.egresses();
        assert_eq!(egresses.len(), 1);
        egresses[0].clone().unwrap()
    };
    let nothing = [false, false, false];
    // No allowlist, or one for the net.http path only: no tunnel anywhere.
    for list in [
        crate::state::egress_allowlist::EgressAllowlist::empty(),
        entry("net_http"),
    ] {
        let egress = decide(list);
        for host in ["allowed.example.com", "other.example.com"] {
            let target = destination(&egress, host);
            for (seen, exposed) in [(false, false), (false, true), (true, false), (true, true)] {
                assert_eq!(pieces(target.cell(seen, exposed)), nothing, "{host}");
            }
        }
    }
    // Named for workloads: that destination as the rest of the policy says;
    // the other granted destination still nothing.
    let egress = decide(entry("workload"));
    let allowed = destination(&egress, "allowed.example.com");
    assert_eq!(pieces(&allowed.novel_pristine), [true, true, false]);
    assert_eq!(pieces(&allowed.seen_pristine), [true, true, false]);
    let other = destination(&egress, "other.example.com");
    for (seen, exposed) in [(false, false), (false, true), (true, false), (true, true)] {
        assert_eq!(pieces(other.cell(seen, exposed)), nothing);
    }
    evidence("f06-allowlist-decides-workload-egress", "exact-only");
}

#[test]
fn f17_a_launch_carries_both_gates_decision_for_every_granted_destination() {
    let mut fx = proxy_fixture();
    let run = fx.run(
        "r1",
        &[
            GRANT,
            ALLOWED,
            BLOCKED,
            CAPTURED,
            "network.https:counted.example.com?max_requests=1",
            "network.https:*.example.com",
        ],
    );
    fx.ready(&run);
    let body = fx.ran(&run, "k1", &call(FIXTURE, &[]));
    let (_, out) = result(&body);
    assert_eq!(out.ending, SandboxEnding::Exited);
    let egresses = fx.fake.egresses();
    assert_eq!(egresses.len(), 1);
    let egress = egresses[0].clone().unwrap();
    // The ceiling: exact, unconstrained grants only -- the constrained and
    // the wildcard grant give no destination.
    let named: Vec<String> = egress
        .targets
        .iter()
        .map(|t| format!("{}:{}", t.host.as_str(), t.port.get()))
        .collect();
    assert_eq!(
        named,
        [
            "allowed.example.com:443",
            "blocked.example.com:443",
            "captured.example.com:443"
        ]
    );
    // The policy's own range is the partition.
    let prefixes: Vec<&str> = egress
        .prefixes
        .iter()
        .map(dwk_proto::brokerp::egress::EgressPrefix::as_str)
        .collect();
    assert_eq!(prefixes, ["10.0.0.0/8"]);
    assert!(!egress.exposed);
    let allowed = destination(&egress, "allowed.example.com");
    assert!(!allowed.seen);
    // Untainted: allowed outside 10/8, at the policy's per-tunnel bound.
    assert_eq!(pieces(&allowed.novel_pristine), [true, true, false]);
    assert_eq!(pieces(&allowed.seen_pristine), [true, true, false]);
    assert_eq!(
        allowed
            .novel_pristine
            .max_tunnel_download_bytes
            .map(dwk_proto::brokerp::egress::EgressByteBudget::get),
        Some(4096)
    );
    // Exposed: every taint the run could then have. Novel and tainted asks
    // approval, which an unattended run (every admission is `api`) cannot
    // have: nothing. Seen and tainted: as before.
    assert_eq!(pieces(&allowed.novel_exposed), [false, false, false]);
    assert_eq!(pieces(&allowed.seen_exposed), [true, true, false]);
    // A host policy denies: every cell refuses everything.
    let blocked = destination(&egress, "blocked.example.com");
    for (seen, exposed) in [(false, false), (false, true), (true, false), (true, true)] {
        assert_eq!(pieces(blocked.cell(seen, exposed)), [false, false, false]);
    }
    // An allowing rule whose obligation a tunnel cannot keep allows nothing.
    let captured = destination(&egress, "captured.example.com");
    for (seen, exposed) in [(false, false), (false, true), (true, false), (true, true)] {
        assert_eq!(pieces(captured.cell(seen, exposed)), [false, false, false]);
    }
    // Durable with the intent; settled from the report; every rule that
    // decided recorded.
    assert_eq!(fx.one("SELECT settled FROM workload_egress"), "REPORTED");
    assert_eq!(fx.count("SELECT exposed FROM workload_egress"), 0);
    assert_eq!(fx.count("SELECT allows_anything FROM workload_egress"), 1);
    let decisions = fx.one("SELECT decisions FROM workload_egress");
    for rule in [
        "deny-blocked-host",
        "allow-captured-host:OBLIGATION_UNENFORCEABLE",
        "deny-internal-ranges",
        "allow-https-egress",
        "deny-approval-needed-when-unattended",
    ] {
        assert!(decisions.contains(rule), "{rule} in {decisions}");
    }
    assert_eq!(
        fx.count("SELECT count(*) FROM tunnel_reach")
            + fx.count("SELECT count(*) FROM workspace_exposure"),
        0,
        "nothing reached, nothing exposed"
    );
    let intent = crate::state::read_audit_log(&fx.state().join("audit.log"))
        .unwrap()
        .into_iter()
        .find(|r| r.event() == "workload.intent_recorded")
        .unwrap();
    assert_eq!(intent.text("egress_sha256").map(str::len), Some(64));
    assert_eq!(intent.text("egress_partition"), Some("RANGES:1"));
    evidence("egress-decided-at-launch-both-gates", "recorded");
}

/// ADR-0061's A8: the authorisation is a pure function of the inputs the
/// intent records. Two runs whose recorded inputs are the same -- the policy
/// revision, origin, taint, privacy, grants, no reach and no exposure --
/// decide the same authorisation, to its digest, in the same context; what
/// the store holds is what the broker was sent, and the digest the audit
/// names is that of what the store holds. (One run's next launch is not the
/// same inputs: its first workload's outcome raises its taint.)
#[test]
fn f17_an_authorisation_recomputes_to_its_recorded_digest() {
    use dwk_proto::wire::WireType as _;
    let mut fx = proxy_fixture();
    for (name, key) in [("r1", "k1"), ("r2", "k2")] {
        let run = fx.run(name, &[GRANT, ALLOWED, BLOCKED]);
        fx.ready(&run);
        fx.ran(&run, key, &call(FIXTURE, &[]));
    }
    let sent = fx.fake.egresses();
    assert_eq!(sent.len(), 2);
    let digests: Vec<String> = sent
        .iter()
        .map(|egress| {
            let encoded =
                dwk_proto::json::to_canonical_string(&egress.as_ref().unwrap().encode().unwrap());
            crate::state::digest::plain(encoded.as_bytes()).to_hex()
        })
        .collect();
    assert_eq!(digests[0], digests[1], "the same inputs decide the same");
    assert_eq!(
        fx.count("SELECT count(DISTINCT authorisation_sha256) FROM workload_egress"),
        1
    );
    assert_eq!(
        fx.count("SELECT count(DISTINCT context_sha256) FROM workload_egress"),
        1
    );
    assert_eq!(
        fx.one("SELECT authorisation_sha256 FROM workload_egress LIMIT 1"),
        digests[0]
    );
    let stored = fx.one("SELECT authorisation FROM workload_egress LIMIT 1");
    assert_eq!(
        crate::state::digest::plain(stored.as_bytes()).to_hex(),
        digests[0],
        "what the store holds is what the broker was sent"
    );
    let intents: Vec<String> = crate::state::read_audit_log(&fx.state().join("audit.log"))
        .unwrap()
        .into_iter()
        .filter(|r| r.event() == "workload.intent_recorded")
        .map(|r| r.text("egress_sha256").unwrap().to_owned())
        .collect();
    assert_eq!(intents, [digests[0].clone(), digests[0].clone()]);
    evidence("egress-recomputed-to-its-digest", "same-digest");
}

#[test]
fn f17_a_tainted_run_reaches_no_new_destination_and_a_reached_one_is_seen() {
    let mut fx = proxy_fixture();
    let run = fx.run("r1", &[GRANT, ALLOWED]);
    fx.ready(&run);
    // The first workload reaches `allowed.example.com`: certain reach, and
    // the workspace exposed.
    fx.fake.running(1);
    let Dispatched::Parked(parked) = fx.exec(&run, "k1", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    let first = fx.fake.egresses()[0].clone().unwrap();
    fx.fake
        .then_collect(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
            ran(WorkloadEnding::Exited, b"ok", Verdict::Pass),
            Some(Box::new(egress_report(
                &first,
                &[("allowed.example.com", 10)],
            ))),
        ))));
    fx.settle(parked);
    assert_eq!(fx.count("SELECT certain FROM tunnel_reach"), 1);
    assert_eq!(fx.count("SELECT certain FROM workspace_exposure"), 1);
    // The run is then tainted by other content.
    fx.authority()
        .raise_taint(
            &run,
            crate::policy::TaintLevel::ExternalUntrusted,
            crate::state::TaintCause::ToolResult,
        )
        .unwrap();
    fx.ran(&run, "k2", &call(FIXTURE, &[]));
    let second = fx.fake.egresses()[1].clone().unwrap();
    assert!(second.exposed, "the root was exposed");
    let allowed = destination(&second, "allowed.example.com");
    assert!(allowed.seen, "reached by the run's first workload");
    // Tainted: a novel destination asks approval -- refused; the reached
    // one is allowed outside 10/8.
    assert_eq!(pieces(&allowed.novel_pristine), [false, false, false]);
    assert_eq!(pieces(&allowed.seen_pristine), [true, true, false]);
    evidence("egress-tainted-novel-refused-seen-allowed", "cells");
}

#[test]
fn f17_an_uncertain_ending_exposes_the_root_and_its_reach_is_the_stricter_of_both() {
    let mut fx = proxy_fixture();
    let run = fx.run("r1", &[GRANT, ALLOWED, BLOCKED]);
    fx.ready(&run);
    // The collection cannot say how it ended.
    fx.fake.then_collect(Err(BrokerError::after_sending(
        BrokerFailure::Indeterminate(Indeterminate::WorkloadUnconfirmed),
    )));
    fx.ran(&run, "k1", &call(FIXTURE, &[]));
    assert_eq!(fx.one("SELECT settled FROM workload_egress"), "UNCERTAIN");
    assert_eq!(fx.count("SELECT certain FROM workspace_exposure"), 0);
    // Uncertain reach only for what some cell allowed.
    assert_eq!(
        fx.one("SELECT group_concat(host || ':' || certain) FROM tunnel_reach"),
        "allowed.example.com:0"
    );
    // The next launch, in a new environment: exposed, and the uncertain
    // destination decided both ways.
    fx.ready(&run);
    fx.ran(&run, "k2", &call(FIXTURE, &[]));
    let next = fx.fake.egresses()[1].clone().unwrap();
    assert!(next.exposed);
    let allowed = destination(&next, "allowed.example.com");
    assert!(!allowed.seen);
    assert_eq!(allowed.novel_pristine, allowed.seen_pristine);
    assert_eq!(allowed.novel_exposed, allowed.seen_exposed);
    evidence("egress-uncertain-exposes-and-meets", "fail-closed");
}

#[test]
fn f17_a_report_that_contradicts_the_authorisation_is_not_believed() {
    let mut fx = proxy_fixture();
    let run = fx.run("r1", &[GRANT, ALLOWED, BLOCKED]);
    fx.ready(&run);
    fx.fake.running(1);
    let Dispatched::Parked(parked) = fx.exec(&run, "k1", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    let egress = fx.fake.egresses()[0].clone().unwrap();
    // `blocked.example.com` allows nothing: a report that it was reached is
    // a broker that does not keep the protocol.
    fx.fake
        .then_collect(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
            ran(WorkloadEnding::Exited, b"ok", Verdict::Pass),
            Some(Box::new(egress_report(
                &egress,
                &[("blocked.example.com", 5)],
            ))),
        ))));
    fx.settle(parked);
    assert_eq!(
        fx.one("SELECT failure FROM workload WHERE idempotency_key = 'k1'"),
        "BROKER_PROTOCOL_ERROR"
    );
    assert_eq!(fx.one("SELECT settled FROM workload_egress"), "UNCERTAIN");
    assert_eq!(fx.count("SELECT count(*) FROM workspace_exposure"), 1);
    evidence("egress-inconsistent-report-unknown", "uncertain");
}

#[test]
fn f17_a_workload_launched_beside_an_unsettled_one_on_its_root_starts_exposed() {
    let mut fx = proxy_fixture();
    let first = fx.run("r1", &[GRANT, ALLOWED]);
    let second = fx.run("r2", &[GRANT, ALLOWED]);
    fx.ready(&first);
    fx.ready(&second);
    fx.fake.running(2);
    let Dispatched::Parked(parked) = fx.exec(&first, "k1", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    // The second run shares the session's workspace root, and the first
    // run's workload may reach an origin and has not settled.
    let Dispatched::Parked(beside) = fx.exec(&second, "k2", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    let egresses = fx.fake.egresses();
    assert!(!egresses[0].clone().unwrap().exposed);
    assert!(egresses[1].clone().unwrap().exposed);
    fx.settle(parked);
    fx.settle(beside);
    // Both settled with nothing reached: the root is not exposed, and a
    // later launch starts pristine.
    assert_eq!(fx.count("SELECT count(*) FROM workspace_exposure"), 0);
    fx.ran(&first, "k3", &call(FIXTURE, &[]));
    assert!(!fx.fake.egresses()[2].clone().unwrap().exposed);
    evidence("egress-sibling-in-flight-exposed", "exposed");
}

#[test]
fn f17_a_restart_settles_an_interrupted_workload_uncertainly() {
    let mut fx = proxy_fixture_with(Some(stop_at(CrashPoint::WorkloadAfterStart)));
    let run = fx.run("r1", &[GRANT, ALLOWED]);
    fx.ready(&run);
    let caller = fx.caller.unwrap();
    let message = fx.message(
        &run,
        5,
        "direwolf.tool.invoke",
        Some("k1"),
        &format!(r#"{{"process_exec":{}}}"#, call(FIXTURE, &[])),
    );
    assert!(fx.authority().dispatch_parkable(&caller, &message).is_err());
    assert!(
        fx.db()
            .query_row("SELECT settled FROM workload_egress", [], |row| row
                .get::<_, Option<String>>(0))
            .unwrap()
            .is_none()
    );
    fx.start(None);
    fx.authority().attach_sandbox(proxy_sandbox(IMAGE)).unwrap();
    assert_eq!(fx.one("SELECT settled FROM workload_egress"), "UNCERTAIN");
    assert_eq!(fx.count("SELECT certain FROM workspace_exposure"), 0);
    assert_eq!(fx.count("SELECT certain FROM tunnel_reach"), 0);
    evidence("egress-restart-settles-uncertain", "exposed");
}

#[test]
fn f17_a_context_that_changes_under_a_running_workload_costs_its_environment() {
    let mut fx = proxy_fixture();
    let run = fx.run("r1", &[GRANT, ALLOWED]);
    let environment = fx.ready(&run);
    fx.fake.running(5);
    let Dispatched::Parked(mut parked) = fx.exec(&run, "k1", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    assert_eq!(fx.authority().resume(&mut parked).unwrap(), None);
    // Impossible in production -- the run's one connection is waiting on
    // the workload -- and done here through the in-process API: the run's
    // taint rises while it runs.
    fx.authority()
        .raise_taint(
            &run,
            crate::policy::TaintLevel::ExternalUntrusted,
            crate::state::TaintCause::ToolResult,
        )
        .unwrap();
    let _ = fx.authority().resume(&mut parked).unwrap();
    let destroyed = fx.fake.destroyed.lock().unwrap().clone();
    assert!(destroyed.iter().any(|d| d.environment == environment));
    assert_eq!(
        fx.one(&format!(
            "SELECT failure FROM environment WHERE environment_id = '{}'",
            environment.as_str()
        )),
        "EGRESS_CONTEXT_DRIFT"
    );
    assert!(fx.events().iter().any(|e| e == "environment.drifted"));
    evidence("egress-context-drift-destroys", "destroyed");
}

#[test]
fn f17_a_settled_authorisation_and_the_facts_it_left_never_change() {
    let mut fx = proxy_fixture();
    let run = fx.run("r1", &[GRANT, ALLOWED]);
    fx.ready(&run);
    fx.fake.running(1);
    let Dispatched::Parked(parked) = fx.exec(&run, "k1", &call(FIXTURE, &[])) else {
        panic!("parked")
    };
    let egress = fx.fake.egresses()[0].clone().unwrap();
    fx.fake
        .then_collect(Ok(BrokerDelivery::WorkloadCollected(Collected::Ended(
            ran(WorkloadEnding::Exited, b"ok", Verdict::Pass),
            Some(Box::new(egress_report(
                &egress,
                &[("allowed.example.com", 1)],
            ))),
        ))));
    fx.settle(parked);
    let db = fx.db();
    for sql in [
        "UPDATE workload_egress SET settled = 'UNCERTAIN'",
        "UPDATE workload_egress SET exposed = 0",
        "DELETE FROM workload_egress",
        "UPDATE tunnel_reach SET certain = 0",
        "DELETE FROM tunnel_reach",
        "UPDATE workspace_exposure SET certain = 0",
        "DELETE FROM workspace_exposure",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
}
