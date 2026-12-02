//! The DWKP server (M3e): the authority's one door, and the process boundary.
//!
//! > **The runtime cannot lie about who it is.**
//!
//! M3d built the authority as a library that trusts its caller's claims about
//! identity. This module is the caller that makes those claims true: bytes
//! from an untrusted runtime cross a real OS process boundary and acquire no
//! authority until the kernel has identified the peer ([ADR-0041]).
//!
//! ```text
//!   untrusted client process
//!        │  Unix-domain stream socket (no TCP, no HTTP, no fallback)
//!        ▼
//!   accept ──▶ kernel peer credentials (SO_PEERCRED)      peer.rs
//!        ──▶ operator's peer policy: is this uid listed?  config.rs
//!                 no  → closed before a byte is read; audited
//!        ──▶ connection limit                              (below)
//!                 full → closed before a byte is read; audited
//!        ──▶ Authority::connect(subject): one fresh holder  worker.rs
//!        ──▶ frames, strict DWKP decode, handshake first    connection.rs, protocol.rs
//!        ──▶ Authority::dispatch_parkable(caller, request)  worker.rs → crate::state
//!        ◀── the response body, in a response envelope     envelope.rs
//! ```
//!
//! # An adapter, not a second authority
//!
//! Nothing here decides anything about authority. There is no epoch
//! comparison, no idempotency lookup, no minting, no policy evaluation and no
//! run lookup in this module: a decoded request goes to
//! [`Authority::dispatch`](crate::state::Authority::dispatch) unchanged, and
//! what comes back goes to the peer unchanged. `architecture.toml` rule TX007
//! keeps the policy engine, the capability core, SQLite and every network
//! stack out of this directory.
//!
//! # Identity
//!
//! The subject is the uid the kernel reports for the connected socket — never
//! a field of any message, an environment variable, the socket's name or a
//! command line. Admission is the operator's explicit, closed list of uids.
//! Each accepted connection gets exactly one [`CallerContext`] with a fresh
//! [`LeaseHolder`], minted by the authority; two connections from one uid are
//! one subject and two holders, and a reconnect is a new holder that inherits
//! nothing.
//!
//! [`CallerContext`]: crate::state::CallerContext
//! [`LeaseHolder`]: crate::state::LeaseHolder
//!
//! # The approver endpoint
//!
//! An operator may give the server a second socket, `--approver-socket`, for
//! the uids named by `--approver-uid` (F-18 Phase 3.4, [ADR-0067],
//! accepted). It is a door of its own: none of its uids is a DWKP peer, the
//! broker or the authority, with no override; its place is checked as this
//! socket's is; its peers are judged by the kernel's report before a byte is
//! read. Since M6.3 ([ADR-0081], Proposed) an approver it authenticates may
//! send one request -- list the waiting approval requests, show one, decide
//! one -- answered by the registry through the worker; the start-up attaches
//! the operator's approver set to the registry once, and the endpoint admits
//! that same set. This endpoint never takes an approver's decision. See
//! `approver.rs`.
//!
//! [ADR-0067]: ../../../../docs/adr/0067-f18-approver-endpoint-identity-boundary.md
//! [ADR-0081]: ../../../../docs/adr/0081-the-approver-endpoints-operations-and-the-trusted-approver-client.md
//!
//! # Platforms
//!
//! Linux only. macOS and native Windows have no peer-credential mechanism this
//! build can use without `unsafe`, so [`serve`] refuses there, before touching
//! a file — see `peer.rs`.
//!
//! # Stopping
//!
//! A poisoned store stops the server: the worker refuses every later request,
//! the accept loops end, the sockets are removed and [`serve`] returns
//! [`Stopped::Poisoned`]. Nothing is drained from a poisoned store.
//!
//! The operator's stop (M6.3.2, [ADR-0083], Proposed): `SIGTERM` or `SIGINT`
//! to `serve` -- read by one thread with `sigwait`, never by a handler
//! (`signals.rs`) -- and [`Served::stop`] in the evidence harness both run
//! [`settle`], one order for both:
//!
//! 1. no new authority operation is admitted after the stop is asked for
//!    (the worker's cut-off, `worker.rs`); the job in hand ends as it would
//!    have, and a launch parked before the request is still collected while
//!    the worker runs;
//! 2. both accept loops are woken and end, each closing its socket as it
//!    does -- no connection is accepted, or left waiting for an acceptor;
//! 3. the transport audit's gate closes: every event already sent is queued,
//!    every later one refused -- and counted until the stop's report is
//!    made, after which a connection thread still ending is counted nowhere;
//! 4. the worker writes what was queued, under the same rate limit, then
//!    each window's count once, marked final, and returns -- its parked
//!    launches dropped, `UNKNOWN` at the next start.
//!
//! All of it within [`STOP_DEADLINE`] of the request; a stop that could not
//! do all of it in time is reported incomplete ([`StopReport::complete`]
//! `false`, exit 5), never as complete. `SIGKILL` -- and a power loss -- still end the process
//! where it stands: the queue in memory is lost, the socket file stays
//! behind, and the next start replaces it.
//!
//! [ADR-0041]: ../../../../docs/adr/0041-m3e-authenticated-dwkp-transport.md
//! [ADR-0083]: ../../../../docs/adr/0083-the-authoritys-orderly-stop.md

// The approver endpoint (F-18 Phase 3.4, ADR-0067; M6.3, ADR-0081): an
// identity boundary, then the approver protocol's three operations and
// nothing else (TX065).
#[cfg(unix)]
mod approver;
mod config;
// The one reader of a peer's credentials (TX043), which the broker link
// asks too.
pub(crate) mod peer;
// The one place the operator's execution environment is attached (TX035):
// part of the Unix server's start-up, as `log` and `start` are.
#[cfg(unix)]
mod sandbox;

#[cfg(unix)]
mod connection;
#[cfg(unix)]
mod envelope;
#[cfg(target_os = "linux")]
mod hardening;
#[cfg(unix)]
mod protocol;
// The operator's stop (M6.3.2, ADR-0083): SIGTERM and SIGINT, blocked in
// every server thread and read by one with `sigwait` (TX043, TX075).
#[cfg(target_os = "linux")]
mod signals;
#[cfg(unix)]
mod socket;
#[cfg(unix)]
mod worker;

use core::fmt;

pub use config::{
    ApproverConfig, MAX_ALLOWED_UIDS, MAX_APPROVER_UIDS, PeerPolicy, PolicyInput, SERVE_USAGE,
    ServeConfig, UsageError, parse_serve_args,
};

use crate::state::{PoisonReason, StartError};

/// Most connections served at once. An allowed peer over the limit is refused
/// and audited before a byte is read, and gets no holder.
pub const MAX_CONNECTIONS: usize = 32;

/// Why the server did not start, or stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeError {
    /// This platform has no peer-credential mechanism the server may use.
    Unsupported(&'static str),
    /// The configured policy could not be read.
    Policy(String),
    /// The socket path is not one the authority can protect.
    Socket(String),
    /// The configuration is inconsistent with the process it runs in.
    Configuration(String),
    /// The authority refused to start.
    Start(StartError),
    /// The operating system refused something the server needs.
    Io(String),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(why) => f.write_str(why),
            Self::Policy(why) => write!(f, "policy: {why}"),
            Self::Socket(why) => write!(f, "socket: {why}"),
            Self::Configuration(why) => write!(f, "configuration: {why}"),
            Self::Start(error) => write!(f, "the authority did not start: {error}"),
            Self::Io(why) => write!(f, "I/O: {why}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// How a server that started stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped {
    /// The store was poisoned. No request is answered after that, and
    /// nothing is drained -- even if a stop had been asked for.
    Poisoned(PoisonReason),
    /// The operator asked it to stop (M6.3.2, ADR-0083): `SIGTERM` or
    /// `SIGINT`, or [`Served::stop`]. What the stop did is the report.
    Requested(StopReport),
}

/// The longest an orderly stop takes, from the request to the worker's end
/// (M6.3.2, ADR-0083). The work it bounds is the job in hand when the stop
/// is asked for (one short transaction, or a broker exchange that has its own
/// deadlines), at most 64 queued jobs -- each transport event at most two
/// records, everything else refused unbegun -- and one final count per
/// transport class: well under a second on a healthy disk. Thirty seconds is
/// that work at a hundred times a healthy disk's sync latency, and stays
/// below a service manager's usual 90-second stop timeout, so the authority
/// reports its own outcome before it is killed.
pub const STOP_DEADLINE: core::time::Duration = core::time::Duration::from_secs(30);

/// What an orderly stop did (M6.3.2, ADR-0083). Complete only if every step
/// was done in time and nothing failed: [`StopReport::complete`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StopReport {
    /// Both accept loops ended in time.
    pub acceptors_ended: bool,
    /// The audit gate closed in time with every admitted event queued.
    pub audit_closed: bool,
    /// The worker reached the end of the queue and returned in time.
    pub worker_finished: bool,
    /// Transport records the worker could not write after the stop was
    /// asked for.
    pub unwritten: u64,
    /// Final suppression counts written (`transport.audit_suppressed`,
    /// `window: final`).
    pub final_counts: u64,
    /// Transport events refused after the audit gate closed: never recorded.
    pub late_events: u64,
    /// Parked launches dropped: `UNKNOWN` at the next start (ADR-0052 §8).
    pub abandoned_launches: usize,
}

impl StopReport {
    /// Whether the stop was complete: within [`STOP_DEADLINE`] both accept
    /// loops ended, the audit gate closed with every event it admitted
    /// queued, and the worker wrote or counted each and wrote every count --
    /// no record failing. A poisoned store is never a complete stop: its
    /// worker returns before the last job.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.acceptors_ended && self.audit_closed && self.worker_finished && self.unwritten == 0
    }
}

/// Serve DWKP on `config.socket` until the store is poisoned, the operator
/// stops it (`SIGTERM`, `SIGINT`) or the process is killed.
///
/// # Errors
///
/// [`ServeError`] when the server does not start. On an unsupported platform
/// nothing is created, opened or started.
pub fn serve(config: &ServeConfig) -> Result<Stopped, ServeError> {
    peer::support().map_err(ServeError::Unsupported)?;
    run(config)
}

/// A DWKP server for an authority the caller built and configured: the
/// evidence harness's door (M5d.2). Everything after the authority's start
/// is [`serve`]'s own — the socket's place checked and bound, the operator's
/// peer policy, the connection limit, the worker, the strict connection
/// protocol — so what the harness proves over it is what a peer meets.
///
/// An authority with an execution environment attached is reached over DWKP
/// this way in the evidence harness, and through [`serve`] in production:
/// `serve --sandbox-config` attaches the operator's environment at start
/// (M5d.2, ADR-0052 §2a; `sandbox.rs`, the one place in this module that
/// names the attachment, TX035). Nothing here prepares, measures or destroys
/// an environment.
#[cfg(unix)]
#[derive(Debug)]
pub struct Served {
    handle: worker::WorkerHandle,
    shutdown: std::sync::Arc<worker::Shutdown>,
    path: std::path::PathBuf,
    accept: Option<std::thread::JoinHandle<()>>,
    worker: Option<worker::WorkerThread>,
}

#[cfg(unix)]
impl Served {
    /// The socket it serves.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Run `work` on the served authority between requests — the harness's
    /// own in-process operations, which no peer can reach — and return what
    /// it returned. `None` once the server has stopped, or a stop has been
    /// asked for: from then on no authority work is begun.
    pub fn operate<R: Send + 'static>(
        &self,
        work: impl FnOnce(&mut crate::state::Authority) -> R + Send + 'static,
    ) -> Option<R> {
        self.handle.operate(work)
    }

    /// Whether it has stopped, or is stopping: a poisoned store, or
    /// [`Served::stop`].
    #[must_use]
    pub fn stopped(&self) -> bool {
        self.shutdown.stopping()
    }

    /// Stop serving in order, as `SIGTERM` stops `serve` (M6.3.2, ADR-0083):
    /// no authority work begun after the request, the accept loop ended and
    /// the socket removed, the transport events already sent written or
    /// counted and each count written, the authority -- every parked launch
    /// with it -- dropped. [`Served::stop_and_report`] says what it did.
    pub fn stop(mut self) {
        let _ = self.halt();
    }

    /// [`Served::stop`], and what the stop did: [`Stopped::Requested`] with
    /// its report, or [`Stopped::Poisoned`] if the store was poisoned. The
    /// drop after it does nothing.
    #[must_use]
    pub fn stop_and_report(mut self) -> Stopped {
        self.halt()
    }

    fn halt(&mut self) -> Stopped {
        let Some(worker) = self.worker.take() else {
            return self.after(None);
        };
        let acceptors: Vec<_> = self.accept.take().into_iter().collect();
        let deadline = self.shutdown.deadline(STOP_DEADLINE);
        let report = settle(
            &self.handle,
            &self.shutdown,
            &[self.path.as_path()],
            acceptors,
            worker,
            deadline,
        );
        self.after(Some(report))
    }

    fn after(&self, report: Option<StopReport>) -> Stopped {
        match (self.shutdown.reason(), report) {
            (Some(reason), _) => Stopped::Poisoned(reason),
            (None, Some(report)) => Stopped::Requested(report),
            // Stopped before: its report was the first stop's.
            (None, None) => Stopped::Requested(StopReport::default()),
        }
    }
}

#[cfg(unix)]
impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.halt();
    }
}

/// The orderly stop (M6.3.2, ADR-0083): one order, for `serve`'s `SIGTERM`
/// and for [`Served::stop`]. See the module's "Stopping".
///
/// Every wait is bounded by `deadline`, and nothing here waits on a lock a
/// producer can hold while it waits on this: a sender blocked on a full
/// queue waits on the worker, which serves on -- refusing authority work,
/// recording transport events -- until it reaches [`worker::Job::Finish`].
/// Connection threads are never waited for: once the worker has stopped, a
/// connection's next call answers "stopped" and it closes. `sockets` are the
/// accept loops still running -- a wake-up connection to a socket whose loop
/// has ended would wait in its backlog with no one to accept it, so a loop's
/// socket closes as the loop ends.
#[cfg(unix)]
fn settle(
    handle: &worker::WorkerHandle,
    shutdown: &worker::Shutdown,
    sockets: &[&std::path::Path],
    acceptors: Vec<std::thread::JoinHandle<()>>,
    worker: worker::WorkerThread,
    deadline: std::time::Instant,
) -> StopReport {
    // 1. The authority cut-off: the worker begins nothing it takes from now.
    shutdown.request_stop();
    // 2. Every accept loop wakes, sees it, and ends.
    for socket in sockets {
        let _ = std::os::unix::net::UnixStream::connect(socket);
    }
    let mut acceptors_ended = true;
    for acceptor in acceptors {
        acceptors_ended &= joined(acceptor, deadline);
    }
    // 3. The audit cut-off: every event already sent is queued, and none
    //    follows. 4. Then the worker's last job, behind all of them.
    let audit_closed = handle.close_audit(deadline);
    let queued = handle.finish(deadline);
    let ended = worker.wait(deadline);
    let worker_finished = queued && ended.is_some_and(|ended| ended.finished);
    let ended = ended.unwrap_or(worker::Ended {
        finished: false,
        unwritten: 0,
        final_counts: 0,
        abandoned: 0,
    });
    let report = StopReport {
        acceptors_ended,
        audit_closed,
        worker_finished,
        unwritten: ended.unwritten,
        final_counts: ended.final_counts,
        late_events: handle.late_events(),
        abandoned_launches: ended.abandoned,
    };
    log(&format!(
        "stopped: {} (accept loops ended {}, transport audit closed {}, worker finished {}, \
         records not written {}, final counts {}, events after the audit closed {}, parked \
         launches left UNKNOWN {})",
        if shutdown.poisoned() {
            "the store is poisoned; nothing was drained"
        } else if report.complete() {
            "on request, complete"
        } else {
            "on request, INCOMPLETE"
        },
        report.acceptors_ended,
        report.audit_closed,
        report.worker_finished,
        report.unwritten,
        report.final_counts,
        report.late_events,
        report.abandoned_launches,
    ));
    report
}

/// Join `thread` if it ends by `deadline`; `false`, and the thread left to
/// end on its own, if it does not.
#[cfg(unix)]
fn joined(thread: std::thread::JoinHandle<()>, deadline: std::time::Instant) -> bool {
    while !thread.is_finished() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    thread.join().is_ok()
}

/// Serve DWKP on `socket` for `authority`, admitting `peers` (M5d.2): see
/// [`Served`].
///
/// # Errors
///
/// [`ServeError`] when the server does not start; nothing is bound then.
#[cfg(unix)]
pub fn serve_authority(
    authority: crate::state::Authority,
    socket: &std::path::Path,
    peers: PeerPolicy,
    lease_ttl_ms: u64,
) -> Result<Served, ServeError> {
    use std::sync::Arc;

    peer::support().map_err(ServeError::Unsupported)?;
    let (place, authority_uid, _) =
        socket::prepare(socket).map_err(|e| ServeError::Socket(e.to_string()))?;
    if peers.allows(authority_uid) && !peers.authority_uid_permitted() {
        return Err(ServeError::Configuration(format!(
            "uid {authority_uid} is the authority's own; the peer policy does not permit it"
        )));
    }
    let bound = socket::bind(&place).map_err(|e| ServeError::Socket(e.to_string()))?;
    let path = place.path().to_path_buf();
    let shutdown = Arc::new(worker::Shutdown::default());
    let wake_path = path.clone();
    let (handle, worker_thread) = worker::spawn(authority, Arc::clone(&shutdown), move || {
        let _ = std::os::unix::net::UnixStream::connect(&wake_path);
    })
    .map_err(|e| ServeError::Io(format!("starting the authority worker: {e}")))?;
    let accepting = handle.clone();
    let stopping = Arc::clone(&shutdown);
    let limits = connection::Limits::for_lease_ttl(lease_ttl_ms);
    let accept_thread = std::thread::Builder::new()
        .name("dwkp-accept".to_owned())
        .spawn(move || {
            accept(bound.listener(), &peers, &accepting, &stopping, limits);
            drop(bound);
            drop(place);
        })
        .map_err(|e| ServeError::Io(format!("starting the accept loop: {e}")))?;
    Ok(Served {
        handle,
        shutdown,
        path,
        accept: Some(accept_thread),
        worker: Some(worker_thread),
    })
}

/// One operational log line on stderr. Bounded, and never a peer's bytes: it
/// is diagnostics for a human, not a record anything reads back. The security
/// record is `audit.log`.
#[cfg(unix)]
fn log(line: &str) {
    let bounded: String = line
        .chars()
        .take(400)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    // Never a panic: a closed or broken stderr loses the line, and nothing
    // else (M6.3.2 -- the signal thread logs too).
    let _ = std::io::Write::write_all(
        &mut std::io::stderr().lock(),
        format!("dwkd-authority: {bounded}\n").as_bytes(),
    );
}

#[cfg(not(unix))]
fn run(_config: &ServeConfig) -> Result<Stopped, ServeError> {
    // `peer::support` refuses every non-Unix platform first; this is the
    // fail-closed shape of the same fact.
    Err(ServeError::Unsupported(
        "the DWKP server is not available on this platform",
    ))
}

#[cfg(unix)]
fn run(config: &ServeConfig) -> Result<Stopped, ServeError> {
    use std::sync::Arc;

    // Before anything is read -- the secret index reads every configured
    // value once at start -- the process can dump no core, and no other
    // process of its uid can read its memory (M4e, ADR-0046 §9).
    #[cfg(target_os = "linux")]
    {
        hardening::apply(config.dumpable_permitted).map_err(ServeError::Io)?;
        if config.dumpable_permitted {
            log(
                "REDUCED ASSURANCE: the process stays dumpable (--allow-dumpable); its memory is \
                 readable by other processes of its uid. RLIMIT_CORE is 0",
            );
        }
    }
    let (place, authority, report, approver) = start(config)?;
    let bound = socket::bind(&place).map_err(|e| ServeError::Socket(e.to_string()))?;
    let path = place.path().to_path_buf();
    let approver = match approver {
        None => None,
        Some((approver_place, policy)) => {
            let approver_bound = socket::bind(&approver_place)
                .map_err(|e| ServeError::Socket(format!("the approver endpoint: {e}")))?;
            Some((approver_place, approver_bound, policy))
        }
    };
    let approver_path = approver
        .as_ref()
        .map(|(approver_place, _, _)| approver_place.path().to_path_buf());
    let shutdown = Arc::new(worker::Shutdown::default());
    // The operator's stop (M6.3.2, ADR-0083): SIGTERM and SIGINT are blocked
    // here, in the one thread there is, before the first server thread
    // starts -- so every thread inherits the mask, no thread is ever ended by
    // either, and only the signal thread below receives them. Until here
    // they end the process as they always did: a start it interrupts leaves
    // what a crash leaves.
    #[cfg(target_os = "linux")]
    let operator_stop = signals::block().map_err(ServeError::Io)?;
    let wake_path = path.clone();
    let wake_approver = approver_path.clone();
    let (handle, worker_thread) = worker::spawn(authority, Arc::clone(&shutdown), move || {
        // Wake the accept loops so they see the worker has stopped.
        let _ = std::os::unix::net::UnixStream::connect(&wake_path);
        if let Some(approver) = &wake_approver {
            let _ = std::os::unix::net::UnixStream::connect(approver);
        }
    })
    .map_err(|e| ServeError::Io(format!("starting the authority worker: {e}")))?;
    let approver_thread = approver
        .map(|endpoint| approver_loop(endpoint, &handle, &shutdown))
        .transpose()?;
    // One thread waits for the operator's stop; it asks the server to stop
    // and wakes the accept loops, and does nothing else (`signals.rs`).
    #[cfg(target_os = "linux")]
    {
        let sockets: Vec<std::path::PathBuf> = std::iter::once(path.clone())
            .chain(approver_path.clone())
            .collect();
        signals::on_stop(&operator_stop, Arc::clone(&shutdown), sockets)
            .map_err(|e| ServeError::Io(format!("starting the signal thread: {e}")))?;
    }

    println!(
        "dwkd-authority: serving DWKP at {} (pid {}, incarnation {}, policy revision {}, \
         allowed uids {:?})",
        path.display(),
        std::process::id(),
        report.incarnation,
        report.policy_revision.to_hex(),
        config.peers.uids()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    accept(
        bound.listener(),
        &config.peers,
        &handle,
        &shutdown,
        connection::Limits::for_lease_ttl(config.lease_ttl_ms),
    );

    // The DWKP loop ends only once the server is stopping -- a poisoned
    // store, or the operator's stop. Its socket closes now, as the
    // evidence harness's does when its loop ends: nothing accepts on it any
    // more, so no connection -- a peer's, or a wake-up -- may wait in its
    // backlog for an acceptor that will never come. Then the same order as
    // every stop: the approver loop woken and ended, the transport audit
    // closed, the worker's last job. The deadline counts from the request,
    // not from here. A poisoned worker has already returned and drains
    // nothing.
    drop(bound);
    let deadline = shutdown.deadline(STOP_DEADLINE);
    let sockets: Vec<&std::path::Path> = approver_path.as_deref().into_iter().collect();
    let report = settle(
        &handle,
        &shutdown,
        &sockets,
        approver_thread.into_iter().collect(),
        worker_thread,
        deadline,
    );
    drop(handle);
    drop(place);
    Ok(match shutdown.reason() {
        Some(reason) => Stopped::Poisoned(reason),
        None => Stopped::Requested(report),
    })
}

/// The approver endpoint's accept loop, on a thread of its own, recording
/// through `handle`'s worker; it ends once the server is stopping, and drops
/// its socket -- removing it -- as it ends. Unix only, as `run` is.
#[cfg(unix)]
fn approver_loop(
    (place, bound, policy): (socket::SocketPlace, socket::Bound, approver::ApproverPolicy),
    handle: &worker::WorkerHandle,
    shutdown: &std::sync::Arc<worker::Shutdown>,
) -> Result<std::thread::JoinHandle<()>, ServeError> {
    log(&format!(
        "approver endpoint at {} for uids {:?}: it authenticates approvers by the kernel's \
         report before reading a byte, then answers one request -- list, show or decide an \
         approval request, at A1 (ADR-0081); A1 is a dedicated approver account, not a \
         proven person, and every A2 class still denies",
        place.path().display(),
        policy.uids()
    ));
    let worker = handle.clone();
    let stopping = std::sync::Arc::clone(shutdown);
    std::thread::Builder::new()
        .name("dwkp-approver-accept".to_owned())
        .spawn(move || {
            approver::accept(bound.listener(), &policy, &worker, &stopping);
            drop(bound);
            drop(place);
        })
        .map_err(|e| ServeError::Io(format!("starting the approver endpoint: {e}")))
}

/// The approver endpoint's checked place and the policy it admits (F-18
/// Phase 3.4, ADR-0067; M6.3, ADR-0081). Unix only, as `start` is.
#[cfg(unix)]
type Approver = (socket::SocketPlace, approver::ApproverPolicy);

/// The approver endpoint's place, if one is configured, checked, locked and
/// cleared as the DWKP socket's is, and its approvers, checked into the
/// registry's set: none the authority's own uid -- the parser has already
/// kept out the runtime's and the broker's -- none repeated, at most the
/// parser's bound, and never the DWKP socket's name, however it is spelled.
/// Unix only, as `start` is, its one caller.
#[cfg(unix)]
fn approver_place(
    config: &ServeConfig,
    authority_uid: u32,
    dwkp: &socket::SocketPlace,
) -> Result<Option<(socket::SocketPlace, crate::state::ApproverSet)>, ServeError> {
    let Some(approver) = &config.approver else {
        return Ok(None);
    };
    if approver.uids.contains(&authority_uid) {
        return Err(ServeError::Configuration(format!(
            "--approver-uid {authority_uid} is the authority's own uid: the authority decides \
             what an approval permits and is never the human who approves it. There is no \
             override"
        )));
    }
    let uids: Vec<u32> = approver.uids.iter().copied().collect();
    let set = crate::state::ApproverSet::new(&uids, authority_uid)
        .map_err(|why| ServeError::Configuration(format!("--approver-uid: {why}")))?;
    let resolved = approver
        .socket
        .parent()
        .and_then(|dir| std::fs::canonicalize(dir).ok())
        .zip(approver.socket.file_name())
        .map(|(dir, name)| dir.join(name));
    if resolved.as_deref() == Some(dwkp.path()) {
        return Err(ServeError::Configuration(
            "--approver-socket names the DWKP socket: the approver endpoint is a door of its own"
                .to_owned(),
        ));
    }
    let (place, _, existing) = socket::prepare(&approver.socket)
        .map_err(|e| ServeError::Socket(format!("the approver endpoint: {e}")))?;
    if existing == socket::Existing::StaleRemoved {
        log(&format!(
            "removed this authority's own dead approver socket at {}",
            place.path().display()
        ));
    }
    Ok(Some((place, set)))
}

/// M6.3 (ADR-0081 §5): the operator's approvers, attached to the registry
/// once, by the start-up, before the endpoint accepts anything; the endpoint
/// admits the same set. No other production path attaches one (TX068). Unix
/// only, as `start` is, its one caller.
#[cfg(unix)]
fn attach_operator_approvers(
    authority: &crate::state::Authority,
    approver: Option<(socket::SocketPlace, crate::state::ApproverSet)>,
) -> Result<Option<Approver>, ServeError> {
    let Some((place, set)) = approver else {
        return Ok(None);
    };
    if !authority.attach_approver_set(&set) {
        return Err(ServeError::Configuration(
            "the approver set was already attached: it is attached once, at start".to_owned(),
        ));
    }
    Ok(Some((place, approver::ApproverPolicy::from_set(&set))))
}

/// Everything before the socket is bound: the socket's place checked, locked
/// and cleared — before the authority starts, so a socket path that cannot
/// be protected costs no incarnation — the policy read once the authority's
/// own uid is known (an operator's policy file is trusted only as its other
/// files are, ADR-0075), the peer policy checked against that uid, the
/// approver endpoint's place and approvers checked the same way, and the
/// authority started.
#[cfg(unix)]
fn start(
    config: &ServeConfig,
) -> Result<
    (
        socket::SocketPlace,
        crate::state::Authority,
        crate::state::StartReport,
        Option<Approver>,
    ),
    ServeError,
> {
    use std::os::unix::fs::MetadataExt as _;

    use crate::state::{Authority, PolicySet, StartOptions, StartupConfig};

    let (place, authority_uid, existing) =
        socket::prepare(&config.socket).map_err(|e| ServeError::Socket(e.to_string()))?;
    let policy = match &config.policy {
        PolicyInput::Shipped(name) => PolicySet::shipped(name).ok_or_else(|| {
            ServeError::Policy(format!(
                "no shipped policy pack is called {name:?}; the packs are safe, balanced and power"
            ))
        })?,
        PolicyInput::Files { profile, files } => {
            PolicySet::from_files(profile, files, authority_uid).map_err(ServeError::Policy)?
        }
    };
    if existing == socket::Existing::StaleRemoved {
        log(&format!(
            "removed this authority's own dead socket at {}",
            place.path().display()
        ));
    }
    if config.peers.allows(authority_uid) {
        if !config.peers.authority_uid_permitted() {
            return Err(ServeError::Configuration(format!(
                "--allow-uid {authority_uid} is the authority's own uid; a peer with it can open \
                 kernel.db directly, so the process boundary would not constrain it. Run the \
                 runtime as its own user, or pass --allow-authority-uid for development"
            )));
        }
        log(&format!(
            "REDUCED ASSURANCE: uid {authority_uid}, the authority's own, may connect \
             (--allow-authority-uid); such a peer is not constrained by the process boundary"
        ));
    }
    let approver = approver_place(config, authority_uid, &place)?;

    let broker = match &config.broker {
        None => {
            log("no broker is configured: tool invocations are decided and never performed");
            None
        }
        Some(broker) => {
            let shared = broker.uid == authority_uid || config.peers.allows(broker.uid);
            if shared && !broker.shared_uid_permitted {
                return Err(ServeError::Configuration(format!(
                    "--broker-uid {} is the authority's own uid or an allowed DWKP peer's; the \
                     broker must be its own identity, so that neither the runtime nor the \
                     broker inherits the other's or the authority's powers. Run it as its own \
                     user, or pass --allow-shared-broker-uid for development",
                    broker.uid
                )));
            }
            if shared {
                log(&format!(
                    "REDUCED ASSURANCE: the broker uid {} is shared with the authority or a \
                     DWKP peer (--allow-shared-broker-uid)",
                    broker.uid
                ));
            }
            let link: std::sync::Arc<dyn crate::broker::EffectBroker> = std::sync::Arc::new(
                crate::broker::UnixBroker::new(broker.socket.clone(), broker.uid),
            );
            Some(link)
        }
    };
    let secrets = secret_config(config.secrets_file.as_deref(), authority_uid)?;
    let egress = egress_allowlist(config.egress_allowlist.as_deref(), authority_uid)?;
    let startup = StartupConfig {
        policy,
        mode: config.mode,
        ceiling: config.ceiling.clone(),
        flags: config.flags,
        lease_ttl_ms: config.lease_ttl_ms,
        secrets,
        net_budget: crate::state::NetBudget::default(),
        anchors: host_anchors(config),
        egress,
    };
    let options = StartOptions {
        broker,
        ..StartOptions::default()
    };
    let (mut authority, report) =
        Authority::start(&config.state_dir, &startup, options).map_err(ServeError::Start)?;
    let approver = attach_operator_approvers(&authority, approver)?;
    let workspace = sandbox::attach(
        &mut authority,
        config.sandbox_config.as_deref(),
        authority_uid,
    )?;
    let owner = std::fs::metadata(authority.state_dir())
        .map_err(|e| ServeError::Io(format!("inspecting the state directory: {e}")))?
        .uid();
    if owner != authority_uid {
        return Err(ServeError::Configuration(format!(
            "the state directory is owned by uid {owner}, the IPC directory's probe by uid \
             {authority_uid}; one process cannot be both"
        )));
    }
    log_anchors(authority.host_anchors());
    record_posture(&mut authority, config, authority_uid, workspace)?;
    Ok((place, authority, report, approver))
}

/// What each host path anchor stands for (F-12, ADR-0066, Proposed): the
/// operator's `--path-anchor` directories, and the directory of every
/// configuration file this start reads -- policy files, the secret metadata,
/// the sandbox configuration -- under `${DIREWOLF_CONFIG}`. The state layer
/// adds its own state and executable directories and checks every one.
/// Unix only, as `start` is, its one caller.
#[cfg(unix)]
fn host_anchors(config: &ServeConfig) -> crate::state::HostAnchors {
    use self::config::AnchorName;
    let mut anchors = crate::state::HostAnchors::default();
    for (name, dir) in &config.path_anchors {
        let list = match name {
            AnchorName::Home => &mut anchors.home,
            AnchorName::DirewolfHome => &mut anchors.direwolf_home,
            AnchorName::DirewolfConfig => &mut anchors.direwolf_config,
            AnchorName::DirewolfInstall => &mut anchors.direwolf_install,
        };
        list.push(dir.clone());
    }
    let mut files: Vec<&std::path::Path> = Vec::new();
    if let PolicyInput::Files { files: policy, .. } = &config.policy {
        files.extend(policy.iter().map(std::path::PathBuf::as_path));
    }
    files.extend(config.secrets_file.as_deref());
    files.extend(config.sandbox_config.as_deref());
    files.extend(config.egress_allowlist.as_deref());
    for file in files {
        let directory = std::fs::canonicalize(file).ok().and_then(|real| {
            real.parent()
                .and_then(|dir| dir.to_str())
                .map(str::to_owned)
        });
        if let Some(directory) = directory
            && !anchors.direwolf_config.contains(&directory)
        {
            anchors.direwolf_config.push(directory);
        }
    }
    anchors
}

/// Say what each host path anchor stands for, once, at start: the operator
/// can see which locations the packs' hard denials are placed against, and
/// that `~` stands for nothing when no home was configured. Unix only, as
/// `log` and `start` are.
#[cfg(unix)]
fn log_anchors(anchors: &crate::state::HostAnchors) {
    for (name, list) in [
        ("~", &anchors.home),
        ("${DIREWOLF_HOME}", &anchors.direwolf_home),
        ("${DIREWOLF_CONFIG}", &anchors.direwolf_config),
        ("${DIREWOLF_INSTALL}", &anchors.direwolf_install),
    ] {
        if list.is_empty() {
            log(&format!(
                "path anchor {name} stands for nothing: every rule naming it is unresolved and \
                 denies (--path-anchor)"
            ));
        } else {
            log(&format!("path anchor {name} = {}", list.join(", ")));
        }
    }
}

/// Say the effective start-up posture on stderr and record it in
/// `audit.log` (F-03, ADR-0065, Proposed), before the socket is bound: an
/// incarnation that served weakened is never recorded as one that did not.
/// The facts are the configuration the start acted on, and this process's
/// hardening read back from the kernel.
#[cfg(unix)]
fn record_posture(
    authority: &mut crate::state::Authority,
    config: &ServeConfig,
    authority_uid: u32,
    workspace: Option<crate::sandbox::WorkspaceSetting>,
) -> Result<(), ServeError> {
    use crate::posture::Broker;

    #[cfg(target_os = "linux")]
    let hardened = Some(hardening::observed());
    #[cfg(not(target_os = "linux"))]
    let hardened = None;
    let broker = match &config.broker {
        None => Broker::None,
        Some(broker) if broker.uid == authority_uid || config.peers.allows(broker.uid) => {
            Broker::Shared
        }
        Some(_) => Broker::Own,
    };
    let controls = crate::posture::of_authority(&crate::posture::Facts {
        hardened,
        dumpable_permitted: config.dumpable_permitted,
        authority_uid_admitted: config.peers.allows(authority_uid),
        broker,
        host_execution: config.flags.security_allow_host_execution,
        workspace,
    });
    for line in crate::posture::lines(&controls) {
        log(&line);
    }
    authority
        .record_posture(&controls)
        .map_err(|error| ServeError::Io(format!("recording the effective posture: {error}")))
}

/// The operator's secret metadata (`--secrets-file`), read through the
/// trusted reader: none configured, none known.
#[cfg(unix)]
fn secret_config(
    path: Option<&std::path::Path>,
    authority_uid: u32,
) -> Result<crate::secret::metadata::SecretConfig, ServeError> {
    let Some(path) = path else {
        return Ok(crate::secret::metadata::SecretConfig::default());
    };
    let text = crate::secret::backend::read_metadata_file(&path.to_string_lossy(), authority_uid)
        .map_err(ServeError::Configuration)?;
    crate::secret::metadata::parse(&text).map_err(|error| {
        ServeError::Configuration(format!("--secrets-file {}: {error}", path.display()))
    })
}

/// The operator's egress allowlist (`--egress-allowlist`, F-06, ADR-0071):
/// read as every operator file is -- owned by root or the authority,
/// writable by nobody else, no symlink, bounded -- and parsed strictly. Said
/// at start: how many destinations, by name, or that there is none.
#[cfg(unix)]
fn egress_allowlist(
    path: Option<&std::path::Path>,
    authority_uid: u32,
) -> Result<crate::state::egress_allowlist::EgressAllowlist, ServeError> {
    let Some(path) = path else {
        log(
            "egress allowlist: none -- the egress ceiling admits no destination: no \
             network action is allowed, whatever the policy says (ADR-0073)",
        );
        return Ok(crate::state::egress_allowlist::EgressAllowlist::empty());
    };
    let text = crate::secret::backend::read_operator_file(
        &path.to_string_lossy(),
        authority_uid,
        crate::state::egress_allowlist::MAX_FILE_BYTES,
        "--egress-allowlist",
    )
    .map_err(ServeError::Configuration)?;
    let allowlist =
        crate::state::egress_allowlist::EgressAllowlist::parse(&text).map_err(|error| {
            ServeError::Configuration(format!("--egress-allowlist {}: {error}", path.display()))
        })?;
    let names: Vec<&str> = allowlist
        .destinations()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    log(&format!(
        "egress allowlist {}: {} destination(s): {}",
        path.display(),
        names.len(),
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(",")
        }
    ));
    Ok(allowlist)
}

/// Accept connections until the worker stops.
///
/// For each: the kernel's credentials first, then the operator's peer policy,
/// then the connection limit — all before a single byte is read from the
/// peer, so a refused peer learns nothing about DWKP, its versions or any
/// authority state. Only then does the connection get a thread, and only its
/// thread asks the authority for a holder.
#[cfg(unix)]
fn accept(
    listener: &std::os::unix::net::UnixListener,
    peers: &PeerPolicy,
    handle: &worker::WorkerHandle,
    shutdown: &worker::Shutdown,
    limits: connection::Limits,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::state::TransportEvent;

    let responder = Arc::new(envelope::Responder::new());
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        if shutdown.stopping() {
            return;
        }
        let Ok(stream) = incoming else {
            // Out of descriptors, an aborted connection: nothing was read and
            // nothing is owed. Pause briefly so a persistent condition does not
            // spin.
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        };
        // 1. Who is it? The kernel says; nothing the peer sends is read yet.
        let Ok(credentials) = peer::peer_credentials(&stream) else {
            log("a connection whose peer the kernel could not identify was closed");
            continue;
        };
        // 2. May that uid speak to this authority at all?
        if !peers.allows(credentials.uid) {
            handle.audit(TransportEvent::PeerRefused {
                uid: credentials.uid,
                pid: credentials.pid,
            });
            drop(stream);
            continue;
        }
        // 3. Is there room?
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            handle.audit(TransportEvent::ConnectionRefused {
                uid: credentials.uid,
                pid: credentials.pid,
            });
            drop(stream);
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let guard = ActiveGuard(Arc::clone(&active));
        let worker = handle.clone();
        let responder = Arc::clone(&responder);
        let spawned = std::thread::Builder::new()
            .name("dwkp-connection".to_owned())
            .spawn(move || {
                let _guard = guard;
                connection::serve(stream, credentials, &worker, &responder, limits);
            });
        if spawned.is_err() {
            // The guard went with the closure that never ran and has already
            // released the slot.
            handle.audit(TransportEvent::ConnectionRefused {
                uid: credentials.uid,
                pid: credentials.pid,
            });
        }
    }
}

/// Releases a connection slot when the connection's thread ends, however it
/// ends.
#[cfg(unix)]
struct ActiveGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(unix)]
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// M6.3's approver endpoint in process, for the state layer's route tests
/// (`state/approver_route_tests.rs`): the real accept loop, the real worker
/// and the real registry for `authority`, its socket at `path`, admitting
/// `uids` -- which the test also attaches to the registry, test-only. **Test
/// builds only** (Linux); no production path reaches it.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod testing {
    #![allow(clippy::expect_used)]

    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    use super::{approver, worker};

    /// A served approver endpoint; stopped in order when dropped, as the
    /// server stops (M6.3.2).
    pub(crate) struct Endpoint {
        path: PathBuf,
        shutdown: Arc<worker::Shutdown>,
        handle: worker::WorkerHandle,
        accept: Option<JoinHandle<()>>,
        worker: Option<worker::WorkerThread>,
    }

    /// Serve the approver endpoint for `authority` at `path`.
    pub(crate) fn approver_endpoint(
        authority: crate::state::Authority,
        path: &Path,
        uids: &[u32],
    ) -> Endpoint {
        let listener = UnixListener::bind(path).expect("the approver socket");
        let shutdown = Arc::new(worker::Shutdown::default());
        let wake = path.to_path_buf();
        let (handle, worker_thread) = worker::spawn(authority, Arc::clone(&shutdown), move || {
            let _ = UnixStream::connect(&wake);
        })
        .expect("the worker");
        let set = crate::state::ApproverSet::new(uids, u32::MAX).expect("an approver set");
        let policy = approver::ApproverPolicy::from_set(&set);
        let accepting = handle.clone();
        let stopping = Arc::clone(&shutdown);
        let accept = std::thread::spawn(move || {
            approver::accept(&listener, &policy, &accepting, &stopping);
        });
        Endpoint {
            path: path.to_path_buf(),
            shutdown,
            handle,
            accept: Some(accept),
            worker: Some(worker_thread),
        }
    }

    impl Endpoint {
        /// Stop it as the server stops (M6.3.2): the transport records
        /// already sent -- a refusal a connection queued before it answered
        /// among them -- are written before the worker returns. M6.3.1's
        /// harness settled the worker by hand for this; the stop now does.
        pub(crate) fn stop(mut self) -> super::StopReport {
            self.halt().unwrap_or_default()
        }

        fn halt(&mut self) -> Option<super::StopReport> {
            let worker = self.worker.take()?;
            Some(super::settle(
                &self.handle,
                &self.shutdown,
                &[self.path.as_path()],
                self.accept.take().into_iter().collect(),
                worker,
                std::time::Instant::now() + super::STOP_DEADLINE,
            ))
        }
    }

    impl Drop for Endpoint {
        fn drop(&mut self) {
            let _ = self.halt();
        }
    }

    /// The real worker for `authority` with no endpoint (M6.3.2): the route
    /// tests hand it a decoded request as a connection would, and stop it
    /// as the server stops.
    pub(crate) struct Worker {
        shutdown: Arc<worker::Shutdown>,
        handle: worker::WorkerHandle,
        thread: Option<worker::WorkerThread>,
    }

    /// Start the worker for `authority`.
    pub(crate) fn worker(authority: crate::state::Authority) -> Worker {
        let shutdown = Arc::new(worker::Shutdown::default());
        let (handle, thread) =
            worker::spawn(authority, Arc::clone(&shutdown), || {}).expect("the worker");
        Worker {
            shutdown,
            handle,
            thread: Some(thread),
        }
    }

    impl Worker {
        /// Dispatch `message` for `caller` from a thread of its own, as a
        /// connection does: its answer once there is one, `None` if the
        /// worker gave none -- it stopped, or could not answer truthfully.
        pub(crate) fn dispatch(
            &self,
            caller: crate::state::CallerContext,
            message: dwk_proto::dwkp::DwkpMessage,
        ) -> std::sync::mpsc::Receiver<Option<dwk_proto::dwkp::DwkpBody>> {
            let (answer, answered) = std::sync::mpsc::sync_channel(1);
            let handle = self.handle.clone();
            std::thread::spawn(move || {
                let _ = answer.send(handle.dispatch(caller, message).ok());
            });
            answered
        }

        /// Hold the worker in a job of its own until the returned sender is
        /// sent to (or dropped): the worker is in that job once this returns.
        pub(crate) fn hold(&self) -> std::sync::mpsc::SyncSender<()> {
            let (release, released) = std::sync::mpsc::sync_channel::<()>(1);
            let (holding, held) = std::sync::mpsc::sync_channel::<()>(1);
            let handle = self.handle.clone();
            std::thread::spawn(move || {
                let _ = handle.operate(move |_| {
                    let _ = holding.send(());
                    let _ = released.recv();
                });
            });
            let _ = held.recv();
            release
        }

        /// Ask for the stop -- the authority cut-off -- without stopping.
        pub(crate) fn request_stop(&self) {
            self.shutdown.request_stop();
        }

        /// Queue a holder's job now; its answer later (`None`-like: an
        /// error once dropped unanswered). `cfg(test)` as the worker's
        /// queueing helpers are, so this module still builds -- and is caught
        /// by the release separation -- wherever its own gate is removed.
        #[cfg(test)]
        pub(crate) fn queue_connect(
            &self,
            subject: crate::state::AuthenticatedSubject,
        ) -> std::sync::mpsc::Receiver<crate::state::CallerContext> {
            self.handle.queue_connect(subject)
        }

        /// Queue a decoded request now; its answer later.
        #[cfg(test)]
        pub(crate) fn queue_dispatch(
            &self,
            caller: crate::state::CallerContext,
            message: dwk_proto::dwkp::DwkpMessage,
        ) -> std::sync::mpsc::Receiver<Result<dwk_proto::dwkp::DwkpBody, worker::Failure>> {
            self.handle.queue_dispatch(caller, message)
        }

        /// Stop it as the server stops.
        pub(crate) fn stop(mut self) -> super::StopReport {
            self.halt().unwrap_or_default()
        }

        fn halt(&mut self) -> Option<super::StopReport> {
            let thread = self.thread.take()?;
            Some(super::settle(
                &self.handle,
                &self.shutdown,
                &[],
                Vec::new(),
                thread,
                std::time::Instant::now() + super::STOP_DEADLINE,
            ))
        }
    }

    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.halt();
        }
    }
}
