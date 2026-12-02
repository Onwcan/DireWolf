//! The authority worker: one thread owns the [`Authority`], and every
//! decision is made there, one at a time.
//!
//! # Why one worker
//!
//! `kernel.db` is a single-writer store: every M3 operation is one short
//! `BEGIN IMMEDIATE` transaction followed by an audit `fsync`. Letting each
//! connection thread hold its own handle would turn contention into SQLite's
//! busy handler, and a transaction that loses that race for longer than the
//! busy timeout is `AuthorityError::Busy` — which is not `STALE_EPOCH`, not
//! `LEASE_HELD` and not a protocol error, and so has no truthful wire answer.
//! With one owner, requests queue in a bounded channel instead, no two
//! authority transactions ever contend, and `Busy` is unreachable from the
//! server (the state directory's lock excludes any other writer). Correctness
//! still comes from the state layer — its transactions, the epoch fence,
//! idempotency — not from this serialisation, which buys predictability.
//!
//! The channel holds at most [`QUEUE_DEPTH`] jobs, and each connection has at
//! most one request in flight, so there is no unbounded writer storm and no
//! unbounded queue.
//!
//! # A running sandboxed launch is parked (M5d.2, ADR-0052 §8)
//!
//! A sandboxed `process.exec` may run for ten minutes. Its start is decided,
//! recorded and handed to the broker like any request; then, rather than
//! wait, the worker **parks** it ([`Dispatched::Parked`]) and serves the next
//! job, collecting each parked launch when it is due — a short broker
//! exchange — and answering its connection once its outcome is durable. The
//! connection that asked waits for that answer, as for any other; every
//! other connection is served meanwhile. At most [`MAX_PARKED`] are held, as
//! many as the broker supervises; a start beyond that is answered by the
//! broker's refusal before anything runs. A parked launch the server drops — it stopped — is
//! `UNKNOWN` at the authority's next start, and its environment destroyed.
//!
//! # What the worker does not do
//!
//! It interprets nothing: a decoded request goes to [`Authority::dispatch`]
//! unchanged, and the body that comes back goes to the connection unchanged.
//! Epochs, idempotency, minting, policy and run state are the state layer's.
//!
//! # Failures
//!
//! | `Authority::dispatch` returns | the connection | the server |
//! |---|---|---|
//! | a response body | answers it | serves on |
//! | a poisoned store | is closed, unanswered | **stops**: no authority from a poisoned store |
//! | any other error (`Busy`, an invariant, an exhausted counter, …) | is closed, unanswered: no wire answer says it truthfully | serves on |
//!
//! # Transport audit, rate-limited
//!
//! A refused peer can reconnect as fast as it likes. Each [`TransportClass`]
//! may write [`AUDIT_PER_WINDOW`] records per [`AUDIT_WINDOW`]; beyond that the
//! worker counts instead of writing, and writes one `transport.audit_suppressed`
//! record with the count when the window ends — so suppression is itself on
//! the record, and the one-off events an evaluation provokes are always
//! written. Every record has a fixed field set of a few hundred bytes.
//!
//! # Stopping in order (M6.3.2, ADR-0083, Proposed)
//!
//! A stop the operator asks for — `SIGTERM` or `SIGINT` to `serve`, or
//! [`super::Served::stop`] — has two cut-offs, in this order:
//!
//! 1. **Authority.** Once [`Shutdown::request_stop`] is set, every job the
//!    worker takes from the queue that would begin authority work — mint a
//!    holder, dispatch a request, answer an approver, the harness's own work —
//!    is refused without being begun: its connection is closed unanswered,
//!    as when the server stops. The job in hand when the stop is set was
//!    begun, and ends as it would have: committed or not, answered or not.
//!    A parked launch is collected while the worker still runs, and is
//!    dropped when it returns: `UNKNOWN` at the next start (ADR-0052 §8).
//! 2. **Transport audit.** Once both accept loops have ended,
//!    [`WorkerHandle::close_audit`] closes the [`AuditGate`]: an event sent
//!    after it is refused and counted, never recorded; it returns once every
//!    event it admitted is in the queue. Then [`Job::Finish`] is queued —
//!    behind every admitted event — and the worker, reaching it, has written
//!    or counted each, writes what is left of every window's count once,
//!    marked final ([`RateLimiter::finish`]), and returns.
//!
//! A poisoned store stops the worker at once instead: nothing more is
//! recorded or decided from it, and nothing is drained.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel,
};
use std::time::{Duration, Instant};

use dwk_proto::approverp;
use dwk_proto::dwkp::{DwkpBody, DwkpMessage};

use crate::state::{
    ApproverPrincipal, AuthenticatedSubject, Authority, AuthorityError, CallerContext, Dispatched,
    MAX_PARKED, Parked, PoisonReason, TransportClass, TransportEvent,
};

/// Most jobs the worker's queue holds before a sender waits.
pub(crate) const QUEUE_DEPTH: usize = 64;

/// The window the transport audit rate limit counts in.
pub(crate) const AUDIT_WINDOW: Duration = Duration::from_secs(60);

/// Records each transport class may write per window.
pub(crate) const AUDIT_PER_WINDOW: u32 = 32;

/// How often an idle worker checks whether a suppression count is due.
const TICK: Duration = Duration::from_secs(1);

/// A parked launch, and the connection waiting for its answer.
type Waiting = (Box<Parked>, SyncSender<Result<DwkpBody, Failure>>);

/// One unit of work.
enum Job {
    Connect {
        subject: AuthenticatedSubject,
        reply: SyncSender<CallerContext>,
    },
    Dispatch {
        caller: CallerContext,
        message: Box<DwkpMessage>,
        reply: SyncSender<Result<DwkpBody, Failure>>,
    },
    Audit(TransportEvent),
    /// One approver-protocol request (M6.3, ADR-0081), from a connection the
    /// approver endpoint authenticated: answered by the registry in one short
    /// transaction, like any other job. No human is waited for here -- the
    /// approver reads and decides between connections.
    Approver {
        approver: ApproverPrincipal,
        request: Box<approverp::Request>,
        reply: SyncSender<Option<approverp::Response>>,
    },
    /// In-process work on the authority, between requests: the evidence
    /// harness's own operations ([`super::Served::operate`]). No peer sends
    /// one.
    Operate(Box<dyn FnOnce(&mut Authority) + Send>),
    /// The orderly stop's last job (M6.3.2): queued only once the audit gate
    /// is closed, so every transport event the gate admitted is ahead of it.
    /// The worker writes the final counts and returns.
    Finish,
}

impl Job {
    /// Refuse a job taken after the stop was asked for: nothing of it is
    /// begun. Its connection reads the worker as stopped, as when the server
    /// stops: no holder, no answer, no decision.
    fn refuse(self) {
        match self {
            Self::Dispatch { reply, .. } => {
                let _ = reply.send(Err(Failure::Stopped));
            }
            Self::Approver { reply, .. } => {
                let _ = reply.send(None);
            }
            // The holder is never minted; the harness's work never runs.
            // Dropping the reply is the stopped answer. A transport event
            // and `Finish` are not authority work and are never refused.
            Self::Connect { .. } | Self::Operate(_) | Self::Audit(_) | Self::Finish => {}
        }
    }
}

/// Why the authority gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The authority could not answer this request truthfully. The
    /// connection is closed; the server serves on.
    Internal,
    /// The store is poisoned, or the worker has stopped. The server stops.
    Stopped,
}

/// How the server stops, shared between the worker and the acceptor.
#[derive(Debug, Default)]
pub(crate) struct Shutdown {
    stopping: AtomicBool,
    reason: Mutex<Option<PoisonReason>>,
    /// When the stop was first asked for, or the store first poisoned: the
    /// instant the stop's deadline is counted from (M6.3.2).
    since: std::sync::OnceLock<Instant>,
}

impl Shutdown {
    /// Whether the server is stopping.
    pub(crate) fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Why, once it is.
    pub(crate) fn reason(&self) -> Option<PoisonReason> {
        self.reason.lock().ok().and_then(|slot| slot.clone())
    }

    /// Ask the server to stop, with no store poisoned: the operator's stop
    /// (`SIGTERM`, `SIGINT`) and the evidence harness's
    /// ([`super::Served::stop`]). From now on no new authority operation is
    /// admitted. Idempotent: the first request's instant is kept.
    pub(crate) fn request_stop(&self) {
        let _ = self.since.get_or_init(Instant::now);
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// The stop's deadline: `limit` after the stop was first asked for (or
    /// the store poisoned) -- not after whoever stops the server got round to
    /// it. `limit` from now if neither has happened.
    pub(crate) fn deadline(&self, limit: Duration) -> Instant {
        *self.since.get_or_init(Instant::now) + limit
    }

    /// Whether the store was poisoned: the worker has stopped, or is
    /// stopping, without draining anything.
    pub(crate) fn poisoned(&self) -> bool {
        self.reason().is_some()
    }

    fn stop(&self, reason: PoisonReason) {
        if let Ok(mut slot) = self.reason.lock()
            && slot.is_none()
        {
            *slot = Some(reason);
        }
        let _ = self.since.get_or_init(Instant::now);
        self.stopping.store(true, Ordering::SeqCst);
    }
}

/// The transport audit's admission (M6.3.2): open while the server serves,
/// closed once by the orderly stop, after both accept loops have ended.
///
/// An event is queued only while the gate is open, and a sender announces
/// itself (`in_flight`) before it looks: closing sets `closed`, then waits
/// for `in_flight` to reach zero. Both sides are sequentially consistent, so
/// a sender either saw the gate closed — and queued nothing — or is counted
/// until its event is in the queue. When [`AuditGate::close`] returns
/// `true`, every event it admitted is queued, and none will follow.
#[derive(Debug, Default)]
pub(crate) struct AuditGate {
    closed: AtomicBool,
    in_flight: AtomicUsize,
    /// Events refused because the gate was closed: never recorded.
    late: AtomicU64,
}

/// One sender being counted through the gate; uncounted when dropped,
/// however its send ended.
struct Passing<'a>(&'a AuditGate);

impl Drop for Passing<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AuditGate {
    /// Enter the gate: `None` once it is closed — the event is counted as
    /// late, never recorded.
    fn enter(&self) -> Option<Passing<'_>> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let passing = Passing(self);
        if self.closed.load(Ordering::SeqCst) {
            self.late.fetch_add(1, Ordering::SeqCst);
            return None;
        }
        Some(passing)
    }

    /// Close the gate, and wait until `deadline` for every event already
    /// passing it to be queued. `false` if one still was at the deadline:
    /// the drain cannot then account for it.
    fn close(&self, deadline: Instant) -> bool {
        self.closed.store(true, Ordering::SeqCst);
        while self.in_flight.load(Ordering::SeqCst) != 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }
}

/// The connections' way to the worker.
#[derive(Debug, Clone)]
pub(crate) struct WorkerHandle {
    jobs: SyncSender<Job>,
    gate: Arc<AuditGate>,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect { .. } => "Connect",
            Self::Dispatch { .. } => "Dispatch",
            Self::Audit(_) => "Audit",
            Self::Approver { .. } => "Approver",
            Self::Operate(_) => "Operate",
            Self::Finish => "Finish",
        })
    }
}

impl WorkerHandle {
    /// A caller context for one new connection: a fresh holder, minted by the
    /// authority. `None` once the worker has stopped.
    pub(crate) fn connect(&self, subject: AuthenticatedSubject) -> Option<CallerContext> {
        let (reply, answer) = sync_channel(1);
        self.jobs.send(Job::Connect { subject, reply }).ok()?;
        answer.recv().ok()
    }

    /// Answer one decoded authority request.
    pub(crate) fn dispatch(
        &self,
        caller: CallerContext,
        message: DwkpMessage,
    ) -> Result<DwkpBody, Failure> {
        let (reply, answer) = sync_channel(1);
        self.jobs
            .send(Job::Dispatch {
                caller,
                message: Box::new(message),
                reply,
            })
            .map_err(|_| Failure::Stopped)?;
        answer.recv().unwrap_or(Err(Failure::Stopped))
    }

    /// Answer one approver-protocol request for `approver` (M6.3). `None` if
    /// the authority could not answer truthfully, or has stopped: the
    /// connection is closed unanswered, and nothing was decided.
    pub(crate) fn approver(
        &self,
        approver: ApproverPrincipal,
        request: approverp::Request,
    ) -> Option<approverp::Response> {
        let (reply, answer) = sync_channel(1);
        self.jobs
            .send(Job::Approver {
                approver,
                request: Box::new(request),
                reply,
            })
            .ok()?;
        answer.recv().ok().flatten()
    }

    /// Run `work` on the authority between requests, and return what it
    /// returned. `None` once the worker has stopped.
    pub(crate) fn operate<R: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Authority) -> R + Send + 'static,
    ) -> Option<R> {
        let (reply, answer) = sync_channel(1);
        self.jobs
            .send(Job::Operate(Box::new(move |authority| {
                let _ = reply.send(work(authority));
            })))
            .ok()?;
        answer.recv().ok()
    }

    /// Record a transport event, subject to the rate limit. Does not wait for
    /// the record. Once the orderly stop has closed the audit gate the event
    /// is refused and counted as late, never recorded; a worker stopped by a
    /// poisoned store drops it, because a poisoned authority records nothing.
    pub(crate) fn audit(&self, event: TransportEvent) {
        let Some(_passing) = self.gate.enter() else {
            return;
        };
        let _ = self.jobs.send(Job::Audit(event));
    }

    /// Close the audit gate (the orderly stop, after both accept loops have
    /// ended): `true` once every event it admitted is queued, `false` if one
    /// was still being queued at `deadline`.
    pub(crate) fn close_audit(&self, deadline: Instant) -> bool {
        self.gate.close(deadline)
    }

    /// Queue [`Job::Finish`] behind everything queued, waiting until
    /// `deadline` for room. `false` if it could not be queued: the worker has
    /// stopped, or the deadline passed.
    pub(crate) fn finish(&self, deadline: Instant) -> bool {
        let mut job = Job::Finish;
        loop {
            match self.jobs.try_send(job) {
                Ok(()) => return true,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    job = back;
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Transport events refused because the audit gate was closed.
    pub(crate) fn late_events(&self) -> u64 {
        self.gate.late.load(Ordering::SeqCst)
    }
}

/// M6.3.2's route tests: a connection's jobs queued now, in the caller's
/// order, their answers read later -- so a test can queue a request while the
/// worker is held and the stop already asked for. **Test builds only.**
#[cfg(all(test, target_os = "linux"))]
impl WorkerHandle {
    pub(crate) fn queue_connect(&self, subject: AuthenticatedSubject) -> Receiver<CallerContext> {
        let (reply, answer) = sync_channel(1);
        let _ = self.jobs.send(Job::Connect { subject, reply });
        answer
    }

    pub(crate) fn queue_dispatch(
        &self,
        caller: CallerContext,
        message: DwkpMessage,
    ) -> Receiver<Result<DwkpBody, Failure>> {
        let (reply, answer) = sync_channel(1);
        let _ = self.jobs.send(Job::Dispatch {
            caller,
            message: Box::new(message),
            reply,
        });
        answer
    }
}

/// The per-class rate limit.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    window: Duration,
    per_window: u32,
    buckets: BTreeMap<TransportClass, Bucket>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    started: Instant,
    written: u32,
    suppressed: u64,
}

/// What the limiter decided about one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Admission {
    /// A suppression record due for the window that just ended, written first.
    pub(crate) summary: Option<TransportEvent>,
    /// Whether to write the event itself.
    pub(crate) write: bool,
}

impl RateLimiter {
    pub(crate) fn new(window: Duration, per_window: u32) -> Self {
        Self {
            window,
            per_window,
            buckets: BTreeMap::new(),
        }
    }

    fn roll(
        bucket: &mut Bucket,
        class: TransportClass,
        now: Instant,
        window: Duration,
    ) -> Option<TransportEvent> {
        if now.saturating_duration_since(bucket.started) < window {
            return None;
        }
        let summary = (bucket.suppressed > 0).then_some(TransportEvent::Suppressed {
            class,
            count: bucket.suppressed,
        });
        *bucket = Bucket {
            started: now,
            written: 0,
            suppressed: 0,
        };
        summary
    }

    /// Decide about one event at `now`.
    pub(crate) fn admit(&mut self, event: &TransportEvent, now: Instant) -> Admission {
        let Some(class) = event.class() else {
            return Admission {
                summary: None,
                write: true,
            };
        };
        let window = self.window;
        let bucket = self.buckets.entry(class).or_insert(Bucket {
            started: now,
            written: 0,
            suppressed: 0,
        });
        let summary = Self::roll(bucket, class, now, window);
        let write = bucket.written < self.per_window;
        if write {
            bucket.written = bucket.written.saturating_add(1);
        } else {
            bucket.suppressed = bucket.suppressed.saturating_add(1);
        }
        Admission { summary, write }
    }

    /// Suppression records due because their window has ended.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<TransportEvent> {
        let window = self.window;
        self.buckets
            .iter_mut()
            .filter_map(|(class, bucket)| Self::roll(bucket, *class, now, window))
            .collect()
    }

    /// The orderly stop's last counts (M6.3.2): for each class whose window
    /// has withheld records, one final count of them — none for a class
    /// that withheld nothing. Each count is handed out once: it is cleared,
    /// and what the window already wrote stays spent, so nothing here
    /// admits another record. A window that has ended is counted by
    /// [`RateLimiter::due`], which the worker asks first.
    pub(crate) fn finish(&mut self) -> Vec<TransportEvent> {
        self.buckets
            .iter_mut()
            .filter_map(|(class, bucket)| {
                let count = core::mem::take(&mut bucket.suppressed);
                (count > 0).then_some(TransportEvent::FinalSuppressed {
                    class: *class,
                    count,
                })
            })
            .collect()
    }
}

/// How the worker ended (M6.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ended {
    /// It reached [`Job::Finish`]: every transport event queued before it
    /// was written or counted, and each count written.
    pub(crate) finished: bool,
    /// Transport records it could not write after the stop was asked for.
    pub(crate) unwritten: u64,
    /// Final counts it wrote.
    pub(crate) final_counts: u64,
    /// Parked launches it held when it returned: `UNKNOWN` at the next
    /// start, their environments destroyed then (ADR-0052 §8).
    pub(crate) abandoned: usize,
}

/// The worker's thread, and its report once it ends.
#[derive(Debug)]
pub(crate) struct WorkerThread {
    thread: std::thread::JoinHandle<()>,
    done: Receiver<Ended>,
}

impl WorkerThread {
    /// Wait until `deadline` for the worker to end and its authority to be
    /// dropped -- the store closed, its lock released -- then join it.
    /// `None` if it had not ended by then; the thread is left to finish.
    pub(crate) fn wait(self, deadline: Instant) -> Option<Ended> {
        let left = deadline.saturating_duration_since(Instant::now());
        let ended = self.done.recv_timeout(left).ok()?;
        // Its authority is dropped before it reports; what is left of the
        // thread is waking the accept loops, which is joined only if it ends
        // by the deadline -- never waited for past it.
        while !self.thread.is_finished() {
            if Instant::now() >= deadline {
                return Some(ended);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = self.thread.join();
        Some(ended)
    }
}

/// Start the worker thread. It owns `authority` until the server stops.
///
/// # Errors
///
/// The thread could not be spawned.
pub(crate) fn spawn(
    authority: Authority,
    shutdown: Arc<Shutdown>,
    wake: impl Fn() + Send + 'static,
) -> std::io::Result<(WorkerHandle, WorkerThread)> {
    let (jobs, queue) = sync_channel(QUEUE_DEPTH);
    let (report, done) = sync_channel(1);
    let thread = std::thread::Builder::new()
        .name("dwkd-authority-worker".to_owned())
        .spawn(move || {
            let mut worker = Worker {
                authority,
                limiter: RateLimiter::new(AUDIT_WINDOW, AUDIT_PER_WINDOW),
                shutdown,
                unwritten: 0,
            };
            let ended = worker.run(&queue);
            // The authority is dropped -- the store closed, the state
            // directory's lock released -- before the stop hears it ended.
            drop(worker);
            drop(queue);
            let _ = report.send(ended);
            wake();
        })?;
    Ok((
        WorkerHandle {
            jobs,
            gate: Arc::new(AuditGate::default()),
        },
        WorkerThread { thread, done },
    ))
}

struct Worker {
    authority: Authority,
    limiter: RateLimiter,
    shutdown: Arc<Shutdown>,
    /// Transport records not written after the stop was asked for.
    unwritten: u64,
}

impl Worker {
    fn run(&mut self, queue: &Receiver<Job>) -> Ended {
        let mut parked: Vec<Waiting> = Vec::new();
        loop {
            // Wake for the next parked launch that is due, or the tick.
            let wait = parked
                .iter()
                .map(|(launch, _)| launch.due().saturating_duration_since(Instant::now()))
                .min()
                .map_or(TICK, |due| due.min(TICK));
            match queue.recv_timeout(wait) {
                Ok(Job::Finish) => return self.finish(queue, &parked),
                // The authority cut-off: once the stop is asked for, nothing
                // taken from the queue is begun -- only transport events are
                // still recorded, under the same rate limit.
                Ok(job) if self.shutdown.stopping() && !matches!(job, Job::Audit(_)) => {
                    job.refuse();
                }
                Ok(Job::Connect { subject, reply }) => {
                    let _ = reply.send(self.authority.connect(subject));
                }
                Ok(Job::Dispatch {
                    caller,
                    message,
                    reply,
                }) => match self.authority.dispatch_parkable(&caller, &message) {
                    Ok(Dispatched::Answer(body)) => {
                        let _ = reply.send(Ok(body));
                    }
                    Ok(Dispatched::Parked(launch)) if parked.len() < MAX_PARKED => {
                        parked.push((launch, reply));
                    }
                    // Past the bound -- which the broker's own table makes
                    // unreachable -- the launch is waited for here, as
                    // `Authority::dispatch` would.
                    Ok(Dispatched::Parked(launch)) => {
                        let answer = self.wait(launch).map_err(|error| self.failure(&error));
                        let _ = reply.send(answer);
                    }
                    Err(error) => {
                        let _ = reply.send(Err(self.failure(&error)));
                    }
                },
                Ok(Job::Audit(event)) => {
                    let admission = self.limiter.admit(&event, Instant::now());
                    if let Some(summary) = admission.summary {
                        self.record(&summary);
                    }
                    if admission.write {
                        self.record(&event);
                    }
                }
                Ok(Job::Approver {
                    approver,
                    request,
                    reply,
                }) => {
                    let answer = match self.authority.serve_approver(approver, &request) {
                        Ok(response) => Some(response),
                        Err(error) => {
                            let _ = self.failure(&error);
                            None
                        }
                    };
                    let _ = reply.send(answer);
                }
                Ok(Job::Operate(work)) => work(&mut self.authority),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return self.ended(false, &parked),
            }
            // A poisoned store stops the worker here, fail-closed: nothing
            // more is recorded or decided from it, and nothing is drained.
            if self.shutdown.poisoned() {
                return self.ended(false, &parked);
            }
            self.collect(&mut parked);
            // A window that ended is counted whether the worker is idle or
            // busy with other classes.
            for summary in self.limiter.due(Instant::now()) {
                self.record(&summary);
            }
            if self.shutdown.poisoned() {
                return self.ended(false, &parked);
            }
        }
    }

    /// [`Job::Finish`]: every transport event the audit gate admitted was
    /// queued ahead of it and has been written or counted. The windows that
    /// have ended are counted as any are; then each count left, once, final.
    /// What follows it in the queue can only be authority work, which is
    /// refused. The parked launches are dropped when the worker returns.
    fn finish(&mut self, queue: &Receiver<Job>, parked: &[Waiting]) -> Ended {
        let mut final_counts = 0;
        if !self.shutdown.poisoned() {
            for summary in self.limiter.due(Instant::now()) {
                self.record(&summary);
            }
            for summary in self.limiter.finish() {
                if self.record(&summary) {
                    final_counts += 1;
                }
            }
        }
        loop {
            match queue.try_recv() {
                // Never, while the gate holds: an event behind `Finish` was
                // admitted after the gate closed. It cannot be accounted
                // for, and the stop is not reported complete.
                Ok(Job::Audit(_)) => self.unwritten = self.unwritten.saturating_add(1),
                Ok(job) => job.refuse(),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        let poisoned = self.shutdown.poisoned();
        let mut ended = self.ended(!poisoned, parked);
        ended.final_counts = final_counts;
        ended
    }

    fn ended(&self, finished: bool, parked: &[Waiting]) -> Ended {
        Ended {
            finished,
            unwritten: self.unwritten,
            final_counts: 0,
            abandoned: parked.len(),
        }
    }

    /// Collect every parked launch that is due; answer each that ended.
    fn collect(&mut self, parked: &mut Vec<Waiting>) {
        let now = Instant::now();
        let mut index = 0;
        while index < parked.len() {
            let Some((launch, _)) = parked.get_mut(index) else {
                break;
            };
            if launch.due() > now {
                index += 1;
                continue;
            }
            let answer = match self.authority.resume(launch) {
                Ok(None) => {
                    index += 1;
                    continue;
                }
                Ok(Some(body)) => Ok(body),
                Err(error) => Err(self.failure(&error)),
            };
            let (_, reply) = parked.swap_remove(index);
            let _ = reply.send(answer);
        }
    }

    /// Wait for one launch, collecting it until it ends.
    fn wait(&mut self, mut launch: Box<Parked>) -> Result<DwkpBody, AuthorityError> {
        loop {
            if let Some(body) = self.authority.resume(&mut launch)? {
                return Ok(body);
            }
            std::thread::sleep(launch.due().saturating_duration_since(Instant::now()));
        }
    }

    /// Classify a failed operation. A poisoned store stops the server.
    fn failure(&self, error: &AuthorityError) -> Failure {
        if let Some(reason) = self.authority.poisoned() {
            super::log(&format!(
                "the authority store is poisoned and will stop serving: {reason}"
            ));
            self.shutdown.stop(reason);
            return Failure::Stopped;
        }
        super::log(&format!(
            "a request could not be answered truthfully; its connection is closed: {error}"
        ));
        Failure::Internal
    }

    /// Write one transport record. `false` if it was not written: after the
    /// stop was asked for, that is counted, and a stop that could not write
    /// one is not reported complete. A poisoned store writes nothing.
    fn record(&mut self, event: &TransportEvent) -> bool {
        let written = !self.shutdown.poisoned()
            && match self.authority.record_transport_event(event) {
                Ok(()) => true,
                Err(error) => {
                    let _ = self.failure(&error);
                    false
                }
            };
        if !written && self.shutdown.stopping() {
            self.unwritten = self.unwritten.saturating_add(1);
        }
        written
    }
}

// M6.3.2: the cut-offs and the orderly stop on a real authority and store,
// and the approver endpoint stopped by the server's own stop. Linux, as the
// server's route tests are.
#[cfg(all(test, target_os = "linux"))]
#[path = "stop_tests.rs"]
mod stop_tests;

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{AuditGate, RateLimiter, TransportEvent};
    use crate::state::TransportClass;

    fn refused(uid: u32) -> TransportEvent {
        TransportEvent::PeerRefused { uid, pid: None }
    }

    fn last(class: TransportClass, count: u64) -> TransportEvent {
        TransportEvent::FinalSuppressed { class, count }
    }

    #[test]
    fn m6_3_2_nothing_withheld_is_no_final_count() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 3);
        assert!(limiter.finish().is_empty(), "no window, no count");
        for n in 0..3 {
            assert!(limiter.admit(&refused(n), start).write);
        }
        assert!(
            limiter.finish().is_empty(),
            "every event written: no count, not even a zero"
        );
    }

    #[test]
    fn m6_3_2_a_partial_window_is_counted_once_and_final() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 3);
        for n in 0..4 {
            let _ = limiter.admit(&refused(n), start);
        }
        assert_eq!(
            limiter.finish(),
            vec![last(TransportClass::PeerRefused, 1)],
            "one withheld"
        );
        for n in 0..50 {
            let _ = limiter.admit(&refused(n), start);
        }
        assert_eq!(
            limiter.finish(),
            vec![last(TransportClass::PeerRefused, 50)],
            "many: one count of them all"
        );
        assert!(limiter.finish().is_empty(), "a count is handed out once");
    }

    #[test]
    fn m6_3_2_each_class_gets_its_own_final_count_and_only_if_it_withheld() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 1);
        for n in 0..3 {
            let _ = limiter.admit(&refused(n), start);
        }
        let other = TransportEvent::ApproverRefused { uid: 1, pid: None };
        for _ in 0..5 {
            let _ = limiter.admit(&other, start);
        }
        // Written once, never withheld: no count.
        let _ = limiter.admit(
            &TransportEvent::ConnectionRefused { uid: 1, pid: None },
            start,
        );
        assert_eq!(
            limiter.finish(),
            vec![
                last(TransportClass::PeerRefused, 2),
                last(TransportClass::ApproverRefused, 4)
            ]
        );
    }

    #[test]
    fn m6_3_2_a_window_that_ended_is_counted_as_ended_never_again_as_final() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 1);
        for n in 0..4 {
            let _ = limiter.admit(&refused(n), start);
        }
        // The window ended just before the stop: `due`, which the worker
        // asks first, counts it as any ended window is counted...
        let ended = start + Duration::from_secs(60);
        assert_eq!(
            limiter.due(ended),
            vec![TransportEvent::Suppressed {
                class: TransportClass::PeerRefused,
                count: 3
            }]
        );
        // ...and nothing is left for a final count.
        assert!(limiter.finish().is_empty());
    }

    #[test]
    fn m6_3_2_a_count_already_written_is_not_written_again() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 1);
        for n in 0..3 {
            let _ = limiter.admit(&refused(n), start);
        }
        // The next window's first event carries the last window's count.
        let next = start + Duration::from_secs(61);
        let admission = limiter.admit(&refused(9), next);
        assert_eq!(
            admission.summary,
            Some(TransportEvent::Suppressed {
                class: TransportClass::PeerRefused,
                count: 2
            })
        );
        let _ = limiter.admit(&refused(10), next);
        assert_eq!(
            limiter.finish(),
            vec![last(TransportClass::PeerRefused, 1)],
            "only what this window withheld"
        );
    }

    #[test]
    fn m6_3_2_a_final_count_admits_no_further_record() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 2);
        for n in 0..5 {
            let _ = limiter.admit(&refused(n), start);
        }
        assert_eq!(limiter.finish(), vec![last(TransportClass::PeerRefused, 3)]);
        // The window's allowance stays spent: no reset, no extra record.
        assert!(!limiter.admit(&refused(6), start).write);
    }

    #[test]
    fn m6_3_2_the_stops_deadline_counts_from_the_first_request() {
        // A stop reached late -- the accept loop busy, the worker in a long
        // job -- still ends by the deadline counted from the request.
        let shutdown = super::Shutdown::default();
        shutdown.request_stop();
        let first = shutdown.deadline(Duration::ZERO);
        std::thread::sleep(Duration::from_millis(5));
        shutdown.request_stop();
        assert_eq!(
            shutdown.deadline(Duration::ZERO),
            first,
            "the first request's instant"
        );
        assert!(first < Instant::now());
        assert_eq!(
            shutdown.deadline(Duration::from_secs(30)),
            first + Duration::from_secs(30)
        );
    }

    #[test]
    fn m6_3_2_the_audit_gate_admits_until_closed_and_counts_what_it_refuses() {
        let gate = AuditGate::default();
        let passing = gate.enter();
        assert!(passing.is_some(), "open: admitted");
        // A sender inside the gate keeps it from closing completely by the
        // deadline -- it may still be queuing its event.
        assert!(!gate.close(Instant::now()), "one still in flight");
        drop(passing);
        assert!(gate.close(Instant::now() + Duration::from_secs(5)));
        assert!(gate.enter().is_none(), "closed: refused");
        assert!(gate.enter().is_none());
        assert_eq!(
            gate.late.load(core::sync::atomic::Ordering::SeqCst),
            2,
            "every refusal counted"
        );
        assert_eq!(
            gate.in_flight.load(core::sync::atomic::Ordering::SeqCst),
            0,
            "a refused sender is not left counted"
        );
    }

    #[test]
    fn a_flood_is_written_up_to_the_bound_then_counted() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 3);
        let mut written = 0;
        for n in 0..1000 {
            let admission = limiter.admit(&refused(n), start);
            assert_eq!(admission.summary, None);
            written += u32::from(admission.write);
        }
        assert_eq!(written, 3);
        // The window ends: the next event carries the count of the 997 it
        // withheld, and is itself written.
        let later = start + Duration::from_secs(61);
        let admission = limiter.admit(&refused(1), later);
        assert_eq!(
            admission.summary,
            Some(TransportEvent::Suppressed {
                class: TransportClass::PeerRefused,
                count: 997
            })
        );
        assert!(admission.write);
    }

    #[test]
    fn a_count_is_written_when_the_window_ends_even_if_the_flood_stops() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 1);
        let _ = limiter.admit(&refused(1), start);
        let _ = limiter.admit(&refused(2), start);
        assert!(limiter.due(start + Duration::from_secs(30)).is_empty());
        assert_eq!(
            limiter.due(start + Duration::from_secs(60)),
            vec![TransportEvent::Suppressed {
                class: TransportClass::PeerRefused,
                count: 1
            }]
        );
        assert!(limiter.due(start + Duration::from_secs(200)).is_empty());
    }

    #[test]
    fn classes_are_limited_independently_and_a_count_is_never_suppressed() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), 1);
        assert!(limiter.admit(&refused(1), start).write);
        assert!(!limiter.admit(&refused(1), start).write);
        let other = TransportEvent::ConnectionRefused { uid: 1, pid: None };
        assert!(limiter.admit(&other, start).write);
        let count = TransportEvent::Suppressed {
            class: TransportClass::PeerRefused,
            count: 9,
        };
        for _ in 0..10 {
            assert!(limiter.admit(&count, start).write);
        }
    }
}
