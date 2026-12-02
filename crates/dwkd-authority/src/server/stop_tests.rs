//! M6.3.2 (ADR-0083, Proposed): the worker's two cut-offs and the orderly
//! stop, on a real authority and a real store.
//!
//! The `component` cases drive the worker itself -- its queue filled by the
//! test in an exact order, or its thread held by a job the test releases --
//! and the stop the server runs (`settle`), so every ordering is chosen, not
//! raced. The `in-process` cases are the approver endpoint on a real socket,
//! stopped by the same `settle`. Each prints one `SHUTDOWN-EVIDENCE` line
//! after its assertions (`make authority-shutdown-evidence`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::{Duration, Instant};

use dwk_proto::approverp;

use super::{
    AUDIT_PER_WINDOW, AUDIT_WINDOW, Ended, Job, QUEUE_DEPTH, RateLimiter, Shutdown, Worker,
    WorkerHandle, spawn,
};
use crate::scratch::Scratch;
use crate::server::{STOP_DEADLINE, settle};
use crate::state::{
    ApproverPrincipal, AuditRecord, Authority, CrashHook, CrashPoint, HookAction, Mode,
    PoisonReason, PolicySet, StartOptions, StartupConfig, TransportEvent, read_audit_log,
    verify_audit_against_store,
};

const SUITE: &str = "authority-shutdown";

/// One evidence line, printed only after the case's assertions held.
fn evidence(case: &str, level: &str, stop: &str, outcome: &str) {
    println!(
        "SHUTDOWN-EVIDENCE {{\"suite\":\"{SUITE}\",\"case\":\"{case}\",\"level\":\"{level}\",\
         \"stop\":\"{stop}\",\"outcome\":\"{outcome}\"}}"
    );
}

fn refused(uid: u32) -> TransportEvent {
    TransportEvent::PeerRefused { uid, pid: None }
}

fn not_an_approver(uid: u32) -> TransportEvent {
    TransportEvent::ApproverRefused { uid, pid: None }
}

/// A real store, and a way to poison it on demand: armed, the next
/// transaction stops before it begins and the authority poisons itself, as
/// a crash would leave it (`crash.rs`).
struct Lab {
    scratch: Scratch,
    armed: Arc<AtomicBool>,
}

impl Lab {
    fn new(tag: &str) -> Self {
        Self {
            scratch: Scratch::new(tag),
            armed: Arc::new(AtomicBool::new(false)),
        }
    }

    fn state(&self) -> PathBuf {
        self.scratch.path().join("state")
    }

    fn authority(&self) -> Authority {
        let armed = Arc::clone(&self.armed);
        let hook: CrashHook = Arc::new(move |point| {
            if point == CrashPoint::BeforeTransaction && armed.load(Ordering::SeqCst) {
                HookAction::Stop
            } else {
                HookAction::Continue
            }
        });
        let config = StartupConfig::new(
            PolicySet::shipped("balanced").unwrap(),
            Mode::Balanced,
            Vec::new(),
        );
        let options = StartOptions {
            crash_hook: Some(hook),
            ..StartOptions::default()
        };
        Authority::start(&self.state(), &config, options).unwrap().0
    }

    fn worker(&self, shutdown: &Arc<Shutdown>) -> Worker {
        Worker {
            authority: self.authority(),
            limiter: RateLimiter::new(AUDIT_WINDOW, AUDIT_PER_WINDOW),
            shutdown: Arc::clone(shutdown),
            unwritten: 0,
        }
    }

    fn records(&self, event: &str) -> Vec<AuditRecord> {
        read_audit_log(&self.state().join("audit.log"))
            .unwrap()
            .into_iter()
            .filter(|record| record.event() == event)
            .collect()
    }

    fn count(&self, event: &str) -> u64 {
        u64::try_from(self.records(event).len()).unwrap()
    }

    /// The final counts, as `(class, count)`, in the order written.
    fn final_counts(&self) -> Vec<(String, u64)> {
        self.records("transport.audit_suppressed")
            .iter()
            .map(|record| {
                assert_eq!(record.text("window"), Some("final"), "{record:?}");
                (
                    record.text("class").unwrap().to_owned(),
                    record.int("count").unwrap(),
                )
            })
            .collect()
    }
}

/// Queue `jobs` in order, then run the worker until it returns: with
/// `Finish` among them, at `Finish`.
fn drive(worker: &mut Worker, jobs: Vec<Job>) -> Ended {
    let (sender, queue) = sync_channel(QUEUE_DEPTH * 4);
    for job in jobs {
        sender.try_send(job).unwrap();
    }
    drop(sender);
    worker.run(&queue)
}

#[test]
fn m6_3_2_an_event_queued_before_the_stop_is_written_before_the_worker_returns() {
    let lab = Lab::new("m632-queued");
    let shutdown = Arc::new(Shutdown::default());
    let mut worker = lab.worker(&shutdown);
    shutdown.request_stop();
    let ended = drive(&mut worker, vec![Job::Audit(refused(7)), Job::Finish]);
    drop(worker);
    assert!(ended.finished, "{ended:?}");
    assert_eq!((ended.unwritten, ended.final_counts), (0, 0));
    let records = lab.records("transport.peer_refused");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].int("uid"), Some(7));
    assert!(
        lab.records("transport.audit_suppressed").is_empty(),
        "nothing withheld, so no count -- not even a zero"
    );
    verify_audit_against_store(&lab.state()).unwrap();
    evidence("queued-event-written", "component", "complete", "1-of-1");
    evidence(
        "no-suppression-no-final-count",
        "component",
        "complete",
        "0",
    );
}

#[test]
fn m6_3_2_every_queued_event_is_written_or_counted_once_under_the_same_limit() {
    let lab = Lab::new("m632-many");
    let shutdown = Arc::new(Shutdown::default());
    let mut worker = lab.worker(&shutdown);
    shutdown.request_stop();
    let mut jobs: Vec<Job> = (0..40).map(|n| Job::Audit(refused(n))).collect();
    jobs.extend((0..34).map(|n| Job::Audit(not_an_approver(n))));
    jobs.extend((0..3).map(|n| {
        Job::Audit(TransportEvent::ConnectionRefused {
            uid: n,
            pid: Some(n),
        })
    }));
    jobs.push(Job::Finish);
    let ended = drive(&mut worker, jobs);
    drop(worker);
    assert!(ended.finished, "{ended:?}");
    assert_eq!(ended.unwritten, 0);
    // The rate limit is the running server's: 32 of each class per window,
    // whether the server is serving or draining. The rest is counted.
    let peers = lab.count("transport.peer_refused");
    let approvers = lab.count("approver.peer_refused");
    assert_eq!(peers, u64::from(AUDIT_PER_WINDOW));
    assert_eq!(approvers, u64::from(AUDIT_PER_WINDOW));
    assert_eq!(lab.records("transport.connection_refused").len(), 3);
    // One final count for each class that withheld any, and none for a
    // class that withheld nothing.
    let counts = lab.final_counts();
    assert_eq!(
        counts,
        vec![
            ("peer_refused".to_owned(), 8),
            ("approver_refused".to_owned(), 2)
        ]
    );
    assert_eq!(ended.final_counts, 2);
    // Each event once: written, or in exactly one count.
    assert_eq!(peers + counts[0].1, 40);
    assert_eq!(approvers + counts[1].1, 34);
    verify_audit_against_store(&lab.state()).unwrap();
    evidence(
        "multiple-queued-events",
        "component",
        "complete",
        "77-of-77",
    );
    evidence(
        "rate-limit-holds-during-drain",
        "component",
        "complete",
        "32-per-class",
    );
    evidence(
        "final-count-per-pending-class",
        "component",
        "complete",
        "2",
    );
    evidence("no-double-count", "component", "complete", "each-once");
}

#[test]
fn m6_3_2_authority_work_taken_after_the_stop_is_refused_unbegun() {
    // The holder's and the request's refusals are the route test's
    // (`state::workload_route::tests::m6_3_2_a_request_...`): no file in the
    // server mints a subject from anything but the kernel's report (TX063).
    let lab = Lab::new("m632-cutoff");
    let shutdown = Arc::new(Shutdown::default());
    let mut worker = lab.worker(&shutdown);
    let ran = Arc::new(AtomicBool::new(false));
    let (approver_reply, answered) = sync_channel(1);
    let flag = Arc::clone(&ran);
    let jobs = vec![
        Job::Operate(Box::new(move |_| flag.store(true, Ordering::SeqCst))),
        Job::Approver {
            approver: ApproverPrincipal::kernel_reported(4243),
            request: Box::new(approverp::Request::List),
            reply: approver_reply,
        },
        // A transport event behind them, queued before the stop: written.
        Job::Audit(refused(3)),
        Job::Finish,
    ];
    shutdown.request_stop();
    let ended = drive(&mut worker, jobs);
    drop(worker);
    assert!(ended.finished);
    assert!(!ran.load(Ordering::SeqCst), "the harness's work never ran");
    assert_eq!(answered.recv().unwrap(), None, "nothing was answered");
    assert_eq!(lab.records("transport.peer_refused").len(), 1);
    for kind in ["approval.granted", "approval.denied", "approval.revoked"] {
        assert!(lab.records(kind).is_empty(), "{kind}");
    }
    evidence(
        "cutoff-refuses-approver-request",
        "component",
        "complete",
        "none",
    );
    evidence(
        "cutoff-refuses-harness-work",
        "component",
        "complete",
        "not-run",
    );
    evidence(
        "event-behind-authority-work-written",
        "component",
        "complete",
        "1-of-1",
    );
}

#[test]
fn m6_3_2_the_job_in_hand_when_the_stop_is_asked_ends_as_it_would_have() {
    let lab = Lab::new("m632-in-hand");
    let shutdown = Arc::new(Shutdown::default());
    let mut worker = lab.worker(&shutdown);
    let stopper = Arc::clone(&shutdown);
    let ran_after = Arc::new(AtomicBool::new(false));
    let after = Arc::clone(&ran_after);
    let jobs = vec![
        // Begun before the stop: the stop is asked for in the middle of it,
        // and it finishes -- its own record durable.
        Job::Operate(Box::new(move |authority| {
            stopper.request_stop();
            authority
                .record_transport_event(&TransportEvent::ConnectionRefused { uid: 5, pid: None })
                .unwrap();
        })),
        Job::Operate(Box::new(move |_| after.store(true, Ordering::SeqCst))),
        Job::Audit(refused(6)),
        Job::Finish,
    ];
    let ended = drive(&mut worker, jobs);
    drop(worker);
    assert!(ended.finished);
    assert_eq!(lab.records("transport.connection_refused").len(), 1);
    assert!(
        !ran_after.load(Ordering::SeqCst),
        "nothing after the stop is begun"
    );
    assert_eq!(lab.records("transport.peer_refused").len(), 1);
    evidence(
        "job-in-hand-completes",
        "component",
        "complete",
        "committed",
    );
}

#[test]
fn m6_3_2_a_poisoned_store_stops_the_drain_at_once_and_is_never_complete() {
    let lab = Lab::new("m632-poison");
    let shutdown = Arc::new(Shutdown::default());
    let mut worker = lab.worker(&shutdown);
    shutdown.request_stop();
    lab.armed.store(true, Ordering::SeqCst);
    let ended = drive(
        &mut worker,
        vec![Job::Audit(refused(1)), Job::Audit(refused(2)), Job::Finish],
    );
    drop(worker);
    assert!(!ended.finished, "a poisoned worker never reaches Finish");
    assert_eq!(
        ended.unwritten, 1,
        "the first record failed; the second was never attempted"
    );
    assert!(matches!(
        shutdown.reason(),
        Some(PoisonReason::Interrupted(CrashPoint::BeforeTransaction))
    ));
    assert!(lab.records("transport.peer_refused").is_empty());
    // Nothing was repaired or invented: the next start opens the store as
    // it was, and the chain verifies.
    lab.armed.store(false, Ordering::SeqCst);
    drop(lab.authority());
    verify_audit_against_store(&lab.state()).unwrap();
    assert!(lab.records("transport.peer_refused").is_empty());
    evidence(
        "poison-during-drain-fail-closed",
        "component",
        "poisoned",
        "stopped-at-once",
    );
}

#[test]
fn m6_3_2_an_event_behind_finish_is_never_silently_lost() {
    // Never, while the gate holds; were it to happen, the stop says so.
    let lab = Lab::new("m632-behind");
    let shutdown = Arc::new(Shutdown::default());
    let mut worker = lab.worker(&shutdown);
    shutdown.request_stop();
    let ended = drive(&mut worker, vec![Job::Finish, Job::Audit(refused(1))]);
    drop(worker);
    assert!(ended.finished);
    assert_eq!(ended.unwritten, 1, "{ended:?}");
    evidence(
        "event-after-finish-not-complete",
        "component",
        "incomplete",
        "unwritten-1",
    );
}

/// A worker thread of its own on `lab`'s store, and a signal its `wake`
/// sends once it has ended and dropped its authority.
fn threaded(
    lab: &Lab,
) -> (
    WorkerHandle,
    super::WorkerThread,
    Arc<Shutdown>,
    Receiver<()>,
) {
    let shutdown = Arc::new(Shutdown::default());
    let (gone, ended) = sync_channel(1);
    let (handle, thread) = spawn(lab.authority(), Arc::clone(&shutdown), move || {
        let _ = gone.try_send(());
    })
    .unwrap();
    (handle, thread, shutdown, ended)
}

/// Hold the worker with a job of its own until `release` is sent: the
/// worker is held once this returns.
fn hold(handle: &WorkerHandle) -> std::sync::mpsc::SyncSender<()> {
    let (release, released) = sync_channel::<()>(1);
    let (holding, held) = sync_channel::<()>(1);
    let worker = handle.clone();
    std::thread::spawn(move || {
        let _ = worker.operate(move |_| {
            holding.send(()).unwrap();
            released.recv().unwrap();
        });
    });
    held.recv().unwrap();
    release
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn m6_3_2_an_event_queued_behind_the_job_in_hand_survives_the_stop() {
    // M6.3.1 §23's loss, at the server's own stop: the event is queued
    // while the worker is in a job; the stop is asked for; the worker
    // finishes the job. Before M6.3.2 it returned there, the event unwritten.
    let lab = Lab::new("m632-held");
    let (handle, thread, shutdown, _gone) = threaded(&lab);
    let release = hold(&handle);
    handle.audit(refused(11));
    let stopping = {
        let handle = handle.clone();
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            settle(
                &handle,
                &shutdown,
                &[],
                Vec::new(),
                thread,
                Instant::now() + STOP_DEADLINE,
            )
        })
    };
    until("the stop is asked for", || shutdown.stopping());
    release.send(()).unwrap();
    let report = stopping.join().unwrap();
    assert!(report.complete(), "{report:?}");
    let records = lab.records("transport.peer_refused");
    assert_eq!(records.len(), 1, "the queued event is written");
    assert_eq!(records[0].int("uid"), Some(11));
    verify_audit_against_store(&lab.state()).unwrap();
    evidence(
        "held-worker-queued-event-written",
        "component",
        "complete",
        "1-of-1",
    );
}

#[test]
fn m6_3_2_an_event_after_the_audit_cutoff_is_refused_and_counted_never_written() {
    let lab = Lab::new("m632-late");
    let (handle, thread, shutdown, _gone) = threaded(&lab);
    let release = hold(&handle);
    handle.audit(refused(21));
    let stopping = {
        let handle = handle.clone();
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            settle(
                &handle,
                &shutdown,
                &[],
                Vec::new(),
                thread,
                Instant::now() + STOP_DEADLINE,
            )
        })
    };
    until("the audit gate closes", || {
        handle.gate.closed.load(Ordering::SeqCst)
    });
    handle.audit(refused(22));
    release.send(()).unwrap();
    let report = stopping.join().unwrap();
    assert!(report.complete(), "{report:?}");
    assert_eq!(report.late_events, 1);
    let records = lab.records("transport.peer_refused");
    assert_eq!(
        records.iter().map(|r| r.int("uid")).collect::<Vec<_>>(),
        vec![Some(21)],
        "before the cut-off written; after it, never"
    );
    evidence(
        "event-after-audit-cutoff-refused",
        "component",
        "complete",
        "late-1",
    );
}

#[test]
fn m6_3_2_a_full_queue_and_blocked_producers_do_not_stop_the_stop() {
    let lab = Lab::new("m632-full");
    let (handle, thread, shutdown, _gone) = threaded(&lab);
    let release = hold(&handle);
    // The worker is in a job; the queue fills behind it.
    for n in 0..QUEUE_DEPTH {
        handle.audit(refused(u32::try_from(n).unwrap()));
    }
    // Four more producers, each blocked on the full queue inside the gate.
    let producers: Vec<_> = (0..4)
        .map(|n| {
            let handle = handle.clone();
            std::thread::spawn(move || handle.audit(refused(1000 + n)))
        })
        .collect();
    until("four producers wait inside the gate", || {
        handle.gate.in_flight.load(Ordering::SeqCst) == 4
    });
    let stopping = {
        let handle = handle.clone();
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            settle(
                &handle,
                &shutdown,
                &[],
                Vec::new(),
                thread,
                Instant::now() + STOP_DEADLINE,
            )
        })
    };
    // The gate is closed while they wait; closing it waits for them.
    until("the audit gate closes", || {
        handle.gate.closed.load(Ordering::SeqCst)
    });
    release.send(()).unwrap();
    for producer in producers {
        producer.join().unwrap();
    }
    let report = stopping.join().unwrap();
    assert!(report.complete(), "{report:?}");
    assert_eq!(
        report.late_events, 0,
        "each was admitted before the cut-off"
    );
    let written = lab.count("transport.peer_refused");
    let counts = lab.final_counts();
    assert_eq!(written, u64::from(AUDIT_PER_WINDOW));
    assert_eq!(counts, vec![("peer_refused".to_owned(), 68 - written)]);
    evidence(
        "queue-full-stop-completes",
        "component",
        "complete",
        "68-of-68",
    );
    evidence(
        "blocked-producer-released",
        "component",
        "complete",
        "4-of-4",
    );
}

#[test]
fn m6_3_2_a_stop_past_its_deadline_is_reported_incomplete() {
    let lab = Lab::new("m632-deadline");
    let (handle, thread, shutdown, gone) = threaded(&lab);
    let release = hold(&handle);
    handle.audit(refused(31));
    let started = Instant::now();
    // The worker stays in its job past the deadline -- released only four
    // seconds in, so a stop that waited past its deadline is seen to, and
    // the test never hangs on it.
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(4));
        let _ = release.send(());
    });
    let report = settle(
        &handle,
        &shutdown,
        &[],
        Vec::new(),
        thread,
        started + Duration::from_millis(200),
    );
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(2),
        "the stop returned at its deadline, not when the worker did: {took:?}"
    );
    assert!(!report.complete(), "{report:?}");
    assert!(!report.worker_finished);
    // Released, it finishes on its own; the test waits for that before its
    // store is removed.
    releaser.join().unwrap();
    gone.recv_timeout(Duration::from_secs(20)).unwrap();
    evidence(
        "deadline-expired-reported-incomplete",
        "component",
        "incomplete",
        "worker-unfinished",
    );
}

#[test]
fn m6_3_2_a_stop_is_complete_only_if_every_step_was_done_and_nothing_failed() {
    let done = crate::server::StopReport {
        acceptors_ended: true,
        audit_closed: true,
        worker_finished: true,
        ..crate::server::StopReport::default()
    };
    assert!(done.complete());
    // Whatever else it did, one unwritten record, one loop not ended, the
    // gate not closed in time or the worker not finished: not complete.
    for incomplete in [
        crate::server::StopReport {
            unwritten: 1,
            ..done
        },
        crate::server::StopReport {
            acceptors_ended: false,
            ..done
        },
        crate::server::StopReport {
            audit_closed: false,
            ..done
        },
        crate::server::StopReport {
            worker_finished: false,
            ..done
        },
    ] {
        assert!(!incomplete.complete(), "{incomplete:?}");
    }
    // Late events and parked launches are reported, not failures: a late
    // event was never admitted, a parked launch is UNKNOWN by design.
    assert!(
        crate::server::StopReport {
            late_events: 3,
            abandoned_launches: 2,
            ..done
        }
        .complete()
    );
    evidence(
        "unwritten-record-not-complete",
        "component",
        "incomplete",
        "not-complete",
    );
}

#[test]
fn m6_3_2_the_approver_endpoints_last_refusal_is_written_by_the_stop() {
    // The approver endpoint as the server serves it: the real accept loop,
    // worker and socket, stopped by the server's own stop. The refusal is
    // queued, then the stream dropped: a reader that sees the end of stream
    // knows the event was sent before the stop began.
    let lab = Lab::new("m632-approver");
    let me = std::fs::metadata(lab.scratch.path()).unwrap().uid();
    let other = if me == 4242 { 4243 } else { 4242 };
    let path = lab.scratch.path().join("approver.sock");
    let endpoint = crate::server::testing::approver_endpoint(lab.authority(), &path, &[other]);
    for _ in 0..40 {
        let mut stream = UnixStream::connect(&path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut bytes = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stream, &mut bytes);
        assert!(bytes.is_empty(), "refused before a byte, answered nothing");
    }
    let report = endpoint.stop();
    assert!(report.complete(), "{report:?}");
    assert!(report.acceptors_ended);
    let refused = lab.records("approver.peer_refused");
    assert_eq!(refused.len(), 32);
    assert!(refused.iter().all(|r| r.int("uid") == Some(u64::from(me))));
    assert_eq!(lab.final_counts(), vec![("approver_refused".to_owned(), 8)]);
    // Its accept loop has ended: nothing answers there now.
    assert!(UnixStream::connect(&path).is_err(), "nothing listens");
    verify_audit_against_store(&lab.state()).unwrap();
    evidence(
        "approver-refusals-written-at-stop",
        "in-process",
        "complete",
        "40-of-40",
    );
    evidence(
        "approver-endpoint-quiescent",
        "in-process",
        "complete",
        "not-listening",
    );
}
