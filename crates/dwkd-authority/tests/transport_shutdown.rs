//! The orderly stop (M6.3.2, ADR-0083, Proposed) on real sockets and the
//! released binary.
//!
//! `in-process`: the evidence harness's door (`serve_authority`), whose stop
//! is the one `serve` runs on `SIGTERM` -- many peers breaking the protocol
//! at once, a peer that never reads, a partial frame -- and every transport
//! event a peer provoked accounted for: written, counted, or refused after
//! the audit closed, and never two of those.
//!
//! `real-process`: the released `dwkd-authority serve`, both endpoints, and
//! the operating system's signals. `SIGTERM` and `SIGINT` stop it in order,
//! with exit 0, its sockets removed and every queued record and final count
//! in a chain that verifies; `SIGKILL` drains nothing, as before, and the
//! next start recovers.
//!
//! Each case prints one `SHUTDOWN-EVIDENCE` line after its assertions
//! (`make authority-shutdown-evidence`).

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use dwk_proto as _;
#[cfg(target_os = "linux")]
use nix as _;
use proptest as _;
use rusqlite as _;
#[cfg(target_os = "linux")]
use rustix as _;
use sha2 as _;
use toml as _;
use unicode_normalization as _;
// M4e's secret crates (ADR-0046), reached only through the library.
use age as _;
use getrandom as _;
use hmac as _;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use keyring as _;
#[cfg(target_os = "linux")]
use linux_keyutils as _;
use zeroize as _;

mod state_support;
#[cfg(target_os = "linux")]
mod transport_support;

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use dwk_proto::dwkp::DwkpBody;
    use dwkd_authority::server::{PeerPolicy, STOP_DEADLINE, StopReport, Stopped, serve_authority};
    use dwkd_authority::state::{
        AuditRecord, ManualClock, verify_audit_against_store, verify_audit_log,
    };
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    use super::state_support::{START_MS, acquire_msg, balanced, heartbeat_msg, session, start};
    use super::transport_support::{Client, Fixture, PROMPT, Received, Server, own_uid};

    const SUITE: &str = "authority-shutdown";

    /// One evidence line, printed only after the case's assertions held.
    fn evidence(case: &str, level: &str, stop: &str, outcome: &str) {
        println!(
            "SHUTDOWN-EVIDENCE {{\"suite\":\"{SUITE}\",\"case\":\"{case}\",\"level\":\"{level}\",\
             \"stop\":\"{stop}\",\"outcome\":\"{outcome}\"}}"
        );
    }

    /// The garbage the stress suite sends: a frame whose body is not JSON.
    const GARBAGE: &[u8] = b"\x00\x00\x00\x02\x01{]";

    /// One peer that completes the handshake and then breaks the protocol.
    /// `true` once the server has answered the violation and closed: the
    /// connection recorded its violation -- queued it, or had it refused
    /// at a closed audit gate -- before it closed. `false` if the server
    /// closed it unanswered (it was stopping).
    fn violate(socket: &Path) -> bool {
        let Ok(mut client) = Client::try_connect(socket) else {
            return false;
        };
        let _ = client.raw(
            &super::transport_support::handshake(1, 1, 1)
                .to_frame()
                .unwrap(),
        );
        match client.recv(PROMPT) {
            Received::Message(answer) => assert!(
                matches!(answer.body, DwkpBody::HandshakeAccepted(_)),
                "{answer:?}"
            ),
            Received::Closed => return false,
            Received::TimedOut => panic!("no handshake answer within {PROMPT:?}"),
        }
        if client.raw(GARBAGE).is_err() {
            return false;
        }
        let answered = match client.recv(PROMPT) {
            Received::Message(answer) => {
                assert!(
                    matches!(answer.body, DwkpBody::ProtocolError(_)),
                    "{answer:?}"
                );
                true
            }
            Received::Closed => false,
            Received::TimedOut => panic!("no answer within {PROMPT:?}"),
        };
        assert!(
            client.recv(PROMPT).is_closed(),
            "a violation closes the connection"
        );
        answered
    }

    /// A peer the approver endpoint refuses before a byte is read: its
    /// record is queued before the stream is dropped, so the end of stream
    /// means it was sent.
    fn refused_at(approver: &Path) {
        let mut client = Client::connect(approver);
        assert!(client.recv(PROMPT).is_closed(), "refused, answered nothing");
    }

    fn records(state: &Path, event: &str) -> Vec<AuditRecord> {
        dwkd_authority::state::read_audit_log(&state.join("audit.log"))
            .unwrap()
            .into_iter()
            .filter(|record| record.event() == event)
            .collect()
    }

    fn count(state: &Path, event: &str) -> u64 {
        u64::try_from(records(state, event).len()).unwrap()
    }

    /// The suppression records, as `(class, count, window)`.
    fn counts(state: &Path) -> Vec<(String, u64, Option<String>)> {
        records(state, "transport.audit_suppressed")
            .iter()
            .map(|record| {
                (
                    record.text("class").unwrap().to_owned(),
                    record.int("count").unwrap(),
                    record.text("window").map(str::to_owned),
                )
            })
            .collect()
    }

    fn signal(server: &Server, signal: Signal) {
        kill(Pid::from_raw(i32::try_from(server.pid).unwrap()), signal).unwrap();
    }

    /// The fixture's authority, served in this process through the
    /// evidence harness's door, admitting this process's uid.
    fn served(fx: &Fixture) -> dwkd_authority::server::Served {
        let clock = Arc::new(ManualClock::new(START_MS));
        let (authority, _) = start(&fx.state(), &balanced(), &clock, None).unwrap();
        serve_authority(
            authority,
            &fx.socket(),
            PeerPolicy::new([own_uid()].into_iter().collect(), true),
            60_000,
        )
        .unwrap()
    }

    fn report(stopped: Stopped) -> StopReport {
        match stopped {
            Stopped::Requested(report) => report,
            Stopped::Poisoned(reason) => panic!("poisoned: {reason}"),
        }
    }

    fn text(path: &Path) -> String {
        path.display().to_string()
    }

    fn approver_socket(fx: &Fixture) -> PathBuf {
        fx.dir.path().join("approve").join("approver.sock")
    }

    #[test]
    fn m6_3_2_many_violating_peers_at_once_are_each_accounted_for_by_the_stop() {
        let fx = Fixture::new("sd-account");
        let served = served(&fx);
        let socket = fx.socket();
        // Sixty peers break the protocol at once -- more than the 32 slots, so
        // some are refused for want of one -- and the stop begins once ten of
        // them have been answered for their violation, the rest still under
        // way: some answered before the stop, some refused unanswered.
        let (done, finished) = std::sync::mpsc::channel();
        let peers: Vec<_> = (0..60)
            .map(|_| {
                let socket = socket.clone();
                let done = done.clone();
                std::thread::spawn(move || {
                    let answered = violate(&socket);
                    let _ = done.send(answered);
                    answered
                })
            })
            .collect();
        let mut answered_before = 0;
        let deadline = Instant::now() + PROMPT;
        while answered_before < 10 {
            let left = deadline.saturating_duration_since(Instant::now());
            if finished.recv_timeout(left).unwrap() {
                answered_before += 1;
            }
        }
        let stopped = served.stop_and_report();
        let answered = peers
            .into_iter()
            .map(|peer| peer.join().unwrap())
            .filter(|answered| *answered)
            .count();
        let report = report(stopped);
        assert!(report.complete(), "{report:?}");
        // A connection answers a violation and then records it. Each answered
        // violation is therefore written, counted, or refused at the closed
        // audit gate -- one of the three, never two. A refusal is counted in
        // the report while the stop runs; a connection still ending after
        // the report was made is counted nowhere (ADR-0083 §12). So the
        // three, as the stop saw them, never exceed what peers were answered
        // for, and what was written and counted alone is at least the ten
        // answered before the stop began.
        let written = count(&fx.state(), "transport.protocol_violation");
        let counted: u64 = counts(&fx.state())
            .iter()
            .filter(|(class, _, _)| class == "protocol_violation")
            .map(|(_, count, _)| count)
            .sum();
        let answered = u64::try_from(answered).unwrap();
        assert!(
            written + counted + report.late_events <= answered,
            "written {written}, counted {counted}, late {}, answered {answered}",
            report.late_events
        );
        assert!(written + counted >= 10, "every violation before the stop");
        assert!(written <= 32);
        assert!(!socket.exists(), "the socket is removed");
        verify_audit_against_store(&fx.state()).unwrap();
        evidence(
            "runtime-violations-each-accounted",
            "in-process",
            "complete",
            &format!("{answered}-accounted"),
        );
        evidence(
            "runtime-socket-removed",
            "in-process",
            "complete",
            "removed",
        );
    }

    #[test]
    fn m6_3_2_a_peer_that_never_reads_and_a_partial_frame_cannot_hold_the_stop() {
        let fx = Fixture::new("sd-pressure");
        let served = served(&fx);
        let mut greedy = Client::connect(&fx.socket());
        greedy.handshake();
        let s = session(3);
        let DwkpBody::LeaseGrant(grant) = greedy.call(&acquire_msg(&s)).body else {
            panic!("leased")
        };
        let request = heartbeat_msg(&s, grant.epoch).to_frame().unwrap();
        let mut stream = greedy.stream().try_clone().unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..200_000 {
                if stream.write_all(&request).is_err() {
                    return;
                }
            }
        });
        let mut partial = Client::connect(&fx.socket());
        partial.raw(&[0]).unwrap();
        let _silent = Client::connect(&fx.socket());
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        let report = report(served.stop_and_report());
        let took = started.elapsed();
        assert!(report.complete(), "{report:?}");
        assert!(took < STOP_DEADLINE, "{took:?}");
        // Nothing waits for those peers: they end on their own deadlines,
        // and nothing answers them as the authority now.
        assert!(!fx.socket().exists());
        assert!(UnixStream::connect(fx.socket()).is_err());
        drop(greedy);
        writer.join().unwrap();
        verify_audit_against_store(&fx.state()).unwrap();
        evidence(
            "stop-with-non-reading-peer-bounded",
            "in-process",
            "complete",
            &format!("{}ms", took.as_millis()),
        );
        evidence(
            "stop-with-partial-frame-bounded",
            "in-process",
            "complete",
            &format!("{}ms", took.as_millis()),
        );
    }

    #[test]
    fn m6_3_2_sigterm_stops_serve_in_order_and_writes_every_queued_record() {
        let fx = Fixture::new("sd-sigterm");
        let approver = approver_socket(&fx);
        let me = own_uid();
        let other = if me == 4242 { 4243 } else { 4242 };
        let args = fx.args(&[
            "--approver-socket",
            &text(&approver),
            "--approver-uid",
            &other.to_string(),
        ]);
        let mut server = Server::start(&args);
        // Forty violations at the runtime's door and forty refusals at the
        // approver's: thirty-two of each written in this window, eight of
        // each withheld -- and every one queued before the signal.
        for _ in 0..40 {
            assert!(violate(&fx.socket()));
        }
        for _ in 0..40 {
            refused_at(&approver);
        }
        let started = Instant::now();
        signal(&server, Signal::SIGTERM);
        let status = server
            .wait_exit(STOP_DEADLINE + Duration::from_secs(10))
            .expect("it stops by itself");
        let took = started.elapsed();
        let stderr = server.stderr();
        assert_eq!(status.code(), Some(0), "{stderr}");
        assert!(took < STOP_DEADLINE, "{took:?}");
        assert!(stderr.contains("SIGTERM: stopping in order"), "{stderr}");
        assert!(
            stderr.contains("stopped serving on request: complete"),
            "{stderr}"
        );
        assert!(!fx.socket().exists(), "the DWKP socket is removed");
        assert!(!approver.exists(), "the approver socket is removed");
        assert_eq!(count(&fx.state(), "transport.protocol_violation"), 32);
        assert_eq!(count(&fx.state(), "approver.peer_refused"), 32);
        let finals = counts(&fx.state());
        assert_eq!(
            finals,
            vec![
                ("protocol_violation".to_owned(), 8, Some("final".to_owned())),
                ("approver_refused".to_owned(), 8, Some("final".to_owned())),
            ],
            "one final count per class, nothing written twice"
        );
        verify_audit_log(&fx.state().join("audit.log")).unwrap();
        verify_audit_against_store(&fx.state()).unwrap();
        evidence("sigterm-exit-0", "real-process", "complete", "exit-0");
        evidence(
            "sigterm-queued-records-written",
            "real-process",
            "complete",
            "64-written",
        );
        evidence(
            "sigterm-final-counts-both-endpoints",
            "real-process",
            "complete",
            "2-final",
        );
        evidence(
            "sigterm-sockets-removed",
            "real-process",
            "complete",
            "removed",
        );
        evidence(
            "sigterm-chain-verified",
            "real-process",
            "complete",
            "verified",
        );
        // The state directory reopens: served again, and stopped again.
        let mut again = Server::start(&args);
        let mut client = Client::connect(&fx.socket());
        client.handshake();
        drop(client);
        signal(&again, Signal::SIGTERM);
        let status = again
            .wait_exit(STOP_DEADLINE + Duration::from_secs(10))
            .expect("it stops by itself");
        assert_eq!(status.code(), Some(0), "{}", again.stderr());
        verify_audit_against_store(&fx.state()).unwrap();
        evidence(
            "restart-after-orderly-stop",
            "real-process",
            "complete",
            "served-and-stopped",
        );
    }

    #[test]
    fn m6_3_2_sigint_stops_serve_in_order_too() {
        let fx = Fixture::new("sd-sigint");
        let mut server = Server::start(&fx.args(&[]));
        assert!(violate(&fx.socket()));
        signal(&server, Signal::SIGINT);
        let status = server
            .wait_exit(STOP_DEADLINE + Duration::from_secs(10))
            .expect("it stops by itself");
        assert_eq!(status.code(), Some(0), "{}", server.stderr());
        assert!(server.stderr().contains("SIGINT: stopping in order"));
        assert_eq!(count(&fx.state(), "transport.protocol_violation"), 1);
        assert!(counts(&fx.state()).is_empty(), "nothing withheld");
        assert!(!fx.socket().exists());
        verify_audit_against_store(&fx.state()).unwrap();
        evidence("sigint-exit-0", "real-process", "complete", "exit-0");
    }

    #[test]
    fn m6_3_2_sigterm_under_backpressure_stops_within_its_bound() {
        let fx = Fixture::new("sd-backpressure");
        let mut server = Server::start(&fx.args(&[]));
        let mut greedy = Client::connect(&fx.socket());
        greedy.handshake();
        let s = session(5);
        let DwkpBody::LeaseGrant(grant) = greedy.call(&acquire_msg(&s)).body else {
            panic!("leased")
        };
        let request = heartbeat_msg(&s, grant.epoch).to_frame().unwrap();
        let mut stream = greedy.stream().try_clone().unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..200_000 {
                if stream.write_all(&request).is_err() {
                    return;
                }
            }
        });
        let mut partial = Client::connect(&fx.socket());
        partial.raw(&[0]).unwrap();
        let _silent = Client::connect(&fx.socket());
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        signal(&server, Signal::SIGTERM);
        let status = server
            .wait_exit(STOP_DEADLINE + Duration::from_secs(10))
            .expect("it stops by itself");
        let took = started.elapsed();
        assert_eq!(status.code(), Some(0), "{}", server.stderr());
        assert!(took < STOP_DEADLINE, "{took:?}");
        drop(greedy);
        writer.join().unwrap();
        verify_audit_against_store(&fx.state()).unwrap();
        evidence(
            "sigterm-under-backpressure-bounded",
            "real-process",
            "complete",
            &format!("{}ms", took.as_millis()),
        );
    }

    #[test]
    fn m6_3_2_sigkill_drains_nothing_and_the_next_start_recovers() {
        // Not a stop: the process ends where it stands. Whatever the queue
        // and the rate limit held in memory is gone -- no final count is
        // ever written for it -- and the store recovers as after any crash.
        let fx = Fixture::new("sd-sigkill");
        let mut server = Server::start(&fx.args(&[]));
        for _ in 0..40 {
            assert!(violate(&fx.socket()));
        }
        server.kill();
        assert!(fx.socket().exists(), "a killed server leaves its socket");
        let written = count(&fx.state(), "transport.protocol_violation");
        assert!(written <= 32, "{written}");
        assert!(
            counts(&fx.state()).is_empty(),
            "a killed server writes no final count"
        );
        let restarted = Server::start(&fx.args(&[]));
        drop(restarted);
        verify_audit_log(&fx.state().join("audit.log")).unwrap();
        verify_audit_against_store(&fx.state()).unwrap();
        evidence(
            "sigkill-not-drained",
            "real-process",
            "killed",
            "no-final-count",
        );
    }
}
