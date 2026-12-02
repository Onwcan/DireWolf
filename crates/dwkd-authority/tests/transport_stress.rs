//! Resource pressure on the real authority process: bounded connections,
//! slow and silent peers, a peer that never reads, connection storms and
//! replay storms (M3e).
//!
//! The properties are **boundedness and continued service**, not speed: a
//! well-behaved peer is still answered while the others misbehave, nothing
//! widens, nothing deadlocks, and the audit chain still verifies. Durations
//! are asserted only as generous upper bounds on availability controls; no
//! timing number here is a security property. Where an order shows the
//! property -- another peer served while a flood still holds its connection
//! -- the order is asserted, not a wall-clock proxy for it (M6.3.2).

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
    use std::net::Shutdown;
    use std::time::{Duration, Instant};

    use dwk_proto::dwkp::DwkpBody;
    use dwkd_authority::server::MAX_CONNECTIONS;
    use dwkd_authority::state::verify_audit_against_store;

    use super::state_support::{acquire_msg, admit_simple, heartbeat_msg, session};
    use super::transport_support::{
        Client, Fixture, PROMPT, Received, Server, evidence, handshake,
    };

    fn served(fx: &Fixture, n: u64) -> Duration {
        let started = Instant::now();
        let mut client = Client::connect(&fx.socket());
        client.handshake();
        let DwkpBody::LeaseGrant(_) = client.call(&acquire_msg(&session(900_000 + n))).body else {
            panic!("a well-behaved peer is served")
        };
        started.elapsed()
    }

    /// A well-behaved peer served once the server has a slot for it. A
    /// connection the server has no room for is closed before a byte is read
    /// — the bound working — so a peer that is closed unanswered connects
    /// again, until `PROMPT`. Anything else fails at once. A connection's slot
    /// is released when its thread ends, a moment after the peer sees the
    /// stream end, so no fixed pause can promise one is free.
    fn served_once_a_slot_frees(fx: &Fixture, n: u64) -> Duration {
        let started = Instant::now();
        loop {
            let mut client = Client::connect(&fx.socket());
            let _ = client.raw(&handshake(1, 1, 1).to_frame().unwrap());
            match client.recv(PROMPT) {
                Received::Closed => {
                    assert!(
                        started.elapsed() < PROMPT,
                        "no slot freed within {PROMPT:?}"
                    );
                    std::thread::sleep(Duration::from_millis(20));
                }
                Received::Message(answer) => {
                    let DwkpBody::HandshakeAccepted(_) = &answer.body else {
                        panic!("handshake not accepted: {answer:?}")
                    };
                    let DwkpBody::LeaseGrant(_) =
                        client.call(&acquire_msg(&session(900_000 + n))).body
                    else {
                        panic!("a well-behaved peer is served")
                    };
                    return started.elapsed();
                }
                Received::TimedOut => panic!("neither answered nor closed within {PROMPT:?}"),
            }
        }
    }

    /// End `client`'s stream and wait for the server to end it too: then the
    /// server is done with the connection, served to its clean end or refused
    /// for want of a slot. Either way it is closed unanswered.
    fn ended_by_the_server(mut client: Client) {
        let _ = client.stream().shutdown(Shutdown::Write);
        assert!(
            client.recv(PROMPT).is_closed(),
            "the server ends a connection whose peer ended it"
        );
    }

    #[test]
    fn connections_are_bounded_and_the_one_over_the_limit_gets_nothing() {
        let fx = Fixture::new("s-limit");
        let _server = Server::start(&fx.args(&[]));
        let mut held: Vec<Client> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let mut client = Client::connect(&fx.socket());
                client.handshake();
                client
            })
            .collect();
        // One more: accepted by the kernel, identified, then refused by the
        // server before a byte is read — no holder, no answer.
        let mut extra = Client::connect(&fx.socket());
        let _ = extra.raw(&handshake(1, 1, 1).to_frame().unwrap());
        assert!(extra.recv(PROMPT).is_closed());
        let deadline = Instant::now() + PROMPT;
        while fx.events("transport.connection_refused").is_empty() {
            assert!(Instant::now() < deadline, "the refusal is audited");
            std::thread::sleep(Duration::from_millis(20));
        }
        // A slot frees when a connection ends, and a new peer is served.
        ended_by_the_server(held.pop().unwrap());
        assert!(served_once_a_slot_frees(&fx, 1) < PROMPT);
        drop(held);
        evidence("stress", "connection-limit", "resource-bound", true, true);
    }

    #[test]
    fn a_slow_or_silent_peer_holds_a_slot_for_a_bounded_time() {
        let fx = Fixture::new("s-slow");
        let _server = Server::start(&fx.args(&[]));

        // Silent: no byte at all. Closed at the handshake deadline.
        let mut silent = Client::connect(&fx.socket());
        // One byte of a header, then nothing: closed at the frame deadline.
        let mut partial = Client::connect(&fx.socket());
        partial.raw(&[0]).unwrap();
        // A trickle: a byte a second. The deadline is for the whole frame.
        let trickle_socket = fx.socket();
        let trickle = std::thread::spawn(move || {
            let mut client = Client::connect(&trickle_socket);
            let started = Instant::now();
            for byte in [0u8, 0, 0, 40, 1, b'{', b'"', b'v', b'"', b':'] {
                if client.raw(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(900));
            }
            (client.recv(PROMPT), started.elapsed())
        });

        // Meanwhile a well-behaved peer is answered promptly.
        assert!(served(&fx, 2) < Duration::from_secs(3));

        let started = Instant::now();
        assert!(silent.recv(Duration::from_secs(15)).is_closed());
        assert!(partial.recv(Duration::from_secs(15)).is_closed());
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "bounded, not forever"
        );
        let (received, elapsed) = trickle.join().unwrap();
        assert!(matches!(received, Received::Closed), "{received:?}");
        assert!(elapsed < Duration::from_secs(12), "the trickle was cut off");
        // A timeout is an availability control, not a verdict: not audited,
        // and never an authority refusal.
        assert!(fx.events("lease.refused").is_empty());
        evidence("stress", "slowloris-silent", "resource-bound", true, false);
        evidence(
            "stress",
            "slowloris-partial-frame",
            "resource-bound",
            true,
            false,
        );
    }

    /// The longest the non-reading peer's flood may last before the server
    /// cuts it off (unchanged since M3e): the server answers its pipelined
    /// heartbeats -- each a durable commit -- until the socket's buffer is
    /// full, then its 5-second write deadline ends the connection.
    const FLOOD_BOUND: Duration = Duration::from_secs(60);

    /// How the non-reading peer's flood ended.
    #[derive(Debug, PartialEq, Eq)]
    enum Flood {
        /// The server closed the connection: its write deadline.
        CutOffByTheServer,
        /// Its own write waited [`FLOOD_BOUND`]: the server never cut it off.
        NeverCutOff,
        /// Every request was written: the server read them all.
        AllWritten,
    }

    /// A well-behaved peer's handshake and lease, each answer awaited until
    /// `bound` from its start (not `PROMPT`'s fixed ten seconds): when it was
    /// served.
    fn served_within(fx: &Fixture, n: u64, bound: Duration) -> Instant {
        let deadline = Instant::now() + bound;
        let mut client = Client::connect(&fx.socket());
        client.send(&handshake(1, 1, 1));
        let Received::Message(answer) =
            client.recv(deadline.saturating_duration_since(Instant::now()))
        else {
            panic!("another peer's handshake was not answered within {bound:?}")
        };
        let DwkpBody::HandshakeAccepted(_) = answer.body else {
            panic!("handshake not accepted: {answer:?}")
        };
        client.send(&acquire_msg(&session(900_000 + n)));
        let Received::Message(answer) =
            client.recv(deadline.saturating_duration_since(Instant::now()))
        else {
            panic!("another peer's lease was not answered within {bound:?}")
        };
        let DwkpBody::LeaseGrant(_) = answer.body else {
            panic!("a well-behaved peer is served: {answer:?}")
        };
        Instant::now()
    }

    /// "A peer that stops reading loses its connection and blocks no one
    /// else" (ADR-0041 §9), as two observable facts on the real process:
    /// the server cuts the flood off by its write deadline, and another peer
    /// is served -- handshake and lease -- while the flood still holds its
    /// connection, which a worker serving the flood first could not do.
    ///
    /// M6.3.2 (PR #34's hosted failure, CI #234): the independent peer's
    /// answers were awaited for `PROMPT` (10 s) each, and the exchange held
    /// to 3 s. On that degraded runner the whole binary took 16 s (6 s in
    /// green runs; its storm test 16 s, against 1.9 s), and one answer did
    /// not come within 10 s. The worker is first-in-first-out -- traced, the
    /// independent peer waits for one queued heartbeat per call, and its
    /// exchange costs about four storage syncs whatever their latency -- so
    /// the latency it may take is now a multiple of what an unloaded exchange
    /// costs on the same server just before the flood, never below the old
    /// 3 s, and the order is asserted outright.
    #[test]
    fn a_peer_that_never_reads_loses_its_connection_and_blocks_no_one() {
        let fx = Fixture::new("s-backpressure");
        let _server = Server::start(&fx.args(&[]));
        // What one exchange costs on this runner, now, with no flood.
        let unloaded = served(&fx, 2);
        let bound = unloaded
            .saturating_mul(20)
            .max(Duration::from_secs(3))
            .min(FLOOD_BOUND);
        let mut greedy = Client::connect(&fx.socket());
        greedy.handshake();
        let s = session(3);
        let DwkpBody::LeaseGrant(grant) = greedy.call(&acquire_msg(&s)).body else {
            panic!("leased")
        };
        let request = heartbeat_msg(&s, grant.epoch).to_frame().unwrap();
        let mut stream = greedy.stream().try_clone().unwrap();
        // Its own bound: a server that never cut it off fails the test
        // rather than hanging it.
        stream.set_write_timeout(Some(FLOOD_BOUND)).unwrap();
        let flood_started = Instant::now();
        let writer = std::thread::spawn(move || {
            // Heartbeats, pipelined, never read: the answers fill the socket
            // until the server's write times out and it closes.
            for _ in 0..200_000 {
                if let Err(error) = stream.write_all(&request) {
                    let how = if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) {
                        Flood::NeverCutOff
                    } else {
                        Flood::CutOffByTheServer
                    };
                    return (how, Instant::now());
                }
            }
            (Flood::AllWritten, Instant::now())
        });
        std::thread::sleep(Duration::from_millis(500));
        let independent_served = served_within(&fx, 3, bound);
        let (how, ended) = writer.join().unwrap();
        assert_eq!(
            how,
            Flood::CutOffByTheServer,
            "the non-reading peer was disconnected by the server"
        );
        assert!(ended.duration_since(flood_started) < FLOOD_BOUND);
        assert!(
            independent_served < ended,
            "another peer was served while the non-reading peer still held its connection: \
             it blocked no one (served {:?} into the flood, which was cut off after {:?})",
            independent_served.duration_since(flood_started),
            ended.duration_since(flood_started)
        );
        evidence(
            "stress",
            "response-backpressure",
            "resource-bound",
            true,
            false,
        );
    }

    #[test]
    fn storms_of_connections_and_replays_change_nothing() {
        // Connect and vanish, many times and all at once, on a server of its
        // own. More arrive than there are slots: those without one are
        // refused, the bound working, and the server may still be full when
        // the last client has gone. So the storm is over only when the server
        // has ended every one of its connections, and nothing it leaves behind
        // can decide what the flood and the replays below meet.
        let storm = Fixture::new("s-storm");
        let storm_server = Server::start(&storm.args(&[]));
        let vanished: Vec<Client> = (0..300)
            .map(|_| {
                // Gone at once, as before; only the read side is kept, to see
                // the server end the connection.
                let mut client = Client::connect(&storm.socket());
                let _ = client.stream().shutdown(Shutdown::Write);
                client
            })
            .collect();
        vanished.into_iter().for_each(ended_by_the_server);
        // After it a new peer is served, a clean end of stream was not a
        // violation, and the chain is intact. Serving that peer took the
        // worker past every record the storm's connections had queued.
        served_once_a_slot_frees(&storm, 5);
        assert!(
            storm.events("transport.protocol_violation").is_empty(),
            "a clean end of stream is a disconnect, not a violation"
        );
        drop(storm_server);
        verify_audit_against_store(&storm.state()).expect("the chain is intact after the storm");

        let fx = Fixture::new("s-flood");
        let server = Server::start(&fx.args(&[]));
        // Garbage, many times: each connection closed and audited, and the
        // audit bounded by the rate limit.
        for _ in 0..80 {
            let mut client = Client::connect(&fx.socket());
            client.handshake();
            let _ = client.raw(b"\x00\x00\x00\x02\x01{]");
            let _ = client.recv(PROMPT);
        }
        // A replay storm of one admission: one run, however often it is asked.
        let mut client = Client::connect(&fx.socket());
        client.handshake();
        let s = session(4);
        let DwkpBody::LeaseGrant(grant) = client.call(&acquire_msg(&s)).body else {
            panic!("leased")
        };
        let admit = admit_simple(&s, grant.epoch, "storm-key", &["model.call:*"]);
        let mut runs = std::collections::BTreeSet::new();
        for _ in 0..150 {
            let DwkpBody::RunGrant(run) = client.call(&admit).body else {
                panic!("a grant")
            };
            runs.insert(run.run_id);
        }
        assert_eq!(runs.len(), 1, "one logical admission");
        assert!(served(&fx, 4) < Duration::from_secs(3));

        // Bounded audit: at most the per-window allowance of violation records.
        std::thread::sleep(Duration::from_millis(300));
        let violations = fx.events("transport.protocol_violation").len();
        assert_eq!(
            violations, 32,
            "80 violations inside one window write exactly the per-window allowance"
        );
        assert_eq!(fx.events("run.admitted").len(), 1);
        drop(client);
        drop(server);
        verify_audit_against_store(&fx.state())
            .expect("the chain is intact after the flood and the replays");
        evidence(
            "stress",
            "connect-disconnect-storm",
            "resource-bound",
            true,
            false,
        );
        evidence("stress", "protocol-abuse-flood", "decoder", true, true);
        evidence("stress", "replay-storm", "state-fence", true, true);
    }
}
