//! The approver endpoint as a real process (F-18 Phase 3.4, ADR-0067,
//! accepted; its operations M6.3, ADR-0081, Proposed): `dwkd-authority
//! serve --approver-socket --approver-uid`, a second socket, peers the kernel
//! identifies.
//!
//! A peer that is not an approver is refused and recorded with nothing it
//! sent read or answered -- whatever it sends, an approver-protocol request
//! included. Since M6.3 an approver the endpoint authenticates is admitted to
//! one approver-protocol request (list, show, decide) and answered; before,
//! it was recorded and closed.
//!
//! **Two halves.** The same-uid tests run everywhere `cargo test` runs on
//! Linux: this process is the runtime the operator lets speak DWKP, and the
//! approver endpoint refuses it by the uid the kernel reports; a start that
//! would make a runtime, the broker or the authority an approver, or put the
//! endpoint on the DWKP socket, starts nothing. The three-identity tests are
//! `#[ignore]`d and run by name -- the identity boundary by `make
//! authority-transport-evidence`, M6.3's operations by `make
//! approver-operations-evidence` -- with `DW_PEER_AS` (the runtime),
//! `DW_APPROVER_AS` (the approver) and, for the operations, `DW_OTHER_AS` (an
//! unrelated uid), each proven a distinct, non-root uid by number: the
//! harness switches users through `sudo -n -u`, never the authority. Without
//! them a case is NOT EXERCISED, and the task fails rather than passing.
//!
//! The eval `peer-credential-check` runs every ignored test in
//! `transport_foreign.rs` with one second identity; this file is apart from
//! it so that a test needing a third identity never runs there.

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
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    use dwk_proto::approverp;
    use dwk_proto::dwkp::DwkpBody;
    use dwk_proto::json::{self, ParseOptions, Value};
    use dwkd_authority::state::AuditRecord;

    use super::state_support::{TempDir, acquire_msg, session};
    use super::transport_support::{
        BIN, Client, Fixture, PROMPT, Server, evidence, handshake, own_uid,
    };

    /// The approver socket: a directory of its own beside the DWKP one.
    fn approver_socket(fx: &Fixture) -> PathBuf {
        fx.dir.path().join("approve").join("approver.sock")
    }

    fn text(path: &Path) -> String {
        path.display().to_string()
    }

    /// Poll the audit log until `count` records of `event` exist: the worker
    /// writes a transport record after the connection is closed.
    fn await_events(fx: &Fixture, event: &str, count: usize) -> Vec<AuditRecord> {
        let deadline = Instant::now() + PROMPT;
        loop {
            let records = fx.events(event);
            if records.len() >= count || Instant::now() > deadline {
                assert!(
                    records.len() >= count,
                    "{count} {event} records, found {}",
                    records.len()
                );
                return records;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The server's stderr once it holds `needle`.
    fn stderr_with(server: &Server, needle: &str) -> String {
        let deadline = Instant::now() + PROMPT;
        loop {
            let text = server.stderr();
            if text.contains(needle) || Instant::now() > deadline {
                return text;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// `serve` with `args`, which must be refused as a usage error: exit 2,
    /// and its stderr.
    fn usage_error(args: &[String]) -> String {
        let output =
            super::state_support::output(Command::new(BIN).args(args).env_clear()).unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    #[test]
    fn the_runtime_uid_is_refused_at_the_approver_endpoint_and_keeps_its_own_door() {
        let fx = Fixture::new("a-runtime");
        let me = own_uid();
        let approver = approver_socket(&fx);
        let someone_else = me.wrapping_add(1).to_string();
        // This process is the runtime: the operator lets it speak DWKP, and
        // names another uid as the approver.
        let server = Server::start(&fx.args(&[
            "--approver-socket",
            &text(&approver),
            "--approver-uid",
            &someone_else,
        ]));
        let stderr = stderr_with(&server, "approver endpoint at");
        assert!(
            stderr.contains("before reading a byte") && stderr.contains("not a proven person"),
            "{stderr}"
        );
        let place = std::fs::metadata(approver.parent().unwrap()).unwrap();
        assert_eq!(place.uid(), me, "the authority's own directory");
        assert_eq!(
            place.permissions().mode() & 0o022,
            0,
            "no one else writes it"
        );

        // A valid DWKP handshake, then garbage: refused unread, unanswered.
        // The server may close before the write lands -- it reads nothing --
        // so a broken pipe is the same refusal.
        let mut client = Client::connect(&approver);
        let _ = client.raw(&handshake(1, 1, 1).to_frame().unwrap());
        assert!(client.recv(PROMPT).is_closed(), "nothing is sent back");
        let mut client = Client::connect(&approver);
        let _ = client.raw(b"\x00\x00\x00\x05\x01{bad}");
        assert!(client.recv(PROMPT).is_closed(), "nothing is sent back");
        // M6.3 (ADR-0081): each approver-protocol request, well formed --
        // list, show, decide -- refused the same way, by the kernel's uid.
        let id = "0".repeat(64);
        for request in [
            approverp::Request::List,
            approverp::Request::Show(approverp::RequestId::new(&id).unwrap()),
            approverp::Request::Decide {
                request_id: approverp::RequestId::new(&id).unwrap(),
                binding_sha256: approverp::Digest::new(&id).unwrap(),
                decision: approverp::Verdict::Approve,
            },
        ] {
            let mut client = Client::connect(&approver);
            let _ = client.raw(&request.encode_frame().unwrap());
            assert!(client.recv(PROMPT).is_closed(), "{request:?} answered");
        }

        let refused = await_events(&fx, "approver.peer_refused", 5);
        for record in &refused {
            assert_eq!(record.int("uid"), Some(u64::from(me)), "the kernel's uid");
            assert_eq!(
                record.int("pid"),
                Some(u64::from(std::process::id())),
                "the kernel's pid for this very process, which it never sent"
            );
            assert_eq!(record.text("reason"), Some("uid_not_an_approver"));
        }
        assert!(
            fx.events("approver.peer_authenticated").is_empty(),
            "a runtime is never an approver"
        );
        assert!(
            fx.events("transport.protocol_violation").is_empty(),
            "nothing it sent was parsed"
        );
        assert!(
            fx.events("approver.request_refused").is_empty(),
            "no request of its was read"
        );
        evidence(
            "approver",
            "runtime-uid-refused",
            "approver-gate",
            true,
            true,
        );

        // Its own door is unchanged: it is served there as before.
        let mut runtime = Client::connect(&fx.socket());
        runtime.handshake();
        let s = session(1);
        assert!(
            matches!(runtime.call(&acquire_msg(&s)).body, DwkpBody::LeaseGrant(_)),
            "the runtime's endpoint serves the runtime"
        );
        assert_eq!(
            fx.events("approver.peer_refused").len(),
            5,
            "the DWKP endpoint records nothing as the approver's"
        );
        evidence(
            "approver",
            "runtime-door-unchanged",
            "approver-gate",
            true,
            true,
        );
        drop(server);
    }

    #[test]
    fn the_authority_is_never_an_approver_and_naming_it_starts_nothing() {
        let fx = Fixture::new("a-self");
        let me = own_uid();
        let approver = approver_socket(&fx);
        let opened = fx.events("store.opened").len();
        // The runtime is another uid; the approver named is the authority's
        // own. The parser cannot know that uid; the start does, and refuses
        // before an incarnation begins or anything is bound.
        let refused = Server::try_start(&fx.args_for(
            &[me.wrapping_add(1)],
            &[
                "--approver-socket",
                &text(&approver),
                "--approver-uid",
                &me.to_string(),
            ],
        ));
        let Err((status, stderr)) = refused else {
            panic!("the authority's own uid was made an approver")
        };
        assert_eq!(status.and_then(|s| s.code()), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("--approver-uid {me} is the authority's own uid")),
            "{stderr}"
        );
        assert!(stderr.contains("no override"), "{stderr}");
        assert_eq!(
            fx.events("store.opened").len(),
            opened,
            "no incarnation began"
        );
        assert!(!approver.exists(), "no approver socket was bound");
        evidence(
            "approver",
            "authority-uid-never-an-approver",
            "configuration",
            true,
            false,
        );
    }

    #[test]
    fn no_runtime_broker_or_dwkp_socket_is_ever_an_approver() {
        let fx = Fixture::new("a-overlap");
        let me = own_uid().to_string();
        let other = own_uid().wrapping_add(1).to_string();
        let approver = text(&approver_socket(&fx));
        let dwkp = text(&fx.socket());

        // The runtime's uid -- even with the authority's own-uid
        // acknowledgement on the line.
        let stderr =
            usage_error(&fx.args(&["--approver-socket", &approver, "--approver-uid", &me]));
        assert!(
            stderr.contains(&format!("--approver-uid {me} is also an --allow-uid")),
            "{stderr}"
        );
        // The broker's uid, with or without the shared-broker
        // acknowledgement.
        for extra in [&[][..], &["--allow-shared-broker-uid"][..]] {
            let mut args: Vec<&str> = vec![
                "--broker-socket",
                "/run/dw-none/broker.sock",
                "--broker-uid",
                &other,
                "--approver-socket",
                &approver,
                "--approver-uid",
                &other,
            ];
            args.extend_from_slice(extra);
            let stderr = usage_error(&fx.args(&args));
            assert!(
                stderr.contains(&format!("--approver-uid {other} is the --broker-uid")),
                "{stderr}"
            );
        }
        // The DWKP socket itself, as written.
        let stderr = usage_error(&fx.args(&["--approver-socket", &dwkp, "--approver-uid", &other]));
        assert!(stderr.contains("must not be the DWKP socket"), "{stderr}");
        // Half a configuration.
        let stderr = usage_error(&fx.args(&["--approver-uid", &other]));
        assert!(stderr.contains("needs --approver-socket"), "{stderr}");
        assert!(
            !fx.socket().parent().unwrap().exists(),
            "a usage error binds nothing"
        );

        // The DWKP socket by another spelling: the start resolves it and
        // refuses before an incarnation begins.
        let opened = fx.events("store.opened").len();
        let alias = fx
            .dir
            .path()
            .join("ipc")
            .join("..")
            .join("ipc")
            .join("kernel.sock");
        let refused = Server::try_start(&fx.args(&[
            "--approver-socket",
            &text(&alias),
            "--approver-uid",
            &other,
        ]));
        let Err((status, stderr)) = refused else {
            panic!("the approver endpoint was put on the DWKP socket")
        };
        assert_eq!(status.and_then(|s| s.code()), Some(1), "{stderr}");
        assert!(stderr.contains("names the DWKP socket"), "{stderr}");
        assert_eq!(fx.events("store.opened").len(), opened);
        evidence(
            "approver",
            "runtime-broker-or-dwkp-socket-never-an-approver",
            "configuration",
            true,
            false,
        );
    }

    #[test]
    fn the_approver_socket_is_protected_as_the_dwkp_socket_is() {
        let fx = Fixture::new("a-socket");
        let other = own_uid().wrapping_add(1).to_string();
        let approver = approver_socket(&fx);
        let dir = approver.parent().unwrap().to_path_buf();
        let args = fx.args(&[
            "--approver-socket",
            &text(&approver),
            "--approver-uid",
            &other,
        ]);

        // A symlink at the approver socket's name is never followed, and
        // never removed.
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();
        let target = fx.dir.path().join("elsewhere.sock");
        std::os::unix::fs::symlink(&target, &approver).unwrap();
        let Err((_, stderr)) = Server::try_start(&args) else {
            panic!("a symlink at the approver socket's name was served")
        };
        assert!(stderr.contains("a symlink"), "{stderr}");
        assert!(std::fs::symlink_metadata(&approver).unwrap().is_symlink());
        std::fs::remove_file(&approver).unwrap();

        // A directory others can write is refused.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o733)).unwrap();
        let Err((_, stderr)) = Server::try_start(&args) else {
            panic!("a writable approver directory was served")
        };
        assert!(stderr.contains("write bit"), "{stderr}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();

        // A killed authority leaves its approver socket behind; the next
        // start recognises its own dead socket, replaces it and refuses the
        // same runtime again.
        let mut server = Server::start(&args);
        server.kill();
        assert!(approver.exists(), "SIGKILL leaves the socket file");
        let server = Server::start(&args);
        let stderr = stderr_with(&server, "dead approver socket");
        assert!(
            stderr.contains("removed this authority's own dead approver socket"),
            "{stderr}"
        );
        let mut client = Client::connect(&approver);
        assert!(client.recv(PROMPT).is_closed());
        await_events(&fx, "approver.peer_refused", 1);

        // A second server cannot take the name while this one holds it.
        let second = Fixture::new("a-socket-2");
        let taken = Server::try_start(&second.args(&[
            "--approver-socket",
            &text(&approver),
            "--approver-uid",
            &other,
        ]));
        let Err((_, stderr)) = taken else {
            panic!("two servers held one approver socket")
        };
        assert!(stderr.contains("another authority"), "{stderr}");
        drop(server);
        evidence(
            "approver",
            "approver-socket-name-protected",
            "filesystem",
            true,
            false,
        );
    }

    /// An `AdmitRun` with `envelope_extra` in its envelope and
    /// `payload_extra` in its payload.
    fn admit_json(
        s: &dwk_proto::wire::id::SessionId,
        epoch: u64,
        envelope_extra: &str,
        payload_extra: &str,
    ) -> String {
        format!(
            r#"{{"v":1,"id":"{id}","type":"request","schema":"direwolf.run.admit","schema_version":1,"ts":"2026-09-22T10:00:00.000Z","session_id":"{session}","epoch":{epoch},"idempotency_key":"claim-key"{envelope_extra},"payload":{{"agent_profile":"researcher","skills":[],"requested_capabilities":["model.call:*"]{payload_extra}}}}}"#,
            id = super::state_support::id("msg", 80_001),
            session = s.as_str(),
        )
    }

    #[test]
    fn a_runtime_cannot_claim_an_approval_an_approver_or_a_human_on_the_wire() {
        // ADR-0067 §5: nothing a runtime sends establishes human
        // authorization. Each claim -- an attended origin, an approval, an
        // approver's identity, a remembered or external agent's approval, a
        // terminal -- is a field no DWKP message has, so the production
        // decoder refuses the message before it reaches the authority; and
        // the approver endpoint's existence changes nothing on this wire.
        let fx = Fixture::new("a-claims");
        let other = own_uid().wrapping_add(1).to_string();
        let approver = approver_socket(&fx);
        let _server = Server::start(&fx.args(&[
            "--approver-socket",
            &text(&approver),
            "--approver-uid",
            &other,
        ]));
        let s = session(2);
        let mut owner = Client::connect(&fx.socket());
        owner.handshake();
        let DwkpBody::LeaseGrant(grant) = owner.call(&acquire_msg(&s)).body else {
            panic!("a lease")
        };
        let e = grant.epoch.get();
        let claims = [
            ("origin", "\"interactive\""),
            ("attended", "true"),
            ("approved", "true"),
            ("approval", "{\"granted\":true}"),
            ("approval_id", "\"apr_0\""),
            ("approval_token", "\"t\""),
            ("approver", "\"uid:0\""),
            ("approver_uid", "0"),
            ("granted_by", "\"uid:0\""),
            ("request_nonce", "\"n\""),
            ("binding_hash", "\"00\""),
            ("remembered_approval", "\"always\""),
            ("auto_approve", "true"),
            ("yolo", "true"),
            ("dangerously_skip_permissions", "true"),
            ("tty", "\"/dev/pts/0\""),
        ];
        for (field, value) in claims {
            for placement in ["envelope", "payload"] {
                let member = format!(r#","{field}":{value}"#);
                let body = if placement == "envelope" {
                    admit_json(&s, e, &member, "")
                } else {
                    admit_json(&s, e, "", &member)
                };
                let mut client = Client::connect(&fx.socket());
                client.handshake();
                client.body(body.as_bytes()).unwrap();
                let message = client.recv(PROMPT).message();
                let DwkpBody::ProtocolError(error) = message.body else {
                    panic!(
                        "{field} in the {placement} was not refused: {:?}",
                        message.body
                    )
                };
                assert_eq!(
                    error.code,
                    dwk_proto::error::ErrorCode::SchemaViolation,
                    "{field} in the {placement}"
                );
                assert_eq!(
                    error.violation,
                    Some(dwk_proto::error::Violation::UnknownField),
                    "{field} in the {placement}"
                );
                assert!(client.recv(PROMPT).is_closed(), "and the connection closed");
            }
        }
        assert!(
            fx.events("run.admitted").is_empty(),
            "no claim reached the authority"
        );
        evidence(
            "approver",
            "approval-claims-undecodable",
            "decoder",
            true,
            true,
        );

        // The honest request admits -- unattended, as every runtime
        // admission is (TX062) -- and no approver record exists.
        let admitted = owner.call(&super::state_support::admit_simple(
            &s,
            grant.epoch,
            "claim-key",
            &["model.call:*"],
        ));
        assert!(
            matches!(admitted.body, DwkpBody::RunGrant(_)),
            "{admitted:?}"
        );
        let runs = fx.events("run.admitted");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].text("origin"), Some("api"), "never attended");
        assert!(fx.events("approver.peer_authenticated").is_empty());
        evidence(
            "approver",
            "runtime-admission-stays-unattended",
            "state",
            true,
            true,
        );
    }

    #[test]
    fn help_names_the_approver_endpoint_and_what_it_does_not_do() {
        let output =
            super::state_support::output(std::process::Command::new(BIN).arg("--help")).unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success());
        assert!(text.contains("--approver-socket"), "{text}");
        assert!(text.contains("--approver-uid"), "{text}");
        assert!(
            text.contains("lists, shows and decides approval requests there, at A1"),
            "{text}"
        );
        assert!(
            text.contains("never a DWKP peer's, the broker's or the authority's"),
            "{text}"
        );
    }

    // ---------------------------------------------------------------------
    // Three operating-system identities (hosted).
    // ---------------------------------------------------------------------

    /// A user named by `variable`, proven by numbers: the uid a process
    /// started as that user reports must be neither this process's, nor
    /// root's, nor any of `others`. A name is not evidence; distinct uids are.
    fn identity(variable: &str, others: &[u32]) -> (String, u32) {
        let user = std::env::var(variable).unwrap_or_default();
        assert!(
            !user.is_empty(),
            "NOT EXERCISED: set {variable} to a user that `sudo -n -u` can switch to; a \
             cross-uid property is never passed without one"
        );
        let probe = super::state_support::output(
            Command::new("sudo").args(["-n", "-u", &user, "id", "-u"]),
        )
        .expect("sudo runs");
        assert!(
            probe.status.success(),
            "NOT EXERCISED: `sudo -n -u {user}` cannot start a process here: {}",
            String::from_utf8_lossy(&probe.stderr)
        );
        let reported = String::from_utf8_lossy(&probe.stdout).trim().to_owned();
        let uid: u32 = reported
            .parse()
            .unwrap_or_else(|_| panic!("`id -u` as {user} printed {reported:?}"));
        eprintln!(
            "identity: the authority and this harness run as uid {}; {variable}={user} runs as \
             uid {uid}",
            own_uid()
        );
        assert_ne!(
            uid,
            own_uid(),
            "{variable}={user} is this process's own uid"
        );
        assert_ne!(
            uid, 0,
            "{variable}={user} is root, outside the threat model"
        );
        assert!(
            !others.contains(&uid),
            "{variable}={user} is uid {uid}, an identity already in use here: three \
             identities are needed, not two"
        );
        (user, uid)
    }

    /// Open `dir` for traversal only (`0711`), every ancestor traversable.
    fn traversable_only(dir: &Path) {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711)).unwrap();
        for ancestor in dir.ancestors().skip(1) {
            let mode = std::fs::metadata(ancestor).unwrap().permissions().mode();
            assert!(
                mode & 0o001 != 0,
                "{} is not traversable by other users (mode {mode:o})",
                ancestor.display()
            );
        }
    }

    fn python() -> &'static str {
        if Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        }
    }

    /// The foreign client script, copied where the other users can read it.
    fn staged_client(dir: &TempDir) -> PathBuf {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/authority/foreign_peer_client.py");
        let staged = dir.path().join("foreign_peer_client.py");
        std::fs::copy(&source, &staged).expect("the client script");
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o644)).unwrap();
        staged
    }

    /// Run the client as `user`; its one JSON line.
    fn run_as(user: &str, script: &Path, args: &[&str]) -> json::Object {
        let output = super::state_support::output(
            Command::new("sudo")
                .args(["-n", "-u", user, python()])
                .arg(script)
                .args(args)
                .current_dir(script.parent().unwrap()),
        )
        .expect("sudo runs the client");
        assert!(
            output.status.success(),
            "the foreign client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let line = String::from_utf8(output.stdout).unwrap();
        match json::parse(line.trim().as_bytes(), ParseOptions::dwkp()) {
            Ok(Value::Object(object)) => object,
            other => panic!("not a report: {other:?}\n{line}"),
        }
    }

    fn int(object: &json::Object, key: &str) -> u64 {
        match object.get(key) {
            Some(Value::Number(json::Number::Int(n))) => u64::try_from(*n).unwrap(),
            other => panic!("{key}: {other:?}"),
        }
    }

    fn flag(object: &json::Object, key: &str) -> bool {
        matches!(object.get(key), Some(Value::Bool(true)))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// One answer frame the client read, decoded by the real decoder.
    fn reply(report: &json::Object, index: usize) -> DwkpBody {
        let Some(Value::Array(replies)) = report.get("replies") else {
            panic!("replies: {report:?}")
        };
        let Some(Value::String(hex)) = replies.get(index) else {
            panic!("reply {index}: {report:?}")
        };
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        dwk_proto::dwkp::decode_body(&bytes[5..]).unwrap().body
    }

    /// One answer frame the client read on the approver socket, decoded by
    /// the approver protocol's own decoder (M6.3).
    fn approver_reply(report: &json::Object, index: usize) -> approverp::Response {
        let Some(Value::Array(replies)) = report.get("replies") else {
            panic!("replies: {report:?}")
        };
        let Some(Value::String(hex)) = replies.get(index) else {
            panic!("reply {index}: {report:?}")
        };
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        approverp::Response::decode_frame_body(&bytes[5..]).unwrap()
    }

    /// The client was refused at `report`'s socket: it connected, read
    /// nothing, and saw the server close.
    fn closed_unanswered(report: &json::Object, euid: u32) {
        assert_eq!(
            u32::try_from(int(report, "euid")).unwrap(),
            euid,
            "the client runs as the identity it was meant to: {report:?}"
        );
        assert!(
            flag(report, "connected"),
            "the socket was reachable: {report:?}"
        );
        assert_eq!(int(report, "received"), 0, "not one byte came back");
        assert!(flag(report, "eof"), "the server closed it");
    }

    /// The approver socket cannot be removed, replaced or shadowed by `user`.
    fn cannot_impersonate(user: &str, uid: u32, script: &Path, socket: &Path) {
        let report = run_as(user, script, &["impersonate", &text(socket)]);
        assert_eq!(u32::try_from(int(&report, "euid")).unwrap(), uid);
        let Some(Value::Array(attempts)) = report.get("attempts") else {
            panic!("attempts: {report:?}")
        };
        assert_eq!(attempts.len(), 7);
        for attempt in attempts {
            let Value::Object(attempt) = attempt else {
                panic!("an attempt")
            };
            let name = match attempt.get("attempt") {
                Some(Value::String(name)) => name.clone(),
                other => panic!("an attempt's name: {other:?}"),
            };
            assert!(flag(attempt, "refused"), "{name} SUCCEEDED as uid {uid}");
            let errno = match attempt.get("errno") {
                Some(Value::String(errno)) => errno.clone(),
                other => panic!("{name}: errno {other:?}"),
            };
            let permission = matches!(errno.as_str(), "EACCES" | "EPERM");
            let occupied = name == "bind a socket at its name" && errno == "EADDRINUSE";
            assert!(
                permission || occupied,
                "{name} was refused with {errno}, not by a permission check"
            );
        }
    }

    #[test]
    #[ignore = "needs three OS identities (DW_PEER_AS, DW_APPROVER_AS); run by `make authority-transport-evidence`"]
    fn an_approver_is_its_own_identity_and_a_runtime_is_never_one() {
        let (runtime, runtime_uid) = identity("DW_PEER_AS", &[]);
        let (approver, approver_uid) = identity("DW_APPROVER_AS", &[runtime_uid]);
        let fx = Fixture::new("a-three");
        traversable_only(fx.dir.path());
        let staging = TempDir::new("a-client");
        traversable_only(staging.path());
        let script = staged_client(&staging);
        let approver_path = approver_socket(&fx);
        // Production's shape: three uids. The runtime may speak DWKP and is
        // not an approver; the approver may reach the approver endpoint and
        // is not a runtime; the authority is neither.
        let mut server = Server::start(&fx.args_for(
            &[runtime_uid],
            &[
                "--approver-socket",
                &text(&approver_path),
                "--approver-uid",
                &approver_uid.to_string(),
            ],
        ));
        let dwkp = text(&fx.socket());
        let approve = text(&approver_path);
        let frame = hex(&handshake(1, 1, 1).to_frame().unwrap());

        // 1. The runtime at the approver endpoint: refused by the uid the
        //    kernel reported, before a byte is read.
        let hello = run_as(&runtime, &script, &["hello", &approve, &frame]);
        closed_unanswered(&hello, runtime_uid);
        let refused = await_events(&fx, "approver.peer_refused", 1);
        assert_eq!(refused[0].int("uid"), Some(u64::from(runtime_uid)));
        assert_eq!(refused[0].int("pid"), Some(int(&hello, "pid")));
        assert_eq!(refused[0].text("reason"), Some("uid_not_an_approver"));
        evidence(
            "approver",
            "cross-uid-runtime-refused",
            "approver-gate",
            true,
            true,
        );

        // 2. The approver at the approver endpoint: authenticated by the
        //    kernel's report and admitted to one request (M6.3, ADR-0081). A
        //    DWKP handshake is not the approver protocol: it is read, refused
        //    MALFORMED_REQUEST, and reaches nothing. (Before M6.3 it was
        //    closed unread: there was no operation to admit it to.)
        let talk = run_as(&approver, &script, &["converse", &approve, &frame]);
        assert_eq!(u32::try_from(int(&talk, "euid")).unwrap(), approver_uid);
        assert_eq!(
            approver_reply(&talk, 0),
            approverp::Response::Refused(approverp::RefusalCode::MalformedRequest)
        );
        let authenticated = await_events(&fx, "approver.peer_authenticated", 1);
        assert_eq!(authenticated.len(), 1);
        assert_eq!(authenticated[0].int("uid"), Some(u64::from(approver_uid)));
        assert_eq!(authenticated[0].int("pid"), Some(int(&talk, "pid")));
        assert_eq!(authenticated[0].text("outcome"), Some("admitted"));
        assert!(fx.events("approval.granted").is_empty());
        evidence(
            "approver",
            "cross-uid-approver-authenticated-and-admitted",
            "approver-gate",
            true,
            true,
        );

        // 3. The approver at the runtime's door: not a runtime.
        let hello = run_as(&approver, &script, &["hello", &dwkp, &frame]);
        closed_unanswered(&hello, approver_uid);
        let refused = await_events(&fx, "transport.peer_refused", 1);
        assert_eq!(refused[0].int("uid"), Some(u64::from(approver_uid)));
        evidence(
            "approver",
            "cross-uid-approver-not-a-runtime",
            "peer-gate",
            true,
            true,
        );

        // 4. The runtime at its own door: answered, as before.
        let talk = run_as(&runtime, &script, &["converse", &dwkp, &frame]);
        assert!(
            matches!(reply(&talk, 0), DwkpBody::HandshakeAccepted(_)),
            "{talk:?}"
        );
        evidence(
            "approver",
            "cross-uid-runtime-served-at-its-own-door",
            "peer-gate",
            true,
            false,
        );

        // 5. The authority's own uid at the approver endpoint: refused.
        let mut client = Client::connect(&approver_path);
        let _ = client.raw(&handshake(1, 1, 1).to_frame().unwrap());
        assert!(client.recv(PROMPT).is_closed());
        let refused = await_events(&fx, "approver.peer_refused", 2);
        assert_eq!(refused[1].int("uid"), Some(u64::from(own_uid())));
        evidence(
            "approver",
            "cross-uid-authority-refused",
            "approver-gate",
            true,
            true,
        );

        // 6. Neither the runtime nor the approver can remove, replace or
        //    shadow the approver socket.
        let before = std::fs::symlink_metadata(&approver_path).unwrap();
        cannot_impersonate(&runtime, runtime_uid, &script, &approver_path);
        cannot_impersonate(&approver, approver_uid, &script, &approver_path);
        let after = std::fs::symlink_metadata(&approver_path).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        evidence(
            "approver",
            "cross-uid-approver-socket-not-replaceable",
            "filesystem",
            true,
            false,
        );

        // Nothing anywhere was granted, admitted or approved, and exactly one
        // approver was ever authenticated.
        assert!(fx.events("lease.acquired").is_empty());
        assert!(fx.events("run.admitted").is_empty());
        assert!(fx.events("transport.protocol_violation").is_empty());
        assert_eq!(fx.events("approver.peer_authenticated").len(), 1);
        server.kill();
        let verified =
            super::state_support::output(Command::new(BIN).arg("verify-audit").arg(fx.state()))
                .expect("verify-audit runs");
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        assert!(String::from_utf8_lossy(&verified.stdout).contains("chain intact"));
    }

    // ---------------------------------------------------------------------
    // M6.3 (ADR-0081): the approver protocol across real identities.
    // ---------------------------------------------------------------------

    /// The released trusted client, copied where the other users can run it.
    fn staged_direwolf(dir: &TempDir) -> PathBuf {
        let built = std::env::current_exe()
            .unwrap()
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .join("direwolf");
        assert!(
            built.exists(),
            "NOT EXERCISED: build the trusted client first (cargo build -p direwolf-cli): {}",
            built.display()
        );
        let staged = dir.path().join("direwolf");
        std::fs::copy(&built, &staged).unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        staged
    }

    /// `program args` run as `user`: its exit code and what it printed.
    fn run_program_as(user: &str, program: &Path, args: &[&str]) -> (Option<i32>, String) {
        let output = super::state_support::output(
            Command::new("sudo")
                .args(["-n", "-u", user])
                .arg(program)
                .args(args)
                .current_dir(program.parent().unwrap()),
        )
        .expect("sudo runs the client");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    fn operations_evidence(case: &str) {
        evidence("approver-operations", case, "approver-gate", true, true);
    }

    #[test]
    #[ignore = "needs four OS identities (DW_PEER_AS, DW_APPROVER_AS, DW_OTHER_AS); run by `make approver-operations-evidence`"]
    fn the_approver_protocol_answers_the_approver_alone_across_identities() {
        let (runtime, runtime_uid) = identity("DW_PEER_AS", &[]);
        let (approver, approver_uid) = identity("DW_APPROVER_AS", &[runtime_uid]);
        let (other, other_uid) = identity("DW_OTHER_AS", &[runtime_uid, approver_uid]);
        let fx = Fixture::new("a-ops");
        traversable_only(fx.dir.path());
        let staging = TempDir::new("a-ops-client");
        traversable_only(staging.path());
        let script = staged_client(&staging);
        let direwolf = staged_direwolf(&staging);
        let approver_path = approver_socket(&fx);
        let mut server = Server::start(&fx.args_for(
            &[runtime_uid],
            &[
                "--approver-socket",
                &text(&approver_path),
                "--approver-uid",
                &approver_uid.to_string(),
            ],
        ));
        let approve = text(&approver_path);
        let dwkp = text(&fx.socket());
        let id = "0".repeat(64);
        let requests = [
            ("list", approverp::Request::List),
            (
                "show",
                approverp::Request::Show(approverp::RequestId::new(&id).unwrap()),
            ),
            (
                "decide",
                approverp::Request::Decide {
                    request_id: approverp::RequestId::new(&id).unwrap(),
                    binding_sha256: approverp::Digest::new(&id).unwrap(),
                    decision: approverp::Verdict::Approve,
                },
            ),
        ];
        let frames: Vec<(&str, String)> = requests
            .iter()
            .map(|(name, request)| (*name, hex(&request.encode_frame().unwrap())))
            .collect();

        // 1-2. The runtime and an unrelated uid: every operation refused by
        //      the uid the kernel reported, none of it read or answered.
        for (who, user, uid) in [
            ("runtime", &runtime, runtime_uid),
            ("other", &other, other_uid),
        ] {
            for (name, frame) in &frames {
                let hello = run_as(user, &script, &["hello", &approve, frame]);
                closed_unanswered(&hello, uid);
                operations_evidence(&format!("cross-uid-{who}-cannot-{name}"));
            }
        }
        let refused = await_events(&fx, "approver.peer_refused", 6);
        let uids: Vec<u64> = refused.iter().filter_map(|r| r.int("uid")).collect();
        assert_eq!(
            uids.iter()
                .filter(|u| **u == u64::from(runtime_uid))
                .count(),
            3
        );
        assert_eq!(
            uids.iter().filter(|u| **u == u64::from(other_uid)).count(),
            3
        );
        assert!(
            fx.events("approver.request_refused").is_empty(),
            "nothing they sent was read"
        );

        // 3. The runtime passing a descriptor with a decision: refused unread.
        let passed = run_as(&runtime, &script, &["with-fd", &approve, &frames[2].1]);
        closed_unanswered(&passed, runtime_uid);
        operations_evidence("cross-uid-runtime-descriptor-refused");

        // 4. The approver, with the released trusted client: authenticated
        //    and answered -- nothing waits.
        let (code, out) = run_program_as(
            &approver,
            &direwolf,
            &["approve", "list", "--socket", &approve],
        );
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("0 request(s) wait for a decision"), "{out}");
        operations_evidence("cross-uid-approver-lists");

        // 5. The approver shows and decides a request that does not exist:
        //    the registry answers, and the refusal is recorded under the
        //    uid the kernel reported.
        let (code, out) = run_program_as(
            &approver,
            &direwolf,
            &["approve", "show", "--socket", &approve, &id],
        );
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("no such request"), "{out}");
        let decided = run_as(&approver, &script, &["converse", &approve, &frames[2].1]);
        assert_eq!(
            approver_reply(&decided, 0),
            approverp::Response::Refused(approverp::RefusalCode::UnknownRequest)
        );
        let refusals = await_events(&fx, "approver.request_refused", 2);
        for record in &refusals {
            assert_eq!(
                record.text("approver"),
                Some(format!("uid:{approver_uid}").as_str())
            );
            assert_eq!(record.text("code"), Some("UNKNOWN_REQUEST"));
        }
        operations_evidence("cross-uid-approver-reaches-the-registry");

        // 6. The approver passing a descriptor with its request: answered as
        //    without one -- nothing in the endpoint receives a descriptor.
        let passed = run_as(&approver, &script, &["with-fd", &approve, &frames[0].1]);
        match approver_reply(&passed, 0) {
            approverp::Response::Listed(listed) => assert_eq!(listed.waiting.get(), 0),
            other => panic!("not a listing: {other:?}"),
        }
        operations_evidence("cross-uid-approver-descriptor-not-trusted");

        // 7. The approver protocol on the runtime's own door: not DWKP, so not
        //    an operation there -- nothing answers it as the registry would.
        let talk = run_as(&runtime, &script, &["converse", &dwkp, &frames[2].1]);
        if let Some(Value::Array(replies)) = talk.get("replies") {
            for index in 0..replies.len() {
                let Some(Value::String(hex)) = replies.get(index) else {
                    continue;
                };
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                assert!(
                    approverp::Response::decode_frame_body(&bytes[5..]).is_err(),
                    "the DWKP door answered as the approver endpoint"
                );
            }
        }
        operations_evidence("cross-uid-runtime-no-approver-operation-on-dwkp");

        // Nothing was decided, granted or approved anywhere, and the chain
        // holds every record.
        assert!(fx.events("approval.granted").is_empty());
        assert!(fx.events("approval.denied").is_empty());
        server.kill();
        let verified =
            super::state_support::output(Command::new(BIN).arg("verify-audit").arg(fx.state()))
                .expect("verify-audit runs");
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        assert!(String::from_utf8_lossy(&verified.stdout).contains("chain intact"));
    }

    // ---------------------------------------------------------------------
    // M6.3.1 (ADR-0082): `approver.revoke` across real identities.
    // ---------------------------------------------------------------------

    fn revocation_evidence(case: &str) {
        evidence("approver-revocation", case, "approver-gate", true, true);
    }

    /// A frame of `text`, exactly as written: a request the protocol's own
    /// encoder would never send.
    fn raw_frame(text: &str) -> String {
        hex(
            &dwk_proto::frame::encode(dwk_proto::frame::ContentType::Json, text.as_bytes())
                .unwrap(),
        )
    }

    #[test]
    #[ignore = "needs four OS identities (DW_PEER_AS, DW_APPROVER_AS, DW_OTHER_AS); run by `make approver-operations-evidence`"]
    fn a_revocation_reaches_only_an_approver_and_carries_no_identity_of_its_own() {
        let (runtime, runtime_uid) = identity("DW_PEER_AS", &[]);
        let (approver, approver_uid) = identity("DW_APPROVER_AS", &[runtime_uid]);
        let (other, other_uid) = identity("DW_OTHER_AS", &[runtime_uid, approver_uid]);
        let fx = Fixture::new("a-revoke");
        traversable_only(fx.dir.path());
        let staging = TempDir::new("a-revoke-client");
        traversable_only(staging.path());
        let script = staged_client(&staging);
        let direwolf = staged_direwolf(&staging);
        let approver_path = approver_socket(&fx);
        let start = |approvers: u32| {
            Server::start(&fx.args_for(
                &[runtime_uid],
                &[
                    "--approver-socket",
                    &text(&approver_path),
                    "--approver-uid",
                    &approvers.to_string(),
                ],
            ))
        };
        let mut server = start(approver_uid);
        let approve = text(&approver_path);
        let dwkp = text(&fx.socket());
        let id = "0".repeat(64);
        let revoke = hex(&approverp::Request::Revoke {
            request_id: approverp::RequestId::new(&id).unwrap(),
            approval_id: approverp::Digest::new("1".repeat(64)).unwrap(),
            binding_sha256: approverp::Digest::new("2".repeat(64)).unwrap(),
        }
        .encode_frame()
        .unwrap());

        // 1-2. The runtime and an unrelated uid: refused by the uid the
        //      kernel reported, the revocation unread.
        for (who, user, uid) in [
            ("runtime", &runtime, runtime_uid),
            ("other", &other, other_uid),
        ] {
            let hello = run_as(user, &script, &["hello", &approve, &revoke]);
            closed_unanswered(&hello, uid);
            revocation_evidence(&format!("cross-uid-{who}-cannot-revoke"));
        }
        // 3. The authority's own uid: never an approver.
        let mut client = Client::connect(&approver_path);
        let _ = client.raw(&{
            let bytes: Vec<u8> = (0..revoke.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&revoke[i..i + 2], 16).unwrap())
                .collect();
            bytes
        });
        assert!(client.recv(PROMPT).is_closed());
        revocation_evidence("cross-uid-authority-cannot-revoke");
        // 4. The runtime passing a descriptor with a revocation: unread.
        let passed = run_as(&runtime, &script, &["with-fd", &approve, &revoke]);
        closed_unanswered(&passed, runtime_uid);
        revocation_evidence("cross-uid-runtime-revoke-descriptor-refused");
        let refused = await_events(&fx, "approver.peer_refused", 4);
        assert!(
            refused
                .iter()
                .all(|r| r.text("reason") == Some("uid_not_an_approver")),
            "{refused:?}"
        );
        assert!(
            fx.events("approver.request_refused").is_empty(),
            "nothing they sent was read"
        );

        // 5. The approver: the revocation reaches the registry, judged under
        //    the uid the kernel reported -- no such request here.
        let talk = run_as(&approver, &script, &["converse", &approve, &revoke]);
        assert_eq!(
            approver_reply(&talk, 0),
            approverp::Response::Refused(approverp::RefusalCode::UnknownRequest)
        );
        let reached = await_events(&fx, "approver.request_refused", 1);
        assert_eq!(
            reached[0].text("approver"),
            Some(format!("uid:{approver_uid}").as_str())
        );
        assert_eq!(reached[0].text("operation"), Some("approver.revoke"));
        assert_eq!(reached[0].text("code"), Some("UNKNOWN_REQUEST"));
        revocation_evidence("cross-uid-approver-revoke-reaches-the-registry");

        // 6. A revocation that names a revoker, an approver or a level: not
        //    this protocol's -- refused unparsed as malformed, nothing read
        //    as identity.
        for extra in [
            r#""revoker":"uid:0""#,
            r#""approver":"uid:0""#,
            r#""assurance":"A2""#,
            r#""uid":0"#,
        ] {
            let claimed = raw_frame(&format!(
                r#"{{"approval_id":"{one}","binding_sha256":"{two}","kind":"approver.revoke","protocol":1,"request_id":"{id}",{extra}}}"#,
                one = "1".repeat(64),
                two = "2".repeat(64),
            ));
            let talk = run_as(&approver, &script, &["converse", &approve, &claimed]);
            assert_eq!(
                approver_reply(&talk, 0),
                approverp::Response::Refused(approverp::RefusalCode::MalformedRequest),
                "{extra}"
            );
        }
        revocation_evidence("cross-uid-approver-revoke-claims-refused");

        // 7. The released client will not revoke without a terminal: nothing
        //    is sent, nothing reaches the endpoint.
        let authenticated = fx.events("approver.peer_authenticated").len();
        let (code, out) = run_program_as(
            &approver,
            &direwolf,
            &["approve", "revoke", "--socket", &approve, &id],
        );
        assert_eq!(code, Some(1), "{out}");
        assert_eq!(
            fx.events("approver.peer_authenticated").len(),
            authenticated,
            "the client sent nothing"
        );
        revocation_evidence("cross-uid-client-revoke-needs-a-terminal");

        // 8. A revocation on the runtime's own door: not DWKP, so not an
        //    operation there.
        let talk = run_as(&runtime, &script, &["converse", &dwkp, &revoke]);
        if let Some(Value::Array(replies)) = talk.get("replies") {
            for index in 0..replies.len() {
                let Some(Value::String(hex)) = replies.get(index) else {
                    continue;
                };
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                assert!(
                    approverp::Response::decode_frame_body(&bytes[5..]).is_err(),
                    "the DWKP door answered as the approver endpoint"
                );
            }
        }
        revocation_evidence("cross-uid-revoke-not-on-dwkp");

        // 9. A restart with the operator's set changed: the approver removed
        //    is refused unread -- its revocation never reaches the registry.
        server.kill();
        let mut server = start(other_uid);
        let before = fx.events("approver.request_refused").len();
        let hello = run_as(&approver, &script, &["hello", &approve, &revoke]);
        closed_unanswered(&hello, approver_uid);
        let refused = await_events(&fx, "approver.peer_refused", 5);
        assert_eq!(
            refused.last().unwrap().int("uid"),
            Some(u64::from(approver_uid))
        );
        assert_eq!(fx.events("approver.request_refused").len(), before);
        revocation_evidence("cross-uid-removed-approver-cannot-revoke");

        // Nothing was revoked anywhere, and the chain holds every record.
        assert!(fx.events("approval.revoked").is_empty());
        server.kill();
        let verified =
            super::state_support::output(Command::new(BIN).arg("verify-audit").arg(fx.state()))
                .expect("verify-audit runs");
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        assert!(String::from_utf8_lossy(&verified.stdout).contains("chain intact"));
    }
    // ---------------------------------------------------------------------
    // M6.4 (ADR-0084): standing grants across real identities.
    // ---------------------------------------------------------------------

    fn grant_evidence(case: &str) {
        evidence(
            "standing-grant-identities",
            case,
            "approver-gate",
            true,
            true,
        );
    }

    #[test]
    #[ignore = "needs four OS identities (DW_PEER_AS, DW_APPROVER_AS, DW_OTHER_AS); run by `make approver-operations-evidence`"]
    fn no_identity_creates_a_standing_grant_and_an_approver_sees_only_its_own() {
        let (runtime, runtime_uid) = identity("DW_PEER_AS", &[]);
        let (approver, approver_uid) = identity("DW_APPROVER_AS", &[runtime_uid]);
        let (other, other_uid) = identity("DW_OTHER_AS", &[runtime_uid, approver_uid]);
        let fx = Fixture::new("a-grant");
        traversable_only(fx.dir.path());
        let staging = TempDir::new("a-grant-client");
        traversable_only(staging.path());
        let script = staged_client(&staging);
        let direwolf = staged_direwolf(&staging);
        let approver_path = approver_socket(&fx);
        let mut server = Server::start(&fx.args_for(
            &[runtime_uid],
            &[
                "--approver-socket",
                &text(&approver_path),
                "--approver-uid",
                &approver_uid.to_string(),
            ],
        ));
        let approve = text(&approver_path);
        let dwkp = text(&fx.socket());
        let id = "0".repeat(64);
        let frames = [
            (
                "create",
                hex(&approverp::Request::GrantCreate.encode_frame().unwrap()),
            ),
            (
                "list",
                hex(&approverp::Request::GrantList.encode_frame().unwrap()),
            ),
            (
                "revoke",
                hex(&approverp::Request::GrantRevoke {
                    grant_id: approverp::Digest::new(&id).unwrap(),
                    predicate_sha256: approverp::Digest::new("1".repeat(64)).unwrap(),
                }
                .encode_frame()
                .unwrap()),
            ),
        ];

        // 1-2. The runtime and an unrelated uid: every grant operation refused
        //      by the uid the kernel reported, none of it read or answered.
        for (who, user, uid) in [
            ("runtime", &runtime, runtime_uid),
            ("other", &other, other_uid),
        ] {
            for (name, frame) in &frames {
                let hello = run_as(user, &script, &["hello", &approve, frame]);
                closed_unanswered(&hello, uid);
                grant_evidence(&format!("cross-uid-{who}-cannot-grant-{name}"));
            }
        }
        assert!(
            fx.events("approver.request_refused").is_empty(),
            "nothing they sent was read"
        );
        // 3. The runtime passing a descriptor with a creation: unread.
        let passed = run_as(&runtime, &script, &["with-fd", &approve, &frames[0].1]);
        closed_unanswered(&passed, runtime_uid);
        grant_evidence("cross-uid-runtime-grant-descriptor-refused");

        // 4. The approver's creation: refused at A1 -- no presence factor --
        //    and recorded, bounded, as a refusal; never `grant.created`.
        let talk = run_as(&approver, &script, &["converse", &approve, &frames[0].1]);
        assert_eq!(
            approver_reply(&talk, 0),
            approverp::Response::Refused(approverp::RefusalCode::AssuranceUnavailable)
        );
        let refused = await_events(&fx, "approver.request_refused", 1);
        assert_eq!(refused[0].text("operation"), Some("grant.create"));
        assert_eq!(refused[0].text("code"), Some("ASSURANCE_UNAVAILABLE"));
        assert_eq!(
            refused[0].text("approver"),
            Some(format!("uid:{approver_uid}").as_str())
        );
        grant_evidence("cross-uid-approver-grant-create-refused-a1");

        // 5. A creation that claims A2, a verified presence, a predicate or a
        //    beneficiary: not this protocol's -- refused unparsed.
        for extra in [
            r#""assurance":"A2""#,
            r#""verified_presence":true"#,
            r#""presence":"00""#,
            r#""predicate":"{}""#,
            r#""beneficiary":"uid:0""#,
        ] {
            let claimed = raw_frame(&format!(
                r#"{{"kind":"grant.create","protocol":1,{extra}}}"#
            ));
            let talk = run_as(&approver, &script, &["converse", &approve, &claimed]);
            assert_eq!(
                approver_reply(&talk, 0),
                approverp::Response::Refused(approverp::RefusalCode::MalformedRequest),
                "{extra}"
            );
        }
        grant_evidence("cross-uid-approver-grant-claims-refused");

        // 6. The approver's listing: its own grants -- none -- and its
        //    revocation of one that does not exist, judged by the registry.
        let talk = run_as(&approver, &script, &["converse", &approve, &frames[1].1]);
        match approver_reply(&talk, 0) {
            approverp::Response::GrantListed(listed) => {
                assert_eq!((listed.total.get(), listed.grants.len()), (0, 0));
            }
            other => panic!("not a listing: {other:?}"),
        }
        grant_evidence("cross-uid-approver-lists-no-grant");
        let talk = run_as(&approver, &script, &["converse", &approve, &frames[2].1]);
        assert_eq!(
            approver_reply(&talk, 0),
            approverp::Response::Refused(approverp::RefusalCode::UnknownGrant)
        );
        grant_evidence("cross-uid-approver-unknown-grant-revocation-refused");

        // 7. The released trusted client, as the approver: `create` asks and
        //    is refused, creating nothing; `list` shows none.
        let (code, out) = run_program_as(
            &approver,
            &direwolf,
            &["grant", "create", "--socket", &approve],
        );
        assert_eq!(code, Some(1), "{out}");
        assert!(
            out.contains("A2") && out.contains("Nothing was created"),
            "{out}"
        );
        let (code, out) = run_program_as(
            &approver,
            &direwolf,
            &["grant", "list", "--socket", &approve],
        );
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("0 standing grant(s) you created"), "{out}");
        grant_evidence("cross-uid-client-grant-create-refused");

        // 8. Grant operations on the runtime's own door: not DWKP, so never
        //    answered as the approver protocol.
        for (_, frame) in &frames {
            let talk = run_as(&runtime, &script, &["converse", &dwkp, frame]);
            if let Some(Value::Array(replies)) = talk.get("replies") {
                for index in 0..replies.len() {
                    let Some(Value::String(hex)) = replies.get(index) else {
                        continue;
                    };
                    let bytes: Vec<u8> = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                        .collect();
                    assert!(
                        approverp::Response::decode_frame_body(&bytes[5..]).is_err(),
                        "the DWKP door answered as the approver endpoint"
                    );
                }
            }
        }
        grant_evidence("cross-uid-runtime-no-grant-operation-on-dwkp");

        // Nothing was created, used or revoked; the registry holds no grant;
        // the chain holds every record.
        for event in ["grant.created", "grant.used", "grant.revoked"] {
            assert!(fx.events(event).is_empty(), "{event}");
        }
        server.kill();
        let db = rusqlite::Connection::open(fx.state().join("kernel.db")).unwrap();
        let grants: i64 = db
            .query_row("SELECT count(*) FROM standing_grant", [], |row| row.get(0))
            .unwrap();
        assert_eq!(grants, 0, "no standing grant exists");
        let verified =
            super::state_support::output(Command::new(BIN).arg("verify-audit").arg(fx.state()))
                .expect("verify-audit runs");
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        assert!(String::from_utf8_lossy(&verified.stdout).contains("chain intact"));
    }
}
