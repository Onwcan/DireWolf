//! The trusted client's own tests (M6.3, ADR-0081): its command line, the
//! typed decision, and -- against a scripted endpoint on a real socket --
//! that nothing but a deliberate, verified, fully shown decision is ever
//! sent.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn the_command_line_has_no_way_to_approve_without_asking() {
    let socket = if cfg!(windows) {
        r"C:\run\a.sock"
    } else {
        "/run/a.sock"
    };
    assert_eq!(
        parse("list", &["--socket", socket]).unwrap().command,
        Command::List
    );
    assert!(matches!(
        parse("review", &["--socket", socket, ID]).unwrap().command,
        Command::Review(_)
    ));
    for flag in [
        "--yes",
        "--approve-all",
        "--skip-confirmation",
        "--remember",
        "-y",
        "--assurance",
        "--grant",
    ] {
        let error = parse("review", &["--socket", socket, flag, ID]).unwrap_err();
        assert!(error.contains("no option that approves"), "{flag}: {error}");
    }
    assert!(parse("review", &[ID]).unwrap_err().contains("--socket"));
    assert!(
        parse("review", &["--socket", "a.sock", ID])
            .unwrap_err()
            .contains("absolute")
    );
    assert!(parse("review", &["--socket", socket]).is_err(), "no id");
    assert!(
        parse("review", &["--socket", socket, "ABC"]).is_err(),
        "not an id"
    );
    assert!(parse("list", &["--socket", socket, ID]).is_err());
    assert!(parse("approve", &["--socket", socket, ID]).is_err());
    // M6.3.1: `revoke` names one request, and has no option either.
    assert!(matches!(
        parse("revoke", &["--socket", socket, ID]).unwrap().command,
        Command::Revoke(_)
    ));
    for flag in ["--yes", "--force", "--all", "--as", "--revoker"] {
        let error = parse("revoke", &["--socket", socket, flag, ID]).unwrap_err();
        assert!(error.contains("unknown option"), "{flag}: {error}");
    }
    assert!(parse("revoke", &["--socket", socket]).is_err(), "no id");
    assert!(
        parse("revoke", &["--socket", socket, ID, ID]).is_err(),
        "two ids"
    );
    assert!(parse("list", &["--socket", socket, "--socket", socket]).is_err());
    // A hostile argument is shown escaped, never raw.
    let error = parse("show", &["--socket", socket, "\u{1b}[2J"]).unwrap_err();
    assert!(!error.contains('\u{1b}'), "{error:?}");
    assert_eq!(run(&["list", "--yes"]), EXIT_USAGE);
}

#[test]
fn only_the_exact_typed_words_decide() {
    let code = "3f9a2c1b";
    assert_eq!(
        interpret("approve 3f9a2c1b\n", code),
        Some(Verdict::Approve)
    );
    assert_eq!(
        interpret("approve 3f9a2c1b\r\n", code),
        Some(Verdict::Approve)
    );
    assert_eq!(interpret("deny\n", code), Some(Verdict::Deny));
    for nothing in [
        "",
        "\n",
        "y",
        "yes",
        "approve",
        "approve\n",
        "APPROVE 3f9a2c1b",
        "approve 3F9A2C1B",
        "approve 3f9a2c1c",
        "approve 3f9a2c1b now",
        "approve  3f9a2c1b",
        "a",
        "ok",
        "DENY",
        "deny please",
        "approve 3f9a2c1b\u{0}",
    ] {
        assert_eq!(interpret(nothing, code), None, "{nothing:?}");
    }
}

#[test]
fn only_the_exact_typed_words_revoke_and_a_decisions_words_never_do() {
    // M6.3.1 (ADR-0082 §10): `revoke <code>` with the approval's code, and
    // nothing else -- not a decision's words, not the binding's code.
    let code = "b7c1d2e3";
    assert!(interpret_revocation("revoke b7c1d2e3\n", code));
    assert!(interpret_revocation("revoke b7c1d2e3\r\n", code));
    for nothing in [
        "",
        "\n",
        "y",
        "yes",
        "revoke",
        "revoke\n",
        "REVOKE b7c1d2e3",
        "revoke B7C1D2E3",
        "revoke b7c1d2e4",
        "revoke b7c1d2e3 now",
        "revoke  b7c1d2e3",
        "approve b7c1d2e3",
        "deny",
        "revoke b7c1d2e3\u{0}",
    ] {
        assert!(!interpret_revocation(nothing, code), "{nothing:?}");
    }
    assert!(!interpret_revocation("revoke \n", ""), "an empty code");
    // And a revocation's words decide nothing.
    assert_eq!(interpret("revoke b7c1d2e3\n", code), None);
}

/// M6.4 (ADR-0084): `direwolf grant`'s command line describes no grant: no
/// predicate, life, limit, beneficiary or level, and no option that
/// creates, widens or revokes without asking.
#[test]
fn the_grant_command_line_describes_no_grant() {
    use super::grant::{GrantCommand, parse};
    let socket = if cfg!(windows) {
        r"C:\run\a.sock"
    } else {
        "/run/a.sock"
    };
    assert_eq!(
        parse("list", &["--socket", socket]).unwrap().1,
        GrantCommand::List
    );
    assert_eq!(
        parse("create", &["--socket", socket]).unwrap().1,
        GrantCommand::Create
    );
    assert!(matches!(
        parse("revoke", &["--socket", socket, ID]).unwrap().1,
        GrantCommand::Revoke(_)
    ));
    for flag in [
        "--yes",
        "--predicate",
        "--argv",
        "--ttl",
        "--days",
        "--max-uses",
        "--beneficiary",
        "--assurance",
        "--a2",
        "--force",
    ] {
        let error = parse("create", &["--socket", socket, flag]).unwrap_err();
        assert!(error.contains("unknown option"), "{flag}: {error}");
    }
    for words in [
        &["--socket", socket, "check", "."][..],
        &["--socket", socket, ID][..],
    ] {
        assert!(parse("create", words).is_err(), "{words:?}");
        assert!(parse("list", words).is_err(), "{words:?}");
    }
    assert!(parse("revoke", &["--socket", socket]).is_err(), "no id");
    assert!(
        parse("revoke", &["--socket", socket, "ABC"]).is_err(),
        "not an id"
    );
    assert!(
        parse("revoke", &["--socket", "a.sock", ID]).is_err(),
        "relative"
    );
    assert!(parse("grant", &["--socket", socket]).is_err());
    assert_eq!(super::grant::run(&["create", "--yes"]), EXIT_USAGE);
}

#[cfg(unix)]
mod endpoint {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use dwk_proto::approverp::{
        ApprovalState, ApprovalView, Assurance, BindingText, Channel, Digest, EpochNumber, Label,
        Millis, Outcome, Principal, RefusalCode, Request, RequestDetail, RequestId, RequestState,
        Response, Seconds, Uses, Verdict,
    };
    use dwk_proto::json::{self, ParseOptions};
    use dwk_proto::wire::id::{RunId, SessionId};
    use sha2::Digest as _;

    use super::super::{EXIT_NOTHING, EXIT_OK, EXIT_UNKNOWN, Typed, review, revoke, show};

    /// What the scripted endpoint does with one connection.
    #[derive(Clone)]
    enum Script {
        Answer(Response),
        Close,
    }

    /// A scripted approver endpoint: each connection gets the next script
    /// step; every request it read is kept. Past its script it keeps
    /// listening, and records -- unanswered -- every connection made before
    /// the test reads what it saw: a request the client was never meant to
    /// send is then always seen, never lost to a closed socket (M6.3.1: the
    /// mutation review found M29's kill depended on that race).
    struct Endpoint {
        dir: std::path::PathBuf,
        socket: std::path::PathBuf,
        seen: Arc<Mutex<Vec<Request>>>,
        done: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    /// The one request on `stream`, read within ten seconds.
    fn read_one(stream: &mut std::os::unix::net::UnixStream) -> Request {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut decoder = dwk_proto::frame::FrameDecoder::bounded(1024);
        let mut chunk = [0u8; 2048];
        let body = loop {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "the client sent no request");
            if let (_, Some(frame)) = decoder.feed(&chunk[..n]).unwrap() {
                break frame.body;
            }
        };
        Request::decode_frame_body(&body).unwrap()
    }

    /// An endpoint's own directory name: the process, a count no other
    /// endpoint of this process shares, and the low 32 bits of the time
    /// `nanos`, in hex. The time alone was not enough: macOS's clock counts
    /// microseconds, and tests started together read the same one, so two
    /// endpoints shared a directory and the second bind found the first's
    /// socket (CI #240, run 47327350042). And the name is short: a socket's
    /// path must fit `sun_path` (104 bytes on macOS, whose temporary directory
    /// alone is 49), which the name with the whole time in decimal did not
    /// (CI #241, run 47513226418).
    fn endpoint_name(pid: u32, n: u64, nanos: u128) -> String {
        format!("dwa-{pid}-{n}-{:x}", nanos & 0xffff_ffff)
    }

    fn endpoint_dir(nanos: u128) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(endpoint_name(std::process::id(), n, nanos))
    }

    /// `sun_path` on macOS, the shortest of the platforms these tests run on
    /// (Linux's is 108), and macOS's temporary directory,
    /// `/var/folders/<2>/<30>/T/`.
    const SUN_PATH_MACOS: usize = 104;
    const TMPDIR_MACOS: usize = "/var/folders/xx/".len() + 30 + "/T/".len();

    #[test]
    fn endpoints_made_at_the_same_instant_never_share_a_directory() {
        // The same clock reading, as two tests on macOS can see it.
        let (one, two) = (endpoint_dir(1_000), endpoint_dir(1_000));
        assert_ne!(one, two);
        // The longest name there can be still leaves its socket's path, under
        // macOS's temporary directory, shorter than `sun_path`.
        let longest = endpoint_name(u32::MAX, u64::from(u32::MAX), u128::MAX);
        assert_eq!(TMPDIR_MACOS, 49);
        assert!(
            TMPDIR_MACOS + longest.len() + "/approver.sock".len() < SUN_PATH_MACOS,
            "{longest}"
        );
        // Made together on many threads, each binds its own socket.
        let start = Arc::new(std::sync::Barrier::new(8));
        let made: Vec<_> = (0..8)
            .map(|_| {
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    let endpoint = Endpoint::new(Vec::new());
                    endpoint.socket.clone()
                })
            })
            .collect();
        let mut sockets: Vec<_> = made.into_iter().map(|t| t.join().unwrap()).collect();
        sockets.sort();
        sockets.dedup();
        assert_eq!(sockets.len(), 8, "every endpoint had a socket of its own");
    }

    impl Endpoint {
        fn new(script: Vec<Script>) -> Self {
            let dir = endpoint_dir(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            );
            // A directory of its own, never one found: a name shared by
            // mistake fails here, at once, not at the socket.
            std::fs::create_dir(&dir).unwrap();
            let socket = dir.join("approver.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let kept = Arc::clone(&seen);
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop = Arc::clone(&done);
            let thread = std::thread::spawn(move || {
                for step in script {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request = read_one(&mut stream);
                    kept.lock().unwrap().push(request);
                    if let Script::Answer(response) = step {
                        stream.write_all(&response.encode_frame().unwrap()).unwrap();
                    }
                }
                // Past the script: every connection is still accepted and its
                // request kept, until the test asks what was seen.
                listener.set_nonblocking(true).unwrap();
                loop {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            let request = read_one(&mut stream);
                            kept.lock().unwrap().push(request);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("the scripted endpoint: {error}"),
                    }
                }
            });
            Self {
                dir,
                socket,
                seen,
                done,
                thread: Some(thread),
            }
        }

        fn seen(&mut self) -> Vec<Request> {
            self.done.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
            self.seen.lock().unwrap().clone()
        }
    }

    impl Drop for Endpoint {
        fn drop(&mut self) {
            self.done.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn v7(n: u128) -> u128 {
        (1_760_000_000_000_u128 << 80) | (0x7 << 76) | (0b10 << 62) | n
    }

    /// A binding's canonical text and its hash.
    fn canonical(text: &str) -> (String, String) {
        let value = json::parse(text.as_bytes(), ParseOptions::dwkp()).unwrap();
        let text = String::from_utf8(json::to_canonical_bytes(&value)).unwrap();
        let hash = super::super::hex(&sha2::Sha256::digest(text.as_bytes()));
        (text, hash)
    }

    fn binding_with(argv: &str) -> String {
        format!(
            r#"{{"schema":"the-schema","verb":"process.exec","requester":"uid:1001","canonical_args":{{"kind":"argv","argv":[{argv}]}}}}"#
        )
    }

    fn detail(text: &str, state: RequestState) -> RequestDetail {
        let (binding, hash) = canonical(text);
        RequestDetail {
            request_id: RequestId::new(super::ID).unwrap(),
            state,
            decidable: state == RequestState::Pending,
            run_id: RunId::from_uuid(v7(1)).unwrap(),
            session_id: SessionId::from_uuid(v7(2)).unwrap(),
            requester: Principal::new("uid:1001").unwrap(),
            epoch: EpochNumber::new(1).unwrap(),
            rule_id: Label::new("approve-fixture").unwrap(),
            policy_revision: Digest::new("a".repeat(64)).unwrap(),
            scope: Label::new("exact_action").unwrap(),
            ttl_s: Seconds::new(600).unwrap(),
            max_uses: Uses::new(1).unwrap(),
            assurance_required: Assurance::A1,
            requested_ms: Millis::new(1_000).unwrap(),
            not_after_ms: Millis::new(601_000).unwrap(),
            decided_ms: (state != RequestState::Pending).then(|| Millis::new(2_000).unwrap()),
            binding_schema: Label::new("the-schema").unwrap(),
            binding_sha256: Digest::new(hash).unwrap(),
            binding: BindingText::new(binding).unwrap(),
            approval: (state == RequestState::Granted).then(|| ApprovalView {
                approval_id: Digest::new("b".repeat(64)).unwrap(),
                approver: Principal::new("uid:2001").unwrap(),
                channel: Channel::ApproverEndpoint,
                assurance: Assurance::A1,
                state: ApprovalState::Open,
                uses: Uses::new(0).unwrap(),
                max_uses: Uses::new(1).unwrap(),
                not_after_ms: Millis::new(602_000).unwrap(),
            }),
            now_ms: Millis::new(1_500).unwrap(),
        }
    }

    fn pending() -> RequestDetail {
        detail(&binding_with(r#""git","status""#), RequestState::Pending)
    }

    fn granted() -> Response {
        Response::decided(
            RequestId::new(super::ID).unwrap(),
            Outcome::Granted,
            Some(Digest::new("b".repeat(64)).unwrap()),
        )
    }

    fn id() -> RequestId {
        RequestId::new(super::ID).unwrap()
    }

    /// Review `shown` with the person typing `typed`; the exit code, what
    /// was printed, and what the endpoint received.
    fn reviewed(
        shown: RequestDetail,
        then: Vec<Script>,
        typed: Typed,
    ) -> (u8, String, Vec<Request>) {
        let mut script = vec![Script::Answer(Response::shown(shown))];
        script.extend(then);
        let mut endpoint = Endpoint::new(script);
        let mut out = Vec::new();
        let exit = review(&endpoint.socket, &id(), &mut out, |_| typed);
        let text = String::from_utf8(out).unwrap();
        (exit, text, endpoint.seen())
    }

    fn code_of(detail: &RequestDetail) -> String {
        detail.binding_sha256.as_str()[..8].to_owned()
    }

    #[test]
    fn a_deliberate_approval_sends_the_shown_binding_and_nothing_else() {
        let shown = pending();
        let line = format!("approve {}\n", code_of(&shown));
        let hash = shown.binding_sha256.clone();
        let (exit, text, seen) =
            reviewed(shown, vec![Script::Answer(granted())], Typed::Line(line));
        assert_eq!(exit, EXIT_OK, "{text}");
        assert_eq!(
            seen,
            [
                Request::Show(id()),
                Request::Decide {
                    request_id: id(),
                    binding_sha256: hash,
                    decision: Verdict::Approve,
                }
            ]
        );
        assert!(text.contains("Approved, at A1"), "{text}");
        assert!(
            text.contains("bound.canonical_args.argv[1]: \"status\""),
            "{text}"
        );
        assert!(
            text.contains("(none: the authority holds no explanation"),
            "{text}"
        );
    }

    #[test]
    fn every_failure_to_decide_deliberately_sends_nothing() {
        for (name, typed) in [
            ("empty input", Typed::Line("\n".to_owned())),
            ("end of input", Typed::Closed),
            ("timed out", Typed::TimedOut),
            ("a yes", Typed::Line("yes\n".to_owned())),
            (
                "the wrong code",
                Typed::Line("approve 00000000\n".to_owned()),
            ),
            ("a bare approve", Typed::Line("approve\n".to_owned())),
        ] {
            let (exit, text, seen) = reviewed(pending(), Vec::new(), typed);
            assert_eq!(exit, EXIT_NOTHING, "{name}: {text}");
            assert_eq!(seen, [Request::Show(id())], "{name} sent a decision");
            assert!(text.contains("nothing was decided"), "{name}: {text}");
        }
    }

    #[test]
    fn a_denial_is_typed_and_sent_as_one() {
        let shown = pending();
        let (exit, text, seen) = reviewed(
            shown,
            vec![Script::Answer(Response::decided(
                id(),
                Outcome::Denied,
                None,
            ))],
            Typed::Line("deny\n".to_owned()),
        );
        assert_eq!(exit, EXIT_OK);
        assert!(matches!(
            seen.last(),
            Some(Request::Decide {
                decision: Verdict::Deny,
                ..
            })
        ));
        assert!(text.contains("Denied."), "{text}");
    }

    #[test]
    fn a_refusal_or_a_lost_answer_is_never_reported_as_an_approval() {
        let shown = pending();
        let line = format!("approve {}\n", code_of(&shown));
        for (code, words) in [
            (RefusalCode::Expired, "window has passed"),
            (RefusalCode::NotPending, "decided once"),
            (RefusalCode::BindingMismatch, "nothing was decided"),
            (
                RefusalCode::UnknownApprover,
                "not one of the operator's approvers",
            ),
        ] {
            let (exit, text, _) = reviewed(
                shown.clone(),
                vec![Script::Answer(Response::Refused(code))],
                Typed::Line(line.clone()),
            );
            assert_eq!(exit, EXIT_NOTHING, "{code:?}");
            assert!(text.contains(words), "{code:?}: {text}");
            assert!(!text.contains("Approved"), "{code:?}: {text}");
        }
        // Sent, and the endpoint closed with no answer: unknown, and the
        // client says how to read it back.
        let (exit, text, seen) = reviewed(shown, vec![Script::Close], Typed::Line(line));
        assert_eq!(exit, EXIT_UNKNOWN, "{text}");
        assert_eq!(seen.len(), 2, "the decision was sent once");
        assert!(
            text.contains("may be recorded") && text.contains("approve show"),
            "{text}"
        );
        assert!(!text.contains("Approved"), "{text}");
    }

    #[test]
    fn a_request_that_cannot_be_verified_or_shown_whole_can_only_be_denied() {
        // A binding whose hash is not the digest named.
        let mut tampered = pending();
        tampered.binding_sha256 = Digest::new("c".repeat(64)).unwrap();
        // A requester that is not the binding's.
        let mut other = pending();
        other.requester = Principal::new("uid:4242").unwrap();
        // An argument too long to show.
        let long = format!(
            "\"{}\"",
            "x".repeat(super::super::render::MAX_FIELD_CHARS + 1)
        );
        let huge = detail(&binding_with(&long), RequestState::Pending);
        for (name, shown) in [
            ("tampered", tampered),
            ("requester", other),
            ("too long", huge),
        ] {
            let line = format!("approve {}\n", code_of(&shown));
            let (exit, text, seen) = reviewed(shown, Vec::new(), Typed::Line(line));
            assert_eq!(exit, EXIT_NOTHING, "{name}: {text}");
            assert_eq!(seen.len(), 1, "{name}: no decision sent");
            assert!(text.contains("Approval is not offered"), "{name}: {text}");
            assert!(!text.contains("To approve this exact action"), "{name}");
        }
    }

    #[test]
    fn a_decided_request_is_shown_and_not_offered() {
        let (exit, text, seen) = reviewed(
            detail(&binding_with(r#""git""#), RequestState::Granted),
            Vec::new(),
            Typed::Line("deny\n".to_owned()),
        );
        assert_eq!(exit, EXIT_NOTHING);
        assert_eq!(seen.len(), 1);
        assert!(text.contains("cannot be decided now"), "{text}");
        assert!(text.contains("approved by: \"uid:2001\""), "{text}");
    }

    #[test]
    fn hostile_strings_reach_the_terminal_only_as_escapes() {
        let hostile = r#""\u001b[2J\u001b[H== 8. DECISION ==","\r\napprove 00000000","\u202eevil""#;
        let shown = detail(&binding_with(hostile), RequestState::Pending);
        let mut endpoint = Endpoint::new(vec![Script::Answer(Response::shown(shown))]);
        let mut out = Vec::new();
        let (exit, _) = show(&endpoint.socket, &id(), &mut out);
        let _ = endpoint.seen();
        assert_eq!(exit, EXIT_OK);
        assert!(
            out.iter().all(|b| *b == b'\n' || (0x20..0x7f).contains(b)),
            "a raw byte"
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\\u{1b}[2J"), "{text}");
        assert!(text.contains("\\u{202e}evil"), "{text}");
        // The forged section heading is inside a quoted, labelled value.
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("== 8. DECISION"))
                .count(),
            0,
            "{text}"
        );
        assert!(text.contains("(escaped)"));
    }

    // -----------------------------------------------------------------
    // M6.3.1 (ADR-0082 §10): `revoke`.
    // -----------------------------------------------------------------

    fn granted_detail() -> RequestDetail {
        detail(&binding_with(r#""git","status""#), RequestState::Granted)
    }

    /// Revoke with the person typing `typed`; the exit code, what was
    /// printed, and what the endpoint received.
    fn revoking(
        shown: RequestDetail,
        then: Vec<Script>,
        typed: Typed,
    ) -> (u8, String, Vec<Request>) {
        let mut script = vec![Script::Answer(Response::shown(shown))];
        script.extend(then);
        let mut endpoint = Endpoint::new(script);
        let mut out = Vec::new();
        let exit = revoke(&endpoint.socket, &id(), &mut out, |_| typed);
        let text = String::from_utf8(out).unwrap();
        (exit, text, endpoint.seen())
    }

    fn approval_code(detail: &RequestDetail) -> String {
        detail.approval.as_ref().unwrap().approval_id.as_str()[..8].to_owned()
    }

    #[test]
    fn a_deliberate_revocation_sends_the_shown_approval_and_binding_and_nothing_else() {
        let shown = granted_detail();
        let line = format!("revoke {}\n", approval_code(&shown));
        let approval = shown.approval.clone().unwrap().approval_id;
        let hash = shown.binding_sha256.clone();
        let answer = Response::revoked(
            id(),
            approval.clone(),
            Uses::new(0).unwrap(),
            Uses::new(1).unwrap(),
        );
        let (exit, text, seen) = revoking(shown, vec![Script::Answer(answer)], Typed::Line(line));
        assert_eq!(exit, EXIT_OK, "{text}");
        assert_eq!(
            seen,
            [
                Request::Show(id()),
                Request::Revoke {
                    request_id: id(),
                    approval_id: approval,
                    binding_sha256: hash,
                }
            ]
        );
        assert!(text.contains("== 8. REVOCATION =="), "{text}");
        assert!(text.contains("can never be spent again"), "{text}");
        assert!(text.contains("0 of 1 uses were spent"), "{text}");
    }

    #[test]
    fn every_failure_to_revoke_deliberately_sends_nothing() {
        let code = approval_code(&granted_detail());
        let binding_code = granted_detail().binding_sha256.as_str()[..8].to_owned();
        for (name, typed) in [
            ("empty input", Typed::Line("\n".to_owned())),
            ("end of input", Typed::Closed),
            ("timed out", Typed::TimedOut),
            ("a yes", Typed::Line("yes\n".to_owned())),
            ("a bare revoke", Typed::Line("revoke\n".to_owned())),
            (
                "the wrong code",
                Typed::Line("revoke 00000000\n".to_owned()),
            ),
            (
                "the binding's code",
                Typed::Line(format!("revoke {binding_code}\n")),
            ),
            (
                "an approval's words",
                Typed::Line(format!("approve {code}\n")),
            ),
            ("a denial's word", Typed::Line("deny\n".to_owned())),
        ] {
            let (exit, text, seen) = revoking(granted_detail(), Vec::new(), typed);
            assert_eq!(exit, EXIT_NOTHING, "{name}: {text}");
            assert_eq!(seen, [Request::Show(id())], "{name} sent a revocation");
            assert!(text.contains("nothing was revoked"), "{name}: {text}");
        }
    }

    #[test]
    fn an_ended_or_ungranted_approval_is_not_offered_for_revocation() {
        let mut ended = Vec::new();
        for state in [
            ApprovalState::Exhausted,
            ApprovalState::Expired,
            ApprovalState::Revoked,
        ] {
            let mut shown = granted_detail();
            shown.approval.as_mut().unwrap().state = state;
            ended.push((state.as_str(), shown));
        }
        ended.push((
            "pending",
            detail(&binding_with(r#""git""#), RequestState::Pending),
        ));
        ended.push((
            "denied",
            detail(&binding_with(r#""git""#), RequestState::Denied),
        ));
        for (name, shown) in ended {
            let line = shown
                .approval
                .as_ref()
                .map(|a| format!("revoke {}\n", &a.approval_id.as_str()[..8]))
                .unwrap_or_default();
            let (exit, text, seen) = revoking(shown, Vec::new(), Typed::Line(line));
            assert_eq!(exit, EXIT_NOTHING, "{name}: {text}");
            assert_eq!(seen.len(), 1, "{name}: no revocation sent");
            assert!(!text.contains("To revoke it"), "{name}: {text}");
        }
    }

    #[test]
    fn a_refused_or_lost_revocation_is_never_reported_as_one() {
        let shown = granted_detail();
        let line = format!("revoke {}\n", approval_code(&shown));
        for (code, words) in [
            (RefusalCode::NotGrantor, "only the approver who granted"),
            (RefusalCode::NotRevocable, "ends once"),
            (RefusalCode::NotGranted, "never granted"),
            (RefusalCode::ApprovalMismatch, "nothing was revoked"),
            (RefusalCode::BindingMismatch, "nothing was decided"),
            (
                RefusalCode::MalformedRequest,
                "older than `approver.revoke`",
            ),
            (
                RefusalCode::UnknownApprover,
                "not one of the operator's approvers",
            ),
        ] {
            let (exit, text, _) = revoking(
                shown.clone(),
                vec![Script::Answer(Response::Refused(code))],
                Typed::Line(line.clone()),
            );
            assert_eq!(exit, EXIT_NOTHING, "{code:?}");
            assert!(text.contains(words), "{code:?}: {text}");
            assert!(!text.contains("Revoked:"), "{code:?}: {text}");
        }
        // An answer naming another approval is not this revocation's.
        let other = Response::revoked(
            id(),
            Digest::new("c".repeat(64)).unwrap(),
            Uses::new(0).unwrap(),
            Uses::new(1).unwrap(),
        );
        let (exit, text, _) = revoking(
            shown.clone(),
            vec![Script::Answer(other)],
            Typed::Line(line.clone()),
        );
        assert_eq!(exit, EXIT_UNKNOWN, "{text}");
        assert!(!text.contains("Revoked:"), "{text}");
        // Sent, and the endpoint closed with no answer: unknown, and the
        // client says how to read it back.
        let (exit, text, seen) = revoking(shown, vec![Script::Close], Typed::Line(line));
        assert_eq!(exit, EXIT_UNKNOWN, "{text}");
        assert_eq!(seen.len(), 2, "the revocation was sent once");
        assert!(
            text.contains("may be recorded") && text.contains("approve show"),
            "{text}"
        );
        assert!(!text.contains("Revoked:"), "{text}");
    }

    // ------------------------------------------------------------------
    // M6.4 (ADR-0084): `direwolf grant` against the scripted endpoint.
    // ------------------------------------------------------------------

    use dwk_proto::approverp::{
        GrantCount, GrantState, GrantSummaries, GrantSummary, PolicyStatus, PredicateText,
        Revision, TaintCeiling,
    };

    const GRANT: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

    fn grant_summary(predicate: &str, state: GrantState) -> GrantSummary {
        let (text, hash) = canonical(predicate);
        GrantSummary {
            grant_id: Digest::new(GRANT).unwrap(),
            beneficiary: Principal::new("uid:1000").unwrap(),
            granted_by: Principal::new("uid:2001").unwrap(),
            channel: Channel::ApproverEndpoint,
            assurance: Assurance::A2,
            agent_profile: Label::new("operator").unwrap(),
            agent_profile_revision: Revision::new(1).unwrap(),
            workspace_id: Label::new("ws").unwrap(),
            rule_id: Label::new("approve-fixture-shape").unwrap(),
            scope: Label::new("executable_and_argv").unwrap(),
            predicate_schema: Label::new("direwolf.standing_grant.predicate.v1").unwrap(),
            predicate_sha256: Digest::new(hash).unwrap(),
            predicate: PredicateText::new(text).unwrap(),
            max_taint: TaintCeiling::None,
            interactive_only: false,
            created_ms: Millis::new(1_000).unwrap(),
            not_after_ms: Millis::new(1_000 + 86_400_000).unwrap(),
            max_uses_total: Uses::new(5),
            max_uses_per_day: None,
            uses: Uses::new(1).unwrap(),
            uses_today: Uses::new(1).unwrap(),
            state,
            policy: PolicyStatus::Current,
            usable: false,
        }
    }

    const PREDICATE: &str = r#"{"schema":"direwolf.standing_grant.predicate.v1","scope":{"kind":"executable_and_argv","argv":[["--check"]]}}"#;

    fn listing(grants: Vec<GrantSummary>) -> Response {
        let total = u16::try_from(grants.len()).unwrap();
        Response::grants_listed(
            GrantCount::new(total).unwrap(),
            GrantSummaries::new(grants).unwrap(),
            Millis::new(2_000).unwrap(),
        )
    }

    fn grant_id() -> Digest {
        Digest::new(GRANT).unwrap()
    }

    #[test]
    fn a_grant_creation_is_asked_refused_and_nothing_is_offered() {
        let mut endpoint = Endpoint::new(vec![Script::Answer(Response::Refused(
            RefusalCode::AssuranceUnavailable,
        ))]);
        let mut out = Vec::new();
        let exit = super::super::grant::create(&endpoint.socket, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(exit, EXIT_NOTHING, "{text}");
        assert!(
            text.contains("A2") && text.contains("Nothing was created"),
            "{text}"
        );
        assert!(!text.contains("type"), "no confirmation is offered: {text}");
        assert_eq!(endpoint.seen(), [Request::GrantCreate]);
        // An endpoint that answers anything else is not believed.
        let mut endpoint = Endpoint::new(vec![Script::Answer(listing(Vec::new()))]);
        let mut out = Vec::new();
        assert_eq!(
            super::super::grant::create(&endpoint.socket, &mut out),
            EXIT_NOTHING
        );
        assert!(String::from_utf8(out).unwrap().contains("created nothing"));
        assert_eq!(endpoint.seen(), [Request::GrantCreate]);
    }

    #[test]
    fn a_grant_listing_is_escaped_and_its_predicate_shown_only_verified() {
        let good = grant_summary(PREDICATE, GrantState::Open);
        let mut hostile = grant_summary(PREDICATE, GrantState::Revoked);
        hostile.predicate = PredicateText::new("\u{1b}[2J\u{202e}{\"x\":1}").unwrap();
        // Strict JSON with its own digest, but not canonical: refused by the
        // canonical-form check alone.
        let spaced = "{ \"x\": 1 }";
        let mut uncanonical = grant_summary(PREDICATE, GrantState::Expired);
        uncanonical.predicate = PredicateText::new(spaced).unwrap();
        uncanonical.predicate_sha256 =
            Digest::new(super::super::hex(&sha2::Sha256::digest(spaced.as_bytes()))).unwrap();
        // Canonical, but not the text the authority's digest names: refused by
        // the digest check alone.
        let mut mismatched = grant_summary(PREDICATE, GrantState::PolicyInvalidated);
        mismatched.predicate_sha256 = Digest::new("d".repeat(64)).unwrap();
        let shown = vec![good, hostile, uncanonical, mismatched];
        let mut endpoint = Endpoint::new(vec![Script::Answer(listing(shown))]);
        let mut out = Vec::new();
        let exit = super::super::grant::list(&endpoint.socket, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(exit, EXIT_OK, "{text}");
        assert_eq!(endpoint.seen(), [Request::GrantList]);
        assert!(text.contains("4 standing grant(s) you created"), "{text}");
        assert!(text.contains("executable_and_argv"), "{text}");
        for why in [
            "WARNING: the predicate is not strict JSON",
            "WARNING: the predicate is not in its canonical form",
            "WARNING: the predicate does not hash to the digest the authority named",
        ] {
            assert_eq!(text.matches(why).count(), 1, "{why}: {text}");
        }
        assert_eq!(text.matches("WARNING").count(), 3, "{text}");
        assert!(text.contains("usable    no"), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "a control character reached the terminal: {text:?}"
        );
        // An empty registry lists as empty.
        let mut endpoint = Endpoint::new(vec![Script::Answer(listing(Vec::new()))]);
        let mut out = Vec::new();
        assert_eq!(
            super::super::grant::list(&endpoint.socket, &mut out),
            EXIT_OK
        );
        assert!(String::from_utf8(out).unwrap().contains("(none)"));
        let _ = endpoint.seen();
    }

    fn revoking_grant(
        listed: Response,
        then: Vec<Script>,
        typed: Typed,
    ) -> (u8, String, Vec<Request>) {
        let mut script = vec![Script::Answer(listed)];
        script.extend(then);
        let mut endpoint = Endpoint::new(script);
        let mut out = Vec::new();
        let exit = super::super::grant::revoke(&endpoint.socket, &grant_id(), &mut out, |_| typed);
        let text = String::from_utf8(out).unwrap();
        (exit, text, endpoint.seen())
    }

    #[test]
    fn a_deliberate_grant_revocation_sends_the_shown_grant_and_predicate_and_nothing_else() {
        let shown = grant_summary(PREDICATE, GrantState::Open);
        let predicate = shown.predicate_sha256.clone();
        let answer = Response::grant_revoked(grant_id(), Uses::new(1).unwrap());
        let (exit, text, seen) = revoking_grant(
            listing(vec![shown]),
            vec![Script::Answer(answer)],
            Typed::Line(format!("revoke {}\n", &GRANT[..8])),
        );
        assert_eq!(exit, EXIT_OK, "{text}");
        assert_eq!(
            seen,
            [
                Request::GrantList,
                Request::GrantRevoke {
                    grant_id: grant_id(),
                    predicate_sha256: predicate,
                }
            ]
        );
        assert!(text.contains("can never be used again"), "{text}");
    }

    #[test]
    fn every_failure_to_revoke_a_grant_deliberately_sends_nothing() {
        for (name, typed) in [
            ("empty input", Typed::Line("\n".to_owned())),
            ("end of input", Typed::Closed),
            ("timed out", Typed::TimedOut),
            ("a yes", Typed::Line("yes\n".to_owned())),
            (
                "the wrong code",
                Typed::Line("revoke 00000000\n".to_owned()),
            ),
            (
                "an approval's words",
                Typed::Line(format!("approve {}\n", &GRANT[..8])),
            ),
        ] {
            let shown = grant_summary(PREDICATE, GrantState::Open);
            let (exit, text, seen) = revoking_grant(listing(vec![shown]), Vec::new(), typed);
            assert_eq!(exit, EXIT_NOTHING, "{name}: {text}");
            assert_eq!(seen, [Request::GrantList], "{name} sent a revocation");
        }
        // An ended grant, or one not among this approver's, is not offered.
        for state in [
            GrantState::Revoked,
            GrantState::Expired,
            GrantState::PolicyInvalidated,
        ] {
            let shown = grant_summary(PREDICATE, state);
            let (exit, text, seen) = revoking_grant(
                listing(vec![shown]),
                Vec::new(),
                Typed::Line(format!("revoke {}\n", &GRANT[..8])),
            );
            assert_eq!(exit, EXIT_NOTHING, "{text}");
            assert_eq!(seen, [Request::GrantList]);
        }
        let (exit, text, seen) = revoking_grant(
            listing(Vec::new()),
            Vec::new(),
            Typed::Line(format!("revoke {}\n", &GRANT[..8])),
        );
        assert_eq!(exit, EXIT_NOTHING, "{text}");
        assert!(text.contains("only its grantor"), "{text}");
        assert_eq!(seen, [Request::GrantList]);
    }

    #[test]
    fn a_refused_or_lost_grant_revocation_is_never_reported_as_one() {
        let typed = || Typed::Line(format!("revoke {}\n", &GRANT[..8]));
        let (exit, text, _) = revoking_grant(
            listing(vec![grant_summary(PREDICATE, GrantState::Open)]),
            vec![Script::Answer(Response::Refused(RefusalCode::NotGrantor))],
            typed(),
        );
        assert_eq!(exit, EXIT_NOTHING, "{text}");
        assert!(!text.contains("Revoked:"), "{text}");
        let (exit, text, seen) = revoking_grant(
            listing(vec![grant_summary(PREDICATE, GrantState::Open)]),
            vec![Script::Close],
            typed(),
        );
        assert_eq!(exit, EXIT_UNKNOWN, "{text}");
        assert_eq!(seen.len(), 2, "the revocation was sent once");
        assert!(text.contains("may be recorded"), "{text}");
        assert!(!text.contains("Revoked:"), "{text}");
    }

    #[test]
    fn an_endpoint_that_will_not_answer_sends_the_client_away_with_nothing() {
        let socket = std::env::temp_dir().join(format!("dw-absent-{}.sock", std::process::id()));
        let mut out = Vec::new();
        let exit = review(&socket, &id(), &mut out, |_| {
            panic!("asked for a decision with nothing shown")
        });
        assert_eq!(exit, EXIT_NOTHING);
        assert!(String::from_utf8(out).unwrap().contains("cannot reach"));
    }
}
