//! `direwolf grant` -- standing grants at the approver endpoint (M6.4,
//! ADR-0084, Proposed).
//!
//! ```text
//! direwolf grant list   --socket <PATH>
//! direwolf grant revoke --socket <PATH> <GRANT_ID>
//! direwolf grant create --socket <PATH>
//! ```
//!
//! The same trusted client as `direwolf approve`, on the same endpoint, run
//! as one of the operator's approver uids; one request per connection.
//!
//! * `list` shows the standing grants this approver created, every value
//!   escaped, each predicate checked to be canonical and to hash to the
//!   digest the authority named.
//! * `revoke` finds the grant in that listing, shows it, and revokes it only
//!   on a typed `revoke <code>` -- the first eight characters of the grant's
//!   id -- at an interactive terminal. Its uses already spent stand.
//! * `create` asks the authority, which refuses: **creating a standing grant
//!   is an A2 act** (ADR-0078 §1), a person's presence verified by the
//!   authority, and no presence factor exists. Nothing is created, and this
//!   program offers no confirmation that could look like one: a typed line,
//!   a flag or a configuration file is not A2.

use std::io::Write;

use dwk_proto::approverp::{
    self, Digest, GrantState, GrantSummary, PolicyStatus, RefusalCode, Request, Response,
};
use dwk_proto::json::{self, ParseOptions};
use sha2::Digest as _;

use super::{
    EXIT_NOTHING, EXIT_OK, EXIT_UNKNOWN, EXIT_USAGE, Exchanged, Typed, exchange, hex, read_line,
    refusal_text, render, say, seconds,
};

const USAGE: &str = "\
direwolf grant - standing grants at the approver endpoint (ADR-0084)

USAGE:
    direwolf grant list   --socket <PATH>
    direwolf grant revoke --socket <PATH> <GRANT_ID>
    direwolf grant create --socket <PATH>

Run it as one of the operator's approver uids (dwkd-authority serve
--approver-uid). It talks only to the approver endpoint (--approver-socket).

    list     the standing grants you created, with their predicates, limits,
             uses and state
    revoke   show one of your grants, then revoke it: type `revoke <code>`,
             with the grant's code shown. Its uses already spent stand; it
             can never be used again. Needs an interactive terminal.
    create   ask the authority to create a standing grant. It refuses:
             creating one is an A2 act -- a person's presence verified by
             the authority -- and no presence factor exists. Nothing is
             created.
";

/// A parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GrantCommand {
    List,
    Revoke(Digest),
    Create,
}

/// `direwolf grant ...`.
pub(crate) fn run(args: &[&str]) -> u8 {
    match args {
        [] | ["-h" | "--help" | "help"] => {
            print!("{USAGE}");
            EXIT_OK
        }
        [command, rest @ ..] => match parse(command, rest) {
            Ok((socket, command)) => execute(&socket, &command),
            Err(why) => {
                eprintln!("direwolf grant: {why}\n\n{USAGE}");
                EXIT_USAGE
            }
        },
    }
}

pub(super) fn parse(
    command: &str,
    rest: &[&str],
) -> Result<(std::path::PathBuf, GrantCommand), String> {
    let mut socket = None;
    let mut positional = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match *word {
            "--socket" => {
                let Some(path) = words.next() else {
                    return Err("--socket needs a path".to_owned());
                };
                if socket.replace(std::path::PathBuf::from(path)).is_some() {
                    return Err("--socket is given twice".to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown option {}: no option creates, widens or revokes a grant without \
                     asking",
                    render::escape(flag).text
                ));
            }
            other => positional.push(other),
        }
    }
    let socket = socket.ok_or("--socket <PATH> is required: the approver endpoint's socket")?;
    if !socket.is_absolute() {
        return Err("--socket must be an absolute path".to_owned());
    }
    let command = match (command, positional.as_slice()) {
        ("list", []) => GrantCommand::List,
        ("create", []) => GrantCommand::Create,
        ("revoke", [id]) => GrantCommand::Revoke(Digest::new(*id).ok_or_else(|| {
            format!(
                "{} is not a grant id: 64 lowercase hexadecimal characters",
                render::escape(id).text
            )
        })?),
        ("list" | "create", _) => {
            return Err(format!(
                "{command} takes no argument: a grant is never described on this command line"
            ));
        }
        ("revoke", _) => return Err("exactly one grant id is needed".to_owned()),
        (other, _) => {
            return Err(format!("unknown command {}", render::escape(other).text));
        }
    };
    Ok((socket, command))
}

fn execute(socket: &std::path::Path, command: &GrantCommand) -> u8 {
    let mut out = std::io::stdout();
    match command {
        GrantCommand::List => list(socket, &mut out),
        GrantCommand::Create => create(socket, &mut out),
        GrantCommand::Revoke(id) => {
            use std::io::IsTerminal as _;
            if !std::io::stdin().is_terminal() {
                eprintln!(
                    "direwolf grant: revoke needs an interactive terminal on its input; nothing \
                     was revoked"
                );
                return EXIT_NOTHING;
            }
            revoke(socket, id, &mut out, read_line)
        }
    }
}

/// Why a listed grant's predicate cannot be shown, if it cannot: not strict
/// JSON, not canonical, or not hashing to the digest the authority named.
fn verify_predicate(grant: &GrantSummary) -> Result<(), String> {
    let text = grant.predicate.as_str();
    let value = json::parse(text.as_bytes(), ParseOptions::dwkp())
        .map_err(|_| "the predicate is not strict JSON".to_owned())?;
    if json::to_canonical_bytes(&value) != text.as_bytes() {
        return Err("the predicate is not in its canonical form".to_owned());
    }
    if hex(&sha2::Sha256::digest(text.as_bytes())) != grant.predicate_sha256.as_str() {
        return Err("the predicate does not hash to the digest the authority named".to_owned());
    }
    Ok(())
}

/// One grant, as lines: every value the authority's, escaped.
fn render_grant(grant: &GrantSummary, now_ms: u64) -> Vec<String> {
    let e = |value: &str| render::escape(value).text;
    let limit = |value: Option<approverp::Uses>, what: &str| {
        value.map_or_else(
            || format!("no {what} limit"),
            |n| format!("{} {what}", n.get()),
        )
    };
    let life = grant.not_after_ms.get().saturating_sub(now_ms);
    let mut lines = vec![
        format!("  grant {}", grant.grant_id.as_str()),
        format!(
            "    for       {} running {}@{} in workspace {}",
            grant.beneficiary.as_str(),
            e(grant.agent_profile.as_str()),
            grant.agent_profile_revision.get(),
            e(grant.workspace_id.as_str())
        ),
        format!(
            "    created   by {} at {}, verified {} on {}",
            grant.granted_by.as_str(),
            grant.created_ms.get(),
            grant.assurance.as_str(),
            grant.channel.as_str()
        ),
        format!(
            "    answers   rule \"{}\", scope {}",
            e(grant.rule_id.as_str()),
            e(grant.scope.as_str())
        ),
        format!("    predicate {}", grant.predicate_sha256.as_str()),
    ];
    match verify_predicate(grant) {
        Ok(()) => lines.push(format!("      {}", e(grant.predicate.as_str()))),
        Err(why) => lines.push(format!("      WARNING: {why}. The predicate is not shown.")),
    }
    lines.push(format!(
        "    uses      {} spent, {} today; {}, {}",
        grant.uses.get(),
        grant.uses_today.get(),
        limit(grant.max_uses_total, "in all"),
        limit(grant.max_uses_per_day, "a day")
    ));
    lines.push(format!(
        "    runs      taint at most {}{}",
        grant.max_taint.as_str(),
        if grant.interactive_only {
            ", interactive runs only"
        } else {
            ""
        }
    ));
    lines.push(format!(
        "    state     {}; policy {}; life ends in {}s",
        grant.state.as_str(),
        match grant.policy {
            PolicyStatus::Current => "current",
            PolicyStatus::Fenced => "changed since (fenced)",
        },
        seconds(life)
    ));
    lines.push(format!(
        "    usable    {}",
        if grant.usable {
            "yes"
        } else {
            "no -- this authority cannot honour it now (no verified presence factor exists, \
             or it has ended)"
        }
    ));
    lines
}

pub(super) fn list(socket: &std::path::Path, out: &mut dyn Write) -> u8 {
    match exchange(socket, &Request::GrantList) {
        Exchanged::Answer(Response::GrantListed(listed)) => {
            say(
                out,
                &format!(
                    "{} standing grant(s) you created; {} shown, oldest first.",
                    listed.total.get(),
                    listed.grants.len()
                ),
            );
            for grant in listed.grants.iter() {
                for line in render_grant(grant, listed.now_ms.get()) {
                    say(out, &line);
                }
            }
            if listed.grants.is_empty() {
                say(out, "  (none)");
            }
            EXIT_OK
        }
        Exchanged::Answer(Response::Refused(code)) => {
            say(out, &format!("refused: {}", refusal_text(code)));
            EXIT_NOTHING
        }
        Exchanged::Answer(_) => {
            say(
                out,
                "the endpoint answered with something other than a listing",
            );
            EXIT_NOTHING
        }
        Exchanged::Unsent(why) | Exchanged::Lost(why) => {
            say(out, &format!("direwolf grant: {why}"));
            EXIT_NOTHING
        }
    }
}

pub(super) fn create(socket: &std::path::Path, out: &mut dyn Write) -> u8 {
    match exchange(socket, &Request::GrantCreate) {
        Exchanged::Answer(Response::Refused(RefusalCode::AssuranceUnavailable)) => {
            say(
                out,
                "Refused: creating a standing grant is an A2 act -- a person's presence, verified \
                 by the authority over what the grant would cover -- and this authority has no \
                 presence factor. Nothing was created.",
            );
            EXIT_NOTHING
        }
        Exchanged::Answer(Response::Refused(RefusalCode::MalformedRequest)) => {
            say(
                out,
                "Refused: the endpoint could not read the request -- an authority older than \
                 `grant.create` answers so. Nothing was created.",
            );
            EXIT_NOTHING
        }
        Exchanged::Answer(Response::Refused(code)) => {
            say(
                out,
                &format!("Refused: {}. Nothing was created.", refusal_text(code)),
            );
            EXIT_NOTHING
        }
        Exchanged::Answer(_) => {
            say(
                out,
                "The endpoint answered a creation with something other than a refusal: this \
                 client does not trust it, and created nothing.",
            );
            EXIT_NOTHING
        }
        Exchanged::Unsent(why) | Exchanged::Lost(why) => {
            say(out, &format!("direwolf grant: {why}; nothing was created"));
            EXIT_NOTHING
        }
    }
}

/// Whether a typed line revokes: exactly `revoke <code>`, where `code` is
/// the start of the grant id shown.
fn interpret(line: &str, code: &str) -> bool {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line).trim();
    !code.is_empty() && line == format!("revoke {code}")
}

/// Find a grant in this approver's listing, show it, ask for one typed line
/// through `typed`, and send the revocation it names, if it names one.
pub(super) fn revoke(
    socket: &std::path::Path,
    id: &Digest,
    out: &mut dyn Write,
    typed: impl FnOnce(std::time::Duration) -> Typed,
) -> u8 {
    let listed = match exchange(socket, &Request::GrantList) {
        Exchanged::Answer(Response::GrantListed(listed)) => listed,
        Exchanged::Answer(Response::Refused(code)) => {
            say(
                out,
                &format!("refused: {}; nothing was revoked", refusal_text(code)),
            );
            return EXIT_NOTHING;
        }
        Exchanged::Answer(_) => {
            say(
                out,
                "the endpoint answered with something other than a listing; nothing was revoked",
            );
            return EXIT_NOTHING;
        }
        Exchanged::Unsent(why) | Exchanged::Lost(why) => {
            say(out, &format!("direwolf grant: {why}; nothing was revoked"));
            return EXIT_NOTHING;
        }
    };
    let Some(grant) = listed.grants.iter().find(|g| g.grant_id == *id).cloned() else {
        say(
            out,
            "That grant is not among the grants you created that the authority listed: only its \
             grantor can revoke it. Nothing was sent.",
        );
        return EXIT_NOTHING;
    };
    for line in render_grant(&grant, listed.now_ms.get()) {
        say(out, &line);
    }
    say(out, "");
    say(out, "== REVOCATION ==");
    if grant.state != GrantState::Open {
        say(
            out,
            &format!(
                "  This grant has already ended ({}): it ends once; nothing was sent.",
                grant.state.as_str()
            ),
        );
        return EXIT_NOTHING;
    }
    let code = grant
        .grant_id
        .as_str()
        .get(..8)
        .unwrap_or_default()
        .to_owned();
    say(
        out,
        &format!(
            "  Revoking ends grant {}: it can never be used again; its {} uses spent stand.",
            grant.grant_id.as_str(),
            grant.uses.get()
        ),
    );
    say(out, &format!("  To revoke it, type:   revoke {code}"));
    say(out, "  Anything else, or nothing, revokes nothing.");
    let _ = write!(out, "> ");
    let _ = out.flush();
    match typed(super::MAX_WAIT) {
        Typed::Line(line) if interpret(&line, &code) => {}
        Typed::Line(_) => {
            say(out, "Not a revocation: nothing was revoked.");
            return EXIT_NOTHING;
        }
        Typed::Closed => {
            say(out, "");
            say(out, "The input ended: nothing was revoked.");
            return EXIT_NOTHING;
        }
        Typed::TimedOut => {
            say(out, "");
            say(out, "No answer in time: nothing was revoked.");
            return EXIT_NOTHING;
        }
    }
    let request = Request::GrantRevoke {
        grant_id: grant.grant_id.clone(),
        predicate_sha256: grant.predicate_sha256.clone(),
    };
    match exchange(socket, &request) {
        Exchanged::Answer(Response::GrantRevoked(revoked))
            if revoked.grant_id == grant.grant_id =>
        {
            say(
                out,
                &format!(
                    "Revoked: grant {} can never be used again; {} uses were spent before it and \
                     stand.",
                    revoked.grant_id.as_str(),
                    revoked.uses.get()
                ),
            );
            EXIT_OK
        }
        Exchanged::Answer(Response::Refused(code)) => {
            say(
                out,
                &format!("Refused: {}. Nothing was revoked.", refusal_text(code)),
            );
            EXIT_NOTHING
        }
        Exchanged::Answer(_) => {
            say(
                out,
                "The endpoint answered with something other than this revocation: its outcome is \
                 unknown. Read it back with `direwolf grant list`.",
            );
            EXIT_UNKNOWN
        }
        Exchanged::Unsent(why) => {
            say(
                out,
                &format!("Nothing was sent ({why}): nothing was revoked."),
            );
            EXIT_NOTHING
        }
        Exchanged::Lost(why) => {
            say(
                out,
                &format!(
                    "The revocation was sent and its answer lost ({why}): it may be recorded. \
                     Read it back with `direwolf grant list`; a grant is revoked once."
                ),
            );
            EXIT_UNKNOWN
        }
    }
}
