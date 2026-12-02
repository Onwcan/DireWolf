//! `dwkd-authority` — the DireWolf authority daemon. **It decides.**
//!
//! # What this process is
//!
//! The trusted computing base. It owns the Request Canonicaliser, the Policy
//! Engine, the Capability Broker, the Approval Registry, the Budget Ledger,
//! the Secret Broker and the Audit Log. It holds `kernel.db`, `audit.log`, the
//! capability-token MAC key and secret material ([ADR-0018]).
//!
//! It is the only process the cognition runtime is permitted to address, and
//! the DWKP server is the only way in ([ADR-0000]).
//!
//! # What this process must never acquire
//!
//! No HTTP client, no TLS stack, no container client, and no parser for
//! attacker-chosen content — no HTML extraction, no provider-response JSON, no
//! MIME sniffing. Those live in `dwkd-broker`, in an address space holding no
//! credentials and no key. That division is the reason the dependency-set claim
//! in [ADR-0019] is true rather than aspirational, so adding a dependency here
//! requires a note on that ADR and a reviewer other than the author.
//!
//! # Status: M3 — the authority serves DWKP; nothing is executed yet
//!
//! `dwkd-authority serve` (M3e) is the DWKP server: a Unix-domain socket whose
//! peers are identified by the kernel (`SO_PEERCRED`), admitted only if the
//! operator listed their uid, given one fresh lease holder per connection, and
//! required to handshake before anything else. Behind it are the library
//! halves — the capability lattice (M3b), the policy engine (M3c) and the
//! durable state (M3d) — which the server calls and never duplicates
//! ([ADR-0041]). **Linux only**: macOS and native Windows have no peer
//! credential this build can read safely, and `serve` refuses there before
//! touching a file.
//!
//! What the authority still does **not** do: execute anything, canonicalise a
//! filesystem resource, answer `ToolInvoke` or `CanonicalPreview` (both
//! reserved until M4), hold approvals (M6) or call a model provider (M7).
//!
//! One operator tool is here too, because it is read-only and needs no socket:
//! `verify-audit`, which checks `audit.log`'s hash chain and compares it with
//! `kernel.db`'s record of it. It opens both for reading only, and it works on
//! every platform.
//!
//! [ADR-0000]: ../../../docs/adr/0000-authority-plane-separation.md
//! [ADR-0018]: ../../../docs/adr/0018-authority-broker-split.md
//! [ADR-0019]: ../../../docs/adr/0019-language-rationale-v2.md
//! [ADR-0041]: ../../../docs/adr/0041-m3e-authenticated-dwkp-transport.md

// Pedantic lints on the security crates, per docs/LANGUAGE_SELECTION.md §7.
#![warn(clippy::pedantic)]

use std::path::Path;
use std::process::ExitCode;

use dwkd_authority::server::{self, SERVE_USAGE, ServeError, Stopped};
use dwkd_authority::state::{AUDIT_LOG, KERNEL_DB, verify_audit_against_store, verify_audit_log};

// The library's dependencies, which this binary reaches only through
// `dwkd_authority`: the policy loader's parser, the M3d storage and wire
// crates, and (Linux only) the peer-credential wrapper. Acknowledged rather
// than silenced with an `#[allow]`.
use dwk_proto as _;
#[cfg(target_os = "linux")]
use nix as _;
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

// Dev-only, and the binary's test target inherits the manifest edge without
// using it. Acknowledged rather than silenced with an `#[allow]`.
#[cfg(test)]
use proptest as _;

const NAME: &str = "dwkd-authority";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-V" | "--version") => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("-h" | "--help") => {
            print!("{}", help());
            ExitCode::SUCCESS
        }
        Some("verify-audit") => {
            if let Some([dir]) = args.get(1..) {
                verify_audit(Path::new(dir))
            } else {
                eprintln!("usage: {NAME} verify-audit <state-dir>");
                ExitCode::from(2)
            }
        }
        Some("serve") => serve(args.get(1..).unwrap_or_default()),
        _ => {
            eprint!("{}", help());
            ExitCode::from(2)
        }
    }
}

/// `serve`. Exit codes: 2 a usage error, 3 an unsupported platform, 1 the
/// server did not start, 4 it stopped because the store was poisoned -- even
/// during an orderly stop. On `SIGTERM` or `SIGINT` it stops in order
/// (ADR-0083): 0 when that stop was complete, 5 when it was not. It does not
/// return otherwise; `SIGKILL` ends it where it stands.
fn serve(args: &[String]) -> ExitCode {
    let config = match server::parse_serve_args(args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{NAME} serve: {error}");
            eprintln!("usage: {NAME} serve [flags]\n{SERVE_USAGE}");
            return ExitCode::from(2);
        }
    };
    match server::serve(&config) {
        Ok(stopped) => {
            let (code, line) = stopped_status(&stopped);
            eprintln!("{NAME}: {line}");
            ExitCode::from(code)
        }
        Err(error @ ServeError::Unsupported(_)) => {
            eprintln!("{NAME} serve: {error}");
            ExitCode::from(3)
        }
        Err(error) => {
            eprintln!("{NAME} serve: {error}");
            ExitCode::FAILURE
        }
    }
}

/// How a server that started and stopped exits, and what it says: 4 for a
/// poisoned store (whatever stop was asked for); for the operator's stop, 0
/// only if it was complete and 5 if it was not -- never 0 for a stop that
/// could not account for every queued transport record.
fn stopped_status(stopped: &Stopped) -> (u8, String) {
    match stopped {
        Stopped::Poisoned(reason) => (
            4,
            format!("stopped serving: the authority store is poisoned: {reason}"),
        ),
        Stopped::Requested(report) if report.complete() => (
            0,
            format!(
                "stopped serving on request: complete ({} final transport count(s), {} parked \
                 launch(es) left UNKNOWN)",
                report.final_counts, report.abandoned_launches
            ),
        ),
        Stopped::Requested(report) => (
            5,
            format!(
                "stopped serving on request: INCOMPLETE -- not every queued transport record \
                 could be accounted for within the stop's deadline ({report:?})"
            ),
        ),
    }
}

/// Verify `audit.log` in `dir`, alone and against `kernel.db`. Read-only.
fn verify_audit(dir: &Path) -> ExitCode {
    match verify_audit_log(&dir.join(AUDIT_LOG)) {
        Ok(summary) => println!(
            "audit.log: {} records, chain intact, head {}",
            summary.records, summary.head
        ),
        Err(fault) => {
            eprintln!("audit.log: FAILED: {fault}");
            return ExitCode::FAILURE;
        }
    }
    if !dir.join(KERNEL_DB).exists() {
        println!("kernel.db: absent; the log was verified on its own");
        return ExitCode::SUCCESS;
    }
    match verify_audit_against_store(dir) {
        Ok(comparison) => {
            println!(
                "kernel.db: head {}, flushed {}, pending {}",
                comparison.store_head,
                comparison.store_flushed,
                comparison.pending()
            );
            ExitCode::SUCCESS
        }
        Err(fault) => {
            eprintln!("kernel.db: FAILED: {fault}");
            ExitCode::FAILURE
        }
    }
}

fn help() -> String {
    format!(
        "{NAME} {} - the DireWolf authority daemon (decides)\n\
         \n\
         Owns policy, capabilities, approvals, budgets, secrets and audit.\n\
         The only process the cognition runtime may address.\n\
         \n\
         USAGE:\n    \
             {NAME} [-V | --version] [-h | --help]\n    \
             {NAME} serve [flags]               serve DWKP on a Unix-domain socket (Linux only)\n    \
             {NAME} verify-audit <state-dir>   read-only audit chain check\n\
         \n\
         SERVE FLAGS:\n{SERVE_USAGE}\
         \n\
         `serve` answers DWKP requests from peers whose kernel-reported uid the\n\
         operator listed: one fresh lease holder per connection, handshake first.\n\
         On macOS and Windows it refuses to start.\n\
         \n\
         See docs/ROADMAP.md for the current milestone and implementation status.\n",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::{NAME, help, stopped_status};
    use dwkd_authority::server::{StopReport, Stopped};
    use dwkd_authority::state::PoisonReason;

    #[test]
    fn m6_3_2_only_a_complete_stop_exits_zero() {
        let complete = StopReport {
            acceptors_ended: true,
            audit_closed: true,
            worker_finished: true,
            ..StopReport::default()
        };
        assert_eq!(stopped_status(&Stopped::Requested(complete)).0, 0);
        let incomplete = StopReport {
            unwritten: 1,
            ..complete
        };
        let (code, line) = stopped_status(&Stopped::Requested(incomplete));
        assert_eq!(code, 5);
        assert!(line.contains("INCOMPLETE"), "{line}");
        assert_eq!(
            stopped_status(&Stopped::Poisoned(PoisonReason::StorageIo)).0,
            4,
            "a poisoned store is never an orderly stop"
        );
    }

    #[test]
    fn help_names_the_component_and_what_it_does_now() {
        let h = help();
        assert!(h.contains(NAME));
        // No hard-coded milestone: it goes stale the day a milestone is
        // accepted. The roadmap is where status lives.
        assert!(
            !h.contains("STATUS") && !h.contains("milestone M"),
            "help must not hard-code a milestone"
        );
        assert!(
            h.contains("docs/ROADMAP.md"),
            "help must point at the roadmap for status"
        );
        assert!(
            h.contains("serve"),
            "help must describe the server that exists"
        );
        assert!(
            !h.contains("not implemented"),
            "help must not claim the server is missing"
        );
        assert!(
            h.contains("Linux only"),
            "help must state the platform limit"
        );
    }
}
