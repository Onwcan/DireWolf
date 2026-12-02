//! The operator's stop (M6.3.2, [ADR-0083], Proposed): `SIGTERM` and
//! `SIGINT` ask `serve` to stop in order. Linux only, as the server is.
//!
//! There is no signal handler. Both signals are blocked in the thread that
//! starts the server, before it starts any other, so every server thread
//! inherits the mask and neither signal can interrupt one of them -- nor end
//! the process -- while it serves. One thread of its own takes a pending one
//! with `sigwait` (`nix`'s `SigSet::wait`, safe), as ordinary code, and then
//! asks the server to stop -- the stop flag first -- says so, with a write
//! that cannot panic, so a closed stderr can never cost the stop, and wakes
//! each accept loop with a connection. All the thread does is here, and
//! nothing here touches the store, the audit log, a lock of the server's or a
//! peer (TX075, TX076): the stop itself is the server's (`settle`, `mod.rs`).
//!
//! The thread takes one signal and ends: a second `SIGTERM` stays pending
//! and changes nothing, because the stop is bounded by its own deadline.
//! `SIGKILL` is the operator's way to end the process where it stands, as
//! before. A start interrupted before [`block`] ends as it always did.
//!
//! [ADR-0083]: ../../../../../docs/adr/0083-the-authoritys-orderly-stop.md

use std::path::PathBuf;
use std::sync::Arc;

use nix::sys::signal::{SigSet, Signal};

use super::worker::Shutdown;

/// The operator's stop signals, blocked in this thread.
#[derive(Debug)]
pub(super) struct OperatorStop {
    signals: SigSet,
}

/// Block `SIGTERM` and `SIGINT` in the calling thread -- and so in every
/// thread it starts afterwards.
///
/// # Errors
///
/// The kernel refused the mask: the server does not start.
pub(super) fn block() -> Result<OperatorStop, String> {
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals
        .thread_block()
        .map_err(|errno| format!("blocking SIGTERM and SIGINT: {errno}"))?;
    Ok(OperatorStop { signals })
}

/// Start the one thread that takes the operator's stop: when `SIGTERM` or
/// `SIGINT` arrives it asks `shutdown` to stop, wakes each accept loop at
/// `sockets`, says which signal it took, and ends.
///
/// # Errors
///
/// The thread could not be started.
pub(super) fn on_stop(
    operator: &OperatorStop,
    shutdown: Arc<Shutdown>,
    sockets: Vec<PathBuf>,
) -> std::io::Result<()> {
    let signals = operator.signals;
    std::thread::Builder::new()
        .name("dwkd-authority-signals".to_owned())
        .spawn(move || {
            // `sigwait` fails only for a set it cannot wait on, which this
            // one is not; were it to, the thread ends and the signals stay
            // blocked -- `SIGKILL` still ends the process.
            if let Ok(signal) = signals.wait() {
                // The stop first; the line before the accept loops wake, so
                // it is said before the stop can finish -- and `log` cannot
                // panic, so saying it can never cost the stop.
                shutdown.request_stop();
                super::log(&format!(
                    "{}: stopping in order -- no new operation is admitted; the transport \
                     records already queued are written, then the final counts (ADR-0083)",
                    signal.as_str()
                ));
                for socket in &sockets {
                    let _ = std::os::unix::net::UnixStream::connect(socket);
                }
            }
        })
        .map(drop)
}

#[cfg(test)]
mod tests {
    use nix::sys::signal::{SigSet, Signal};

    /// The set is exactly the operator's two stop signals: not `SIGKILL`
    /// (which no process can block), not `SIGHUP` or `SIGQUIT`, which keep
    /// their default.
    #[test]
    fn the_operator_stop_is_sigterm_and_sigint_alone() {
        // Blocking in a thread of its own leaves the test harness's mask
        // as it was.
        let blocked = std::thread::spawn(|| super::block().map(|stop| stop.signals)).join();
        assert!(
            matches!(blocked, Ok(Ok(_))),
            "the signals could not be blocked"
        );
        let Ok(Ok(set)) = blocked else { return };
        assert!(set.contains(Signal::SIGTERM));
        assert!(set.contains(Signal::SIGINT));
        for other in [
            Signal::SIGHUP,
            Signal::SIGQUIT,
            Signal::SIGPIPE,
            Signal::SIGUSR1,
        ] {
            assert!(!set.contains(other), "{other} keeps its default");
        }
        let mut expected = SigSet::empty();
        expected.add(Signal::SIGTERM);
        expected.add(Signal::SIGINT);
        assert_eq!(set, expected);
    }
}
