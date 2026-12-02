//! FIXTURE: the operator's stop taken outside `server/signals.rs` (TX043,
//! TX075): a second signal mask and wait in the authority's server.

pub fn wait_for_stop() {
    let mut set = nix::sys::signal::SigSet::empty();
    set.add(nix::sys::signal::Signal::SIGTERM);
    let _ = set.thread_block();
    let _ = set.wait();
}
