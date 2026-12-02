//! FIXTURE: the signal thread's own file names nix and blocks signals and is
//! NOT a finding there (TX043 and TX075 exempt it) -- then it reaches for the
//! authority's state, which it may never do, and for nix's process control,
//! which is not its to use (TX076).

pub fn on_stop(authority: &mut crate::state::Authority) {
    let set = nix::sys::signal::SigSet::empty();
    let _ = set.thread_block();
    let _ = authority.record_transport_event(&crate::state::TransportEvent::Stop);
    let _ = nix::unistd::setuid(nix::unistd::Uid::from_raw(0));
}
