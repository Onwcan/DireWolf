// M6.6 fixture (TX088): a sandboxed launch that falls back to the host route
// when its environment fails. process_invoke in a comment is not a finding.
fn on_unusable_environment() {
    let reply = authority.process_invoke(&caller, &session, &run, epoch, &request);
}
