// M6.6 fixture (TX087): the host route spending an approval it could
// never have verified. approvals::consider in a comment is not a finding.
fn launch() {
    let considered = approvals::consider(work, &plan);
}
