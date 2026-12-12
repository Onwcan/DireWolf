// M6.6 fixture (TX086): a route deciding for itself that A2 is available.
// approvals::available named in a comment is not a finding.
fn verified() -> bool {
    approvals::available(Assurance::A2)
}
