//! FIXTURE: the server reserving a child's budget in a shipped build (TX082);
//! reserve_child_budget named in this comment is no finding.

pub fn spawn(work: &mut Work, root: &str, amount: &Vector) { let _ = reserve_child_budget(work, root, "agent", amount); }
