//! FIXTURE: a standing grant written outside the registry (TX077): reopened,
//! and a use refunded; UPDATE standing_grant named in this comment is no finding.

pub fn reopen(tx: &Tx, id: &str) { let _ = tx.execute("UPDATE standing_grant SET state = 'OPEN' WHERE grant_id = ?1", [id]); }
pub fn refund(tx: &Tx, id: &str) { let _ = tx.execute("DELETE FROM standing_grant_use WHERE grant_id = ?1", [id]); }
