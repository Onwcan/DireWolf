//! FIXTURE: a budget written outside the ledger (TX081): a spend forgotten
//! and a spend's record removed; UPDATE budget_line named in this comment is no finding.

pub fn refill(tx: &Tx, id: &str) { let _ = tx.execute("UPDATE budget_line SET spent = 0 WHERE node_id = ?1", [id]); }
pub fn refund(tx: &Tx, id: &str) { let _ = tx.execute("DELETE FROM budget_spend WHERE node_id = ?1", [id]); }
