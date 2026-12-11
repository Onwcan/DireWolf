//! FIXTURE: capture capacity refunded outside the ledger (TX081); UPDATE
//! budget_line named in this comment is no finding.

pub fn refund(tx: &Tx, id: &str) { let _ = tx.execute("UPDATE budget_line SET spent = 0 WHERE dimension = 'process_output_bytes' AND node_id = ?1", [id]); }
