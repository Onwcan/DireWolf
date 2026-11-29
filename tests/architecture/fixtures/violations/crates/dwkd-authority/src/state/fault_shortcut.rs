//! FIXTURE: a run's repetition fault recorded, and erased, outside the
//! registry and past ADR-0064's ending section (TX072); INSERT INTO run_fault
//! named in this comment is no finding.

pub fn fault(tx: &Tx, run: &str) { let _ = tx.execute("INSERT INTO run_fault (run_id) VALUES (?1)", [run]); }
pub fn forget(tx: &Tx) { let _ = tx.execute("DELETE FROM run_fault", []); }
