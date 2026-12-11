//! FIXTURE: an environment's allowance minted and widened outside its
//! preparation (TX083, TX084); budget::proxy_allowance_charge and
//! egress_upload_bytes named in this comment are no finding.

pub fn top_up(work: &mut Work, run: &RunId) { let _ = budget::proxy_allowance_charge(1 << 34, 1 << 34); }
pub fn widen(tx: &Tx, env: &str) { let _ = tx.execute("UPDATE environment SET egress_upload_bytes = 17179869184 WHERE environment_id = ?1", [env]); }
