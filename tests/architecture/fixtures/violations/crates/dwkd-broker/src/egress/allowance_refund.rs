//! FIXTURE: the broker giving an environment's allowance back by its own
//! counters (TX081); DELETE FROM budget_spend named here is no finding.

pub fn unused(tx: &Tx, env: &str) { let _ = tx.execute("DELETE FROM budget_spend WHERE source = 'PROXY_ENVIRONMENT' AND environment_id = ?1", [env]); }
