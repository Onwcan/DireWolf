//! FIXTURE: the server revoking past the registry (TX073), under a revoker a
//! request named (TX070), and ending the approval itself (TX068);
//! revoke_granted named in this comment is no finding.

pub fn revoke(w: &mut Work, r: &Claim) { let _ = revoke_granted(w, ApproverPrincipal::kernel_reported(r.revoker), r); }
pub fn force(tx: &Tx, id: &str) { let _ = tx.execute("UPDATE approval SET state = 'REVOKED' WHERE approval_id = ?1", [id]); }
