//! FIXTURE: the server revoking a standing grant past the registry (TX080);
//! revoke_standing_grant named in this comment is no finding.

pub fn revoke(w: &mut Work, id: &str) { let _ = revoke_standing_grant(w, "uid:0", id, "", None); }
