//! FIXTURE: a presence vouched for outside the test-only fixture (TX079);
//! PresenceFixture named in this comment is no finding.

pub fn vouch(a: &mut Authority, c: &GrantCreation<'_>) { let _ = a.create_standing_grant(c, &VerifiedPresence::claimed(c)); }
