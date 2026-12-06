//! FIXTURE: a cover made outside a test build's registry (TX078), and a
//! context said to hold one; from_verified_grant named here is no finding.

pub fn cover(c: PolicyContext, a: CanonicalAction, r: RuleId) -> PolicyContext { c.with_standing_grant(GrantCover::from_verified_grant(a, r, String::new())) }
pub fn held(c: GrantCover) -> StandingGrantState { StandingGrantState::Covered(Box::new(c)) }
