//! FIXTURE: a second root allocated, and a charge made, with no admission and
//! no intent (TX083); budget::allocate_root named in this comment is no finding.

pub fn top_up(work: &mut Work, run: &RunId, more: &Vector) { let _ = budget::allocate_root(work, run, more); }
use super::budget::{fits, Vector};
