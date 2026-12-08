//! M6.5 (ADR-0085, Proposed): the budget ledger's types -- units, vectors,
//! dimensions, the root's allocation and the charges -- on their own. The
//! ledger's store, routes, hierarchy, concurrency and crash recovery are
//! `budget_route_tests.rs`'s.
//!
//! Each `BUDGET-EVIDENCE` line is printed only after the assertions before
//! it held; `make budget-ledger-evidence` requires every case.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::{
    Dimension, Line, MAX_BUDGET_DEPTH, MAX_BUDGET_UNITS, MAX_NODES_PER_ROOT, MAX_OPEN_CHILDREN,
    Units, Vector, net_hop_charge, root_allocation, workload_charge,
};
use crate::sandbox::WorkloadBudget;
use crate::state::net_http::NetBudget;

fn budget_evidence(case: &str, level: &str, outcome: &str) {
    println!(
        "BUDGET-EVIDENCE {{\"suite\":\"authority-budget-ledger\",\"case\":\"{case}\",\"level\":\"{level}\",\"outcome\":\"{outcome}\",\"count\":1}}"
    );
}

/// Units: zero, one, the exact bound and one past it; an addition past the
/// bound and a subtraction below zero are `None`, never a wrap or a
/// saturation; a stored integer that is negative or past the bound is no
/// amount.
#[test]
fn units_are_bounded_and_their_arithmetic_is_checked() {
    let max = Units::new(MAX_BUDGET_UNITS).unwrap();
    assert_eq!(MAX_BUDGET_UNITS, (1u64 << 62) - 1);
    assert_eq!(Units::new(0), Some(Units::ZERO));
    assert_eq!(Units::new(1).map(Units::get), Some(1));
    assert_eq!(max.get(), MAX_BUDGET_UNITS);
    assert_eq!(Units::new(MAX_BUDGET_UNITS + 1), None);
    assert_eq!(Units::new(u64::MAX), None);
    let one = Units::new(1).unwrap();
    assert_eq!(max.checked_add(Units::ZERO), Some(max));
    assert_eq!(max.checked_add(one), None, "past the bound");
    assert_eq!(
        Units::new(MAX_BUDGET_UNITS - 1).unwrap().checked_add(one),
        Some(max)
    );
    assert_eq!(Units::ZERO.checked_sub(one), None, "below zero");
    assert_eq!(one.checked_sub(one), Some(Units::ZERO));
    // Two amounts at the bound sum within i64: the triggers cannot overflow.
    assert!(i64::try_from(MAX_BUDGET_UNITS * 2).is_ok());
    assert!(i64::try_from(MAX_BUDGET_UNITS).is_ok());
    // A stored integer: negative or past the bound is malformed.
    assert_eq!(Units::from_sql(-1), None);
    assert_eq!(Units::from_sql(i64::MIN), None);
    assert_eq!(Units::from_sql(i64::MAX), None);
    assert_eq!(
        Units::from_sql(i64::try_from(MAX_BUDGET_UNITS).unwrap()),
        Some(max)
    );
    assert_eq!(max.to_sql().unwrap(), 4_611_686_018_427_387_903);
    budget_evidence(
        "units-bounds-checked",
        "component",
        "overflow-underflow-refused",
    );
}

/// A vector: each dimension its own amount, a dimension named twice or an
/// amount past the bound refused, `covers` only when **every** dimension
/// covers; a line's available balance never below zero.
#[test]
fn vectors_are_per_dimension_and_cover_only_in_every_dimension() {
    for d in Dimension::ALL {
        assert_eq!(Dimension::parse(d.as_str()), Some(d));
    }
    for unknown in [
        "",
        "tokens",
        "NET_REQUESTS",
        "money",
        "net_requests ",
        "tool_calls",
    ] {
        assert_eq!(Dimension::parse(unknown), None, "{unknown:?}");
    }
    assert_eq!(
        Vector::of(&[(Dimension::NetRequests, 1), (Dimension::NetRequests, 2)]),
        None,
        "a dimension named twice"
    );
    assert_eq!(
        Vector::of(&[(Dimension::NetBytesIn, MAX_BUDGET_UNITS + 1)]),
        None
    );
    let held = Vector::of(&[
        (Dimension::NetRequests, 5),
        (Dimension::WorkloadSeconds, 60),
    ])
    .unwrap();
    let asks = Vector::of(&[
        (Dimension::NetRequests, 5),
        (Dimension::WorkloadSeconds, 61),
    ])
    .unwrap();
    assert!(!held.covers(&asks), "one dimension short covers nothing");
    assert!(held.covers(&Vector::of(&[(Dimension::NetRequests, 5)]).unwrap()));
    // One unused unit of one dimension is never another's.
    let requests = Vector::of(&[(Dimension::NetRequests, 1)]).unwrap();
    let launches = Vector::of(&[(Dimension::WorkloadLaunches, 1)]).unwrap();
    assert!(!requests.covers(&launches) && !launches.covers(&requests));
    assert_eq!(held.checked_sub(&asks), None);
    assert_eq!(
        held.checked_add(&Vector::of(&[(Dimension::NetRequests, MAX_BUDGET_UNITS)]).unwrap()),
        None
    );
    // F = A - S - C - T, never below zero.
    let line = |a: u64, s: u64, c: u64, t: u64| Line {
        allocated: Units::new(a).unwrap(),
        spent: Units::new(s).unwrap(),
        delegated: Units::new(c).unwrap(),
        consumed: Units::new(t).unwrap(),
    };
    assert_eq!(line(100, 10, 40, 25).available(), Units::new(25));
    assert_eq!(line(100, 10, 40, 50).available(), Some(Units::ZERO));
    assert_eq!(line(100, 10, 40, 51).available(), None);
    assert_eq!(line(0, 0, 0, 0).available(), Some(Units::ZERO));
    budget_evidence("vector-closed-dimensions", "component", "all-or-nothing");
}

/// The root's allocation is the operator's configuration: `net.http`'s
/// budgets and the workload budget, an amount past the bound recorded at
/// the bound -- a narrowing, never more than configured. A hop is charged
/// one request and its bytes each way; a workload one launch and its whole
/// wall-clock bound.
#[test]
fn a_root_is_allocated_from_configuration_and_charges_are_the_routes() {
    let root = root_allocation(NetBudget::default(), WorkloadBudget::default());
    let expected = [
        (Dimension::NetRequests, 100),
        (Dimension::NetBytesOut, 8 * 1024 * 1024),
        (Dimension::NetBytesIn, 64 * 1024 * 1024),
        (Dimension::WorkloadLaunches, 100),
        (Dimension::WorkloadSeconds, 3_600),
    ];
    for (d, value) in expected {
        assert_eq!(root.get(d).get(), value, "{d:?}");
    }
    let huge = root_allocation(
        NetBudget {
            requests: u64::MAX,
            bytes_out: MAX_BUDGET_UNITS + 1,
            bytes_in: 0,
            origins: 16,
        },
        WorkloadBudget {
            workloads: 1,
            seconds: u64::MAX,
        },
    );
    assert_eq!(huge.get(Dimension::NetRequests).get(), MAX_BUDGET_UNITS);
    assert_eq!(huge.get(Dimension::NetBytesOut).get(), MAX_BUDGET_UNITS);
    assert_eq!(huge.get(Dimension::NetBytesIn), Units::ZERO);
    assert_eq!(huge.get(Dimension::WorkloadSeconds).get(), MAX_BUDGET_UNITS);
    let hop = net_hop_charge(700, 65_536).unwrap();
    assert_eq!(
        Dimension::ALL.map(|d| hop.get(d).get()),
        [1, 700, 65_536, 0, 0]
    );
    assert_eq!(
        net_hop_charge(MAX_BUDGET_UNITS + 1, 0),
        None,
        "unrepresentable"
    );
    let launch = workload_charge(30);
    assert_eq!(
        Dimension::ALL.map(|d| launch.get(d).get()),
        [0, 0, 0, 1, 30]
    );
    budget_evidence(
        "root-allocation-from-configuration",
        "component",
        "configured-or-narrower",
    );
}

/// The bounds the Rust side checks are schema 18's: the same largest amount,
/// depth, open siblings and tree size, so neither can be loosened alone.
#[test]
fn the_ledgers_bounds_are_the_schemas() {
    let schema = crate::state::schema::SCHEMA_V18;
    assert!(schema.contains(&format!("BETWEEN 0 AND {MAX_BUDGET_UNITS})")));
    assert!(schema.contains(&format!("BETWEEN 1 AND {MAX_BUDGET_UNITS})")));
    assert!(schema.contains(&format!("CHECK (depth BETWEEN 0 AND {MAX_BUDGET_DEPTH})")));
    assert!(schema.contains(&format!("AND c.state = 'OPEN') >= {MAX_OPEN_CHILDREN}")));
    assert!(schema.contains(&format!(
        "t.root_id = NEW.root_id) >= {MAX_NODES_PER_ROOT})"
    )));
    for d in Dimension::ALL {
        assert!(schema.contains(&format!("'{}'", d.as_str())), "{d:?}");
    }
    budget_evidence(
        "schema-bounds-are-the-ledgers",
        "structural",
        "one-bound-each",
    );
}
