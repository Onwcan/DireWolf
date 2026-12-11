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
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use super::{
    Dimension, LEDGER_CONTRACT, Line, MAX_BUDGET_DEPTH, MAX_BUDGET_UNITS, MAX_NODES_PER_ROOT,
    MAX_OPEN_CHILDREN, MAX_OUTPUT_PER_WORKLOAD, Units, Vector, default_output_bytes,
    default_proxy_bytes, net_hop_charge, proxy_allowance_charge, root_allocation, workload_charge,
};
use crate::sandbox::{
    EgressConfig, RunResources, SandboxConfig, SandboxConfigError, WorkloadBudget, WorkspaceSetting,
};
use crate::state::net_http::NetBudget;
use dwk_proto::brokerp::sandbox::NetworkTopology;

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

/// A sandbox configuration: `NO_NETWORK`, or `PROXY_ONLY` delegating each
/// environment `upload` and `download`; `budget` and `resources` as stated.
fn sandbox(
    egress: Option<(u64, u64)>,
    budget: WorkloadBudget,
    resources: RunResources,
) -> Result<SandboxConfig, SandboxConfigError> {
    let (runtime, socket, probe) = ("/usr/bin/docker", "/run/docker.sock", "3".repeat(64));
    let image = format!("sha256:{}", "1".repeat(64));
    let config = match egress {
        None => SandboxConfig::new(
            runtime,
            socket,
            &image,
            &probe,
            NetworkTopology::NoNetwork,
            WorkspaceSetting::UnverifiedEvidence,
        )?,
        Some((upload, download)) => SandboxConfig::proxy_only(
            runtime,
            socket,
            &image,
            &probe,
            EgressConfig::new(&"c".repeat(64), 8, upload, download)?,
            WorkspaceSetting::UnverifiedEvidence,
        )?,
    };
    config
        .with_workloads(&[], budget)?
        .with_run_resources(resources)
}

/// The root's allocation is the operator's configuration: `net.http`'s
/// budgets and the workload budget, an amount past the bound recorded at
/// the bound -- a narrowing, never more than configured. A hop is charged
/// one request and its bytes each way; a workload one launch, its whole
/// wall-clock bound and (M6.5.1) twice its per-stream bound.
#[test]
fn a_root_is_allocated_from_configuration_and_charges_are_the_routes() {
    let root = root_allocation(NetBudget::default(), None).amounts;
    let expected = [
        (Dimension::NetRequests, 100),
        (Dimension::NetBytesOut, 8 * 1024 * 1024),
        (Dimension::NetBytesIn, 64 * 1024 * 1024),
        (Dimension::WorkloadLaunches, 100),
        (Dimension::WorkloadSeconds, 3_600),
        (Dimension::ProcessOutputBytes, 100 * 262_144),
        (Dimension::ProxyBytesOut, 0),
        (Dimension::ProxyBytesIn, 0),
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
        Some(
            &sandbox(
                None,
                WorkloadBudget {
                    workloads: u64::MAX,
                    seconds: u64::MAX,
                },
                RunResources::default(),
            )
            .unwrap(),
        ),
    )
    .amounts;
    assert_eq!(huge.get(Dimension::NetRequests).get(), MAX_BUDGET_UNITS);
    assert_eq!(huge.get(Dimension::NetBytesOut).get(), MAX_BUDGET_UNITS);
    assert_eq!(huge.get(Dimension::NetBytesIn), Units::ZERO);
    assert_eq!(huge.get(Dimension::WorkloadSeconds).get(), MAX_BUDGET_UNITS);
    assert_eq!(
        huge.get(Dimension::ProcessOutputBytes).get(),
        MAX_BUDGET_UNITS,
        "a derived default past the bound, recorded at it"
    );
    let hop = net_hop_charge(700, 65_536).unwrap();
    assert_eq!(
        Dimension::ALL.map(|d| hop.get(d).get()),
        [1, 700, 65_536, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        net_hop_charge(MAX_BUDGET_UNITS + 1, 0),
        None,
        "unrepresentable"
    );
    let launch = workload_charge(30, 4_096);
    assert_eq!(
        Dimension::ALL.map(|d| launch.get(d).get()),
        [0, 0, 0, 1, 30, 8_192, 0, 0]
    );
    budget_evidence(
        "root-allocation-from-configuration",
        "component",
        "configured-or-narrower",
    );
}

/// M6.5.1: a workload's capture capacity is its final per-stream bound for
/// both streams -- `StreamLimit`'s least (1 byte each) to its most
/// (131 072 each) -- and nothing of any other dimension.
#[test]
fn m6_5_1_a_workloads_capture_capacity_is_both_streams_at_their_bound() {
    assert_eq!(MAX_OUTPUT_PER_WORKLOAD, 2 * 131_072);
    for (stream, capacity) in [
        (1_u32, 2_u64),
        (2, 4),
        (2_048, 4_096),
        (65_536, 131_072),
        (131_072, 262_144),
    ] {
        let charge = workload_charge(600, stream);
        assert_eq!(
            charge.get(Dimension::ProcessOutputBytes).get(),
            capacity,
            "{stream}"
        );
        assert!(charge.get(Dimension::ProcessOutputBytes).get() <= MAX_OUTPUT_PER_WORKLOAD);
        for d in [
            Dimension::NetRequests,
            Dimension::NetBytesOut,
            Dimension::NetBytesIn,
            Dimension::ProxyBytesOut,
            Dimension::ProxyBytesIn,
        ] {
            assert_eq!(charge.get(d), Units::ZERO, "{d:?}");
        }
    }
    // The checked arithmetic around it: a vector of the most a workload
    // is ever charged fits within the bound, and the protocol's bound is the
    // one charged.
    const { assert!(MAX_OUTPUT_PER_WORKLOAD <= MAX_BUDGET_UNITS) };
    assert_eq!(dwk_proto::brokerp::StreamLimit::MAX, 131_072);
    assert_eq!(dwk_proto::brokerp::StreamLimit::new(0), None);
    assert_eq!(dwk_proto::brokerp::StreamLimit::new(131_073), None);
    budget_evidence(
        "process-output-charge-bounds",
        "component",
        "2x-final-stream-bound",
    );
}

/// M6.5.1: a `PROXY_ONLY` environment's preparation is charged its whole
/// allowance each way -- the protocol's least (1 byte) to its most (16 GiB)
/// -- and nothing else; past the ledger's bound is unrepresentable.
#[test]
fn m6_5_1_an_environments_allowance_is_charged_whole_each_way() {
    for (upload, download) in [
        (1, 1),
        (1 << 20, 64 << 20),
        (17_179_869_184, 17_179_869_184),
    ] {
        let charge = proxy_allowance_charge(upload, download).unwrap();
        assert_eq!(
            Dimension::ALL.map(|d| charge.get(d).get()),
            [0, 0, 0, 0, 0, 0, upload, download]
        );
    }
    assert_eq!(proxy_allowance_charge(MAX_BUDGET_UNITS + 1, 1), None);
    assert_eq!(proxy_allowance_charge(1, MAX_BUDGET_UNITS + 1), None);
    budget_evidence(
        "proxy-allowance-charge-bounds",
        "component",
        "whole-allowance-each-way",
    );
}

/// M6.5.1: each run's capture capacity and `PROXY_ONLY` allowances are the
/// operator's -- stated in `[budget]`, or derived from the rest of the
/// file so that no launch or environment the routes' own counts allow is
/// refused -- never unlimited, never past the ledger's bound, never a proxy
/// allowance where there is no egress, never anything at all without a
/// sandbox attached.
#[test]
fn m6_5_1_run_resources_are_stated_or_derived_and_bounded() {
    use crate::sandbox::operator::parse;
    let mib = 1_u64 << 20;
    // Derived: workloads x 262 144; 8 environments x each allowance.
    let derived = sandbox(
        Some((mib, 64 * mib)),
        WorkloadBudget {
            workloads: 7,
            seconds: 60,
        },
        RunResources::default(),
    )
    .unwrap();
    let root = root_allocation(NetBudget::default(), Some(&derived));
    assert_eq!(
        root.amounts.get(Dimension::ProcessOutputBytes).get(),
        7 * 262_144
    );
    assert_eq!(root.amounts.get(Dimension::ProxyBytesOut).get(), 8 * mib);
    assert_eq!(
        root.amounts.get(Dimension::ProxyBytesIn).get(),
        8 * 64 * mib
    );
    assert!(root.derived.get(Dimension::ProcessOutputBytes));
    assert!(root.derived.get(Dimension::ProxyBytesOut));
    assert!(!root.derived.get(Dimension::WorkloadLaunches));
    assert_eq!(
        default_output_bytes(WorkloadBudget::default()),
        100 * 262_144
    );
    assert_eq!(default_proxy_bytes(mib), 8 * mib);
    // Stated: exactly what the operator wrote, a zero included.
    let stated = sandbox(
        Some((mib, mib)),
        WorkloadBudget::default(),
        RunResources {
            output_bytes: Some(5_000),
            proxy_upload_bytes: Some(0),
            proxy_download_bytes: Some(3 * mib),
        },
    )
    .unwrap();
    let root = root_allocation(NetBudget::default(), Some(&stated));
    assert_eq!(
        [
            Dimension::ProcessOutputBytes,
            Dimension::ProxyBytesOut,
            Dimension::ProxyBytesIn
        ]
        .map(|d| root.amounts.get(d).get()),
        [5_000, 0, 3 * mib]
    );
    assert!(!root.derived.get(Dimension::ProxyBytesIn));
    // NO_NETWORK: no proxy allowance, derived or stated.
    let closed = sandbox(None, WorkloadBudget::default(), RunResources::default()).unwrap();
    let root = root_allocation(NetBudget::default(), Some(&closed));
    assert_eq!(root.amounts.get(Dimension::ProxyBytesOut), Units::ZERO);
    assert_eq!(root.amounts.get(Dimension::ProxyBytesIn), Units::ZERO);
    assert_eq!(
        sandbox(
            None,
            WorkloadBudget::default(),
            RunResources {
                proxy_upload_bytes: Some(1),
                ..RunResources::default()
            }
        ),
        Err(SandboxConfigError::ProxyBudgetWithoutEgress)
    );
    assert_eq!(
        sandbox(
            Some((1, 1)),
            WorkloadBudget::default(),
            RunResources {
                output_bytes: Some(MAX_BUDGET_UNITS + 1),
                ..RunResources::default()
            }
        ),
        Err(SandboxConfigError::RunBudget)
    );
    // The operator's file: the keys, their grammar, and nothing approximate.
    let file = |network: &str, budget: &str| {
        let egress = if network == "PROXY_ONLY" {
            format!(
                "[egress]\nrelay_sha256 = \"{}\"\nmax_tunnels = 8\nmax_upload_bytes = 1048576\n\
                 max_download_bytes = 67108864\n",
                "c".repeat(64)
            )
        } else {
            String::new()
        };
        format!(
            "schema_version = 1\nruntime = \"/usr/bin/docker\"\nsocket = \"/run/docker.sock\"\n\
             image = \"sha256:{}\"\nprobe_sha256 = \"{}\"\nnetwork = \"{network}\"\n{egress}\
             [budget]\n{budget}\n[workspace]\nquota_bytes = 67108864\n",
            "1".repeat(64),
            "3".repeat(64)
        )
    };
    let parsed = parse(&file(
        "PROXY_ONLY",
        "output_bytes = 4096\nproxy_upload_bytes = 2097152\nproxy_download_bytes = 0",
    ))
    .unwrap();
    assert_eq!(
        parsed.run_resources(),
        RunResources {
            output_bytes: Some(4_096),
            proxy_upload_bytes: Some(2 * mib),
            proxy_download_bytes: Some(0),
        }
    );
    assert_eq!(
        parse(&file("PROXY_ONLY", "workloads = 3"))
            .unwrap()
            .run_resources(),
        RunResources::default(),
        "unstated: derived at admission"
    );
    for (network, budget) in [
        ("NO_NETWORK", "proxy_upload_bytes = 1"),
        ("NO_NETWORK", "proxy_download_bytes = 1"),
        ("PROXY_ONLY", "output_bytes = -1"),
        ("PROXY_ONLY", "output_bytes = 1.5"),
        ("PROXY_ONLY", "output_bytes = \"4096\""),
        ("PROXY_ONLY", "output_bytes = 0x10"),
        ("PROXY_ONLY", "output_bytes = 4611686018427387904"),
        ("PROXY_ONLY", "proxy_upload_bytes = 18446744073709551616"),
        ("PROXY_ONLY", "output_byte = 1"),
        ("PROXY_ONLY", "tokens = 1"),
    ] {
        assert!(
            parse(&file(network, budget)).is_err(),
            "{network}: {budget}"
        );
    }
    budget_evidence(
        "run-resources-configured-or-derived",
        "component",
        "stated-or-derived-never-unlimited",
    );
}

/// The bounds the Rust side checks are the schema's: the same largest
/// amount, depth, open siblings and tree size, so neither can be loosened
/// alone -- and every dimension, schema 19's three included, the one each
/// line admits.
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
    let v19 = crate::state::schema::SCHEMA_V19;
    assert!(v19.contains(&format!("BETWEEN 0 AND {MAX_BUDGET_UNITS})")));
    assert!(v19.contains(&format!("BETWEEN 1 AND {MAX_BUDGET_UNITS})")));
    for d in Dimension::ALL {
        assert!(v19.contains(&format!("'{}'", d.as_str())), "{d:?}");
    }
    for d in Dimension::ADDED_IN_19 {
        assert!(!schema.contains(&format!("'{}'", d.as_str())), "{d:?}");
    }
    assert!(v19.contains(&format!("contract IN (18, {LEDGER_CONTRACT})")));
    assert!(v19.contains(&format!("WHEN NEW.contract != {LEDGER_CONTRACT}")));
    assert!(v19.contains(&format!(
        "{}",
        dwk_proto::brokerp::egress::EgressByteBudget::MAX
    )));
    budget_evidence(
        "schema-bounds-are-the-ledgers",
        "structural",
        "one-bound-each",
    );
}
