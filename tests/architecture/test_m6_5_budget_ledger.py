"""M6.5 (ADR-0085, Proposed): the hierarchical budget ledger -- the record.

What these tests hold, each from the code or the task runner rather than from
the mutation table:

* **The hierarchy is test-only.** A child's reservation, its settlement, a
  spend on any node, the refusals and the node record they use, and the
  hierarchy's bounds are compiled into test builds alone; the crash children
  are ignored tests. A shipped build allocates a run's root at admission and
  charges it from the two routes that have an intent to charge it with.
* **The inventories are the tests' own lines** -- the ledger's, the route
  tests', the `net.http` test's, the runtime's door, the crash table -- and
  each suite is its tests.
* **The bounds are constants**, one value in Rust and in schema 18.
* **The record is accepted and nothing else moved** (2026-12-11). ADR-0085
  accepted, each of OD-1 to OD-14 recorded, indexed and counted; its digest
  the one line added after the 73 earlier ones, which are unchanged.
* **The report claims only what the evidence shows**: its counts are the
  task runner's contract, every positive child case is a test build's, and it
  never says that a production child hierarchy, token or cost metering, the
  independent review or M6.6 exists.

M6.5.1 extended the ledger (eight dimensions, schema 19) under the same
ADR-0085: the code and the inventories are held here as they are now; the
M6.5 report is held to the evidence it recorded then (its 26 cases, 12
claims and 16 crash windows), and `test_m6_5_1_resource_budgets.py` holds
M6.5.1's own record. M6.5's closeout (`M6_5_FORMAL_CLOSEOUT.md`) is held to
the evidence contract too, and to claiming no child hierarchy, refund, A2,
usable grant, host execution, review, compliance or M6.6.
"""

from __future__ import annotations

import hashlib
import re
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

AUTHORITY = REPO_ROOT / "crates" / "dwkd-authority"
STATE = AUTHORITY / "src" / "state"
ADR_NAME = (
    "0085-hierarchical-budgets-subtractive-reservations-durable-spends-and-exact-settlement.md"
)
ADR = REPO_ROOT / "docs" / "adr" / ADR_NAME
REPORT = REPO_ROOT / "docs" / "M6_5_IMPLEMENTATION.md"
CLOSEOUT = REPO_ROOT / "docs" / "M6_5_FORMAL_CLOSEOUT.md"
# The 73 accepted and historical digests as recorded at 3bf50ab, hashed as
# their lines in manifest order: M6.5 adds none and changes none.
ACCEPTED_DIGESTS_SHA256 = "db3bddb6a3c433de64664e321f0fa129f7e9356ad75c9ad750efbb5a7849f24c"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# --- what only a test build has (the mutation review's record stage) -------


def test_the_hierarchy_and_its_spends_are_test_builds_alone() -> None:
    budget = _read(STATE / "budget.rs")
    for item in (
        "pub(crate) fn reserve_child_budget(",
        "pub(crate) fn settle_child_budget(",
        "pub(crate) fn charge_budget_node(",
        "pub(crate) fn node(",
        "pub(crate) const MAX_BUDGET_DEPTH: u8 = 3;",
        "pub(crate) const MAX_OPEN_CHILDREN: i64 = 8;",
        "pub(crate) const MAX_NODES_PER_ROOT: i64 = 64;",
    ):
        assert budget.count(item) == 1, item
        assert f"#[cfg(test)]\n{item}" in budget, item
    for item, derive in (
        ("pub(crate) enum BudgetRefused {", "#[derive(Debug, Clone, Copy, PartialEq, Eq)]"),
        ("pub(crate) struct Node {", "#[derive(Debug, Clone, PartialEq, Eq)]"),
    ):
        assert budget.count(item) == 1, item
        assert f"#[cfg(test)]\n{derive}\n{item}" in budget, item
    # What a shipped build has: the root's allocation, the routes' charges,
    # the start's check -- none of them test-only.
    for item in (
        "pub(crate) fn root_allocation(",
        "pub(crate) fn allocate_root(",
        "pub(crate) fn fits(",
        "pub(crate) fn charge(",
        "pub(crate) fn verify(",
    ):
        assert budget.count(item) == 1, item
        assert f"#[cfg(test)]\n{item}" not in budget, item
    # The hierarchy is defined in the ledger alone.
    for path in (AUTHORITY / "src").rglob("*.rs"):
        if path.name == "budget.rs":
            continue
        text = _read(path)
        for item in ("fn reserve_child_budget", "fn settle_child_budget", "enum BudgetRefused"):
            assert item not in text, f"{path}: {item}"
    # The crash children run only when the supervisor starts them.
    route = _read(STATE / "budget_route_tests.rs")
    for child in ("m6_5_crash_child", "m6_5_recovery_child"):
        assert re.search(r'#\[ignore = "[^"]+"\]\nfn ' + child + r"\(\)", route), child
    state = _read(STATE / "mod.rs")
    assert "\nmod budget;\n" in state and "pub mod budget" not in state


def test_a_shipped_build_charges_only_from_admission_and_the_two_routes() -> None:
    admission = _read(STATE / "admission.rs")
    assert admission.count("super::budget::allocate_root(work, &run_id, &allocation)?;") == 1
    ledger = _read(STATE / "net_http" / "ledger.rs")
    assert ledger.count("budget::charge(") == 1 and ledger.count("budget::fits(") == 1
    workload = _read(STATE / "workload.rs")
    assert workload.count("super::budget::charge(") == 1
    assert workload.count("super::budget::fits(") == 1
    # The workload's budget is asked in the decision, and an approval is
    # settled, requested or spent only for a decision that passed it: a
    # refusal for the budget never consumes an approval.
    decide = workload[workload.index("\nfn decide(") : workload.index("\nfn environments(")]
    assert "super::budget::fits(" in decide and 'Ok(Err("BUDGET_EXHAUSTED"))' in decide
    assert (
        "    if let Ok(decided) = &decided\n"
        "        && let Some(considered) = decided.plan.approval.as_deref()\n"
        "    {\n"
        "        super::approvals::settle(work, considered)?;\n"
    ) in workload
    state = _read(STATE / "mod.rs")
    assert "budget::verify(work)?;" in state


# --- the evidence contract -------------------------------------------------


def _evidence(path: Path) -> dict[str, str]:
    """`budget_evidence("case", "level", ...)` calls: case to level."""
    text = _read(path)
    return dict(re.findall(r'budget_evidence\(\s*"([a-z0-9-]+)",\s*"([a-z0-9-]+)"', text))


def test_the_inventories_are_the_tests_own_lines() -> None:
    found = {
        **_evidence(STATE / "budget_tests.rs"),
        **_evidence(STATE / "budget_route_tests.rs"),
        **_evidence(STATE / "budget_resource_tests.rs"),
        **_evidence(STATE / "net_http" / "tests.rs"),
    }
    assert found == dw.BUDGET_EVIDENCE_CASES
    hostile = _read(AUTHORITY / "tests" / "transport_hostile.rs")
    test = hostile[
        hostile.index("fn a_runtime_cannot_mint_refill_or_report_a_budget_on_the_wire") :
    ]
    test = test[: test.index("\n    #[test]")]
    operations = re.findall(r'\(\s*"(budget-[a-z]+-operation)",\s*"direwolf\.budget\.[a-z]+"', test)
    start = test.index("let claims = [")
    claims = re.findall(r'\(\s*"([a-z_]+)",', test[start : test.index("];", start)])
    assert tuple(claims) == dw.BUDGET_DWKP_CLAIMS
    placed = [
        f"budget-claim-{field}-in-{placement}"
        for field in claims
        for placement in ("envelope", "payload")
    ]
    assert (*operations, *placed) == dw.BUDGET_DWKP_CASES[:28]
    # M6.5.1's claims: a test of their own, on a server of their own.
    resources = hostile[
        hostile.index(
            "fn a_runtime_cannot_claim_capture_capacity_or_a_proxy_allowance_on_the_wire"
        ) :
    ]
    resources = resources[: resources.index("\n    #[test]")]
    start = resources.index("let claims = [")
    claims = re.findall(r'\(\s*"([a-z_]+)",', resources[start : resources.index("];", start)])
    assert tuple(claims) == dw.BUDGET_DWKP_RESOURCE_CLAIMS
    assert dw.BUDGET_DWKP_CASES[28:] == tuple(
        f"budget-claim-{field}-in-{placement}"
        for field in claims
        for placement in ("envelope", "payload")
    )
    assert len(dw.BUDGET_DWKP_CASES) == 40
    assert dw.BUDGET_DWKP_TESTS == (dw.BUDGET_DWKP_TEST, dw.BUDGET_DWKP_RESOURCE_TEST)


def test_each_suite_is_its_tests_and_no_case_is_labelled_above_its_level() -> None:
    counts = {
        STATE / "budget_tests.rs": 7,
        STATE / "budget_route_tests.rs": 16,
        STATE / "budget_resource_tests.rs": 15,
    }
    for path, count in counts.items():
        text = _read(path)
        assert len(re.findall(r"\n#\[test\]\nfn \w+\(", text)) == count, path
    net = _read(STATE / "net_http" / "tests.rs")
    assert len(re.findall(r"\n#\[test\]\nfn m6_5_\w+\(", net)) == 1
    assert sum(counts.values()) + 1 == dw.BUDGET_EVIDENCE_TESTS
    assert Counter(dw.BUDGET_EVIDENCE_CASES.values()) == {
        "component": 7,
        "structural": 7,
        "property": 1,
        "multi-handle-concurrency": 5,
        "end-to-end-fake-broker": 19,
        "isolated-positive": 11,
    }
    # A child budget exists only in the test builds' hierarchy: every case
    # that reserves, spends from or settles one is isolated-positive, never
    # end to end.
    isolated = {c for c, lv in dw.BUDGET_EVIDENCE_CASES.items() if lv == "isolated-positive"}
    for case in (
        "reservation-subtractive",
        "nested-settlement",
        "settlement-terminal",
        "workload-hierarchy-ceiling",
        "net-hierarchy-ceiling",
        "output-hierarchy-ceiling",
        "proxy-hierarchy-ceiling",
        "mixed-dimension-reservation",
    ):
        assert case in isolated, case
    assert dw.BUDGET_EVIDENCE_SKIPS == ("m6_5_crash_child", "m6_5_recovery_child")


def _letters() -> dict[str, str]:
    crash = _read(STATE / "crash.rs")
    return dict(re.findall(r"Self::(\w+) => '([A-Za-z])',", crash))


def test_the_crash_matrix_is_the_rust_table() -> None:
    route = _read(STATE / "budget_route_tests.rs")
    table = route[route.index("const BUDGET_CRASHES") : route.index("fn budget_crash_named")]
    rows = re.findall(
        r'case\(\s*"([a-z0-9-]+)",\s*S::(\w+),\s*P::(\w+),\s*(?:None|Some\(P::\w+\)),\s*'
        r"(true|false),\s*\)",
        table,
    )
    letters = _letters()
    assert [
        (name, scenario.lower(), letters[point], durable == "true")
        for name, scenario, point, durable in rows
    ] == list(dw.BUDGET_CRASH_CASES)
    assert len(dw.BUDGET_CRASH_CASES) == 25
    for point, letter in (
        ("BudgetBeforeAllocate", "Q"),
        ("BudgetBeforeCharge", "R"),
        ("BudgetBeforeReserve", "S"),
        ("BudgetBeforeSettle", "T"),
    ):
        assert letters[point] == letter, point
    assert len(set(letters.values())) == len(letters), "each window its own letter"
    assert dw.BUDGET_CRASH_SCHEMA == 19
    for case in dw.BUDGET_CRASH_CASES:
        expected = dw.budget_crash_expected(case)
        assert expected["suite"] == "authority-budget-ledger-crash"
        assert expected["version"] in (17, 18, 19)


# --- the separation scan -------------------------------------------------------


DAEMON = b".".join(dw.BUDGET_RELEASE_LITERAL_CONTROLS)


def _release(**overrides: bytes) -> list[tuple[str, bytes]]:
    artifacts = {
        "direwolf": b"client",
        "dwkd-authority": DAEMON,
        "libdwkd_authority.rlib": b"..." + dw.APPROVAL_RELEASE_SYMBOL_CONTROL,
    }
    artifacts.update(overrides)
    return sorted(artifacts.items())


def test_the_budget_separation_scan_counts_only_when_it_can_see() -> None:
    control = b"|".join(dw.budget_test_seams())
    assert len(dw.judge_budget_separation(control, _release())) == 3
    blind = control.replace(b"20reserve_child_budget", b"")
    with pytest.raises(dw.TaskError, match="the scan is blind"):
        dw.judge_budget_separation(blind, _release())
    leaked = DAEMON + b"." + b"13BudgetRefused"
    with pytest.raises(dw.TaskError, match="holds test-only seams"):
        dw.judge_budget_separation(control, _release(**{"dwkd-authority": leaked}))
    unmarked = {"dwkd-authority": dw.BUDGET_RELEASE_LITERAL_CONTROLS[0]}
    with pytest.raises(dw.TaskError, match="lacks"):
        dw.judge_budget_separation(control, _release(**unmarked))
    stripped = {"libdwkd_authority.rlib": b"stripped"}
    with pytest.raises(dw.TaskError, match="compiled symbol"):
        dw.judge_budget_separation(control, _release(**stripped))
    with pytest.raises(dw.TaskError, match="no release artifact"):
        dw.judge_budget_separation(control, [])


# --- the mutation table ----------------------------------------------------------


def test_each_mutants_anchor_is_in_its_file_once() -> None:
    names = [name.split(":")[0] for name, *_ in dw.BUDGET_LEDGER_MUTATIONS]
    assert names == [
        *(f"B{n:02d}" for n in range(1, 28)),
        *(f"R{n:02d}" for n in range(1, 8)),
        # M6.5.1: S22 is equivalent under schema 19 (E3).
        *(f"S{n:02d}" for n in range(1, 22)),
        *(f"P{n:02d}" for n in range(1, 7)),
        *(f"X{n:02d}" for n in range(1, 13)),
        *(f"V{n:02d}" for n in range(1, 7)),
        *(f"M{n:02d}" for n in range(1, 14)),
    ]
    for name, path, anchor, mutant in dw.BUDGET_LEDGER_MUTATIONS:
        text = _read(REPO_ROOT / path)
        assert text.count(anchor) == 1, f"{name}: {text.count(anchor)} matches"
        assert mutant != anchor, name
    labels = [name.split(":")[0] for name, _ in dw.BUDGET_LEDGER_EQUIVALENT]
    assert labels == ["E1", "E2", "E3"]
    for _, why in dw.BUDGET_LEDGER_EQUIVALENT:
        assert len(why) > 80, why
    assert dw.TASKS["budget-ledger-mutations"] is dw.task_budget_ledger_mutations


# --- CI, make and the bounds -------------------------------------------------------


def test_ci_and_make_run_the_m6_5_evidence() -> None:
    ci = _read(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    boundary = ci[ci.index("  authority-transport:") : ci.index("  filesystem-canonicalization:")]
    grant = boundary.index("- run: make standing-grant-crash-evidence")
    evidence = boundary.index("- run: make budget-ledger-evidence")
    crash = boundary.index("- run: make budget-ledger-crash-evidence")
    assert grant < evidence < crash
    separation = ci.index("- run: make standing-grant-separation")
    assert ci.index("- run: make budget-ledger-separation") > separation
    makefile = _read(REPO_ROOT / "Makefile")
    for target in (
        "budget-ledger-evidence",
        "budget-ledger-crash-evidence",
        "budget-ledger-separation",
        "budget-ledger-mutations",
    ):
        assert f"\n{target}: ## M6.5" in makefile, target
        assert f" {target}" in makefile[: makefile.index("\n\n", makefile.index(".PHONY"))], target
        assert target in dw.TASKS, target


def test_the_bounds_are_constants_one_value_in_rust_and_in_schema_18() -> None:
    budget = _read(STATE / "budget.rs")
    assert "pub(crate) const MAX_BUDGET_UNITS: u64 = (1 << 62) - 1;" in budget
    schema = _read(STATE / "schema.rs")
    # M6.5.1: the store is at 19; schema 18's text is as M6.5 wrote it.
    assert "pub(super) const CURRENT_VERSION: i64 = 19;" in schema
    v18 = schema[schema.index("pub(super) const SCHEMA_V18") :]
    v18 = v18[: v18.index('\n";\n')]
    assert v18.count("4611686018427387903") == 2
    assert (1 << 62) - 1 == 4611686018427387903
    assert "CHECK (depth BETWEEN 0 AND 3)" in v18
    assert "AND c.state = 'OPEN') >= 8" in v18
    assert "WHERE t.root_id = NEW.root_id) >= 64" in v18
    for check in (
        "spent      INTEGER NOT NULL CHECK (spent BETWEEN 0 AND allocated),",
        "delegated  INTEGER NOT NULL CHECK (delegated BETWEEN 0 AND allocated - spent),",
        "consumed   INTEGER NOT NULL CHECK (consumed BETWEEN 0 AND allocated - spent - delegated),",
    ):
        assert check in v18, check
    # Schema 18's five dimensions, closed; M6.5.1's eight in Rust and in
    # schema 19 alike.
    m6_5 = [
        "net_requests",
        "net_bytes_out",
        "net_bytes_in",
        "workload_launches",
        "workload_seconds",
    ]
    for dimension in m6_5:
        assert f"'{dimension}'" in v18, dimension
    dimensions = re.findall(r'Self::\w+ => "([a-z_]+)",', budget)
    added = ["process_output_bytes", "proxy_bytes_out", "proxy_bytes_in"]
    assert sorted(set(dimensions)) == sorted(m6_5 + added)
    v19 = schema[schema.index("pub(super) const SCHEMA_V19") :]
    v19 = v19[: v19.index('\n";\n')]
    for dimension in dimensions:
        assert f"'{dimension}'" in v19, dimension
    for dimension in added:
        assert f"'{dimension}'" not in v18, dimension
    digest = _read(STATE / "digest.rs")
    assert 'pub(crate) const BUDGET_NODE: &str = "direwolf.budget.node.v1";' in digest


# --- the record and the inventory ------------------------------------------------


def _statuses() -> Counter[str]:
    """Each record's status word, read as `dwcheck adr` reads it."""
    found: Counter[str] = Counter()
    for path in sorted((REPO_ROOT / "docs" / "adr").glob("[0-9][0-9][0-9][0-9]-*.md")):
        match = re.search(r"^\*\*Status:\*\*\s*(?P<status>[^·\n]+)", _read(path), re.M)
        assert match, path
        found[match.group("status").strip().strip("*").strip().split()[0].lower()] += 1
    return found


def test_adr_0085_is_accepted_indexed_counted_and_its_digest_added_alone() -> None:
    text = _read(ADR)
    assert re.search(r"^\*\*Status:\*\* Accepted · \*\*Date:\*\* 2026-12-07 ", text, re.M)
    status = next(line for line in text.splitlines() if line.startswith("**Status:**"))
    for words in (
        "committed as `82de598`",
        "committed as `b5a571a`",
        "CI #260 (run 48831410927) at `0bf010f`",
        "accepted 2026-12-11 on the owner's authorization, OD-1 to OD-14 as revised",
        "no production child budget exists",
    ):
        assert words in status, words
    decisions = text[text.index("## Owner decisions") : text.index("## Evidence")]
    assert "Each is Proposed." not in text
    blocks = decisions.split("\n### OD-")[1:]
    assert len(blocks) == 14
    for number, block in enumerate(blocks, start=1):
        assert block.startswith(f"{number}:"), number
        assert block.rstrip().endswith("**Accepted 2026-12-11.**"), number
    evidence = " ".join(text[text.index("## Evidence") : text.index("## Revisit if")].split())
    assert "CI #260" in evidence and "is pending" not in evidence
    for number in range(1, 15):
        assert f"### OD-{number}:" in text, number
    for words in (
        "Exact contract.",
        "Alternatives considered.",
        "Security rationale.",
        "Compatibility impact.",
        "Implementation location.",
        "Supporting evidence.",
        "Remaining limitations.",
        "Recommended owner decision.",
    ):
        assert " ".join(text.split()).count(f"**{words}**") == 14, words
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    row = next(line for line in index.splitlines() if "[0085]" in line)
    assert row.startswith("| **[0085](0085-")
    assert "**Proposed**" not in row and "would amend" not in row
    assert "accepted 2026-12-11, OD-1 to OD-14 as revised" in row and "CI #260" in row
    row39 = next(line for line in index.splitlines() if "[0039](" in line)
    assert "schema version 17, the standing grants, by 0084" in row39
    assert "schema version 18, the budget ledger, by 0085" in row39
    assert "schema version 19, the ledger's new dimensions, by 0085" in row39
    row13 = next(line for line in index.splitlines() if "[0013](" in line)
    assert "point 4 refined by 0085" in row13
    for amended in (row39, row13):
        assert "0085 (Proposed)" not in amended
    manifest = (REPO_ROOT / "docs" / "adr" / "accepted.sha256").read_bytes().decode("utf-8")
    entries = re.findall(r"^[0-9a-f]{64}  \d{4}-[^\s]+\.md$", manifest, re.M)
    # ADR-0086's acceptance (2026-12-13) added a 75th, after ADR-0085's.
    assert len(entries) == 75
    # The 73 recorded before, byte for byte; ADR-0085's the one line after them.
    joined = "\n".join(entries[:73]) + "\n"
    assert hashlib.sha256(joined.encode("utf-8")).hexdigest() == ACCEPTED_DIGESTS_SHA256
    digest = hashlib.sha256(ADR.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert entries[73] == f"{digest}  {ADR_NAME}"
    assert sum(entry.endswith("  " + ADR_NAME) for entry in entries) == 1
    # M6.6 added ADR-0086, accepted 2026-12-13.
    assert _statuses() == {"accepted": 71, "proposed": 12, "superseded": 4}
    readme = _read(REPO_ROOT / "README.md")
    dash = chr(0x2013)
    assert f"87 architecture decision records (0000{dash}0086): 71 accepted" in readme
    proposed = f"12 Proposed (0051, 0060{dash}0061, 0065{dash}0066, 0068{dash}0074)."
    assert proposed in readme


# --- the report ------------------------------------------------------------------

REPORT_SECTIONS = (
    "Verified entry baseline",
    "Final M6.4 hosted closeout reconciliation",
    "Exact M6.5 scope",
    "ADR-0085 decision package",
    "Budget dimensions and units",
    "Numeric representation",
    "Root allocation provenance",
    "Conservation equations",
    "Reservation lifecycle",
    "Parent-child identity",
    "Replay protection",
    "Durable spend semantics",
    "Effect-intent linkage",
    "Exact settlement",
    "Nested settlement",
    "Unknown-outcome accounting",
    "Authority-ending integration",
    "Schema and migration",
    "Legacy consumption preservation",
    "Restart recovery",
    "Existing route-limit preservation",
    "Production `net.http` integration",
    "Production workload integration",
    "Process-stream accounting scope",
    "`PROXY_ONLY` accounting scope",
    "Other effect-route inventory",
    "Future token and money integration",
    "Concurrency evidence",
    "Property-based evidence",
    "Real-process crash evidence",
    "Adversarial findings",
    "Architecture boundaries",
    "Mutation results",
    "Production/test separation",
    "Full validation",
    "Remaining limitations",
    "Review status",
    "Owner decisions",
    "Required hosted evidence",
    "Formal-closeout prerequisites",
)


def test_the_report_has_its_forty_sections_in_order() -> None:
    headings = re.findall(r"^## (\d+)\. (.+)$", _read(REPORT), re.M)
    assert [(int(n), title) for n, title in headings] == list(enumerate(REPORT_SECTIONS, start=1))


# M6.5's own evidence, as its report recorded it before M6.5.1 extended the
# inventories: the first 26 cases, the first 12 claims, the first 16 windows.
M6_5_CASES = (
    "units-bounds-checked",
    "vector-closed-dimensions",
    "root-allocation-from-configuration",
    "database-refusals",
    "schema-bounds-are-the-ledgers",
    "restart-refills-nothing",
    "forged-count-fails-start",
    "migration-allocates-nothing",
    "property-conservation",
    "concurrent-last-unit",
    "spend-settle-race",
    "root-allocated-at-admission",
    "admission-replay-allocates-nothing",
    "workload-charged-at-intent",
    "workload-replay-charged-once",
    "route-ceiling-independent",
    "unknown-outcome-keeps-charge",
    "net-hop-charged-at-intent",
    "workload-hierarchy-ceiling",
    "approval-budget-integrity",
    "reservation-subtractive",
    "reservation-replay",
    "nested-settlement",
    "settlement-terminal",
    "topology-bounds",
    "net-hierarchy-ceiling",
)


def test_the_report_counts_are_the_evidence_contract() -> None:
    text = _read(REPORT)
    flat = " ".join(text.split())
    assert (
        "budget ledger: 26 cases in 21 tests, each once (component 4, end-to-end-fake-broker 7, "
        "isolated-positive 8, multi-handle-concurrency 2, property 1, structural 4)"
    ) in text
    assert set(M6_5_CASES) <= set(dw.BUDGET_EVIDENCE_CASES)
    for case in M6_5_CASES:
        assert f"`{case}`" in text, case
    assert "budget DWKP: 1 test, 28 cases contained" in flat
    for claim in dw.BUDGET_DWKP_CLAIMS[:12]:
        assert f"`{claim}`" in text, claim
    for case, _scenario, point, durable in dw.BUDGET_CRASH_CASES[:16]:
        row = f"| `{case}` | {point} | {'yes' if durable else 'no'} |"
        assert row in text, case
    # The report says where its account continues.
    assert "M6_5_1_RESOURCE_BUDGET_INTEGRATION.md" in text
    assert "budget ledger separation: 7 release artifacts, no test-only seam" in flat
    # The coverage matrix classifies every current effect route.
    for route in (
        "`net.http`",
        "`process.exec` (sandboxed workload)",
        "process output streams",
        "`PROXY_ONLY` tunnel bytes",
        "`fs.read`",
        "`fs.write`",
        "`fs.patch`",
        "`secret.use`",
        "`model.call`",
        "child agents",
    ):
        assert f"| {route} |" in text, route
    for classification in (
        "PRODUCTION INTEGRATED",
        "TEST-ONLY INTEGRATED",
        "FUTURE PRODUCER REQUIRED",
        "NOT EXERCISED",
    ):
        assert classification in text, classification


def test_the_report_claims_no_production_hierarchy_no_metering_no_review_and_no_m6_6() -> None:
    text = _read(REPORT)
    block = text[text.index("## Final status") :]
    for line in (
        "ADR-0085: PROPOSED",
        "RUNTIME BUDGET SELF-MINTING: DISABLED",
        "PRODUCTION TOKEN METERING: NOT IMPLEMENTED",
        "PRODUCTION PROVIDER COST METERING: NOT IMPLEMENTED",
        "INDEPENDENT HUMAN REVIEW: NOT PERFORMED",
        "GLOBAL REVIEW POLICY: UNCHANGED",
        "M6.5 HOSTED EVIDENCE: PENDING",
        "M6.5 ADR ACCEPTANCE: PENDING",
        "M6.5 FORMAL CLOSEOUT: PENDING",
        "READY FOR M6.6: NO",
        "M6.6 IMPLEMENTATION STARTED: NO",
        "RUNTIME BUDGET SELF-MINTING ENABLED: NO",
        "COMMIT CREATED: NO",
        "PUSH PERFORMED: NO",
    ):
        assert f"\n{line}\n" in block, line
    for claim in (
        "PRODUCTION CHILD-AGENT HIERARCHY: PRODUCTION INTEGRATED",
        "INDEPENDENT HUMAN REVIEW: PERFORMED",
        "M6.6 IMPLEMENTATION STARTED: YES",
        "READY FOR M6.6: YES",
        "ADR-0085: ACCEPTED",
    ):
        assert claim not in text, claim


def test_the_m6_4_closeout_records_its_own_hosted_verification() -> None:
    closeout = _read(REPO_ROOT / "docs" / "M6_4_FORMAL_CLOSEOUT.md")
    follow = closeout[closeout.index("## Follow-up, 2026-12-07: the closeout's hosted CI") :]
    for words in (
        "CI #246",
        "47708085415",
        "CI #247",
        "47716927637",
        "33/33",
        "CodeQL #60",
        "CodeQL #61",
    ):
        assert words in follow, words
    # The record before the follow-up is preserved as it was written.
    assert "FINAL CLOSEOUT COMMIT HOSTED CI: PENDING" in closeout


# --- the closeout (2026-12-11) ------------------------------------------------------

CLOSEOUT_SECTIONS = (
    "Verified baseline",
    "The M6.5 implementation",
    "The M6.5.1 resource integrations",
    "The separate dependency remediation",
    "The broker leak-test isolation",
    "PR #40 and PR #39",
    "Hosted CI: #259 and #260",
    "CodeQL",
    "Platform tests",
    "Budget ledger evidence",
    "The runtime's refusal",
    "Real-process crash evidence",
    "The real-OCI ledger cases",
    "Approval and standing-grant regressions",
    "Orderly shutdown",
    "Release artifact separation",
    "The integrated M5 gate",
    "Mutation evidence",
    "The owner's decisions A to I",
    "ADR-0085 accepted",
    "ADR inventory and digests",
    "The conservation contract",
    "Production route coverage",
    "The migrations, reconciled",
    "Dependencies and code scanning",
    "Review status",
    "The sole maintainer's decision",
    "Limitations kept",
    "M6.5's closure",
    "M6.6's entry: host execution under approval",
)


def test_the_closeout_has_its_thirty_sections_in_order() -> None:
    text = _read(CLOSEOUT)
    assert "@@" not in text, "an unfinished placeholder"
    headings = re.findall(r"^## (\d+)\. (.+)$", text, re.M)
    assert [(int(n), title) for n, title in headings] == list(enumerate(CLOSEOUT_SECTIONS, start=1))


# Each campaign the closeout names, and its inventory in the task runner.
CAMPAIGNS = {
    "budget ledger": "BUDGET_LEDGER_MUTATIONS",
    "`net.http`": "NET_HTTP_MUTATIONS",
    "sandbox workload (real OCI)": "WORKLOAD_MUTATIONS",
    "approval registry": "APPROVAL_REGISTRY_MUTATIONS",
    "authority concurrency": "CONCURRENCY_MUTATIONS",
    "authority shutdown": "SHUTDOWN_MUTATIONS",
    "sandbox release (real OCI)": "RELEASE_MUTATIONS",
}


def test_the_closeout_counts_are_the_evidence_contract() -> None:
    text = _read(CLOSEOUT)
    flat = " ".join(text.split())
    levels = Counter(dw.BUDGET_EVIDENCE_CASES.values())
    line = (
        f"budget ledger: {len(dw.BUDGET_EVIDENCE_CASES)} cases in {dw.BUDGET_EVIDENCE_TESTS} "
        "tests, each once ("
        + ", ".join(f"{level} {n}" for level, n in sorted(levels.items()))
        + ")"
    )
    assert line in text
    for case in set(dw.BUDGET_EVIDENCE_CASES) - set(M6_5_CASES):
        assert f"`{case}`" in text, case
    assert "**The 11 isolated-positive cases are test-build cases; none is evidence" in flat
    assert f"budget DWKP: 2 tests, {len(dw.BUDGET_DWKP_CASES)} cases contained" in text
    for claim in dw.BUDGET_DWKP_RESOURCE_CLAIMS:
        assert f"`{claim}`" in text, claim
    assert (
        f"budget ledger crash evidence: {len(dw.BUDGET_CRASH_CASES)} cases, each a real process"
        in flat
    )
    for case, _scenario, point, _durable in dw.BUDGET_CRASH_CASES[16:]:
        assert f"({point})" in text and case.replace("migration-19-", "") in text, case
    assert "These are process kills, not power loss" in flat
    ledger = [case for suite, case in dw.EGRESS_CASES if case.startswith("ledger-")]
    assert len(ledger) == 5
    for case in ledger:
        assert re.search(rf"^\| `{case}` \| `[^`]+` \| ", text, re.M), case
    for scan in ("approval registry", "standing grant", "budget ledger"):
        assert f"{scan} separation: 7 release artifacts, no test-only seam" in text, scan
    # The mutation table is the task runner's inventory, and it sums.
    table = text[text.index("| campaign | meaningful mutants killed |") :]
    table = table[: table.index("\n\n")]
    total = 0
    for name, inventory in CAMPAIGNS.items():
        n = len(getattr(dw, inventory))
        assert f"| {name} | {n} of {n} |" in table, name
        total += n
    assert total == 271 and "| | **271 of 271** |" in table
    assert "it is not added to the 92" in flat
    for letter in "ABCDEFGHI":
        assert re.search(rf"^\| {letter} \| [a-zA-Z`_ ]+ \| ", text, re.M), letter
    for number in range(1, 15):
        assert f"| OD-{number} | " in text, number
    for row in (
        "| Accepted | 69 | **70** |",
        "| Proposed | 13 | **12** (0051, 0060-0061, 0065-0066, 0068-0074) |",
        "| `accepted.sha256` entries | 73 | **74** |",
    ):
        assert row in text, row


# The closeout's final status: what it must say, and what it may never say.
REQUIRED = (
    "ADR-0085: ACCEPTED (OD-1 TO OD-14, AS REVISED)",
    "ACCEPTED DIGEST ENTRIES: 74 (1 NEW; 73 PRESERVED)",
    "CI REQUIREMENTS: UNCHANGED",
    "MACOS EXCEPTION CREATED: NO",
    "M5 EVALS: 2 PASSED, 2 PENDING",
    "INDEPENDENT HUMAN REVIEW: DEFERRED; NOT PERFORMED",
    "GOVERNANCE COMPLIANCE: NOT MET",
    "GLOBAL REVIEW POLICY: UNCHANGED",
    "M6.5.2 CREATED: NO",
    "FINAL CLOSEOUT COMMIT HOSTED CI: PENDING",
    "PRODUCTION CHILD-AGENT AUTHORITY ENABLED: NO",
    "COMMITTED CHARGE REFUNDS ENABLED: NO",
    "A2 PRESENCE FACTOR ENABLED: NO",
    "PRODUCTION STANDING GRANT CREATION ENABLED: NO",
    "HOST-LOCAL EXECUTION ENABLED: NO",
    "M6.6 IMPLEMENTATION STARTED: NO",
)
FORBIDDEN = (
    "COMMITTED CHARGE REFUNDS ENABLED: YES",
    "RUNTIME BUDGET SELF-MINTING ENABLED: YES",
    "PRODUCTION CHILD-AGENT AUTHORITY ENABLED: YES",
    "A2 PRESENCE FACTOR ENABLED: YES",
    "PRODUCTION STANDING GRANT CREATION ENABLED: YES",
    "PRODUCTION STANDING GRANT USE ENABLED: YES",
    "HOST-LOCAL EXECUTION ENABLED: YES",
    "INDEPENDENT HUMAN REVIEW: PERFORMED",
    "GOVERNANCE COMPLIANCE: MET",
    "M6.6 IMPLEMENTATION STARTED: YES",
    "M5 EVALS: 4 PASSED",
    "MACOS EXCEPTION CREATED: YES",
    "M6.5.2 CREATED: YES",
    "MIGRATION-CREATED AUTHORITY: YES",
    "INDEPENDENT ROUTE CEILINGS: REPLACED",
    "PREVIOUS ACCEPTED DIGESTS: CHANGED",
)


def _violations(text: str) -> list[str]:
    """What the closeout's final status lacks or claims that it must not."""
    block = text[text.index("## Final status") :]
    missing = [line for line in REQUIRED if f"\n{line}\n" not in block]
    claimed = [claim for claim in FORBIDDEN if claim in text]
    return missing + claimed


def test_the_closeout_claims_no_child_hierarchy_refund_a2_review_or_m6_6() -> None:
    text = _read(CLOSEOUT)
    assert _violations(text) == []
    flat = " ".join(text.split())
    for words in (
        "**No production child budget exists.**",
        "**That review has not been performed**",
        "an exemption for any later change",
        "a CI evidence exception",
        "**Compliance: not met.**",
        "no record 0086 exists",
        "Nothing of it is started here.",
        "A1 is never recorded or accepted as A2",
    ):
        assert words in flat, words
    # The controls: each forbidden claim, and each required line removed, is
    # caught.
    for claim in FORBIDDEN:
        assert claim in _violations(text + "\n" + claim + "\n"), claim
    for line in REQUIRED:
        assert line in _violations(text.replace(f"\n{line}\n", "\n")), line
