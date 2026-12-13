"""M6.5.1 (ADR-0085, revised, Proposed): process output and `PROXY_ONLY`
allowances in the budget ledger -- the record.

What these tests hold, each from the code, the schema or the task runner,
with a control showing the check can fail:

* **Schema 19 and eight closed dimensions**, one list in Rust and in the
  schema's `CHECK`, three spend sources, each spending only its own.
* **A workload is charged its capture capacity at the final bound**: both
  streams, from the authority's plan, never the request, in the fit and in
  the intent's charge alike, and the database takes no other amount.
* **A `PROXY_ONLY` environment is charged before it is prepared**: the fit,
  then the environment's row, then its charge, in the preparation's intent
  -- no broker call in it -- and a budget refusal answered as one.
* **Nothing committed is refunded**: spends and allowances are immutable in
  the schema, and no shipped source writes either.
* **The broker's and the routes' own ceilings stand beside the ledger.**
* **The migration mints nothing**: an older node keeps contract 18 and
  zero of each new dimension; rows return before triggers exist.
* **The evidence tells production from test builds**: no new case is
  labelled above its level, the real-OCI cases are the ledger's, and the
  task's own judge refuses a mislabelled, missing or repeated case.
* **The record and report say only that**: ADR-0085 revised, then accepted
  (2026-12-11) with its one digest after the 73 earlier ones; the report's
  sections, counts, coverage matrix and decision package, its final status
  kept as written (pending when written) and a dated follow-up; no M6.6 and
  no independent review claimed.

M6.5's own record, as it was at schema 18, stays
`test_m6_5_budget_ledger.py`'s.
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
REPORT = REPO_ROOT / "docs" / "M6_5_1_RESOURCE_BUDGET_INTEGRATION.md"
# The 73 accepted and historical digests, hashed as their lines in manifest
# order: unchanged since 3bf50ab. M6.5.1 added none; ADR-0085's acceptance
# (2026-12-11) adds its own after them.
ACCEPTED_DIGESTS_SHA256 = "db3bddb6a3c433de64664e321f0fa129f7e9356ad75c9ad750efbb5a7849f24c"

DIMENSIONS = (
    "net_requests",
    "net_bytes_out",
    "net_bytes_in",
    "workload_launches",
    "workload_seconds",
    "process_output_bytes",
    "proxy_bytes_out",
    "proxy_bytes_in",
)
ADDED = ("process_output_bytes", "proxy_bytes_out", "proxy_bytes_in")

# M6.5.1's evidence: 24 ledger cases and the five real-OCI `ledger-*` cases.
NEW_CASES = {
    "process-output-charge-bounds": "component",
    "proxy-allowance-charge-bounds": "component",
    "run-resources-configured-or-derived": "component",
    "spend-at-its-intents-bound": "structural",
    "uncharged-effect-fails-start": "structural",
    "schema-19-migration-preserves-history": "structural",
    "concurrent-last-new-dimension-unit": "multi-handle-concurrency",
    "concurrent-preparations-charge-once": "multi-handle-concurrency",
    "preparation-racing-release": "multi-handle-concurrency",
    "output-charged-at-policy-narrowed-bound": "end-to-end-fake-broker",
    "output-exhaustion-refuses-launch": "end-to-end-fake-broker",
    "output-ceiling-independent": "end-to-end-fake-broker",
    "output-charge-kept-every-outcome": "end-to-end-fake-broker",
    "output-approval-not-spent-on-refusal": "end-to-end-fake-broker",
    "proxy-allowance-charged-at-preparation": "end-to-end-fake-broker",
    "authority-broker-allowance-consistent": "end-to-end-fake-broker",
    "proxy-environment-reuse-charged-once": "end-to-end-fake-broker",
    "proxy-failure-keeps-charge": "end-to-end-fake-broker",
    "proxy-recreation-no-refill": "end-to-end-fake-broker",
    "proxy-exhaustion-refuses-preparation": "end-to-end-fake-broker",
    "no-network-no-proxy-authority": "end-to-end-fake-broker",
    "output-hierarchy-ceiling": "isolated-positive",
    "proxy-hierarchy-ceiling": "isolated-positive",
    "mixed-dimension-reservation": "isolated-positive",
}
OCI_CASES = (
    "ledger-allowance-charged-with-the-intent",
    "ledger-workload-uses-the-charged-environment",
    "ledger-workload-capture-charged-at-its-bound",
    "ledger-new-environment-charged-anew",
    "ledger-exhausted-preparation-creates-nothing",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _const(name: str) -> str:
    """A raw-string SQL constant of `state/schema.rs`."""
    text = _read(STATE / "schema.rs")
    start = text.index(f'const {name}: &str = r"')
    body = text[start + len(f'const {name}: &str = r"') :]
    return body[: body.index('";\n')]


def _fn(path: Path, name: str) -> str:
    """The body of `fn name` in `path`, to the next top-level item."""
    text = _read(path)
    start = re.search(rf"\n(pub(\([a-z]+\))? )?fn {name}\b", text)
    assert start, (path, name)
    rest = text[start.end() :]
    end = re.search(r"\n(///|#\[|pub(\([a-z]+\))? fn |fn |impl |mod |const |struct |enum )", rest)
    return rest[: end.start()] if end else rest


def _listed(sql: str, column: str) -> list[str]:
    """The quoted values of a `column IN (...)` list in `sql`, the first one."""
    found = re.search(rf"\b{column}\s+IN\s+\(([^)]*)\)", sql)
    assert found, column
    return re.findall(r"'([a-z_A-Z]+)'", found.group(1))


def _in_order(text: str, markers: tuple[str, ...]) -> bool:
    """Each marker present once, in this order."""
    places = [text.find(m) for m in markers]
    return all(p >= 0 and text.count(m) == 1 for p, m in zip(places, markers, strict=True)) and (
        places == sorted(places)
    )


# --- the dimensions and the schema -----------------------------------------------


def test_the_store_is_schema_19_and_the_ledger_has_eight_closed_dimensions() -> None:
    schema = _read(STATE / "schema.rs")
    assert "pub(super) const CURRENT_VERSION: i64 = 19;" in schema
    assert re.search(r"to: 19,\s*\n\s*sql: SCHEMA_V19", schema)
    assert dw.BUDGET_CRASH_SCHEMA == 19
    budget = _read(STATE / "budget.rs")
    spelled = re.findall(r'Self::[A-Za-z]+ => "([a-z_]+)",', budget)[: len(DIMENSIONS)]
    assert tuple(spelled) == DIMENSIONS
    added = budget[budget.index("const ADDED_IN_19: [Self; 3] = [") :]
    added = added[: added.index("];")]
    assert len(re.findall(r"Self::[A-Za-z]+", added)) == 3
    v19 = _const("SCHEMA_V19")
    assert tuple(_listed(v19, "dimension")) == DIMENSIONS
    assert _listed(v19, "source") == ["NET_HOP", "WORKLOAD", "PROXY_ENVIRONMENT"]
    # Each source spends its own dimensions alone.
    for source, own in (
        ("NET_HOP", ("net_requests", "net_bytes_out", "net_bytes_in")),
        ("WORKLOAD", ("workload_launches", "workload_seconds", "process_output_bytes")),
        ("PROXY_ENVIRONMENT", ("proxy_bytes_out", "proxy_bytes_in")),
    ):
        clause = v19[v19.index(f"(source = '{source}' AND hop") :]
        assert tuple(_listed(clause, "dimension")) == own, source
    # The control: schema 18's list is M6.5's five, so the reading is real.
    assert tuple(_listed(_const("SCHEMA_V18"), "dimension")) == DIMENSIONS[:5]


# --- process output -------------------------------------------------------------


def _arguments(body: str, name: str) -> list[str]:
    """The argument text of each call of `name` in `body`, parentheses
    balanced."""
    found = []
    for match in re.finditer(rf"\b{name}\(", body):
        depth, at = 1, match.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(body[at], 0)
            at += 1
        found.append(" ".join(body[match.end() : at - 1].split()))
    return found


def _charged_from_plan(body: str) -> bool:
    """Every `workload_charge` call in `body` takes the plan's stream bound."""
    calls = _arguments(body, "workload_charge")
    return bool(calls) and all(c.rstrip(", ").endswith("plan.stream_limit") for c in calls)


def test_a_workload_is_charged_its_capture_capacity_at_the_final_bound() -> None:
    workload = STATE / "workload.rs"
    # The fit, before any approval or grant is settled, and the charge with
    # the intent: both from the authority's plan, never the request.
    for name in ("decide", "record_intent"):
        body = _fn(workload, name)
        assert _charged_from_plan(body), name
    assert _read(workload).count("workload_charge(") == 2
    budget = _read(STATE / "budget.rs")
    charge = budget[budget.index("pub(crate) fn workload_charge(") :]
    charge = charge[: charge.index("\n}\n")]
    assert "process_output_bytes: Units(u64::from(stream_limit).saturating_mul(2))" in charge
    assert "pub(crate) const MAX_OUTPUT_PER_WORKLOAD: u64 = 2 * 131_072;" in budget
    assert "const _: () = assert!(StreamLimit::MAX == 131_072);" in budget
    # The database takes a capture spend only at its row's bound.
    assert "WHEN 'process_output_bytes' THEN 2 * w.stream_limit END" in " ".join(
        _const("SCHEMA_V19").split()
    )
    # The control: a charge from the request is caught.
    assert not _charged_from_plan(
        "let fits = fits(work, run, &budget::workload_charge(s, asked.stream_limit));"
    )
    assert not _charged_from_plan("no charge at all")


# --- PROXY_ONLY -----------------------------------------------------------------

PREPARATION_ORDER = (
    "let allowance = match allowance(work, run, egress.as_ref())?",
    '"INSERT INTO environment (',
    "charge_allowance(work, run, &environment, allowance.as_ref())?;",
    "Ok(Begun::Intent(",
)


def test_a_proxy_only_environment_is_charged_before_its_preparation_is_sent() -> None:
    body = _fn(STATE / "environment.rs", "begin_prepare")
    assert _in_order(body, PREPARATION_ORDER)
    # The intent's transaction asks no broker: the request follows its commit.
    assert "broker" not in body.lower().replace("// the broker", "")
    assert "egress_upload_bytes, egress_download_bytes" in body
    route = _read(STATE / "workload_route.rs")
    assert 'EnvironmentReply::Refused("BUDGET_EXHAUSTED")' in route
    assert '("BUDGET_EXHAUSTED", ToolRefusalReasonV5::BudgetExhausted)' in route
    v19 = " ".join(_const("SCHEMA_V19").split())
    assert "WHEN 'proxy_bytes_out' THEN e.egress_upload_bytes" in v19
    assert "WHEN 'proxy_bytes_in' THEN e.egress_download_bytes" in v19
    assert "CREATE UNIQUE INDEX budget_spend_once_per_environment" in v19
    # The control: a charge after the intent, or a row before the fit, is
    # caught.
    swapped = list(PREPARATION_ORDER)
    swapped[2], swapped[3] = swapped[3], swapped[2]
    assert not _in_order("\n".join(swapped), PREPARATION_ORDER)
    assert not _in_order("\n".join(PREPARATION_ORDER[1:]), PREPARATION_ORDER)


# --- no refund ------------------------------------------------------------------

REFUND = re.compile(
    r"UPDATE\s+budget_spend|DELETE\s+FROM\s+budget_spend|UPDATE\s+environment\s+SET\s+egress_",
    re.I,
)


def _shipped_rust() -> list[Path]:
    """Every Rust source a shipped build compiles from: no test file."""
    return [
        path
        for path in sorted((REPO_ROOT / "crates").glob("*/src/**/*.rs"))
        if not path.name.endswith("tests.rs") and "tests" not in path.parts
    ]


def test_no_committed_charge_is_refunded() -> None:
    v19 = " ".join(_const("SCHEMA_V19").split())
    for trigger in (
        "CREATE TRIGGER budget_spend_no_update BEFORE UPDATE ON budget_spend",
        "CREATE TRIGGER budget_spend_no_delete BEFORE DELETE ON budget_spend",
        "CREATE TRIGGER environment_allowance_fixed BEFORE UPDATE OF egress_upload_bytes,",
        "CREATE TRIGGER budget_node_contract_fixed BEFORE UPDATE OF contract ON budget_node",
    ):
        assert trigger in v19, trigger
    sources = _shipped_rust()
    assert len(sources) > 100
    writers = [str(p.relative_to(REPO_ROOT)) for p in sources if REFUND.search(_read(p))]
    assert writers == []
    rules = _read(REPO_ROOT / "architecture.toml")
    assert "TX081" in rules
    assert 'id = "TX084"' in rules or "TX084" in rules
    # The control: the scan finds a refund when one is written.
    assert REFUND.search('tx.execute("UPDATE budget_spend SET amount = 0", [])')
    assert REFUND.search("DELETE FROM budget_spend WHERE environment_id = ?1")


# --- the independent ceilings ---------------------------------------------------


def test_the_broker_and_route_ceilings_stand_beside_the_ledger() -> None:
    tunnel = _read(REPO_ROOT / "crates" / "dwkd-broker" / "src" / "egress" / "tunnel.rs")
    assert "let upload = Budget::new(grant.max_upload_bytes.get());" in tunnel
    assert "let download = Budget::new(grant.max_download_bytes.get());" in tunnel
    # Each ceiling's own refusal is evidenced beside the ledger's.
    for case in ("route-ceiling-independent", "output-ceiling-independent"):
        assert dw.BUDGET_EVIDENCE_CASES[case] == "end-to-end-fake-broker"
    # The stream bound is the schema's, unchanged: at most 131 072 a stream.
    assert "stream_limit      INTEGER NOT NULL CHECK (stream_limit BETWEEN 1 AND 131072)" in (
        _read(STATE / "schema.rs")
    )


# --- the migration --------------------------------------------------------------


def test_the_migration_gives_an_older_run_nothing_new() -> None:
    v19 = _const("SCHEMA_V19")
    flat = " ".join(v19.split())
    assert "ALTER TABLE budget_node ADD COLUMN contract INTEGER NOT NULL DEFAULT 18" in flat
    assert "WHEN NEW.contract != 19" in flat
    assert "pub(crate) const LEDGER_CONTRACT: i64 = 19;" in _read(STATE / "budget.rs")
    zero = flat[flat.index("SELECT n.node_id, d.dimension, 0, 0, 0, 0 FROM budget_node n") :]
    zero = zero[: zero.index(";")]
    assert tuple(re.findall(r"SELECT '([a-z_]+)'", zero)) == ADDED
    # Every older row returns before any trigger exists to judge it.
    restored = flat.index("FROM temp.budget_line_18;")
    spends = flat.index("FROM temp.budget_spend_18;")
    first_trigger = flat.index("CREATE TRIGGER budget_line_")
    assert restored < first_trigger and spends < first_trigger
    assert "SELECT node_id, dimension, source, invocation_id, hop, NULL, amount, spent_ms" in flat
    # The start asks of an older run only what its contract owed: a workload
    # its two spends, an environment none, and zero of each new dimension.
    budget = " ".join(_read(STATE / "budget.rs").replace("\\\n", " ").split())
    uncharged = budget[budget.index("const UNCHARGED: &[(&str, &str)] = &[") :]
    uncharged = uncharged[: uncharged.index("];")]
    for words in (
        "!= CASE r.contract WHEN 18 THEN 2 ELSE 3 END",
        "WHERE r.contract != 18 AND e.network = 'PROXY_ONLY'",
        "WHERE n.contract = 18 AND l.dimension IN ('process_output_bytes', 'proxy_bytes_out', "
        "'proxy_bytes_in') AND l.allocated != 0",
    ):
        assert words in uncharged, words


# --- the evidence ---------------------------------------------------------------


def _line(case: str, level: str) -> str:
    return (
        f'{dw.BUDGET_EVIDENCE_PREFIX}{{"suite":"{dw.BUDGET_EVIDENCE_SUITE}",'
        f'"case":"{case}","level":"{level}","outcome":"x","count":1}}'
    )


def test_the_evidence_tells_production_from_test_builds() -> None:
    for case, level in NEW_CASES.items():
        assert dw.BUDGET_EVIDENCE_CASES.get(case) == level, case
    assert len(dw.BUDGET_EVIDENCE_CASES) == 50
    assert dw.BUDGET_EVIDENCE_TESTS == 39
    assert len(dw.BUDGET_DWKP_CASES) == 40
    assert len(dw.BUDGET_CRASH_CASES) == 25
    levels = Counter(NEW_CASES.values())
    assert "real-oci" not in levels
    # Every new hierarchy case is a test build's.
    assert {c for c, lv in NEW_CASES.items() if lv == "isolated-positive"} == {
        "output-hierarchy-ceiling",
        "proxy-hierarchy-ceiling",
        "mixed-dimension-reservation",
    }
    for case in OCI_CASES:
        assert ("sandbox-authority-egress", case) in dw.EGRESS_CASES, case
        assert dw.attribution("sandbox-authority-egress", case) == (
            "real-oci",
            frozenset({"authority-ledger"}),
        ), case
    # The task's own judge: the whole inventory passes, and a case labelled
    # above its level, a missing case or a repeated one fails it.
    lines = [_line(case, level) for case, level in dw.BUDGET_EVIDENCE_CASES.items()]
    assert len(_judge("\n".join(lines))) == 50
    raised = _line("proxy-allowance-charged-at-preparation", "real-oci")
    for broken in (
        [raised if "proxy-allowance-charged-at-preparation" in ln else ln for ln in lines],
        [ln for ln in lines if "output-charged-at-policy-narrowed-bound" not in ln],
        [*lines, lines[-1]],
    ):
        with pytest.raises(dw.TaskError):
            _judge("\n".join(broken))


def _judge(output: str) -> list[dict[str, object]]:
    """`budget-ledger-evidence`'s own judgement of its output."""
    return dw.require_approver_cases(
        output,
        prefix=dw.BUDGET_EVIDENCE_PREFIX,
        suite=dw.BUDGET_EVIDENCE_SUITE,
        cases=dw.BUDGET_EVIDENCE_CASES,
    )


# --- the record -----------------------------------------------------------------


def test_adr_0085_is_revised_then_accepted_with_its_one_digest() -> None:
    text = _read(ADR)
    assert re.search(r"^\*\*Status:\*\*\s*Accepted\b", text, re.M)
    history = text[text.index("## Revision history") : text.index("## Owner decisions")]
    assert "**Original (M6.5, 2026-12-07).**" in history
    assert "**Revision 1 (M6.5.1, 2026-12-10).**" in history
    table = text[text.index("### 1. Dimensions and units") : text.index("### 2.")]
    assert tuple(re.findall(r"^\| `([a-z_]+)` \|", table, re.M)) == DIMENSIONS
    for number in range(1, 15):
        assert f"### OD-{number}:" in text, number
    manifest = _read(REPO_ROOT / "docs" / "adr" / "accepted.sha256")
    entries = re.findall(r"^[0-9a-f]{64}  \d{4}-[^\s]+\.md$", manifest, re.M)
    # ADR-0086's acceptance (2026-12-13) added a 75th, after ADR-0085's.
    assert len(entries) == 75
    joined = "\n".join(entries[:73]) + "\n"
    assert hashlib.sha256(joined.encode("utf-8")).hexdigest() == ACCEPTED_DIGESTS_SHA256
    digest = hashlib.sha256(ADR.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert entries[73] == f"{digest}  {ADR_NAME}"
    assert history.count("**Acceptance (2026-12-11).**") == 1
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    row = next(line for line in index.splitlines() if "[0085]" in line)
    assert row.startswith("| **[0085](") and "**Proposed**" not in row and "eight" in row


REPORT_SECTIONS = (
    "Verified baseline",
    "Hosted CI #257",
    "Separate dependency remediation",
    "Broker leak-test correction",
    "Original M6.5 residuals",
    "New resource dimensions",
    "Trusted root allocation",
    "Operator configuration and defaults",
    "Process-output bound semantics",
    "Policy narrowing",
    "Atomic workload charge",
    "Approval transaction integrity",
    "`PROXY_ONLY` allowance semantics",
    "Environment-preparation charge",
    "Authority-to-broker allowance consistency",
    "Existing environment reuse",
    "Environment recreation and non-refill",
    "Conservative failure accounting",
    "Independent route ceilings",
    "Store migration",
    "Legacy allocation preservation",
    "Conservation",
    "Concurrency",
    "Crash recovery",
    "Production evidence",
    "Property evidence",
    "Architecture enforcement",
    "Mutation evidence",
    "Security-review findings",
    "Remaining limitations",
    "Revised ADR-0085 decisions",
    "Actual local validation",
    "Required hosted verification",
    "Formal-closeout prerequisites",
)
COVERAGE = {
    "`net.http` requests": "PRODUCTION INTEGRATED",
    "`net.http` outbound bytes": "PRODUCTION INTEGRATED",
    "`net.http` inbound bytes": "PRODUCTION INTEGRATED",
    "workload launches": "PRODUCTION INTEGRATED",
    "workload seconds": "PRODUCTION INTEGRATED",
    "process output capture capacity": "PRODUCTION INTEGRATED",
    "`PROXY_ONLY` upload allowance": "PRODUCTION INTEGRATED",
    "`PROXY_ONLY` download allowance": "PRODUCTION INTEGRATED",
    "distinct-origin ceilings": "INDEPENDENT CEILING PRESERVED",
    "tunnel-count ceilings": "INDEPENDENT CEILING PRESERVED",
    "filesystem operations": "UNSUPPORTED",
    "secret operations": "UNSUPPORTED",
    "model input tokens": "FUTURE PRODUCER REQUIRED",
    "model output tokens": "FUTURE PRODUCER REQUIRED",
    "provider cost": "FUTURE PRODUCER REQUIRED",
    "production child-agent reservations": "TEST-ONLY INTEGRATED",
}


def test_the_report_has_its_sections_matrix_and_decision_package() -> None:
    text = _read(REPORT)
    assert "@@" not in text, "an unfinished placeholder"
    headings = re.findall(r"^## (\d+)\. (.+)$", text, re.M)
    assert [(int(n), title) for n, title in headings] == list(enumerate(REPORT_SECTIONS, start=1))
    matrix = text[text.index("## Route coverage matrix") : text.index("## ADR-0085 owner")]
    rows = {
        row.split("|")[1].strip(): row.split("|")[-2].strip()
        for row in matrix.splitlines()
        if row.startswith("| ") and not row.startswith("| Resource") and "---" not in row
    }
    assert set(rows) == set(COVERAGE)
    for resource, classification in COVERAGE.items():
        assert rows[resource].startswith(classification), resource
    # Environment-level allowance accounting and capture capacity, said so.
    assert "not per-tunnel mediation" in " ".join(matrix.split())
    package = text[text.index("## ADR-0085 owner decision package") : text.index("## The evidence")]
    for letter in "ABCDEFGHI":
        assert re.search(rf"^\*\*{letter}\. [A-Z][a-z]", package, re.M), letter
    for label in ("*Rationale:*", "*Compatibility:*", "*Location:*", "*Hosted:*"):
        assert package.count(label) == 9, label
    assert package.count("*Recommended:*") == 9


def test_the_report_counts_are_the_evidence_contract() -> None:
    text = _read(REPORT)
    flat = " ".join(text.split())
    levels = Counter(dw.BUDGET_EVIDENCE_CASES.values())
    line = (
        f"budget ledger: {len(dw.BUDGET_EVIDENCE_CASES)} cases in {dw.BUDGET_EVIDENCE_TESTS} "
        "tests, each once ("
        + ", ".join(f"{level} {n}" for level, n in sorted(levels.items()))
        + ")"
    )
    assert line in text
    assert f"budget DWKP: 2 tests, {len(dw.BUDGET_DWKP_CASES)} cases contained" in flat
    assert (
        f"budget ledger crash evidence: {len(dw.BUDGET_CRASH_CASES)} cases, each a real process"
        in flat
    )
    for case, _scenario, point, durable in dw.BUDGET_CRASH_CASES[16:]:
        assert f"| `{case}` | {point} | {'yes' if durable else 'no'} |" in text, case
    for case in (*NEW_CASES, *OCI_CASES):
        assert f"`{case}`" in text, case
    for claim in dw.BUDGET_DWKP_RESOURCE_CLAIMS:
        assert f"`{claim}`" in text, claim


def test_the_report_claims_no_acceptance_no_review_no_hosted_result_and_no_m6_6() -> None:
    text = _read(REPORT)
    block = text[text.index("## Final status") :]
    for line in (
        "ADR-0085: REVISED PROPOSED",
        "STORE SCHEMA: 19",
        "RUNTIME BUDGET SELF-MINTING: DISABLED",
        "PROCESS OUTPUT ACTUAL-USAGE REFUNDS: DISABLED",
        "PROXY ALLOWANCE REFUNDS: DISABLED",
        "PER-TUNNEL AUTHORITY MEDIATION: NOT INTRODUCED",
        "PRODUCTION CHILD-AGENT AUTHORITY: NOT INTRODUCED",
        "PROVIDER TOKEN METERING: NOT IMPLEMENTED",
        "PROVIDER COST METERING: NOT IMPLEMENTED",
        "GLOBAL REVIEW POLICY: UNCHANGED",
        "M6.5.1 HOSTED VERIFICATION: PENDING",
        "ADR-0085 FINAL ACCEPTANCE: PENDING",
        "M6.5 FORMAL CLOSEOUT: PENDING",
        "READY FOR M6.6: NO",
        "M6.6 IMPLEMENTATION STARTED: NO",
        "COMMIT CREATED: NO",
        "PUSH PERFORMED: NO",
        "BRANCH CREATED OR SWITCHED: NO",
    ):
        assert f"\n{line}\n" in block, line
    assert re.search(r"\nINDEPENDENT HUMAN REVIEW: NOT PERFORMED\b", block)
    for claim in (
        "ADR-0085: ACCEPTED",
        "INDEPENDENT HUMAN REVIEW: PERFORMED",
        "M6.5.1 HOSTED VERIFICATION: PASS",
        "M6.6 IMPLEMENTATION STARTED: YES",
        "READY FOR M6.6: YES",
        "PER-TUNNEL AUTHORITY MEDIATION: INTRODUCED",
        "COMMIT CREATED: YES",
    ):
        assert claim not in text, claim
    # The report's status was true when written; its follow-up says what since.
    follow = text[text.index("## Follow-up, 2026-12-11") : text.index("## Route coverage matrix")]
    for words in ("`b5a571a`", "CI #259", "CI #260", "33 of 33", "M6_5_FORMAL_CLOSEOUT.md"):
        assert words in follow, words
    plan = _read(REPO_ROOT / "docs" / "M6_IMPLEMENTATION_PLAN.md")
    assert "| M6.5.1 | complete (`b5a571a`); part of M6.5's closure |" in plan
    # M6.6 (2026-12-12) was implemented after this report and closed on 2026-12-13.
    assert "| M6.6 | complete; closed by the sole maintainer's decision," in plan
