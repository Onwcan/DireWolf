"""M6.3.1 (ADR-0082, Proposed): approval fatigue and revocation -- the record.

What these tests hold, each from the code or the task runner rather than from
the mutation table:

* **The fault's order.** In the transaction of a binding's third denial the
  run is ended first, then the denial recorded, then the fault and its audit,
  then the environment's destruction begun (ADR-0082 §4, §5).
* **The ending section first.** `serve_approver` and the tests' seam enter
  ADR-0064's ending section before their transaction, drop it after, and
  perform the run's end after that.
* **The inventories are the tests' own lines** -- the route tests', the
  production test's and the identity test's -- and the suite is its tests.
* **The bounds are constants**, the protocol still version 1, and the record
  -- ADR-0082, accepted 2026-12-01 with ADR-0081 -- indexed, counted and
  digested, each decision marked accepted on its named hosted evidence.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

STATE = REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state"
REGISTRY = STATE / "approvals.rs"
ADR = (
    REPO_ROOT
    / "docs"
    / "adr"
    / (
        "0082-a-per-run-request-rate-a-repetition-fault-that-ends-the-run-"
        "and-the-grantors-revocation.md"
    )
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _body(text: str, start: str) -> str:
    """From `start` to the end of its item: the first line that is `}` at the
    same indentation as `start`'s line."""
    at = text.index(start)
    line_start = text.rindex("\n", 0, at) + 1
    indent = text[line_start:at]
    end = text.index("\n" + indent + "}\n", at)
    return text[at:end]


# --- the code's order (the mutation review's record stage) -----------------


def test_a_fault_ends_the_run_before_its_denial_and_records_after_it() -> None:
    body = _body(_read(REGISTRY), "fn fault(")
    order = [
        "UPDATE run SET state = 'REAPED'",
        "deny(work, request, pending, approver, now)?;",
        "CrashPoint::ApprovalBeforeFault",
        "INSERT INTO run_fault",
        "AuditEvent::RunFaulted",
        'environment::begin_run_end(work, &run, "REPETITION")',
    ]
    found = [body.index(step) for step in order]
    assert found == sorted(found), order


def test_serve_approver_enters_the_ending_section_before_its_transaction() -> None:
    registry = _read(REGISTRY)
    for start in ("pub(crate) fn serve_approver(", "pub(crate) fn decide_approval("):
        body = _body(registry, start)
        order = [
            "self.shared.gate.ending()?",
            "self.transact(",
            "drop(ending);",
            "self.end_runs(teardown, CrashPoint::RepetitionAfterIntent)?;",
        ]
        found = [body.index(step) for step in order]
        assert found == sorted(found), start
    # The witness is asked for where an end of authority is written.
    assert registry.count("ending_held(ending,") == 2
    gate = _read(STATE / "gate.rs")
    assert "pub(crate) fn is_ending(&self) -> bool {" in gate


# --- the inventories --------------------------------------------------------


def _calls(path: Path, function: str) -> dict[str, str]:
    """`function("case", "outcome", LEVEL)` calls: case to the level's name."""
    text = _read(path)
    calls = re.findall(function + r'\(\s*"([a-z0-9-]+)",\s*"[^"]*",\s*([A-Z0-9_]+),?\s*\)', text)
    return dict(calls)


def test_the_inventories_are_the_tests_own_lines() -> None:
    route = _calls(STATE / "hardening_route_tests.rs", "evidence")
    levels = {"COMPONENT": "component", "E2E": "end-to-end-fake-broker"}
    assert {case: levels[level] for case, level in route.items()} == dw.APPROVAL_HARDENING_CASES
    workload = REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "sandbox_workload.rs"
    production = _calls(workload, "hardening_evidence")
    levels = {"OCI": "real-oci-production", "PRODUCTION": "real-production"}
    assert {
        case: levels[level] for case, level in production.items()
    } == dw.APPROVAL_HARDENING_PRODUCTION_CASES
    transport = _read(REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "transport_approver.rs")
    named = set(re.findall(r'revocation_evidence\("([a-z0-9-]+)"\)', transport))
    generated = {f"cross-uid-{who}-cannot-revoke" for who in ("runtime", "other")}
    assert named | generated == set(dw.APPROVER_REVOCATION_IDENTITY_CASES)


def test_the_suite_is_its_tests_and_no_case_is_labelled_above_its_level() -> None:
    route = _read(STATE / "hardening_route_tests.rs")
    assert len(re.findall(r"\n#\[test\]\nfn m6_3_1_\w+\(", route)) == dw.APPROVAL_HARDENING_TESTS
    assert set(dw.APPROVAL_HARDENING_CASES.values()) == {"component", "end-to-end-fake-broker"}
    # A production case that ran nothing is never called real OCI.
    oci = {
        c for c, lv in dw.APPROVAL_HARDENING_PRODUCTION_CASES.items() if lv == "real-oci-production"
    }
    assert oci == {
        "revoke-after-partial-spend",
        "repetition-environment-destroyed",
        "unrelated-run-continues",
    }


def test_the_crash_matrix_holds_the_revocation_and_the_fault() -> None:
    by: dict[str, set[str]] = {}
    for _, scenario, point, _ in dw.APPROVAL_CRASH_CASES:
        by.setdefault(scenario, set()).add(point)
    assert len(dw.APPROVAL_CRASH_CASES) == 56
    assert by["endpoint-revoke"] == set("AKBCDFG")
    assert by["repetition"] == set("AJBCDFLlG")
    assert by["rate-window"] == set("BC")
    # Schema 17 since M6.4 (ADR-0084, accepted); 16 is still M6.3.1's.
    assert dw.APPROVAL_CRASH_SCHEMA == 19


# --- the mutation table -----------------------------------------------------


def test_each_mutants_anchor_is_in_its_file_once() -> None:
    names = [name for name, *_ in dw.APPROVAL_HARDENING_MUTATIONS]
    assert [n.split(":")[0] for n in names] == [f"H{n:02d}" for n in range(1, 30)]
    for name, path, anchor, mutant in dw.APPROVAL_HARDENING_MUTATIONS:
        text = _read(REPO_ROOT / path)
        assert text.count(anchor) == 1, f"{name}: {text.count(anchor)} matches"
        assert mutant != anchor, name
    labels = [name.split(":")[0] for name, _ in dw.APPROVAL_HARDENING_EQUIVALENT]
    assert labels == ["E1", "E2", "E3", "E4"]
    for _, why in dw.APPROVAL_HARDENING_EQUIVALENT:
        assert len(why) > 80, why
    assert dw.TASKS["approval-hardening-mutations"] is dw.task_approval_hardening_mutations


# --- CI and the record ------------------------------------------------------


def test_ci_runs_the_m6_3_1_evidence_with_its_identities() -> None:
    ci = _read(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    boundary = ci[ci.index("  authority-transport:") : ci.index("  filesystem-canonicalization:")]
    operations = boundary.index("- run: make approver-operations-evidence")
    hardening = boundary.index("- run: make approval-hardening-evidence")
    assert operations < hardening
    workload = ci[ci.index("  sandbox-workload:") : ci.index("  # M5d.3 (ADR-0052 §7)")]
    assert "useradd --system --no-create-home --shell /usr/sbin/nologin dwapprover2" in workload
    production = workload.index("- run: make approver-production-evidence")
    assert "DW_APPROVER2_AS: dwapprover2" in workload[production:]
    makefile = _read(REPO_ROOT / "Makefile")
    for target in ("approval-hardening-evidence", "approval-hardening-mutations"):
        assert f"\n{target}: ## M6.3.1" in makefile, target
        assert target in dw.TASKS, target


def test_the_bounds_are_constants_and_the_protocol_is_still_version_one() -> None:
    registry = _read(REGISTRY)
    for constant in (
        "pub(crate) const MAX_REQUESTS_PER_WINDOW: i64 = 16;",
        "pub(crate) const REQUEST_RATE_WINDOW_MS: u64 = 60 * 1000;",
        "pub(crate) const MAX_DENIALS_PER_BINDING: i64 = 3;",
    ):
        assert registry.count(constant) == 1, constant
    schema = _read(STATE / "schema.rs")
    assert "pub(super) const SCHEMA_V16: &str" in schema
    # M6.5.1 moved the store to 19; this record's schema is unchanged.
    assert "pub(super) const CURRENT_VERSION: i64 = 19;" in schema
    assert "denials         INTEGER NOT NULL CHECK (denials = 3)," in schema
    protocol = _read(REPO_ROOT / "crates" / "dwk-proto" / "src" / "approverp.rs")
    assert "pub const PROTOCOL: u16 = 1;" in protocol
    assert 'Revoke = "approver.revoke",' in protocol


@pytest.mark.parametrize("decision", [f"OD-{n}" for n in range(1, 10)])
def test_adr_0082_is_accepted_and_names_each_decision_accepted(decision: str) -> None:
    """ADR-0082, accepted 2026-12-01 (M6.3.2), OD-1 to OD-9 as written, on
    its hosted evidence; each decision's text kept, each marked accepted."""
    text = _read(ADR)
    assert text.startswith("# ADR-0082:")
    assert re.search(r"^\*\*Status:\*\* Accepted · \*\*Date:\*\* 2026-12-01 ", text, re.M)
    assert "nothing here is accepted" not in text
    assert f"**{decision}**" in text, decision
    decisions = text[text.index("## Owner decisions") : text.index("## Evidence")]
    item = decisions[decisions.index(f"**{decision}**") :]
    item = item[: item.index("\n- ")] if "\n- " in item else item
    assert "**Accepted 2026-12-01" in item, decision
    # The hosted evidence the acceptance rests on, named.
    for evidence in ("46311279185", "46668349455", "57 cases in 22 tests", "56 cases"):
        assert evidence in text, evidence


def test_adr_0082_is_indexed_counted_and_accepted_with_adr_0081() -> None:
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    assert re.search(
        r"^\| \*\*\[0082\]\(0082-[^)]+\.md\)\*\* \| .*accepted 2026-12-01, OD-1 to OD-9 \|$",
        index,
        re.M,
    )
    assert re.search(r"^\| \*\*\[0081\]\(0081-[^)]+\.md\)\*\* \| ", index, re.M)
    accepted = _read(REPO_ROOT / "docs" / "adr" / "accepted.sha256")
    assert "0082-" in accepted
    assert "0081-" in accepted
    readme = _read(REPO_ROOT / "README.md")
    # M6.6 added ADR-0086 (accepted 2026-12-13).
    count = "87 architecture decision records (0000" + chr(0x2013) + "0086)"
    assert count in readme
    report = REPO_ROOT / "docs" / "M6_3_1_APPROVAL_HARDENING.md"
    assert report.is_file()
    text = _read(report)
    for word in ("APPROVAL FATIGUE DEFENSE", "REVOCATION INTEGRATION", "hosted evidence"):
        assert word in text, word
