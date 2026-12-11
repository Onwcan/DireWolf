"""M6.2 (ADR-0080): the approval registry's record, its mutation review, its
evidence inventory and its seams agree with the code."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STATE = REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state"
REGISTRY = STATE / "approvals.rs"
ADR = (
    REPO_ROOT
    / "docs"
    / "adr"
    / "0080-the-approval-registry-durable-requests-and-atomic-consumption.md"
)

sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def test_the_record_is_accepted_and_names_its_schema() -> None:
    adr = _read(ADR)
    assert adr.startswith("# ADR-0080:")
    assert "**Status:** Accepted" in adr
    status = adr.splitlines()[2]
    assert "accepted 2026-11-27, OD-1 to OD-6 as written" in status
    assert "**Amends:** [ADR-0039](0039-durable-authority-state.md) (store schema version 15" in (
        status
    )
    assert "Would amend" not in status
    # Each decision accepted on its own, as written.
    decisions = adr[adr.index("\n## Owner decisions\n") : adr.index("\n## Evidence\n")]
    items = re.findall(r"^- \*\*(OD-\d)\*\* (.*?)(?=\n- \*\*|\n*\Z)", decisions, re.M | re.S)
    assert [od for od, _ in items] == ["OD-1", "OD-2", "OD-3", "OD-4", "OD-5", "OD-6"]
    for od, text in items:
        assert text.rstrip().endswith("**Accepted 2026-11-27.**"), od
    # Hosted and local evidence stay apart.
    assert "CI #227 (run 45859307449)" in adr
    assert "CI #228 (run 45985130343)" in adr
    assert "are local evidence, not hosted" in adr
    schema = _read(STATE / "schema.rs")
    # Schema 15 is the registry's (ADR-0080); M6.3.1 (ADR-0082) added 16 --
    # the fault record and the fatigue indexes -- and M6.4 (ADR-0084,
    # accepted) 17 -- the standing-grant registry -- and M6.5 (ADR-0085,
    # Proposed) 18 -- the budget ledger -- after it, changing none of 15's
    # tables.
    assert "pub(super) const SCHEMA_V15: &str" in schema
    # M6.5.1 moved the store to 19; this record's schema is unchanged.
    assert "pub(super) const CURRENT_VERSION: i64 = 19;" in schema
    for table in ("approval_clock", "approval_request", "approval", "approval_use"):
        assert f"CREATE TABLE {table} (" in schema, table
        assert f"`{table}`" in adr, table


def test_the_mutation_table_matches_the_source_once_per_mutant() -> None:
    names = [m[0] for m in dw.APPROVAL_REGISTRY_MUTATIONS]
    # A01-A49 are M6.2's; A50-A54 M6.2.1's.
    assert [n.split(":")[0] for n in names] == [f"A{n:02d}" for n in range(1, 55)]
    files = {
        "crates/dwkd-authority/src/state/approvals.rs",
        "crates/dwkd-authority/src/state/workload.rs",
        "crates/dwkd-authority/src/state/schema.rs",
        "crates/dwkd-authority/src/state/mod.rs",
        "crates/dwkd-authority/src/lib.rs",
    }
    for what, rel, old, new in dw.APPROVAL_REGISTRY_MUTATIONS:
        assert rel in files, what
        assert _read(REPO_ROOT / rel).count(old) == 1, what
        assert old != new, what
    assert dw.TASKS["approval-registry-mutations"] is dw.task_approval_registry_mutations
    assert dw.TASKS["approval-registry-evidence"] is dw.task_approval_registry_evidence
    assert [s.name for s in dw._approval_registry_stages()] == [
        "approval-registry",
        "approval-registry-record",
        "approval-registry-crash",
    ]
    makefile = _read(REPO_ROOT / "Makefile")
    assert "\napproval-registry-mutations: ## M6.2" in makefile
    assert "\t@$(DW) approval-registry-mutations\n" in makefile
    assert "\napproval-registry-evidence: ## M6.2" in makefile
    assert "\t@$(DW) approval-registry-evidence\n" in makefile
    assert [e[0].split(":")[0] for e in dw.APPROVAL_REGISTRY_EQUIVALENT] == ["E1", "E2", "E3"]


def test_every_spend_guard_has_a_mutant() -> None:
    """Each conjunct of the spend-time check, mutated on its own."""
    registry = _read(REGISTRY)
    body = registry[registry.index("fn passes(") :]
    body = body[: body.index("\n}\n")]
    guards = [
        line.strip().removeprefix("&& ")
        for line in body.splitlines()[1:]
        if line.strip() and not line.strip().startswith("//")
    ]
    olds = "".join(old for _, _, old, _ in dw.APPROVAL_REGISTRY_MUTATIONS)
    assert len(guards) == 10, guards
    for guard in guards:
        assert guard in olds, guard


def test_every_evidence_case_is_printed_by_exactly_one_test() -> None:
    route = _read(STATE / "approval_route_tests.rs")
    secret = _read(STATE / "workload_secret_tests.rs")
    printed = re.findall(r'approval_evidence\(\s*"([a-z0-9-]+)"', route)
    in_secret = re.findall(r'\("case", "([a-z0-9-]+)"\)', secret)
    assert in_secret == ["a2-credential-launch-not-requested"]
    printed += in_secret
    assert sorted(printed) == sorted(dw.APPROVAL_EVIDENCE_CASES)
    assert len(set(printed)) == len(printed)
    tests = re.findall(r"\n#\[test\]\nfn (m6_2_\w+)\(", route)
    assert len(tests) == len(re.findall(r'approval_evidence\(\s*"', route)), tests


def test_the_seams_have_no_production_caller() -> None:
    """The test-only approver attachment stays in test builds; the decision's
    test seam and the revocation keep no production caller, and say so in
    their code. M6.3 (ADR-0081) evolved the second half: before it, both
    said M6.3 would be their first caller; now the endpoint decides through
    `serve_approver` -- the echo checked, then the same state machine -- and
    the operator's set is attached by `attach_approver_set` at start, each a
    reviewed path of its own (TX069, TX071), while `decide_approval` stays the
    tests' seam. M6.3.1 (ADR-0082) evolved the revocation the same way: the
    grantor's `approver.revoke` reaches `revoke_granted` through
    `serve_approver` (TX073), and `revoke_approval` stays the tests' seam."""
    registry = _read(REGISTRY)
    at = registry.index("pub(crate) fn attach_approvers(")
    before = registry[:at].rstrip().splitlines()[-1].strip()
    assert before == '#[cfg(all(test, target_os = "linux"))]', before
    for seam, reason in (
        (
            "pub(crate) fn decide_approval(",
            "the test seam; the endpoint decides through serve_approver",
        ),
        (
            "pub(crate) fn revoke_approval(",
            "the test seam; the grantor revokes through serve_approver",
        ),
    ):
        at = registry.index(seam)
        attributes = registry[registry.rindex("    #[cfg_attr(", 0, at) : at]
        assert 'not(all(test, target_os = "linux"))' in attributes, seam
        assert "dead_code" in attributes, seam
        assert reason in attributes, seam
    # The approver endpoint reaches neither (TX065's successor).
    approver = _read(REPO_ROOT / "crates" / "dwkd-authority" / "src" / "server" / "approver.rs")
    assert "decide_approval" not in approver
    assert "revoke_approval" not in approver
    # The production attachment is the Unix start-up's (M6.3).
    at = registry.index("pub(crate) fn attach_approver_set(")
    assert registry[:at].rstrip().splitlines()[-1].strip() == "#[cfg(unix)]"


def test_a_use_is_spent_after_its_intent_in_the_intents_transaction() -> None:
    route = _read(STATE / "workload.rs")
    body = route[route.index("fn intent_recorded(") :]
    body = body[: body.index("\n}\n")]
    assert body.index("AuditEvent::WorkloadIntentRecorded") < body.index("approvals::consume(")
    begin = route[route.index("pub(super) fn begin(") :]
    begin = begin[: begin.index("\n}\n")]
    # The intent is recorded, then the use, then the secret's intent: one
    # transaction, before the broker hears of it.
    assert begin.index("record_intent(") < begin.index("intent_recorded(")
    assert begin.index("intent_recorded(") < begin.index("secret_intent(")
    assert "broker" not in begin.lower()


def test_the_authority_evidence_job_requires_the_registry_evidence() -> None:
    ci = _read(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    job = ci[ci.index("\n  authority-transport:\n") :]
    job = job[: job.index("\n\n  #")]
    assert "      - run: make approval-registry-evidence\n" in job
    assert "authority-transport" in ci[ci.index("\n  ci:\n") :]


def _evidence_line(
    case: str, *, suite: str = "authority-approval-registry", outcome: str = "x"
) -> str:
    return (
        f'APPROVAL-EVIDENCE {{"suite":"{suite}","case":"{case}","outcome":"{outcome}","count":1}}'
    )


def test_the_evidence_requires_every_case_once_with_an_outcome() -> None:
    every = "\n".join(_evidence_line(case) for case in dw.APPROVAL_EVIDENCE_CASES)
    records = dw.require_approval_evidence("noise\n" + every + "\ntest result: ok.")
    assert [r["case"] for r in records] == list(dw.APPROVAL_EVIDENCE_CASES)
    first, *rest = dw.APPROVAL_EVIDENCE_CASES
    without_first = "\n".join(_evidence_line(case) for case in rest)
    for output, why in (
        ("", "NOT EXERCISED"),
        ("test result: ok. 0 passed", "NOT EXERCISED"),
        (without_first, "NOT EXERCISED"),
        (every + "\n" + _evidence_line(first), "reported twice"),
        (every + "\n" + _evidence_line("not-a-case"), "no inventory"),
        (
            every.replace(_evidence_line(first), _evidence_line(first, suite="other")),
            "another suite",
        ),
        (every.replace(_evidence_line(first), _evidence_line(first, outcome="")), "no outcome"),
        (every + "\nAPPROVAL-EVIDENCE {not json", "unreadable"),
    ):
        try:
            dw.require_approval_evidence(output)
        except dw.TaskError as error:
            assert why in str(error), (why, str(error))
        else:
            raise AssertionError(f"accepted: {why}")
