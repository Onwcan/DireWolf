"""M6.7: the cross-boundary evidence, its judge, the M6 acceptance gate and
the bounded F-02 interleavings.

What is checked here:

- `require_m6x_cases` accepts the pinned inventory exactly once and refuses
  every way a line can be wrong -- a negative control per refusal.
- The inventory is the Rust suite's: each case is printed once, by one test,
  at its level, with its invariants and outcome, and nothing else is.
- The M6 acceptance gate reads a job's log only for its job and its revision,
  refuses a duplicated or unreadable marker, judges each requirement from its
  references, never reports a hosted verdict that one missing, unexercised
  or mismatched reference denies, and never counts a scope exclusion.
- Every reference of the matrix names evidence that exists: a case in its
  suite's inventory, or a test in the source.
- The approval crash evidence carries the joint charge: a use, its intent and
  its charge, equal whatever the crash left.
- No F-02 interleaving waits for ever on a sender a hook still holds.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

SUITE_RS = REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state" / "adversarial_route_tests.rs"
STATE = REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state"
REVISION = "a" * 40
FIRST = next(iter(dw.M6X_EVIDENCE_CASES))
OTHER_REVISION = "b" * 40


def _line(case: str, **overrides: object) -> str:
    level, invariants, outcome = dw.M6X_EVIDENCE_CASES[case]
    record: dict[str, object] = {
        "suite": dw.M6X_EVIDENCE_SUITE,
        "case": case,
        "level": level,
        "invariants": list(invariants),
        "outcome": outcome,
        "count": 1,
    }
    record.update(overrides)
    return f"test x ... {dw.M6X_EVIDENCE_PREFIX}{json.dumps(record)}"


def _all(**overrides: object) -> list[str]:
    return [_line(case, **overrides) for case in dw.M6X_EVIDENCE_CASES]


# ---------------------------------------------------------------------------
# The M6.7 suite's judge.
# ---------------------------------------------------------------------------


def test_the_judge_accepts_the_inventory_once_in_order() -> None:
    records = dw.require_m6x_cases("\n".join(reversed(_all())))
    assert [r["case"] for r in records] == list(dw.M6X_EVIDENCE_CASES)
    assert dw.m6x_summary(records) == (
        "m6 adversarial: 9 cases in 9 tests, each once (end-to-end-fake-broker 6, "
        "isolated-positive 3); invariants 2,3,4,5,8,9,10"
    )


@pytest.mark.parametrize(
    ("mutate", "why"),
    [
        (lambda lines: [*lines[1:], lines[0] + "}"], "unreadable"),
        (lambda lines: [*lines[1:], f"{dw.M6X_EVIDENCE_PREFIX}[1]"], "malformed"),
        (lambda lines: [*lines[1:], _line(FIRST, extra=1)], "malformed"),
        (lambda lines: [*lines[1:], _line(FIRST, suite="x")], "another suite"),
        (lambda lines: [*lines, _line(FIRST)], "reported twice"),
        (lambda lines: [*lines[1:], _line(FIRST, level="component")], "is 'component'"),
        (
            lambda lines: [*lines[1:], _line(FIRST, level="real-oci")],
            "is 'real-oci'",
        ),
        (lambda lines: [*lines[1:], _line(FIRST, invariants=[4])], "bears on"),
        (lambda lines: [*lines[1:], _line(FIRST, outcome="PASS")], "observed"),
        (
            lambda lines: [*lines[1:], _line(FIRST, outcome="NOT EXERCISED")],
            "observed",
        ),
        (lambda lines: [*lines[1:], _line(FIRST, count=2)], "counted"),
        (lambda lines: [*lines[1:], _line(FIRST, count=True)], "counted"),
        (lambda lines: lines[1:], "NOT EXERCISED"),
        (lambda _lines: [], "NOT EXERCISED"),
    ],
)
def test_the_judge_refuses_every_wrong_line(
    mutate: Callable[[list[str]], list[str]], why: str
) -> None:
    with pytest.raises(dw.TaskError, match=re.escape(why)):
        dw.require_m6x_cases("\n".join(mutate(_all())))


def test_an_unknown_case_is_refused() -> None:
    record = {
        "suite": dw.M6X_EVIDENCE_SUITE,
        "case": "a-case-nobody-wrote",
        "level": "end-to-end-fake-broker",
        "invariants": [4],
        "outcome": "observed",
        "count": 1,
    }
    lines = [*_all(), f"{dw.M6X_EVIDENCE_PREFIX}{json.dumps(record)}"]
    with pytest.raises(dw.TaskError, match="in no inventory"):
        dw.require_m6x_cases("\n".join(lines))


def test_the_inventory_is_the_rust_suites_exactly() -> None:
    source = SUITE_RS.read_text(encoding="utf-8")
    assert source.count("#[test]") == dw.M6X_EVIDENCE_TESTS
    calls = re.findall(
        r'm6x\(\s*"([a-z0-9-]+)",\s*(E2E|ISOLATED),\s*&\[([0-9, ]+)\],\s*"([^"]+)",?\s*\);',
        source,
    )
    levels = {"E2E": "end-to-end-fake-broker", "ISOLATED": "isolated-positive"}
    printed = {
        case: (levels[level], tuple(int(i) for i in invariants.split(",")), outcome)
        for case, level, invariants, outcome in calls
    }
    assert len(calls) == len(printed) == dw.M6X_EVIDENCE_TESTS
    assert printed == dw.M6X_EVIDENCE_CASES
    assert set(dw.M6X_LEVELS) == {"end-to-end-fake-broker", "isolated-positive"}
    # Every invariant a case names is one of the twelve.
    assert all(1 <= i <= 12 for _, invariants, _ in printed.values() for i in invariants)


def test_the_suite_claims_no_containment_and_names_its_test_build_authority() -> None:
    source = SUITE_RS.read_text(encoding="utf-8")
    assert (
        "the route tests' fake broker, which runs\n//! nothing, so no containment is claimed here"
        in source
    )
    assert "**Every child budget and every standing grant here is a test build's**" in source
    # The two isolated-positive families are exactly the grant and the child budget.
    isolated = [
        c for c, (level, _, _) in dw.M6X_EVIDENCE_CASES.items() if level == "isolated-positive"
    ]
    assert sorted(isolated) == [
        "budget-relationship-no-approval",
        "grant-fan-out-bounded-by-its-total",
        "grant-not-spent-on-budget-refusal",
    ]


def test_the_task_the_make_target_and_the_authority_job_run_it() -> None:
    assert dw.TASKS["m6-adversarial-evidence"] is dw.task_m6_adversarial_evidence
    assert dw.TASKS["m6-adversarial-mutations"] is dw.task_m6_adversarial_mutations
    assert dw.TASKS["m6-gate-check"] is dw.task_m6_gate_check
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    for target in ("m6-adversarial-evidence", "m6-adversarial-mutations", "m6-gate-check"):
        assert f"\n{target}: ## " in makefile
        assert f"\t@$(DW) {target}\n" in makefile
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = workflow[workflow.index("  authority-transport:\n") :]
    job = job[: job.index("\n\n  # ")]
    assert "      - run: make m6-adversarial-evidence\n" in job
    assert job.index("make m6-adversarial-evidence") > job.index(
        "make approval-registry-crash-evidence"
    )
    assert "continue-on-error" not in job
    # The gate judges logs offline: no job runs it.
    assert "m6-gate-check" not in workflow


# ---------------------------------------------------------------------------
# The M6 acceptance gate.
# ---------------------------------------------------------------------------


def _inventories() -> dict[tuple[str, str], set[str]]:
    """Each marker family's own inventory, as its evidence task pins it."""
    proc: dict[tuple[str, str], set[str]] = {}
    for suite, case in (*dw.PROC_CASES, *dw.PROC_FOREIGN_CASES):
        proc.setdefault(("PROC-EVIDENCE ", suite), set()).add(case)
    egress: set[str] = {
        case for suite, case in dw.EGRESS_CASES if suite == "sandbox-authority-egress"
    }
    return {
        ("APPROVAL-EVIDENCE ", "authority-approval-registry"): set(dw.APPROVAL_EVIDENCE_CASES),
        ("APPROVAL-CRASH ", "authority-approval-registry-crash"): {
            c[0] for c in dw.APPROVAL_CRASH_CASES
        },
        ("HARDENING-EVIDENCE ", "authority-approval-hardening"): set(dw.APPROVAL_HARDENING_CASES),
        ("HARDENING-EVIDENCE ", "approval-hardening-production"): set(
            dw.APPROVAL_HARDENING_PRODUCTION_CASES
        ),
        ("GRANT-EVIDENCE ", "authority-standing-grant"): set(dw.GRANT_EVIDENCE_CASES),
        ("BUDGET-EVIDENCE ", "authority-budget-ledger"): set(dw.BUDGET_EVIDENCE_CASES),
        ("APPROVER-EVIDENCE ", "authority-approver-operations"): set(dw.APPROVER_OPERATIONS_CASES),
        ("APPROVER-EVIDENCE ", "approver-production"): set(dw.APPROVER_PRODUCTION_CASES),
        ("SANDBOX-EVIDENCE ", "sandbox-authority-egress"): egress,
        (dw.M6X_EVIDENCE_PREFIX, dw.M6X_EVIDENCE_SUITE): set(dw.M6X_EVIDENCE_CASES),
        **proc,
    }


def _references() -> list[tuple[str, ...]]:
    return [ref for _, _, refs in dw.M6_ACCEPTANCE.values() for ref in refs]


def test_the_matrix_covers_every_invariant_property_and_roadmap_item() -> None:
    names = list(dw.M6_ACCEPTANCE)
    assert [n for n in names if n.startswith("I")] == [f"I{i}" for i in range(1, 13)]
    assert [n for n in names if n.startswith("P")] == [f"P{i}" for i in range(1, 9)]
    roadmap = {n for n in names if n.startswith("R-")}
    assert {
        "R-binding",
        "R-registry",
        "R-grants",
        "R-prompts",
        "R-budgets",
        "R-unattended",
        "R-acceptance-properties",
        "R-acceptance-burn",
        "R-acceptance-prompt-region",
        "R-adv-replay",
        "R-adv-substitution",
        "R-adv-drift",
        "R-adv-laundering",
        "R-adv-environment-swap",
        "R-adv-fatigue",
        "R-adv-fan-out",
        "R-adv-external-claims",
    } == roadmap
    for name, (source, threat, refs) in dw.M6_ACCEPTANCE.items():
        assert source and threat, name
        assert refs or name == "R-acceptance-properties", name
    # Every invariant is borne on by at least one reference of another level
    # than the M6.7 suite alone.
    for i in range(1, 13):
        refs = dw.M6_ACCEPTANCE[f"I{i}"][2]
        assert any(ref[2] != dw.M6X_EVIDENCE_PREFIX for ref in refs if ref[0] == "marker") or any(
            ref[0] != "marker" for ref in refs
        ), i


def test_every_reference_names_evidence_that_exists() -> None:
    inventories = _inventories()
    sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (REPO_ROOT / "crates").rglob("*.rs")
        if "target" not in path.parts
    )
    for ref in _references():
        kind = ref[0]
        assert ref[1] in dw.M6_GATE_JOBS, ref
        if kind == "marker":
            prefix, suite, case = ref[2], ref[3], ref[4]
            assert prefix in dw.M6_GATE_PREFIXES, ref
            assert (prefix, suite) in inventories, ref
            assert case in inventories[(prefix, suite)], ref
            for pair in ref[5:]:
                assert re.fullmatch(r"[a-z_]+=[A-Za-z0-9_-]+", pair), ref
        elif kind == "test":
            assert re.search(rf"fn {ref[2].rsplit('::', 1)[-1]}\(", sources), ref
        else:
            assert kind == "summary", ref
            assert ref[2] and ref[2] == ref[2].strip(), ref


def test_scope_exclusions_are_listed_and_never_evidence() -> None:
    assert len(dw.M6_SCOPE_EXCLUSIONS) == len(set(dw.M6_SCOPE_EXCLUSIONS)) == 10
    for needle in (
        "A2 presence factor",
        "host execution",
        "Landlock",
        "standing-grant",
        "child-agent",
    ):
        assert any(needle in e for e in dw.M6_SCOPE_EXCLUSIONS), needle
    text = json.dumps(_references())
    for word in ("presence-factor", "landlock", "host-launched"):
        assert word not in text.lower()


def _complete_logs() -> dict[str, dw.M6JobLog]:
    """Synthetic logs holding every reference of the matrix, and the M6.7
    suite whole: the gate's positive control."""
    markers: dict[str, dict[tuple[str, str, str], dict[str, object]]] = {
        j: {} for j in dw.M6_GATE_JOBS
    }
    summaries: dict[str, set[str]] = {j: set() for j in dw.M6_GATE_JOBS}
    passed: dict[str, set[str]] = {j: set() for j in dw.M6_GATE_JOBS}
    for ref in _references():
        job = ref[1]
        if ref[0] == "summary":
            summaries[job].add(ref[2])
        elif ref[0] == "test":
            passed[job].add(ref[2])
        else:
            record: dict[str, object] = {"suite": ref[3], "case": ref[4], "outcome": "observed"}
            for pair in ref[5:]:
                key, _, value = pair.partition("=")
                record[key] = int(value) if value.isdigit() else value
            markers[job][(ref[2], ref[3], ref[4])] = record
    for line in _all():
        printed = json.loads(line[line.index("{") :])
        case = str(printed["case"])
        markers["authority"][(dw.M6X_EVIDENCE_PREFIX, dw.M6X_EVIDENCE_SUITE, case)] = printed
    return {
        job: dw.M6JobLog(markers[job], frozenset(summaries[job]), frozenset(passed[job]))
        for job in dw.M6_GATE_JOBS
    }


def test_the_gate_is_complete_only_with_every_reference() -> None:
    result = dw.m6_gate(_complete_logs(), REVISION)
    assert result["verdict"] == "HOSTED EVIDENCE COMPLETE"
    assert result["m6_adversarial_suite"] == "VERIFIED"
    rows = result["requirements"]
    assert isinstance(rows, dict)
    assert all(row["verdict"] == "VERIFIED" for row in rows.values())
    assert result["out_of_scope"] == list(dw.M6_SCOPE_EXCLUSIONS)


def _without(
    logs: dict[str, dw.M6JobLog],
    job: str,
    *,
    markers: dict[tuple[str, str, str], dict[str, object]] | None = None,
    summaries: frozenset[str] | None = None,
    passed: frozenset[str] | None = None,
) -> dict[str, dw.M6JobLog]:
    """`logs` with one job's markers, summaries or passed tests replaced."""
    log = logs[job]
    return {
        **logs,
        job: dw.M6JobLog(
            log.markers if markers is None else markers,
            log.summaries if summaries is None else summaries,
            log.passed if passed is None else passed,
        ),
    }


def test_one_missing_reference_blocks_the_gate_and_names_itself() -> None:
    logs = _complete_logs()
    # A summary line, a test and a marker, each missing in turn.
    summary = "trusted client: 28 tests"
    gone = _without(logs, "authority", summaries=logs["authority"].summaries - {summary})
    result = dw.m6_gate(gone, REVISION)
    assert result["verdict"] == "BLOCKED"
    rows = result["requirements"]
    assert isinstance(rows, dict)
    assert rows["I7"]["verdict"] == "NOT EXERCISED HOSTED"
    assert list(rows["I7"]["missing"]) == [f"no line {summary!r}"]
    test = "a_malformed_approval_specification_is_refused"
    gone = _without(logs, "linux", passed=logs["linux"].passed - {test})
    rows = dw.m6_gate(gone, REVISION)["requirements"]
    assert isinstance(rows, dict)
    assert rows["P1"]["verdict"] == rows["P2"]["verdict"] == "NOT EXERCISED HOSTED"
    assert rows["R-acceptance-properties"]["verdict"] == "NOT EXERCISED HOSTED"
    key = ("PROC-EVIDENCE ", "production-floor", "released-opted-out")
    markers = {k: v for k, v in logs["process-broker"].markers.items() if k != key}
    rows = dw.m6_gate(_without(logs, "process-broker", markers=markers), REVISION)["requirements"]
    assert isinstance(rows, dict)
    assert any("NOT EXERCISED" in why for why in rows["I11"]["missing"])


def test_an_unexercised_or_mismatched_marker_is_never_verified() -> None:
    logs = _complete_logs()
    key = ("PROC-EVIDENCE ", "production-floor", "released-opted-out")
    for change in (
        {"broker_contacts": 1},
        {"broker_contacts": "0x"},
        {"level": "NOT_EXERCISED"},
        {"outcome": ""},
    ):
        markers = dict(logs["process-broker"].markers)
        markers[key] = {**markers[key], **change}
        rows = dw.m6_gate(_without(logs, "process-broker", markers=markers), REVISION)[
            "requirements"
        ]
        assert isinstance(rows, dict)
        assert rows["I11"]["verdict"] == "NOT EXERCISED HOSTED", change


def test_an_incomplete_m6_7_suite_blocks_the_gate_whatever_the_matrix_says() -> None:
    logs = _complete_logs()
    markers = dict(logs["authority"].markers)
    case = "preview-no-authority"
    key = (dw.M6X_EVIDENCE_PREFIX, dw.M6X_EVIDENCE_SUITE, case)
    markers[key] = {**markers[key], "outcome": "PASS"}
    result = dw.m6_gate(_without(logs, "authority", markers=markers), REVISION)
    assert result["verdict"] == "BLOCKED"
    assert str(result["m6_adversarial_suite"]).startswith("NOT EXERCISED HOSTED")


def _log(tmp_path: Path, job: str, body: list[str], revision: str = REVISION) -> Path:
    lines = [
        f"Complete job name: {dw.M6_GATE_JOBS[job]}",
        "[command]/usr/bin/git log -1 --format=%H",
        revision,
        *body,
    ]
    path = tmp_path / f"{job}.log"
    path.write_text(
        "\n".join(f"2026-12-13T15:11:26.3505316Z {line}" for line in lines) + "\n",
        encoding="utf-8",
    )
    return path


def test_a_log_is_read_for_its_job_and_its_revision_alone(tmp_path: Path) -> None:
    marker = (
        'test x ... PROC-EVIDENCE {"suite":"production-floor","case":"shipped-power","outcome":"o"}'
    )
    read = dw.m6_read_job_log(
        _log(tmp_path, "process-broker", [marker, "test a::b ... ok", "a summary"]),
        "process-broker",
        REVISION,
    )
    assert ("PROC-EVIDENCE ", "production-floor", "shipped-power") in read.markers
    assert "a::b" in read.passed and "a summary" in read.summaries
    with pytest.raises(dw.TaskError, match="checked out"):
        dw.m6_read_job_log(
            _log(tmp_path, "process-broker", [], OTHER_REVISION), "process-broker", REVISION
        )
    with pytest.raises(dw.TaskError, match="is not the log of"):
        dw.m6_read_job_log(_log(tmp_path, "authority", []), "process-broker", REVISION)
    two = _log(
        tmp_path,
        "process-broker",
        ["[command]/usr/bin/git log -1 --format=%H", OTHER_REVISION],
    )
    with pytest.raises(dw.TaskError, match="checked out"):
        dw.m6_read_job_log(two, "process-broker", REVISION)
    for body, why in (
        ([marker, marker], "reported twice"),
        (["PROC-EVIDENCE {not json"], "unreadable"),
        (['PROC-EVIDENCE {"case":"x","outcome":"o"}'], "without a suite"),
        (["PROC-EVIDENCE [1]"], "without a suite"),
    ):
        with pytest.raises(dw.TaskError, match=why):
            dw.m6_read_job_log(_log(tmp_path, "process-broker", body), "process-broker", REVISION)
    with pytest.raises(dw.TaskError, match="no job"):
        dw.m6_read_job_log(_log(tmp_path, "process-broker", []), "evals", REVISION)


def test_the_task_refuses_to_run_without_a_revision_or_a_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DW_M6_GATE_LOGS", str(tmp_path))
    monkeypatch.setenv("DW_M6_GATE_REVISION", "HEAD")
    with pytest.raises(dw.TaskError, match="40-hex"):
        dw.task_m6_gate_check()
    monkeypatch.setenv("DW_M6_GATE_REVISION", REVISION)
    with pytest.raises(dw.TaskError, match=re.escape("NOT EXERCISED HOSTED: no authority.log")):
        dw.task_m6_gate_check()


# ---------------------------------------------------------------------------
# The approval crash evidence's joint charge.
# ---------------------------------------------------------------------------


def test_every_crash_case_expects_its_charge_with_its_intent() -> None:
    for case in dw.APPROVAL_CRASH_CASES:
        expected = dw.approval_crash_expected(case)
        assert expected["charges"] == expected["launched"] == expected["intents"], case[0]
    by_name = {case[0]: case for case in dw.APPROVAL_CRASH_CASES}
    assert dw.approval_crash_expected(by_name["spend-after-commit"])["charges"] == 1
    assert dw.approval_crash_expected(by_name["spend-use-before-commit"])["charges"] == 0


def test_a_recovery_with_a_charge_apart_from_its_intent_is_refused() -> None:
    case = next(c for c in dw.APPROVAL_CRASH_CASES if c[0] == "spend-after-commit")
    expected = dw.approval_crash_expected(case)
    for key, value in (("charges", 0), ("launched", 2), ("charges", 2)):
        record = {**expected, key: value}
        output = (
            f"running 1 test\n{dw.APPROVAL_CRASH_PREFIX}{json.dumps(record)}\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured\n"
        )
        with pytest.raises(dw.TaskError, match=f"found {key}="):
            dw.judge_crash_recovery(case, 0, output)


def test_the_recovery_counts_the_ledger_beside_the_registry() -> None:
    source = (STATE / "approval_route_tests.rs").read_text(encoding="utf-8")
    assert (
        "SELECT count(DISTINCT invocation_id) FROM budget_spend WHERE source = 'WORKLOAD'" in source
    )
    assert (
        "SELECT COALESCE(sum(spent), 0) FROM budget_line WHERE dimension = 'workload_launches'"
        in source
    )
    assert '("charges", left.charges),' in source and '("launched", left.launched),' in source


# ---------------------------------------------------------------------------
# The bounded interleavings and the mutation review.
# ---------------------------------------------------------------------------


def test_no_interleaving_waits_for_ever_on_its_hook() -> None:
    users = [
        path
        for path in STATE.rglob("*.rs")
        if "Meantime" in path.read_text(encoding="utf-8") and path.name != "interleave.rs"
    ]
    assert users, "the F-02 interleavings exist"
    for path in users:
        text = path.read_text(encoding="utf-8")
        assert ".recv()" not in text, f"{path.name}: a blocking receive beside a Meantime"
    interleave = (STATE / "interleave.rs").read_text(encoding="utf-8")
    assert "pub(crate) fn answer<T>(&self, rx: &std::sync::mpsc::Receiver<T>) -> T {" in interleave
    assert "rx.try_recv()" in interleave
    host = (STATE / "process" / "tests.rs").read_text(encoding="utf-8")
    start = host.index("fn f02_a_run_release_waits_for_a_decided_host_launch()")
    assert "meantime.answer(&rx)" in host[start : start + 2500]


def test_the_m6_7_campaign_judges_h02_by_the_bounded_f02_test_first() -> None:
    names = [m[0] for m in dw.M6_ADVERSARIAL_MUTATIONS]
    assert len(names) == len(set(names)) == 5
    b1 = next(m for m in dw.M6_ADVERSARIAL_MUTATIONS if m[0].startswith("B1"))
    h02 = next(m for m in dw.HOST_EXECUTION_MUTATIONS if m[0].startswith("H02"))
    assert b1[1:] == h02[1:]
    stages = dw._m6_adversarial_stages()
    assert stages[0].name == "f02-host-release"
    assert "--exact" in stages[0].command
    assert (
        stages[0].command[-1]
        == "state::process::tests::f02_a_run_release_waits_for_a_decided_host_launch"
    )
    assert "--skip" not in stages[0].command
    assert dw.M6X_EVIDENCE_FILTER in stages[1].command


# ---------------------------------------------------------------------------
# What M6.7's records may and may not claim.
# ---------------------------------------------------------------------------

DOCS = REPO_ROOT / "docs"
M67_RECORDS = (
    DOCS / "M6_7_IMPLEMENTATION.md",
    DOCS / "M6_7_ADVERSARIAL_EVIDENCE.md",
    DOCS / "M6_7_CODEQL_TRIAGE.md",
    DOCS / "M6_FORMAL_CLOSEOUT.md",
)
STATUS_DOCS = (
    DOCS / "M6_IMPLEMENTATION_PLAN.md",
    DOCS / "ROADMAP.md",
    DOCS / "APPROVALS.md",
    REPO_ROOT / "README.md",
)
# Since M6's closeout (2026-12-16): M6.7 is committed as d7ed87a and hosted-
# verified, the gate reports HOSTED EVIDENCE COMPLETE on CI #267's logs, and M6
# is closed within its accepted engineering scope -- with the independent
# review not performed and governance compliance not met, both still required.
FINAL_STATUS_REQUIRED = (
    "M6.7 REVISION: d7ed87a4e21cb35a5b8926de0fdf396fb6ed0978",
    "M6.7 LOCAL ENGINEERING: COMPLETE",
    "M6.7 HOSTED VERIFICATION: COMPLETE (CI #267 33/33, CODEQL #73 4/4)",
    "M6 ACCEPTANCE GATE: HOSTED EVIDENCE COMPLETE (37/37)",
    "M6 FORMAL CLOSEOUT: COMPLETE; THIS CHANGE'S CI PENDING",
    "M6 OWNER-SCOPED CLOSURE: CLOSED WITHIN THE ACCEPTED ENGINEERING SCOPE (2026-12-16)",
    "FULL M6 MILESTONE CLOSED: YES, WITHIN ITS ACCEPTED SCOPE",
    "INDEPENDENT HUMAN REVIEW: NOT PERFORMED",
    "GOVERNANCE COMPLIANCE: NOT MET",
    "PRODUCTION SOURCE CHANGED BY M6.7: NO",
    "A2 PRESENCE FACTOR ENABLED: NO",
    "PRODUCTION HOST EXECUTION ENABLED: NO",
    "LANDLOCK IMPLEMENTED: NO",
    "PRODUCTION STANDING GRANTS ENABLED: NO",
    "PRODUCTION CHILD-AGENT AUTHORITY ENABLED: NO",
    "CODE-SCANNING ALERTS DISMISSED: ZERO",
    "M6 FULL PRODUCT CAPABILITY CLAIM: NOT MADE",
    "M3.5 IMPLEMENTATION STARTED: NO",
)
FALSE_CLAIMS = (
    "A2 is implemented",
    "a verified A2 presence factor exists",
    "host execution is enabled",
    "Host execution is enabled",
    "Landlock is enforced",
    "Landlock is implemented",
    "standing grants are available in production",
    "a production child budget exists",
    "production child budgets exist",
    "every code-scanning alert is resolved",
    "all 86 alerts are resolved",
    "all 89 alerts are resolved",
    "alerts were dismissed",
    "every historical campaign was re-run",
    "NOT EXERCISED cases passed",
    # Stale since the hosted run: what the records said before it.
    "M6.7 HOSTED VERIFICATION: PENDING",
    "M6 FINAL OWNER CLOSURE: PENDING",
    "FULL M6 MILESTONE CLOSED: NO",
    "independent human review was performed",
    "INDEPENDENT HUMAN REVIEW: PERFORMED",
    "INDEPENDENT HUMAN REVIEW: WAIVED",
    "independent review was waived",
    "independent human review was waived",
    "a variance covers M6.7",
    "GOVERNANCE COMPLIANCE: MET",
    "M6 FULL PRODUCT CAPABILITY CLAIM: MADE",
    # The closure is scoped: never stated without its scope.
    "M6 is closed",
    "M6 is complete",
    "M3.5 has started",
    "M3.5 IMPLEMENTATION STARTED: YES",
    "PREVIOUS 75 DIGESTS: CHANGED",
    "ADR-0087",
)


def _m67_violations(texts: dict[str, str]) -> list[str]:
    closeout = texts["M6_FORMAL_CLOSEOUT.md"]
    block = closeout[closeout.index("## Final status") :] if "## Final status" in closeout else ""
    missing = [line for line in FINAL_STATUS_REQUIRED if f"\n{line}\n" not in block]
    claimed = [
        f"{name}: {claim}"
        for name, text in texts.items()
        for claim in FALSE_CLAIMS
        if claim in " ".join(text.split())
    ]
    return missing + claimed


def _m67_texts() -> dict[str, str]:
    return {path.name: path.read_text(encoding="utf-8") for path in (*M67_RECORDS, *STATUS_DOCS)}


def test_m6_7_records_claim_nothing_the_evidence_does_not_show() -> None:
    texts = _m67_texts()
    assert _m67_violations(texts) == []
    # The controls: each false claim, and each required line removed, is caught.
    for claim in FALSE_CLAIMS:
        report = texts["M6_7_IMPLEMENTATION.md"] + f"\n{claim}\n"
        changed = {**texts, "M6_7_IMPLEMENTATION.md": report}
        assert any(claim in v for v in _m67_violations(changed)), claim
    for line in FINAL_STATUS_REQUIRED:
        closeout = texts["M6_FORMAL_CLOSEOUT.md"].replace(f"\n{line}\n", "\n")
        assert line in _m67_violations({**texts, "M6_FORMAL_CLOSEOUT.md": closeout}), line


def test_m6_7_says_where_it_stands_and_what_it_waits_for() -> None:
    flat = {name: " ".join(text.split()) for name, text in _m67_texts().items()}
    closeout = flat["M6_FORMAL_CLOSEOUT.md"]
    for words in (
        "**Status (2026-12-16): CLOSED within its accepted engineering scope.**",
        "**`HOSTED EVIDENCE COMPLETE`**",
        "**Independent human review: not performed**",
        "**None covers M6.7, and this closure adds none:**",
        "**no independent human review of any M6 revision has been performed.**",
        "**governance compliance: not met**",
        "**No alert is a confirmed defect; none is resolved; none was dismissed.**",
        "**Closing M6 closes its accepted scoped engineering milestone, not these capabilities.**",
        "**The entry decision M3.5 must make (open):**",
        "The milestone order stays M6 → M3.5 → M7 → M8 → M9.",
    ):
        assert words in closeout, words
    report = flat["M6_7_IMPLEMENTATION.md"]
    for words in (
        "**State (2026-12-16): committed as `d7ed87a` and hosted-verified**",
        "changes **no production source**",
        "**One defect found, in the test harness.**",
        "**No production defect was found.**",
        "**No independent human review of M6.7 has been performed.**",
    ):
        assert words in report, words
    triage = flat["M6_7_CODEQL_TRIAGE.md"]
    assert "**No alert is confirmed as a defect, and none is resolved by this record.**" in triage
    assert "**Follow-up (2026-12-16), read the same way: 89 open, 0 dismissed, 7 fixed.**" in triage
    assert "**Status (2026-12-16): hosted-verified.**" in flat["M6_7_ADVERSARIAL_EVIDENCE.md"]
    plan = flat["M6_IMPLEMENTATION_PLAN.md"]
    assert (
        "**Current state (2026-12-16): M6 closed within its accepted engineering scope.**" in plan
    )
    assert (
        "| M6.7 | complete: committed as `d7ed87a`, hosted-verified by CI #267 (33 of 33)" in plan
    )
    roadmap = flat["ROADMAP.md"]
    assert "**M6 closed (2026-12-16):** within its accepted engineering scope" in roadmap
    assert "Next: M3.5, the vertical slice; it has not started" in roadmap


def test_the_triage_names_every_open_alert_once_with_a_closed_class() -> None:
    text = (DOCS / "M6_7_CODEQL_TRIAGE.md").read_text(encoding="utf-8")
    rows = [line for line in text.splitlines() if re.match(r"^\| \d+ \|", line)]
    numbers = [int(row.split("|")[1]) for row in rows]
    # 86 triaged 2026-12-13; #94 to #96 opened by M6.7's own analysis, triaged 2026-12-16.
    assert len(numbers) == len(set(numbers)) == 89
    assert {94, 95, 96} <= set(numbers)
    classes = {
        "non-sensitive: synthetic test data": 39,
        "non-sensitive: public identifier": 37,
        "non-sensitive: tooling value": 9,
        "non-sensitive: operational value": 4,
    }
    for klass, count in classes.items():
        assert sum(1 for row in rows if f"| {klass} |" in row) == count, klass
    assert all("keep open; no code change" in row for row in rows)
    production = sorted(int(r.split("|")[1]) for r in rows if "| production build |" in r)
    assert production == [43, 45, 52, 64]


def test_the_matrix_document_is_the_gates_table() -> None:
    text = (DOCS / "M6_7_ADVERSARIAL_EVIDENCE.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| \*\*([A-Z0-9-a-z]+)\*\* \|", text, re.M)
    assert rows == list(dw.M6_ACCEPTANCE)
    for case in dw.M6X_EVIDENCE_CASES:
        assert f"| `{case}` |" in text, case
