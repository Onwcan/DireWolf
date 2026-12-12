"""M6.6 (ADR-0086, Proposed): host execution under approval -- the record.

What these tests hold, each from the code or the task runner rather than from
the mutation table:

* **The floor is the shared assurance decision.** A host `process.exec`
  passes the operator's opt-in, then asks ADR-0078's classifier for the level
  it needs (A2 for every host action) and the one availability decision
  whether that level can be verified (A2: never). M4d's production constant
  (`approved()` answering `false`) and its blanket stand-in are gone.
* **The fixture is test-only and exact.** The one producer of a passed floor
  is compiled into Linux unit-test builds alone and passes one executable, by
  canonical path and bytes, with one argv, within one scope.
* **The inventories are the tests' own lines**, and the release scan looks
  for the fixture's compiled traces.
* **The record is Proposed and nothing accepted moved.** ADR-0086 is
  Proposed, indexed and counted; the 74 accepted digests are unchanged.
* **The report claims only what the evidence shows**: the boundary is
  implemented, wired and shown to deny; no host launch, presence factor,
  Landlock ruleset, review or M6.7 exists.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

CRATE = REPO_ROOT / "crates" / "dwkd-authority"
STATE = CRATE / "src" / "state"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _code(text: str) -> str:
    """The text without its comment lines."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))


def _body(text: str, head: str) -> str:
    start = text.index(head)
    return text[start : text.index("\n}\n", start)]


# --- the floor -------------------------------------------------------------------


def test_the_floor_asks_the_shared_classifier_and_the_availability_decision() -> None:
    process = _read(STATE / "process.rs")
    floor = _body(process, "\nfn host_floor(action: &CanonicalAction, active: &ActiveAuthority)")
    assert "if !active.flags.security_allow_host_execution {" in floor
    assert "approvals::available(approvals::required(action, false))" in floor
    assert "cfg(" not in floor, "the floor is one in every build"
    assert "Floor::Passed" not in floor, "the floor itself never passes"
    assert floor.index("security_allow_host_execution") < floor.index("approvals::available")
    # The plan reaches the floor for a launch, and only a launch.
    assert "        host_floor(&action, active)\n" in process
    # M4d's production constant and its blanket stand-in are retired.
    for gone in ("fn approved()", "with_test_approval", "TEST_APPROVAL"):
        assert gone not in process, gone
    approvals = _read(STATE / "approvals.rs")
    assert (
        "pub(crate) const fn available(level: Assurance) -> bool {\n"
        "    matches!(level, Assurance::A1)\n}\n"
    ) in approvals
    required = _body(approvals, "\npub(crate) fn required(action: &CanonicalAction")
    assert "*action.environment() == Environment::Host" in required
    # The audit carries the floor and the level, from the classifier.
    assert 'Floor::AssuranceUnavailable => "ASSURANCE_UNAVAILABLE",' in process
    assert ".then(|| approvals::required(action.action(), false).as_str().to_owned())" in process


def test_the_floor_reads_and_spends_no_approval_grant_or_budget() -> None:
    code = _code(_read(STATE / "process.rs"))
    for word in ("approval_request", "approval_use", "standing_grant", "budget_spend", "budget::"):
        assert word not in code, word
    assert set(re.findall(r"approvals::(\w+)", code)) == {"available", "required"}


def test_the_fixture_is_compiled_into_linux_unit_test_builds_alone() -> None:
    process = _read(STATE / "process.rs")
    assert '#[cfg(all(test, target_os = "linux"))]\npub(crate) mod authorized {' in process
    assert (
        '    #[cfg(all(test, target_os = "linux"))]\n'
        "    let floor = authorized::floor(floor, &executable, launch.as_ref());\n"
    ) in process
    fixture = process[process.index("pub(crate) mod authorized {") :]
    fixture = fixture[: fixture.index("\n}\n")]
    # Exact: the canonical path, the bytes, the argv -- and only where the
    # real floor stopped at an unavailable assurance.
    for held in (
        "exact.executable == executable.path().to_string()",
        "&& exact.sha256 == executable.digest().to_string()",
        "&& exact.args == launch.args",
        "if floor == Floor::AssuranceUnavailable && exact {",
        "AUTHORIZED_LAUNCH.with(|slot| slot.borrow_mut().take());",
    ):
        assert held in fixture, held
    # No feature, variable or flag reaches it.
    assert "[features]" not in _read(CRATE / "Cargo.toml")
    for word in ("env::var", "std::env", "feature ="):
        assert word not in fixture, word


def test_the_fixture_is_named_by_the_process_tests_alone() -> None:
    holders = sorted(
        path.relative_to(REPO_ROOT).as_posix()
        for path in (REPO_ROOT / "crates").rglob("*.rs")
        if "with_authorized_launch" in _read(path)
    )
    assert holders == [
        "crates/dwkd-authority/src/state/process.rs",
        "crates/dwkd-authority/src/state/process/tests.rs",
        "crates/dwkd-authority/src/state/secret_use/tests.rs",
    ]


# --- the evidence ----------------------------------------------------------------

M6_6_PROC_CASES = (
    ("authority-process", "m6-6-host-launch-needs-a2"),
    ("authority-process", "m6-6-preview-is-no-approval"),
    ("authority-process", "m6-6-denial-leaves-nothing"),
    ("authority-process", "m6-6-stored-a1-approval"),
    ("authority-process", "m6-6-stored-a2-label"),
    ("authority-process", "m6-6-fixture-exact-argv"),
    ("authority-process", "m6-6-fixture-exact-executable"),
    ("authority-process", "m6-6-fixture-scoped"),
    ("authority-process", "m6-6-executable-drift"),
    ("authority-process", "m6-6-fixture-below-the-gates"),
    ("authority-process", "m6-6-genuine-a1-approval-not-host"),
    ("production-floor", "released-host-a2-unavailable"),
    ("production-floor", "released-require-approval-asks-nothing"),
    ("production-floor", "released-budget-authorises-nothing"),
    ("production-floor", "runtime-assurance-claim-refused"),
    ("production-floor", "released-restart-replay-denied"),
)


def test_the_process_evidence_requires_the_m6_6_cases() -> None:
    for case in M6_6_PROC_CASES:
        assert dw.PROC_CASES.count(case) == 1, case
    production = _read(CRATE / "tests" / "process_production.rs")
    assert '"--approver-socket",' in production, "an approver endpoint attached"
    assert '"approve-host-exec"' in production


def test_every_m6_6_case_has_its_outcome_pinned() -> None:
    for case in M6_6_PROC_CASES:
        assert case in dw.PROC_PINNED_OUTCOMES, case
    # The suites print exactly the pinned outcome.
    sources = "\n".join(
        _read(path)
        for path in (
            STATE / "process" / "tests.rs",
            STATE / "approval_route_tests.rs",
            CRATE / "tests" / "process_production.rs",
        )
    )
    for key in M6_6_PROC_CASES:
        name, outcome = key[1], dw.PROC_PINNED_OUTCOMES[key]
        assert f'"{name}"' in sources, name
        assert f'"{outcome}"' in sources or outcome in sources, (name, outcome)


def test_the_separation_scan_looks_for_the_fixture() -> None:
    seams = dw.approval_test_seams()
    assert b"22with_authorized_launch" in seams
    assert b"17AUTHORIZED_LAUNCH" in seams
    assert b"18with_test_approval" not in seams


# --- the mutation table ----------------------------------------------------------


def test_each_mutants_anchor_is_in_its_file_once() -> None:
    names = [name.split(":")[0] for name, *_ in dw.HOST_EXECUTION_MUTATIONS]
    assert names == [f"H{n:02d}" for n in range(1, 16)]
    for name, path, anchor, mutant in dw.HOST_EXECUTION_MUTATIONS:
        text = _read(REPO_ROOT / path)
        assert text.count(anchor) == 1, f"{name}: {text.count(anchor)} matches"
        assert mutant != anchor, name
    labels = [name.split(":")[0] for name, _ in dw.HOST_EXECUTION_EQUIVALENT]
    assert labels == ["E1"]
    for _, why in dw.HOST_EXECUTION_EQUIVALENT:
        assert len(why) > 80, why
    assert dw.TASKS["host-execution-mutations"] is dw.task_host_execution_mutations
    makefile = _read(REPO_ROOT / "Makefile")
    assert "\nhost-execution-mutations: ## M6.6" in makefile
    phony = makefile[: makefile.index("\n\n", makefile.index(".PHONY"))]
    assert " host-execution-mutations" in phony


# --- the record --------------------------------------------------------------------

ADR_FILE = next((REPO_ROOT / "docs" / "adr").glob("0086-*.md"))
REPORT = REPO_ROOT / "docs" / "M6_6_IMPLEMENTATION.md"
# `docs/adr/accepted.sha256` at `161fec2`: 74 entries, none added by M6.6.
ACCEPTED_MANIFEST_SHA256 = "41ec18a41c733cbacdde6d00d1a9ceafd5296fc7adebc87aded90ad9448bac49"
STATEMENT = (
    "The host execution approval boundary is implemented, wired and shown to deny without "
    "verified A2 presence."
)
REPORT_SECTIONS = (
    "Verified entry baseline",
    "M6.5 final CI #261 and CodeQL Push #69 reconciliation",
    "Exact M6.6 exit contract",
    "Original M4d host floor",
    "Actual old approval stand-in",
    "Shared A2 assurance integration",
    "Operator opt-in",
    "Policy and capability precedence",
    "Host approval consideration",
    "Canonical action identity",
    "Executable and cwd identity",
    "Effective environment profile",
    "Drift and substitution defenses",
    "Descriptor-bound broker handoff",
    "Approval and intent requirements",
    "Sandbox-to-host refusal",
    "Process status, kill and trusted cleanup",
    "Ownership and authority ending",
    "Shutdown and recovery",
    "Landlock assessment and actual status",
    "Schema and protocol compatibility",
    "Released production denial evidence",
    "Actual broker process evidence",
    "Cross-identity evidence",
    "Crash evidence",
    "Architecture and release separation",
    "Security review findings",
    "Mutation results",
    "Full validation",
    "Remaining limitations",
    "Owner decisions",
    "Required hosted verification",
    "Formal-closeout prerequisites",
)
# Claims the record and its report may never make.
OVERCLAIMS = (
    "host execution is enabled",
    "Host execution is enabled",
    "Landlock is implemented",
    "Landlock enforcement: implemented",
    "LANDLOCK ENFORCEMENT: IMPLEMENTED",
    "INDEPENDENT HUMAN REVIEW: PERFORMED",
    "**Status:** Accepted",
    "A1 host approval is accepted",
    "presence factor is implemented",
)


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_adr_0086_is_proposed_indexed_counted_and_adds_no_digest() -> None:
    text = _read(ADR_FILE)
    assert text.startswith("# ADR-0086: Host execution under approval")
    status = text.splitlines()[2]
    assert status.startswith("**Status:** Proposed · **Date:** 2026-12-12")
    flat = _flat(text)
    for decision in (f"**OD-{n} " for n in range(1, 11)):
        assert decision in flat, decision
    assert "**OD-11" not in flat
    for words in (
        "**Not implemented** (Option B)",
        "ADR-0070 OD-D is reviewed here and **not resolved**",
        "`landlock` crate (0.4.8",
        "no build launches anything on the host",
    ):
        assert words in flat, words
    for claim in OVERCLAIMS:
        assert claim not in text, claim
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    row = next(line for line in index.splitlines() if line.startswith("| [0086]("))
    assert "(**Proposed**; M6.6)" in row
    manifest = (REPO_ROOT / "docs" / "adr" / "accepted.sha256").read_bytes()
    assert hashlib.sha256(manifest.replace(b"\r\n", b"\n")).hexdigest() == (
        ACCEPTED_MANIFEST_SHA256
    )
    assert b"0086-" not in manifest


def test_the_report_has_its_thirty_three_sections_and_claims_only_the_evidence() -> None:
    text = _read(REPORT)
    assert "@@" not in text, "an unfinished placeholder"
    headings = re.findall(r"^## (\d+)\. (.+)$", text, re.M)
    assert [(int(n), title) for n, title in headings] == list(enumerate(REPORT_SECTIONS, start=1))
    flat = _flat(text)
    assert f"**{STATEMENT}**" in flat
    for words in (
        "Host execution is not enabled",
        "Landlock is not implemented",
        "**not an independent human review.**",
        "**NOT EXERCISED locally**",
        "ADR-0070 OD-D: reviewed, **not resolved**",
    ):
        assert words in flat, words
    for claim in OVERCLAIMS:
        assert claim not in text, claim


def test_the_status_documents_say_what_m6_6_is() -> None:
    plan = _flat(_read(REPO_ROOT / "docs" / "M6_IMPLEMENTATION_PLAN.md"))
    assert "| M6.6 | implemented locally (2026-12-12), not committed;" in plan
    assert f"**{STATEMENT[:-1]}" in plan or STATEMENT[:60] in plan
    roadmap = _flat(_read(REPO_ROOT / "docs" / "ROADMAP.md"))
    assert "**M6.6 (2026-12-12: built locally on `161fec2`; not committed;" in roadmap
    closeout = _read(REPO_ROOT / "docs" / "M6_5_FORMAL_CLOSEOUT.md")
    follow = closeout[closeout.index("## Follow-up, 2026-12-12: the closeout commit's hosted CI") :]
    for words in ("CI #261", "48897371862", "CodeQL Push #69", "48897370933", "33 of 33"):
        assert words in follow, words
    # The closeout's own final status stays as it was written.
    assert "\nFINAL CLOSEOUT COMMIT HOSTED CI: PENDING\n" in closeout
    assert "\nM6.6 IMPLEMENTATION STARTED: NO\n" in closeout
