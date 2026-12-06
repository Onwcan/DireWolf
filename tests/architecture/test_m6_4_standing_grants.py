"""M6.4 (ADR-0084, Proposed): standing grants -- the record.

What these tests hold, each from the code or the task runner rather than from
the mutation table:

* **The positive half is test-only.** The cover's constructor, the context's
  builder, the fixture registry (creation, match, use), its presence and
  its attachment are compiled into test builds alone; the crash children
  are ignored tests.
* **A shipped build has no verifier and spends nothing.** Its `consider`
  reads nothing, its `consume` refuses, its `honourable` is false, and its
  endpoint refuses every creation for its assurance.
* **The inventories are the tests' own lines** -- the evaluator's, the
  registry's and the route tests', the runtime's door, the identities, the
  crash table -- and each suite is its tests.
* **The bounds are constants**, the approver protocol still version 1, the
  store at schema 17, and the record -- ADR-0084, Proposed -- indexed and
  counted, its digest not in the accepted manifest, each decision open.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

AUTHORITY = REPO_ROOT / "crates" / "dwkd-authority"
STATE = AUTHORITY / "src" / "state"
POLICY = AUTHORITY / "src" / "policy"
ADR_NAME = (
    "0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md"
)
ADR = REPO_ROOT / "docs" / "adr" / ADR_NAME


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


# --- what only a test build has (the mutation review's record stage) -------


def test_a_cover_and_a_presence_are_made_in_test_builds_alone() -> None:
    context = _read(POLICY / "context.rs")
    for maker in ("pub(crate) fn from_verified_grant(", "pub(crate) fn with_standing_grant("):
        assert context.count(maker) == 1, maker
        assert f"    #[cfg(test)]\n    #[must_use]\n    {maker}" in context, maker
    state = _read(STATE / "mod.rs")
    assert "#[cfg(test)]\nmod grant_match;\nmod grants;\n" in state
    assert "    #[cfg(test)]\n    presence: OnceLock<grant_match::PresenceFixture>,\n" in state
    assert state.count("grant_match::") == 1
    matcher = _read(STATE / "grant_match.rs")
    for item in (
        "pub(crate) struct PresenceFixture",
        "pub(crate) struct VerifiedPresence",
        "pub(crate) fn attach_presence_fixture(",
        "pub(crate) fn create_standing_grant(",
        "pub(super) fn create(",
        "pub(super) fn consider(",
        "pub(super) fn consume(",
        "pub(super) fn honourable(",
    ):
        assert matcher.count(item) == 1, item
    # Nothing outside the fixture module defines what it alone has.
    for path in (AUTHORITY / "src").rglob("*.rs"):
        if path.name == "grant_match.rs":
            continue
        text = _read(path)
        for item in (
            "struct PresenceFixture",
            "struct VerifiedPresence",
            "fn create_standing_grant",
        ):
            assert item not in text, f"{path}: {item}"
    # The crash children run only when the supervisor starts them.
    route = _read(STATE / "grant_route_tests.rs")
    for child in ("m6_4_crash_child", "m6_4_recovery_child"):
        assert re.search(r'#\[ignore = "[^"]+"\]\nfn ' + child + r"\(\)", route), child


def test_a_shipped_build_has_no_verifier_and_spends_nothing() -> None:
    grants = _read(STATE / "grants.rs")
    stubs = {
        "pub(crate) fn consider(": (
            "super::grant_match::consider(work, asked)",
            "    #[cfg(not(test))]\n    {\n        let _ = (work, asked);\n        Ok(None)\n    }",
        ),
        "pub(crate) fn consume(": (
            "super::grant_match::consume(work, considered, run, invocation)",
            "    #[cfg(not(test))]\n    {\n        let _ = (work, considered, run, invocation);\n"
            "        Err(AuthorityError::Invariant(\n"
            '            "a standing grant cannot be spent in a shipped build",\n'
            "        ))\n    }",
        ),
        "fn honourable(": (
            "super::grant_match::honourable(work, grant, now, active)",
            "    #[cfg(not(test))]\n    {\n        let _ = (work, grant, now, active);\n"
            "        false\n    }",
        ),
    }
    for start, (tested, shipped) in stubs.items():
        body = _body(grants, start)
        assert f"    #[cfg(test)]\n    {{\n        {tested}\n    }}" in body, start
        assert shipped in body, start
    # The endpoint refuses every creation for its assurance, and has no
    # other creation path.
    registry = _read(STATE / "approvals.rs")
    assert (
        "        Request::GrantCreate => Ok((\n"
        "            Response::Refused(RefusalCode::AssuranceUnavailable),\n"
    ) in registry
    assert "create_standing_grant" not in registry
    # The shipped module reaches the fixture registry only from inside those
    # three `#[cfg(test)]` blocks.
    assert grants.count("super::grant_match::") == 3


def test_phase_one_reads_no_grant_and_phase_two_only_its_own() -> None:
    evaluator = _read(POLICY / "eval.rs")
    assert evaluator.count(".suppresses(context, None)") == 1
    assert evaluator.count(".suppresses(context, Some((action, primary.id())))") == 1
    assert evaluator.count("suppresses(") == 2
    # Which rule a grant could answer is asked only by the test builds'
    # matching; a shipped evaluator exports no third way to a decision.
    assert "#[cfg(test)]\n#[must_use]\npub(crate) fn provisional(" in evaluator
    assert (
        "#[cfg(test)]\n#[derive(Debug, Clone, PartialEq, Eq)]\npub(crate) struct Provisional {"
        in (evaluator)
    )
    assert "#[cfg(test)]\npub(crate) use eval::provisional;" in _read(POLICY / "mod.rs")
    context = _read(POLICY / "context.rs")
    covers = _body(context, "pub fn covers(")
    assert "Self::Unavailable => false," in covers
    assert "cover.action == *action && cover.rule == *primary" in covers


# --- the inventories ---------------------------------------------------------


def _evidence(path: Path, level: str | None = None) -> dict[str, str]:
    """`grant_evidence("case", ...)` calls: case to level (the call's, or
    the file's one level)."""
    text = _read(path)
    calls = re.findall(r'grant_evidence\(\s*"([a-z0-9-]+)",\s*"([a-z0-9-]+)"(?:,\s*"[^"]*")?', text)
    if level is None:
        return dict(calls)
    return {case: level for case, _ in calls}


def test_the_inventories_are_the_tests_own_lines() -> None:
    found = {
        **_evidence(POLICY / "grant_tests.rs"),
        **_evidence(STATE / "grants_tests.rs", "component"),
        **_evidence(STATE / "grant_route_tests.rs"),
    }
    assert found == dw.GRANT_EVIDENCE_CASES
    hostile = _read(AUTHORITY / "tests" / "transport_hostile.rs")
    test = hostile[hostile.index("fn a_runtime_cannot_create_claim_or_spend_a_standing_grant") :]
    test = test[: test.index("\n    #[test]")] if "\n    #[test]" in test else test
    operations = re.findall(r'\(\s*"([a-z-]+)",\s*"(?:direwolf\.)?grant\.[a-z]+",', test)
    start = test.index("let claims = [")
    claims = re.findall(r'\(\s*"([a-z_]+)",', test[start : test.index("];", start)])
    frames = re.findall(r'\(\s*"(approverp-[a-z-]+)",\s*dwk_proto::approverp::', test)
    assert tuple(claims) == dw.GRANT_DWKP_CLAIMS
    placed = [
        f"grant-claim-{field}-in-{placement}"
        for field in claims
        for placement in ("envelope", "payload")
    ]
    assert (*operations, *placed, *frames) == dw.GRANT_DWKP_CASES
    assert len(dw.GRANT_DWKP_CASES) == 24
    approver = _read(AUTHORITY / "tests" / "transport_approver.rs")
    identities = set(re.findall(r'grant_evidence\("([a-z0-9-]+)"\)', approver))
    generated = {
        f"cross-uid-{who}-cannot-grant-{operation}"
        for who in ("runtime", "other")
        for operation in ("create", "list", "revoke")
    }
    assert identities | generated == set(dw.STANDING_GRANT_IDENTITY_CASES)
    assert len(dw.STANDING_GRANT_IDENTITY_CASES) == 13
    assert (
        "linux::no_identity_creates_a_standing_grant_and_an_approver_sees_only_its_own"
        in dw.APPROVER_OPERATIONS_TESTS
    )


def test_each_suite_is_its_tests_and_no_case_is_labelled_above_its_level() -> None:
    counts = {
        POLICY / "grant_tests.rs": 5,
        STATE / "grants_tests.rs": 13,
        STATE / "grant_route_tests.rs": 19,
    }
    for path, count in counts.items():
        text = _read(path)
        assert len(re.findall(r"\n#\[test\]\nfn \w+\(", text)) == count, path
    assert sum(counts.values()) == dw.GRANT_EVIDENCE_TESTS
    assert set(dw.GRANT_EVIDENCE_CASES.values()) == {
        "component",
        "structural",
        "end-to-end-fake-broker",
        "isolated-positive",
    }
    # A creation is positive only through the test fixture: never labelled
    # end to end.
    isolated = {c for c, lv in dw.GRANT_EVIDENCE_CASES.items() if lv == "isolated-positive"}
    assert isolated == {"creation-provenance", "endpoint-create-refused-list-own"}
    assert dw.GRANT_EVIDENCE_SKIPS == ("m6_4_crash_child", "m6_4_recovery_child")


def _letters() -> dict[str, str]:
    crash = _read(STATE / "crash.rs")
    return dict(re.findall(r"Self::(\w+) => '([A-Za-z])',", crash))


def test_the_crash_matrix_is_the_rust_table() -> None:
    route = _read(STATE / "grant_route_tests.rs")
    table = route[route.index("const GRANT_CRASHES") : route.index("fn grant_crash_named")]
    rows = re.findall(
        r'case\(\s*"([a-z-]+)",\s*S::(\w+),\s*P::(\w+),\s*(?:None|Some\(P::\w+\)),\s*'
        r"(true|false),\s*\)",
        table,
    )
    letters = _letters()
    assert [
        (name, scenario.lower(), letters[point], durable == "true")
        for name, scenario, point, durable in rows
    ] == list(dw.GRANT_CRASH_CASES)
    assert len(dw.GRANT_CRASH_CASES) == 20
    for point, letter in (
        ("GrantBeforeCreate", "M"),
        ("GrantBeforeUse", "N"),
        ("GrantBeforeRevoke", "O"),
        ("GrantBeforeFence", "P"),
    ):
        assert letters[point] == letter, point
    assert dw.GRANT_CRASH_SCHEMA == 17
    assert "const GRANT_SCHEMA: i64 = 17;" in route
    for case in dw.GRANT_CRASH_CASES:
        expected = dw.grant_crash_expected(case)
        assert expected["suite"] == "authority-standing-grant-crash"
        assert expected["version"] in (16, 17)


# --- the separation scan -------------------------------------------------------


DAEMON = b".".join((*dw.GRANT_RELEASE_LITERAL_CONTROLS, dw.GRANT_RELEASE_PROTOCOL_CONTROL))


def _release(**overrides: bytes) -> list[tuple[str, bytes]]:
    artifacts = {
        "direwolf": b"client." + dw.GRANT_RELEASE_PROTOCOL_CONTROL,
        "dwkd-authority": DAEMON,
        "libdwkd_authority.rlib": b"..." + dw.APPROVAL_RELEASE_SYMBOL_CONTROL,
    }
    artifacts.update(overrides)
    return sorted(artifacts.items())


def test_the_grant_separation_scan_counts_only_when_it_can_see() -> None:
    control = b"|".join(dw.grant_test_seams())
    assert len(dw.judge_grant_separation(control, _release())) == 3
    blind = control.replace(b"11grant_match", b"")
    with pytest.raises(dw.TaskError, match="the scan is blind"):
        dw.judge_grant_separation(blind, _release())
    leaked = DAEMON + b"." + b"15PresenceFixture"
    with pytest.raises(dw.TaskError, match="holds test-only seams"):
        dw.judge_grant_separation(control, _release(**{"dwkd-authority": leaked}))
    with pytest.raises(dw.TaskError, match="does not speak"):
        dw.judge_grant_separation(control, _release(direwolf=b"client"))
    unstubbed = dw.GRANT_RELEASE_PROTOCOL_CONTROL
    with pytest.raises(dw.TaskError, match="lacks"):
        dw.judge_grant_separation(control, _release(**{"dwkd-authority": unstubbed}))
    stripped = {"libdwkd_authority.rlib": b"stripped"}
    with pytest.raises(dw.TaskError, match="compiled symbol"):
        dw.judge_grant_separation(control, _release(**stripped))


# --- the mutation table ----------------------------------------------------------


def test_each_mutants_anchor_is_in_its_file_once() -> None:
    names = [name for name, *_ in dw.STANDING_GRANT_MUTATIONS]
    assert [n.split(":")[0] for n in names] == [f"G{n:02d}" for n in range(1, 66)]
    for name, path, anchor, mutant in dw.STANDING_GRANT_MUTATIONS:
        text = _read(REPO_ROOT / path)
        assert text.count(anchor) == 1, f"{name}: {text.count(anchor)} matches"
        assert mutant != anchor, name
    labels = [name.split(":")[0] for name, _ in dw.STANDING_GRANT_EQUIVALENT]
    assert labels == ["E1", "E2", "E3", "E4", "E5"]
    for _, why in dw.STANDING_GRANT_EQUIVALENT:
        assert len(why) > 80, why
    assert dw.TASKS["standing-grant-mutations"] is dw.task_standing_grant_mutations


# --- CI, make and the bounds -------------------------------------------------------


def test_ci_and_make_run_the_m6_4_evidence() -> None:
    ci = _read(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    boundary = ci[ci.index("  authority-transport:") : ci.index("  filesystem-canonicalization:")]
    hardening = boundary.index("- run: make approval-hardening-evidence")
    evidence = boundary.index("- run: make standing-grant-evidence")
    crash = boundary.index("- run: make standing-grant-crash-evidence")
    assert hardening < evidence < crash
    separation = ci.index("- run: make approval-registry-separation")
    assert ci.index("- run: make standing-grant-separation") > separation
    makefile = _read(REPO_ROOT / "Makefile")
    for target in (
        "standing-grant-evidence",
        "standing-grant-crash-evidence",
        "standing-grant-separation",
        "standing-grant-mutations",
    ):
        assert f"\n{target}: ## M6.4" in makefile, target
        assert f" {target}" in makefile[: makefile.index("\n\n", makefile.index(".PHONY"))], target
        assert target in dw.TASKS, target


def test_the_bounds_are_constants_and_the_protocol_is_still_version_one() -> None:
    grants = _read(STATE / "grants.rs")
    for constant in (
        "pub(crate) const MAX_STANDING_GRANT_TTL_MS: u64 = 7_776_000_000;",
        "pub(crate) const GRANT_DAY_MS: u64 = 86_400_000;",
        "pub(crate) const MAX_GRANT_USES_TOTAL: u32 = 10_000;",
        "pub(crate) const MAX_GRANT_USES_PER_DAY: u32 = 1_000;",
        "pub(crate) const MAX_ARGV_VECTORS: usize = 8;",
        "pub(crate) const MAX_ARGV_TOKENS: usize = 16;",
        "pub(crate) const MAX_PREDICATE_BYTES: usize = 16 * 1024;",
        'pub(crate) const PREDICATE_SCHEMA: &str = "direwolf.standing_grant.predicate.v1";',
    ):
        assert grants.count(constant) == 1, constant
    schema = _read(STATE / "schema.rs")
    assert "pub(super) const CURRENT_VERSION: i64 = 17;" in schema
    assert "not_after_ms - created_ms <= 7776000000" in schema
    assert "CHECK (assurance = 'A2')" in schema
    protocol = _read(REPO_ROOT / "crates" / "dwk-proto" / "src" / "approverp.rs")
    assert "pub const PROTOCOL: u16 = 1;" in protocol
    assert "pub const MAX_GRANTS_LISTED: usize = 16;" in protocol
    for spelling in (
        'GrantList = "grant.list",',
        'GrantCreate = "grant.create",',
        'GrantRevoke = "grant.revoke",',
    ):
        assert protocol.count(spelling) == 1, spelling


# --- the record --------------------------------------------------------------------


@pytest.mark.parametrize("decision", [f"OD-{n}" for n in range(1, 13)])
def test_adr_0084_is_proposed_and_each_decision_is_open(decision: str) -> None:
    text = _read(ADR)
    assert text.startswith("# ADR-0084:")
    assert re.search(r"^\*\*Status:\*\* Proposed · \*\*Date:\*\* 2026-12-06 ", text, re.M)
    decisions = text[text.index("## Owner decisions") : text.index("## Evidence")]
    assert "None is accepted." in decisions
    assert f"**{decision} " in decisions, decision
    assert "**Accepted" not in decisions


def test_adr_0084_is_indexed_counted_and_not_accepted() -> None:
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    assert re.search(r"^\| \[0084\]\(0084-[^)]+\.md\) \| .*\*\*Proposed\*\*", index, re.M)
    assert not re.search(r"^\| \*\*\[0084\]", index, re.M)
    accepted = _read(REPO_ROOT / "docs" / "adr" / "accepted.sha256")
    assert "0084-" not in accepted
    entries = re.findall(r"^[0-9a-f]{64}  \d{4}-[^\s]+\.md$", accepted, re.M)
    assert len(entries) == 72
    readme = _read(REPO_ROOT / "README.md")
    assert "85 architecture decision records (0000" + chr(0x2013) + "0084)" in readme
    assert "68 accepted" in readme
    assert "13 Proposed" in readme
    report = _read(REPO_ROOT / "docs" / "M6_4_IMPLEMENTATION.md")
    for phrase in (
        "ADR-0084",
        "Proposed",
        "A2",
        "NOT EXERCISED",
        "no standing grant can be created",
    ):
        assert phrase in report, phrase
