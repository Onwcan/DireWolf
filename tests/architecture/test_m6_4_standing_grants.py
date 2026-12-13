"""M6.4 (ADR-0084, accepted 2026-12-06): standing grants -- the record.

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
  store at schema 17 (18 since M6.5's budget ledger, 19 since M6.5.1).
* **The record is accepted and nothing else moved.** ADR-0084 accepted, each
  of OD-1 to OD-12 recorded, indexed and counted; its digest the one line
  added to the accepted manifest, the 72 before it unchanged.
* **The closeout claims only what the evidence shows**: its counts are the
  task runner's contract, every positive case is a test build's, and it
  never says that A2 exists, that a grant can be created or spent, that the
  independent review was performed, or that M6.5 has begun.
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
POLICY = AUTHORITY / "src" / "policy"
ADR_NAME = (
    "0084-standing-grants-bounded-predicates-an-activation-fence-and-no-creation-without-a2.md"
)
ADR = REPO_ROOT / "docs" / "adr" / ADR_NAME
CLOSEOUT = REPO_ROOT / "docs" / "M6_4_FORMAL_CLOSEOUT.md"
# The 72 digests recorded before ADR-0084's acceptance, hashed as their lines
# in manifest order: the acceptance adds one line and changes none of these.
EARLIER_DIGESTS_SHA256 = "94c564576a497f7878f9122a0a6159180fb88e160a995a868143fb31e9c07cee"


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
    assert dw.GRANT_CRASH_SCHEMA == 19
    assert "const GRANT_SCHEMA: i64 = 19;" in route
    for case in dw.GRANT_CRASH_CASES:
        expected = dw.grant_crash_expected(case)
        assert expected["suite"] == "authority-standing-grant-crash"
        assert expected["version"] in (16, 19)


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
    # M6.5.1 moved the store to 19; this record's schema is unchanged.
    assert "pub(super) const CURRENT_VERSION: i64 = 19;" in schema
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
def test_adr_0084_is_accepted_and_each_decision_recorded(decision: str) -> None:
    text = _read(ADR)
    assert text.startswith("# ADR-0084:")
    assert re.search(r"^\*\*Status:\*\* Accepted · \*\*Date:\*\* 2026-12-06 ", text, re.M)
    status = next(line for line in text.splitlines() if line.startswith("**Status:**"))
    for words in (
        "committed as `ef82273`",
        "CI #245 (run 47660644807) at `07d3005`",
        "accepted 2026-12-06 on the owner's authorization, OD-1 to OD-12 as written",
        "no standing grant can be created or spent in any shipped build",
    ):
        assert words in status, words
    decisions = text[text.index("## Owner decisions") : text.index("## Evidence")]
    assert "None is accepted." not in decisions
    assert "Recommended" not in decisions
    item = decisions[decisions.index(f"- **{decision} ") :]
    following = item.find("\n- **OD-", 1)
    item = " ".join((item if following < 0 else item[:following]).split())
    assert "**Accepted 2026-12-06" in item, decision
    evidence = " ".join(text[text.index("## Evidence") : text.index("## Revisit if")].split())
    for words in (
        "CI #245",
        "36 cases in 37 tests",
        "24 cases contained",
        "13 cases contained, four identities",
        "20 cases, each a real process killed",
        "7 release artifacts, no test-only seam",
        "No case is a positive production grant",
    ):
        assert words in evidence, words


def _statuses() -> Counter[str]:
    """Each record's status word, read as `dwcheck adr` reads it."""
    found: Counter[str] = Counter()
    for path in sorted((REPO_ROOT / "docs" / "adr").glob("[0-9][0-9][0-9][0-9]-*.md")):
        match = re.search(r"^\*\*Status:\*\*\s*(?P<status>[^·\n]+)", _read(path), re.M)
        assert match, path
        found[match.group("status").strip().strip("*").strip().split()[0].lower()] += 1
    return found


def test_adr_0084_is_indexed_counted_and_its_digest_added_alone() -> None:
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    row = next(line for line in index.splitlines() if "[0084]" in line)
    assert row.startswith("| **[0084](0084-")
    assert "**Proposed**" not in row and "would amend" not in row
    assert "accepted 2026-12-06, OD-1 to OD-12" in row and "CI #245" in row
    for amended, words in (
        ("0038", "a second variant by 0084"),
        ("0039", "schema version 17, the standing grants, by 0084"),
        ("0067", "`grant.create` by 0084"),
        ("0079", "given its source for standing grants by 0084"),
        ("0080", "shared by 0084's standing grants"),
    ):
        amended_row = next(line for line in index.splitlines() if f"[{amended}](" in line)
        assert words in amended_row, amended
        assert "0084 (Proposed)" not in amended_row, amended
    manifest = (REPO_ROOT / "docs" / "adr" / "accepted.sha256").read_bytes().decode("utf-8")
    entries = re.findall(r"^[0-9a-f]{64}  \d{4}-[^\s]+\.md$", manifest, re.M)
    # ADR-0084's acceptance made 73; ADR-0085's (2026-12-11) adds one after them,
    # and ADR-0086's (2026-12-13) one after that.
    assert len(entries) == 75
    ours = [entry for entry in entries[:73] if entry.endswith("  " + ADR_NAME)]
    assert len(ours) == 1
    actual = hashlib.sha256(ADR.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert ours[0].split()[0] == actual
    earlier = "\n".join(entry for entry in entries[:73] if entry not in ours) + "\n"
    assert hashlib.sha256(earlier.encode("utf-8")).hexdigest() == EARLIER_DIGESTS_SHA256
    later = (REPO_ROOT / "docs" / "adr").glob("0085-*.md")
    assert entries[73].endswith("  " + next(later).name)
    # M6.5 added ADR-0085, accepted 2026-12-11.
    # M6.6 added ADR-0086, accepted 2026-12-13.
    assert _statuses() == {"accepted": 71, "proposed": 12, "superseded": 4}
    readme = _read(REPO_ROOT / "README.md")
    dash = chr(0x2013)
    assert f"87 architecture decision records (0000{dash}0086): 71 accepted" in readme
    proposed = f"12 Proposed (0051, 0060{dash}0061, 0065{dash}0066, 0068{dash}0074)."
    assert proposed in readme
    report = _read(REPO_ROOT / "docs" / "M6_4_IMPLEMENTATION.md")
    for phrase in (
        "ADR-0084",
        "A2",
        "NOT EXERCISED",
        "no standing grant can be created",
        "## Follow-up, 2026-12-06: committed, hosted-verified and accepted",
    ):
        assert phrase in report, phrase


def test_the_closeout_counts_are_the_evidence_contract() -> None:
    text = _read(CLOSEOUT)
    flat = " ".join(text.split())
    levels = Counter(dw.GRANT_EVIDENCE_CASES.values())
    assert levels == {
        "component": 19,
        "end-to-end-fake-broker": 13,
        "isolated-positive": 2,
        "structural": 2,
    }
    assert (
        "standing grants: 36 cases in 37 tests, each once (component 19, "
        "end-to-end-fake-broker 13, isolated-positive 2, structural 2)"
    ) in text
    for case in dw.GRANT_EVIDENCE_CASES:
        assert f"`{case}`" in text, case
    assert "**None of these is production evidence of a standing grant.**" in text
    assert len(dw.STANDING_GRANT_IDENTITY_CASES) == 13
    assert "standing grant identities: 1 test, 13 cases contained, four identities" in text
    for case in dw.STANDING_GRANT_IDENTITY_CASES:
        assert f"`{case}`" in text, case
    assert len(dw.GRANT_DWKP_CASES) == 24
    assert "standing grant DWKP: 1 test, 24 cases contained" in text
    for case in dw.GRANT_DWKP_CASES:
        if not case.startswith("grant-claim-"):
            assert f"`{case}`" in text, case
    for claim in dw.GRANT_DWKP_CLAIMS:
        assert f"`{claim}`" in text, claim
    assert len(dw.GRANT_CRASH_CASES) == 20
    for case, _operation, point, durable in dw.GRANT_CRASH_CASES:
        row = f"| `{case}` | {point} | {'yes' if durable else 'no'} |"
        assert row in text, case
    assert "These are process kills, not power loss" in flat
    assert "standing grant separation: 7 release artifacts, no test-only seam" in text


def test_the_closeout_claims_no_a2_no_usable_grant_no_review_and_no_m6_5() -> None:
    text = _read(CLOSEOUT)
    block = text[text.index("## Final status") :]
    for line in (
        "ADR-0084: ACCEPTED (OD-1 TO OD-12)",
        "ACCEPTED DIGEST ENTRIES: 73 (1 NEW; 72 PRESERVED)",
        "POSITIVE PRODUCTION STANDING-GRANT EVIDENCE: NONE (NOT POSSIBLE WITHOUT A2)",
        "INDEPENDENT HUMAN REVIEW: NOT PERFORMED",
        "GOVERNANCE COMPLIANCE: NOT MET",
        "GLOBAL REVIEW POLICY: UNCHANGED",
        "PRODUCTION STANDING GRANT CREATION: DISABLED",
        "PRODUCTION STANDING GRANT CONSUMPTION: DISABLED",
        "A2 PRESENCE FACTOR ENABLED: NO",
        "HIERARCHICAL BUDGET LEDGER IMPLEMENTED: NO",
        "M6.5 IMPLEMENTATION STARTED: NO",
        "FINAL CLOSEOUT COMMIT HOSTED CI: PENDING",
    ):
        assert f"\n{line}\n" in block, line
    for claim in (
        "A2 PRESENCE FACTOR ENABLED: YES",
        "PRODUCTION STANDING GRANT CREATION: ENABLED",
        "PRODUCTION STANDING GRANT CONSUMPTION: ENABLED",
        "INDEPENDENT HUMAN REVIEW: PERFORMED",
        "INDEPENDENT HUMAN REVIEW: COMPLETE",
        "GOVERNANCE COMPLIANCE: MET",
        "M6.5 IMPLEMENTATION STARTED: YES",
        "HIERARCHICAL BUDGET LEDGER IMPLEMENTED: YES",
    ):
        assert claim not in text, claim
    flat = " ".join(text.split())
    for words in (
        "**The independent human review of `ef82273` has not been performed**",
        "an exemption for any later change",
        "**Compliance: not met.**",
        "No record 0085 exists.",
        "Nothing of it is started here: no ADR for it, no table, no code.",
    ):
        assert words in flat, words
