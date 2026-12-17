"""M6.6 (ADR-0086, accepted 2026-12-13): host execution under approval -- the record.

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
* **The record is accepted and nothing accepted before it moved.** ADR-0086
  is accepted, OD-1 to OD-10 (OD-8 option (b)), indexed and counted; its
  digest is the one line added after the 74 earlier entries, which are byte
  for byte unchanged.
* **The report claims only what its local evidence showed**, and its dated
  follow-up records what hosted CI then supplied.
* **The closeout's counts are the task runner's inventories**, and its final
  status says what M6.6 is and is not: wired and shown to deny; no host
  launch, presence factor, Landlock ruleset, binding v2, review or M6.7.
"""

from __future__ import annotations

import hashlib
import re
import sys
from collections import Counter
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
CLOSEOUT = REPO_ROOT / "docs" / "M6_6_FORMAL_CLOSEOUT.md"
# The 74 entries of `docs/adr/accepted.sha256` before ADR-0086's acceptance
# (as at `161fec2` and `1a05681`), one per line: byte for byte unchanged.
EARLIER_DIGESTS_SHA256 = "07decabfa10ac06e9cc0e830ef18d481ffe7b42823c8ece1a0f4d347863e85bb"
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
# Claims the record, its report and its closeout may never make.
OVERCLAIMS = (
    "host execution is enabled",
    "Host execution is enabled",
    "Landlock is implemented",
    "Landlock enforcement: implemented",
    "LANDLOCK ENFORCEMENT: IMPLEMENTED",
    "INDEPENDENT HUMAN REVIEW: PERFORMED",
    "A1 host approval is accepted",
    "presence factor is implemented",
    "A2 is implemented",
    "binding v2 is implemented",
    "independent review was performed",
    "M6.7 has started",
    "M6.7 is complete",
)


def _flat(text: str) -> str:
    return " ".join(text.split())


def _statuses() -> Counter[str]:
    """Each record's status word, read as `dwcheck adr` reads it."""
    found: Counter[str] = Counter()
    for path in sorted((REPO_ROOT / "docs" / "adr").glob("[0-9][0-9][0-9][0-9]-*.md")):
        match = re.search(r"^\*\*Status:\*\*\s*(?P<status>[^·\n]+)", _read(path), re.M)
        assert match, path
        found[match.group("status").strip().strip("*").strip().split()[0].lower()] += 1
    return found


def test_adr_0086_is_accepted_indexed_counted_and_its_digest_added_alone() -> None:
    text = _read(ADR_FILE)
    assert text.startswith("# ADR-0086: Host execution under approval")
    status = text.splitlines()[2]
    assert status.startswith("**Status:** Accepted · **Date:** 2026-12-12 (")
    for words in (
        "committed as `1a05681`",
        "CI #262 (run 49041797792) at `1a05681`",
        "33 of 33 jobs in its first attempt",
        "154 process cases",
        "six cross-UID cases across three identities",
        "seven artifacts with no test-only seam",
        "CodeQL Push #70, 4 of 4",
        "accepted 2026-12-13 on the owner's authorization, OD-1 to OD-10, OD-8 as its option (b)",
        "no host launch is enabled and Landlock is not implemented",
        "**Refines:** ADR-0045 §2 and §23",
    ):
        assert words in status, words
    assert "Would refine" not in text and "hosted evidence pending" not in text
    flat = _flat(text)
    decisions = text[text.index("## Owner decisions") : text.index("## Evidence")]
    bullets = decisions.split("\n- **OD-")[1:]
    assert [bullet.split(" ", 1)[0] for bullet in bullets] == [str(n) for n in range(1, 11)]
    for bullet in bullets:
        assert "**Accepted 2026-12-13" in _flat(bullet), bullet[:24]
    for words in (
        "**Accepted 2026-12-13: option (b).**",
        "not a Cargo resolution or an audit",
        "The deferral is not unconfined host execution",
        "real confined-target tests; hosted enforcement evidence",
        "a separate owner decision enabling the host capability",
        "ADR-0070 stays Proposed and its OD-D unresolved.",
    ):
        assert words in _flat(bullets[7]), words
    assert "binding v2 is needed is reviewed before any positive host approval" in _flat(bullets[2])
    assert "none is decided, and the record is not accepted" not in flat
    assert "**OD-11" not in flat
    for words in (
        "**Not implemented** (Option B)",
        "ADR-0070 OD-D is reviewed here and **not resolved**",
        "`landlock` crate (0.4.8",
        "the released public route launches nothing on the host",
        "the classification adds no approval requirement to them or to any other route",
        "only §6's fixture, in Linux unit-test builds, lifts that answer",
        "Two events are kept apart.",
        "No decision was altered in accepting them.",
    ):
        assert words in flat, words
    assert "no build launches anything on the host" not in flat
    evidence = _flat(text[text.index("## Evidence") : text.index("## Revisit if")])
    assert "CI #262 (run 49041797792)" in evidence and "Hosted: pending" not in evidence
    for claim in OVERCLAIMS:
        assert claim not in text, claim
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    row = next(line for line in index.splitlines() if "[0086](0086-" in line)
    assert row.startswith("| **[0086](0086-")
    for gone in ("**Proposed**", "would refine", "hosted evidence pending"):
        assert gone not in row, gone
    for words in (
        "refines 0045 §§2, 23",
        "accepted 2026-12-13, OD-1 to OD-10, OD-8 as option (b)",
        "CI #262",
        "no host launch is enabled",
    ):
        assert words in row, words
    row45 = next(line for line in index.splitlines() if "[0045](" in line)
    assert "by 0086 |" in row45 and "0086 (Proposed)" not in row45
    manifest = (REPO_ROOT / "docs" / "adr" / "accepted.sha256").read_bytes().decode("utf-8")
    entries = re.findall(r"^[0-9a-f]{64}  \d{4}-[^\s]+\.md$", manifest, re.M)
    assert len(entries) == 75
    joined = "\n".join(entries[:74]) + "\n"
    assert hashlib.sha256(joined.encode("utf-8")).hexdigest() == EARLIER_DIGESTS_SHA256
    digest = hashlib.sha256(ADR_FILE.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert entries[74] == f"{digest}  {ADR_FILE.name}"
    assert sum(entry.endswith("  " + ADR_FILE.name) for entry in entries) == 1
    assert _statuses() == {"accepted": 71, "proposed": 12, "superseded": 4}
    adr70 = _read(next((REPO_ROOT / "docs" / "adr").glob("0070-*.md")))
    assert re.search(r"^\*\*Status:\*\*\s*Proposed", adr70, re.M)
    assert not list((REPO_ROOT / "docs" / "adr").glob("0087-*.md"))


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
    # The local record stays as run; the follow-up says what hosted CI supplied.
    follow = flat[flat.index("## Follow-up, 2026-12-13: committed, hosted-verified, accepted") :]
    for words in (
        "M6.6 is committed as `1a05681`",
        "CI #262 (run 49041797792)",
        "six cross-UID cases",
        "(`evals`: 24 passed, none not exercised)",
        "its local NOT EXERCISED classifications stay true of that run",
    ):
        assert words in follow, words


def test_the_status_documents_say_m6_6_is_closed_and_m6_7_is_complete() -> None:
    # Since M6's closeout (2026-12-16): M6.6 stays closed; M6.7 is complete and
    # hosted-verified (test_m6_7_adversarial.py pins its status).
    plan = _flat(_read(REPO_ROOT / "docs" / "M6_IMPLEMENTATION_PLAN.md"))
    for words in (
        "*As of 2026-12-13 (M6.7):* M6.0 to M6.6 are complete.",
        "*As of 2026-12-13 (M6.6's closeout):* M6.0 to M6.6 are complete.",
        "| M6.6 | complete; closed by the sole maintainer's decision, its independent review "
        "not performed; ADR-0086 accepted; wired and shown to deny, host execution not "
        "enabled |",
        "| M6.7 | complete: committed as `d7ed87a`, hosted-verified by CI #267 (33 of 33) "
        "and CodeQL #73 (4 of 4); the M6 gate `HOSTED EVIDENCE COMPLETE`; its independent "
        "review not performed |",
        "**M6.7 -- adversarial verification and closeout -- was next and had not started.**",
        "**M6.6 is closed** (2026-12-13)",
        STATEMENT[:60],
    ):
        assert words in plan, words
    roadmap = _flat(_read(REPO_ROOT / "docs" / "ROADMAP.md"))
    for words in (
        "**M6.6 (2026-12-12: built locally on `161fec2`; committed as `1a05681`; "
        "hosted-verified by CI #262",
        "**M6.6 closed (2026-12-13):** ADR-0086 accepted, OD-1 to OD-10, OD-8 as its option (b)",
        "Next: M6.7, adversarial verification and closeout; it has not started.",
    ):
        assert words in roadmap, words
    dash = chr(0x2013)
    readme = _read(REPO_ROOT / "README.md")
    assert f"87 architecture decision records (0000{dash}0086): 71 accepted" in readme
    assert f"12 Proposed (0051, 0060{dash}0061, 0065{dash}0066, 0068{dash}0074)." in readme
    # No current-facing document calls ADR-0086 Proposed any more.
    for path in [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]:
        if path.name in ("M6_6_IMPLEMENTATION.md", "M6_6_FORMAL_CLOSEOUT.md"):
            continue
        found = re.search(r"0086[^)\s]*\.md\)(?:,)? Proposed|ADR-0086, Proposed", _read(path))
        assert found is None, path.name
    closeout = _read(REPO_ROOT / "docs" / "M6_5_FORMAL_CLOSEOUT.md")
    follow = closeout[closeout.index("## Follow-up, 2026-12-12: the closeout commit's hosted CI") :]
    for words in ("CI #261", "48897371862", "CodeQL Push #69", "48897370933", "33 of 33"):
        assert words in follow, words
    # The M6.5 closeout's own final status stays as it was written.
    assert "\nFINAL CLOSEOUT COMMIT HOSTED CI: PENDING\n" in closeout
    assert "\nM6.6 IMPLEMENTATION STARTED: NO\n" in closeout


# --- the closeout (2026-12-13) ---------------------------------------------------------

CLOSEOUT_SECTIONS = (
    "Verified baseline",
    "M6.5's closure and the hosted baseline",
    "M6.6's accepted engineering scope",
    "Hosted CI: #262 and CodeQL Push #70",
    "Platform tests",
    "Process evidence: 154 primary cases",
    "Cross-UID evidence",
    "Released production-floor refusals",
    "Required assurance and refusal audit provenance",
    "The legacy approval stand-in removed",
    "The exact-launch test fixture",
    "The canonical host-candidate binding",
    "Executable and environment drift",
    "Descriptor-bound execution preserved",
    "Approval, grant and budget non-authority",
    "Preview authorizes nothing",
    "No sandbox-to-host fallback",
    "Authority endings, cleanup and recovery",
    "M6 regression evidence",
    "Release artifact separation",
    "Dependencies and the integrated M5 gate",
    "Mutation evidence",
    "Code scanning",
    "The owner's decisions OD-1 to OD-10",
    "OD-8: Landlock, option B",
    "ADR-0086 accepted; inventory and digests",
    "Review provenance and governance",
    "Limitations kept",
    "M6.6's closure",
    "M6.7's entry: adversarial verification",
)


def test_the_closeout_has_its_thirty_sections_in_order() -> None:
    text = _read(CLOSEOUT)
    assert "@@" not in text, "an unfinished placeholder"
    headings = re.findall(r"^## (\d+)\. (.+)$", text, re.M)
    assert [(int(n), title) for n, title in headings] == list(enumerate(CLOSEOUT_SECTIONS, start=1))


def test_the_closeout_counts_are_the_evidence_contract() -> None:
    text = _read(CLOSEOUT)
    flat = _flat(text)
    # The 154, suite by suite, as the task runner requires them.
    suites = Counter(suite for suite, _ in dw.PROC_CASES)
    assert sum(suites.values()) == 154
    assert "> process-execution evidence: 154 cases reported" in text
    for suite, n in suites.items():
        assert re.search(rf"^\| `{suite}` \| {n} \| ", text, re.M), suite
    assert "| | **154** | |" in text
    # The six cross-UID cases and the twelve production-floor refusals, each
    # at the outcome the parser pins; every production-floor case at zero
    # broker contacts.
    assert len(dw.PROC_FOREIGN_CASES) == 6
    for _, case in dw.PROC_FOREIGN_CASES:
        assert re.search(rf"^\| `{case}` \| `[^`]+` \|$", text, re.M), case
    production = [case for suite, case in dw.PROC_CASES if suite == "production-floor"]
    assert len(production) == 12
    for case in production:
        outcome = dw.PROC_PINNED_OUTCOMES[("production-floor", case)]
        assert f"| `{case}` | `{outcome}` | 0 |" in text, case
    m6_6 = [case for _, case in dw.PROC_CASES if case.startswith("m6-6-")]
    assert len(m6_6) == 11
    for case in m6_6:
        outcome = dw.PROC_PINNED_OUTCOMES[("authority-process", case)]
        assert f"| `{case}` | `{outcome}` |" in text, case
    for words in (
        "authority uid 1001, the broker uid 999 (`dwbroker`), the runtime uid 65534",
        "**NOT EXERCISED locally**",
        "**No production host launch occurred**",
        "**`assurance_required: A2` is never A2 provided**",
        "Rust 4 264, Python 7 179, 11 443 in all",
        "not 11 443 distinct tests",
        "**establish no native host process backend on either**",
    ):
        assert words in flat, words
    for scan in ("approval registry", "standing grant", "budget ledger"):
        assert f"{scan} separation: 7 release artifacts, no test-only seam" in text, scan
    assert len(dw.approval_test_seams()) == 13 and '"none of 13 test-only traces"' in text
    # The mutation table: the host campaign's inventory and the report's reruns.
    table = text[text.index("| campaign | meaningful mutants killed |") :]
    table = table[: table.index("\n\n")]
    host = len(dw.HOST_EXECUTION_MUTATIONS)
    affected = {
        "approval registry": 38,
        "approval hardening": 22,
        "approver operations": 13,
        "taint": 2,
        "standing grants": 2,
    }
    assert f"| host execution | {host} of {host} |" in table
    for name, n in affected.items():
        assert f"| {name} | {n} of {n} |" in table, name
    total = host + sum(affected.values())
    assert total == 92 and "| | **92 of 92** |" in table
    # The closeout counted the tables as they were at M6.6; M6.7's campaign
    # (`M6_ADVERSARIAL_MUTATIONS`) came after it.
    anchors = sum(
        len(value)
        for name, value in vars(dw).items()
        if name.endswith("_MUTATIONS")
        and isinstance(value, tuple)
        and name != "M6_ADVERSARIAL_MUTATIONS"
    )
    assert anchors == 767 and "**Anchors: 767**" in flat
    assert "`--skip` in `_host_execution_stages`" in flat
    assert "state::process::tests::f02_a_run_release_waits_for_a_decided_host_launch" in flat
    for number in range(1, 11):
        assert f"| OD-{number} | " in text, number
    for row in (
        "| Accepted | 70 | **71** |",
        "| Proposed | 13 | **12** (0051, 0060-0061, 0065-0066, 0068-0074) |",
        "| `accepted.sha256` entries | 74 | **75** |",
    ):
        assert row in text, row
    assert "**86 open, 0 dismissed, 7 fixed**" in flat
    assert "**M6.6's analysis opened none**" in flat
    invariants = text[
        text.index("### The twelve invariants") : text.index("### Specific follow-ups")
    ]
    assert re.findall(r"^\| (\d+) \| ", invariants, re.M) == [str(n) for n in range(1, 13)]


# The closeout's final status: what it must say, and what it may never say.
REQUIRED = (
    "ADR-0086: ACCEPTED (OD-1 TO OD-10; OD-8 OPTION B)",
    "ACCEPTED DIGEST ENTRIES: 75 (1 NEW; 74 PRESERVED)",
    "LANDLOCK: DEFERRED; NOT IMPLEMENTED",
    "ADR-0070 OD-D: UNRESOLVED",
    "APPROVAL BINDING: V1",
    "CI REQUIREMENTS: UNCHANGED",
    "MACOS EXCEPTION CREATED: NO",
    "M5 EVALS: 2 PASSED, 2 PENDING",
    "F-02 FINAL RE-VERIFICATION: M6.7 HANDOFF",
    "INDEPENDENT HUMAN REVIEW: DEFERRED; NOT PERFORMED",
    "GOVERNANCE COMPLIANCE: NOT MET",
    "GLOBAL REVIEW POLICY: UNCHANGED",
    "A2 PRESENCE FACTOR ENABLED: NO",
    "PRODUCTION HOST EXECUTION ENABLED: NO",
    "PRODUCTION STANDING GRANT CREATION ENABLED: NO",
    "PRODUCTION STANDING GRANT USE ENABLED: NO",
    "POSITIVE HOST APPROVAL CONSUMPTION: NOT IMPLEMENTED",
    "SECURE HOST-LOCAL EXECUTION FULL PRODUCT CAPABILITY: NOT COMPLETE",
    "M6.6 HOST APPROVAL BOUNDARY: WIRED AND SHOWN TO DENY",
    "M6.6.1 CREATED: NO",
    "CLOSEOUT COMMIT HOSTED CI: PENDING",
    "M6.7 IMPLEMENTATION STARTED: NO",
    "FULL M6 MILESTONE CLOSED: NO",
)
FORBIDDEN = (
    "A2 PRESENCE FACTOR ENABLED: YES",
    "PRODUCTION HOST EXECUTION ENABLED: YES",
    "A1 HOST APPROVAL: ACCEPTED",
    "BUDGET AUTHORIZES HOST LAUNCH: YES",
    "STANDING GRANT AUTHORIZES HOST EXECUTION: YES",
    "EXACT-LAUNCH TEST FIXTURE: SHIPPED",
    "LANDLOCK: IMPLEMENTED",
    "LANDLOCK ENFORCEMENT: VERIFIED",
    "ADR-0070 OD-D: RESOLVED",
    "APPROVAL BINDING: V2",
    "INDEPENDENT HUMAN REVIEW: PERFORMED",
    "GOVERNANCE COMPLIANCE: MET",
    "M6.7 IMPLEMENTATION STARTED: YES",
    "M6.7: COMPLETE",
    "FULL M6 MILESTONE CLOSED: YES",
    "PREVIOUS 74 DIGESTS: CHANGED",
    "MACOS EXCEPTION CREATED: YES",
    "M6.6.1 CREATED: YES",
    "SECURE HOST-LOCAL EXECUTION FULL PRODUCT CAPABILITY: COMPLETE",
)


def _violations(text: str) -> list[str]:
    """What the closeout's final status lacks or claims that it must not."""
    block = text[text.index("## Final status") :]
    missing = [line for line in REQUIRED if f"\n{line}\n" not in block]
    claimed = [claim for claim in (*FORBIDDEN, *OVERCLAIMS) if claim in text]
    return missing + claimed


def test_the_closeout_claims_no_host_launch_a2_landlock_review_or_m6_7() -> None:
    text = _read(CLOSEOUT)
    assert _violations(text) == []
    flat = _flat(text)
    for words in (
        "**M6.6's engineering exit is wired and shown to deny. Host execution is not enabled.**",
        "**That review has not been performed**",
        "**it is not an A2 producer**",
        "**that path is not implemented**",
        "**LANDLOCK: DEFERRED; NOT IMPLEMENTED. ADR-0070 OD-D: REVIEWED; UNRESOLVED.**",
        "**These observations came from manifest inspection, not a Cargo resolution or a "
        "dependency audit.**",
        "The owner accepted deferral, **not unconfined host execution**.",
        "an exemption for any later change",
        "a CI evidence exception",
        "**Compliance: not met.**",
        "no record 0087 exists",
        "Nothing of it is started here.",
        "no A2 is built to obtain a positive host case",
    ):
        assert words in flat, words
    # The controls: each forbidden claim, and each required line removed, is
    # caught.
    for claim in (*FORBIDDEN, *OVERCLAIMS):
        assert claim in _violations(text + "\n" + claim + "\n"), claim
    for line in REQUIRED:
        assert line in _violations(text.replace(f"\n{line}\n", "\n")), line
