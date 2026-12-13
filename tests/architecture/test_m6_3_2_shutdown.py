"""M6.3.2 (ADR-0083, accepted 2026-12-02): the authority's orderly stop -- the
record.

What these tests hold, each from the code or the task runner rather than from
the mutation table:

* **The inventories are the tests' own lines** -- the worker's component
  tests, the route test, the in-process and real-process suite -- each case
  at its level and with the stop it shows, and each suite exactly its tests.
* **The parser refuses every false report**: a case missing, reported twice
  or in no inventory, an unreadable line, a case at another level, a stop
  reported complete that was not, a suite that ran no test or skipped one.
* **The order the guarantee rests on**: a sender is counted in the audit gate
  before it looks at it; `settle` asks for the stop, wakes and joins the
  accept loops, closes the audit, queues the worker's last job and waits, in
  that order; `serve` blocks the signals before its first server thread.
* **The surface**: `nix` gains its `signal` feature and nothing else; the
  lockfile's `nix` is the one it was.
* **CI and the record**: the evidence runs in `authority boundary`; ADR-0083
  is accepted (2026-12-02), indexed, counted and its digest recorded, its
  amendments of ADR-0041 and ADR-0049 in the index; M6.3's closeout names
  every case of the evidence contract at its level and stop. It keeps the
  history: the macOS `make test` CI #238 never ran. Its closure (2026-12-05)
  records CI #242's every job passed, and the independent review deferred by
  the sole maintainer's decision, not performed. The closure is never called
  compliant or complete, and CONTRIBUTING.md's review rule stays as it was.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

AUTHORITY = REPO_ROOT / "crates" / "dwkd-authority"
SERVER = AUTHORITY / "src" / "server"
STOP_TESTS = SERVER / "stop_tests.rs"
ROUTE_TESTS = AUTHORITY / "src" / "state" / "workload_route_tests.rs"
PROCESS_TESTS = AUTHORITY / "tests" / "transport_shutdown.rs"
ADR = REPO_ROOT / "docs" / "adr" / "0083-the-authoritys-orderly-stop.md"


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


_EVIDENCE_CALL = re.compile(r'\bevidence\(\s*"([a-z0-9-]+)",\s*"([a-z-]+)",\s*"([a-z]+)",')
# The route tests' lines: `shutdown_evidence(case, ..)`, whose level and stop
# its format string writes.
_ROUTE_CALL = re.compile(r'\bshutdown_evidence\(\s*"([a-z0-9-]+)",')
_ROUTE_FIELD = re.compile(r'\\"(level|stop)\\":\\?\s*\\"([a-z-]+)\\"')


def _reported() -> dict[str, tuple[str, str]]:
    found: dict[str, tuple[str, str]] = {}
    for path in (STOP_TESTS, PROCESS_TESTS):
        for case, level, stop in _EVIDENCE_CALL.findall(_read(path)):
            assert case not in found, f"{case} reported twice"
            found[case] = (level, stop)
    route = _read(ROUTE_TESTS)
    helper = route[route.index("fn shutdown_evidence(") :]
    helper = helper[: helper.index("\n}\n")]
    fields = dict(_ROUTE_FIELD.findall(helper.replace("\\\n", "").replace(" ", "")))
    for case in _ROUTE_CALL.findall(route):
        assert case not in found
        found[case] = (fields["level"], fields["stop"])
    return found


# --- the inventories ---------------------------------------------------------


def test_the_inventories_are_the_tests_own_lines() -> None:
    expected = {case: (level, dw.SHUTDOWN_STOPS[case]) for case, level in dw.SHUTDOWN_CASES.items()}
    assert _reported() == expected
    assert set(dw.SHUTDOWN_STOPS) == set(dw.SHUTDOWN_CASES)
    assert set(dw.SHUTDOWN_CASES.values()) == {"component", "in-process", "real-process"}
    # A killed process is a real one, and the only one.
    assert [c for c, s in dw.SHUTDOWN_STOPS.items() if s == "killed"] == ["sigkill-not-drained"]
    assert dw.SHUTDOWN_CASES["sigkill-not-drained"] == "real-process"


def test_each_suite_is_its_tests() -> None:
    component = len(re.findall(r"\n#\[test\]\nfn m6_3_2_\w+\(", _read(STOP_TESTS)))
    route = len(re.findall(r"\n#\[test\]\nfn m6_3_2_\w+\(", _read(ROUTE_TESTS)))
    assert component + route == dw.SHUTDOWN_COMPONENT_TESTS
    process = len(re.findall(r"\n    #\[test\]\n    fn m6_3_2_\w+\(", _read(PROCESS_TESTS)))
    assert process == dw.SHUTDOWN_PROCESS_TESTS
    assert dw.SHUTDOWN_COMPONENT_FILTERS == (
        "server::worker::stop_tests::",
        "state::workload_route::tests::m6_3_2_",
    )


# --- the parser --------------------------------------------------------------


def _line(case: str, *, level: str | None = None, stop: str | None = None) -> str:
    record = {
        "suite": dw.SHUTDOWN_SUITE,
        "case": case,
        "level": level or dw.SHUTDOWN_CASES[case],
        "stop": stop or dw.SHUTDOWN_STOPS[case],
        "outcome": "x",
    }
    return dw.SHUTDOWN_PREFIX + json.dumps(record, separators=(",", ":"))


def _summary(count: int, ignored: int = 0) -> str:
    return f"test result: ok. {count} passed; 0 failed; {ignored} ignored; 0 measured"


def _outputs(lines: list[str], component: int | None = None) -> tuple[str, str]:
    count = dw.SHUTDOWN_COMPONENT_TESTS if component is None else component
    return (
        "\n".join([*lines, _summary(count)]),
        _summary(dw.SHUTDOWN_PROCESS_TESTS),
    )


def test_the_parser_refuses_every_false_report() -> None:
    good = [_line(case) for case in dw.SHUTDOWN_CASES]
    records = dw.require_shutdown_evidence(*_outputs(good))
    assert len(records) == len(dw.SHUTDOWN_CASES)
    bad: list[tuple[str, tuple[str, str]]] = [
        ("missing", _outputs(good[1:])),
        ("twice", _outputs([*good, good[0]])),
        ("unknown", _outputs([*good, _line("queued-event-written").replace("queued", "x")])),
        ("unreadable", _outputs([*good, dw.SHUTDOWN_PREFIX + "{not json"])),
        (
            "a component case called a real process",
            _outputs([_line("queued-event-written", level="real-process"), *good[1:]]),
        ),
        (
            "an incomplete stop reported complete",
            _outputs(
                [
                    _line(case, stop="complete")
                    if case == "deadline-expired-reported-incomplete"
                    else _line(case)
                    for case in dw.SHUTDOWN_CASES
                ]
            ),
        ),
        (
            "a poisoned stop reported complete",
            _outputs(
                [
                    _line(case, stop="complete")
                    if case == "poison-during-drain-fail-closed"
                    else _line(case)
                    for case in dw.SHUTDOWN_CASES
                ]
            ),
        ),
        ("a suite that ran no test", _outputs(good, component=0)),
        (
            "a skipped test",
            ("\n".join([*good, _summary(dw.SHUTDOWN_COMPONENT_TESTS, 1)]), _summary(6)),
        ),
    ]
    for why, (component, process) in bad:
        with pytest.raises(dw.TaskError):
            dw.require_shutdown_evidence(component, process)
            pytest.fail(f"accepted: {why}")


# --- the order the guarantee rests on ---------------------------------------


def test_a_sender_is_counted_before_it_looks() -> None:
    """The audit gate is a Dekker pair: a sender announces itself, then reads
    the gate; the stop closes it, then reads the senders. Looking first would
    let a sender pass a gate that has already counted it out."""
    body = _body(_read(SERVER / "worker.rs"), "fn enter(&self)")
    assert body.index("self.in_flight.fetch_add(1, Ordering::SeqCst);") < body.index(
        "self.closed.load(Ordering::SeqCst)"
    )
    close = _body(_read(SERVER / "worker.rs"), "fn close(&self, deadline: Instant)")
    assert close.index("self.closed.store(true, Ordering::SeqCst);") < close.index(
        "self.in_flight.load(Ordering::SeqCst)"
    )


def test_the_stop_runs_in_one_order_for_serve_and_the_harness() -> None:
    server = _read(SERVER / "mod.rs")
    body = _body(server, "fn settle(")
    order = [
        "shutdown.request_stop();",
        "std::os::unix::net::UnixStream::connect(socket)",
        "joined(acceptor, deadline)",
        "handle.close_audit(deadline)",
        "handle.finish(deadline)",
        "worker.wait(deadline)",
    ]
    found = [body.index(step) for step in order]
    assert found == sorted(found), order
    # One stop: `serve`'s, the harness's, and the test endpoint's and worker's.
    for start in ("fn run(config: &ServeConfig)", "fn halt(&mut self) -> Stopped"):
        assert "settle(" in _body(server, start), start
    run = _body(server, "fn run(config: &ServeConfig)")
    assert run.index("signals::block()") < run.index("worker::spawn("), (
        "the signals are blocked before the first server thread starts"
    )


def test_the_worker_refuses_authority_work_but_never_a_transport_event() -> None:
    worker = _read(SERVER / "worker.rs")
    run = _body(worker, "fn run(&mut self, queue: &Receiver<Job>) -> Ended")
    cut = "Ok(job) if self.shutdown.stopping() && !matches!(job, Job::Audit(_)) => {"
    assert run.count(cut) == 1
    # The cut-off is checked before any job is begun.
    assert run.index(cut) < run.index("Ok(Job::Connect { subject, reply }) => {")
    assert run.index("Ok(Job::Finish) => return self.finish(queue, &parked),") < run.index(cut)


# --- the surface -------------------------------------------------------------


def test_nix_gains_its_signal_feature_and_nothing_else() -> None:
    manifest = _read(AUTHORITY / "Cargo.toml")
    assert 'nix = { workspace = true, features = ["socket", "signal"] }' in manifest
    lock = _read(REPO_ROOT / "Cargo.lock")
    entry = lock[lock.index('name = "nix"\n') :]
    entry = entry[: entry.index("\n\n")]
    assert '"memoffset",' in entry
    deps = entry[entry.index("dependencies = [") :]
    assert sorted(re.findall(r'"([a-z_-]+)"', deps)) == [
        "bitflags",
        "cfg-if",
        "cfg_aliases",
        "libc",
        "memoffset",
    ]
    probe = _read(REPO_ROOT / "crates" / "dwk-sandbox-probe" / "Cargo.toml")
    assert '"signal"' in probe, "the workspace already links nix's signal code"


# --- CI and the record -------------------------------------------------------


def test_ci_and_make_run_the_m6_3_2_evidence() -> None:
    ci = _read(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    boundary = ci[ci.index("  authority-transport:") : ci.index("  filesystem-canonicalization:")]
    hardening = boundary.index("- run: make approval-hardening-evidence")
    shutdown = boundary.index("- run: make authority-shutdown-evidence")
    assert hardening < shutdown
    makefile = _read(REPO_ROOT / "Makefile")
    for target in ("authority-shutdown-evidence", "authority-shutdown-mutations"):
        assert f"\n{target}: ## M6.3.2" in makefile, target
        assert target in dw.TASKS, target
    assert dw.TASKS["authority-shutdown-mutations"] is dw.task_authority_shutdown_mutations


def test_each_mutants_anchor_is_in_its_file_once() -> None:
    names = [name for name, *_ in dw.SHUTDOWN_MUTATIONS]
    assert [n.split(":")[0] for n in names] == [f"S{n:02d}" for n in range(1, 29)]
    for name, path, anchor, mutant in dw.SHUTDOWN_MUTATIONS:
        text = (REPO_ROOT / path).read_bytes().decode("utf-8")
        assert text.count(anchor) == 1, f"{name}: {text.count(anchor)} matches"
        assert mutant != anchor, name
    for test in dw.SHUTDOWN_RECORD_TESTS:
        name = test.split("::")[1]
        assert f"\ndef {name}(" in _read(Path(__file__)), name


def test_adr_0083_is_accepted_indexed_counted_and_its_digest_recorded() -> None:
    """ADR-0083, accepted 2026-12-02 on the owner's authorization: OD-1 to
    OD-6 as written, each marked; the deadline's limits (§12) kept, and no
    unconditional bound on the process's exit claimed; its amendments of
    ADR-0041 and ADR-0049 in the index; one digest recorded."""
    text = _read(ADR)
    assert text.startswith("# ADR-0083:")
    assert re.search(r"^\*\*Status:\*\* Accepted · \*\*Date:\*\* 2026-12-02 ", text, re.M)
    assert "nothing here is accepted" not in text
    assert "**Would amend" not in text and "**Amends:** [ADR-0041]" in text
    decisions = text[text.index("## Owner decisions") : text.index("## Evidence")]
    items = re.split(r"\n- ", decisions)[1:]
    assert len(items) == 6
    for number, item in enumerate(items, start=1):
        item = " ".join(item.split())
        assert item.startswith(f"**OD-{number}**"), number
        assert "**Accepted 2026-12-02" in item, number
    assert "A stop reached late" in text
    assert "No unconditional bound on the process's exit is claimed." in " ".join(text.split())
    index = _read(REPO_ROOT / "docs" / "adr" / "README.md")
    row = next(line for line in index.splitlines() if "[0083]" in line)
    assert row.startswith("| **[0083]")
    assert "(**Proposed**" not in row and "would amend" not in row
    assert "accepted 2026-12-02" in row and "CI #238" in row
    for amended in ("0041", "0049"):
        amended_row = next(line for line in index.splitlines() if f"[{amended}]" in line)
        assert "by 0083" in amended_row, amended
    manifest = _read(REPO_ROOT / "docs" / "adr" / "accepted.sha256")
    assert (
        len(re.findall(r"^[0-9a-f]{64}  0083-the-authoritys-orderly-stop\.md$", manifest, re.M))
        == 1
    )
    readme = _read(REPO_ROOT / "README.md")
    # M6.6 added ADR-0086 (accepted 2026-12-13).
    assert "87 architecture decision records (0000" + chr(0x2013) + "0086)" in readme


def test_the_m6_3_closeout_names_every_case_and_keeps_the_review_deferred() -> None:
    """The closeout's hosted table is the evidence contract: every case at its
    level and with its stop, none more. Its history stays as it happened:
    the CI #242 follow-up records the closure -- every job passed, the
    independent review deferred by the sole maintainer's decision and not
    performed, the closure qualified, never compliant or complete, M6.4 not
    started -- and keeps its words after later follow-ups. The last
    follow-up is the current state: the closeout commit's own run (CI #243)
    passed, the closure is unchanged, and M6.4 has started with nothing of it
    enabled."""
    closeout = _read(REPO_ROOT / "docs" / "M6_3_FORMAL_CLOSEOUT.md")
    rows = re.findall(
        r"^\| `([a-z0-9-]+)` \| (component|in-process|real-process) \| "
        r"(complete|incomplete|killed|poisoned) \|",
        closeout,
        re.M,
    )
    assert {case: level for case, level, _ in rows} == dw.SHUTDOWN_CASES
    assert {case: stop for case, _, stop in rows} == dw.SHUTDOWN_STOPS
    assert len(rows) == len(dw.SHUTDOWN_CASES) == 36
    for words in (
        "CI #238 MACOS MAKE TEST: NOT RUN",
        "CI #238 AGGREGATE CONCLUSION: FAILURE",
        "CI #241 AGGREGATE CONCLUSION: FAILURE",
        "BACKPRESSURE ORIGINAL ROOT CAUSE: NOT ESTABLISHED",
    ):
        assert words in closeout, words
    closed_at = closeout.index("\n## Follow-up, 2026-12-05: CI #242, and M6.3 closed\n")
    closed = closeout[closed_at : closeout.index("\n## Follow-up, ", closed_at + 1)]
    for words in (
        "BASELINE REVISION: 4a938a8e30ca010a9eb9480c91522234703469e8",
        "CI #242: PASS (33/33)",
        "MACOS MAKE TEST: PASS",
        "ORDERLY SHUTDOWN EVIDENCE: 36/36",
        "PRODUCTION IMPLEMENTATION: UNCHANGED (c04121c's)",
        "ACCEPTED DIGEST MANIFEST: UNCHANGED",
        "BACKPRESSURE ORIGINAL ROOT CAUSE: NOT ESTABLISHED",
        "INDEPENDENT HUMAN REVIEW: DEFERRED BY SOLE-MAINTAINER DECISION; NOT PERFORMED",
        "REVIEW PACKAGE: PRESERVED",
        "GLOBAL REVIEW POLICY: UNCHANGED",
        "GOVERNANCE COMPLIANCE: NOT MET",
        "M6.3 FORMAL CLOSEOUT: CLOSED BY OWNER DECISION; INDEPENDENT REVIEW DEFERRED",
        "FINAL CLOSEOUT COMMIT HOSTED CI: PENDING",
        "M6.4 IMPLEMENTATION STARTED: NO",
        "STANDING GRANTS ENABLED: NO",
        "A2 PRESENCE FACTOR ENABLED: NO",
        "RUNTIME SELF-APPROVAL ENABLED: NO",
        "c04121c85c4e9977a3abeb2a8b41339ef68f8856",
    ):
        assert words in closed, words
    flat = " ".join(closed.split())
    assert "The independent human review has not been performed" in flat
    assert "an exemption for any later change" in flat
    current = closeout[closeout.rindex("\n## Follow-up, ") :]
    assert current.startswith(
        "\n## Follow-up, 2026-12-06: CI #243, the closeout commit's own run\n"
    )
    for words in (
        "52270e57df363abf723de575db6742a23b859473",
        "FINAL CLOSEOUT COMMIT HOSTED CI: PASSED (CI #243, 33 of 33; CodeQL #57, 4 of 4)",
        "M6.3 FORMAL CLOSEOUT: CLOSED BY OWNER DECISION; INDEPENDENT REVIEW DEFERRED",
        "INDEPENDENT HUMAN REVIEW: DEFERRED BY SOLE-MAINTAINER DECISION; NOT PERFORMED",
        "STANDING GRANTS ENABLED: NO",
        "A2 PRESENCE FACTOR ENABLED: NO",
    ):
        assert words in current, words
    for section in (closed, current):
        assert "INDEPENDENT HUMAN REVIEW: PENDING" not in section
    for claim in ("COMPLETE", "PERFORMED", "DONE", "PASS", "RECORDED", "SATISFIED"):
        assert f"INDEPENDENT HUMAN REVIEW: {claim}" not in closeout, claim
    for claim in ("COMPLETE", "CLOSED\n", "CLOSED (", "COMPLIANT"):
        assert f"M6.3 FORMAL CLOSEOUT: {claim}" not in closeout, claim
    assert "GOVERNANCE COMPLIANCE: MET" not in closeout
    assert "GOVERNANCE COMPLIANCE: PASS" not in closeout
    # The rule the decision defers, not removes: CONTRIBUTING.md and
    # SECURITY.md keep it word for word.
    contributing = " ".join(_read(REPO_ROOT / "CONTRIBUTING.md").split())
    assert (
        "1. **A change to `crates/dwkd-authority/`, `crates/dwkd-broker/` or "
        "`crates/dwk-proto/` requires a reviewer other than the author.** No "
        "exceptions for small changes; the dangerous ones are always small."
    ) in contributing
    security = " ".join(_read(REPO_ROOT / "SECURITY.md").split())
    assert (
        "A change to `crates/dwkd-authority/` or `crates/dwkd-broker/` requires a "
        "reviewer other than the author"
    ) in security


def test_the_report_keeps_what_was_not_established() -> None:
    report = _read(REPO_ROOT / "docs" / "M6_3_2_SHUTDOWN_AUDIT_HARDENING.md")
    for words in (
        "BACKPRESSURE ROOT CAUSE: NOT ESTABLISHED",
        "ABRUPT TERMINATION AUDIT DRAIN GUARANTEE: NOT CLAIMED",
        "M6.3.2 HOSTED EVIDENCE: PENDING",
        "READY FOR M6.4: NO",
    ):
        assert words in report, words
