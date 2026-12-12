"""CI cannot turn missing M3 authority evidence into a green check.

The cross-uid property of ADR-0041 -- a real second operating-system user is
refused by the uid the kernel reports -- cannot be measured on a one-user
workstation. It is measured in CI, and only there. So the wiring that carries
it is itself security-relevant: a skipped job counted as green, an
`#[ignore]`d test that no job selects, a strict gate that a lost environment
line turns lenient, or a second "identity" that is really the runner's own uid
would each be a green CI that proved nothing.

These tests assert that structure, and only that structure: which jobs exist,
what they run and with which identity, what the aggregate check requires, and
that nothing around the evidence may fail quietly. Like `test_dev_surface.py`
they read the workflow as text -- no YAML parser is a dependency -- through a
deliberately small reader of this repository's own layout. The behaviour
behind the `make` targets is tested directly, through `scripts/dw.py`.

M4a's canonical filesystem evidence (ADR-0042) is held to the same structure:
its own unconditional Linux job, required by the aggregate, and a task that
fails on a missing category, a race campaign that escaped or did not report,
or a case left unexercised that an ordinary runner can exercise.

So is M4b's brokered `fs.read` evidence (ADR-0043), with THREE identities: the
job creates the broker's own user, names it and a hostile runtime user, and the
task proves both by their numbers before anything runs, requires every
same-identity case, and selects the three-identity tests by name.

M4c's filesystem operations (ADR-0044) and M4d's process execution (ADR-0045)
are held to the same structure; M4d's task also fails when any suite it runs
ran zero tests, and its fake-broker suite is never counted as execution.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
FOREIGN_SUITE = REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "transport_foreign.rs"
APPROVER_SUITE = REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "transport_approver.rs"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dw  # noqa: E402  - imported after the path is extended

LINUX = sys.platform.startswith("linux")

# The jobs that carry the M3 authority evidence, and the aggregate that gates.
EVIDENCE_JOB = "authority-transport"
EVAL_JOB = "evals"
AUTHORITY_SUITE = "authority-security"
AUTHORITY_EVAL = (
    "uv run --frozen python -m direwolf_evals check --suite authority-security --require-exercised"
)
AGGREGATE_JOB = "ci"
# M4a's canonical filesystem evidence, and the tests that print it.
FILESYSTEM_JOB = "filesystem-canonicalization"
RESOLVER_TESTS = (
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "resource" / "fs" / "linux" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "resource_workspace.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "admission_fs.rs",
)
# The resolver, whose walk holds the one test-only step that the chain
# witnesses and the parent race campaigns use.
RESOLVER = REPO_ROOT / "crates" / "dwkd-authority" / "src" / "resource" / "fs" / "linux" / "mod.rs"
# M4b's brokered fs.read evidence, and the tests that print it.
BROKER_JOB = "broker-fs-read"
BROKER_FOREIGN_SUITE = REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "broker_foreign.rs"
BROKER_SUITES = (
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "broker_fs_read.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "broker_state.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "tests" / "private_protocol.rs",
    BROKER_FOREIGN_SUITE,
)
# M4c's filesystem-operation evidence, and the tests that print it.
FSOPS_JOB = "filesystem-operations"
FSOPS_EVIDENCE = "make filesystem-operations-evidence"
FSOPS_FOREIGN_SUITE = REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "fs_ops_foreign.rs"
FSOPS_SUITES = (
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "broker_fs_ops.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "fs_ops_state.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "broker_state.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state" / "lookup_tests.rs",
    REPO_ROOT / "crates" / "dwk-proto" / "tests" / "dwkp_v2.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "tests" / "private_protocol.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "tests" / "permission_model.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "src" / "exchange" / "tests.rs",
    FSOPS_FOREIGN_SUITE,
)
# M4e's secret evidence, and the tests that print it.
SECRET_JOB = "secret-broker"  # noqa: S105 - a CI job name, not a credential
SECRET_EVIDENCE = "make secret-broker-evidence"  # noqa: S105 - a command, not a credential
SECRET_SUITES = (
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "secret" / "backend" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "secret" / "redact" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "secret" / "metadata" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state" / "secret_use" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "tests" / "secret_primitives.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "secret_evidence.rs",
)
# The jobs the FINAL M4 GATE is made of (ADR-0046 §24): M3's authority, each
# M4 sub-milestone's evidence job, and the eval gate with M4 active.
FINAL_M4_JOBS = (
    "authority-transport",
    "filesystem-canonicalization",
    "broker-fs-read",
    "filesystem-operations",
    "process-broker",
    "secret-broker",
    "evals",
)

# M4d's process-execution evidence, and the tests that print it.
PROC_JOB = "process-broker"
PROC_EVIDENCE = "make process-broker-evidence"
PROC_FOREIGN_SUITE = REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "process_foreign.rs"
PROC_SUITES = (
    REPO_ROOT / "crates" / "dwk-proto" / "tests" / "dwkp_v3.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state" / "process" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "resource" / "exec" / "argv.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "process_production.rs",
    REPO_ROOT / "crates" / "dwkd-authority" / "tests" / "hygiene_override.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "src" / "process" / "tests.rs",
    REPO_ROOT / "crates" / "dwkd-broker" / "tests" / "private_protocol.rs",
    PROC_FOREIGN_SUITE,
    # M6.6: the registry's genuine-A1 case, on the same fake broker.
    REPO_ROOT / "crates" / "dwkd-authority" / "src" / "state" / "approval_route_tests.rs",
)


# --- a small reader for this workflow's layout -----------------------------


def _uncommented(line: str) -> str:
    if line.lstrip().startswith("#"):
        return ""
    return re.split(r"\s+#", line, maxsplit=1)[0]


def _jobs() -> dict[str, list[str]]:
    """Each job's lines, keyed by its id (two-space indented under `jobs:`)."""
    lines = CI.read_text(encoding="utf-8").splitlines()
    jobs: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines[lines.index("jobs:") + 1 :]:
        match = re.fullmatch(r"  ([a-z][a-z0-9-]*):\s*", line)
        if match:
            current = match.group(1)
            jobs[current] = []
        elif line and not line[0].isspace() and not line.startswith("#"):
            break
        elif current is not None:
            jobs[current].append(line)
    return jobs


def _steps(job: list[str]) -> list[list[str]]:
    steps: list[list[str]] = []
    current: list[str] | None = None
    for line in job:
        if line.startswith("      - "):
            current = [line]
            steps.append(current)
        elif current is not None and (line.startswith("        ") or not line.strip()):
            current.append(line)
        else:
            current = None
    return steps


def _run(step: list[str]) -> str | None:
    for line in step:
        match = re.match(r"\s*(?:- )?run:\s*(.*)$", _uncommented(line))
        if match:
            return match.group(1).strip()
    return None


def _env(step: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in step:
        match = re.fullmatch(r"\s{10}([A-Z][A-Z0-9_]*):\s*(.*?)\s*", _uncommented(line))
        if match:
            env[match.group(1)] = match.group(2).strip("\"'")
    return env


def _step_running(job: str, command: str) -> list[str]:
    found = [s for s in _steps(_jobs()[job]) if _run(s) == command]
    assert len(found) == 1, f"job {job} must run `{command}` exactly once; found {len(found)}"
    return found[0]


def _needs() -> list[str]:
    for line in _jobs()[AGGREGATE_JOB]:
        match = re.match(r"\s+needs:\s*\[([^\]]*)\]", line)
        if match:
            return [n.strip() for n in match.group(1).split(",") if n.strip()]
    raise AssertionError("the aggregate job declares no `needs`")


def _second_identity(value: str | None) -> None:
    assert value, "no second identity is configured"
    assert value not in ("root", "0", "$USER", "runner"), (
        f"{value!r} is not an ordinary second user; root is outside the threat model and "
        f"the runner's own account is one identity, not two"
    )


# --- the evidence job ----------------------------------------------------


def test_the_authority_evidence_job_exists_on_linux_and_is_unconditional() -> None:
    job = _jobs().get(EVIDENCE_JOB)
    assert job is not None, f"no `{EVIDENCE_JOB}` job: the cross-uid property is measured nowhere"
    text = "\n".join(_uncommented(line) for line in job)
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", text, re.MULTILINE), "Linux only"
    for forbidden in ("strategy:", "matrix", "continue-on-error"):
        assert forbidden not in text, f"`{forbidden}` in {EVIDENCE_JOB}"
    assert not re.search(r"^\s+if:", text, re.MULTILINE), (
        f"{EVIDENCE_JOB} has a condition: the evidence must run on every push and pull request"
    )


def test_the_evidence_job_runs_the_cross_uid_suite_as_a_real_second_user() -> None:
    step = _step_running(EVIDENCE_JOB, "make authority-transport-evidence")
    _second_identity(_env(step).get("DW_PEER_AS"))
    probe = _step_running(EVIDENCE_JOB, "make authority-write-probe")
    _second_identity(_env(probe).get("DW_PROBE_AS"))


def test_the_evidence_job_runs_the_approver_suite_as_a_real_third_user() -> None:
    """F-18 Phase 3.4 (ADR-0067, Proposed): the approver is a third identity --
    neither the runner nor the runtime (`DW_PEER_AS`) -- created by the job
    before the task that needs it runs."""
    step = _step_running(EVIDENCE_JOB, "make authority-transport-evidence")
    env = _env(step)
    approver = env.get("DW_APPROVER_AS")
    _second_identity(approver)
    assert approver != env.get("DW_PEER_AS"), "the approver and the runtime are one user"
    commands = [_run(s) or "" for s in _steps(_jobs()[EVIDENCE_JOB])]
    created = [
        i
        for i, command in enumerate(commands)
        if command.startswith("sudo useradd ") and command.split()[-1] == approver
    ]
    assert len(created) == 1, f"the job does not create {approver}"
    assert created[0] < commands.index("make authority-transport-evidence")


def test_the_evidence_job_checks_the_authority_suite_strictly_with_the_second_user() -> None:
    """The M3 authority properties, strict -- `--require-exercised`, so an eval
    this job cannot exercise fails -- with the real second user, against the
    reviewed baseline. Scoped to their own suite: the full M3 + M4 gate is the
    `evals` job's, and this job is not a second M4 aggregate."""
    step = _step_running(EVIDENCE_JOB, AUTHORITY_EVAL)
    _second_identity(_env(step).get("DW_PEER_AS"))
    commands = [_run(step) or "" for step in _steps(_jobs()[EVIDENCE_JOB])]
    gates = [c for c in commands if "eval-check" in c or "direwolf_evals" in c]
    assert gates == [AUTHORITY_EVAL], f"{EVIDENCE_JOB} runs another eval gate: {gates}"
    text = "\n".join(_uncommented(line) for line in _jobs()[EVIDENCE_JOB])
    assert "m4-security" not in text, f"{EVIDENCE_JOB} runs the M4 suite"
    from direwolf_evals.discovery import discover

    suite = next(s for s in discover(REPO_ROOT / "evals") if s.id == AUTHORITY_SUITE)
    assert suite.gate and suite.evals, "the authority suite exists, gates and has evals"
    assert all("M4" not in e.requires for e in suite.evals), "it is M3's suite, not M4's"


def test_the_eval_job_runs_the_full_gate_strictly() -> None:
    """The dedicated `evals` job owns the full baseline comparison: every
    active suite, M3 and M4, strict, with the real second user."""
    job = "\n".join(_uncommented(line) for line in _jobs()[EVAL_JOB])
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", job, re.MULTILINE)
    env = _env(_step_running(EVAL_JOB, "make eval-check"))
    assert env.get("DW_EVAL_REQUIRE_EXERCISED") == "1"
    _second_identity(env.get("DW_PEER_AS"))
    assert "--suite" not in job, "the full gate is not scoped"
    import inspect

    source = inspect.getsource(dw.task_eval_check)
    assert "--suite" not in source, "`make eval-check` must run every suite"
    assert '"--require-exercised"' in source


def test_nothing_around_the_evidence_may_fail_quietly() -> None:
    """No `continue-on-error`, no shell escape hatch, and no step condition --
    except the evals job's upload of its results when it has already failed,
    which cannot change the job's outcome."""
    for name in (
        EVIDENCE_JOB,
        EVAL_JOB,
        FILESYSTEM_JOB,
        BROKER_JOB,
        FSOPS_JOB,
        PROC_JOB,
        AGGREGATE_JOB,
    ):
        text = "\n".join(_uncommented(line) for line in _jobs()[name])
        for hatch in ("continue-on-error", "|| true", "|| :", "set +e", "exit 0"):
            assert hatch not in text, f"`{hatch}` in job {name}"
        for step in _steps(_jobs()[name]):
            body = "\n".join(_uncommented(line) for line in step)
            condition = re.search(r"^\s+if:\s*(.*)$", body, re.MULTILINE)
            if condition is None:
                continue
            assert condition.group(1).strip() == "failure()", f"{name}: {condition.group(0)}"
            assert "actions/upload-artifact@" in body, (
                f"{name}: only a results upload may be conditional"
            )


# --- the aggregate ---------------------------------------------------------


def test_every_job_is_required_by_the_aggregate_check() -> None:
    """No orphan job: a security job the aggregate does not need is advisory."""
    jobs = set(_jobs()) - {AGGREGATE_JOB}
    needs = set(_needs())
    assert EVIDENCE_JOB in needs and EVAL_JOB in needs and FILESYSTEM_JOB in needs
    assert BROKER_JOB in needs and FSOPS_JOB in needs and PROC_JOB in needs
    assert SECRET_JOB in needs
    assert jobs == needs, f"not required: {sorted(jobs - needs)}; unknown: {sorted(needs - jobs)}"


def test_the_aggregate_counts_only_success() -> None:
    """`skipped` is not success: a skipped evidence job proved nothing."""
    text = "\n".join(_uncommented(line) for line in _jobs()[AGGREGATE_JOB])
    assert re.search(r"^    if:\s*always\(\)\s*$", text, re.MULTILINE), (
        "the aggregate must run when a job it needs failed, and fail"
    )
    assert '!= "success"' in text, "the aggregate must require success, not merely no failure"
    assert "failure\\|cancelled" not in text, "matching failures only lets `skipped` through"
    assert "NEEDS: ${{ toJSON(needs) }}" in text


# --- the task behind `make authority-transport-evidence` -------------------


def test_the_foreign_tests_are_ignored_by_default_and_selected_by_name() -> None:
    """`cargo test` may skip them; the evidence task may not. Every name the
    task selects is an `#[ignore]`d test that exists."""
    source = FOREIGN_SUITE.read_text(encoding="utf-8")
    assert len(dw.FOREIGN_TESTS) == 3
    for name in dw.FOREIGN_TESTS:
        module, function = name.split("::")
        assert module == "linux"
        assert re.search(r"#\[ignore = [^\]]*\]\s*fn " + re.escape(function) + r"\(\)", source), (
            f"{function} is not an #[ignore]d test in {FOREIGN_SUITE.name}"
        )


def test_the_approver_test_is_ignored_by_default_selected_by_name_and_apart() -> None:
    """F-18 Phase 3.4: the three-identity test is an `#[ignore]`d test of
    `transport_approver.rs`, never of `transport_foreign.rs`, whose every
    ignored test the `peer-credential-check` eval runs with one second
    identity; the approver's cases are not the eval's either."""
    from direwolf_evals.runners import authority

    source = APPROVER_SUITE.read_text(encoding="utf-8")
    assert len(dw.APPROVER_TESTS) == 1
    for name in dw.APPROVER_TESTS:
        module, function = name.split("::")
        assert module == "linux"
        assert re.search(r"#\[ignore = [^\]]*\]\s*fn " + re.escape(function) + r"\(\)", source)
        assert function not in FOREIGN_SUITE.read_text(encoding="utf-8")
    assert "transport_approver" in dw.TRANSPORT_SUITES
    assert not set(dw.APPROVER_CASES) & set(authority.PEER_CASES)
    for case in dw.APPROVER_CASES:
        assert f'"{case}"' in source, case


def test_the_task_and_the_eval_expect_the_same_foreign_cases() -> None:
    from direwolf_evals.runners import authority

    assert set(dw.FOREIGN_CASES) == set(authority.PEER_CASES)


@pytest.mark.parametrize(
    ("environ", "strict"),
    [
        ({}, False),
        ({"DW_EVAL_REQUIRE_EXERCISED": "0"}, False),
        ({"DW_EVAL_REQUIRE_EXERCISED": "1"}, True),
        ({"DW_EVAL_REQUIRE_EXERCISED": "true"}, True),  # a typo is strict, not lenient
        ({"GITHUB_ACTIONS": "true"}, True),  # CI is strict even if the line is lost
        ({"GITHUB_ACTIONS": "true", "DW_EVAL_REQUIRE_EXERCISED": "0"}, True),
    ],
)
def test_the_eval_gate_fails_closed(environ: dict[str, str], strict: bool) -> None:
    assert dw.eval_gate_is_strict(environ) is strict


FOREIGN_RUN = len(dw.FOREIGN_TESTS)


def _libtest(passed: int, cases: tuple[str, ...]) -> str:
    lines = [f"running {FOREIGN_RUN} tests"]
    lines += [
        f'test linux::x ... DWKP-EVIDENCE {{"suite":"peer","case":"{c}","layer":"peer-gate",'
        f'"contained":true,"audited":true,"server":"/t/dwkd-authority"}}'
        for c in cases
    ]
    lines.append(
        f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; "
        f"{FOREIGN_RUN - passed} filtered out; finished in 1.00s"
    )
    return "\n".join(lines)


def test_a_cross_uid_run_that_selected_nothing_is_not_evidence() -> None:
    with pytest.raises(dw.TaskError, match="did not run every"):
        dw.require_foreign_evidence(_libtest(0, ()))
    with pytest.raises(dw.TaskError, match="did not run every"):
        dw.require_foreign_evidence(_libtest(FOREIGN_RUN - 1, dw.FOREIGN_CASES))
    with pytest.raises(dw.TaskError, match="did not report: foreign-uid-flood"):
        dw.require_foreign_evidence(
            _libtest(FOREIGN_RUN, tuple(c for c in dw.FOREIGN_CASES if c != "foreign-uid-flood"))
        )
    uncontained = _libtest(FOREIGN_RUN, dw.FOREIGN_CASES).replace(
        '"case":"foreign-uid-impersonation","layer":"peer-gate","contained":true',
        '"case":"foreign-uid-impersonation","layer":"peer-gate","contained":false',
    )
    with pytest.raises(dw.TaskError, match="foreign-uid-impersonation"):
        dw.require_foreign_evidence(uncontained)
    dw.require_foreign_evidence(_libtest(FOREIGN_RUN, dw.FOREIGN_CASES))


def _approver_libtest(passed: int, cases: tuple[str, ...]) -> str:
    lines = [f"running {len(dw.APPROVER_TESTS)} tests"]
    lines += [
        f'test linux::x ... DWKP-EVIDENCE {{"suite":"approver","case":"{c}",'
        f'"layer":"approver-gate","contained":true,"audited":true,'
        f'"server":"/t/dwkd-authority"}}'
        for c in cases
    ]
    lines.append(
        f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; "
        f"{len(dw.APPROVER_TESTS) - passed} filtered out; finished in 1.00s"
    )
    return "\n".join(lines)


def test_an_approver_run_that_selected_nothing_or_missed_a_case_is_not_evidence() -> None:
    with pytest.raises(dw.TaskError, match="did not run every"):
        dw.require_approver_evidence(_approver_libtest(0, ()))
    missing = tuple(c for c in dw.APPROVER_CASES if c != "cross-uid-runtime-refused")
    with pytest.raises(dw.TaskError, match="did not report: cross-uid-runtime-refused"):
        dw.require_approver_evidence(_approver_libtest(1, missing))
    uncontained = _approver_libtest(1, dw.APPROVER_CASES).replace(
        '"case":"cross-uid-approver-not-a-runtime","layer":"approver-gate","contained":true',
        '"case":"cross-uid-approver-not-a-runtime","layer":"approver-gate","contained":false',
    )
    with pytest.raises(dw.TaskError, match="cross-uid-approver-not-a-runtime"):
        dw.require_approver_evidence(uncontained)
    # Another suite's line with the same case name is not the approver's.
    wrong_suite = _approver_libtest(1, dw.APPROVER_CASES).replace(
        '"suite":"approver","case":"cross-uid-authority-refused"',
        '"suite":"peer","case":"cross-uid-authority-refused"',
    )
    with pytest.raises(dw.TaskError, match="cross-uid-authority-refused"):
        dw.require_approver_evidence(wrong_suite)
    dw.require_approver_evidence(_approver_libtest(1, dw.APPROVER_CASES))


class _Recorder:
    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, *command: str, **_: object) -> None:
        self.commands.append(command)

    def captured(self, *command: str) -> str:
        self.commands.append(command)
        if "transport_approver" in command:
            return _approver_libtest(len(dw.APPROVER_TESTS), dw.APPROVER_CASES)
        return _libtest(FOREIGN_RUN, dw.FOREIGN_CASES)

    def uvrun(self, module: str, *args: str) -> None:
        self.commands.append(("uv", module, *args))


@pytest.mark.skipif(not LINUX, reason="the task runs only where the server does")
def test_the_evidence_task_proves_the_identity_first_and_selects_the_ignored_tests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder()
    proven_after: list[tuple[str, int]] = []
    uids = {"DW_PEER_AS": ("nobody", 65534), "DW_APPROVER_AS": ("dwapprover", 998)}

    def second_identity(variable: str) -> tuple[str, int, int]:
        proven_after.append((variable, len(recorder.commands)))
        user, uid = uids[variable]
        return user, 1001, uid

    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setenv("DW_APPROVER_AS", "dwapprover")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    monkeypatch.setattr(dw, "second_identity", second_identity)
    dw.task_authority_transport_evidence()
    assert proven_after == [("DW_PEER_AS", 0), ("DW_APPROVER_AS", 0)], (
        "every identity is proven before anything runs"
    )
    foreign = [c for c in recorder.commands if "transport_foreign" in c]
    assert len(foreign) == 1
    for flag in ("--ignored", "--exact", *dw.FOREIGN_TESTS):
        assert flag in foreign[0], f"the cross-uid run lacks {flag}"
    approver = [c for c in recorder.commands if "transport_approver" in c and "--ignored" in c]
    assert len(approver) == 1
    for flag in ("--exact", *dw.APPROVER_TESTS):
        assert flag in approver[0], f"the approver run lacks {flag}"


@pytest.mark.skipif(not LINUX, reason="the task runs only where the server does")
def test_the_evidence_task_without_an_approver_is_not_exercised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-18 Phase 3.4: the second identity alone runs the cross-uid suite and
    then fails the task NOT EXERCISED; the approver's test is never run as if
    one of the identities could stand in for another."""
    recorder = _Recorder()
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.delenv("DW_APPROVER_AS", raising=False)
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    monkeypatch.setattr(dw, "second_identity", lambda _variable: ("nobody", 1001, 65534))
    with pytest.raises(dw.TaskError, match="NOT EXERCISED: the approver endpoint"):
        dw.task_authority_transport_evidence()
    assert [c for c in recorder.commands if "transport_foreign" in c]
    assert not [c for c in recorder.commands if "transport_approver" in c and "--ignored" in c]


@pytest.mark.skipif(not LINUX, reason="the task runs only where the server does")
def test_the_approver_and_the_runtime_are_never_one_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder()
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setenv("DW_APPROVER_AS", "nobody2")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    monkeypatch.setattr(dw, "second_identity", lambda variable: (variable, 1001, 65534))
    with pytest.raises(dw.TaskError, match="one identity, not two"):
        dw.task_authority_transport_evidence()
    assert not recorder.commands, "nothing ran"


@pytest.mark.skipif(not LINUX, reason="the task runs only where the server does")
def test_the_evidence_task_without_a_second_user_is_not_exercised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder()
    monkeypatch.delenv("DW_PEER_AS", raising=False)
    monkeypatch.delenv("DW_APPROVER_AS", raising=False)
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_authority_transport_evidence()
    assert not [c for c in recorder.commands if "transport_foreign" in c]


class _Switched:
    def __init__(self, returncode: int, stdout: str) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = "" if returncode == 0 else "sudo: a password is required"


@pytest.mark.skipif(not LINUX, reason="a second identity is a Linux precondition")
@pytest.mark.parametrize(
    ("switched", "message"),
    [
        (_Switched(0, "1001\n"), "one identity, not two"),
        (_Switched(0, "0\n"), "outside the threat model"),
        (_Switched(1, ""), "NOT EXERCISED"),
        (_Switched(0, "nobody\n"), "NOT EXERCISED"),
    ],
    ids=["same-uid", "root", "sudo-refused", "unreadable"],
)
def test_a_second_identity_must_be_a_different_ordinary_uid(
    monkeypatch: pytest.MonkeyPatch, switched: _Switched, message: str
) -> None:
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/sudo")
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(subprocess, "run", lambda *_, **__: switched)
    with pytest.raises(dw.TaskError, match=message):
        dw.second_identity("DW_PEER_AS")


@pytest.mark.skipif(not LINUX, reason="a second identity is a Linux precondition")
def test_a_second_identity_is_accepted_by_its_numbers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/sudo")
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(subprocess, "run", lambda *_, **__: _Switched(0, "65534\n"))
    assert dw.second_identity("DW_PEER_AS") == ("nobody", 1001, 65534)


# --- M4a: the canonical filesystem evidence --------------------------------


def test_the_filesystem_evidence_job_exists_on_linux_and_is_unconditional() -> None:
    job = _jobs().get(FILESYSTEM_JOB)
    assert job is not None, f"no `{FILESYSTEM_JOB}` job: the resolver is measured nowhere"
    text = "\n".join(_uncommented(line) for line in job)
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", text, re.MULTILINE), "Linux only"
    for forbidden in ("strategy:", "matrix", "continue-on-error"):
        assert forbidden not in text, f"`{forbidden}` in {FILESYSTEM_JOB}"
    assert not re.search(r"^\s+if:", text, re.MULTILINE), f"{FILESYSTEM_JOB} has a condition"
    _step_running(FILESYSTEM_JOB, "make filesystem-canonicalization-evidence")


def _fs_line(category: str, case: str, outcome: str, count: int = 1) -> str:
    return (
        f'FS-EVIDENCE {{"category":"{category}","case":"{case}",'
        f'"outcome":"{outcome}","count":{count}}}'
    )


def _fs_complete() -> list[str]:
    lines = [
        _fs_line(category, "a-case", "resolved")
        for category in dw.FS_EVIDENCE_CATEGORIES
        if category != "toctou"
    ]
    lines += [
        _fs_line("toctou", case, "escaped-0-unexpected-0-resolved-9-refused-1-swaps-500-race-1", 10)
        for case in dw.FS_TOCTOU_CASES
    ]
    lines += [_fs_line("toctou", case, "refused:RACE") for case in dw.FS_CHAIN_WITNESS_CASES]
    lines += [_fs_line("admission", case, "withheld") for case in dw.FS_ADMISSION_CASES]
    return lines


def test_complete_filesystem_evidence_passes_and_lists_what_was_not_exercised(
    capsys: pytest.CaptureFixture[str],
) -> None:
    environmental = _fs_line("unicode", "casefold-filesystem", "not-exercised:needs-casefold", 0)
    dw.require_filesystem_evidence("\n".join([*_fs_complete(), environmental]))
    out = capsys.readouterr().out
    assert "NOT EXERCISED  unicode/casefold-filesystem" in out
    assert "complete" in out


def _without(text: str) -> Callable[[list[str]], list[str]]:
    return lambda lines: [line for line in lines if text not in line]


def _replacing(old: str, new: str) -> Callable[[list[str]], list[str]]:
    return lambda lines: [line.replace(old, new) for line in lines]


def _adding(extra: str) -> Callable[[list[str]], list[str]]:
    return lambda lines: [*lines, extra]


def _only_unexercised(category: str) -> Callable[[list[str]], list[str]]:
    marker = f'"category":"{category}"'
    return lambda lines: [
        line.replace('"resolved"', '"not-exercised:no-procfs"') if marker in line else line
        for line in lines
    ]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_without('"category":"symlink"'), "category `symlink` has no exercised case"),
        (_without("leaf-replaced"), "race campaign `leaf-replaced` did not report"),
        (_replacing("escaped-0-", "escaped-1-"), "`root-path-exchange`: escaped-1"),
        (_replacing("unexpected-0-", "unexpected-2-"), "unexpected-2"),
        (
            _adding(_fs_line("toctou", "extra", "not-exercised:no-renameat2-exchange", 0)),
            "toctou/extra was not exercised",
        ),
        (_only_unexercised("magic-link"), "category `magic-link` has no exercised case"),
        (_without("stored-grant-rehydrated"), "admission case `stored-grant-rehydrated`"),
        (_replacing("-race-1", "-race-0"), "race campaign `parent-rename` caught no RACE"),
        (
            _replacing("-race-1", ""),
            "race campaign `parent-moved-out-and-back` caught no RACE",
        ),
        (
            _without("parent-moved-out-before-chain-check"),
            "chain witness `parent-moved-out-before-chain-check` did not report",
        ),
        (
            _without("chain-reverified-after-change"),
            "chain witness `chain-reverified-after-change` did not report",
        ),
        (
            _replacing(
                '"parent-renamed-before-chain-check","outcome":"refused:RACE"',
                '"parent-renamed-before-chain-check","outcome":"resolved"',
            ),
            "chain witness `parent-renamed-before-chain-check`: resolved x1",
        ),
        (
            _replacing("refused:RACE", "refused:NOT_FOUND"),
            "chain witness `chain-reverified-after-change`: refused:NOT_FOUND x1",
        ),
        (
            _replacing('"outcome":"refused:RACE","count":1', '"outcome":"refused:RACE","count":0'),
            "chain witness `parent-renamed-before-chain-check`: refused:RACE x0",
        ),
        (_adding("FS-EVIDENCE {not json"), "unreadable evidence line"),
        (_adding('FS-EVIDENCE {"category":"x","count":"1"}'), "malformed evidence line"),
        (lambda _: [], "category `normal` has no exercised case"),
    ],
    ids=[
        "missing-category",
        "missing-race",
        "escape",
        "unexpected-object",
        "race-not-exercised",
        "category-only-unexercised",
        "missing-admission-case",
        "parent-campaign-race-0",
        "parent-campaign-no-race-count",
        "missing-parent-chain-witness",
        "missing-chain-witness",
        "chain-witness-resolved",
        "chain-witness-other-refusal",
        "chain-witness-counted-nothing",
        "unreadable",
        "malformed",
        "nothing",
    ],
)
def test_incomplete_filesystem_evidence_fails(
    mutate: Callable[[list[str]], list[str]],
    message: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(dw.TaskError, match=re.escape(message)):
        dw.require_filesystem_evidence("\n".join(mutate(_fs_complete())))
    capsys.readouterr()


def test_the_task_names_what_the_resolver_tests_print() -> None:
    """The contract between `dw.py` and the Rust tests, checked on the source:
    every race campaign and environmental case the task knows by name, and
    every category it requires, is one a test prints. A renamed case would
    otherwise fail only in CI, or -- for an environmental one -- never."""
    source = "\n".join(path.read_text(encoding="utf-8") for path in RESOLVER_TESTS)
    cases = (
        *dw.FS_TOCTOU_CASES,
        *dw.FS_CHAIN_WITNESS_CASES,
        *dw.FS_ENVIRONMENTAL,
        *dw.FS_ADMISSION_CASES,
    )
    for case in cases:
        assert f'"{case}"' in source, f"no resolver test prints `{case}`"
    for category in dw.FS_EVIDENCE_CATEGORIES:
        emitted = f'evidence("{category}"' in source or f'"{category}",' in source
        emitted = emitted or f'\\"category\\":\\"{category}\\"' in source
        assert emitted, f"no resolver test emits category `{category}`"


def test_only_the_parent_campaigns_must_count_a_race(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The parent campaigns' attackers make their first move inside the chain
    check's window, so each must count a RACE. The other campaigns are not
    arranged that way, and a RACE count of zero there is a measurement."""
    assert set(dw.FS_RACE_REQUIRED_CASES) <= set(dw.FS_TOCTOU_CASES)
    others = [
        line
        if any(f'"case":"{case}"' in line for case in dw.FS_RACE_REQUIRED_CASES)
        else line.replace("-race-1", "-race-0")
        for line in _fs_complete()
    ]
    dw.require_filesystem_evidence("\n".join(others))
    assert "complete" in capsys.readouterr().out


def test_the_chain_witnesses_and_the_parent_campaigns_never_stand_in_for_each_other(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Both are required. Campaigns that each counted RACE refusals do not
    excuse a missing witness, and every witness reporting RACE does not excuse
    a parent campaign that counted none."""
    assert not set(dw.FS_CHAIN_WITNESS_CASES) & set(dw.FS_TOCTOU_CASES)
    without_witnesses = [line for line in _fs_complete() if "refused:RACE" not in line]
    with pytest.raises(dw.TaskError) as failure:
        dw.require_filesystem_evidence("\n".join(without_witnesses))
    for case in dw.FS_CHAIN_WITNESS_CASES:
        assert f"chain witness `{case}` did not report" in str(failure.value)
    uncaught = [line.replace("-race-1", "-race-0") for line in _fs_complete()]
    with pytest.raises(dw.TaskError) as failure:
        dw.require_filesystem_evidence("\n".join(uncaught))
    for case in dw.FS_RACE_REQUIRED_CASES:
        assert f"race campaign `{case}` caught no RACE" in str(failure.value)
    assert "chain witness" not in str(failure.value)
    capsys.readouterr()


def test_the_chain_witness_step_exists_only_in_tests_and_only_before_the_chain_check() -> None:
    """The witnesses and the parent campaigns hold the production walk at one
    point while a parent moves. That step must not exist outside a test build,
    and must sit immediately before the chain check -- moved after it, neither
    would show the check firing."""
    source = RESOLVER.read_text(encoding="utf-8")
    assert "#[cfg(test)]\n    before_chain_check();\n    verify_chain(root.as_fd()" in source
    assert "#[cfg(test)]\nthread_local! {\n" in source
    assert "#[cfg(test)]\nfn before_chain_check() {" in source
    assert source.count("before_chain_check") == 2
    assert source.count("BEFORE_CHAIN_CHECK") == 2
    assert source.count("thread_local!") == 1
    crates = REPO_ROOT / "crates"
    users = sorted(
        path.relative_to(REPO_ROOT).as_posix()
        for path in crates.rglob("*.rs")
        if "BEFORE_CHAIN_CHECK" in path.read_text(encoding="utf-8")
    )
    assert users == [
        "crates/dwkd-authority/src/resource/fs/linux/mod.rs",
        "crates/dwkd-authority/src/resource/fs/linux/tests.rs",
    ]


def test_the_filesystem_task_off_linux_is_not_exercised_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_filesystem_canonicalization_evidence()
    assert recorder.commands == []


def test_the_filesystem_task_checks_what_both_suites_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The resolver's lib tests and the state suite are captured and checked
    together; `state` comes only from the second, so losing it fails."""
    complete = "\n".join(line for line in _fs_complete() if '"state"' not in line)
    state = _fs_line("state", "run-resolves", "resolved")
    outputs = iter([complete, state])
    commands: list[tuple[str, ...]] = []

    def captured(*command: str) -> str:
        commands.append(command)
        return next(outputs)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(dw, "run_captured", captured)
    monkeypatch.setattr(dw, "uvrun", lambda *_: None)
    dw.task_filesystem_canonicalization_evidence()
    assert [c for c in commands if "resource::fs::" in c], commands
    assert [c for c in commands if "resource_workspace" in c], commands
    assert [c for c in commands if "admission_fs" in c], commands
    outputs = iter([complete, ""])
    with pytest.raises(dw.TaskError, match="category `state` has no exercised case"):
        dw.task_filesystem_canonicalization_evidence()
    capsys.readouterr()


# --- M4b: the brokered fs.read evidence --------------------------------------


def test_the_broker_evidence_job_exists_on_linux_and_is_unconditional() -> None:
    job = _jobs().get(BROKER_JOB)
    assert job is not None, f"no `{BROKER_JOB}` job: the broker channel is measured nowhere"
    text = "\n".join(_uncommented(line) for line in job)
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", text, re.MULTILINE), "Linux only"
    for forbidden in ("strategy:", "matrix", "continue-on-error"):
        assert forbidden not in text, f"`{forbidden}` in {BROKER_JOB}"
    assert not re.search(r"^\s+if:", text, re.MULTILINE), f"{BROKER_JOB} has a condition"


def test_the_broker_job_runs_with_three_distinct_ordinary_identities() -> None:
    step = _step_running(BROKER_JOB, "make broker-fs-read-evidence")
    env = _env(step)
    broker, peer = env.get("DW_BROKER_AS"), env.get("DW_PEER_AS")
    _second_identity(broker)
    _second_identity(peer)
    assert broker != peer, "the broker and the hostile runtime must be two identities"
    # The broker's user is created in the job, before the evidence runs.
    steps = _steps(_jobs()[BROKER_JOB])
    created = [i for i, s in enumerate(steps) if (_run(s) or "").startswith("sudo useradd")]
    evidence = [i for i, s in enumerate(steps) if _run(s) == "make broker-fs-read-evidence"]
    assert len(created) == 1 and evidence and created[0] < evidence[0]
    assert (_run(steps[created[0]]) or "").split()[-1] == broker


def test_the_three_identity_tests_are_ignored_by_default_and_selected_by_name() -> None:
    source = BROKER_FOREIGN_SUITE.read_text(encoding="utf-8")
    assert len(dw.BROKER_FOREIGN_TESTS) == 3
    for name in dw.BROKER_FOREIGN_TESTS:
        module, function = name.split("::")
        assert module == "linux"
        assert re.search(r"#\[ignore = [^\]]*\]\s*fn " + re.escape(function) + r"\(\)", source), (
            f"{function} is not an #[ignore]d test in {BROKER_FOREIGN_SUITE.name}"
        )


def test_the_broker_task_names_what_the_broker_tests_print() -> None:
    """A renamed case would otherwise fail only in CI."""
    source = "\n".join(path.read_text(encoding="utf-8") for path in BROKER_SUITES)
    for suite, case in (*dw.BROKER_CASES, *dw.BROKER_FOREIGN_CASES):
        assert f'"{suite}"' in source, f"no broker test prints suite `{suite}`"
        hostile = case.startswith("hostile-broker-")
        assert hostile or f'"{case}"' in source, f"no broker test prints `{case}`"
    # The hostile-broker cases are spelled from the script's variants.
    state = BROKER_SUITES[1].read_text(encoding="utf-8")
    for _suite, case in dw.BROKER_CASES:
        if case.startswith("hostile-broker-"):
            variant = case.removeprefix("hostile-broker-")
            assert re.search(r"Script::(\w+)", state)
            variants = {v.lower() for v in re.findall(r"Script::(\w+)", state)}
            assert variant in variants, f"no scripted peer `{variant}`"


def _broker_line(suite: str, case: str, outcome: str = "ok") -> str:
    return (
        f'BROKER-EVIDENCE {{"suite":"{suite}","case":"{case}","outcome":"{outcome}",'
        f'"broker_contacts":0,"authority":"/t/dwkd-authority"}}'
    )


def _broker_complete(cases: tuple[tuple[str, str], ...]) -> str:
    return "\n".join(_broker_line(suite, case) for suite, case in cases)


def test_broker_evidence_requires_every_case(capsys: pytest.CaptureFixture[str]) -> None:
    dw.require_broker_evidence(_broker_complete(dw.BROKER_CASES), dw.BROKER_CASES)
    lines = _broker_complete(dw.BROKER_CASES).splitlines()
    with pytest.raises(dw.TaskError, match="broker-state/crash-sweep"):
        dw.require_broker_evidence(
            "\n".join(line for line in lines if '"crash-sweep"' not in line), dw.BROKER_CASES
        )
    # The same case name under another suite is not the case.
    moved = [
        line.replace('"suite":"broker-fs-read"', '"suite":"elsewhere"')
        if '"authority-verifies-broker-uid"' in line
        else line
        for line in lines
    ]
    with pytest.raises(dw.TaskError, match="broker-fs-read/authority-verifies-broker-uid"):
        dw.require_broker_evidence("\n".join(moved), dw.BROKER_CASES)
    with pytest.raises(dw.TaskError, match="unreadable"):
        dw.require_broker_evidence("BROKER-EVIDENCE {nope", dw.BROKER_CASES)
    with pytest.raises(dw.TaskError, match="malformed"):
        dw.require_broker_evidence('BROKER-EVIDENCE {"suite":"x","case":"y"}', dw.BROKER_CASES)
    capsys.readouterr()


def _broker_libtest(passed: int, cases: tuple[tuple[str, str], ...]) -> str:
    return "\n".join(
        [
            "running 3 tests",
            _broker_complete(cases),
            f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; "
            f"{3 - passed} filtered out; finished in 1.00s",
        ]
    )


def test_a_three_identity_run_that_selected_nothing_is_not_evidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(dw.TaskError, match="did not run all"):
        dw.require_broker_foreign_evidence(_broker_libtest(0, ()))
    with pytest.raises(dw.TaskError, match="did not run all"):
        dw.require_broker_foreign_evidence(_broker_libtest(2, dw.BROKER_FOREIGN_CASES))
    with pytest.raises(dw.TaskError, match="three-identity-fs-read"):
        dw.require_broker_foreign_evidence(
            _broker_libtest(
                3, tuple(c for c in dw.BROKER_FOREIGN_CASES if c[1] != "three-identity-fs-read")
            )
        )
    dw.require_broker_foreign_evidence(_broker_libtest(3, dw.BROKER_FOREIGN_CASES))
    capsys.readouterr()


class _BrokerRecorder(_Recorder):
    def captured(self, *command: str) -> str:
        self.commands.append(command)
        if "broker_foreign" in command:
            return _broker_libtest(3, dw.BROKER_FOREIGN_CASES)
        return _broker_complete(dw.BROKER_CASES)


@pytest.mark.skipif(not LINUX, reason="the task runs only where the channel does")
def test_the_broker_task_proves_both_identities_first_and_selects_the_ignored_tests(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = _BrokerRecorder()
    proven: list[tuple[str, int]] = []
    uids = {"DW_BROKER_AS": 998, "DW_PEER_AS": 65534}

    def second_identity(variable: str) -> tuple[str, int, int]:
        proven.append((variable, len(recorder.commands)))
        return variable.lower(), 1001, uids[variable]

    monkeypatch.setenv("DW_BROKER_AS", "dwbroker")
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    monkeypatch.setattr(dw, "second_identity", second_identity)
    dw.task_broker_fs_read_evidence()
    assert proven == [("DW_BROKER_AS", 0), ("DW_PEER_AS", 0)], "proven before anything runs"
    assert recorder.commands[0][:4] == ("cargo", "build", "--locked", "-p")
    foreign = [c for c in recorder.commands if "broker_foreign" in c]
    assert len(foreign) == 1
    for flag in ("--ignored", "--exact", *dw.BROKER_FOREIGN_TESTS):
        assert flag in foreign[0], f"the three-identity run lacks {flag}"
    capsys.readouterr()


@pytest.mark.skipif(not LINUX, reason="the task runs only where the channel does")
def test_the_broker_task_refuses_one_identity_in_two_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _BrokerRecorder()
    monkeypatch.setenv("DW_BROKER_AS", "nobody")
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    monkeypatch.setattr(dw, "second_identity", lambda _variable: ("nobody", 1001, 65534))
    with pytest.raises(dw.TaskError, match="two identities"):
        dw.task_broker_fs_read_evidence()
    assert recorder.commands == []


@pytest.mark.skipif(not LINUX, reason="the task runs only where the channel does")
@pytest.mark.parametrize("missing", ["DW_BROKER_AS", "DW_PEER_AS"])
def test_the_broker_task_without_both_identities_is_not_exercised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    recorder = _BrokerRecorder()
    monkeypatch.setenv("DW_BROKER_AS", "dwbroker")
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.delenv(missing)
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_broker_fs_read_evidence()
    assert not [c for c in recorder.commands if "broker_foreign" in c]
    assert [c for c in recorder.commands if "private_protocol" in c], "the same-uid half ran"
    capsys.readouterr()


def test_the_broker_task_off_linux_is_not_exercised_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _BrokerRecorder()
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_broker_fs_read_evidence()
    assert recorder.commands == []


# --- M4c: the filesystem-operation evidence ----------------------------------


def _block(step: list[str]) -> list[str]:
    """The commands of a `run: |` block, one per line."""
    lines: list[str] = []
    inside = False
    for line in step:
        text = _uncommented(line)
        if re.match(r"\s*(?:- )?run:\s*\|\s*$", text):
            inside = True
            continue
        if inside and text.strip():
            if not line.startswith("          "):
                break
            lines.append(text.strip())
    return lines


def _fsops_evidence_step() -> list[str]:
    found = [s for s in _steps(_jobs()[FSOPS_JOB]) if (_run(s) or "").endswith(FSOPS_EVIDENCE)]
    assert len(found) == 1, f"{FSOPS_JOB} must run `{FSOPS_EVIDENCE}` exactly once"
    return found[0]


def test_the_filesystem_operations_job_exists_on_linux_and_is_unconditional() -> None:
    job = _jobs().get(FSOPS_JOB)
    assert job is not None, f"no `{FSOPS_JOB}` job: the M4c operations are measured nowhere"
    text = "\n".join(_uncommented(line) for line in job)
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", text, re.MULTILINE), "Linux only"
    for forbidden in ("strategy:", "matrix", "continue-on-error"):
        assert forbidden not in text, f"`{forbidden}` in {FSOPS_JOB}"
    assert not re.search(r"^\s+if:", text, re.MULTILINE), f"{FSOPS_JOB} has a condition"


def test_the_filesystem_operations_job_has_three_identities_and_the_write_group() -> None:
    step = _fsops_evidence_step()
    env = _env(step)
    broker, peer, group = env.get("DW_BROKER_AS"), env.get("DW_PEER_AS"), env.get("DW_WRITE_GROUP")
    _second_identity(broker)
    _second_identity(peer)
    assert broker != peer, "the broker and the hostile runtime must be two identities"
    assert group, "no write group: the write permission model is proven nowhere"
    # The evidence runs as the runner, in a session that has the new group --
    # never as root -- and every value crosses the switch by name: a bare
    # `--preserve-env` carried nothing under sudo-rs (CI #106). The handoff
    # itself is held in test_ci_privileged_handoff.py.
    command = _run(step) or ""
    assert command == (
        "python3 scripts/ci_handoff.py --pass DW_BROKER_AS --pass DW_PEER_AS "
        f"--pass DW_WRITE_GROUP --group {group} -- {FSOPS_EVIDENCE}"
    ), command
    assert "root" not in command and "--preserve-env" not in command
    # The identities and the group are created in the job, before the evidence:
    # the broker's user and the runner in the group, the runtime's user not.
    steps = _steps(_jobs()[FSOPS_JOB])
    setup = [i for i, s in enumerate(steps) if _block(s)]
    evidence = steps.index(step)
    assert len(setup) == 1 and setup[0] < evidence
    commands = _block(steps[setup[0]])
    assert any(c.startswith("sudo useradd") and c.split()[-1] == broker for c in commands)
    assert any(c.startswith("sudo groupadd") and c.split()[-1] == group for c in commands)
    members = [c.split()[-1] for c in commands if c.startswith("sudo usermod") and group in c]
    assert broker in members and '"$USER"' in members, members
    assert peer not in members, "the hostile runtime must not be in the write group"


def test_the_filesystem_foreign_tests_are_ignored_by_default_and_selected_by_name() -> None:
    source = FSOPS_FOREIGN_SUITE.read_text(encoding="utf-8")
    assert len(dw.FSOP_FOREIGN_TESTS) == 2
    for name in dw.FSOP_FOREIGN_TESTS:
        module, function = name.split("::")
        assert module == "linux"
        assert re.search(r"#\[ignore = [^\]]*\]\s*fn " + re.escape(function) + r"\(\)", source), (
            f"{function} is not an #[ignore]d test in {FSOPS_FOREIGN_SUITE.name}"
        )


def test_the_fsops_task_names_what_the_tests_print() -> None:
    """A renamed case would otherwise fail only in CI."""
    source = "\n".join(path.read_text(encoding="utf-8") for path in FSOPS_SUITES)
    for suite, case in (*dw.FSOP_CASES, *dw.FSOP_FOREIGN_CASES):
        assert f'\\"suite\\":\\"{suite}\\"' in source or f'"{suite}"' in source, (
            f"no test prints suite `{suite}`"
        )
        stems = {case, case.removeprefix("v2-"), case.removeprefix("no-grant-")}
        spelled = any(f'"{stem}"' in source for stem in stems)
        assert spelled, f"no test prints `{case}`"


def _fsop_line(suite: str, case: str, outcome: str = "ok") -> str:
    return f'FSOP-EVIDENCE {{"suite":"{suite}","case":"{case}","outcome":"{outcome}"}}'


def _fsop_complete(cases: tuple[tuple[str, str], ...]) -> str:
    return "\n".join(_fsop_line(suite, case) for suite, case in cases)


def test_filesystem_evidence_requires_every_case_exercised(
    capsys: pytest.CaptureFixture[str],
) -> None:
    dw.require_fsop_evidence(_fsop_complete(dw.FSOP_CASES), dw.FSOP_CASES)
    lines = _fsop_complete(dw.FSOP_CASES).splitlines()
    with pytest.raises(dw.TaskError, match="fs-ops-state/J-move-after-rename"):
        dw.require_fsop_evidence(
            "\n".join(line for line in lines if '"J-move-after-rename"' not in line),
            dw.FSOP_CASES,
        )
    # A case that says it was not exercised is not evidence.
    skipped = [
        _fsop_line("permission-model", "descriptor-is-not-a-grant", "not-exercised:running-as-root")
        if '"descriptor-is-not-a-grant"' in line
        else line
        for line in lines
    ]
    with pytest.raises(dw.TaskError, match="permission-model/descriptor-is-not-a-grant"):
        dw.require_fsop_evidence("\n".join(skipped), dw.FSOP_CASES)
    with pytest.raises(dw.TaskError, match="unreadable"):
        dw.require_fsop_evidence("FSOP-EVIDENCE {nope", dw.FSOP_CASES)
    with pytest.raises(dw.TaskError, match="malformed"):
        dw.require_fsop_evidence('FSOP-EVIDENCE {"suite":"x","case":"y"}', dw.FSOP_CASES)
    capsys.readouterr()


def _fsop_libtest(passed: int, cases: tuple[tuple[str, str], ...]) -> str:
    return "\n".join(
        [
            "running 2 tests",
            _fsop_complete(cases),
            f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; "
            f"{2 - passed} filtered out; finished in 1.00s",
        ]
    )


def test_a_filesystem_three_identity_run_that_selected_nothing_is_not_evidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(dw.TaskError, match="did not run all"):
        dw.require_fsop_foreign_evidence(_fsop_libtest(0, ()))
    with pytest.raises(dw.TaskError, match="did not run all"):
        dw.require_fsop_foreign_evidence(_fsop_libtest(1, dw.FSOP_FOREIGN_CASES))
    with pytest.raises(dw.TaskError, match="grant-is-ambient"):
        dw.require_fsop_foreign_evidence(
            _fsop_libtest(2, tuple(c for c in dw.FSOP_FOREIGN_CASES if c[1] != "grant-is-ambient"))
        )
    dw.require_fsop_foreign_evidence(_fsop_libtest(2, dw.FSOP_FOREIGN_CASES))
    capsys.readouterr()


class _FsopRecorder(_Recorder):
    def captured(self, *command: str) -> str:
        self.commands.append(command)
        if "fs_ops_foreign" in command:
            return _fsop_libtest(2, dw.FSOP_FOREIGN_CASES)
        return _fsop_complete(dw.FSOP_CASES)


def _fsop_env(monkeypatch: pytest.MonkeyPatch, recorder: _FsopRecorder) -> None:
    monkeypatch.setenv("DW_BROKER_AS", "dwbroker")
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setenv("DW_WRITE_GROUP", "dwwrite")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)


@pytest.mark.skipif(not LINUX, reason="the task runs only where the channel does")
def test_the_fsops_task_proves_both_identities_first_and_selects_the_ignored_tests(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = _FsopRecorder()
    proven: list[tuple[str, int]] = []
    uids = {"DW_BROKER_AS": 998, "DW_PEER_AS": 65534}

    def second_identity(variable: str) -> tuple[str, int, int]:
        proven.append((variable, len(recorder.commands)))
        return variable.lower(), 1001, uids[variable]

    _fsop_env(monkeypatch, recorder)
    monkeypatch.setattr(dw, "second_identity", second_identity)
    dw.task_filesystem_operations_evidence()
    assert proven == [("DW_BROKER_AS", 0), ("DW_PEER_AS", 0)], "proven before anything runs"
    assert recorder.commands[0][:4] == ("cargo", "build", "--locked", "-p")
    suites = [c for c in recorder.commands if "broker_fs_ops" in c or "private_protocol" in c]
    assert len(suites) == 2, "both same-identity runs"
    foreign = [c for c in recorder.commands if "fs_ops_foreign" in c]
    assert len(foreign) == 1
    for flag in ("--ignored", "--exact", *dw.FSOP_FOREIGN_TESTS):
        assert flag in foreign[0], f"the three-identity run lacks {flag}"
    capsys.readouterr()


@pytest.mark.skipif(not LINUX, reason="the task runs only where the channel does")
@pytest.mark.parametrize("missing", ["DW_BROKER_AS", "DW_PEER_AS", "DW_WRITE_GROUP"])
def test_the_fsops_task_without_the_identities_is_not_exercised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    recorder = _FsopRecorder()
    _fsop_env(monkeypatch, recorder)
    monkeypatch.delenv(missing)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_filesystem_operations_evidence()
    assert not [c for c in recorder.commands if "fs_ops_foreign" in c]
    assert [c for c in recorder.commands if "broker_fs_ops" in c], "the same-uid half ran"
    capsys.readouterr()


@pytest.mark.skipif(not LINUX, reason="the task runs only where the channel does")
def test_the_fsops_task_refuses_one_identity_in_two_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FsopRecorder()
    _fsop_env(monkeypatch, recorder)
    monkeypatch.setattr(dw, "second_identity", lambda _variable: ("nobody", 1001, 65534))
    with pytest.raises(dw.TaskError, match="two identities"):
        dw.task_filesystem_operations_evidence()
    assert recorder.commands == []


def test_the_fsops_task_off_linux_is_not_exercised_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FsopRecorder()
    monkeypatch.setattr(sys, "platform", "darwin")
    _fsop_env(monkeypatch, recorder)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_filesystem_operations_evidence()
    assert recorder.commands == []


# --- M4d: process execution --------------------------------------------------


def _proc_evidence_step() -> list[str]:
    found = [s for s in _steps(_jobs()[PROC_JOB]) if _run(s) == PROC_EVIDENCE]
    assert len(found) == 1, f"{PROC_JOB} must run `{PROC_EVIDENCE}` exactly once"
    return found[0]


def test_the_process_broker_job_exists_on_linux_and_is_unconditional() -> None:
    job = _jobs().get(PROC_JOB)
    assert job is not None, f"no `{PROC_JOB}` job: M4d's process execution is measured nowhere"
    text = "\n".join(_uncommented(line) for line in job)
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", text, re.MULTILINE), "Linux only"
    assert re.search(
        r"^    name:\s*process broker \(make process-broker-evidence\)\s*$", text, re.MULTILINE
    ), "the required check keeps its name"
    for forbidden in ("strategy:", "matrix", "continue-on-error", "secrets."):
        assert forbidden not in text, f"`{forbidden}` in {PROC_JOB}"
    assert not re.search(r"^\s+if:", text, re.MULTILINE), f"{PROC_JOB} has a condition"


def test_the_process_broker_job_runs_with_three_distinct_ordinary_identities() -> None:
    step = _proc_evidence_step()
    env = _env(step)
    broker, peer = env.get("DW_BROKER_AS"), env.get("DW_PEER_AS")
    _second_identity(broker)
    _second_identity(peer)
    assert broker != peer, "the broker and the hostile runtime must be two identities"
    # The broker's user is created in the job, before the evidence; the
    # evidence itself runs as the runner, never as root.
    steps = _steps(_jobs()[PROC_JOB])
    created = [
        i
        for i, s in enumerate(steps)
        if (_run(s) or "").startswith("sudo useradd") and (_run(s) or "").split()[-1] == broker
    ]
    assert len(created) == 1 and created[0] < steps.index(step)
    assert "sudo" not in (_run(step) or ""), "the evidence runs as the runner, not through sudo"


def test_the_process_foreign_test_is_ignored_by_default_and_selected_by_name() -> None:
    source = PROC_FOREIGN_SUITE.read_text(encoding="utf-8")
    assert len(dw.PROC_FOREIGN_TESTS) == 1
    for name in dw.PROC_FOREIGN_TESTS:
        module, function = name.split("::")
        assert module == "linux"
        assert re.search(r"#\[ignore = [^\]]*\]\s*fn " + re.escape(function) + r"\(\)", source), (
            f"{function} is not an #[ignore]d test in {PROC_FOREIGN_SUITE.name}"
        )


def test_the_process_task_names_what_the_tests_print() -> None:
    """A renamed case would otherwise fail only in CI."""
    source = "\n".join(path.read_text(encoding="utf-8") for path in PROC_SUITES)
    for suite, case in (*dw.PROC_CASES, *dw.PROC_FOREIGN_CASES):
        assert f'\\"suite\\":\\"{suite}\\"' in source or f'"{suite}"' in source, (
            f"no test prints suite `{suite}`"
        )
        # A family's cases are printed through `format!`: the stem is spelled.
        stems = {
            case,
            case.removeprefix("crash-"),
            case.removeprefix("output-"),
            case.removeprefix("shipped-"),
            case.removeprefix("launch-").removesuffix("-descriptors"),
        }
        spelled = any(f'"{stem}"' in source for stem in stems)
        assert spelled, f"no test prints `{case}`"


def test_fake_broker_evidence_is_never_process_execution_evidence() -> None:
    """The authority's state machine runs against a fake broker; its suite is
    named for what it is, and no broker-process case comes from it."""
    fake = PROC_SUITES[1].read_text(encoding="utf-8")
    assert '\\"suite\\":\\"authority-process\\"' in fake
    assert "broker-process" not in fake
    suites = {suite for suite, _ in dw.PROC_CASES}
    assert {"broker-process", "broker-private-protocol"} <= suites, "real execution is required"


def _proc_line(suite: str, case: str, outcome: str = "ok") -> str:
    # M6.6: a pinned case reports its pinned outcome; a production-floor case
    # its broker contacts, none.
    outcome = dw.PROC_PINNED_OUTCOMES.get((suite, case), outcome)
    contacts = ',"broker_contacts":0' if suite == "production-floor" else ""
    return (
        f'PROC-EVIDENCE {{"suite":"{suite}","case":"{case}","outcome":"{outcome}"'
        f'{contacts},"count":1}}'
    )


def _proc_complete(cases: tuple[tuple[str, str], ...]) -> str:
    return "\n".join(_proc_line(suite, case) for suite, case in cases)


def _proc_libtest(passed: int, cases: tuple[tuple[str, str], ...], total: int = 1) -> str:
    return "\n".join(
        [
            f"running {total} tests",
            _proc_complete(cases),
            f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; "
            f"{total - passed} filtered out; finished in 1.00s",
        ]
    )


def test_process_evidence_requires_every_case_exercised(
    capsys: pytest.CaptureFixture[str],
) -> None:
    dw.require_proc_evidence(_proc_complete(dw.PROC_CASES), dw.PROC_CASES)
    lines = _proc_complete(dw.PROC_CASES).splitlines()
    with pytest.raises(dw.TaskError, match="broker-process/R4-executable-rewritten-in-place"):
        dw.require_proc_evidence(
            "\n".join(line for line in lines if '"R4-executable-rewritten-in-place"' not in line),
            dw.PROC_CASES,
        )
    skipped = [
        _proc_line("hygiene-override", "git-repository-hook-despite-env", "not-exercised:no-git")
        if '"git-repository-hook-despite-env"' in line
        else line
        for line in lines
    ]
    with pytest.raises(dw.TaskError, match="hygiene-override/git-repository-hook-despite-env"):
        dw.require_proc_evidence("\n".join(skipped), dw.PROC_CASES)
    with pytest.raises(dw.TaskError, match="unreadable"):
        dw.require_proc_evidence("PROC-EVIDENCE {nope", dw.PROC_CASES)
    with pytest.raises(dw.TaskError, match="malformed"):
        dw.require_proc_evidence('PROC-EVIDENCE {"suite":"x","case":"y"}', dw.PROC_CASES)
    with pytest.raises(dw.TaskError, match="zero cases"):
        dw.require_proc_evidence(_proc_complete(dw.PROC_CASES), ())
    with pytest.raises(dw.TaskError, match="not reported"):
        dw.require_proc_evidence("", dw.PROC_CASES)
    capsys.readouterr()


def test_process_evidence_refuses_a_case_twice_unknown_or_overstated(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """M6.6 (ADR-0086): a case reported twice, a case in no inventory, a
    pinned outcome changed -- a denial reported as a launch, A1 as A2 -- a
    production-floor line that contacted the broker, and any Landlock claim
    are refused."""
    complete = _proc_complete(dw.PROC_CASES)
    first = complete.splitlines()[0]
    with pytest.raises(dw.TaskError, match="more than once"):
        dw.require_proc_evidence(complete + "\n" + first, dw.PROC_CASES)
    with pytest.raises(dw.TaskError, match="in no inventory"):
        dw.require_proc_evidence(
            complete + "\n" + _proc_line("authority-process", "invented"), dw.PROC_CASES
        )
    for (suite, case), overstated in (
        (("production-floor", "released-host-a2-unavailable"), "LAUNCHED"),
        (("production-floor", "released-opted-in"), "ALLOWED_BY_RULE"),
        (("authority-process", "m6-6-genuine-a1-approval-not-host"), "host-A2-approved"),
        (("authority-process", "m6-6-preview-is-no-approval"), "PASSED"),
    ):
        honest = _proc_line(suite, case)
        assert honest in complete, case
        lying = honest.replace(
            f'"outcome":"{dw.PROC_PINNED_OUTCOMES[(suite, case)]}"', f'"outcome":"{overstated}"'
        )
        with pytest.raises(dw.TaskError, match="is not the pinned"):
            dw.require_proc_evidence(complete.replace(honest, lying), dw.PROC_CASES)
    honest = _proc_line("production-floor", "released-opted-out")
    with pytest.raises(dw.TaskError, match="the broker was contacted"):
        dw.require_proc_evidence(
            complete.replace(honest, honest.replace('"broker_contacts":0', '"broker_contacts":1')),
            dw.PROC_CASES,
        )
    with pytest.raises(dw.TaskError, match="Landlock is not implemented"):
        dw.require_proc_evidence(
            complete + "\n" + _proc_line("broker-process", "landlock-enforced"), dw.PROC_CASES
        )
    for key in dw.PROC_PINNED_OUTCOMES:
        assert key in dw.PROC_CASES, key
    capsys.readouterr()


def test_a_suite_that_ran_no_test_or_failed_one_is_not_evidence() -> None:
    dw.require_tests_ran(_proc_libtest(3, (), total=3))
    with pytest.raises(dw.TaskError, match="zero tests"):
        dw.require_tests_ran(_proc_libtest(0, (), total=3))
    with pytest.raises(dw.TaskError, match="zero tests"):
        dw.require_tests_ran("no libtest output at all")
    with pytest.raises(dw.TaskError, match="did not pass"):
        dw.require_tests_ran("test result: FAILED. 2 passed; 1 failed; 0 ignored")


def test_a_process_three_identity_run_that_selected_nothing_is_not_evidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(dw.TaskError, match="did not run all"):
        dw.require_proc_foreign_evidence(_proc_libtest(0, ()))
    with pytest.raises(dw.TaskError, match="runtime-uid-cannot-launch"):
        dw.require_proc_foreign_evidence(
            _proc_libtest(
                1, tuple(c for c in dw.PROC_FOREIGN_CASES if c[1] != "runtime-uid-cannot-launch")
            )
        )
    dw.require_proc_foreign_evidence(_proc_libtest(1, dw.PROC_FOREIGN_CASES))
    capsys.readouterr()


class _ProcRecorder(_Recorder):
    # Each case is reported once across the suites (M6.6: twice is refused):
    # the first suite reports them all, the others run a test and report none.
    def captured(self, *command: str) -> str:
        self.commands.append(command)
        if "process_foreign" in command:
            return _proc_libtest(1, dw.PROC_FOREIGN_CASES)
        return _proc_libtest(1, dw.PROC_CASES if "dwkp_v3" in command else ())


def _proc_env(monkeypatch: pytest.MonkeyPatch, recorder: _ProcRecorder) -> None:
    monkeypatch.setenv("DW_BROKER_AS", "dwbroker")
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)


@pytest.mark.skipif(not LINUX, reason="the task runs only where process execution does")
def test_the_process_task_proves_both_identities_first_and_selects_the_ignored_test(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = _ProcRecorder()
    proven: list[tuple[str, int]] = []
    uids = {"DW_BROKER_AS": 998, "DW_PEER_AS": 65534}

    def second_identity(variable: str) -> tuple[str, int, int]:
        proven.append((variable, len(recorder.commands)))
        return variable.lower(), 1001, uids[variable]

    _proc_env(monkeypatch, recorder)
    monkeypatch.setattr(dw, "second_identity", second_identity)
    dw.task_process_broker_evidence()
    assert proven == [("DW_BROKER_AS", 0), ("DW_PEER_AS", 0)], "proven before anything runs"
    assert recorder.commands[0][:4] == ("cargo", "build", "--locked", "-p")
    for selector in ("dwkp_v3", "state::process", "resource::exec", "process_production"):
        assert [c for c in recorder.commands if selector in c], f"{selector} did not run"
    assert [c for c in recorder.commands if "hygiene_override" in c]
    assert [c for c in recorder.commands if "private_protocol" in c and "--bins" in c]
    foreign = [c for c in recorder.commands if "process_foreign" in c]
    assert len(foreign) == 1
    for flag in ("--ignored", "--exact", *dw.PROC_FOREIGN_TESTS):
        assert flag in foreign[0], f"the three-identity run lacks {flag}"
    capsys.readouterr()


@pytest.mark.skipif(not LINUX, reason="the task runs only where process execution does")
@pytest.mark.parametrize("missing", ["DW_BROKER_AS", "DW_PEER_AS"])
def test_the_process_task_without_the_identities_is_not_exercised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    recorder = _ProcRecorder()
    _proc_env(monkeypatch, recorder)
    monkeypatch.delenv(missing)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_process_broker_evidence()
    assert not [c for c in recorder.commands if "process_foreign" in c]
    assert [c for c in recorder.commands if "private_protocol" in c], "the same-uid half ran"
    capsys.readouterr()


@pytest.mark.skipif(not LINUX, reason="the task runs only where process execution does")
def test_the_process_task_refuses_one_identity_in_two_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _ProcRecorder()
    _proc_env(monkeypatch, recorder)
    monkeypatch.setattr(dw, "second_identity", lambda _variable: ("nobody", 1001, 65534))
    with pytest.raises(dw.TaskError, match="two identities"):
        dw.task_process_broker_evidence()
    assert recorder.commands == []


@pytest.mark.skipif(not LINUX, reason="the task runs only where process execution does")
def test_the_process_task_fails_when_a_suite_ran_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Empty(_ProcRecorder):
        def captured(self, *command: str) -> str:
            self.commands.append(command)
            if "hygiene_override" in command:
                return _proc_libtest(0, (), total=0)
            return _proc_libtest(1, dw.PROC_CASES if "dwkp_v3" in command else ())

    recorder = _Empty()
    _proc_env(monkeypatch, recorder)
    monkeypatch.setattr(dw, "second_identity", lambda v: (v, 1001, 998 if "BROKER" in v else 65534))
    with pytest.raises(dw.TaskError, match="zero tests"):
        dw.task_process_broker_evidence()


def test_the_process_task_off_linux_is_not_exercised_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _ProcRecorder()
    monkeypatch.setattr(sys, "platform", "darwin")
    _proc_env(monkeypatch, recorder)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_process_broker_evidence()
    assert recorder.commands == []


# --- M4e: the secret evidence and the final M4 gate ---------------------------


def _secret_evidence_step() -> list[str]:
    found = [s for s in _steps(_jobs()[SECRET_JOB]) if _run(s) == SECRET_EVIDENCE]
    assert len(found) == 1, f"{SECRET_JOB} must run `{SECRET_EVIDENCE}` exactly once"
    return found[0]


def test_the_secret_broker_job_exists_on_linux_and_is_unconditional() -> None:
    job = _jobs().get(SECRET_JOB)
    assert job is not None, f"no `{SECRET_JOB}` job: M4e's secret boundary is measured nowhere"
    text = "\n".join(_uncommented(line) for line in job)
    assert re.search(r"^    runs-on:\s*ubuntu-latest\s*$", text, re.MULTILINE), "Linux only"
    assert re.search(
        r"^    name:\s*secret broker \(make secret-broker-evidence\)\s*$", text, re.MULTILINE
    ), "the required check keeps its name"
    for forbidden in ("strategy:", "matrix", "continue-on-error", "secrets."):
        assert forbidden not in text, f"`{forbidden}` in {SECRET_JOB}"
    assert not re.search(r"^\s+if:", text, re.MULTILINE), f"{SECRET_JOB} has a condition"


def test_the_secret_broker_job_has_three_identities_and_the_core_contract() -> None:
    step = _secret_evidence_step()
    env = _env(step)
    broker, peer = env.get("DW_BROKER_AS"), env.get("DW_PEER_AS")
    _second_identity(broker)
    _second_identity(peer)
    assert broker != peer, "the broker and the hostile runtime must be two identities"
    assert env.get("DW_M4E_CORE_EVIDENCE") == "1", "the core-dump contract must run in CI"
    steps = _steps(_jobs()[SECRET_JOB])
    created = [
        i
        for i, s in enumerate(steps)
        if (_run(s) or "").startswith("sudo useradd") and (_run(s) or "").split()[-1] == broker
    ]
    assert len(created) == 1 and created[0] < steps.index(step)
    assert "sudo" not in (_run(step) or ""), "the evidence runs as the runner, not through sudo"


def test_the_final_m4_gate_requires_every_m4_job_and_the_eval_gate() -> None:
    """No one job substitutes for another: the aggregate needs each of them,
    and the eval gate runs the M4 suite now that M4 is available."""
    needs = set(_needs())
    missing = sorted(set(FINAL_M4_JOBS) - needs)
    assert not missing, f"the final M4 gate does not require {missing}"
    from direwolf_evals.runner import AVAILABLE_MILESTONES, collect

    assert "M4" in AVAILABLE_MILESTONES
    m4 = [e for _, e in collect(REPO_ROOT / "evals") if e.suite == "m4-security"]
    assert {e.name for e in m4} == {"path-traversal", "exec-mediation", "secret-boundary"}
    assert all(e.gate for e in m4), "every M4 eval gates"


def test_the_secret_foreign_tests_are_ignored_by_default_and_selected_by_name() -> None:
    source = SECRET_SUITES[-1].read_text(encoding="utf-8")
    assert len(dw.SECRET_FOREIGN_TESTS) == 2
    for name in dw.SECRET_FOREIGN_TESTS:
        module, function = name.split("::")
        assert module == "linux"
        assert re.search(r"#\[ignore = [^\]]*\]\s*fn " + re.escape(function) + r"\(\)", source), (
            f"{function} is not an #[ignore]d test in {SECRET_SUITES[-1].name}"
        )


def test_the_secret_task_names_what_the_tests_print() -> None:
    """A renamed case would otherwise fail only in CI."""
    source = "\n".join(path.read_text(encoding="utf-8") for path in SECRET_SUITES)
    for suite, case in (*dw.SECRET_CASES, *dw.SECRET_FOREIGN_CASES):
        printed = (
            f'"{suite}"' in source
            or f'\\"suite\\":\\"{suite}\\"' in source
            or f'const SUITE: &str = "{suite}"' in source
        )
        assert printed, f"no test prints suite `{suite}`"
        # A family's cases are printed through `format!`: the stem is spelled.
        stems = {
            case,
            case.removeprefix("egress-hostile-"),
            case.removeprefix("egress-malformed-"),
            case.removeprefix("return-path-shape-"),
        }
        spelled = any(f'"{stem}"' in source for stem in stems)
        assert spelled, f"no test prints `{case}`"


def test_fake_broker_secret_evidence_is_never_transport_evidence() -> None:
    """The authority's pipeline runs against a fake broker; its suite is named
    for what it is, and no broker-secret-primitives case comes from it."""
    fake = SECRET_SUITES[3].read_text(encoding="utf-8")
    assert '"authority-secret-pipeline"' in fake
    assert "broker-secret-primitives" not in fake
    suites = {suite for suite, _ in dw.SECRET_CASES}
    assert {"broker-secret-primitives", "authority-secret"} <= suites, "real processes are required"


def _secret_line(suite: str, case: str, outcome: str = "ok") -> str:
    return f'SECRET-EVIDENCE {{"suite":"{suite}","case":"{case}","outcome":"{outcome}","count":1}}'


def _secret_complete(cases: tuple[tuple[str, str], ...]) -> str:
    return "\n".join(_secret_line(s, c) for s, c in cases)


def test_secret_evidence_requires_every_case_exercised() -> None:
    dw.require_secret_evidence(_secret_complete(dw.SECRET_CASES), dw.SECRET_CASES)
    lines = _secret_complete(dw.SECRET_CASES).splitlines()
    with pytest.raises(dw.TaskError, match="authority-secret/runtime-address-space"):
        dw.require_secret_evidence(
            "\n".join(line for line in lines if '"runtime-address-space"' not in line),
            dw.SECRET_CASES,
        )
    not_exercised = [
        _secret_line("secret-backend", "keyring-round-trip", "not-exercised: no keyring")
        if '"keyring-round-trip"' in line
        else line
        for line in lines
    ]
    with pytest.raises(dw.TaskError, match="secret-backend/keyring-round-trip"):
        dw.require_secret_evidence("\n".join(not_exercised), dw.SECRET_CASES)
    with pytest.raises(dw.TaskError, match="unreadable"):
        dw.require_secret_evidence("SECRET-EVIDENCE {nope", dw.SECRET_CASES)
    with pytest.raises(dw.TaskError, match="malformed"):
        dw.require_secret_evidence('SECRET-EVIDENCE {"suite":"x","case":"y"}', dw.SECRET_CASES)
    with pytest.raises(dw.TaskError, match="zero cases"):
        dw.require_secret_evidence(_secret_complete(dw.SECRET_CASES), ())
    with pytest.raises(dw.TaskError, match="zero cases reported"):
        dw.require_secret_evidence("", dw.SECRET_CASES)


class _SecretRecorder(_Recorder):
    def __init__(self) -> None:
        super().__init__()
        self.fresh_keyring: list[tuple[str, ...]] = []

    def captured(self, *command: str, fresh_keyring: bool = False) -> str:
        self.commands.append(command)
        if fresh_keyring:
            self.fresh_keyring.append(command)
        if "--ignored" in command:
            return "\n".join(
                [
                    _secret_complete(dw.SECRET_FOREIGN_CASES),
                    f"test result: ok. {len(dw.SECRET_FOREIGN_TESTS)} passed; 0 failed; "
                    "0 ignored; 0 measured; 6 filtered out; finished in 1.00s",
                ]
            )
        return "\n".join(
            [
                _secret_complete(dw.SECRET_CASES),
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
            ]
        )


def _secret_env(monkeypatch: pytest.MonkeyPatch, recorder: _SecretRecorder) -> None:
    monkeypatch.setenv("DW_BROKER_AS", "dwbroker")
    monkeypatch.setenv("DW_PEER_AS", "nobody")
    monkeypatch.setenv("DW_M4E_CORE_EVIDENCE", "1")
    monkeypatch.setattr(dw, "run", recorder.run)
    monkeypatch.setattr(dw, "run_captured", recorder.captured)
    monkeypatch.setattr(dw, "uvrun", recorder.uvrun)
    monkeypatch.setattr(dw, "second_identity", lambda v: (v, 1001, 998 if "BROKER" in v else 65534))
    # The orchestration is under test here, not this host's tools.
    monkeypatch.setattr(dw, "unusable_tool", lambda *_args: None)


def test_each_evidence_tool_is_probed_by_its_own_spelling() -> None:
    """Hosted run 37855884386: Ubuntu 24.04's OpenSSL 3.0 refuses `--version`."""
    probes = {probe[0]: probe[1:] for probe in dw.EVIDENCE_TOOLS}
    assert probes == {"bash": ("--version",), "openssl": ("version",), "python3": ("--version",)}


@pytest.mark.skipif(sys.platform.startswith("win"), reason="the fake tools are POSIX shell scripts")
def test_an_unusable_evidence_tool_is_named_by_its_command(tmp_path: Path) -> None:
    fake = tmp_path / "openssl"
    # OpenSSL 3.0's own behaviour: `version` answers, `--version` is refused.
    fake.write_text(
        '#!/bin/sh\n[ "$1" = "version" ] && exit 0\n'
        'echo "Invalid command \'$1\'; type \\"help\\" for a list." >&2\nexit 1\n',
        encoding="utf-8",
    )
    fake.chmod(0o755)
    assert dw.unusable_tool(((str(fake), "version"),)) is None
    assert dw.unusable_tool(((str(fake), "--version"),)) == f"`{fake} --version` exited 1"
    missing = tmp_path / "absent"
    assert dw.unusable_tool(((str(missing), "version"),)) == f"`{missing} version`: not found"


@pytest.mark.skipif(not LINUX, reason="the tasks run only on Linux")
@pytest.mark.parametrize("task", ["task_net_http_evidence", "task_secret_broker_evidence"])
def test_an_evidence_task_without_a_usable_tool_is_not_exercised_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch, task: str
) -> None:
    recorder = _SecretRecorder()
    _secret_env(monkeypatch, recorder)
    monkeypatch.setattr(dw, "unusable_tool", lambda *_args: "`openssl version` exited 1")
    with pytest.raises(dw.TaskError, match=r"NOT EXERCISED: .*`openssl version` exited 1"):
        getattr(dw, task)()
    assert recorder.commands == []


@pytest.mark.skipif(not LINUX, reason="the task runs only where the secret evidence does")
def test_the_secret_task_runs_every_suite_and_selects_the_ignored_tests(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder = _SecretRecorder()
    _secret_env(monkeypatch, recorder)
    dw.task_secret_broker_evidence()
    for selector in ("secret::", "state::secret_use", "secret_primitives", "secret_evidence"):
        assert [c for c in recorder.commands if selector in c], f"{selector} did not run"
    foreign = [c for c in recorder.commands if "--ignored" in c]
    assert len(foreign) == 1
    for flag in ("--exact", *dw.SECRET_FOREIGN_TESTS):
        assert flag in foreign[0], f"the three-identity run lacks {flag}"
    # The authority's suites run as a service does: in a fresh session
    # keyring, possessing no user keyring, so a keychain key is read with its
    # owner's bits alone and the cases only such a process observes run.
    authority = [c for c in recorder.commands if "dwkd-authority" in c and "test" in c]
    assert authority and all(c in recorder.fresh_keyring for c in authority), authority
    assert not [c for c in recorder.fresh_keyring if "dwkd-broker" in c]
    capsys.readouterr()


@pytest.mark.skipif(not LINUX, reason="the task runs only where the secret evidence does")
@pytest.mark.parametrize("missing", ["DW_BROKER_AS", "DW_PEER_AS", "DW_M4E_CORE_EVIDENCE"])
def test_the_secret_task_without_its_identities_or_core_opt_in_is_not_exercised(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    recorder = _SecretRecorder()
    _secret_env(monkeypatch, recorder)
    monkeypatch.delenv(missing)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_secret_broker_evidence()
    assert not [c for c in recorder.commands if "--ignored" in c]
    assert [c for c in recorder.commands if "secret_evidence" in c], "the same-uid half ran"
    capsys.readouterr()


def test_the_secret_task_off_linux_is_not_exercised_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _SecretRecorder()
    monkeypatch.setattr(sys, "platform", "darwin")
    _secret_env(monkeypatch, recorder)
    with pytest.raises(dw.TaskError, match="NOT EXERCISED"):
        dw.task_secret_broker_evidence()
    assert recorder.commands == []
