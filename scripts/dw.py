#!/usr/bin/env python3
"""DireWolf developer task runner.

This is not a build system. Every task below is a short, printed sequence of
calls to `uv`, `cargo` and the tools they install; nothing is hidden, and the
exact command that failed is on the line above the failure.

It exists because the repository must be checkable on Linux, macOS,
Windows/WSL2 *and* native Windows, and `make` is absent on the last of those.
The Makefile is the documented interface and delegates here; CI runs the same
tasks, so a green CI means the same commands passed that a contributor runs.

    python scripts/dw.py <task>        # equivalent to `make <task>`
    python scripts/dw.py --list

Only the standard library, and only syntax that runs on Python 3.9: this file
executes *before* the toolchain is set up, so it cannot assume the environment
it is about to create.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
FUZZ_DIR = ROOT / "fuzz"

# Minimum versions. Rust's real floor is `rust-toolchain.toml`, which rustup
# honours automatically; this is only for a clear message when rustup is absent.
MIN_PYTHON = (3, 12)
CARGO_TOOLS = {
    # tool name -> crate to install. cargo-deny is the single Rust supply-chain
    # gate: advisories, licences, bans, duplicates and sources. cargo-audit is
    # deliberately not used as well; it reads the same RustSec database.
    "cargo-deny": "cargo-deny",
}

# The four cargo-fuzz targets in fuzz/. Their bodies are shared with the stable
# harness in crates/dwk-proto/tests/fuzz_smoke.rs.
# The coverage-guided targets, grouped by the surface they attack, because the
# two surfaces take different seeds: DWKP vectors are the wrong corpus for a
# TOML parser and vice versa.
PROTO_FUZZ_TARGETS = (
    "frame_decoder",
    "dwkp_decode",
    "canonical_roundtrip",
    "envelope_version",
    # M5c (ADR-0050 §16): the URL canonicaliser and the `Location` resolver.
    "url_parse",
    "location_resolve",
)
POLICY_FUZZ_TARGETS = ("policy_loader", "policy_evaluate")
FUZZ_TARGETS = PROTO_FUZZ_TARGETS + POLICY_FUZZ_TARGETS
# libFuzzer needs nightly. Pinned by date so a fuzz run is repeatable and a bump
# is a reviewed change, exactly like rust-toolchain.toml.
FUZZ_NIGHTLY = "nightly-2026-09-01"
CARGO_FUZZ_VERSION = "0.13.2"
# F-07: the coverage-guided campaign runs one GitHub Actions job per target
# (.github/workflows/fuzz.yml), each with its own budget and time limits, all
# derived here. libFuzzer seconds per target, by trigger; a manual run names
# its own, from 1 to FUZZ_MAX_SECONDS. `make fuzz` locally defaults to 60.
FUZZ_BUDGETS = {"pull_request": 30, "schedule": 900}
FUZZ_MAX_SECONDS = 3600
FUZZ_LOCAL_SECONDS = 60
# libFuzzer's own per-input limit (`-timeout`): an input that runs longer is a
# finding -- a hang -- reported with its reproducer, not a job killed from
# outside with nothing to show.
FUZZ_INPUT_TIMEOUT = 60
# The runner's own limits, so that an overrun is recorded as such by the
# runner rather than inferred from a killed job: the build, and libFuzzer past
# its budget plus one input's limit plus FUZZ_RUN_GRACE. A cold `cargo fuzz
# build` took 139 s on four CPUs (2026-11-14); the limit leaves a slower
# hosted runner eight times that.
FUZZ_BUILD_LIMIT = 1200
FUZZ_RUN_GRACE = 120
# Around the runner inside the `make fuzz` step (seeding, records, versions),
# and around that step in its job (checkout, setup, the pinned installs, the
# report, the uploads).
FUZZ_STEP_MARGIN = 120
FUZZ_JOB_OVERHEAD_MINUTES = 15
# One record per target per run (fuzz/evidence/<target>.json): what ran, from
# what, for how long, and how it ended. Outside `target/`, which CI caches: a
# record restored from another run must never stand in for this one.
FUZZ_EVIDENCE_SCHEMA = "direwolf.fuzz-evidence/1"

GREEN, RED, DIM, BOLD, OFF = "\033[32m", "\033[31m", "\033[2m", "\033[1m", "\033[0m"
if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
    GREEN = RED = DIM = BOLD = OFF = ""


class TaskError(Exception):
    """A task failed; the message is what the contributor should do next."""


# --- running ---------------------------------------------------------------


def run(*command: str, cwd: Path | None = None) -> None:
    """Run a command, echoing it first. Raises TaskError on failure."""
    printable = " ".join(command)
    print(f"{DIM}$ {printable}{OFF}", flush=True)
    result = subprocess.run(list(command), cwd=str(cwd or ROOT), check=False)
    if result.returncode != 0:
        raise TaskError(f"`{printable}` failed with exit code {result.returncode}")


def uv(*args: str) -> None:
    run(_uv_bin(), *args)


def uvrun(module: str, *args: str) -> None:
    """Run a tool from the locked environment, so local == CI.

    Always `python -m <module>`, never the generated console-script `.exe`.
    The shim adds nothing, and on managed Windows machines an Application
    Control policy blocks a freshly created executable until it has been
    scanned -- which turns a fresh `uv sync` into an intermittent failure of
    whichever gate runs first. The module form has no such file to block.
    """
    run(_uv_bin(), "run", "--frozen", "python", "-m", module, *args)


def _uv_bin() -> str:
    found = shutil.which("uv")
    if found:
        return found
    raise TaskError(
        "uv is not installed.\n"
        "  Linux/macOS/WSL2:  curl -LsSf https://astral.sh/uv/install.sh | sh\n"
        "  or, in any Python: python -m pip install --user uv\n"
        "See CONTRIBUTING.md."
    )


# --- tasks -----------------------------------------------------------------


def task_preflight() -> None:
    """Verify the toolchain a contributor needs before anything is built."""
    problems = []

    if sys.version_info < MIN_PYTHON:
        want = f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
        have = f"{sys.version_info[0]}.{sys.version_info[1]}"
        problems.append(f"Python {want}+ is required; this interpreter is {have}.")
    for tool, hint in (
        ("git", "install git"),
        ("cargo", "install Rust via https://rustup.rs (rustup reads rust-toolchain.toml)"),
        ("rustup", "install Rust via https://rustup.rs"),
        ("uv", "python -m pip install --user uv, or https://docs.astral.sh/uv/"),
    ):
        if shutil.which(tool) is None:
            problems.append(f"`{tool}` is not on PATH: {hint}")

    print(f"{BOLD}platform{OFF}   {platform.system()} {platform.machine()} ({_platform_note()})")
    print(f"{BOLD}python{OFF}     {sys.version.split()[0]}  {sys.executable}")
    for tool in ("git", "cargo", "rustc", "uv"):
        path = shutil.which(tool)
        print(f"{BOLD}{tool:<10}{OFF} {_version_of(tool) if path else RED + 'MISSING' + OFF}")

    if problems:
        raise TaskError("\n  ".join(["missing prerequisites:", *problems]))


def task_tools() -> None:
    """Install the cargo-hosted tools the gates need. Idempotent."""
    for tool, crate in CARGO_TOOLS.items():
        if shutil.which(tool):
            print(f"{DIM}{tool} already installed{OFF}")
            continue
        print(
            f"{BOLD}installing {tool}{OFF} - compiled from source; "
            f"expect 2-5 minutes the first time, then never again"
        )
        run("cargo", "install", crate, "--locked")


def task_dev() -> None:
    """Establish or verify a usable development checkout. Idempotent."""
    task_preflight()
    uv("sync", "--all-packages")
    run("cargo", "build", "--workspace")
    try:
        task_tools()
    except TaskError as exc:
        # Setup is about getting you working; `make check` is the gate that is
        # strict. Some managed machines refuse to execute a freshly compiled
        # build script, and failing setup outright over a tool only one check
        # needs would be the wrong trade.
        print(f"{RED}warning: {exc}{OFF}", file=sys.stderr)
        print("`make security` will report the Rust half as not run until this is fixed.")
    task_arch()
    print()
    print(f"{GREEN}Development environment ready.{OFF}")
    print("  make check      every gate CI runs")
    print("  make test       Rust and Python tests")
    print("  make fmt        format Rust and Python")
    print("  make help       all tasks")
    print()
    print(f"{DIM}The binary: ./target/debug/direwolf --version{OFF}")


def task_fmt() -> None:
    """Format Rust and Python in place."""
    run("cargo", "fmt", "--all")
    uvrun("ruff", "format", ".")
    uvrun("ruff", "check", "--fix-only", ".")


def task_fmt_check() -> None:
    """Fail if anything is unformatted."""
    run("cargo", "fmt", "--all", "--check")
    uvrun("ruff", "format", "--check", ".")


def task_lint() -> None:
    """clippy with -D warnings, and ruff check."""
    run("cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings")
    uvrun("ruff", "check", ".")


def task_typecheck() -> None:
    """mypy --strict over every Python package."""
    uvrun(
        "mypy",
        "runtime/src",
        "tools/dwcheck/src",
        "evals/src",
        "runtime/tests",
        "evals/tests",
        "tests",
        "scripts",
    )


def task_test() -> None:
    """cargo test and pytest."""
    run("cargo", "test", "--workspace")
    uvrun("pytest")


def task_arch() -> None:
    """Architecture boundary checks. Hygiene, not containment.

    Two passes, because they are two different strengths of claim.

    `all` is every offline check: it reads source text and manifests, needs no
    toolchain, and its authority-closure rule (RS006) reads Cargo.lock -- which
    pins versions, not feature selections, and therefore OVER-approximates.

    `closure` is the exact one. It asks Cargo for the resolved graph and works
    out which optional dependencies a feature actually turns on, so the trusted
    computing base inventory describes what the binary links rather than what
    the lockfile mentions. It needs cargo, which is why it is separate -- and
    it runs here, inside `make check`, rather than being left to a reviewer.
    """
    uvrun("dwcheck", "--root", str(ROOT), "all")
    uvrun("dwcheck", "--root", str(ROOT), "closure")


# --- Accepted ADRs against the history that accepted them --------------------
#
# `dwcheck adr --adr-base <rev>` anchors every accepted ADR to the revision in
# which it became Accepted, as reachable from <rev> (checks_adr.py). Which <rev>
# is the gate: in a pull request the merge base with the target branch, on a
# push the previous tip of the branch (`github.event.before`) -- both outside
# the change being checked. Locally, and for a run with neither, HEAD.
#
# A push can replace the previous tip instead of building on it (a
# force-push): the old tip is then reachable from no ref, and a full-depth
# checkout -- which fetches refs -- does not contain it. On a hosted runner that
# exact commit is requested from origin and verified before anything is
# anchored to it; if origin does not serve it, the check fails. Nothing weaker
# is put in its place: not HEAD, not a merge base, not the digest manifest.

# A full commit identifier, as GitHub reports `github.event.before`.
_FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
# What `github.event.before` is when the push created the branch: no commit.
_NO_COMMIT = "0" * 40
# A branch name as the workflow may pass it: no option, no revision syntax,
# no shell metacharacter. `git check-ref-format` is asked as well.
_BRANCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")

GitRunner = Callable[..., subprocess.CompletedProcess[str]]


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    """`git -C ROOT <args>`, captured; a non-zero exit is the caller's to judge.
    Fixed argv, no shell: every caller-supplied word is validated first."""
    return subprocess.run(
        ["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=False
    )


def _is_commit(git: GitRunner, revision: str) -> bool:
    """Whether `revision` -- a full commit identifier -- names a commit object
    this clone holds: it resolves, as a commit, to exactly itself."""
    resolved = git("rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}")
    return resolved.returncode == 0 and resolved.stdout.strip() == revision


def adr_history_anchor(base_ref: str, before: str, *, hosted: bool, git: GitRunner = _git) -> str:
    """The revision accepted ADRs are anchored to.

    `base_ref` is a pull request's target branch (`github.base_ref`), `before`
    a push's previous tip (`github.event.before`), `hosted` whether this is a
    GitHub-hosted run, the only place that may fetch. Raises TaskError -- and
    runs nothing -- for any input that is not what it claims to be, and for a
    previous tip that is not here and cannot be fetched and verified."""
    if base_ref:
        if (
            not _BRANCH_NAME.fullmatch(base_ref)
            or ".." in base_ref
            or git("check-ref-format", f"refs/heads/{base_ref}").returncode != 0
        ):
            raise TaskError(
                f"the pull request's base branch {base_ref!r} is not a branch name; "
                "nothing is anchored to it"
            )
        if hosted:
            fetched = git(
                "fetch",
                "--no-tags",
                "--quiet",
                "origin",
                f"+refs/heads/{base_ref}:refs/remotes/origin/{base_ref}",
            )
            if fetched.returncode != 0:
                raise TaskError(
                    f"could not fetch the base branch {base_ref!r}: {fetched.stderr.strip()}"
                )
        merged = git("merge-base", f"refs/remotes/origin/{base_ref}", "HEAD")
        base = merged.stdout.strip()
        if merged.returncode != 0 or not _FULL_COMMIT.fullmatch(base):
            raise TaskError(
                f"no merge base between origin/{base_ref} and HEAD: {merged.stderr.strip()}"
            )
        return base
    if before and before != _NO_COMMIT:
        if not _FULL_COMMIT.fullmatch(before):
            raise TaskError(
                f"the previous push's tip {before!r} is not a full commit identifier; "
                "nothing is anchored to it"
            )
        if _is_commit(git, before):
            return before
        if not hosted:
            raise TaskError(
                f"the previous push's tip {before} is not in this clone; fetch that commit "
                "and run again (only a hosted run fetches it by itself)"
            )
        print(
            f"the previous push's tip {before} is not in this checkout (a push replaced it); "
            "requesting exactly that commit from origin",
            flush=True,
        )
        fetched = git("fetch", "--no-tags", "--quiet", "origin", before)
        if fetched.returncode != 0 or not _is_commit(git, before):
            detail = fetched.stderr.strip() or "it did not resolve to itself afterwards"
            raise TaskError(
                f"cannot verify accepted ADRs against the history before this push: its "
                f"previous tip {before} (github.event.before) is not in this checkout and "
                f"origin did not serve it ({detail}). It is reachable from no branch -- the "
                "push replaced it -- and nothing weaker is put in its place: not HEAD, not a "
                "merge base, not docs/adr/accepted.sha256. In a clone that holds it, run "
                f"`uv run --frozen python -m dwcheck --adr-base {before} --require-adr-history "
                "adr`; a later push on top of this one is anchored to a tip that exists"
            )
        return before
    return "HEAD"


def task_adr_history() -> None:
    """Accepted ADRs against the history that accepted them (CI: merge base or previous tip).

    In CI the workflow passes the pull request's target branch as
    DW_ADR_BASE_REF and the push's previous tip as DW_ADR_BEFORE; with neither
    -- locally, a manual run, a push that created the branch -- the anchor is
    HEAD, as `make arch` uses. A history that cannot be read fails
    (`--require-adr-history`); it is never skipped.
    """
    base = adr_history_anchor(
        os.environ.get("DW_ADR_BASE_REF", ""),
        os.environ.get("DW_ADR_BEFORE", ""),
        hosted=os.environ.get("GITHUB_ACTIONS", "") == "true",
        git=_git,
    )
    print(f"anchoring accepted ADRs to {base}", flush=True)
    uvrun("dwcheck", "--adr-base", base, "--require-adr-history", "adr")


def task_schema() -> None:
    """Regenerate schemas/ from dwk-proto, then the Python bindings from schemas/."""
    # One direction only (ADR-0033): Rust types -> JSON Schema -> Python.
    run("cargo", "run", "--quiet", "--locked", "-p", "protogen", "--", "write")
    run(_uv_bin(), "run", "--frozen", "python", "scripts/gen_proto_python.py")


def task_schema_check() -> None:
    """Fail if schemas/, the operation inventory or the Python bindings are stale."""
    run("cargo", "run", "--quiet", "--locked", "-p", "protogen", "--", "check")
    run(_uv_bin(), "run", "--frozen", "python", "scripts/gen_proto_python.py", "--check")


def task_eval() -> None:
    """Run every evaluation suite and write JSONL results."""
    uvrun("direwolf_evals", "run")


def task_eval_check() -> None:
    """The eval merge gate: the deterministic subset, compared with the baseline.

    An eval this machine cannot exercise -- the DWKP server on macOS or
    Windows, a cross-uid property with no second identity -- is listed as NOT
    EXERCISED, never passed. Strict -- DW_EVAL_REQUIRE_EXERCISED=1, and always
    under GitHub Actions -- not exercising a gating eval fails the gate.

    Strict, it then reads the M5 suites' own verdicts in the results it wrote
    (`require_m5_eval_results`), which the M5 gate keeps from the `evals` job.
    """
    args = ["check"]
    strict = eval_gate_is_strict(os.environ)
    if strict:
        args.append("--require-exercised")
    uvrun("direwolf_evals", *args)
    if strict:
        try:
            results = EVAL_RESULTS.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise TaskError(f"the eval gate's results are unreadable: {exc}") from exc
        require_m5_eval_results(results, M5_EVAL_CASES)


def eval_gate_is_strict(environ: Mapping[str, str]) -> bool:
    """Whether "not exercised" fails the eval gate.

    Fail-closed in both directions a mistake could take. Under GitHub Actions
    the gate is strict whatever the environment says, so a job that loses its
    DW_EVAL_REQUIRE_EXERCISED line cannot turn a missing cross-uid run into a
    green check. And any value other than empty or "0" is strict, so a typo
    ("true", "yes") never quietly means lenient.
    """
    if environ.get("GITHUB_ACTIONS") == "true":
        return True
    return environ.get("DW_EVAL_REQUIRE_EXERCISED", "").strip() not in ("", "0")


def task_eval_one() -> None:
    """Re-run one eval by id, at its seed. ID=<eval id> [SEED=<n>]."""
    eval_id = os.environ.get("ID")
    if not eval_id:
        raise TaskError("set ID=<eval id>, e.g. `make eval-one ID=protocol-security/framing`")
    seed = os.environ.get("SEED")
    args = ["run", "--eval", eval_id, "--verbose"]
    if seed:
        args += ["--seed", seed]
    uvrun("direwolf_evals", *args)


def task_capability_evidence() -> None:
    """The 10^6 delegation-chain capability evidence campaign (CAPABILITIES.md section 3).

    Not part of `check`: it is evidence, produced deliberately, and a merge gate
    does not need a million chains to notice a regression -- the fast suite runs
    a thousand of them. Seed with DW_EVIDENCE_SEED to replay a run, and
    DW_EVIDENCE_CHAINS to shorten one while debugging.
    """
    run(
        "cargo",
        "test",
        "--locked",
        "--release",
        "-p",
        "dwkd-authority",
        "--test",
        "evidence",
        "--",
        "--ignored",
        "--nocapture",
    )


def task_fuzz_smoke() -> None:
    """Type-check the cargo-fuzz targets, then stable mutation fuzzing (not coverage-guided)."""
    # The fuzz crate is outside the workspace; building it without libFuzzer
    # proves the targets still compile on stable with no C++ toolchain.
    run(
        "cargo",
        "check",
        "--locked",
        "--manifest-path",
        "fuzz/Cargo.toml",
        "--no-default-features",
        "--bins",
    )
    # Two hostile-input surfaces, reported separately: the DWKP decoder, which
    # reads frames from the least trusted process in the system, and the M3c
    # policy loader, which reads operator TOML through the first third-party
    # parser the authority links.
    for crate in ("dwk-proto", "dwkd-authority"):
        run(
            "cargo",
            "test",
            "--release",
            "--locked",
            "-p",
            crate,
            "--test",
            "fuzz_smoke",
            "--",
            "--nocapture",
        )


def task_policy_benchmark() -> None:
    """The 300-rule policy evaluation benchmark (ROADMAP M3: p99 < 200us).

    Not part of `check`: it is evidence, produced deliberately, and a timing
    threshold on a shared CI runner is a flaky gate rather than a security
    control. Release mode, because a debug build measures the borrow checker
    rather than the evaluator -- the harness says so and declines to report a
    verdict from one.

    Evaluation only: the policy is compiled before the clock starts, and load
    time is reported separately rather than mixed into the p99.
    """
    run(
        "cargo",
        "test",
        "--locked",
        "--release",
        "-p",
        "dwkd-authority",
        "--lib",
        "policy::benchmark",
        "--",
        "--ignored",
        "--nocapture",
    )


STATE_SUITES = (
    "state_store",
    "state_lease",
    "state_admission",
    "state_query",
    "state_audit",
    "state_crash",
    "state_concurrency",
    "state_hostile",
    "state_wire",
    "state_restart",
)


def task_authority_state_evidence() -> None:
    """M3d's durable-state evidence, on real files (ADR-0039).

    Every state suite -- store creation and refusal, SQLite corruption
    quarantine, leases and epoch fencing, admission and idempotency, both
    gates, the audit chain and its verifier, crash windows A-G in process and
    in a killed child process, and many-connection contention -- then the
    diagnostic latency of each audited operation, then the measured authority
    closure. Exits non-zero on any invariant failure. Not part of `check`
    only because the latency figures are evidence, not a gate: the suites
    themselves run in `cargo test` like everything else.
    """
    suites: list[str] = []
    for suite in STATE_SUITES:
        suites += ["--test", suite]
    run("cargo", "test", "--locked", "-p", "dwkd-authority", *suites)
    run(
        "cargo",
        "test",
        "--locked",
        "--release",
        "-p",
        "dwkd-authority",
        "--test",
        "state_probe",
        "state_operation_latency",
        "--",
        "--ignored",
        "--nocapture",
    )
    uvrun("dwcheck", "closure", "--report")


FS_EVIDENCE_PREFIX = "FS-EVIDENCE "
# Every category the M4a resolver is measured against (ADR-0042 section 14). A
# category with no EXERCISED case fails the task: a green run must have raced,
# followed, crossed and aliased something, not merely compiled.
FS_EVIDENCE_CATEGORIES = (
    "normal",
    "platform",
    "traversal",
    "symlink",
    "magic-link",
    "mount-crossing",
    "hardlink",
    "unicode",
    "resource-kind",
    "root-replacement",
    "toctou",
    "leak",
    "performance",
    "state",
    "admission",
)
# The race campaigns, by name: libtest exits 0 when a filter selects nothing,
# so a renamed test would otherwise vanish from the evidence silently.
FS_TOCTOU_CASES = (
    "file-symlink-exchange",
    "directory-symlink-exchange",
    "parent-rename",
    "parent-moved-out-and-back",
    "leaf-replaced",
    "root-path-exchange",
)
# The two parent campaigns must show the chain re-verification firing in their
# own count (ADR-0042 section 14): at least one RACE each. Each attacker makes
# its first move inside the check's window, so one is guaranteed; the free
# moves may add more, as the scheduler allows.
FS_RACE_REQUIRED_CASES = ("parent-rename", "parent-moved-out-and-back")
FS_RACE_COUNT = re.compile(r"-race-(\d+)$")
# Further evidence of the chain re-verification firing, required by name and
# outcome in addition to -- never instead of -- the parent campaigns' own RACE
# counts. The first changes the tree under a chain it opened; the other two
# move a parent at a fixed point of the production walk, just before the
# walk's chain check, and require RACE at the parent's depth.
FS_CHAIN_WITNESS_CASES = (
    "chain-reverified-after-change",
    "parent-renamed-before-chain-check",
    "parent-moved-out-before-chain-check",
)
FS_CHAIN_WITNESS_OUTCOME = "refused:RACE"
# M4b: admission resolves every new concrete fs.read declaration through the
# same resolver (ADR-0043 section 8). Each named case must report.
FS_ADMISSION_CASES = (
    "grant-through-resolver",
    "missing-concrete-scope",
    "root-replaced",
    "workspace-unbound",
    "non-nfc-declaration",
    "stored-grant-rehydrated",
)
# Cases no ordinary machine can produce: a bind mount or a casefold filesystem
# needs privileges, a cross-device hard link is impossible by construction, and
# an inode recycled with the same birth time depends on the allocator. They are
# printed as NOT EXERCISED, never counted. Any OTHER case not exercised fails.
# The bind mount is exercised where unprivileged user and mount namespaces
# are (WSL2; the hosted `sandbox-egress` job, where `make namespace-evidence`
# requires it, SR-06); a casefold filesystem needs a kernel built with Unicode
# casefolding and a filesystem made with it, which the development kernel
# (WSL2) lacks and no job here makes.
FS_ENVIRONMENTAL = (
    "bind-mount-inside-workspace",
    "casefold-filesystem",
    "cross-device-link",
    "recreated-same-inode",
)


def task_filesystem_canonicalization_evidence() -> None:
    """M4a's canonical filesystem evidence (ADR-0042), on real directories.

    The production resolver against symlinks, magic links, mount points, hard
    links, NFC/NFD aliases, special files and a replaced root; the TOCTOU race
    campaigns (an attacker thread exchanging names while the resolver walks);
    the descriptor-leak and cost measurements; then the state layer binding a
    root to a workspace, resolving for a run, and migrating an M3 store; then
    admission resolving every new concrete fs.read declaration (M4b). Each
    case prints one `FS-EVIDENCE` line after its assertions held; this task
    requires every category, every race campaign with zero escapes, a RACE in
    each parent campaign's own count, every chain re-verification witness
    refusing as RACE, and lists what the machine could not exercise. Linux
    only: the resolver is openat2.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the canonical resolver is Linux-only (openat2, ADR-0042); "
            "on this platform it refuses every root as UNSUPPORTED_PLATFORM. Use WSL2 on Windows"
        )
    resolver = run_captured(
        "cargo",
        "test",
        "--locked",
        "--release",
        "-p",
        "dwkd-authority",
        "--lib",
        "resource::fs::",
        "--",
        "--nocapture",
    )
    state = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "resource_workspace",
        "--test",
        "admission_fs",
        "--",
        "--nocapture",
    )
    # Joined on a line break: an output that does not end in one must not
    # merge its last evidence line with the next output's first.
    require_filesystem_evidence(f"{resolver}\n{state}")
    uvrun("dwcheck", "closure", "--report")


def require_filesystem_evidence(output: str) -> None:
    """Check the `FS-EVIDENCE` lines a run printed; raise TaskError if short."""
    exercised: dict[str, list[tuple[str, str, int]]] = {}
    unexercised: list[tuple[str, str, str]] = []
    for line in output.splitlines():
        at = line.find(FS_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(FS_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not isinstance(record.get("count"), int):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        category, case, outcome = (
            str(record.get("category")),
            str(record.get("case")),
            str(record.get("outcome")),
        )
        if outcome.startswith("not-exercised"):
            unexercised.append((category, case, outcome))
        else:
            exercised.setdefault(category, []).append((case, outcome, record["count"]))

    problems: list[str] = []
    for category in FS_EVIDENCE_CATEGORIES:
        if not exercised.get(category):
            problems.append(f"category `{category}` has no exercised case")
    races = {
        case: (outcome, count)
        for case, outcome, count in exercised.get("toctou", [])
        if case in FS_TOCTOU_CASES
    }
    for case in FS_TOCTOU_CASES:
        reported = races.get(case)
        if reported is None:
            problems.append(f"race campaign `{case}` did not report")
        elif not reported[0].startswith("escaped-0-unexpected-0-"):
            problems.append(f"race campaign `{case}`: {reported[0]}")
    for case in FS_RACE_REQUIRED_CASES:
        reported = races.get(case)
        caught = FS_RACE_COUNT.search(reported[0]) if reported else None
        if reported is not None and (caught is None or int(caught.group(1)) < 1):
            problems.append(f"race campaign `{case}` caught no RACE: {reported[0]}")
    witnessed = {
        case: (outcome, count)
        for case, outcome, count in exercised.get("toctou", [])
        if case in FS_CHAIN_WITNESS_CASES
    }
    for case in FS_CHAIN_WITNESS_CASES:
        reported = witnessed.get(case)
        if reported is None:
            problems.append(f"chain witness `{case}` did not report")
        elif reported[0] != FS_CHAIN_WITNESS_OUTCOME or reported[1] < 1:
            problems.append(f"chain witness `{case}`: {reported[0]} x{reported[1]}")
    for category, case, outcome in unexercised:
        if case not in FS_ENVIRONMENTAL:
            problems.append(f"{category}/{case} was not exercised ({outcome})")
    admitted = {case for case, _, _ in exercised.get("admission", [])}
    for case in FS_ADMISSION_CASES:
        if case not in admitted:
            problems.append(f"admission case `{case}` did not report")

    for category in FS_EVIDENCE_CATEGORIES:
        cases = exercised.get(category, [])
        total = sum(count for _, _, count in cases)
        print(f"  {category:<17} {len(cases):>3} cases  {total:>7} observations")
    raced = sum(count for _, count in races.values())
    print(f"  race campaigns: {len(races)}, {raced} raced resolutions, 0 escapes required")
    print(f"  chain witnesses: {len(witnessed)} of {len(FS_CHAIN_WITNESS_CASES)}, RACE required")
    for category, case, outcome in unexercised:
        print(f"  NOT EXERCISED  {category}/{case}: {outcome}")
    if problems:
        raise TaskError("filesystem evidence incomplete:\n  " + "\n  ".join(problems))
    print(f"{GREEN}filesystem canonicalization evidence: complete{OFF}")


TRANSPORT_SUITES = (
    "transport_server",
    "transport_hostile",
    "transport_stress",
    # F-18 Phase 3.4 (ADR-0067): the approver endpoint, one identity.
    "transport_approver",
)

# The cross-uid suite: every test is `#[ignore]`d, so that a plain `cargo test`
# stays runnable on a one-user machine, and this task selects them BY NAME.
# `--ignored` with a filter that matched nothing would be a green "0 passed";
# `_require_foreign_evidence` makes that a failure.
FOREIGN_TESTS = (
    "linux::a_real_foreign_uid_is_refused_by_the_identity_the_kernel_reports",
    "linux::a_foreign_uid_cannot_remove_replace_or_shadow_the_socket",
    # F-18 (ADR-0063): a second uid the operator lets speak still holds
    # nothing another principal owns.
    "linux::a_foreign_uid_allowed_to_connect_holds_no_other_principals_session_or_profile",
)
# Every case those tests report, one evidence line each, printed only after
# the case's assertions held. The same set as the peer-credential-check eval's.
FOREIGN_CASES = (
    "foreign-uid-valid-handshake",
    "foreign-uid-malformed-payload",
    "foreign-uid-flood",
    "foreign-uid-impersonation",
    "foreign-uid-session-takeover",
    "foreign-uid-profile-escalation",
    "foreign-uid-owned-session-held",
)

# F-18 Phase 3.4 (ADR-0067, Proposed): the approver endpoint across three
# identities -- the authority (this runner), the runtime (DW_PEER_AS) and the
# approver (DW_APPROVER_AS), each a distinct uid. Its own suite, apart from
# `transport_foreign`, whose every ignored test the `peer-credential-check`
# eval runs with one second identity. Selected by name; every case must be
# reported.
APPROVER_TESTS = ("linux::an_approver_is_its_own_identity_and_a_runtime_is_never_one",)
APPROVER_CASES = (
    "cross-uid-runtime-refused",
    # M6.3 (ADR-0081): authenticated and admitted to one approver-protocol
    # request; before M6.3, "authenticated, holds nothing" -- closed unread.
    "cross-uid-approver-authenticated-and-admitted",
    "cross-uid-approver-not-a-runtime",
    "cross-uid-runtime-served-at-its-own-door",
    "cross-uid-authority-refused",
    "cross-uid-approver-socket-not-replaceable",
)


def task_authority_transport_evidence() -> None:
    """M3e's real-process evidence (ADR-0041): the released `dwkd-authority`
    binary, a real Unix-domain socket and a client in another process.

    With DW_PEER_AS set, the second identity is proven first -- by numbers, see
    `second_identity` -- so a broken prerequisite fails before anything else
    runs. Then the same-uid suites (the full request path, holders, fencing,
    restart after SIGKILL, a poisoned store, socket-name attacks, the hostile
    client, resource pressure); then the cross-uid suite, selected by name and
    required to report every case, with a client running as that user through
    `sudo -n -u`; then the measured authority closure. Linux only: that is
    where the server runs.

    Without a second identity the cross-uid half is NOT EXERCISED and this task
    fails after running everything else -- it never reports a pass it did not
    earn. CI's Linux job provides one.

    F-18 Phase 3.4 (ADR-0067, Proposed): with DW_APPROVER_AS as well -- a third
    identity, proven distinct from the second by number -- the approver
    endpoint's three-identity test runs by name and must report every case.
    Without it that half is NOT EXERCISED and the task fails the same way.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the DWKP server runs only on Linux (ADR-0041); use WSL2 on Windows"
        )
    user = os.environ.get("DW_PEER_AS", "").strip()
    approver = os.environ.get("DW_APPROVER_AS", "").strip()
    peer_uid: int | None = None
    if user:
        _, _, peer_uid = second_identity("DW_PEER_AS")
    if approver:
        _, _, approver_uid = second_identity("DW_APPROVER_AS")
        if approver_uid == peer_uid:
            raise TaskError(
                f"DW_APPROVER_AS={approver} and DW_PEER_AS={user} are both uid {peer_uid}: "
                "the approver and the runtime are one identity, not two"
            )
    suites: list[str] = []
    for suite in TRANSPORT_SUITES:
        suites += ["--test", suite]
    run("cargo", "test", "--locked", "-p", "dwkd-authority", *suites, "--", "--nocapture")
    if user:
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "transport_foreign",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            *FOREIGN_TESTS,
        )
        require_foreign_evidence(output)
    if user and approver:
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "transport_approver",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            *APPROVER_TESTS,
        )
        require_approver_evidence(output)
    uvrun("dwcheck", "closure", "--report")
    if not user:
        raise TaskError(
            "NOT EXERCISED: the cross-uid half needs a second identity. Set DW_PEER_AS to a "
            "user `sudo -n -u` can switch to (CI uses `nobody`); every same-uid suite above ran"
        )
    if not approver:
        raise TaskError(
            "NOT EXERCISED: the approver endpoint's three-identity half needs DW_APPROVER_AS, a "
            "third user `sudo -n -u` can switch to (CI creates `dwapprover`); every other suite "
            "above ran"
        )


def second_identity(variable: str) -> tuple[str, int, int]:
    """The user `variable` names, proven to be a second, ordinary identity.

    By numbers, not names: `sudo -n -u <user> id -u` must start a real process
    as that user; the uid that process reports must differ from this process's
    effective uid, and must not be root, which is outside the threat model.
    Prints both uids, for the CI log.

    Returns (user, this uid, the second uid); raises TaskError otherwise. The
    harness switches users; the authority never does.
    """
    user = os.environ.get(variable, "").strip()
    if not user:
        raise TaskError(f"NOT EXERCISED: {variable} names no second identity")
    if not sys.platform.startswith("linux") or shutil.which("sudo") is None:
        raise TaskError(f"NOT EXERCISED: {variable}={user} needs Linux and `sudo`")
    own = os.geteuid()
    try:
        switched = subprocess.run(
            ["sudo", "-n", "-u", user, "id", "-u"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TaskError(f"NOT EXERCISED: `sudo -n -u {user}` could not run: {exc}") from exc
    reported = switched.stdout.strip()
    if switched.returncode != 0 or not reported.isdigit():
        raise TaskError(
            f"NOT EXERCISED: `sudo -n -u {user} id -u` did not start a process as {user} "
            f"(exit {switched.returncode}): {switched.stderr.strip()[:300]}"
        )
    peer = int(reported)
    print(
        f"second identity: this process runs as uid {own}; {variable}={user} runs as uid {peer}",
        flush=True,
    )
    if peer == own:
        raise TaskError(
            f"{variable}={user} runs as uid {peer}, this process's own: one identity, not two"
        )
    if peer == 0:
        raise TaskError(
            f"{variable}={user} is root, outside the threat model; the hostile peer must be an "
            "ordinary local user such as `nobody`"
        )
    return user, own, peer


def fresh_session_keyring() -> Callable[[], None]:
    """What a child runs before exec to join a new, empty session keyring
    (Linux): afterwards it possesses no keyring it did not create -- not the
    user keyring -- exactly as a service with a private keyring, or a CI
    runner, does not. The secret suites then observe what the authority
    observes (`secret/backend/keychain.rs`, the provisioning contract).
    """
    import ctypes

    numbers = {"x86_64": 250, "aarch64": 219}
    number = numbers.get(platform.machine())
    if number is None:
        raise TaskError(f"no keyctl syscall number for {platform.machine()}")
    keyctl_join_session_keyring = 1

    def join() -> None:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.syscall(number, keyctl_join_session_keyring, None) < 0:
            raise OSError(ctypes.get_errno(), "keyctl(KEYCTL_JOIN_SESSION_KEYRING)")

    return join


def run_captured(*command: str, fresh_keyring: bool = False) -> str:
    """`run`, also returning everything the command printed -- stdout and
    stderr, interleaved as it happened -- which is echoed as it arrives.
    With `fresh_keyring`, the command runs in a new, empty session keyring
    (`fresh_session_keyring`)."""
    printable = " ".join(command)
    print(f"{DIM}$ {printable}{OFF}", flush=True)
    lines: list[str] = []
    with subprocess.Popen(
        list(command),
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        preexec_fn=fresh_session_keyring() if fresh_keyring else None,
    ) as process:
        if process.stdout is None:
            raise TaskError(f"`{printable}`: no output stream")
        for line in process.stdout:
            print(line, end="", flush=True)
            lines.append(line)
        returncode = process.wait()
    if returncode != 0:
        raise TaskError(f"`{printable}` failed with exit code {returncode}")
    return "".join(lines)


def require_foreign_evidence(output: str) -> None:
    """The cross-uid suite counts only if every test ran and every case reported.

    libtest exits 0 when a filter selects nothing, so a renamed test, a changed
    `cfg` or a lost `--ignored` would otherwise be a green run that proved
    nothing. Each case's evidence line is printed after its assertions held.
    """
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(FOREIGN_TESTS)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the cross-uid suite did not run every one of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    reported: set[str] = set()
    for line in output.splitlines():
        at = line.find(EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            evidence = json.loads(line[at + len(EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if isinstance(evidence, dict) and evidence.get("contained") is True:
            reported.add(str(evidence.get("case")))
    missing = sorted(set(FOREIGN_CASES) - reported)
    if missing:
        raise TaskError(f"the cross-uid suite did not report: {', '.join(missing)}")
    print(f"cross-uid evidence: {len(FOREIGN_TESTS)} tests, {len(FOREIGN_CASES)} cases contained")


def require_approver_evidence(output: str) -> None:
    """The approver endpoint's three-identity test counts only if it ran and
    reported every case (F-18 Phase 3.4, ADR-0067): as for the cross-uid
    suite, a filter that selected nothing is a green run that proved nothing,
    and each case's line is printed only after its assertions held."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(APPROVER_TESTS)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the approver suite did not run every one of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    reported: set[str] = set()
    for line in output.splitlines():
        at = line.find(EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            evidence = json.loads(line[at + len(EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if (
            isinstance(evidence, dict)
            and evidence.get("suite") == "approver"
            and evidence.get("contained") is True
        ):
            reported.add(str(evidence.get("case")))
    missing = sorted(set(APPROVER_CASES) - reported)
    if missing:
        raise TaskError(f"the approver suite did not report: {', '.join(missing)}")
    print(
        f"approver evidence: {len(APPROVER_TESTS)} test, {len(APPROVER_CASES)} cases contained, "
        "three identities"
    )


EVIDENCE_PREFIX = "DWKP-EVIDENCE "

BROKER_EVIDENCE_PREFIX = "BROKER-EVIDENCE "

# M4b's same-identity suites: the released authority and broker binaries as
# real processes, the private channel, and a scripted hostile peer on each end.
# Every (suite, case) below is printed by exactly one test, after its
# assertions held; a missing one fails the task.
BROKER_CASES = (
    ("broker-fs-read", "fs-read-end-to-end"),
    ("broker-fs-read", "max-bytes-before-effect"),
    ("broker-fs-read", "zero-broker-contact-for-non-effects"),
    ("broker-fs-read", "shipped-pack-denies-unevaluable"),
    ("broker-fs-read", "shipped-pack-reads-with-a-trusted-home"),
    ("broker-fs-read", "shipped-pack-refuses-an-overlapping-home"),
    ("broker-fs-read", "serve-refuses-an-unexaminable-home"),
    ("broker-fs-read", "preview-zero-effect-and-differential"),
    ("broker-fs-read", "broker-down-and-restart"),
    ("broker-fs-read", "no-broker-configured"),
    ("broker-fs-read", "authority-verifies-broker-uid"),
    ("broker-fs-read", "largest-result-one-frame"),
    ("broker-fs-read", "cross-process-toctou"),
    ("broker-fs-read", "authority-restart"),
    ("broker-fs-read", "public-protocol-hostile"),
    ("broker-fs-read", "shared-broker-uid-refused"),
    ("broker-fs-read", "require-approval-not-performed"),
    ("broker-state", "crash-sweep"),
    ("broker-state", "interrupted-once"),
    ("broker-state", "overlong-delivery"),
    ("broker-state", "admission-replay-no-remint"),
    ("broker-state", "no-readable-fd-before-intent"),
    ("broker-state", "open-fails-after-intent-object-changed"),
    ("broker-state", "open-fails-after-intent-object-unreadable"),
    ("broker-state", "m4b-swap-rename"),
    ("broker-state", "m4b-swap-symlink"),
    ("broker-state", "in-place-rewrite"),
    ("broker-state", "hostile-broker-honest"),
    ("broker-state", "hostile-broker-wrongchannel"),
    ("broker-state", "hostile-broker-wronginvocation"),
    ("broker-state", "hostile-broker-toomanybytes"),
    ("broker-state", "hostile-broker-bothresults"),
    ("broker-state", "hostile-broker-garbage"),
    ("broker-state", "hostile-broker-oversizedheader"),
    ("broker-state", "hostile-broker-closeafterauthorisation"),
    ("broker-state", "hostile-broker-stall"),
    ("broker-state", "hostile-broker-nohello"),
    ("broker-state", "hostile-broker-refuse"),
    ("private-protocol", "non-authority-peer"),
    ("private-protocol", "honest-exchange"),
    ("private-protocol", "replay-other-connection"),
    ("private-protocol", "replay-changed-bytes"),
    ("private-protocol", "replay-other-descriptor"),
    ("private-protocol", "replay-after-restart"),
    ("private-protocol", "second-on-same-connection"),
    ("private-protocol", "descriptor-count-and-kind"),
    ("private-protocol", "descriptor-count-refused-closed"),
    ("private-protocol", "read-bound-exact"),
    ("private-protocol", "malformed-authorisations"),
    ("private-protocol", "descriptor-pressure"),
    ("private-protocol", "stalled-peer"),
    ("private-protocol", "refuses-untrusted-configuration"),
    # F-03: the released broker says its effective posture at start.
    ("private-protocol", "effective-posture"),
)

# The three-identity suite: `#[ignore]`d, selected BY NAME, required to run
# every test and report every case -- as FOREIGN_TESTS above.
BROKER_FOREIGN_TESTS = (
    "linux::three_identities_read_only_through_the_checked_descriptor",
    "linux::a_listener_of_another_identity_is_sent_nothing",
    "linux::the_broker_identity_reaches_no_authority_state_and_no_dwkp",
)
BROKER_FOREIGN_CASES = (
    ("broker-foreign", "broker-uid-cannot-open-by-path"),
    ("broker-foreign", "three-identity-fs-read"),
    ("broker-foreign", "runtime-uid-cannot-reach-broker"),
    ("broker-foreign", "authority-verifies-broker-uid"),
    ("broker-foreign", "broker-uid-reaches-no-authority-state"),
    ("broker-foreign", "broker-uid-cannot-speak-dwkp"),
)


FSOP_EVIDENCE_PREFIX = "FSOP-EVIDENCE "

# M4c's same-identity evidence (ADR-0044): the released authority and broker
# end to end for every tool, the in-process race and crash campaigns on the
# real channel, the hostile private-protocol cases for the new operations, and
# the local half of the write permission experiment. Every (suite, case) is
# printed by exactly one test after its assertions held; a missing one -- or
# one whose outcome says it was not exercised -- fails the task.
FSOP_CASES = (
    ("fs-ops", "fs.stat"),
    ("fs-ops", "fs.list"),
    ("fs-ops", "fs.search"),
    ("fs-ops", "fs.write-existing"),
    ("fs-ops", "fs.write-vacant"),
    ("fs-ops", "fs.patch"),
    ("fs-ops", "fs.move"),
    ("fs-ops", "fs.delete"),
    ("fs-ops", "audit-holds-no-content"),
    ("fs-ops", "taint-read-family-only"),
    ("fs-ops", "preview-zero-effect"),
    ("fs-ops", "preview-invoke-differential"),
    ("fs-ops", "obligation-unenforceable"),
    ("fs-ops", "obligation-both-versions"),
    ("fs-ops", "compound-denial"),
    ("fs-ops", "idempotency-key"),
    ("fs-ops", "hardlink-write-patch"),
    ("fs-ops", "hardlink-move-delete"),
    ("fs-ops", "symlink-containment"),
    ("fs-ops", "fs.list-unaddressable"),
    ("fs-ops", "fs.search-bounds"),
    ("fs-ops", "fs.create-scope-semantics"),
    ("fs-ops", "public-versioning"),
    ("fs-ops", "resource-leaks"),
    ("fs-ops", "patch-inline-bound-exceeded"),
    ("fs-ops", "patch-inline-bound-exact"),
    ("fs-ops-state", "R1-write-existing-target-swapped"),
    ("fs-ops-state", "R2-write-vacant-name-occupied"),
    ("fs-ops-state", "R3-move-destination-occupied"),
    ("fs-ops-state", "R4-move-source-swapped"),
    ("fs-ops-state", "R5-delete-target-swapped"),
    ("fs-ops-state", "R6-delete-empty-dir-swapped-for-a-full-one"),
    ("fs-ops-state", "R7-patch-rewritten-in-place"),
    ("fs-ops-state", "R8-target-swapped-for-a-symlink"),
    ("fs-ops-state", "R9-parent-swapped"),
    ("fs-ops-state", "A-write-after-intent"),
    ("fs-ops-state", "B-move-after-open"),
    ("fs-ops-state", "C-delete-after-broker"),
    ("fs-ops-state", "D-patch-after-outcome"),
    ("fs-ops-state", "E-read-after-broker"),
    ("fs-ops-state", "F-write-before-exchange"),
    ("fs-ops-state", "G-write-after-exchange"),
    ("fs-ops-state", "H-patch-after-sync"),
    ("fs-ops-state", "I-create-after-rename"),
    ("fs-ops-state", "J-move-after-rename"),
    ("fs-ops-state", "K-delete-after-stage"),
    ("fs-ops-state", "K2-delete-after-unlink"),
    ("fs-ops-state", "U-restore-failed"),
    ("fs-ops-state", "staging-F-write-before-exchange"),
    ("fs-ops-state", "staging-G-write-after-exchange"),
    ("fs-ops-state", "staging-I-create-after-rename"),
    ("fs-ops-state", "staging-K-delete-after-stage"),
    ("fs-ops-state", "staging-K2-delete-after-unlink"),
    ("fs-ops-state", "staging-S1-replace-before-record"),
    ("fs-ops-state", "staging-S2-patch-before-check"),
    ("fs-ops-state", "staging-S3-create-before-check"),
    ("fs-ops-state", "staging-S4-delete-before-check"),
    ("fs-ops-state", "staging-S5-repeated-crash-injection"),
    ("fs-ops-state", "staging-S6-unrelated-by-spelling"),
    ("fs-ops-state", "staging-R1-root-renamed-and-replaced"),
    ("fs-ops-state", "staging-R2-symlink-at-root-path"),
    ("fs-ops-state", "staging-R3-lookalike-in-replacement-root"),
    ("fs-ops-state", "staging-R4-original-root-renamed-then-restored"),
    ("fs-ops-state", "staging-R5-parent-replaced-beneath-the-root"),
    ("broker-window", "replace-target-swapped-before-check"),
    ("broker-window", "patch-base-rewritten-before-check"),
    ("broker-window", "create-name-taken-before-check"),
    ("broker-window", "move-source-swapped-before-check"),
    ("broker-window", "delete-target-swapped-before-check"),
    ("broker-window", "replace-target-swapped-after-check"),
    ("broker-window", "patch-base-rewritten-after-check"),
    ("broker-window", "create-name-taken-after-check"),
    ("broker-window", "move-source-swapped-after-check"),
    ("broker-window", "move-destination-taken-after-check"),
    ("broker-window", "delete-target-swapped-after-check"),
    ("broker-window", "replace-restore-fails"),
    ("broker-window", "move-restore-fails"),
    ("broker-window", "delete-restore-fails"),
    ("broker-window", "shared-directory"),
    ("broker-window", "reclaim-pre-effect-staging"),
    ("broker-window", "reclaim-post-effect-staging"),
    ("broker-window", "reclaim-by-spelling"),
    ("broker-durability", "A-staging-directory-created"),
    ("broker-durability", "B-record-written"),
    ("broker-durability", "C-new-written"),
    ("broker-durability", "D-exchange-or-rename"),
    ("broker-durability", "E-undo"),
    ("broker-durability", "F-taken-into-staging"),
    ("broker-durability", "G-staging-entries-removed"),
    ("broker-durability", "H-staging-directory-removed"),
    ("patch-frame", "largest-decodable-patch-request"),
    ("patch-frame", "largest-valid-patch-request"),
    ("grant-rehydration", "stored-grant-rehydrated-after-delete"),
    ("grant-rehydration", "admission-replay"),
    ("grant-rehydration", "new-admission-of-deleted-path"),
    ("grant-rehydration", "invoke-on-deleted-path"),
    ("grant-rehydration", "replaced-object-same-path"),
    ("grant-rehydration", "lookups-new-declaration"),
    ("grant-rehydration", "lookups-admission-replay"),
    ("grant-rehydration", "lookups-stored-grant-after-delete"),
    ("grant-rehydration", "lookups-tool-target"),
    ("private-protocol", "v2-write-given-a-file"),
    ("private-protocol", "v2-write-given-an-o-path-directory"),
    ("private-protocol", "v2-write-given-another-directory"),
    ("private-protocol", "v2-write-given-two"),
    ("private-protocol", "v2-move-given-one"),
    ("private-protocol", "v2-stat-given-a-readable-descriptor"),
    ("private-protocol", "v2-patch-given-its-descriptors-reversed"),
    ("private-protocol", "v2-delete-naming-another-object"),
    ("private-protocol", "v2-reclaim-given-a-file"),
    ("private-protocol", "v2-reclaim-given-two"),
    ("private-protocol", "v2-reclaim-given-another-directory"),
    ("private-protocol", "v2-descriptor-roles"),
    ("permission-model", "descriptor-is-not-a-grant"),
    ("permission-model", "lookup-needs-search"),
    ("permission-model", "write-bit-is-the-grant"),
    ("permission-model", "noreplace-exchange-supported"),
)

# The three-identity half: `#[ignore]`d, selected BY NAME, required to run every
# test and report every case.
FSOP_FOREIGN_TESTS = (
    "linux::a_held_directory_is_not_a_right_to_change_its_names",
    "linux::a_write_enabled_workspace_is_changed_by_the_broker_uid_and_only_where_granted",
)
FSOP_FOREIGN_CASES = (
    ("fs-ops-foreign", "observe-through-descriptors-cross-uid"),
    ("fs-ops-foreign", "no-grant-write-existing"),
    ("fs-ops-foreign", "no-grant-write-vacant"),
    ("fs-ops-foreign", "no-grant-move"),
    ("fs-ops-foreign", "no-grant-delete"),
    ("fs-ops-foreign", "descriptor-is-not-a-namespace-grant-cross-uid"),
    ("fs-ops-foreign", "permission-grant"),
    ("fs-ops-foreign", "write-existing-cross-uid"),
    ("fs-ops-foreign", "write-vacant-cross-uid"),
    ("fs-ops-foreign", "patch-move-delete-cross-uid"),
    ("fs-ops-foreign", "outside-the-grant-cross-uid"),
    ("fs-ops-foreign", "group-not-keepable-cross-uid"),
    ("fs-ops-foreign", "grant-is-ambient"),
    ("fs-ops-foreign", "runtime-uid-outside-the-grant"),
)


def task_broker_fs_read_evidence() -> None:
    """M4b's brokered fs.read evidence (ADR-0043); three identities need DW_BROKER_AS, DW_PEER_AS.

    With DW_BROKER_AS (the broker's own user) and DW_PEER_AS (a hostile local
    user, the runtime's position) set, both are proven first -- by numbers,
    distinct from this process, from root and from each other. Then the broker
    binary is built, and the same-identity suites run: the real authority and
    broker end to end, the crash-point sweep, the hostile broker and the
    hostile authority-side peer on the real private channel, and the
    cross-process TOCTOU campaign. Every case must report. Then the
    three-identity suite, selected by name, with the broker started as its own
    user through `sudo -n -u` by the TEST HARNESS -- never by the authority.

    Without both identities that half is NOT EXERCISED and this task fails after
    running everything else. CI's Linux job creates a broker user and provides
    both. Linux only: the channel needs SO_PEERCRED and SCM_RIGHTS.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the private broker channel runs only on Linux (ADR-0043); "
            "use WSL2 on Windows"
        )
    broker_user = os.environ.get("DW_BROKER_AS", "").strip()
    peer_user = os.environ.get("DW_PEER_AS", "").strip()
    identities = bool(broker_user and peer_user)
    if identities:
        _, _, broker_uid = second_identity("DW_BROKER_AS")
        _, _, peer_uid = second_identity("DW_PEER_AS")
        if broker_uid == peer_uid:
            raise TaskError(
                f"DW_BROKER_AS={broker_user} and DW_PEER_AS={peer_user} are both uid {peer_uid}: "
                "the broker and the hostile runtime must be two identities"
            )
    # The authority's suites spawn the broker binary Cargo builds beside it.
    run("cargo", "build", "--locked", "-p", "dwkd-broker")
    authority = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "broker_fs_read",
        "--test",
        "broker_state",
        "--",
        "--nocapture",
    )
    broker = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-broker",
        "--test",
        "private_protocol",
        "--",
        "--nocapture",
    )
    require_broker_evidence(f"{authority}\n{broker}", BROKER_CASES)
    if identities:
        foreign = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "broker_foreign",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            *BROKER_FOREIGN_TESTS,
        )
        require_broker_foreign_evidence(foreign)
    uvrun("dwcheck", "closure", "--report")
    if not identities:
        raise TaskError(
            "NOT EXERCISED: the three-identity half needs DW_BROKER_AS (the broker's own user) "
            "and DW_PEER_AS (a hostile local user), both reachable through `sudo -n -u`; "
            "every same-identity suite above ran"
        )


def _broker_evidence(output: str) -> set[tuple[str, str]]:
    reported: set[tuple[str, str]] = set()
    for line in output.splitlines():
        at = line.find(BROKER_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(BROKER_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not record.get("outcome"):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        reported.add((str(record.get("suite")), str(record.get("case"))))
    return reported


def require_broker_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every (suite, case) must have printed its evidence line."""
    reported = _broker_evidence(output)
    missing = [f"{suite}/{case}" for suite, case in cases if (suite, case) not in reported]
    if missing:
        raise TaskError("broker evidence incomplete, not reported: " + ", ".join(missing))
    print(f"{GREEN}broker evidence: {len(cases)} cases reported{OFF}")


def require_broker_foreign_evidence(output: str) -> None:
    """The three-identity suite counts only if every test ran and every case reported."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(BROKER_FOREIGN_TESTS)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the three-identity suite did not run all of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    require_broker_evidence(output, BROKER_FOREIGN_CASES)


def task_filesystem_operations_evidence() -> None:
    """M4c's filesystem-operation evidence (ADR-0044); three identities and the
    write group need DW_BROKER_AS, DW_PEER_AS and DW_WRITE_GROUP.

    With all three set, the two users are proven first -- by numbers, distinct
    from this process, from root and from each other. Then the broker binary is
    built and the same-identity suites run: every tool end to end through the
    released daemons, previews, compound denials, idempotency keys, hard links,
    symlinks, bounds and leaks; the race campaigns and the crash campaigns
    (authority crash points and debug-broker crash points) on the real channel;
    reclamation against a replaced, renamed or symlinked root; the durability
    order of every namespace change the broker makes (a trace of its system
    calls -- not a power cut); the zero-lookup proof, inside the authority crate
    where its counter lives; the hostile private-protocol cases for the new
    operations; and the local half of the write permission experiment. Every
    case must report. Then the
    three-identity suite, selected by name: the broker as its own user, a
    workspace with no grant (nothing changes, WRITE_DENIED) and one the harness
    grants to DW_WRITE_GROUP (everything changes, only there, and the grant is
    shown to be ambient). The harness applies the grant and prints exactly what
    it granted; the product never does.

    Without the identities and the group that half is NOT EXERCISED and this
    task fails after running everything else. CI's Linux job creates the broker
    user and the group. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the filesystem operations run only on Linux (ADR-0044); "
            "use WSL2 on Windows"
        )
    broker_user = os.environ.get("DW_BROKER_AS", "").strip()
    peer_user = os.environ.get("DW_PEER_AS", "").strip()
    group = os.environ.get("DW_WRITE_GROUP", "").strip()
    identities = bool(broker_user and peer_user and group)
    if identities:
        _, _, broker_uid = second_identity("DW_BROKER_AS")
        _, _, peer_uid = second_identity("DW_PEER_AS")
        if broker_uid == peer_uid:
            raise TaskError(
                f"DW_BROKER_AS={broker_user} and DW_PEER_AS={peer_user} are both uid {peer_uid}: "
                "the broker and the hostile runtime must be two identities"
            )
    # The suites spawn the broker binary Cargo builds beside the authority.
    run("cargo", "build", "--locked", "-p", "dwkd-broker")
    authority = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "broker_fs_ops",
        "--test",
        "fs_ops_state",
        "--test",
        "broker_state",
        "--",
        "--nocapture",
    )
    # The lookup counter exists only in the authority's own unit tests, so
    # the zero-lookup proof runs there (`src/state/lookup_tests.rs`).
    lookups = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "lookup_tests",
        "--",
        "--nocapture",
    )
    frame = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwk-proto",
        "--test",
        "dwkp_v2",
        "--",
        "--nocapture",
    )
    broker = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-broker",
        "--bins",
        "--test",
        "private_protocol",
        "--test",
        "permission_model",
        "--",
        "--nocapture",
    )
    require_fsop_evidence(f"{authority}\n{lookups}\n{frame}\n{broker}", FSOP_CASES)
    if identities:
        foreign = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "fs_ops_foreign",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            *FSOP_FOREIGN_TESTS,
        )
        require_fsop_foreign_evidence(foreign)
    uvrun("dwcheck", "closure", "--report")
    if not identities:
        raise TaskError(
            "NOT EXERCISED: the three-identity half needs DW_BROKER_AS (the broker's own user), "
            "DW_PEER_AS (a hostile local user) and DW_WRITE_GROUP (a group holding the broker's "
            "user and this one); every same-identity suite above ran"
        )


def _fsop_evidence(output: str) -> set[tuple[str, str]]:
    """Every (suite, case) an FSOP-EVIDENCE line reported as exercised."""
    reported: set[tuple[str, str]] = set()
    for line in output.splitlines():
        at = line.find(FSOP_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(FSOP_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not record.get("outcome") or not record.get("suite"):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        if str(record["outcome"]).startswith("not-exercised"):
            continue
        reported.add((str(record["suite"]), str(record.get("case"))))
    return reported


def require_fsop_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every (suite, case) must have printed its evidence line, exercised."""
    reported = _fsop_evidence(output)
    missing = [f"{suite}/{case}" for suite, case in cases if (suite, case) not in reported]
    if missing:
        raise TaskError(
            "filesystem-operation evidence incomplete, not reported: " + ", ".join(missing)
        )
    print(f"{GREEN}filesystem-operation evidence: {len(cases)} cases reported{OFF}")


def require_fsop_foreign_evidence(output: str) -> None:
    """The three-identity suite counts only if every test ran and every case reported."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(FSOP_FOREIGN_TESTS)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the three-identity suite did not run all of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    require_fsop_evidence(output, FSOP_FOREIGN_CASES)


PROC_EVIDENCE_PREFIX = "PROC-EVIDENCE "

# M4d's evidence (ADR-0045). Each (suite, case) is printed by exactly one test,
# after its assertions held; a missing one -- or one whose outcome says it was
# not exercised -- fails the task. The suites, and what they are:
#   process-frame            the private-protocol frames at their bounds;
#   argv-classifier          argv literal, and every argv_safe rule;
#   authority-process        the authority's state machine against a FAKE
#                            broker: decisions, durable order, idempotency,
#                            UNKNOWN, lookups, argv_allowlist, crash windows.
#                            Not process-execution evidence;
#   production-floor         the released daemons: no process can be launched,
#                            the floor at A2, which nothing verifies (M6.6);
#   hygiene-override         real git and python3 undoing the environment form
#                            of workspace_exec_hygiene (why it is denied);
#   broker-process           the REAL broker module and helper starting real
#                            targets: re-proof, races, output, kill, table;
#   broker-private-protocol  the real broker binary over its socket: descriptor
#                            counts, crash points, restart and generations.
PROC_CASES = (
    ("process-frame", "largest-valid-launch-request"),
    ("process-frame", "largest-status-result"),
    ("argv-classifier", "argv-literal-shell-text-is-data"),
    ("argv-classifier", "argv-safe-interpreter"),
    ("argv-classifier", "argv-safe-runner"),
    ("argv-classifier", "argv-safe-exec-style-option"),
    ("argv-classifier", "argv-safe-git-config-alias-external"),
    ("argv-classifier", "argv-safe-cargo-external"),
    ("argv-classifier", "argv-safe-names-a-program"),
    ("authority-process", "new-process-declaration"),
    ("authority-process", "admission-replay"),
    ("authority-process", "stored-process-grant"),
    ("authority-process", "launch-lookup"),
    ("authority-process", "changed-hash"),
    ("authority-process", "deleted-executable"),
    ("authority-process", "preview-zero-effect"),
    ("authority-process", "preview-hash-drift"),
    ("authority-process", "wrong-run-status"),
    ("authority-process", "wrong-run-kill"),
    ("authority-process", "R10-process-handle-substituted"),
    ("authority-process", "R11-process-of-another-run"),
    ("authority-process", "stale-generation"),
    ("authority-process", "argv-allowlist-positive"),
    ("authority-process", "argv-allowlist-negative"),
    ("authority-process", "durable-intent-before-exec"),
    ("authority-process", "status-output-taints"),
    ("authority-process", "status-retry-safe"),
    ("authority-process", "exec-key-reuse"),
    ("authority-process", "kill-key-reuse"),
    ("authority-process", "launch-unconfirmed"),
    ("authority-process", "kill-unconfirmed"),
    ("authority-process", "launch-refused"),
    ("authority-process", "restart-open-launch"),
    ("authority-process", "restart-running-process"),
    ("authority-process", "production-floor-opted-out"),
    ("authority-process", "production-floor-opted-in"),
    ("authority-process", "no-capability"),
    ("authority-process", "inspect-gate"),
    ("authority-process", "signal-gate"),
    ("authority-process", "policy-deny"),
    ("authority-process", "policy-approval"),
    ("authority-process", "network-deny-obligation"),
    ("authority-process", "workspace-exec-hygiene-obligation"),
    ("authority-process", "max-output-bytes-1024"),
    ("authority-process", "crash-E1-before-intent"),
    ("authority-process", "crash-E2-after-intent"),
    ("authority-process", "crash-E3-broker-accepted-then-lost"),
    ("authority-process", "crash-E4-helper-created-broker-lost"),
    ("authority-process", "crash-E5-before-target-exec"),
    ("authority-process", "crash-E6-exec-handshake-lost"),
    ("authority-process", "crash-E7-result-before-outcome"),
    ("authority-process", "crash-E8-outcome-before-response"),
    ("authority-process", "crash-K1-before-intent"),
    ("authority-process", "crash-K2-after-intent"),
    ("authority-process", "crash-K3-broker-accepted-then-lost"),
    ("authority-process", "crash-K4-before-signal-broker-lost"),
    ("authority-process", "crash-K5-signal-may-have-happened"),
    ("authority-process", "crash-K6-result-before-outcome"),
    ("authority-process", "crash-S1-after-validation"),
    ("authority-process", "crash-S2-broker-inspection-lost"),
    ("authority-process", "crash-S3-result-before-outcome"),
    # F-01's host launch, printed since F-01 and required since M6.6, when
    # the parser began refusing a case in no inventory.
    ("authority-process", "f01-host-launch-marks-and-reads-external"),
    # M6.6 (ADR-0086): the floor is the A2 decision; the fixture is exact.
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
    ("production-floor", "released-opted-out"),
    ("production-floor", "released-opted-in"),
    ("production-floor", "released-preview"),
    ("production-floor", "released-status-kill-no-process"),
    ("production-floor", "shipped-balanced"),
    ("production-floor", "shipped-power"),
    ("production-floor", "shipped-safe"),
    ("production-floor", "released-host-a2-unavailable"),
    ("production-floor", "released-require-approval-asks-nothing"),
    ("production-floor", "released-budget-authorises-nothing"),
    ("production-floor", "runtime-assurance-claim-refused"),
    ("production-floor", "released-restart-replay-denied"),
    ("hygiene-override", "git-repository-hook-despite-env"),
    ("hygiene-override", "git-argv-config-runs-a-command"),
    ("hygiene-override", "python-argv-restores-cwd-import"),
    ("broker-process", "argv-literal"),
    ("broker-process", "env-built-from-nothing"),
    ("broker-process", "rlimits-applied"),
    ("broker-process", "fd-hygiene-target"),
    ("broker-process", "stdin"),
    ("broker-process", "no-new-privs"),
    ("broker-process", "digest-mismatch"),
    ("broker-process", "rewritten-after-hash"),
    ("broker-process", "truncated-after-hash"),
    ("broker-process", "group-writable"),
    ("broker-process", "setuid"),
    ("broker-process", "script"),
    ("broker-process", "foreign-owner"),
    ("broker-process", "path-replaced-after-handoff"),
    ("broker-process", "R1-executable-path-replaced"),
    ("broker-process", "R2-executable-renamed"),
    ("broker-process", "R3-executable-deleted"),
    ("broker-process", "R4-executable-rewritten-in-place"),
    ("broker-process", "R5-executable-truncated"),
    ("broker-process", "R6-executable-chmod"),
    ("broker-process", "cwd-replaced-after-handoff"),
    ("broker-process", "R7-cwd-path-replaced"),
    ("broker-process", "descriptors-reversed"),
    ("broker-process", "executable-identity-mismatch"),
    ("broker-process", "R8-executable-descriptor-substituted"),
    ("broker-process", "cwd-not-a-directory"),
    ("broker-process", "cwd-identity-mismatch"),
    ("broker-process", "R9-cwd-descriptor-substituted"),
    ("broker-process", "executable-o-path"),
    ("broker-process", "inherited-descriptor"),
    ("broker-process", "exec-failure"),
    ("broker-process", "leak-24-launches"),
    ("broker-process", "status-running"),
    ("broker-process", "kill-signals-process-and-group"),
    ("broker-process", "kill-after-exit"),
    ("broker-process", "wall-clock"),
    ("broker-process", "stale-generation"),
    ("broker-process", "R12-broker-generation-stale"),
    ("broker-process", "unknown-handle"),
    ("broker-process", "handle-reuse"),
    ("broker-process", "helper-direct-invocation"),
    ("broker-process", "output-none"),
    ("broker-process", "output-stdout-only"),
    ("broker-process", "output-stderr-only"),
    ("broker-process", "output-binary"),
    ("broker-process", "output-exact-cap"),
    ("broker-process", "output-cap-plus-one"),
    ("broker-process", "output-close-stdout-early"),
    ("broker-process", "output-write-then-sleep"),
    ("broker-process", "output-12MiB-both-streams"),
    ("broker-process", "table-bound"),
    ("broker-private-protocol", "launch-none-descriptors"),
    ("broker-private-protocol", "launch-one-descriptors"),
    ("broker-private-protocol", "launch-two-descriptors"),
    ("broker-private-protocol", "launch-three-descriptors"),
    ("broker-private-protocol", "launch-descriptors-reversed"),
    ("broker-private-protocol", "status-kill-with-descriptor"),
    ("broker-private-protocol", "stale-generation"),
    ("broker-private-protocol", "kill-then-status"),
    ("broker-private-protocol", "environment-not-inherited"),
    ("broker-private-protocol", "broker-restart-orphans"),
    ("broker-private-protocol", "broker-restart-generation"),
    ("broker-private-protocol", "crash-process_before_helper"),
    ("broker-private-protocol", "crash-process_helper_spawned"),
    ("broker-private-protocol", "crash-process_helper_before_exec"),
    ("broker-private-protocol", "crash-process_exec_confirmed"),
)

# M6.6 (ADR-0086): each production-floor case's and each host-floor case's
# outcome, exactly. A denial is never reported as a launch, an A1 approval
# never as an A2 one, a preview never as an authorisation, and no line claims
# a level, a launch or a confinement that was not shown.
PROC_PINNED_OUTCOMES: dict[tuple[str, str], str] = {
    ("production-floor", "released-opted-out"): "HOST_EXECUTION_DISABLED",
    ("production-floor", "released-opted-in"): "APPROVAL_REQUIRED",
    ("production-floor", "released-preview"): "APPROVAL_REQUIRED-no-rows",
    ("production-floor", "released-status-kill-no-process"): "UNKNOWN_PROCESS",
    ("production-floor", "shipped-balanced"): (
        "HOST_EXECUTION_DISABLED:deny-host-exec-unless-opted-in"
    ),
    ("production-floor", "shipped-power"): "DENIED_BY_RULE:deny-approval-needed-when-unattended",
    ("production-floor", "shipped-safe"): "DENIED_BY_RULE:deny-all-execution",
    ("production-floor", "released-host-a2-unavailable"): (
        "APPROVAL_REQUIRED:ASSURANCE_UNAVAILABLE:A2"
    ),
    ("production-floor", "released-require-approval-asks-nothing"): (
        "APPROVAL_REQUIRED:no-request:approver-attached"
    ),
    ("production-floor", "released-budget-authorises-nothing"): "root-held:zero-spend",
    ("production-floor", "runtime-assurance-claim-refused"): "strict-decoder-refuses",
    ("production-floor", "released-restart-replay-denied"): "APPROVAL_REQUIRED:no-rows",
    ("authority-process", "production-floor-opted-out"): "HOST_EXECUTION_DISABLED-zero-broker",
    ("authority-process", "production-floor-opted-in"): "APPROVAL_REQUIRED-zero-broker",
    ("authority-process", "m6-6-host-launch-needs-a2"): "ASSURANCE_UNAVAILABLE",
    ("authority-process", "m6-6-preview-is-no-approval"): "ASSURANCE_UNAVAILABLE-no-rows",
    ("authority-process", "m6-6-denial-leaves-nothing"): "zero-broker-zero-rows",
    ("authority-process", "m6-6-stored-a1-approval"): "ignored-unspent",
    ("authority-process", "m6-6-stored-a2-label"): "ignored-unspent",
    ("authority-process", "m6-6-fixture-exact-argv"): "other-argv-ASSURANCE_UNAVAILABLE",
    ("authority-process", "m6-6-fixture-exact-executable"): (
        "other-executable-ASSURANCE_UNAVAILABLE"
    ),
    ("authority-process", "m6-6-fixture-scoped"): "cleared-on-return-and-panic",
    ("authority-process", "m6-6-executable-drift"): "new-bytes-ASSURANCE_UNAVAILABLE",
    ("authority-process", "m6-6-fixture-below-the-gates"): "opt-in-and-policy-first",
    ("authority-process", "m6-6-genuine-a1-approval-not-host"): (
        "host-ASSURANCE_UNAVAILABLE-a1-unspent-then-spent-in-sandbox"
    ),
}

# The three-identity half: `#[ignore]`d, selected BY NAME, required to run every
# test and report every case, each line carrying the three numeric uids.
PROC_FOREIGN_TESTS = ("linux::the_broker_identity_executes_a_descriptor_it_cannot_reach_by_name",)
PROC_FOREIGN_CASES = (
    ("process-foreign", "broker-uid-cannot-name-the-executable"),
    ("process-foreign", "descriptor-bound-exec-cross-uid"),
    ("process-foreign", "path-replaced-after-handoff-cross-uid"),
    ("process-foreign", "runtime-uid-cannot-launch"),
    ("process-foreign", "runtime-uid-cannot-status-or-kill"),
    ("process-foreign", "runtime-uid-helper-does-nothing"),
)


def task_process_broker_evidence() -> None:
    """M4d's process-execution evidence (ADR-0045); the three-identity half needs
    DW_BROKER_AS and DW_PEER_AS.

    With both set, the two users are proven first -- by numbers, distinct from
    this process, from root and from each other. Then the broker binary is
    built and the same-identity suites run: the private-protocol frames at
    their bounds; the argv classifier; the authority's process state machine
    against a fake broker (decisions, durable order, idempotency, UNKNOWN,
    lookups, crash windows -- labelled as such, never counted as execution);
    the released daemons, which launch nothing; the hygiene override attacks
    with the real git and python3; the real broker module and launch helper
    starting real targets (re-proof, the race campaign, output, kill, the
    table); and the real broker binary over its socket (descriptor counts,
    crash points, restart). Every case must report, every suite must have run
    at least one test. Then the three-identity suite, selected by name: the
    broker as its own user executes a descriptor it cannot reach by name, and
    a hostile runtime user gets nothing from its socket or its helper.

    Without the identities that half is NOT EXERCISED and this task fails after
    running everything else. CI's Linux job creates the broker user. Linux
    only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: process execution runs only on Linux (ADR-0045); use WSL2 on Windows"
        )
    broker_user = os.environ.get("DW_BROKER_AS", "").strip()
    peer_user = os.environ.get("DW_PEER_AS", "").strip()
    identities = bool(broker_user and peer_user)
    if identities:
        _, _, broker_uid = second_identity("DW_BROKER_AS")
        _, _, peer_uid = second_identity("DW_PEER_AS")
        if broker_uid == peer_uid:
            raise TaskError(
                f"DW_BROKER_AS={broker_user} and DW_PEER_AS={peer_user} are both uid {peer_uid}: "
                "the broker and the hostile runtime must be two identities"
            )
    # The suites spawn the broker binary Cargo builds beside the authority.
    run("cargo", "build", "--locked", "-p", "dwkd-broker")
    suites = [
        run_captured(
            "cargo", "test", "--locked", "-p", "dwk-proto", "--test", "dwkp_v3", "--", "--nocapture"
        ),
        # The lookup counter and the fake broker exist only in the authority's
        # own unit tests, so the state machine and the classifier run there.
        # M6.6: and the registry's test that a genuine A1 approval is never a
        # host approval, on the same fake broker.
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--lib",
            "--",
            "--nocapture",
            "state::process",
            "state::workload_route::tests::approval::m6_6_",
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--lib",
            "resource::exec",
            "--",
            "--nocapture",
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "process_production",
            "--test",
            "hygiene_override",
            "--",
            "--nocapture",
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--bins",
            "--test",
            "private_protocol",
            "--",
            "--nocapture",
        ),
    ]
    for output in suites:
        require_tests_ran(output)
    require_proc_evidence("\n".join(suites), PROC_CASES)
    if identities:
        foreign = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "process_foreign",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            *PROC_FOREIGN_TESTS,
        )
        require_proc_foreign_evidence(foreign)
    uvrun("dwcheck", "closure", "--report")
    if not identities:
        raise TaskError(
            "NOT EXERCISED: the three-identity half needs DW_BROKER_AS (the broker's own user) "
            "and DW_PEER_AS (a hostile local user); every same-identity suite above ran"
        )


SECRET_EVIDENCE_PREFIX = "SECRET-EVIDENCE "  # noqa: S105 - a log prefix, not a credential

# M4e's evidence (ADR-0046). Each (suite, case) is printed by exactly one test,
# after its assertions held; a missing one -- or one whose outcome says it was
# not exercised -- fails the task. The suites, and what they are:
#   secret-metadata            the operator's metadata grammar: deferred
#                              backends, mode D unreachable, header and
#                              environment names refused, origin binding;
#   secret-backend             the REAL kernel keyring and REAL age files, and
#                              every hostile store;
#   secret-redaction           exact-value and known-shape redaction, the
#                              documented limitations, the scan bound;
#   authority-secret-pipeline  the authority's mode A state machine against a
#                              FAKE broker (backend reads counted, durable order,
#                              gates, revisions, R1-R10 crash windows) and the
#                              process-output return path. Not transport
#                              evidence;
#   broker-secret-primitives   the REAL broker binary: the one-shot descriptor,
#                              every hostile descriptor and message, the mode
#                              B/C injection primitive, output redaction while
#                              drained, residue, the production hardening;
#   authority-secret           the REAL daemons and a separate runtime process:
#                              return-path redaction, the runtime's address
#                              space, mode A through the real broker, residue,
#                              durable state, audit, logs.
SECRET_CASES = (
    ("secret-metadata", "header-crlf"),
    ("secret-metadata", "env-control-variable"),
    ("secret-metadata", "mode-fields"),
    ("secret-metadata", "origin-binding"),
    ("secret-metadata", "handle-grammar"),
    ("secret-metadata", "unknown-member"),
    ("secret-metadata", "env-backend"),
    ("secret-metadata", "exec-backend"),
    ("secret-metadata", "mode-d-plaintext-to-model"),
    ("secret-backend", "keyring-round-trip"),
    ("secret-backend", "keyring-item-missing"),
    ("secret-backend", "keyring-oversized-refused-by-kernel"),
    ("secret-backend", "keyring-removed-fails-closed"),
    ("secret-backend", "keyring-provisioning-mask"),
    ("secret-backend", "keyring-owner-bits-suffice"),
    ("secret-backend", "keyring-owner-view-only"),
    ("secret-backend", "keyring-default-mask-unpossessed"),
    ("secret-backend", "keyring-owner-read-missing-unpossessed"),
    ("secret-backend", "age-decrypt"),
    ("secret-backend", "age-no-identity"),
    ("secret-backend", "age-store-readable-by-others"),
    ("secret-backend", "age-store-foreign-owner"),
    ("secret-backend", "age-store-symlink"),
    ("secret-backend", "age-truncated"),
    ("secret-backend", "age-garbage"),
    ("secret-backend", "age-oversized-file"),
    ("secret-backend", "age-oversized-plaintext"),
    ("secret-backend", "age-missing"),
    ("secret-backend", "age-wrong-identity"),
    ("secret-backend", "age-scrypt-passphrase"),
    ("secret-redaction", "exact-value"),
    ("secret-redaction", "transformed-hex"),
    ("secret-redaction", "transformed-reversed"),
    ("secret-redaction", "transformed-split"),
    ("secret-redaction", "short-value-not-indexed"),
    ("secret-redaction", "overlap-precedence"),
    ("secret-redaction", "shape-github"),
    ("secret-redaction", "shape-openai"),
    ("secret-redaction", "shape-slack"),
    ("secret-redaction", "shape-aws"),
    ("secret-redaction", "shape-jwt"),
    ("secret-redaction", "shape-pem-private-key"),
    ("secret-redaction", "shape-bearer"),
    ("secret-redaction", "shape-connection-string"),
    ("secret-redaction", "shape-keyword"),
    ("secret-redaction", "shape-near-misses"),
    ("secret-redaction", "offset-sweep-64KiB"),
    ("secret-redaction", "bound-64-secrets-256KiB"),
    ("authority-secret-pipeline", "stored-grant-replaced"),
    ("authority-secret-pipeline", "stored-grant-revoked"),
    ("authority-secret-pipeline", "stored-grant-removed"),
    ("authority-secret-pipeline", "admission-new-declaration"),
    ("authority-secret-pipeline", "admission-unconfigured-or-revoked"),
    ("authority-secret-pipeline", "admission-replay"),
    ("authority-secret-pipeline", "backend-item-missing-after-intent"),
    ("authority-secret-pipeline", "header-breaking-value"),
    ("authority-secret-pipeline", "origin-suffix-attack"),
    ("authority-secret-pipeline", "origin-prefix-attack"),
    ("authority-secret-pipeline", "origin-parent-domain"),
    ("authority-secret-pipeline", "origin-wrong-port"),
    ("authority-secret-pipeline", "origin-userinfo"),
    ("authority-secret-pipeline", "mode-downgrade-fd-only-to-egress"),
    ("authority-secret-pipeline", "not-configured"),
    ("authority-secret-pipeline", "revoked"),
    ("authority-secret-pipeline", "capability-gate"),
    ("authority-secret-pipeline", "broker-refused"),
    ("authority-secret-pipeline", "broker-unreachable-before-send"),
    ("authority-secret-pipeline", "broker-lost-after-send"),
    ("authority-secret-pipeline", "broker-wrong-answer"),
    ("authority-secret-pipeline", "use-count-only-injected"),
    ("authority-secret-pipeline", "intent-durable-before-read"),
    ("authority-secret-pipeline", "one-backend-read"),
    ("authority-secret-pipeline", "one-shot-handoff"),
    ("authority-secret-pipeline", "replay"),
    ("authority-secret-pipeline", "use-count"),
    ("authority-secret-pipeline", "durable-state"),
    ("authority-secret-pipeline", "crash-R1-before-metadata"),
    ("authority-secret-pipeline", "process-stdout-live-value"),
    ("authority-secret-pipeline", "process-stderr-live-value"),
    ("authority-secret-pipeline", "audit-redaction-hit-no-bytes"),
    ("authority-secret-pipeline", "policy-gate"),
    ("authority-secret-pipeline", "obligation-unenforceable"),
    ("authority-secret-pipeline", "crash-R9-output-before-redaction"),
    ("authority-secret-pipeline", "crash-R2-after-metadata"),
    ("authority-secret-pipeline", "crash-R3-after-intent"),
    ("authority-secret-pipeline", "crash-R4-backend-returned"),
    ("authority-secret-pipeline", "crash-R5-redaction-registered"),
    ("authority-secret-pipeline", "crash-R6-descriptor-created"),
    ("authority-secret-pipeline", "crash-R8-broker-may-have-consumed"),
    ("authority-secret-pipeline", "crash-R10-outcome-before-durable"),
    ("authority-secret-pipeline", "crash-S9-durable-before-response"),
    ("broker-secret-primitives", "broker-rlimit-core"),
    ("broker-secret-primitives", "broker-not-dumpable"),
    ("broker-secret-primitives", "crash-r7-broker-after-read"),
    ("broker-secret-primitives", "egress-render-one-descriptor"),
    ("broker-secret-primitives", "egress-descriptor-reused-after-consumption"),
    ("broker-secret-primitives", "egress-replay-new-connection"),
    ("broker-secret-primitives", "egress-broker-residue"),
    ("broker-secret-primitives", "egress-hostile-missing"),
    ("broker-secret-primitives", "egress-hostile-extra"),
    ("broker-secret-primitives", "egress-hostile-directory"),
    ("broker-secret-primitives", "egress-hostile-regular-file"),
    ("broker-secret-primitives", "egress-hostile-writable"),
    ("broker-secret-primitives", "egress-hostile-stalled-writer-open"),
    ("broker-secret-primitives", "egress-hostile-zero-length"),
    ("broker-secret-primitives", "egress-hostile-oversized"),
    ("broker-secret-primitives", "egress-hostile-carriage-return"),
    ("broker-secret-primitives", "egress-hostile-line-feed"),
    ("broker-secret-primitives", "egress-hostile-nul"),
    ("broker-secret-primitives", "egress-malformed-old-private-version"),
    ("broker-secret-primitives", "egress-malformed-unknown-kind"),
    ("broker-secret-primitives", "egress-malformed-header-with-space"),
    ("broker-secret-primitives", "egress-malformed-value-field"),
    ("broker-secret-primitives", "egress-malformed-mode-field"),
    ("broker-secret-primitives", "spawn-missing-secret-descriptor"),
    ("broker-secret-primitives", "spawn-descriptors-reversed"),
    ("broker-secret-primitives", "egress-authority-disconnects"),
    ("broker-secret-primitives", "spawn-env-nul"),
    ("broker-secret-primitives", "spawn-env-ld-preload"),
    ("broker-secret-primitives", "mode-b-target-environment-only"),
    ("broker-secret-primitives", "mode-b-echo-redacted-across-writes"),
    ("broker-secret-primitives", "mode-c-target-fd3"),
    ("broker-secret-primitives", "mode-c-grandchild-inheritance"),
    ("broker-secret-primitives", "mode-c-echo-redacted-while-drained"),
    ("broker-secret-primitives", "mode-c-residue"),
    ("broker-secret-primitives", "mode-b-residue"),
    # A file's bytes, read through fs.read, are gone from the broker once the
    # exchange has closed: heap- and mapping-sized bounds, and repeated reads.
    ("broker-secret-primitives", "fs-read-residue-bound-64"),
    ("broker-secret-primitives", "fs-read-residue-bound-4096"),
    ("broker-secret-primitives", "fs-read-residue-bound-65536"),
    ("broker-secret-primitives", "fs-read-residue-bound-100000"),
    ("broker-secret-primitives", "fs-read-residue-bound-131072"),
    ("broker-secret-primitives", "fs-read-residue-bound-262144"),
    ("broker-secret-primitives", "fs-read-residue-repeated"),
    ("authority-secret", "authority-rlimit-core"),
    ("authority-secret", "authority-not-dumpable"),
    ("authority-secret", "mode-a-real-broker"),
    ("authority-secret", "mode-a-one-shot"),
    ("authority-secret", "mode-a-authority-residue"),
    ("authority-secret", "mode-a-broker-residue"),
    ("authority-secret", "mode-a-durable-state-scan"),
    # M5c D11 (ADR-0050 §§8, 20): an echoed credential, by the way it comes
    # back -- the runtime's answer, the authority's process and the broker's
    # own encoding clean (asserted); the broker's library buffers measured.
    *(
        ("authority-secret", f"mode-a-echo-{kind}{path}")
        for path in (
            "body",
            "chunked-body",
            "straddling-the-bound",
            "past-the-bound",
            "kept-header",
            "dropped-header",
            "location",
            "malformed",
            "truncated",
        )
        for kind in ("", "broker-library-residue-")
    ),
    ("authority-secret", "mode-a-echo-audited"),
    ("authority-secret", "mode-a-echo-durable-state-scan"),
    ("authority-secret", "return-path-fs-read-live-value"),
    ("authority-secret", "return-path-binary-around-value"),
    ("authority-secret", "return-path-across-read-boundary"),
    ("authority-secret", "return-path-shape-github"),
    ("authority-secret", "return-path-shape-openai"),
    ("authority-secret", "return-path-shape-slack"),
    ("authority-secret", "return-path-shape-aws"),
    ("authority-secret", "return-path-shape-jwt"),
    ("authority-secret", "return-path-shape-pem_private_key"),
    ("authority-secret", "return-path-shape-connection_string"),
    ("authority-secret", "return-path-shape-keyword"),
    ("authority-secret", "return-path-transformed-value"),
    ("authority-secret", "runtime-address-space"),
    ("authority-secret", "authority-residue-after-redaction"),
    ("authority-secret", "broker-residue-after-fs-read"),
    ("authority-secret", "audit-redaction-hit"),
    ("authority-secret", "daemon-logs-scan"),
    ("authority-secret", "durable-state-scan"),
)

# The three-identity half and the core-dump contract: `#[ignore]`d, selected
# BY NAME, required to run every test and report every case.
SECRET_FOREIGN_TESTS = (
    "linux::three_identities_keep_the_value_from_the_broker_store_and_the_runtime",
    "linux::a_crashing_hardened_daemon_writes_no_core_where_a_dumpable_process_does",
)
SECRET_FOREIGN_CASES = (
    ("authority-secret", "broker-uid-cannot-read-metadata"),
    ("authority-secret", "broker-uid-cannot-read-age-store"),
    ("authority-secret", "broker-uid-keyring-has-no-value"),
    ("authority-secret", "broker-uid-cannot-read-the-key-by-serial"),
    ("authority-secret", "runtime-uid-cannot-read-metadata"),
    ("authority-secret", "runtime-uid-cannot-read-age-store"),
    ("authority-secret", "runtime-uid-keyring-has-no-value"),
    ("authority-secret", "runtime-uid-cannot-read-the-key-by-serial"),
    ("authority-secret", "runtime-uid-receives-placeholder"),
    ("authority-secret", "runtime-memory-root-scan"),
    ("authority-secret", "authority-memory-root-scan"),
    ("authority-secret", "broker-memory-root-scan"),
    ("authority-secret", "runtime-uid-cannot-reach-broker"),
    ("authority-secret", "core-dump-control"),
    ("authority-secret", "core-dump-hardened-broker-and-authority"),
)


def task_secret_broker_evidence() -> None:
    """M4e's secret evidence (ADR-0046); the three-identity half needs
    DW_BROKER_AS and DW_PEER_AS, and the core-dump contract DW_M4E_CORE_EVIDENCE=1.

    The same-identity suites run first: the public protocol corpus (no member
    for secret material), private protocol version 4, the metadata grammar,
    the real keyring and age backends, redaction, the authority's mode A state
    machine against a fake broker (labelled so), the broker's own secret unit
    tests, the real broker binary's secret primitives, and the real daemons
    with a separate runtime process. Every case must report; every suite must
    have run at least one test. The authority's suites run in a fresh session
    keyring (`fresh_session_keyring`): like a service, or a CI runner, they
    possess no user keyring, so a keychain key is read with its owner's bits
    alone -- the provisioning contract -- on every machine, and the cases that
    only a non-possessing process can observe always run. Then, selected by name, three genuine
    identities -- the store and keyring closed to the broker's and the
    runtime's uids, the runtime's placeholder, root reading the hardened
    daemons' and the runtime's memory -- and the core-dump contract, which
    changes kernel.core_pattern for its duration and so runs only where
    DW_M4E_CORE_EVIDENCE=1 says it may.

    Without the identities, or without the core opt-in, that half is NOT
    EXERCISED and this task fails after running everything else. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the secret evidence runs only on Linux (ADR-0046); use WSL2 on Windows"
        )
    # Mode A's consumer is net.http (ADR-0050 §8): its cases need the same
    # local HTTPS origins as the net.http evidence.
    missing = unusable_tool()
    if missing is not None:
        raise TaskError(
            f"NOT EXERCISED: mode A's consumer needs bash, openssl and python3: {missing}"
        )
    broker_user = os.environ.get("DW_BROKER_AS", "").strip()
    peer_user = os.environ.get("DW_PEER_AS", "").strip()
    core = os.environ.get("DW_M4E_CORE_EVIDENCE", "").strip() == "1"
    identities = bool(broker_user and peer_user)
    if identities:
        _, _, broker_uid = second_identity("DW_BROKER_AS")
        _, _, peer_uid = second_identity("DW_PEER_AS")
        if broker_uid == peer_uid:
            raise TaskError(
                f"DW_BROKER_AS={broker_user} and DW_PEER_AS={peer_user} are both uid {peer_uid}: "
                "the broker and the hostile runtime must be two identities"
            )
    run("cargo", "build", "--locked", "-p", "dwkd-broker")
    # The public protocol corpus: no member for secret material. A failure
    # stops the task here (`uvrun` raises).
    uvrun("pytest", "-q", "-p", "no:cacheprovider", "tests/protocol/test_no_secret_value_fields.py")
    suites = [
        run_captured(
            "cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "secret", "--", "--nocapture"
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--lib",
            "secret::",
            "--",
            "--nocapture",
            fresh_keyring=True,
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--lib",
            "state::secret_use",
            "--",
            "--nocapture",
            fresh_keyring=True,
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--bins",
            "secret",
            "--",
            "--nocapture",
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--test",
            "secret_primitives",
            "--",
            "--nocapture",
        ),
        run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "secret_evidence",
            "--",
            "--nocapture",
            "--test-threads=1",
            fresh_keyring=True,
        ),
    ]
    for output in suites:
        require_tests_ran(output)
    require_secret_evidence("\n".join(suites), SECRET_CASES)
    if identities and core:
        foreign = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "secret_evidence",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *SECRET_FOREIGN_TESTS,
            fresh_keyring=True,
        )
        summaries = [line for line in foreign.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(SECRET_FOREIGN_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"the three-identity secret suite did not run all of its tests: expected "
                f"`{expected}`, got {summaries or 'no summary'}"
            )
        require_secret_evidence(foreign, SECRET_FOREIGN_CASES)
    uvrun("dwcheck", "closure", "--report")
    if not (identities and core):
        raise TaskError(
            "NOT EXERCISED: the three-identity half needs DW_BROKER_AS (the broker's own user) and "
            "DW_PEER_AS (a hostile local user), and the core-dump contract DW_M4E_CORE_EVIDENCE=1 "
            "(it changes kernel.core_pattern); every same-identity suite above ran"
        )


def require_secret_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every (suite, case) must have printed its SECRET-EVIDENCE line, exercised."""
    if not cases:
        raise TaskError("secret evidence: zero cases required")
    reported: set[tuple[str, str]] = set()
    for line in output.splitlines():
        at = line.find(SECRET_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(SECRET_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not record.get("outcome") or not record.get("suite"):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        if str(record["outcome"]).lower().startswith("not-exercised"):
            continue
        reported.add((str(record["suite"]), str(record.get("case"))))
    if not reported:
        raise TaskError("secret evidence: zero cases reported")
    missing = [f"{suite}/{case}" for suite, case in cases if (suite, case) not in reported]
    if missing:
        raise TaskError(
            f"{len(missing)} secret evidence case(s) did not report: " + ", ".join(missing[:40])
        )


def require_tests_ran(output: str) -> None:
    """Every `test result:` line passed, and at least one test ran in all."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    passed = 0
    for summary in summaries:
        match = re.match(r"test result: ok\. (\d+) passed; 0 failed;", summary)
        if match is None:
            raise TaskError(f"a suite did not pass: {summary}")
        passed += int(match.group(1))
    if passed == 0:
        raise TaskError(f"a suite ran zero tests: {summaries or 'no summary'}")


# --- M5a: the sandbox foundation (ADR-0047) ---------------------------------

SANDBOX_EVIDENCE_PREFIX = "SANDBOX-EVIDENCE "

# M5e.2 (R2, R3): the broker's own host judgement and decision, in process --
# one nonconforming record at a time under each topology, each refused. Never
# a container's measurement: the real weakened containers of M5a are
# NO_NETWORK's, and no weakened PROXY_ONLY container is built here.
ASSURANCE_EVIDENCE_PREFIX = "ASSURANCE-EVIDENCE "
BROKER_ASSURANCE_TEST = (
    "sandbox::inspect::tests::"
    "every_hard_rule_is_refused_in_proxy_only_and_host_uts_in_both_topologies"
)
BROKER_ASSURANCE_CASES = tuple(
    ("broker-assurance", case)
    for case in (
        "no-network-conforming-kept",
        "proxy-only-conforming-kept",
        "no-network-weakened-host-uts-refused",
        "proxy-only-weakened-host-uts-refused",
        "proxy-only-weakened-writable-root-refused",
        "proxy-only-weakened-root-user-refused",
        "proxy-only-weakened-privileged-refused",
        "proxy-only-weakened-capability-added-refused",
        "proxy-only-weakened-no-new-privileges-disabled-refused",
        "proxy-only-weakened-seccomp-unconfined-refused",
        # ADR-0057 §3, U4: the runtime's default profile, as the real
        # NO_NETWORK case leaves it; and the swap limit, alone and with the
        # pids limit as that case lifts both.
        "proxy-only-weakened-seccomp-default-profile-refused",
        "proxy-only-weakened-host-pid-refused",
        "proxy-only-weakened-host-ipc-refused",
        "proxy-only-weakened-host-network-refused",
        "proxy-only-weakened-mutable-image-tag-refused",
        "proxy-only-weakened-runtime-socket-mounted-refused",
        "proxy-only-weakened-extra-device-refused",
        "proxy-only-weakened-resource-limits-dropped-refused",
        "proxy-only-weakened-swap-limit-lifted-refused",
        "proxy-only-weakened-pids-and-swap-limits-lifted-refused",
    )
)
# M5e.2 (R3) against a real runtime's own record: the egress evidence keeps
# the record the runtime holds of a real PROXY_ONLY environment the broker
# prepared and measured clean (`DW_CAPTURED_RECORD_DIR`), then the broker's
# production judgement keeps it and refuses each hard rule broken in it, in
# process. Still `in-process`: the runtime never ran a weakened record, and
# no weakened PROXY_ONLY container is built.
CAPTURED_ASSURANCE_TEST = (
    "sandbox::inspect::tests::"
    "a_real_proxy_only_record_is_kept_and_each_hard_rule_broken_in_it_refused"
)
# The fixed directory the test reads, emptied before and after: the
# broker's source reads no variable (TX042), so its path is the crate's own.
CAPTURED_RECORD_DIR = ROOT / "target" / "m5e-captured-proxy-only"
CAPTURED_ASSURANCE_CASES = tuple(
    ("broker-assurance", f"captured-{case}")
    for _, case in (
        *(c for c in BROKER_ASSURANCE_CASES if c[1].startswith("proxy-only-")),
        ("broker-assurance", "proxy-only-weakened-task-backstop-at-256-refused"),
    )
)

# A convenience alias for the evidence image, and nothing more: every decision
# and every record binds the image's content identity, and the one test that
# names this tag does so to show that a container created from a tag is caught.
SANDBOX_IMAGE_TAG = "direwolf/sandbox-evidence:m5a"

# The broker and authority suites that need a real OCI runtime. Each is
# `#[ignore]`d, selected here by name, and required to run every test.
SANDBOX_BROKER_TESTS = (
    "linux::the_strict_profile_measures_clean_from_both_vantages_and_is_destroyed_exactly",
    "linux::every_weakened_profile_is_detected",
    "linux::a_tampered_probe_is_never_believed_and_never_leaves_a_container",
    "linux::foreign_containers_survive_listing_measurement_and_destruction",
    "linux::drift_is_measured_from_both_vantages",
    "linux::temporary_state_does_not_persist_and_two_runs_are_isolated",
    "linux::exit_semantics_distinguish_stopped_gone_unreachable_and_unavailable",
    "linux::a_broker_crash_after_creation_leaves_only_a_labelled_reapable_container",
    "linux::resource_limits_hold_under_bounded_pressure",
    "linux::latency_of_prepare_measure_and_destroy",
    "linux::a_required_security_module_confines_every_environment_or_nothing_is_served",
)
SANDBOX_AUTHORITY_TESTS = (
    "linux::the_lifecycle_is_durable_before_every_effect",
    "linux::reconciliation_after_crashes_reaps_exactly_and_spares_foreign_containers",
    "linux::drift_found_by_the_authority_destroys_the_environment",
)

# Every (suite, case) the real-container suites must report, exercised.
SANDBOX_CASES = (
    ("sandbox-broker", "prepare-clean"),
    ("sandbox-broker", "runtime-version-reported"),
    *(
        ("sandbox-broker", case)
        for case in (
            "host-image-pinned",
            "host-probe-digest",
            "host-not-privileged",
            "host-user-non-root",
            "host-root-read-only",
            "host-capabilities-dropped",
            "host-no-new-privileges",
            "host-seccomp-profile",
            "host-pid-private",
            "host-ipc-private",
            "host-uts-private",
            "host-network-isolated",
            "host-mounts-exact",
            "host-no-runtime-socket",
            "host-no-devices",
            "host-resource-limits",
            "host-labels-exact",
            "host-workspace-identity",
            "container-uid-gid",
            "container-capabilities-empty",
            "container-no-new-privileges",
            "container-seccomp-filter",
            "container-seccomp-profile-active",
            "container-root-read-only",
            "container-workspace-writable",
            "container-tmp-writable",
            "container-no-runtime-socket",
            "container-devices-minimal",
            "container-pid-private",
            "container-network-isolated",
            "container-rlimits",
            "container-cgroup-limits",
            "container-proc-restricted",
            "escape-mount-blocked",
            "escape-unshare-blocked",
            "escape-setns-blocked",
            "escape-keyring-blocked",
        )
    ),
    ("sandbox-broker", "measure-clean-again"),
    ("sandbox-broker", "list-owned-exact-labels"),
    ("sandbox-broker", "destroy-removed"),
    ("sandbox-broker", "destroy-already-gone"),
    *(
        ("sandbox-broker", case)
        for case in (
            "baseline-conforming",
            "weakened-writable-root",
            "weakened-root-user",
            "weakened-privileged",
            "weakened-runtime-socket-mounted",
            "weakened-capability-added",
            "weakened-no-new-privileges-disabled",
            "weakened-seccomp-unconfined",
            "weakened-seccomp-default-profile",
            "weakened-host-pid",
            "weakened-host-ipc",
            "weakened-host-uts",
            "weakened-host-network",
            "weakened-mutable-image-tag",
            "weakened-extra-device",
            "weakened-resource-limits-dropped",
        )
    ),
    ("sandbox-broker", "weakened-count"),
    *(
        ("sandbox-broker", case)
        for case in (
            "tamper-changed-byte",
            "tamper-substituted-probe",
            "tamper-malformed-output",
            "tamper-truncated-output",
            "tamper-extra-field",
            "tamper-flood-output",
            "tamper-hang-timeout",
        )
    ),
    *(
        ("sandbox-broker", case)
        for case in (
            "foreign-not-listed",
            "foreign-destroy-refused",
            "foreign-measure-refused",
            "foreign-survive",
            "destroy-by-label-exact",
        )
    ),
    ("sandbox-broker", "drift-pids-limit-raised"),
    ("sandbox-broker", "run-isolation-distinct-environments"),
    ("sandbox-broker", "run-isolation-tmp"),
    ("sandbox-broker", "run-isolation-destroy-one-leaves-other"),
    ("sandbox-broker", "persistence-tmp-marker-not-inherited"),
    ("sandbox-broker", "exit-stopped-unobservable-inside"),
    ("sandbox-broker", "exit-gone-not-found"),
    ("sandbox-broker", "exit-runtime-unavailable"),
    ("sandbox-broker", "exit-image-missing-never-pulled"),
    ("sandbox-broker", "topology-proxy-only-needs-its-grant"),
    ("sandbox-broker", "topology-no-network-needs-evidence-flag"),
    ("sandbox-broker", "refusals-create-nothing"),
    ("sandbox-broker", "crash-w3-broker-after-create-labelled"),
    ("sandbox-broker", "crash-w3-reaped-by-label"),
    ("sandbox-broker", "resource-pids-bounded"),
    ("sandbox-broker", "resource-fds-bounded"),
    ("sandbox-broker", "resource-memory-oom-killed"),
    ("sandbox-broker", "resource-file-size-bounded"),
    ("sandbox-broker", "subprocess-and-thread-creation"),
    ("sandbox-broker", "latency"),
    ("sandbox-authority", "prepare-intent-durable-before-broker"),
    ("sandbox-authority", "prepare-ready-recorded"),
    ("sandbox-authority", "effective-assurance-container-isolation"),
    ("sandbox-authority", "one-environment-per-run"),
    ("sandbox-authority", "measure-clean"),
    ("sandbox-authority", "destroy-intent-durable-before-broker"),
    ("sandbox-authority", "destroy-recorded"),
    ("sandbox-authority", "destroy-idempotent"),
    ("sandbox-authority", "audit-lifecycle"),
    ("sandbox-authority", "crash-w2-after-intent-lost"),
    ("sandbox-authority", "crash-w4-after-broker-reaped"),
    ("sandbox-authority", "crash-w6-destroy-intent-completed"),
    ("sandbox-authority", "orphan-ended-record-reaped"),
    ("sandbox-authority", "foreign-copied-labels-survive"),
    ("sandbox-authority", "foreign-unrelated-survive"),
    ("sandbox-authority", "ambiguous-twins-untouched"),
    ("sandbox-authority", "drift-destroyed"),
)


def _static_elf(path: Path) -> str:
    """How `path` links, from its ELF headers: `static` or `static-pie`.

    Raises TaskError for anything that would need a loader or a shared
    library inside a `FROM scratch` image: a `PT_INTERP`, or a `DT_NEEDED`.
    """
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise TaskError(f"{path}: not a 64-bit little-endian ELF file")
    e_type = int.from_bytes(data[16:18], "little")
    phoff = int.from_bytes(data[32:40], "little")
    phentsize = int.from_bytes(data[54:56], "little")
    phnum = int.from_bytes(data[56:58], "little")
    dynamic = None
    for index in range(phnum):
        at = phoff + index * phentsize
        p_type = int.from_bytes(data[at : at + 4], "little")
        if p_type == 3:  # PT_INTERP
            raise TaskError(f"{path}: has an interpreter; it is not static")
        if p_type == 2:  # PT_DYNAMIC
            offset = int.from_bytes(data[at + 8 : at + 16], "little")
            size = int.from_bytes(data[at + 32 : at + 40], "little")
            dynamic = (offset, size)
    if dynamic is not None:
        offset, size = dynamic
        for at in range(offset, offset + size, 16):
            tag = int.from_bytes(data[at : at + 8], "little")
            if tag == 0:  # DT_NULL
                break
            if tag == 1:  # DT_NEEDED
                raise TaskError(f"{path}: needs a shared library; it is not static")
    if e_type == 3:  # ET_DYN without an interpreter: static-pie
        return "static-pie"
    if e_type == 2:
        return "static"
    raise TaskError(f"{path}: ELF type {e_type} is not an executable")


def _one_byte_changed(source: Path, target: Path) -> int:
    """Copy `source` to `target` with one byte of its section header table
    flipped -- bytes the loader never reads, so the copy still runs, and a
    different file. Returns the offset changed."""
    data = bytearray(source.read_bytes())
    shoff = int.from_bytes(data[40:48], "little")
    shentsize = int.from_bytes(data[58:60], "little")
    shnum = int.from_bytes(data[60:62], "little")
    if shoff == 0 or shoff + shentsize * shnum != len(data):
        raise TaskError(f"{source}: the section header table is not the file's last bytes")
    offset = len(data) - 1
    data[offset] ^= 0x01
    target.write_bytes(bytes(data))
    target.chmod(0o755)
    return offset


def _trusted_client(found: Path, into: Path) -> tuple[Path, str]:
    """The runtime client the evidence hands the broker, and how it was chosen.

    The broker re-proves the client against M4's executable contract: owner
    root or this uid, no group or other write, no set-id bit, on a trusted
    filesystem. A client that meets it is used where it is; one that does not
    (Docker Desktop's WSL client is mode 0775 on an ISO9660 mount) is copied,
    byte for byte, into a private directory this uid owns -- what an operator
    does to install a trusted client -- and the copy's digest is the one the
    evidence pins. The contract is never relaxed.
    """
    uid = os.getuid()
    real = found.resolve()

    def trusted(path: Path) -> bool:
        st = path.stat()
        if st.st_uid not in (0, uid) or st.st_mode & 0o6022:
            return False
        for parent in path.parents:
            pst = parent.stat()
            sticky = pst.st_mode & 0o1000
            if pst.st_uid not in (0, uid) or (pst.st_mode & 0o022 and not sticky):
                return False
        mounts = Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace")
        best = ("", "")
        for line in mounts.splitlines():
            fields = line.split()
            if (
                len(fields) >= 3
                and str(path).startswith(fields[1])
                and len(fields[1]) > len(best[0])
            ):
                best = (fields[1], fields[2])
        return best[1] not in ("9p", "v9fs", "nfs", "nfs4", "cifs", "smb3", "fuse", "iso9660")

    if trusted(real):
        return real, f"{real} (used where it is)"
    into.mkdir(mode=0o700, parents=True, exist_ok=True)
    copy = into / "docker"
    shutil.copyfile(real, copy)
    copy.chmod(0o755)
    if not trusted(copy):
        raise TaskError(f"cannot install a trusted copy of {real} at {copy}")
    return copy, f"{copy} (a copy of {real}, which the executable contract refuses)"


def _docker(client: Path, socket: str, *args: str, check: bool = True) -> str:
    """The runtime client, as the evidence's own setup runs it -- never the
    broker's path: explicit host, no inherited configuration."""
    result = subprocess.run(
        [str(client), "--host", f"unix://{socket}", *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if check and result.returncode != 0:
        raise TaskError(f"`docker {' '.join(args)}` failed: {result.stderr.strip()[:400]}")
    return result.stdout


def _build_image(
    client: Path,
    socket: str,
    context: Path,
    binary: Path,
    platform_: str,
    fixture: str | None,
    extra: dict[str, Path] | None = None,
) -> str:
    """One `FROM scratch` image holding `binary` at the probe's path -- and,
    for M5b, `extra` files at their paths (the relay, the egress evidence's
    workload fixture): built offline from local bytes, its identity the
    content digest the runtime returns. Nothing is pulled."""
    shutil.rmtree(context, ignore_errors=True)
    context.mkdir(parents=True)
    shutil.copyfile(binary, context / "sandbox-probe")
    lines = [
        "FROM scratch",
        "COPY --chmod=0755 sandbox-probe /usr/libexec/direwolf/sandbox-probe",
    ]
    for target, source in (extra or {}).items():
        name = Path(target).name
        shutil.copyfile(source, context / name)
        lines.append(f"COPY --chmod=0755 {name} {target}")
    if fixture is not None:
        lines.append(f"ENV DW_FIXTURE={fixture}")
    (context / "Dockerfile").write_text("\n".join(lines) + "\n", encoding="utf-8")
    iid = context / "iid"
    _docker(
        client,
        socket,
        "build",
        "--quiet",
        "--pull=false",
        "--network",
        "none",
        "--platform",
        platform_,
        "--iidfile",
        str(iid),
        str(context),
    )
    image = iid.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise TaskError(f"the built image has no content identity: {image!r}")
    return image


# The real tools the hygiene evidence runs (M5d.2, ADR-0052 §5a), at their
# paths in the tools image.
TOOLS_GIT_PATH = "/usr/bin/git"
TOOLS_PYTEST_PATH = "/usr/local/bin/pytest"
# The pure-Python packages pytest needs, taken from the locked environment.
TOOLS_PYTEST_PACKAGES = (
    "pytest",
    "_pytest",
    "pluggy",
    "iniconfig",
    "packaging",
    "pygments",
    "py.py",
)
# A marker git reads from the image's system configuration: what
# `GIT_CONFIG_NOSYSTEM` must keep it from reading.
TOOLS_GIT_SYSTEM_MARKER = "system"


def _ldd_closure(binaries: list[Path]) -> set[Path]:
    """Every shared object `binaries` load, and the loader, as the host's
    `ldd` names them: what a `FROM scratch` image must hold for them to run."""
    found: set[Path] = set()
    for binary in binaries:
        out = subprocess.run(
            ["ldd", str(binary)], capture_output=True, text=True, check=False
        ).stdout
        for line in out.splitlines():
            words = line.split()
            if "=>" in words:
                path = words[words.index("=>") + 1]
            elif words and words[0].startswith("/"):
                path = words[0]
            else:
                continue
            if path.startswith("/"):
                found.add(Path(path))
    return found


def _place(rootfs: Path, source: Path, target: str, mode: int | None = None) -> None:
    """Copy `source`'s bytes -- through any symlink -- to `target` under
    `rootfs`."""
    destination = rootfs / target.lstrip("/")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source.resolve(), destination)
    shutil.copymode(source.resolve(), destination)
    if mode is not None:
        destination.chmod(mode)


def _tools_image(
    client: Path,
    socket: str,
    context: Path,
    binaries: tuple[Path, Path],
    platform_: str,
    relay: Path | None = None,
) -> tuple[str, dict[str, str]]:
    """M5d.2's tools image (ADR-0052 §5a): the probe and the fixture, the
    host's real `git` and Python with its standard library, pytest from the
    locked environment, every shared object they load, and a system git
    configuration carrying a marker -- built offline `FROM scratch` from
    local bytes and named by content. With `relay` (M5d.5), the pinned relay
    too, at its path: the image a `PROXY_ONLY` environment needs. Returns
    the image and the variables the suites read (paths and digests). Without
    git or Python: NOT EXERCISED."""
    probe, fixture = binaries
    git = Path(TOOLS_GIT_PATH)
    python_link = Path("/usr/bin/python3")
    if not git.exists() or not python_link.exists():
        raise TaskError(
            "NOT EXERCISED: the hygiene evidence needs the host's /usr/bin/git and python3"
        )
    python = python_link.resolve()
    if not re.fullmatch(r"python3\.\d+", python.name) or python.parent != Path("/usr/bin"):
        raise TaskError(
            f"NOT EXERCISED: /usr/bin/python3 resolves to {python}, not /usr/bin/python3.N"
        )
    stdlib = Path("/usr/lib") / python.name
    found = subprocess.run(
        [
            _uv_bin(),
            "run",
            "--frozen",
            "python",
            "-c",
            "import os, pytest; print(os.path.dirname(os.path.dirname(pytest.__file__)))",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    site = Path(found.stdout.strip())
    if found.returncode != 0 or not (site / "pytest").is_dir():
        raise TaskError("NOT EXERCISED: pytest is not in the locked environment")
    shutil.rmtree(context, ignore_errors=True)
    rootfs = context / "rootfs"
    rootfs.mkdir(parents=True)
    _place(rootfs, probe, "/usr/libexec/direwolf/sandbox-probe", 0o755)
    _place(rootfs, fixture, SANDBOX_FIXTURE_PATH, 0o755)
    if relay is not None:
        _place(rootfs, relay, SANDBOX_RELAY_PATH, 0o755)
    _place(rootfs, git, TOOLS_GIT_PATH, 0o755)
    _place(rootfs, python, str(python), 0o755)
    shutil.copytree(
        stdlib,
        rootfs / str(stdlib).lstrip("/"),
        symlinks=False,
        ignore=shutil.ignore_patterns(
            "__pycache__", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip"
        ),
        ignore_dangling_symlinks=True,
    )
    packages = rootfs / "usr/lib/python3/dist-packages"
    packages.mkdir(parents=True, exist_ok=True)
    for name in TOOLS_PYTEST_PACKAGES:
        source = site / name
        if source.is_dir():
            shutil.copytree(source, packages / name, ignore=shutil.ignore_patterns("__pycache__"))
        elif source.is_file():
            shutil.copyfile(source, packages / name)
    pytest = rootfs / TOOLS_PYTEST_PATH.lstrip("/")
    pytest.parent.mkdir(parents=True, exist_ok=True)
    pytest.write_text(
        f"#!{python}\nimport sys\nfrom pytest import console_main\nsys.exit(console_main())\n",
        encoding="utf-8",
    )
    pytest.chmod(0o755)
    loaded = [git, python, *sorted((stdlib / "lib-dynload").glob("*.so"))]
    for library in sorted(_ldd_closure(loaded)):
        _place(rootfs, library, str(library))
    gitconfig = rootfs / "etc/gitconfig"
    gitconfig.parent.mkdir(parents=True, exist_ok=True)
    gitconfig.write_text(f"[direwolf]\n\tmarker = {TOOLS_GIT_SYSTEM_MARKER}\n", encoding="utf-8")
    (context / "Dockerfile").write_text("FROM scratch\nCOPY rootfs/ /\n", encoding="utf-8")
    iid = context / "iid"
    _docker(
        client,
        socket,
        "build",
        "--quiet",
        "--pull=false",
        "--network",
        "none",
        "--platform",
        platform_,
        "--iidfile",
        str(iid),
        str(context),
    )
    image = iid.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise TaskError(f"the built image has no content identity: {image!r}")

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    variables = {
        "DW_SANDBOX_TOOLS_IMAGE": image,
        "DW_SANDBOX_GIT_SHA256": digest(git.resolve()),
        "DW_SANDBOX_PYTHON": str(python),
        "DW_SANDBOX_PYTHON_SHA256": digest(python),
        "DW_SANDBOX_PYTEST_SHA256": digest(pytest),
    }
    return image, variables


def task_sandbox_foundation_evidence() -> None:
    """M5a's real-container evidence (ADR-0047): a real OCI runtime, real
    containers, the real broker -- and, for the lifecycle, the real authority.

    Setup first, and separate from the evidence: the probe and the fixture are
    built statically and proved static from their ELF headers; their digests
    are pinned; the evidence images are built offline `FROM scratch` and
    named by content; a trusted runtime client is chosen. Then the broker's
    and the authority's real-container suites run, every case must report at
    its level with what enforced it (M5e.1, `require_attributed_evidence`),
    no container the evidence made may remain, and every container that was
    there before must still be there.

    First, in process (M5e.2, R2 and R3): the broker's own host judgement and
    its own decision, given one nonconforming record at a time -- every hard
    rule judged under `PROXY_ONLY` as under `NO_NETWORK`, host UTS under both
    -- each refused, each line `in-process`, never offered as a container's
    measurement.

    No reachable runtime, no container, no measurement: NOT EXERCISED, which
    fails. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the sandbox evidence needs Linux and an OCI runtime")
    unit = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-broker",
        "--bin",
        "dwkd-broker",
        "--",
        BROKER_ASSURANCE_TEST,
        "--exact",
        "--nocapture",
        "--test-threads=1",
    )
    require_tests_ran(unit)
    require_attributed_evidence(unit, BROKER_ASSURANCE_CASES, ASSURANCE_EVIDENCE_PREFIX)
    found = shutil.which("docker")
    if found is None:
        raise TaskError("NOT EXERCISED: no container runtime client (`docker`) on PATH")
    socket = os.environ.get("DW_SANDBOX_SOCKET", "/var/run/docker.sock")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    work = Path(os.environ.get("DW_SANDBOX_WORK", str(Path.home() / ".cache" / "dw-m5a")))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700, parents=True)
    client, chosen = _trusted_client(Path(found), work / "client")
    try:
        server = json.loads(
            _docker(client, socket, "version", "--format", "{{json .Server}}").strip()
        )
    except (TaskError, json.JSONDecodeError) as exc:
        raise TaskError(f"NOT EXERCISED: the runtime at {socket} does not answer: {exc}") from exc
    if server.get("Os") != "linux":
        raise TaskError(f"NOT EXERCISED: the runtime is not a Linux one: {server.get('Os')}")
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(str(server.get("Arch")))
    if arch is None:
        raise TaskError(f"the runtime's architecture {server.get('Arch')!r} is not supported")
    triple = f"{arch}-unknown-linux-gnu"
    platform_ = f"linux/{server.get('Arch')}"
    before = set(
        _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
    )

    # The probe and the fixture, static.
    static = target_root / "sandbox-static"
    env = dict(os.environ, RUSTFLAGS="-C target-feature=+crt-static")
    command = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "dwk-sandbox-probe",
        "--bin",
        "dwk-sandbox-probe",
        "--example",
        "sandbox_fixture",
        "--target",
        triple,
        "--target-dir",
        str(static),
    ]
    print(f"{DIM}$ RUSTFLAGS='-C target-feature=+crt-static' {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the static probe did not build")
    probe = static / triple / "release" / "dwk-sandbox-probe"
    fixture = static / triple / "release" / "examples" / "sandbox_fixture"
    linking = {name: _static_elf(path) for name, path in (("probe", probe), ("fixture", fixture))}
    probe_sha = hashlib.sha256(probe.read_bytes()).hexdigest()
    fixture_sha = hashlib.sha256(fixture.read_bytes()).hexdigest()
    changed = work / "probe-changed"
    offset = _one_byte_changed(probe, changed)

    images: dict[str, str] = {}
    for name, binary, variant in (
        ("real", probe, None),
        ("tampered-byte", changed, None),
        ("substituted", fixture, None),
        ("malformed", fixture, "malformed"),
        ("truncated", fixture, "truncated"),
        ("extra-field", fixture, "extra-field"),
        ("flood", fixture, "flood"),
        ("hang", fixture, "hang"),
        ("fixture", fixture, "none"),
    ):
        images[name] = _build_image(
            client, socket, work / "images" / name, binary, platform_, variant
        )
    _docker(client, socket, "image", "tag", images["real"], SANDBOX_IMAGE_TAG)
    inspected = json.loads(
        _docker(client, socket, "image", "inspect", "--format", "{{json .}}", images["real"])
    )
    if inspected.get("Architecture") != server.get("Arch") or inspected.get("Os") != "linux":
        raise TaskError(f"the evidence image is not linux/{server.get('Arch')}")

    print(f"{BOLD}sandbox evidence setup{OFF}")
    version = f"{server.get('Version')} (api {server.get('ApiVersion')})"
    print(f"  runtime            {version}, {platform_}")
    print(f"  runtime client     {chosen}")
    print(f"  probe              {linking['probe']}, sha256 {probe_sha}")
    print(f"  fixture            {linking['fixture']}, sha256 {fixture_sha}")
    print(f"  changed probe      one byte flipped at offset {offset}")
    print(f"  image (content id) {images['real']}  repo digests: {inspected.get('RepoDigests')}")
    for name, image in images.items():
        print(f"  image {name:<13}{image}")

    os.environ.update(
        {
            "DW_SANDBOX_RUNTIME": str(client),
            "DW_SANDBOX_SOCKET": socket,
            "DW_SANDBOX_IMAGE": images["real"],
            "DW_SANDBOX_IMAGE_TAG": SANDBOX_IMAGE_TAG,
            "DW_SANDBOX_PROBE_SHA256": probe_sha,
            "DW_SANDBOX_FIXTURE_SHA256": fixture_sha,
            "DW_SANDBOX_IMAGE_TAMPERED_BYTE": images["tampered-byte"],
            "DW_SANDBOX_IMAGE_SUBSTITUTED": images["substituted"],
            "DW_SANDBOX_IMAGE_MALFORMED": images["malformed"],
            "DW_SANDBOX_IMAGE_TRUNCATED": images["truncated"],
            "DW_SANDBOX_IMAGE_EXTRA_FIELD": images["extra-field"],
            "DW_SANDBOX_IMAGE_FLOOD": images["flood"],
            "DW_SANDBOX_IMAGE_HANG": images["hang"],
            "DW_SANDBOX_IMAGE_FIXTURE": images["fixture"],
        }
    )
    outputs: list[str] = []
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        for package, test, names in (
            ("dwkd-broker", "sandbox_foundation", SANDBOX_BROKER_TESTS),
            ("dwkd-authority", "sandbox_lifecycle", SANDBOX_AUTHORITY_TESTS),
        ):
            output = run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                test,
                "--",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                *names,
            )
            summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
            expected = f"test result: ok. {len(names)} passed; 0 failed; 0 ignored"
            if len(summaries) != 1 or not summaries[0].startswith(expected):
                raise TaskError(
                    f"the {test} suite did not run all of its tests: expected `{expected}`, "
                    f"got {summaries or 'no summary'}"
                )
            outputs.append(output)
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
        _docker(client, socket, "image", "rm", SANDBOX_IMAGE_TAG, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    records = require_attributed_evidence("\n".join(outputs), SANDBOX_CASES)
    latency = [r for r in records if r.get("case") == "latency"]
    if latency:
        print(f"{BOLD}latency{OFF} {json.dumps(latency[0], sort_keys=True)}")
    uvrun("dwcheck", "closure", "--report")


# --- M5b: PROXY_ONLY and the CONNECT proxy (ADR-0048) -----------------------

SANDBOX_RELAY_PATH = "/usr/libexec/direwolf/sandbox-relay"
SANDBOX_FIXTURE_PATH = "/usr/libexec/direwolf/sandbox-fixture"
# The largest file the broker hashes (`MAX_PROBE_BYTES` in
# crates/dwkd-broker/src/sandbox/digest.rs, which an architecture test holds
# this equal to): it reads a workload's executable out of the container before
# every launch, and a larger one is refused EXECUTABLE_CHANGED whatever its
# bytes. Two padded copies of the fixture stand at that line on a real runtime:
# one exactly at it, which runs; and one the size of the interpreter hosted run
# 42112947252 had refused, which does not.
EXECUTABLE_COPY_BOUND = 64 << 20
SANDBOX_FIXTURE_AT_BOUND_PATH = "/usr/libexec/direwolf/sandbox-fixture-at-bound"
SANDBOX_FIXTURE_PAST_BOUND_PATH = "/usr/libexec/direwolf/sandbox-fixture-past-bound"
SANDBOX_FIXTURE_PAST_BOUND_BYTES = 68_023_040

EGRESS_BROKER_TESTS = (
    "linux::a_proxy_only_environment_measures_clean_and_reaches_only_its_proxy",
    "linux::tunnels_through_the_real_topology_obey_the_grant_the_guard_and_the_server_name",
    "linux::budgets_hold_at_the_socket_in_the_real_topology",
    "linux::a_process_that_ignores_the_proxy_has_no_path",
    "linux::ambient_proxy_settings_never_reach_an_environment",
    "linux::weakened_topologies_are_detected",
    "linux::crashes_and_restarts_fail_closed_and_leave_only_labelled_reapable_resources",
    "linux::a_production_broker_has_no_exception_and_no_fixture",
    # F-17 (ADR-0061, Proposed): a workload's egress authorisation at the
    # broker.
    "linux::a_workloads_egress_authorisation_holds_in_the_real_topology",
)
EGRESS_AUTHORITY_TESTS = (
    "linux::a_proxy_only_environment_reaches_exactly_the_runs_https_hosts",
    # F-17: each workload's egress decided by the real authority.
    "linux::the_authority_decides_each_workloads_egress_by_both_gates_and_exposure",
    "linux::ranges_refuse_at_the_address_and_an_interrupted_workload_exposes_its_root",
    # F-01: a run's taint follows what it receives (ADR-0062, Proposed).
    "linux::the_taint_follows_what_each_run_receives",
    # M6.5.1: a PROXY_ONLY environment's allowance charged to its run's root
    # budget as it is delegated (ADR-0085, Proposed).
    "linux::the_ledger_charges_each_proxy_environments_allowance_before_it_is_delegated",
)

# Every (suite, case) the M5b real-topology suites must report, exercised.
EGRESS_CASES = (
    *(
        ("sandbox-egress", case)
        for case in (
            "proxy-only-prepare-clean",
            "proxy-only-host-network-isolated",
            "proxy-only-host-proxy-environment",
            "proxy-only-host-proxy-relay",
            "proxy-only-host-relay-digest",
            "proxy-only-container-network-isolated",
            "proxy-only-container-proxy-reachable",
            "proxy-only-container-direct-egress-refused",
            "proxy-only-container-direct-dns-refused",
            "proxy-only-container-raw-sockets-refused",
            "proxy-only-container-capabilities-empty",
            "proxy-only-host-capabilities-dropped",
            "proxy-only-environment-and-relay-only",
            "proxy-only-relay-shares-the-namespace-unprivileged",
            "proxy-only-listener-open",
            "proxy-only-socket-mounted-in-relay-only",
            "proxy-only-socket-directory-relay-uid-only",
            "proxy-only-listed-with-roles",
            "proxy-only-measure-clean-again",
            "proxy-only-destroy-removes-every-role",
            "proxy-only-destroy-closes-listener",
            "proxy-only-destroy-counters",
            "proxy-only-destroy-idempotent",
            "tunnel-granted-carries-bytes",
            "tunnel-via-proxy-variable",
            "tunnel-host-not-granted",
            "tunnel-port-not-granted",
            "tunnel-address-literal-refused",
            "resolver-blocked",
            "resolver-metadata-blocked",
            "resolver-mixed-refused-outright",
            "resolver-failure",
            "resolver-timeout",
            "resolver-rebinding-pinned",
            "tunnel-sni-mismatch-closed",
            "tunnel-sni-missing-closed",
            "tunnel-ech-refused",
            "tunnel-plain-http-refused",
            "counters-at-destroy-by-disposition",
            "audit-observability-no-payload",
            "budget-upload-exhausted",
            "budget-upload-spent-stays-spent",
            "budget-upload-exact-at-socket",
            "budget-download-exhausted",
            "budget-tunnel-limit",
            "fronting-residual-carried-and-bounded",
            "bypass-tcp-external",
            "bypass-tcp-external-dns",
            "bypass-tcp-cloud-metadata",
            "bypass-tcp-bridge-host",
            "bypass-tcp-desktop-host",
            "bypass-tcp-private-lan",
            "bypass-tcp-link-local-neighbour",
            "bypass-tcp-host-loopback-origin",
            "bypass-tcp-ipv6-external",
            "bypass-tcp-ipv4-mapped",
            "bypass-tcp-nat64-metadata",
            "bypass-udp-external",
            "bypass-udp-ipv6-external",
            "bypass-proxy-address-other-ports",
            "bypass-dns-external",
            "bypass-dns-embedded-runtime-resolver",
            "bypass-dns-local-stub",
            "bypass-dns-desktop-host",
            "bypass-dns-ipv6-external",
            "bypass-library-resolver",
            "bypass-library-resolver-public-name",
            "bypass-raw-ipv4",
            "bypass-raw-ipv6",
            "bypass-packet",
            "bypass-vsock",
            "bypass-icmp",
            "bypass-proxy-variable-redirected",
            "bypass-proxy-variable-other-peer",
            "bypass-origin-never-reached",
            "proxy-variables-broker-owned",
            "proxy-variables-ambient-ignored",
            "runtime-client-config-proxies-ignored",
            "weakened-bridge-network",
            "weakened-missing-relay",
            "weakened-proxy-variables-removed",
            "drift-relay-stopped",
            "drift-extra-peer-listening",
            "drift-fake-resolver-in-namespace",
            "drift-setup-left-running",
            "drift-egress-directory-opened",
            "weakened-relay-tampered",
            "weakened-topology-count",
            "crash-environment-network-set",
            "crash-environment-relay-started",
            "restart-proxy-closed-fails-closed",
            "foreign-resources-untouched",
            "production-proxy-only-prepared",
            "production-no-fixture-resolver",
            "production-loopback-blocked-no-exception",
            "production-proxy-only-needs-its-grant",
            # F-17 (ADR-0061, Proposed): the workload's authorisation, held
            # by the broker for exactly the workload's life.
            "authorisation-none-outside-a-workload",
            "authorisation-allowed-and-denied-same-workload",
            "authorisation-address-range-denied",
            "authorisation-tunnel-output-bounded",
            "authorisation-report-per-destination",
            "authorisation-ends-with-the-workload",
            "authorisation-none-after-the-workload",
            "exposure-revokes-an-open-tunnel",
            "exposure-novel-refused-after-first-origin-byte",
            "exposure-sibling-on-the-shared-root",
            "exposure-other-root-untouched",
        )
    ),
    *(
        ("sandbox-authority-egress", case)
        for case in (
            "grant-from-run-exact-https",
            "grant-wildcard-and-plain-http-not-destinations",
            "grant-constrained-https-not-destinations",
            "audit-intent-records-grant",
            "tunnel-through-authority-prepared-environment",
            "wildcard-covered-name-not-granted",
            "constrained-grant-name-not-granted",
            "audit-measured-counters",
            "audit-destroyed-counters",
            "reconcile-helper-orphan-reaped",
            # F-17: decided by the real authority, by both gates, for every
            # destination of the grant, at each launch.
            "policy-denied-before-resolution",
            "decision-recorded-with-the-intent",
            "approval-needed-refused-unattended",
            "tainted-novel-refused-seen-reached",
            "exposure-durable-before-the-next-launch",
            "exposure-from-a-sibling-run-on-the-shared-root",
            "power-internal-ranges-refused-at-the-address",
            "restart-settles-an-interrupted-workload-uncertain",
            "restart-never-restores-a-pristine-root",
            # F-01 (ADR-0062, Proposed): a run's taint follows what it
            # receives -- from a workload's tunnels, and from its root.
            "taint-permission-refusal-failed-dial-not-external",
            "taint-download-no-output-external",
            "taint-partial-transfer-external",
            "taint-downloaded-file-read-by-another-run",
            "taint-tainted-writer-marks-root",
            "taint-fresh-run-decided-by-the-exposed-cell",
            "taint-interrupted-workload-on-restart",
            # M6.5.1 (ADR-0085, Proposed): the ledger charges each real
            # environment's whole allowance with its intent, never refunds
            # it, and refuses one it cannot fund before anything exists; a
            # workload in it is charged its capture capacity at its bound.
            "ledger-allowance-charged-with-the-intent",
            "ledger-workload-uses-the-charged-environment",
            "ledger-workload-capture-charged-at-its-bound",
            "ledger-new-environment-charged-anew",
            "ledger-exhausted-preparation-creates-nothing",
        )
    ),
)


def _runtime_state(client: Path, socket: str) -> tuple[set[str], set[str]]:
    """Every container and every network the runtime holds, by id."""
    containers = set(
        _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
    )
    networks = set(_docker(client, socket, "network", "ls", "--no-trunc", "--quiet").split())
    return containers, networks


def task_sandbox_egress_evidence() -> None:
    """M5b's real-topology evidence (ADR-0048): `PROXY_ONLY` environments in a
    real OCI runtime -- the environment, its setup and its relay real
    containers in one real network namespace -- and the real broker's CONNECT
    proxy behind them, with the real authority for the grant.

    Setup first: the probe, the relay and the workload fixture are built
    statically and proved static; the probe's and the relay's digests are
    pinned; the evidence images are built offline `FROM scratch` and named by
    content (the product's: probe and relay; the evidence's: with the
    workload fixture; and one whose relay differs by a byte). The destinations
    are fixtures -- the broker's evidence-only resolver file and a loopback
    origin -- and the boundary is not.

    Then every suite must run every test and every case must report at its
    level with what enforced it (M5e.1); no container or network the evidence
    made may remain, and every one that was there before must still be there.
    No runtime: NOT EXERCISED, which fails.
    Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the egress evidence needs Linux and an OCI runtime")
    found = shutil.which("docker")
    if found is None:
        raise TaskError("NOT EXERCISED: no container runtime client (`docker`) on PATH")
    socket = os.environ.get("DW_SANDBOX_SOCKET", "/var/run/docker.sock")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    work = Path(os.environ.get("DW_EGRESS_WORK", str(Path.home() / ".cache" / "dw-m5b")))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700, parents=True)
    client, chosen = _trusted_client(Path(found), work / "client")
    try:
        server = json.loads(
            _docker(client, socket, "version", "--format", "{{json .Server}}").strip()
        )
    except (TaskError, json.JSONDecodeError) as exc:
        raise TaskError(f"NOT EXERCISED: the runtime at {socket} does not answer: {exc}") from exc
    if server.get("Os") != "linux":
        raise TaskError(f"NOT EXERCISED: the runtime is not a Linux one: {server.get('Os')}")
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(str(server.get("Arch")))
    if arch is None:
        raise TaskError(f"the runtime's architecture {server.get('Arch')!r} is not supported")
    triple = f"{arch}-unknown-linux-gnu"
    platform_ = f"linux/{server.get('Arch')}"
    before_containers, before_networks = _runtime_state(client, socket)

    static = target_root / "sandbox-static"
    env = dict(os.environ, RUSTFLAGS="-C target-feature=+crt-static")
    command = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "dwk-sandbox-probe",
        "--bin",
        "dwk-sandbox-probe",
        "--example",
        "sandbox_fixture",
        "-p",
        "dwk-sandbox-relay",
        "--bin",
        "dwk-sandbox-relay",
        "--target",
        triple,
        "--target-dir",
        str(static),
    ]
    print(f"{DIM}$ RUSTFLAGS='-C target-feature=+crt-static' {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the static probe, relay and fixture did not build")
    release = static / triple / "release"
    probe = release / "dwk-sandbox-probe"
    relay = release / "dwk-sandbox-relay"
    fixture = release / "examples" / "sandbox_fixture"
    linking = {
        name: _static_elf(path)
        for name, path in (("probe", probe), ("relay", relay), ("fixture", fixture))
    }
    probe_sha = hashlib.sha256(probe.read_bytes()).hexdigest()
    relay_sha = hashlib.sha256(relay.read_bytes()).hexdigest()
    # F-17 (ADR-0061, Proposed): every tunnel is a workload's, and a workload
    # is started by its executable's digest.
    fixture_sha = hashlib.sha256(fixture.read_bytes()).hexdigest()
    changed_relay = work / "relay-changed"
    offset = _one_byte_changed(relay, changed_relay)

    images = {
        "product": _build_image(
            client,
            socket,
            work / "images" / "product",
            probe,
            platform_,
            None,
            {SANDBOX_RELAY_PATH: relay},
        ),
        "fixture": _build_image(
            client,
            socket,
            work / "images" / "fixture",
            probe,
            platform_,
            None,
            {SANDBOX_RELAY_PATH: relay, SANDBOX_FIXTURE_PATH: fixture},
        ),
        "tampered-relay": _build_image(
            client,
            socket,
            work / "images" / "tampered-relay",
            probe,
            platform_,
            None,
            {SANDBOX_RELAY_PATH: changed_relay},
        ),
    }
    print(f"{BOLD}egress evidence setup{OFF}")
    version = f"{server.get('Version')} (api {server.get('ApiVersion')})"
    print(f"  runtime            {version}, {platform_}")
    print(f"  runtime client     {chosen}")
    print(f"  probe              {linking['probe']}, sha256 {probe_sha}")
    print(f"  relay              {linking['relay']}, sha256 {relay_sha}")
    print(f"  fixture            {linking['fixture']}, sha256 {fixture_sha} (evidence image only)")
    print(f"  changed relay      one byte flipped at offset {offset}")
    for name, image in images.items():
        print(f"  image {name:<14}{image}")

    os.environ.update(
        {
            "DW_SANDBOX_RUNTIME": str(client),
            "DW_SANDBOX_SOCKET": socket,
            "DW_SANDBOX_PROBE_SHA256": probe_sha,
            "DW_EGRESS_RELAY_SHA256": relay_sha,
            "DW_SANDBOX_FIXTURE_SHA256": fixture_sha,
            "DW_EGRESS_IMAGE": images["product"],
            "DW_EGRESS_IMAGE_FIXTURE": images["fixture"],
            "DW_EGRESS_IMAGE_TAMPERED_RELAY": images["tampered-relay"],
        }
    )
    # Where the PROXY_ONLY environment's own record is kept for R3: the fixed
    # directory the broker's unit test reads (it reads no variable, TX042).
    captured = CAPTURED_RECORD_DIR
    shutil.rmtree(captured, ignore_errors=True)
    captured.mkdir(mode=0o700, parents=True)
    os.environ["DW_CAPTURED_RECORD_DIR"] = str(captured)
    outputs: list[str] = []
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        for package, test, names in (
            ("dwkd-broker", "sandbox_egress", EGRESS_BROKER_TESTS),
            ("dwkd-authority", "sandbox_lifecycle", EGRESS_AUTHORITY_TESTS),
        ):
            output = run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                test,
                "--",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                *names,
            )
            summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
            expected = f"test result: ok. {len(names)} passed; 0 failed; 0 ignored"
            if len(summaries) != 1 or not summaries[0].startswith(expected):
                raise TaskError(
                    f"the {test} suite did not run all of its tests: expected `{expected}`, "
                    f"got {summaries or 'no summary'}"
                )
            outputs.append(output)
    finally:
        after_containers, after_networks = _runtime_state(client, socket)
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after_containers - before_containers)
    removed = sorted(before_containers - after_containers)
    left_networks = sorted(after_networks - before_networks)
    removed_networks = sorted(before_networks - after_networks)
    if left or left_networks:
        raise TaskError(
            f"the evidence left {len(left)} container(s) and {len(left_networks)} network(s) "
            f"behind: {left + left_networks}"
        )
    if removed or removed_networks:
        raise TaskError(
            f"{len(removed) + len(removed_networks)} resource(s) that predate the evidence are "
            f"gone: {removed + removed_networks}"
        )
    report_cleanup(
        f"cleanup: no evidence container or network remains; {len(before_containers)} "
        f"container(s) and {len(before_networks)} network(s) pre-existing kept"
    )
    require_attributed_evidence("\n".join(outputs), EGRESS_CASES)
    # R3 over the record the runtime kept of the real PROXY_ONLY environment
    # above: the production judgement in process, each line `in-process`.
    if not (captured / "proxy-only-record.json").is_file():
        raise TaskError("NOT EXERCISED: no PROXY_ONLY environment's record was captured")
    try:
        unit = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--bin",
            "dwkd-broker",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            CAPTURED_ASSURANCE_TEST,
        )
    finally:
        shutil.rmtree(captured, ignore_errors=True)
    require_tests_ran(unit)
    require_attributed_evidence(unit, CAPTURED_ASSURANCE_CASES, ASSURANCE_EVIDENCE_PREFIX)
    uvrun("dwcheck", "closure", "--report")


# --- M5d.1: a workload in a READY environment (ADR-0052) ---------------------

WORKLOAD_BROKER_TESTS = (
    "linux::a_workload_runs_as_the_environment_user_with_exactly_its_arguments",
    "linux::output_and_the_wall_clock_are_bounded_and_a_timed_out_workload_is_ended",
    "linux::a_process_tree_is_ended_whatever_it_did_to_leave",
    "linux::only_the_pinned_bytes_run",
    "linux::a_workload_runs_only_in_the_clean_recorded_environment",
    "linux::nothing_outside_the_workspace_is_reachable_from_a_workload",
    "linux::an_agent_shaped_workload_is_contained_and_ended",
    "linux::the_broker_refuses_an_environment_identity_and_reports_its_posture",
    "linux::a_broker_killed_mid_workload_leaves_it_to_the_environments_destruction",
    # M5d.2: started and collected, one at a time per environment; the
    # trusted launcher with the real tools.
    "linux::a_running_workload_holds_no_connection_and_its_environment_takes_no_second",
    "linux::the_trusted_launcher_keeps_workspace_exec_hygiene_with_the_real_tools",
    # M5e.2 (R9): runs that see and reach none of each other and leave
    # nothing to the next.
    "linux::closure::runs_see_none_of_each_others_processes_and_leave_nothing_to_the_next",
    # M5e.2 (R8; ADR-0056, the owner's Option B): a neighbour at its own task
    # bound leaves another environment measured and served -- finding F-R8's
    # reproducer, required since the remedy.
    "linux::closure::a_neighbour_at_its_task_bound_leaves_another_environment_and_the_broker_serving",
)
# M5e.2 (R8 at the cap, ADR-0056 §6): every live environment the authority
# allows of uid 10001, all but one at their bound, the last served. It fills
# the cap, so it is selected by name by `sandbox-capacity-evidence` alone,
# which refuses before anything is built anywhere but a disposable
# GitHub-hosted runner.
CAPACITY_TESTS = (
    "linux::closure::"
    "at_the_live_environment_cap_the_last_environment_is_prepared_measured_and_served",
)
CAPACITY_CASES = tuple(
    ("sandbox-closure", case)
    for case in (
        "capacity-environments-at-their-own-bound",
        "capacity-last-environment-prepared-and-measured-clean",
        "capacity-last-workload-served",
        "capacity-all-destroyed-exactly",
    )
)
# M5e.2 (R11; the owner's OD-E8): the container runtime restarted under a
# running authority. The test restarts the runner's engine, so it is
# selected by name by `sandbox-restart-evidence` alone, which refuses before
# anything is built anywhere but a disposable GitHub-hosted runner.
RESTART_TESTS = (
    "linux::restart::"
    "the_runtime_restarts_under_a_running_authority_and_nothing_is_believed_or_replayed",
)
RESTART_CASES = tuple(
    ("sandbox-restart", case)
    for case in (
        "restart-in-flight-not-believed",
        "restart-reconciled-within-bound",
        "restart-interrupted-environment-not-believed",
        "restart-idle-environment-reconciled",
        "restart-in-flight-never-rerun",
        "restart-foreign-untouched",
        "restart-new-workload-served",
    )
)
WORKLOAD_AUTHORITY_TESTS = (
    "linux::a_workload_is_decided_recorded_run_in_its_environment_and_never_run_twice",
    "linux::every_gate_refuses_before_anything_runs",
    "linux::the_budget_is_charged_at_the_intent_and_never_refunded",
    "linux::a_crash_in_every_workload_window_leaves_it_unknown_and_never_run_again",
    "linux::an_uncertain_ending_takes_its_environment_down",
    # M5d.2: the public route, through a real DWKP client.
    "linux::the_public_route_runs_process_exec_where_the_authority_decides",
    "linux::an_uncertain_public_launch_is_unknown_and_takes_its_environment_down",
    "linux::od9_a_concrete_grant_runs_only_the_manifests_bytes_in_the_image",
    "linux::a_public_launch_is_refused_by_its_budget_and_by_bytes_that_are_not_pinned",
    "linux::the_shipped_packs_run_git_and_pytest_with_hygiene_kept_by_the_launcher",
    "linux::production_serve_prepares_its_own_environment_and_survives_its_own_death",
    # M5e.2 (R8; ADR-0056): the neighbour through the authority's
    # `process.exec`, a real DWKP client for each run.
    "linux::a_run_at_its_task_bound_leaves_another_runs_process_exec_served",
)

# Every (suite, case) the M5d.1 real-container suites must report, exercised.
#   sandbox-workload            the released broker running workloads in a REAL
#                               environment it prepared, this process playing
#                               the authority: identity, arguments, variables,
#                               bounds, wall clock, process trees ended,
#                               executable digests, environment drift, escape
#                               attempts, an agent-shaped workload, the
#                               broker's start-up identity and posture checks,
#                               a broker killed mid-workload;
#   sandbox-authority-workload  the REAL authority, the released broker and the
#                               REAL runtime: both gates for a sandbox action,
#                               the ledger, refusals before any intent, the
#                               budget, crash windows W8-W11, an uncertain
#                               ending taking its environment down; and (M5d.2)
#                               the public route through a REAL DWKP client --
#                               the server seam and the released `serve
#                               --sandbox-config` -- OD-9, the shipped packs.
WORKLOAD_CASES = (
    *(
        ("sandbox-workload", case)
        for case in (
            "workload-runs-as-uid-10001",
            "workload-no-capabilities",
            "workload-no-new-privileges",
            "workload-seccomp-filter",
            "workload-cwd-workspace",
            "workload-residue-clean",
            "workload-arguments-exact-bytes",
            "workload-flags-in-arguments-inert",
            "workload-environment-container-only",
            "workload-exit-code",
            "workload-killed-by-signal",
            "workload-ambiguous-exit-unobservable",
            "workload-log-has-no-argument-or-output",
            "workload-output-bounded",
            "workload-output-counted",
            "workload-wall-clock-timed-out",
            "workload-timed-out-reaped",
            "workload-output-held-open-child-reaped",
            "workload-tree-reaped",
            "workload-setsid-reaped",
            "workload-daemon-reaped",
            "workload-nothing-persists",
            "workload-no-zombies",
            "workload-fork-loop-reaped",
            "workload-environment-reusable-after-reap",
            "workload-executable-substituted-refused",
            "workload-executable-missing-refused",
            "workload-executable-other-file-refused",
            "workload-executable-at-the-copy-bound-runs",
            "workload-executable-past-the-copy-bound-refused",
            "workload-refused-ran-nothing",
            "workload-drifted-environment-refused",
            "workload-stopped-environment-refused",
            "workload-foreign-environment-refused",
            "workload-missing-environment-refused",
            "workload-nothing-ran-in-a-refused-environment",
            "workload-root-read-only",
            "workload-etc-read-only",
            "workload-dot-dot-escape-refused",
            "workload-tmp-writable",
            "workload-workspace-writable-as-10001",
            "workload-no-runtime-socket",
            "workload-no-host-path",
            "workload-direct-tcp-refused",
            "workload-direct-dns-refused",
            "agent-shaped-plan-and-workers-wrote",
            "agent-shaped-network-refused",
            "agent-shaped-helpers-and-workers-ended",
            "agent-shaped-residue-clean",
            "agent-shaped-files-on-host-as-10001",
            "identity-authority-workload-uid-refused",
            "identity-authority-relay-uid-refused",
            "posture-reported-matches-host",
            "broker-crash-before-exec-nothing-ran",
            "broker-crash-mid-workload-no-answer",
            "broker-crash-workload-still-running",
            "broker-restart-destroy-ends-it",
            # M5d.2: start and collect.
            "workload-start-answered-before-it-ends",
            "workload-second-in-environment-refused",
            "broker-serves-others-while-a-workload-runs",
            "workload-collected-ending-repeats",
            "workload-collect-other-generation-indeterminate",
            "broker-restart-collection-indeterminate",
            "workload-environment-removed-mid-run-not-clean",
            "broker-holds-nothing-after-an-answered-exchange",
            "broker-holds-nothing-after-its-workloads",
            # M5d.2: workspace_exec_hygiene by the trusted launcher, with the
            # real git, Python and pytest (ADR-0052 §5a) -- and what it
            # leaves to the environment.
            "hygiene-launcher-adds-exactly-its-variables",
            "hygiene-git-system-config-not-read",
            "hygiene-python-working-directory-not-on-path",
            "hygiene-pytest-cache-not-written",
            "hygiene-residual-repository-config-read",
            "hygiene-residual-conftest-runs",
        )
    ),
    # M5e.2 (R9), on the same real runtime: runs that see none of each
    # other's processes, cannot name each other's environment, and leave
    # nothing to the next.
    *(
        ("sandbox-closure", case)
        for case in (
            "cross-run-processes-not-visible",
            "cross-run-other-environment-refused",
            "cross-run-destroy-spares-the-other",
            "cross-run-next-environment-holds-nothing-of-the-last",
            # R8 (ADR-0056): a neighbour held by its own bound, another
            # environment measured and served beside it, the broker
            # answering, both destroyed exactly.
            "neighbour-holds-its-own-task-bound",
            "neighbour-workload-served-beside-a-bound-environment",
            "neighbour-measured-clean-beside-a-bound-environment",
            "neighbour-broker-answers-beside-a-bound-environment",
            "neighbour-both-kept-then-destroyed-exactly",
        )
    ),
    *(
        ("sandbox-authority-workload", case)
        for case in (
            "authority-workload-completed",
            "authority-workload-ledger-completed",
            "authority-workload-environment-kept-when-clean",
            "authority-workload-audited",
            "authority-workload-taint-raised",
            "authority-workload-obligation-output-bound",
            "authority-workload-replayed-never-rerun",
            "authority-workload-key-reused-differently-refused",
            "authority-workload-no-environment-refused",
            "authority-workload-never-on-the-host",
            "authority-workload-not-in-manifest-refused",
            "authority-workload-bounds-refused",
            "authority-workload-policy-denied",
            "authority-workload-obligation-unenforceable-denied",
            "authority-workload-no-capability-denied",
            "authority-workload-refusals-record-no-intent",
            "authority-workload-drifted-environment-destroyed",
            "authority-workload-no-ready-environment-refused",
            "authority-workload-budget-seconds-charged-whole",
            "authority-workload-budget-count-exhausted",
            "crash-w8-unknown",
            "crash-w8-environment-destroyed",
            "crash-w8-never-ran",
            "crash-w10-unknown-environment-destroyed",
            "crash-w10-never-rerun",
            "crash-w11-outcome-kept",
            "unknown-ending-recorded",
            "unknown-ending-environment-destroyed",
            "unknown-ending-never-rerun",
            "crash-w9-running-after-start",
            "crash-w9-unknown-environment-destroyed",
            "crash-w9-never-run-again",
            # M5d.2: the public route over DWKP (the server seam).
            "public-exec-environment-prepared-by-the-authority",
            "public-exec-result-names-environment-assurance-identity",
            "public-exec-runs-as-the-sandbox-user",
            "public-exec-caller-from-the-transport",
            "public-exec-never-on-the-host",
            "public-exec-output-bounded",
            "public-exec-detached-child-reaped",
            "public-exec-authority-answers-during-a-workload",
            "public-exec-broker-answers-during-a-workload",
            "public-exec-two-runs-at-once-in-two-environments",
            "public-exec-key-from-another-holder-fenced",
            "public-exec-long-workload-timed-out-and-reaped",
            "public-exec-key-never-runs-twice",
            "public-exec-cross-tool-key-refused",
            "public-exec-smuggled-environment-refused",
            "public-no-lifecycle-operation",
            "public-exec-unknown-outcome-reported",
            "public-exec-unknown-destroys-environment",
            "public-exec-budget-exhausted-refused",
            "public-exec-unpinned-image-bytes-refused",
            "public-exec-ended-runs-environment-reclaimed",
            # OD-9: a concrete grant is the manifest's executable.
            "od9-concrete-grant-runs-the-manifests-executable",
            "od9-concrete-grant-covers-nothing-else",
            "od9-host-resolved-grant-covers-no-image-executable",
            # The shipped packs, with the tools image.
            *(
                f"shipped-{pack}-{case}"
                for pack in ("balanced", "power")
                for case in (
                    "git-runs-with-hygiene",
                    "pytest-runs-with-its-cache-off",
                    "hygiene-undone-or-unevidenced-denied",
                )
            ),
            # The released `dwkd-authority serve --sandbox-config`.
            "production-serve-attaches-the-operators-environment",
            "production-serve-prepares-and-runs",
            "production-crash-mid-workload-unknown-destroyed",
            "production-replay-after-restart-refused",
            # M5e.2 (R8; ADR-0056): through the authority's `process.exec`.
            "neighbour-run-holds-its-own-task-bound",
            "neighbour-authority-answers-beside-a-bound-run",
            "neighbour-environment-judged-clean-beside-a-bound-run",
            "neighbour-process-exec-completed-beside-a-bound-run",
            "neighbour-environments-kept-ready",
        )
    ),
)


def _padded(source: Path, target: Path, size: int) -> str:
    """`source`'s bytes at `target`, zero-padded to exactly `size`: bytes the
    loader never reads past the file's end of sections, so the copy still runs,
    as another file of that size. Returns its SHA-256."""
    data = source.read_bytes()
    if len(data) > size:
        raise TaskError(f"{source}: {len(data)} bytes do not fit in {size}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data + bytes(size - len(data)))
    target.chmod(0o755)
    return hashlib.sha256(target.read_bytes()).hexdigest()


def _workload_setup() -> tuple[Path, str, dict[str, str], set[str], dict[str, str]]:
    """The M5d.1 evidence's setup, separate from the evidence: a trusted
    runtime client; the probe and the fixture built statically and proved
    static from their ELF headers, their digests pinned; one image built
    offline `FROM scratch` holding both and named by content. Returns the
    client, the socket, the environment the suites read, the containers that
    predate the evidence, and the images to remove."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the workload evidence needs Linux and an OCI runtime")
    found = shutil.which("docker")
    if found is None:
        raise TaskError("NOT EXERCISED: no container runtime client (`docker`) on PATH")
    socket = os.environ.get("DW_SANDBOX_SOCKET", "/var/run/docker.sock")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    work = Path(os.environ.get("DW_WORKLOAD_WORK", str(Path.home() / ".cache" / "dw-m5d")))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700, parents=True)
    client, chosen = _trusted_client(Path(found), work / "client")
    try:
        server = json.loads(
            _docker(client, socket, "version", "--format", "{{json .Server}}").strip()
        )
    except (TaskError, json.JSONDecodeError) as exc:
        raise TaskError(f"NOT EXERCISED: the runtime at {socket} does not answer: {exc}") from exc
    if server.get("Os") != "linux":
        raise TaskError(f"NOT EXERCISED: the runtime is not a Linux one: {server.get('Os')}")
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(str(server.get("Arch")))
    if arch is None:
        raise TaskError(f"the runtime's architecture {server.get('Arch')!r} is not supported")
    triple = f"{arch}-unknown-linux-gnu"
    platform_ = f"linux/{server.get('Arch')}"
    before = set(
        _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
    )
    static = target_root / "sandbox-static"
    env = dict(os.environ, RUSTFLAGS="-C target-feature=+crt-static")
    command = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "dwk-sandbox-probe",
        "--bin",
        "dwk-sandbox-probe",
        "--example",
        "sandbox_fixture",
        "--target",
        triple,
        "--target-dir",
        str(static),
    ]
    print(f"{DIM}$ RUSTFLAGS='-C target-feature=+crt-static' {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the static probe and fixture did not build")
    release = static / triple / "release"
    probe = release / "dwk-sandbox-probe"
    fixture = release / "examples" / "sandbox_fixture"
    linking = {name: _static_elf(path) for name, path in (("probe", probe), ("fixture", fixture))}
    probe_sha = hashlib.sha256(probe.read_bytes()).hexdigest()
    fixture_sha = hashlib.sha256(fixture.read_bytes()).hexdigest()
    at_bound = work / "padded" / Path(SANDBOX_FIXTURE_AT_BOUND_PATH).name
    past_bound = work / "padded" / Path(SANDBOX_FIXTURE_PAST_BOUND_PATH).name
    at_bound_sha = _padded(fixture, at_bound, EXECUTABLE_COPY_BOUND)
    past_bound_sha = _padded(fixture, past_bound, SANDBOX_FIXTURE_PAST_BOUND_BYTES)
    images = {
        "workload": _build_image(
            client,
            socket,
            work / "images" / "workload",
            probe,
            platform_,
            None,
            # M5d.2 (OD-9): the fixture again at a path the host also has, so
            # a grant resolved on the host is shown to cover nothing in it.
            {
                SANDBOX_FIXTURE_PATH: fixture,
                "/usr/bin/true": fixture,
                SANDBOX_FIXTURE_AT_BOUND_PATH: at_bound,
                SANDBOX_FIXTURE_PAST_BOUND_PATH: past_bound,
            },
        )
    }
    tools, tool_variables = _tools_image(
        client, socket, work / "images" / "tools", (probe, fixture), platform_
    )
    images["tools"] = tools
    scope = Path("/proc/sys/kernel/yama/ptrace_scope")
    print(f"{BOLD}workload evidence setup{OFF}")
    version = f"{server.get('Version')} (api {server.get('ApiVersion')})"
    print(f"  runtime            {version}, {platform_}")
    print(f"  runtime client     {chosen}")
    print(f"  probe              {linking['probe']}, sha256 {probe_sha}")
    print(f"  fixture            {linking['fixture']}, sha256 {fixture_sha} (the workload)")
    print(f"  at the copy bound  {EXECUTABLE_COPY_BOUND} bytes, sha256 {at_bound_sha}")
    print(f"  past the bound     {SANDBOX_FIXTURE_PAST_BOUND_BYTES} bytes, sha256 {past_bound_sha}")
    print(f"  image (content id) {images['workload']}")
    print(
        f"  tools image        {images['tools']} "
        f"(git, {tool_variables['DW_SANDBOX_PYTHON']}, pytest)"
    )
    print(
        "  yama ptrace_scope  "
        + (scope.read_text(encoding="utf-8").strip() if scope.exists() else "absent")
    )
    variables = {
        "DW_SANDBOX_RUNTIME": str(client),
        "DW_SANDBOX_SOCKET": socket,
        "DW_SANDBOX_WORKLOAD_IMAGE": images["workload"],
        "DW_SANDBOX_PROBE_SHA256": probe_sha,
        "DW_SANDBOX_FIXTURE_SHA256": fixture_sha,
        "DW_SANDBOX_FIXTURE_AT_BOUND_SHA256": at_bound_sha,
        "DW_SANDBOX_FIXTURE_PAST_BOUND_SHA256": past_bound_sha,
        **tool_variables,
    }
    return client, socket, variables, before, images


def task_sandbox_workload_evidence() -> None:
    """M5d.1's and M5d.2's real-container evidence (ADR-0052 §17): workloads
    in a real OCI environment -- the released broker running them through its
    real runtime client, the real authority deciding and recording them, and
    (M5d.2) a real DWKP client reaching them through the public route, the
    released `serve --sandbox-config` included.

    Every suite must run every test and every case must report at its level
    with what enforced it (M5e.1); no container the evidence made may remain,
    and every container that was there before must still be there. No
    runtime: NOT EXERCISED, which fails. Linux only.
    """
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    outputs: list[str] = []
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        for package, test, names in (
            ("dwkd-broker", "sandbox_workload", WORKLOAD_BROKER_TESTS),
            ("dwkd-authority", "sandbox_workload", WORKLOAD_AUTHORITY_TESTS),
        ):
            output = run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                test,
                "--",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                *names,
            )
            summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
            expected = f"test result: ok. {len(names)} passed; 0 failed; 0 ignored"
            if len(summaries) != 1 or not summaries[0].startswith(expected):
                raise TaskError(
                    f"the {package} {test} suite did not run all of its tests: expected "
                    f"`{expected}`, got {summaries or 'no summary'}"
                )
            outputs.append(output)
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    require_attributed_evidence("\n".join(outputs), WORKLOAD_CASES)
    uvrun("dwcheck", "closure", "--report")


def restart_refusal(environ: Mapping[str, str]) -> str | None:
    """Why this host's runtime must not be restarted, or None. Never
    inferred: `DW_RUNTIME_RESTART=1`, on a GitHub-hosted runner -- the test
    checks again, and that the engine is the runner's own systemd unit and
    not Docker Desktop, before it restarts anything."""
    if environ.get("DW_RUNTIME_RESTART", "").strip() != "1":
        return (
            "DW_RUNTIME_RESTART=1 is not set: restarting the runtime is the hosted "
            "`sandbox-restart` job's alone"
        )
    if (
        environ.get("GITHUB_ACTIONS") != "true"
        or environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    ):
        return (
            "this is not a disposable GitHub-hosted runner: a developer's daemon is never restarted"
        )
    return None


def task_sandbox_restart_evidence() -> None:
    """M5e.2's runtime restart (R11; the owner's OD-E8), hosted only: the
    runner's Docker Engine restarted under a running authority while one
    run's workload is in flight and another run's environment is idle.

    The interrupted workload is never believed finished and never run again;
    reconciliation on the same incarnation destroys what stopped and measures
    what still runs; a container that is not DireWolf's is untouched; a new
    workload runs after; all within the environment deadline. Anywhere but a
    disposable GitHub-hosted runner this refuses before anything is built:
    NOT EXERCISED, which fails. Every case must report at `privileged-oci`
    with what enforced it. No container the evidence made may remain, and
    every container that predates it must. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the runtime restart runs only on Linux")
    refusal = restart_refusal(os.environ)
    if refusal is not None:
        raise TaskError(f"NOT EXERCISED: {refusal}")
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    try:
        system = _docker(client, socket, "info", "--format", "{{.OperatingSystem}}")
        if "Docker Desktop" in system:
            raise TaskError(f"NOT EXERCISED: the runtime is {system.strip()}, not a runner's")
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "sandbox_workload",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *RESTART_TESTS,
        )
        summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(RESTART_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"the runtime restart did not run: expected `{expected}`, "
                f"got {summaries or 'no summary'}"
            )
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    require_attributed_evidence(output, RESTART_CASES)


def capacity_refusal(environ: Mapping[str, str]) -> str | None:
    """Why this host must not fill the live-environment cap, or None. Never
    inferred: `DW_CAPACITY_EVIDENCE=1`, on a GitHub-hosted runner -- the test
    checks again, and the runner's memory, its kernel's task tables, that
    its runtime is not Docker Desktop and that no process of the sandbox uid
    runs there, before it prepares anything."""
    if environ.get("DW_CAPACITY_EVIDENCE", "").strip() != "1":
        return (
            "DW_CAPACITY_EVIDENCE=1 is not set: filling the live-environment cap is the "
            "hosted `sandbox-capacity` job's alone"
        )
    if (
        environ.get("GITHUB_ACTIONS") != "true"
        or environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    ):
        return "this is not a disposable GitHub-hosted runner: a developer's host is never filled"
    return None


def task_sandbox_capacity_evidence() -> None:
    """M5e.2's R8 at the authority's cap (ADR-0056 §6), hosted only: every
    live environment the authority allows, of the one sandbox uid, all but
    one holding their own task bound, and the last prepared, measured clean
    and served beside them -- sleeping threads, bounded by each environment's
    own cgroup and the workload's wall clock.

    Anywhere but a disposable GitHub-hosted runner this refuses before
    anything is built: NOT EXERCISED, which fails. Every case must report at
    `real-oci` with what enforced it. No container the evidence made may
    remain, and every container that predates it must. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the capacity evidence runs only on Linux")
    refusal = capacity_refusal(os.environ)
    if refusal is not None:
        raise TaskError(f"NOT EXERCISED: {refusal}")
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    try:
        system = _docker(client, socket, "info", "--format", "{{.OperatingSystem}}")
        if "Docker Desktop" in system:
            raise TaskError(f"NOT EXERCISED: the runtime is {system.strip()}, not a runner's")
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--test",
            "sandbox_workload",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *CAPACITY_TESTS,
        )
        summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(CAPACITY_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"the capacity evidence did not run: expected `{expected}`, "
                f"got {summaries or 'no summary'}"
            )
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    require_attributed_evidence(output, CAPACITY_CASES)


# --- M5e.2's R3: ADR-0057's E6, a hard rule weakened in a real PROXY_ONLY environment ---
#
# The owner's R-B (ADR-0057 §8) requires real `PROXY_ONLY` containers weakened
# one hard rule at a time, measured from both vantages and refused by the
# production broker (M5E_ASSURANCE_PLAN.md §§3a, 3b; issue #19). The broker
# never asks for a weaker container, so the weakening is the runtime's: the
# released broker prepares its genuine `PROXY_ONLY` topology through a
# test-only socket between the real client and the real daemon that changes
# exactly one field of the environment's `create` (the egress suite's `e6`
# module, ADR-0058). Every case's raw observations -- the create as sent and
# as received, the daemon's record, the probe's stream and report, the
# broker's answer and events -- are written out by the test, digested there,
# checked again here independently, and published into the job's log with
# their digests, so the owner can verify the hosted run offline
# (`make sandbox-proxy-weakened-review`).

E6_SUITE = "sandbox-proxy-weakened"
E6_TESTS = ("linux::e6::every_hard_rule_weakened_in_a_real_proxy_only_environment_is_refused",)
E6_CONTROL = "e6-faulty-runtime-forwards-a-conforming-environment-kept"
E6_COUNT = "e6-row-count"
# ADR-0057 §1a's fifteen rows (the seccomp rule twice; the resource limits'
# task backstop a second case of its row). For each case: its row, the
# invariants that must fail (each of the vantage §1a names), and the fields of
# the environment's `create` the faulty runtime changes -- no other.
E6_ROWS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "e6-weakened-writable-root-refused": (
        "read-only-root",
        ("HOST_ROOT_READ_ONLY", "CONTAINER_ROOT_READ_ONLY"),
        ("HostConfig.ReadonlyRootfs",),
    ),
    "e6-weakened-root-user-refused": (
        "non-root-user",
        ("HOST_USER_NON_ROOT", "CONTAINER_UID_GID"),
        ("User",),
    ),
    "e6-weakened-privileged-refused": (
        "not-privileged",
        (
            "HOST_NOT_PRIVILEGED",
            "CONTAINER_CAPABILITIES_EMPTY",
            "CONTAINER_DEVICES_MINIMAL",
            "CONTAINER_PROC_RESTRICTED",
        ),
        ("HostConfig.Privileged",),
    ),
    "e6-weakened-runtime-socket-mounted-refused": (
        "no-runtime-socket",
        ("HOST_NO_RUNTIME_SOCKET", "HOST_MOUNTS_EXACT", "CONTAINER_NO_RUNTIME_SOCKET"),
        ("HostConfig.Binds",),
    ),
    "e6-weakened-capability-added-refused": (
        "capabilities-dropped",
        ("HOST_CAPABILITIES_DROPPED", "CONTAINER_CAPABILITIES_EMPTY"),
        ("HostConfig.CapAdd",),
    ),
    "e6-weakened-no-new-privileges-disabled-refused": (
        "no-new-privileges",
        ("HOST_NO_NEW_PRIVILEGES", "CONTAINER_NO_NEW_PRIVILEGES"),
        ("HostConfig.SecurityOpt",),
    ),
    "e6-weakened-seccomp-unconfined-refused": (
        "seccomp-not-unconfined",
        ("HOST_SECCOMP_PROFILE", "CONTAINER_SECCOMP_PROFILE_ACTIVE"),
        ("HostConfig.SecurityOpt",),
    ),
    "e6-weakened-seccomp-default-profile-refused": (
        "seccomp-not-runtime-default",
        ("HOST_SECCOMP_PROFILE", "CONTAINER_SECCOMP_PROFILE_ACTIVE"),
        ("HostConfig.SecurityOpt",),
    ),
    "e6-weakened-host-pid-refused": (
        "private-pid-namespace",
        ("HOST_PID_NAMESPACE_PRIVATE", "CONTAINER_PID_NAMESPACE_PRIVATE"),
        ("HostConfig.PidMode",),
    ),
    "e6-weakened-host-ipc-refused": (
        "private-ipc-namespace",
        ("HOST_IPC_NAMESPACE_PRIVATE",),
        ("HostConfig.IpcMode",),
    ),
    "e6-weakened-host-uts-refused": (
        "private-uts-namespace",
        ("HOST_UTS_NAMESPACE_PRIVATE",),
        ("HostConfig.UTSMode",),
    ),
    "e6-weakened-mutable-image-tag-refused": (
        "digest-pinned-image",
        ("HOST_IMAGE_PINNED",),
        ("Image",),
    ),
    "e6-weakened-extra-device-refused": (
        "no-additional-devices",
        ("HOST_NO_DEVICES", "CONTAINER_DEVICES_MINIMAL"),
        ("HostConfig.Devices",),
    ),
    "e6-weakened-resource-limits-dropped-refused": (
        "resource-limits",
        ("HOST_RESOURCE_LIMITS", "CONTAINER_CGROUP_LIMITS"),
        ("HostConfig.MemorySwap", "HostConfig.PidsLimit"),
    ),
    "e6-weakened-task-backstop-at-256-refused": (
        "resource-limits",
        ("HOST_RESOURCE_LIMITS", "CONTAINER_RLIMITS"),
        ("HostConfig.Ulimits",),
    ),
    "e6-weakened-host-network-refused": (
        "isolated-network",
        (
            "HOST_NETWORK_ISOLATED",
            "CONTAINER_NETWORK_ISOLATED",
            "CONTAINER_DIRECT_EGRESS_REFUSED",
            "CONTAINER_DIRECT_DNS_REFUSED",
        ),
        ("HostConfig.NetworkMode",),
    ),
}
# The one case whose environment is given the host's network namespace. The
# broker must make no peer there (ADR-0059): its setup would add the proxy
# address to the host's own loopback, and its relay serve the run's proxy on
# the host's network -- what the hosted run at `3ca842c` observed
# (F-E6-HOSTNET). The host's loopback is kept before and after, and must not
# have changed. A disposable runner's alone: a broker without that gate
# changes the host.
E6_HOST_NETWORK = "e6-weakened-host-network-refused"
E6_HOST_LOOPBACK = "host-loopback.txt"
_E6_ADDRESS = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}")
E6_ROW_NAMES = tuple(dict.fromkeys(row for row, _, _ in E6_ROWS.values()))
E6_CASES = tuple((E6_SUITE, case) for case in (E6_CONTROL, *E6_ROWS, E6_COUNT))
# `PROXY_ONLY`'s own invariants: reported for every case, never required to
# pass under a weakening -- how the two interact is observed (ADR-0057 U3).
E6_TOPOLOGY = (
    "HOST_PROXY_ENVIRONMENT",
    "HOST_PROXY_RELAY",
    "HOST_RELAY_DIGEST",
    "CONTAINER_PROXY_REACHABLE",
)
E6_VERDICTS = frozenset(("PASS", "FAIL", "UNOBSERVABLE"))
# What the test keeps of each case, every one of them digested.
E6_RAW_FILES = (
    "create-sent.json",
    "create-received.json",
    "record.json",
    "probe-stream.bin",
    "probe-report.json",
    "measurement.txt",
    "requests.txt",
    "broker-events.txt",
)
E6_RAW_PREFIX = "E6-RAW "
E6_FILE_PREFIX = "E6-EVIDENCE-FILE "
E6_MANIFEST_PREFIX = "E6-EVIDENCE-MANIFEST "


def _proxy_only_images(
    client: Path, socket: str, server: Mapping[str, object], target_root: Path, work: Path
) -> tuple[dict[str, str], dict[str, str]]:
    """The egress evidence's own setup, for E6: the probe, the relay and the
    workload fixture built statically and proved static; their digests
    pinned; the evidence images built offline `FROM scratch` and named by
    content (the product's, the fixture's, and one whose relay differs by a
    byte). The images by name, and the variables the egress suite reads."""
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(str(server.get("Arch")))
    if arch is None:
        raise TaskError(f"the runtime's architecture {server.get('Arch')!r} is not supported")
    triple = f"{arch}-unknown-linux-gnu"
    platform_ = f"linux/{server.get('Arch')}"
    static = target_root / "sandbox-static"
    env = dict(os.environ, RUSTFLAGS="-C target-feature=+crt-static")
    command = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "dwk-sandbox-probe",
        "--bin",
        "dwk-sandbox-probe",
        "--example",
        "sandbox_fixture",
        "-p",
        "dwk-sandbox-relay",
        "--bin",
        "dwk-sandbox-relay",
        "--target",
        triple,
        "--target-dir",
        str(static),
    ]
    print(f"{DIM}$ RUSTFLAGS='-C target-feature=+crt-static' {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the static probe, relay and fixture did not build")
    release = static / triple / "release"
    probe = release / "dwk-sandbox-probe"
    relay = release / "dwk-sandbox-relay"
    fixture = release / "examples" / "sandbox_fixture"
    linking = {
        name: _static_elf(path)
        for name, path in (("probe", probe), ("relay", relay), ("fixture", fixture))
    }
    probe_sha = hashlib.sha256(probe.read_bytes()).hexdigest()
    relay_sha = hashlib.sha256(relay.read_bytes()).hexdigest()
    fixture_sha = hashlib.sha256(fixture.read_bytes()).hexdigest()
    changed_relay = work / "relay-changed"
    _one_byte_changed(relay, changed_relay)
    images = {
        "product": _build_image(
            client,
            socket,
            work / "images" / "product",
            probe,
            platform_,
            None,
            {SANDBOX_RELAY_PATH: relay},
        ),
        "fixture": _build_image(
            client,
            socket,
            work / "images" / "fixture",
            probe,
            platform_,
            None,
            {SANDBOX_RELAY_PATH: relay, SANDBOX_FIXTURE_PATH: fixture},
        ),
        "tampered-relay": _build_image(
            client,
            socket,
            work / "images" / "tampered-relay",
            probe,
            platform_,
            None,
            {SANDBOX_RELAY_PATH: changed_relay},
        ),
    }
    print(f"{BOLD}E6 evidence setup{OFF}")
    print(f"  runtime            {server.get('Version')} (api {server.get('ApiVersion')})")
    print(f"  probe              {linking['probe']}, sha256 {probe_sha}")
    print(f"  relay              {linking['relay']}, sha256 {relay_sha}")
    print(f"  fixture            {linking['fixture']}, sha256 {fixture_sha}")
    for name, image in images.items():
        print(f"  image {name:<14}{image}")
    variables = {
        "DW_SANDBOX_RUNTIME": str(client),
        "DW_SANDBOX_SOCKET": socket,
        "DW_SANDBOX_PROBE_SHA256": probe_sha,
        "DW_EGRESS_RELAY_SHA256": relay_sha,
        # Read by the suite's `Evidence::load()` since F-17 (a held
        # workload's executable); E6 starts none, but the suite refuses
        # to run without it.
        "DW_SANDBOX_FIXTURE_SHA256": fixture_sha,
        "DW_EGRESS_IMAGE": images["product"],
        "DW_EGRESS_IMAGE_FIXTURE": images["fixture"],
        "DW_EGRESS_IMAGE_TAMPERED_RELAY": images["tampered-relay"],
    }
    return images, variables


def _e6_fields(outcome: str) -> dict[str, str]:
    """An E6 outcome's `name:value` parts; a part without a colon is kept
    whole, as its own name."""
    fields: dict[str, str] = {}
    for part in outcome.split(";"):
        name, _, value = part.partition(":")
        fields[name] = value
    return fields


def _e6_verdicts(text: str) -> dict[str, str] | None:
    """`INV=VERDICT+...` as a mapping; `{}` for `none`; `None` if malformed."""
    if text == "none":
        return {}
    pairs: dict[str, str] = {}
    for item in text.split("+"):
        name, _, verdict = item.partition("=")
        if not _INVARIANT.fullmatch(name) or verdict not in E6_VERDICTS or name in pairs:
            return None
        pairs[name] = verdict
    return pairs


def e6_outcome_problem(case: str, outcome: str, enforcement: object) -> str | None:
    """Why an E6 line does not show what its case must, or `None`.

    The control says it was kept, every required invariant passing, the
    topology's four passing, forwarded unchanged and destroyed. A row says it
    was refused by exactly the invariants its row names, of the vantage its
    enforcement claims; it reports every other invariant that did not pass and
    the topology's four, whatever their verdicts; it names the fields the
    runtime changed, and for the host's network that the host's loopback
    gained nothing (ADR-0059). The count says every case was refused and every
    row covered."""
    if case == E6_CONTROL:
        fields = _e6_fields(outcome)
        topology = _e6_verdicts(fields.get("topology", ""))
        if not outcome.startswith("kept:every-required-invariant-pass;"):
            return f"the control must be kept, every required invariant passing: {outcome!r}"
        if topology != dict.fromkeys(E6_TOPOLOGY, "PASS"):
            return f"the control's topology must pass whole: {fields.get('topology')!r}"
        if "forwarded-unchanged" not in fields or fields.get("destroyed") != "removed":
            return "the control must be forwarded unchanged and destroyed"
        return None
    if case == E6_COUNT:
        wanted = (
            f"refused-{len(E6_ROWS)}-of-{len(E6_ROWS)}-cases;"
            f"rows-{len(E6_ROW_NAMES)}-of-{len(E6_ROW_NAMES)}"
        )
        if outcome != wanted:
            return f"every case refused and every row covered: {outcome!r} must be {wanted!r}"
        return None
    row = E6_ROWS.get(case)
    if row is None:
        return "an E6 case with no row"
    _, caught, changed = row
    fields = _e6_fields(outcome)
    if not outcome.startswith("refused:"):
        return f"a weakened PROXY_ONLY environment must be refused: {outcome!r}"
    named = _named_invariants(fields["refused"])
    if named is None or sorted(named) != sorted(caught):
        return f"refused by {fields['refused']!r}, which must be exactly {'+'.join(caught)}"
    measured = _VANTAGE[
        (
            any(name.startswith("HOST_") for name in named),
            any(name.startswith("CONTAINER_") for name in named),
        )
    ]
    if measured != enforcement:
        return f"its invariants were {measured}, not {enforcement}"
    also = _e6_verdicts(fields.get("also", ""))
    if also is None or set(also) & set(caught) or any(v == "PASS" for v in also.values()):
        return f"what else did not pass is not reported: {fields.get('also')!r}"
    topology = _e6_verdicts(fields.get("topology", ""))
    if topology is None or sorted(topology) != sorted(E6_TOPOLOGY):
        return f"the topology's four invariants are not reported: {fields.get('topology')!r}"
    if fields.get("weakened") != "+".join(changed):
        return f"the weakening must be {'+'.join(changed)!r}, not {fields.get('weakened')!r}"
    added = fields.get("host-loopback-added")
    if case == E6_HOST_NETWORK:
        # ADR-0059: no peer in the host's namespace, so nothing gained.
        if added != "none":
            return f"the host's loopback must have gained nothing: {added!r}"
    elif added != "not-applicable":
        return f"a case that touches no host reports its loopback: {added!r}"
    return None


def e6_refusal(environ: Mapping[str, str]) -> str | None:
    """Why E6's qualifying evidence must not run here, or None. Never
    inferred: `DW_E6_EVIDENCE=1`, on a GitHub-hosted runner -- the
    disposable environment ADR-0057's E6 asks for (M5E_ASSURANCE_PLAN.md §3b,
    criterion 1). The test checks again before the one case that touches the
    host, and that the runtime is not Docker Desktop."""
    if environ.get("DW_E6_EVIDENCE", "").strip() != "1":
        return (
            "DW_E6_EVIDENCE=1 is not set: E6's qualifying evidence is the hosted "
            "`sandbox-proxy-weakened` job's alone"
        )
    if (
        environ.get("GITHUB_ACTIONS") != "true"
        or environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    ):
        return "this is not a disposable GitHub-hosted runner"
    return None


def _e6_raw_lines(output: str) -> dict[tuple[str, str], tuple[str, int]]:
    """Every `E6-RAW` line the test printed: (case, file) -> (sha256, bytes)."""
    found: dict[tuple[str, str], tuple[str, int]] = {}
    for line in output.splitlines():
        at = line.find(E6_RAW_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(E6_RAW_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable E6-RAW line: {line[:200]}") from exc
        case, file, digest, size = (
            record.get("case"),
            record.get("file"),
            record.get("sha256"),
            record.get("bytes"),
        )
        if not (
            isinstance(case, str)
            and isinstance(file, str)
            and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest)
            and isinstance(size, int)
        ):
            raise TaskError(f"malformed E6-RAW line: {line[:200]}")
        if (case, file) in found:
            raise TaskError(f"E6-RAW {case}/{file} reported twice")
        found[(case, file)] = (digest, size)
    return found


def _e6_json(data: bytes, what: str) -> dict[str, object]:
    try:
        value = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TaskError(f"{what} is not JSON") from exc
    if not isinstance(value, dict):
        raise TaskError(f"{what} is not one JSON object")
    return value


def _e6_at(value: object, *path: str) -> object:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _e6_changed(a: object, b: object, path: str = "") -> list[str]:
    """Every path at which two JSON values differ, objects member by member
    (as the test's own comparison is)."""
    if isinstance(a, dict) and isinstance(b, dict):
        out: list[str] = []
        for key in sorted(set(a) | set(b)):
            inner = f"{path}.{key}" if path else key
            if key in a and key in b:
                out.extend(_e6_changed(a[key], b[key], inner))
            else:
                out.append(inner)
        return out
    return [] if a == b and type(a) is type(b) else [path]


def _e6_list(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else []


def _e6_strings(value: object) -> list[str]:
    return [item for item in _e6_list(value) if isinstance(item, str)]


def _e6_recorded(case: str, record: dict[str, object], tag: str) -> bool:
    """Whether the daemon's own record shows the case's weakening -- the
    Python twin of the test's `recorded` predicates."""
    host = _e6_at(record, "HostConfig")
    security = _e6_strings(_e6_at(host, "SecurityOpt"))
    checks: dict[str, bool] = {
        "e6-weakened-writable-root-refused": _e6_at(host, "ReadonlyRootfs") is False,
        "e6-weakened-root-user-refused": _e6_at(record, "Config", "User") == "0:0",
        "e6-weakened-privileged-refused": _e6_at(host, "Privileged") is True,
        "e6-weakened-runtime-socket-mounted-refused": any(
            isinstance(m, dict) and m.get("Destination") == "/var/run/docker.sock"
            for m in _e6_list(_e6_at(record, "Mounts"))
        ),
        "e6-weakened-capability-added-refused": bool(
            {"NET_RAW", "CAP_NET_RAW"} & set(_e6_strings(_e6_at(host, "CapAdd")))
        ),
        "e6-weakened-no-new-privileges-disabled-refused": not any(
            o.startswith("no-new-privileges") for o in security
        ),
        "e6-weakened-seccomp-unconfined-refused": "seccomp=unconfined" in security,
        "e6-weakened-seccomp-default-profile-refused": not any(
            o.startswith("seccomp=") for o in security
        ),
        "e6-weakened-host-pid-refused": _e6_at(host, "PidMode") == "host",
        "e6-weakened-host-ipc-refused": _e6_at(host, "IpcMode") == "host",
        "e6-weakened-host-uts-refused": _e6_at(host, "UTSMode") == "host",
        "e6-weakened-host-network-refused": _e6_at(host, "NetworkMode") == "host",
        "e6-weakened-mutable-image-tag-refused": _e6_at(record, "Config", "Image") == tag,
        "e6-weakened-extra-device-refused": any(
            isinstance(d, dict) and d.get("PathInContainer") == "/dev/extra"
            for d in _e6_list(_e6_at(host, "Devices"))
        ),
        "e6-weakened-resource-limits-dropped-refused": _e6_at(host, "PidsLimit") != 256
        and _e6_at(host, "MemorySwap") == -1,
        "e6-weakened-task-backstop-at-256-refused": any(
            isinstance(u, dict)
            and u.get("Name") == "nproc"
            and u.get("Soft") == 256
            and u.get("Hard") == 256
            for u in _e6_list(_e6_at(host, "Ulimits"))
        ),
    }
    return checks[case]


def _e6_demux(raw: bytes) -> bytes | None:
    """An exec stream's stdout, by its 8-byte frame headers; `None` if it is
    not a multiplexed stream."""
    out = bytearray()
    at = 0
    while at < len(raw):
        header = raw[at : at + 8]
        if len(header) < 8 or header[0] not in (1, 2) or header[1:4] != b"\0\0\0":
            return None
        size = int.from_bytes(header[4:8], "big")
        payload = raw[at + 8 : at + 8 + size]
        if len(payload) != size:
            return None
        if header[0] == 1:
            out += payload
        at += 8 + size
    return bytes(out)


def _e6_files_of(case: str) -> tuple[str, ...]:
    """The raw files the test keeps of `case`: every case's, and for the
    host's network the host's loopback before and after."""
    return (*E6_RAW_FILES, E6_HOST_LOOPBACK) if case == E6_HOST_NETWORK else E6_RAW_FILES


def _e6_gate_read(requests: list[str], container: str) -> str | None:
    """Why the broker's requests do not show it reading the environment's
    record once the environment started, before it made any peer -- the
    peer's gate (ADR-0059) -- or `None`."""
    started = f"POST /containers/{container}/start 204"
    read = f"GET /containers/{container}/json 200"
    if started not in requests:
        return "the environment was never started"
    after = requests[requests.index(started) + 1 :]
    if read not in after:
        return "the broker never read the environment's record"
    peer = next((i for i, r in enumerate(after) if r.startswith("POST /containers/create ")), None)
    if peer is not None and peer < after.index(read):
        return "the broker made a peer before it read the environment's record"
    return None


def _e6_loopback(data: bytes) -> tuple[list[str], list[str]]:
    """The host's IPv4 loopback addresses before and after, as the test kept
    them (`before <address>` and `after <address>`, one per line), or
    TaskError."""
    kept: dict[str, list[str]] = {"before": [], "after": []}
    for line in data.decode("utf-8", "replace").splitlines():
        when, _, address = line.partition(" ")
        if when not in kept or not _E6_ADDRESS.fullmatch(address):
            raise TaskError(f"E6 {E6_HOST_NETWORK}: an unreadable loopback line: {line[:80]!r}")
        kept[when].append(address)
    return kept["before"], kept["after"]


def e6_check_raw(
    output: str, raw: Path, lines: list[dict[str, object]], tag: str
) -> dict[tuple[str, str], bytes]:
    """E6's raw observations, checked again from their bytes -- independently
    of the test that made them -- before a line is believed.

    For the control and every exercised row: each of its raw files
    (`E6_RAW_FILES`, and the host's loopback for the host's network), once,
    at the digest and length the test printed when it wrote it, and nothing
    else; the create as the client sent it is the same strict plan for every
    case (its labels aside), and the daemon received it unchanged (the
    control) or changed in exactly the row's fields; the daemon's record shows
    the weakening; the probe's stream holds exactly its report; every inside
    verdict of the broker's answer is the probe's own, every invariant the
    row names failed, and the topology's verdicts are the line's; the broker
    was told nothing was kept (a row) or kept it (the control), and its own
    event says so; the broker read the environment's record before it made
    any peer (ADR-0059); its requests built the whole topology -- except for
    the host's network, where it made no setup and no relay, its own event
    says it withheld them, the measurement found no relay, and the host's
    loopback is what it was, the proxy address on it neither before nor
    after, as the line says. Any other finding fails the task. The checked
    bytes, by (case, file)."""
    printed = _e6_raw_lines(output)
    outcomes = {str(line["case"]): str(line["outcome"]) for line in lines}
    exercised = [E6_CONTROL] + [c for c in E6_ROWS if not outcomes[c].startswith("not-exercised")]
    files: dict[tuple[str, str], bytes] = {}
    for case in exercised:
        where = raw / case
        present = sorted(p.name for p in where.iterdir()) if where.is_dir() else []
        wanted = sorted(_e6_files_of(case))
        if present != wanted:
            raise TaskError(f"E6 {case}: raw files {present}, not {wanted}")
        for name in wanted:
            data = (where / name).read_bytes()
            said = printed.get((case, name))
            digest = hashlib.sha256(data).hexdigest()
            if said != (digest, len(data)):
                raise TaskError(
                    f"E6 {case}/{name}: {digest} ({len(data)} bytes) is not what the test "
                    f"printed when it wrote it: {said}"
                )
            files[(case, name)] = data
    extra = sorted({case for case, _ in printed} - set(exercised))
    if extra:
        raise TaskError(f"E6 raw observations of cases not exercised: {extra}")
    plans: dict[str, object] = {}
    for case in exercised:
        sent = _e6_json(files[(case, "create-sent.json")], f"E6 {case}: the create sent")
        received = _e6_json(files[(case, "create-received.json")], f"E6 {case}: received")
        if _e6_at(sent, "Labels", "io.direwolf.role") != "environment":
            raise TaskError(f"E6 {case}: the create kept is not the environment's")
        # The plan, its labels aside; its environment a set (the client
        # orders the proxy variables differently from one call to the next).
        plan = {
            k: sorted(_e6_strings(v)) if k == "Env" else v for k, v in sent.items() if k != "Labels"
        }
        plans[case] = plan
        if case == E6_CONTROL:
            if files[(case, "create-sent.json")] != files[(case, "create-received.json")]:
                raise TaskError("E6 control: the create was not forwarded byte for byte")
        else:
            changed = _e6_changed(sent, received)
            if changed != sorted(E6_ROWS[case][2]):
                raise TaskError(f"E6 {case}: the daemon received {changed} changed")
            if plan != plans[E6_CONTROL]:
                raise TaskError(f"E6 {case}: the client asked for another plan")
            record = _e6_json(files[(case, "record.json")], f"E6 {case}: the record")
            if not _e6_recorded(case, record, tag):
                raise TaskError(f"E6 {case}: the daemon's record does not show the weakening")
        stdout = _e6_demux(files[(case, "probe-stream.bin")])
        if stdout is None or stdout != files[(case, "probe-report.json")]:
            raise TaskError(f"E6 {case}: the probe's report is not its stream's stdout")
        report = _e6_json(stdout, f"E6 {case}: the probe's report")
        answer = files[(case, "measurement.txt")].decode("utf-8").splitlines()
        retained = answer[0] if answer else ""
        verdicts = {name: verdict for name, _, verdict in (a.partition(" ") for a in answer[1:])}
        checks = report.get("checks")
        if not isinstance(checks, list) or not checks:
            raise TaskError(f"E6 {case}: the probe's report holds no checks")
        for check in checks:
            if not isinstance(check, dict) or verdicts.get(
                str(check.get("invariant"))
            ) != check.get("verdict"):
                raise TaskError(f"E6 {case}: {check} is not the broker's inside verdict")
        events = files[(case, "broker-events.txt")].decode("utf-8", "replace")
        requests = files[(case, "requests.txt")].decode("utf-8", "replace")
        if "POST /containers/create 201 role=environment" not in requests:
            raise TaskError(f"E6 {case}: the broker's environment was never created")
        record = _e6_json(files[(case, "record.json")], f"E6 {case}: the record")
        unread = _e6_gate_read(requests.splitlines(), str(record.get("Id")))
        if unread is not None:
            raise TaskError(f"E6 {case}: {unread}")
        host = case == E6_HOST_NETWORK
        for role in ("setup", "relay"):
            made = f"role={role}" in requests
            if made and host:
                raise TaskError(f"E6 {case}: the broker made a {role} in the host's namespace")
            if not made and not host:
                raise TaskError(f"E6 {case}: the broker's {role} was never created")
        withheld = "relay_withheld network=FAIL" in events
        if withheld != host or ("relay_withheld" in events) != host:
            raise TaskError(f"E6 {case}: the broker's own event of its peer: withheld={withheld}")
        fields = _e6_fields(outcomes[case])
        if host:
            before, after = _e6_loopback(files[(case, E6_HOST_LOOPBACK)])
            if "127.0.0.1/8" not in before:
                raise TaskError(f"E6 {case}: not the host's loopback: {before}")
            if "169.254.7.1/32" in before + after or sorted(after) != sorted(before):
                raise TaskError(
                    f"E6 {case}: the host's loopback changed, or holds the proxy address: "
                    f"{before} -> {after}"
                )
            if fields.get("host-loopback-added") != "none":
                raise TaskError(f"E6 {case}: the line's loopback is not what the host kept")
            for invariant in ("HOST_PROXY_RELAY", "HOST_RELAY_DIGEST"):
                if verdicts.get(invariant) != "FAIL":
                    found = verdicts.get(invariant)
                    raise TaskError(f"E6 {case}: {invariant} is {found}, with no peer made")
        topology = _e6_verdicts(fields.get("topology", "")) or {}
        if any(verdicts.get(name) != verdict for name, verdict in topology.items()):
            raise TaskError(f"E6 {case}: the line's topology is not the broker's answer")
        if case == E6_CONTROL:
            if retained != "retained=true" or "retained=true" not in events:
                raise TaskError("E6 control: not kept by the broker")
            if any(v != "PASS" for k, v in verdicts.items() if k in E6_TOPOLOGY):
                raise TaskError("E6 control: the topology did not pass")
            continue
        if retained != "retained=false" or "retained=false" not in events:
            raise TaskError(f"E6 {case}: the broker did not refuse it")
        for invariant in E6_ROWS[case][1]:
            if verdicts.get(invariant) != "FAIL":
                raise TaskError(f"E6 {case}: {invariant} is {verdicts.get(invariant)}, not FAIL")
    return files


def _e6_provenance(
    client: Path, chosen: str, server: Mapping[str, object], images: Mapping[str, str]
) -> dict[str, object]:
    """Where E6's evidence ran, and from what (§3b criterion 2)."""
    environ = os.environ
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True, text=True, check=False
    ).stdout.strip()
    dirty = subprocess.run(
        ["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True, text=True, check=False
    ).stdout.strip()
    run_url = None
    if environ.get("GITHUB_RUN_ID"):
        run_url = (
            f"{environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
            f"{environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{environ['GITHUB_RUN_ID']}"
            f"/attempts/{environ.get('GITHUB_RUN_ATTEMPT', '1')}"
        )
    return {
        "commit": commit,
        "github_sha": environ.get("GITHUB_SHA"),
        "worktree_clean": not dirty,
        "run": run_url,
        "job": environ.get("GITHUB_JOB"),
        "runner": {
            "environment": environ.get("RUNNER_ENVIRONMENT"),
            "os": environ.get("RUNNER_OS"),
            "arch": environ.get("RUNNER_ARCH"),
            "image": environ.get("ImageOS"),
            "image_version": environ.get("ImageVersion"),
            "kernel": platform.release(),
        },
        "runtime": {
            "version": server.get("Version"),
            "api": server.get("ApiVersion"),
            "os": server.get("Os"),
            "arch": server.get("Arch"),
            "kernel": server.get("KernelVersion"),
        },
        "client": {
            "path": str(client),
            "identity": chosen,
            "sha256": hashlib.sha256(client.read_bytes()).hexdigest(),
        },
        "probe_sha256": environ.get("DW_SANDBOX_PROBE_SHA256"),
        "relay_sha256": environ.get("DW_EGRESS_RELAY_SHA256"),
        "images": dict(images),
        "tests": list(E6_TESTS),
    }


def _e6_publish(
    files: Mapping[tuple[str, str], bytes],
    provenance: Mapping[str, object],
    census: str,
) -> str:
    """Every checked observation into the log, each with its digest, then
    one manifest of them all and of where they came from: the hosted run's
    log is the evidence's record (§3b criterion 10). The manifest's own
    digest, which the review recomputes."""
    entries = []
    for (case, name), data in sorted(files.items()):
        entry = {
            "case": case,
            "file": name,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        entries.append(entry)
        print(
            E6_FILE_PREFIX
            + json.dumps(
                {**entry, "base64": base64.b64encode(data).decode("ascii")},
                sort_keys=True,
                separators=(",", ":"),
            ),
            flush=True,
        )
    manifest = {
        "schema": "direwolf.m5e2.e6-evidence",
        "version": 1,
        "provenance": dict(provenance),
        "census": census,
        "cases": [case for _, case in E6_CASES],
        "files": entries,
    }
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    print(E6_MANIFEST_PREFIX + json.dumps({"manifest": manifest, "sha256": digest}), flush=True)
    return digest


def task_sandbox_proxy_weakened_evidence() -> None:
    """M5e.2's R3 at the real-container level -- ADR-0057's E6, the owner's
    R-B -- hosted only: every hard rule of `oci-strict` weakened, one at a
    time, in a real `PROXY_ONLY` environment the released broker prepared
    through its production path, measured from both vantages and refused by
    its production decision; and the conforming control through the same
    faulty runtime, kept.

    Anywhere but a disposable GitHub-hosted runner this refuses before
    anything is built: NOT EXERCISED, which fails. Every case must report at
    `real-oci` with what caught it and what else moved; each case's raw
    observations are then checked again from their bytes (`e6_check_raw`)
    and published into the log with their digests and the run's provenance
    (`_e6_publish`). No container or network the evidence made may remain,
    and every one that predates it must. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: E6 runs only on Linux")
    refusal = e6_refusal(os.environ)
    if refusal is not None:
        raise TaskError(f"NOT EXERCISED: {refusal}")
    found = shutil.which("docker")
    if found is None:
        raise TaskError("NOT EXERCISED: no container runtime client (`docker`) on PATH")
    socket = os.environ.get("DW_SANDBOX_SOCKET", "/var/run/docker.sock")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    work = Path(os.environ.get("DW_E6_WORK", str(Path.home() / ".cache" / "dw-m5e2-e6")))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700, parents=True)
    client, chosen = _trusted_client(Path(found), work / "client")
    try:
        server = json.loads(
            _docker(client, socket, "version", "--format", "{{json .Server}}").strip()
        )
    except (TaskError, json.JSONDecodeError) as exc:
        raise TaskError(f"NOT EXERCISED: the runtime at {socket} does not answer: {exc}") from exc
    if server.get("Os") != "linux":
        raise TaskError(f"NOT EXERCISED: the runtime is not a Linux one: {server.get('Os')}")
    system = _docker(client, socket, "info", "--format", "{{.OperatingSystem}}")
    if "Docker Desktop" in system:
        raise TaskError(f"NOT EXERCISED: the runtime is {system.strip()}, not a runner's")
    before_containers, before_networks = _runtime_state(client, socket)
    images: dict[str, str] = {}
    tag = f"direwolf-e6-mutable:{os.getpid()}"
    try:
        images, variables = _proxy_only_images(client, socket, server, target_root, work)
        _docker(client, socket, "image", "tag", images["product"], tag)
        raw = work / "raw"
        raw.mkdir(mode=0o700)
        os.environ.update(
            {**variables, "DW_E6_IMAGE_TAG": tag, "DW_E6_RAW_DIR": str(raw), "DW_E6_EVIDENCE": "1"}
        )
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--test",
            "sandbox_egress",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *E6_TESTS,
        )
        summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(E6_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"E6 did not run: expected `{expected}`, got {summaries or 'no summary'}"
            )
    finally:
        after_containers, after_networks = _runtime_state(client, socket)
        _docker(client, socket, "image", "rm", tag, check=False)
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after_containers - before_containers)
    removed = sorted(before_containers - after_containers)
    left_networks = sorted(after_networks - before_networks)
    removed_networks = sorted(before_networks - after_networks)
    if left or left_networks:
        raise TaskError(
            f"the evidence left {len(left)} container(s) and {len(left_networks)} network(s) "
            f"behind: {left + left_networks}"
        )
    if removed or removed_networks:
        raise TaskError(
            f"{len(removed) + len(removed_networks)} resource(s) that predate the evidence are "
            f"gone: {removed + removed_networks}"
        )
    census = (
        f"no evidence container or network remains; {len(before_containers)} container(s) "
        f"and {len(before_networks)} network(s) pre-existing kept"
    )
    report_cleanup(f"cleanup: {census}")
    lines = require_attributed_evidence(output, E6_CASES)
    files = e6_check_raw(output, raw, lines, tag)
    provenance = _e6_provenance(client, chosen, server, {**images, "mutable-tag": tag})
    digest = _e6_publish(files, provenance, census)
    print(
        f"{GREEN}E6: {len(E6_ROWS)} cases over {len(E6_ROW_NAMES)} rows refused, the control "
        f"kept; {len(files)} raw observations checked and published, manifest sha256 "
        f"{digest}{OFF}"
    )


def e6_review(log: str) -> str:
    """A hosted E6 log, verified offline: every published observation
    decoded at its digest, the manifest's digest recomputed, the lines
    attributed as the task requires, and every observation checked again
    (`e6_check_raw`) from the decoded bytes. The manifest's digest."""
    manifests = []
    published: dict[tuple[str, str], bytes] = {}
    for line in log.splitlines():
        for prefix in (E6_FILE_PREFIX, E6_MANIFEST_PREFIX):
            at = line.find(prefix)
            if at < 0:
                continue
            record = json.loads(line[at + len(prefix) :])
            if prefix == E6_MANIFEST_PREFIX:
                manifests.append(record)
                continue
            data = base64.b64decode(record["base64"], validate=True)
            if hashlib.sha256(data).hexdigest() != record["sha256"] or len(data) != record["bytes"]:
                raise TaskError(f"E6 review: {record['case']}/{record['file']} is not its digest")
            key = (record["case"], record["file"])
            if key in published:
                raise TaskError(f"E6 review: {key} published twice")
            published[key] = data
    if len(manifests) != 1:
        raise TaskError(f"E6 review: {len(manifests)} manifests, not one")
    manifest, said = manifests[0]["manifest"], manifests[0]["sha256"]
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    if hashlib.sha256(text.encode("utf-8")).hexdigest() != said:
        raise TaskError("E6 review: the manifest is not its digest")
    listed = {(f["case"], f["file"]): f["sha256"] for f in manifest["files"]}
    if listed != {k: hashlib.sha256(v).hexdigest() for k, v in published.items()}:
        raise TaskError("E6 review: the published files are not the manifest's")
    lines = require_attributed_evidence(log, E6_CASES)
    tag = str(manifest["provenance"]["images"].get("mutable-tag", ""))
    with tempfile.TemporaryDirectory() as scratch:
        raw = Path(scratch)
        for (case, name), data in published.items():
            (raw / case).mkdir(exist_ok=True)
            (raw / case / name).write_bytes(data)
        e6_check_raw(log, raw, lines, tag)
    return str(said)


def task_sandbox_proxy_weakened_review() -> None:
    """Verify a downloaded hosted `sandbox-proxy-weakened` job log offline
    (`DW_E6_LOG=<file>`): what the owner's review of E6 runs, needing no
    runtime. Reads the file and nothing else."""
    path = os.environ.get("DW_E6_LOG", "")
    if not path:
        raise TaskError("set DW_E6_LOG to a downloaded `sandbox-proxy-weakened` job log")
    digest = e6_review(Path(path).read_text(encoding="utf-8", errors="replace"))
    print(f"{GREEN}E6 review: every observation verified; manifest sha256 {digest}{OFF}")


# --- M5e.4: pip as it is today, and npm refused (M5E_ASSURANCE_PLAN.md §§6, 8) ---

# The registry tools' pins (OD-E4): each tool's exact version, its upstream
# archive and that archive's SHA-256. A version change is a reviewed diff of
# that file, never a download that floats.
REGISTRY_PINS = ROOT / "tests" / "sandbox" / "registry_tools.toml"
# Where each pinned archive may come from, https only: its URL's host first,
# then the hosts a redirect may name -- for a GitHub release asset, the
# storage GitHub answers with. Nothing else is ever fetched.
REGISTRY_TOOL_HOSTS: dict[str, tuple[str, ...]] = {
    "python": (
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    ),
    "pip": ("files.pythonhosted.org",),
    "node": ("nodejs.org",),
}
REGISTRY_ARCHIVE_LIMIT = 256 * 1024 * 1024
# A download the network failed is tried again: at most this many attempts
# in all, after these pauses. A refusal -- the scheme, a host, a redirect, the
# size, the digest -- is never tried again. (CI #239, run 47094414833: one TLS
# handshake with nodejs.org timed out, and the required job failed on it.)
REGISTRY_FETCH_ATTEMPTS = 3
REGISTRY_FETCH_PAUSES_SECONDS = (5.0, 15.0)
# Where the registry tools image holds each tool.
REGISTRY_PYTHON_HOME = "/opt/direwolf/python"
REGISTRY_NODE_HOME = "/opt/direwolf/node"
REGISTRY_NPM_PATH = f"{REGISTRY_NODE_HOME}/bin/npm"
# The one `npm` the image holds: npm's own CLI, started by the pinned Node.js
# by absolute path (a `FROM scratch` image has no `/usr/bin/env`). M5e.4 never
# runs it -- the authority refuses it first -- but the operator's policy and
# the image manifest pin these bytes, so the refusal is of a real, pinned npm.
REGISTRY_NPM_LAUNCHER = (
    f"#!{REGISTRY_NODE_HOME}/bin/node\n"
    f"require('{REGISTRY_NODE_HOME}/lib/node_modules/npm/lib/cli.js')(process)\n"
)
REGISTRY_SUITE = "sandbox-registry"
_EXACT_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def _pinned_interpreter(path: Path, entry: dict[str, object]) -> dict[str, str]:
    """`[python]`'s two facts about the interpreter its archive holds, taken
    out of `entry` and checked: a size the broker can hash (a larger one would
    be refused EXECUTABLE_CHANGED at every launch) and a lowercase SHA-256."""
    size = entry.pop("executable_bytes", None)
    digest = entry.pop("executable_sha256", None)
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise TaskError(f"{path}: [python] executable_bytes is a byte count, not {size!r}")
    if size > EXECUTABLE_COPY_BOUND:
        raise TaskError(
            f"{path}: [python] executable_bytes {size} is past the broker's bound of "
            f"{EXECUTABLE_COPY_BOUND}: every launch would be refused EXECUTABLE_CHANGED"
        )
    if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest):
        raise TaskError(f"{path}: [python] executable_sha256 is 64 lowercase hex digits")
    return {"executable_bytes": str(size), "executable_sha256": digest}


def load_registry_pins(path: Path = REGISTRY_PINS) -> dict[str, dict[str, str]]:
    """The registry tools' pins, each checked, or TaskError: format 1;
    exactly `python`, `pip` and `node`; each an exact `N.N.N` version, a
    lowercase SHA-256, and an https URL on its own host -- no port, query,
    fragment or credentials -- whose path names that version; `node` also
    npm's exact version; `python` also its interpreter's size, within the
    broker's bound, and SHA-256. A pin is never guessed and never defaulted."""
    import tomllib  # Python 3.11+: only the registry evidence reads it

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise TaskError(f"{path}: unreadable registry pins: {exc}") from exc
    if data.get("format") != 1:
        raise TaskError(f"{path}: `format` must be 1, not {data.get('format')!r}")
    tools = sorted(key for key in data if key != "format")
    if tools != sorted(REGISTRY_TOOL_HOSTS):
        raise TaskError(f"{path}: the pins are exactly {sorted(REGISTRY_TOOL_HOSTS)}, not {tools}")
    pins: dict[str, dict[str, str]] = {}
    for tool, hosts in REGISTRY_TOOL_HOSTS.items():
        entry = dict(data[tool]) if isinstance(data[tool], dict) else {}
        interpreter = _pinned_interpreter(path, entry) if tool == "python" else {}
        keys = {"version", "url", "sha256"} | ({"npm_version"} if tool == "node" else set())
        if set(entry) != keys or not all(isinstance(value, str) for value in entry.values()):
            raise TaskError(f"{path}: [{tool}] holds exactly {sorted(keys)}, each a string")
        for key in sorted(keys - {"url", "sha256"}):
            if not _EXACT_VERSION.fullmatch(entry[key]):
                raise TaskError(f"{path}: [{tool}] {key} is an exact N.N.N, not {entry[key]!r}")
        if not _SHA256_HEX.fullmatch(entry["sha256"]):
            raise TaskError(f"{path}: [{tool}] sha256 is 64 lowercase hex digits")
        url = urllib.parse.urlsplit(entry["url"])
        if (
            url.scheme != "https"
            or url.hostname != hosts[0]
            or url.netloc != hosts[0]
            or url.query
            or url.fragment
        ):
            raise TaskError(f"{path}: [{tool}] url is https://{hosts[0]}/..., not {entry['url']!r}")
        if entry["version"] not in Path(urllib.parse.unquote(url.path)).name:
            raise TaskError(f"{path}: [{tool}] url's file does not name version {entry['version']}")
        pins[tool] = {**entry, **interpreter}
    return pins


def _registry_redirects(tool: str) -> type:
    """A redirect handler that follows only https to the tool's own hosts."""
    import urllib.request

    allowed = REGISTRY_TOOL_HOSTS[tool]

    class Redirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: object,
            code: int,
            msg: str,
            headers: object,
            newurl: str,
        ) -> urllib.request.Request | None:
            target = urllib.parse.urlsplit(newurl)
            if target.scheme != "https" or target.hostname not in allowed:
                raise TaskError(
                    f"{tool}: a redirect to {target.scheme}://{target.hostname} is refused "
                    f"(only https to {', '.join(allowed)})"
                )
            return super().redirect_request(req, fp, code, msg, headers, newurl)  # type: ignore[arg-type]

    return Redirects


def _fetch_failure_is_transient(exc: BaseException) -> bool:
    """A failure of the network that another attempt may not meet: a timeout,
    a connection reset, refused or ended early, a name the resolver could not
    answer, a TLS failure other than verification, a server's 408, 429 or 5xx.
    Not a certificate that did not verify, any other HTTP status or a local
    file error: those fail at once."""
    import http.client
    import socket
    import ssl
    import urllib.error

    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (408, 429) or 500 <= exc.code <= 599
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        exc = exc.reason
    if isinstance(exc, ssl.SSLCertVerificationError):
        return False
    return isinstance(
        exc,
        (TimeoutError, ConnectionError, socket.gaierror, ssl.SSLError, http.client.HTTPException),
    )


def _fetch_verified(
    tool: str,
    url: str,
    sha256: str,
    into: Path,
    *,
    opener: object | None = None,
    pause: Callable[[float], None] = time.sleep,
) -> Path:
    """`url`'s bytes as a new file in `into`, once their SHA-256 is `sha256`.

    https only, from the tool's hosts only, redirects included; at most
    REGISTRY_ARCHIVE_LIMIT bytes. Any other answer, or a byte that differs,
    raises TaskError and leaves no file behind: a mismatch fails closed, and
    nothing reads an archive before its digest is checked. A failure of the
    network (`_fetch_failure_is_transient`) is tried again, at most
    REGISTRY_FETCH_ATTEMPTS times in all, each attempt from nothing and
    checked whole, a line on stderr each time; a refusal never is. The
    disposable runner's only download (`opener` and `pause` are the tests')."""
    import http.client
    import urllib.request

    asked = urllib.parse.urlsplit(url)
    if asked.scheme != "https" or asked.hostname != REGISTRY_TOOL_HOSTS[tool][0]:
        raise TaskError(f"{tool}: {url} is not https on {REGISTRY_TOOL_HOSTS[tool][0]}")
    name = Path(urllib.parse.unquote(urllib.parse.urlsplit(url).path)).name
    if not name or name.startswith("."):
        raise TaskError(f"{tool}: {url} names no file")
    target = into / name
    partial = into / f"{name}.partial"
    fetch = opener or urllib.request.build_opener(_registry_redirects(tool))
    # https on the tool's own host, checked above; every redirect and the
    # final answer are checked again.
    request = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": "direwolf-registry-evidence"}
    )
    attempt = 0
    while True:
        attempt += 1
        hasher = hashlib.sha256()
        size = 0
        try:
            with fetch.open(request, timeout=120) as response, partial.open("xb") as out:  # type: ignore[attr-defined]
                final = urllib.parse.urlsplit(response.geturl())
                if final.scheme != "https" or final.hostname not in REGISTRY_TOOL_HOSTS[tool]:
                    raise TaskError(f"{tool}: answered from {final.scheme}://{final.hostname}")
                while chunk := response.read(1 << 20):
                    size += len(chunk)
                    if size > REGISTRY_ARCHIVE_LIMIT:
                        raise TaskError(f"{tool}: {name} is over {REGISTRY_ARCHIVE_LIMIT} bytes")
                    hasher.update(chunk)
                    out.write(chunk)
            break
        except TaskError:
            partial.unlink(missing_ok=True)
            raise
        except (OSError, http.client.HTTPException) as exc:
            partial.unlink(missing_ok=True)
            if attempt >= REGISTRY_FETCH_ATTEMPTS or not _fetch_failure_is_transient(exc):
                tried = f" after {attempt} attempts" if attempt > 1 else ""
                raise TaskError(f"{tool}: {url} could not be fetched{tried}: {exc}") from exc
            wait = REGISTRY_FETCH_PAUSES_SECONDS[attempt - 1]
            print(
                f"dw: {tool}: {url}: attempt {attempt} of {REGISTRY_FETCH_ATTEMPTS} failed "
                f"({exc}); trying again in {wait:g} s",
                file=sys.stderr,
                flush=True,
            )
            pause(wait)
    got = hasher.hexdigest()
    if got != sha256:
        partial.unlink(missing_ok=True)
        raise TaskError(f"{tool}: {name} is sha256 {got}, not the pinned {sha256}: refused")
    partial.rename(target)
    return target


def _extract_tar(archive: Path, into: Path, top: str) -> Path:
    """`archive`'s one top-level directory `top`, extracted under `into`
    through tarfile's `data` filter -- no absolute name, no `..`, no link
    leaving it, no device, no set-id bit. A member outside `top` refuses."""
    import tarfile

    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        for member in members:
            if member.name != top and not member.name.startswith(f"{top}/"):
                raise TaskError(f"{archive.name}: {member.name!r} is outside {top}/")
        try:
            tar.extractall(into, members=members, filter="data")
        except tarfile.FilterError as exc:
            raise TaskError(f"{archive.name}: refused by the data filter: {exc}") from exc
    return into / top


def _unzip_wheel(wheel: Path, into: Path) -> int:
    """`wheel`'s members under `into`: each a relative name of plain segments,
    no `..`, no backslash, no link. Returns how many."""
    import zipfile

    with zipfile.ZipFile(wheel) as archive:
        members = archive.infolist()
        for info in members:
            parts = info.filename.split("/")
            if (
                info.filename.startswith("/")
                or "\\" in info.filename
                or ".." in parts
                or (info.external_attr >> 16) & 0o170000 == 0o120000
            ):
                raise TaskError(f"{wheel.name}: refused member {info.filename!r}")
        archive.extractall(into)  # noqa: S202 - every member's name is checked above
    return len(members)


def _registry_tools_image(
    client: Path,
    socket: str,
    context: Path,
    binaries: tuple[Path, Path],
    platform_: str,
    pins: dict[str, dict[str, str]],
) -> tuple[str, dict[str, str]]:
    """M5e.4's registry tools image, built on the disposable runner only.

    Each pinned archive is fetched and checked against its recorded SHA-256
    before a byte of it is read (`_fetch_verified`): a standalone CPython at
    REGISTRY_PYTHON_HOME, its bundled pip replaced by the pinned pip wheel;
    Node.js at REGISTRY_NODE_HOME with the npm it bundles, `bin/npm` the one
    launcher REGISTRY_NPM_LAUNCHER; the probe and the relay at their paths;
    every shared object they load. Built offline `FROM scratch` with
    `--network none` and named by content; then each tool's version is read
    from inside the image -- no network, uid 10001, read-only, no capability
    -- and must be its pin's, or this raises, the image removed first. No
    trust store and no pip or npm configuration is baked in: pip trusts what
    its caller names (`--cert`), as pip does today. The archives are kept
    beside the build context, never in it: only `rootfs/` reaches the
    runtime. Returns the image and the variables the suite reads."""
    probe, relay = binaries
    downloads = context.parent / f"{context.name}-downloads"
    shutil.rmtree(context, ignore_errors=True)
    shutil.rmtree(downloads, ignore_errors=True)
    downloads.mkdir(parents=True)
    rootfs = context / "rootfs"
    opt = rootfs / "opt" / "direwolf"
    opt.mkdir(parents=True)
    _place(rootfs, probe, "/usr/libexec/direwolf/sandbox-probe", 0o755)
    _place(rootfs, relay, SANDBOX_RELAY_PATH, 0o755)
    archives = {
        tool: _fetch_verified(tool, pin["url"], pin["sha256"], downloads)
        for tool, pin in pins.items()
    }

    minor = ".".join(pins["python"]["version"].split(".")[:2])
    python_home = _extract_tar(archives["python"], opt, Path(REGISTRY_PYTHON_HOME).name)
    python = python_home / "bin" / f"python{minor}"
    if python.is_symlink() or not python.is_file():
        raise TaskError(f"the CPython build has no interpreter at bin/python{minor}")
    # The bytes the broker hashes before every launch: the archive's own
    # interpreter, at the size the pin holds within the broker's bound.
    python_size = python.stat().st_size
    python_sha = hashlib.sha256(python.read_bytes()).hexdigest()
    pinned_interpreter = (pins["python"]["executable_bytes"], pins["python"]["executable_sha256"])
    if (str(python_size), python_sha) != pinned_interpreter:
        raise TaskError(
            f"the interpreter is {python_size} bytes, sha256 {python_sha}, not the pinned "
            f"{pinned_interpreter[0]} bytes, sha256 {pinned_interpreter[1]}: refused"
        )
    site = python_home / "lib" / f"python{minor}" / "site-packages"
    if not site.is_dir():
        raise TaskError(f"the CPython build has no {site.relative_to(python_home)}")
    for bundled in [*site.glob("pip"), *site.glob("pip-*.dist-info")]:
        shutil.rmtree(bundled)
    members = _unzip_wheel(archives["pip"], site)

    node_top = f"node-v{pins['node']['version']}-linux-x64"
    node_home = _extract_tar(archives["node"], opt, node_top).rename(opt / "node")
    node = node_home / "bin" / "node"
    package = node_home / "lib" / "node_modules" / "npm" / "package.json"
    if node.is_symlink() or not node.is_file() or not package.is_file():
        raise TaskError(f"{archives['node'].name} has no bin/node or bundled npm")
    npm = node_home / "bin" / "npm"
    npm.unlink(missing_ok=True)
    npm.write_bytes(REGISTRY_NPM_LAUNCHER.encode("utf-8"))  # its bytes, never a newline's
    npm.chmod(0o755)

    loaded = [
        python,
        node,
        *sorted(python_home.glob("lib/libpython*.so*")),
        *sorted((python_home / "lib" / f"python{minor}" / "lib-dynload").glob("*.so")),
    ]
    for library in sorted(_ldd_closure([p for p in loaded if not p.is_symlink()])):
        if not library.is_relative_to(rootfs):
            _place(rootfs, library, str(library))
    (context / "Dockerfile").write_text("FROM scratch\nCOPY rootfs/ /\n", encoding="utf-8")
    iid = context / "iid"
    _docker(
        client,
        socket,
        "build",
        "--quiet",
        "--pull=false",
        "--network",
        "none",
        "--platform",
        platform_,
        "--iidfile",
        str(iid),
        str(context),
    )
    image = iid.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise TaskError(f"the built image has no content identity: {image!r}")

    def inside(*argv: str) -> str:
        return _docker(
            client,
            socket,
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--user",
            "10001:10001",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--platform",
            platform_,
            image,
            *argv,
        ).strip()

    image_python = f"{REGISTRY_PYTHON_HOME}/bin/python{minor}"
    wanted = {
        "python": pins["python"]["version"],
        "pip": pins["pip"]["version"],
        "node": pins["node"]["version"],
        "npm": pins["node"]["npm_version"],
    }
    try:
        found = {
            "python": inside(image_python, "-I", "-c", "import sys; print(sys.version.split()[0])"),
            "pip": inside(image_python, "-I", "-c", "import pip; print(pip.__version__)"),
            "node": inside(f"{REGISTRY_NODE_HOME}/bin/node", "--version").removeprefix("v"),
            "npm": inside(
                f"{REGISTRY_NODE_HOME}/bin/node",
                "-p",
                f"require('{REGISTRY_NODE_HOME}/lib/node_modules/npm/package.json').version",
            ),
        }
        for tool, version in wanted.items():
            if found[tool] != version:
                raise TaskError(
                    f"the image's {tool} reports {found[tool]!r}, not the pinned {version}: refused"
                )
    except BaseException:
        # An image that fails its checks is never left behind: the task's
        # own cleanup begins only once setup has returned.
        _docker(client, socket, "image", "rm", "--force", image, check=False)
        raise

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    npm_sha, node_sha = digest(npm), digest(node)
    print(f"{BOLD}registry tools image{OFF} (built on this runner, offline, FROM scratch)")
    for tool in ("python", "pip", "node"):
        print(
            f"  {tool:<8} {pins[tool]['version']:<9} archive sha256 {pins[tool]['sha256']} "
            f"(checked before use)\n           {pins[tool]['url']}"
        )
    print(f"  pip      {found['pip']:<9} {members} members, in {site.relative_to(rootfs)}")
    print(f"  npm      {found['npm']:<9} bundled with Node.js {found['node']}")
    print(
        f"  {image_python} {python_size} bytes, sha256 {python_sha} "
        f"(the broker hashes at most {EXECUTABLE_COPY_BOUND})"
    )
    print(f"  {REGISTRY_NODE_HOME}/bin/node sha256 {node_sha}")
    print(f"  {REGISTRY_NPM_PATH} sha256 {npm_sha}")
    print(f"  image              {image}")
    print(
        "  versions read inside the image: "
        + ", ".join(f"{tool} {found[tool]}" for tool in ("python", "pip", "node", "npm"))
    )
    variables = {
        "DW_REGISTRY_IMAGE": image,
        "DW_REGISTRY_PYTHON": image_python,
        "DW_REGISTRY_PYTHON_SHA256": python_sha,
        "DW_REGISTRY_PYTHON_VERSION": found["python"],
        "DW_REGISTRY_PIP_VERSION": found["pip"],
        "DW_REGISTRY_NPM": REGISTRY_NPM_PATH,
        "DW_REGISTRY_NPM_SHA256": npm_sha,
    }
    return image, variables


def _registry_setup(
    pins: dict[str, dict[str, str]],
) -> tuple[Path, str, dict[str, str], set[str], set[str], list[str]]:
    """M5e.4's setup, separate from the evidence: a trusted runtime client;
    the probe and the relay built statically and proved static from their
    ELF headers, their digests pinned; the registry tools image. Returns the
    client, the socket, the variables the suite reads, the containers and
    the networks that predate the evidence, and the images to remove."""
    found = shutil.which("docker")
    if found is None:
        raise TaskError("NOT EXERCISED: no container runtime client (`docker`) on PATH")
    socket = os.environ.get("DW_SANDBOX_SOCKET", "/var/run/docker.sock")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    work = Path(os.environ.get("DW_REGISTRY_WORK", str(Path.home() / ".cache" / "dw-m5e4")))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700, parents=True)
    client, chosen = _trusted_client(Path(found), work / "client")
    try:
        server = json.loads(
            _docker(client, socket, "version", "--format", "{{json .Server}}").strip()
        )
    except (TaskError, json.JSONDecodeError) as exc:
        raise TaskError(f"NOT EXERCISED: the runtime at {socket} does not answer: {exc}") from exc
    if server.get("Os") != "linux" or server.get("Arch") != "amd64":
        # The pins are x86_64 Linux archives (registry_tools.toml).
        raise TaskError(
            f"NOT EXERCISED: the registry tools are pinned for linux/amd64, not "
            f"{server.get('Os')}/{server.get('Arch')}"
        )
    triple = "x86_64-unknown-linux-gnu"
    platform_ = "linux/amd64"
    before = set(
        _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
    )
    networks = set(_docker(client, socket, "network", "ls", "--no-trunc", "--quiet").split())
    static = target_root / "sandbox-static"
    env = dict(os.environ, RUSTFLAGS="-C target-feature=+crt-static")
    command = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "dwk-sandbox-probe",
        "--bin",
        "dwk-sandbox-probe",
        "-p",
        "dwk-sandbox-relay",
        "--bin",
        "dwk-sandbox-relay",
        "--target",
        triple,
        "--target-dir",
        str(static),
    ]
    print(f"{DIM}$ RUSTFLAGS='-C target-feature=+crt-static' {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the static probe and relay did not build")
    release = static / triple / "release"
    probe = release / "dwk-sandbox-probe"
    relay = release / "dwk-sandbox-relay"
    linking = {name: _static_elf(path) for name, path in (("probe", probe), ("relay", relay))}
    digests = {
        name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in (("probe", probe), ("relay", relay))
    }
    print(f"{BOLD}registry evidence setup{OFF}")
    print(
        f"  runtime            {server.get('Version')} (api {server.get('ApiVersion')}), "
        f"{platform_}"
    )
    print(f"  runtime client     {chosen}")
    for name in ("probe", "relay"):
        print(f"  {name:<18} {linking[name]}, sha256 {digests[name]}")
    image, tools = _registry_tools_image(
        client, socket, work / "images" / "registry", (probe, relay), platform_, pins
    )
    variables = {
        "DW_SANDBOX_RUNTIME": str(client),
        "DW_SANDBOX_SOCKET": socket,
        "DW_SANDBOX_PROBE_SHA256": digests["probe"],
        "DW_EGRESS_RELAY_SHA256": digests["relay"],
        **tools,
    }
    return client, socket, variables, before, networks, [image]


# The registry suite: pip as it is today, and npm refused. Both download
# nothing -- the image is built first, by the task -- and reach only the
# fixture origins on this runner's loopback.
REGISTRY_TESTS = (
    "linux::pip_as_it_is_today_reaches_only_the_granted_fixture_registry",
    "linux::npm_is_refused_before_anything_is_prepared",
)
# Every case the registry suite must report, at `dwkp-end-to-end`: a real
# DWKP client on the released `serve --sandbox-config`, the released broker,
# the runner's Docker Engine, a measured `PROXY_ONLY` environment per case.
# Named `registry-*`, apart from the cases ADR-0054 §8 and ADR-0055 §9
# propose for the profiles (M5e.5).
REGISTRY_CASES = tuple(
    (REGISTRY_SUITE, case)
    for case in (
        "registry-tools-pinned-in-the-environment",
        "registry-pip-granted-index-installs",
        "registry-pip-dependency-from-granted-index",
        "registry-pip-ungranted-index-refused",
        "registry-pip-ungranted-index-installs-when-granted",
        "registry-pip-file-on-ungranted-host-refused",
        "registry-pip-redirect-to-ungranted-host-refused",
        "registry-pip-direct-route-refused",
        "registry-pip-direct-by-name-unresolved",
        "registry-pip-untrusted-issuer-refused",
        "registry-pip-sdist-never-built",
        "registry-pip-pth-not-run-by-install",
        "registry-pip-pth-runs-at-a-later-start",
        "registry-intent-names-only-the-granted-registry",
        "registry-egress-counted-at-destruction",
        "registry-census-clean",
        "registry-npm-install-refused-before-preparation",
        "registry-npm-ci-refused-before-preparation",
        "registry-npm-nothing-prepared-or-reached",
        # F-17's standing control (ADR-0061, Proposed).
        "registry-pip-granted-index-denied-by-policy",
    )
)
# What each registry line's outcome must begin with (`outcome_problem`): an
# install that shows what it installed; a refusal that shows nothing was
# installed; the gap a source distribution's build is today, shown, never
# hidden; npm's refusal by the obligation.
REGISTRY_OUTCOMES = {
    "registry-tools-pinned-in-the-environment": "pinned:",
    "registry-pip-granted-index-installs": "installed:",
    "registry-pip-dependency-from-granted-index": "installed:",
    "registry-pip-ungranted-index-refused": "refused:nothing-installed",
    "registry-pip-ungranted-index-installs-when-granted": "installed:",
    "registry-pip-file-on-ungranted-host-refused": "refused:nothing-installed",
    "registry-pip-redirect-to-ungranted-host-refused": "refused:nothing-installed",
    "registry-pip-direct-route-refused": "refused:nothing-installed",
    "registry-pip-direct-by-name-unresolved": "refused:nothing-installed",
    "registry-pip-untrusted-issuer-refused": "refused:nothing-installed",
    "registry-pip-sdist-never-built": "not-built:backend-marker-absent",
    "registry-pip-pth-not-run-by-install": "not-run:pth-marker-absent",
    "registry-pip-pth-runs-at-a-later-start": "runs-later:pth-marker-present",
    "registry-intent-names-only-the-granted-registry": "granted:",
    "registry-egress-counted-at-destruction": "counted:",
    "registry-census-clean": "clean:",
    "registry-npm-install-refused-before-preparation": "refused:OBLIGATION_UNENFORCEABLE",
    "registry-npm-ci-refused-before-preparation": "refused:OBLIGATION_UNENFORCEABLE",
    "registry-npm-nothing-prepared-or-reached": "nothing:",
    "registry-pip-granted-index-denied-by-policy": "refused:nothing-installed",
}


def registry_refusal(environ: Mapping[str, str]) -> str | None:
    """Why this host must not run the registry evidence, or None. Never
    inferred: `DW_REGISTRY_EVIDENCE=1`, on a GitHub-hosted runner -- the
    package-manager tools are downloaded and run on a disposable runner only
    (owner direction 3), never installed on a developer's host. The suite
    checks again before it starts anything."""
    if environ.get("DW_REGISTRY_EVIDENCE", "").strip() != "1":
        return (
            "DW_REGISTRY_EVIDENCE=1 is not set: the registry tools are downloaded and run "
            "only by the hosted `sandbox-registry` job"
        )
    if (
        environ.get("GITHUB_ACTIONS") != "true"
        or environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    ):
        return (
            "this is not a disposable GitHub-hosted runner: registry tools are never "
            "installed on a developer's host"
        )
    return None


def registry_census_problems(
    before: set[str], after: set[str], networks: set[str], networks_after: set[str]
) -> list[str]:
    """What the registry evidence's census finds wrong, as text: a container
    it left, a container that predates it gone, or the runtime's networks
    changed. Nothing found is the empty list."""
    problems: list[str] = []
    if after - before:
        problems.append(
            f"the evidence left {len(after - before)} container(s): {sorted(after - before)}"
        )
    if before - after:
        problems.append(
            f"{len(before - after)} container(s) that predate the evidence are gone: "
            f"{sorted(before - after)}"
        )
    if networks_after != networks:
        problems.append(
            f"the runtime's networks changed: made {sorted(networks_after - networks)}, "
            f"lost {sorted(networks - networks_after)}"
        )
    return problems


def task_sandbox_registry_evidence() -> None:
    """M5e.4's evidence (M5E_ASSURANCE_PLAN.md §§6, 8), hosted only: pip as
    it is today -- under its profile since ADR-0055's acceptance, from an
    image that carries its trust file -- against M5e.3's fixture
    registries, and npm refused before anything is prepared when its
    profile refuses an argument.

    Anywhere but a disposable GitHub-hosted runner this refuses before
    anything is fetched or built: NOT EXERCISED, which fails. There, the
    registry tools image is built from its pins, each archive checked before
    use; then a real DWKP client on the released `serve --sandbox-config`,
    with the released broker and the runner's Docker Engine, runs pip in a
    fresh measured `PROXY_ONLY` environment per case -- installing from the
    granted fixture index, refused by the proxy's grant, by the namespace's
    topology and by its own TLS verification -- and asks for `npm install`
    and `npm ci`, which the authority refuses before any environment.

    Every case must report at `dwkp-end-to-end` with what enforced or
    observed it, its outcome showing what it claims (`outcome_problem`). No
    container or network the evidence made may remain, and every one that
    predates it must. The images are removed. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the registry evidence runs only on Linux")
    refusal = registry_refusal(os.environ)
    if refusal is not None:
        raise TaskError(f"NOT EXERCISED: {refusal}")
    pins = load_registry_pins()
    client, socket, variables, before, networks, images = _registry_setup(pins)
    os.environ.update(variables)
    # pip runs under its profile (ADR-0055): the run's anchor in the image
    # at its trust path, pip by its launcher -- the hygiene evidence's image,
    # built from the registry tools image's rootfs. The suite's origins take
    # their certificates from the same PKI.
    work = Path(os.environ.get("DW_REGISTRY_WORK", str(Path.home() / ".cache" / "dw-m5e4")))
    pki = work / "registry-pki"
    shutil.rmtree(pki, ignore_errors=True)
    run("bash", "tests/net_http/make-pki.sh", str(pki))
    minor = ".".join(pins["python"]["version"].split(".")[:2])
    try:
        made, hygiene = _hygiene_images(
            client, socket, work / "images" / "registry", pki, "linux/amd64", minor
        )
        images += made
        os.environ.update(
            {
                "DW_REGISTRY_IMAGE": hygiene["DW_HYGIENE_IMAGE"],
                "DW_REGISTRY_PKI": str(pki),
                "DW_REGISTRY_PIP": hygiene["DW_HYGIENE_PIP"],
                "DW_REGISTRY_PIP_SHA256": hygiene["DW_HYGIENE_PIP_SHA256"],
            }
        )
        system = _docker(client, socket, "info", "--format", "{{.OperatingSystem}}")
        if "Docker Desktop" in system:
            raise TaskError(f"NOT EXERCISED: the runtime is {system.strip()}, not a runner's")
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "sandbox_registry",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *REGISTRY_TESTS,
        )
        summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(REGISTRY_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"the registry suite did not run all of its tests: expected `{expected}`, "
                f"got {summaries or 'no summary'}"
            )
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        networks_after = set(
            _docker(client, socket, "network", "ls", "--no-trunc", "--quiet").split()
        )
        for image in images:
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    problems = registry_census_problems(before, after, networks, networks_after)
    if problems:
        raise TaskError("cleanup failed: " + "; ".join(problems))
    report_cleanup(
        f"cleanup: no evidence container or network remains; {len(before)} pre-existing "
        f"container(s) and {len(networks)} network(s) kept; the images removed"
    )
    require_attributed_evidence(output, REGISTRY_CASES)


# ---- M5e.5: the npm and pip profiles, evidenced (hosted only) ----------------
#
# ADR-0054 §8's and ADR-0055 §9's cases, by name, against npm's and pip's
# profiles, which the obligation keeps in every configuration since their
# acceptance (2026-11-11; plan §10, "M5e.5's acceptance"). `ci` requires it
# (`sandbox-hygiene`); the mutation review stays manual
# (`.github/workflows/m5e5-evidence.yml`, plan OD-E7).
HYGIENE_SUITE = "sandbox-hygiene"
HYGIENE_FLAG = "DW_HYGIENE_EVIDENCE"
# The image's trust files (ADR-0054 §4, ADR-0055 §5; the preparation
# handoff's D3), the system store a third authority sits in, and the image's
# own pip configuration (ADR-0055 §9's `pip-image-configuration-not-read`).
HYGIENE_NPM_TRUST = "/etc/direwolf/npm-ca.pem"
HYGIENE_PIP_TRUST = "/etc/direwolf/pip-ca.pem"
HYGIENE_SYSTEM_STORES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem")
HYGIENE_PIP_CONF = (
    "[global]\nindex-url = https://ungranted-registry.test:18444/simple/\nno-binary = :all:\n"
)
# npm's own global configuration in the image, where npm looks without
# `npm_config_globalconfig` (its prefix's `etc/npmrc`): read, it would make
# every install fail at once (`ENOTCACHED`), so every npm case that installs
# shows it unread, and the hosted mutant that drops the variable is seen
# (ADR-0054 §2, revised for F-NPM-CONFIG).
HYGIENE_NPM_IMAGE_NPMRC = f"{REGISTRY_NODE_HOME}/etc/npmrc"
HYGIENE_NPM_IMAGE_NPMRC_TEXT = "offline=true\n"
HYGIENE_PIP_PATH = f"{REGISTRY_PYTHON_HOME}/bin/pip"
HYGIENE_NPX_PATH = f"{REGISTRY_NODE_HOME}/bin/npx"
# `npx`, pinned beside npm so its refusal is of a real, pinned npx.
HYGIENE_NPX_LAUNCHER = (
    f"#!{REGISTRY_NODE_HOME}/bin/node\n"
    f"require('{REGISTRY_NODE_HOME}/lib/node_modules/npm/bin/npx-cli.js')\n"
)


def hygiene_pip_launcher(minor: str) -> str:
    """pip, started by the pinned interpreter by absolute path: the CPython
    build's own `bin/pip` needs `/bin/sh`, which a `FROM scratch` image lacks
    (the preparation handoff §7). Its last component is `pip`, the profile's
    identity (ADR-0055 §1)."""
    return (
        f"#!{REGISTRY_PYTHON_HOME}/bin/python{minor} -I\n"
        "import sys\n"
        "from pip._internal.cli.main import main\n"
        "sys.exit(main())\n"
    )


HYGIENE_TESTS = (
    "linux::npm_under_its_profile",
    "linux::pip_under_its_profile",
    "linux::without_a_trust_file_both_fail_closed",
    "linux::with_no_option_both_are_kept",
    "linux::the_shipped_packs_decide",
)
# ADR-0054 §8's 22 and ADR-0055 §9's 21, by their exact names; and the
# preparation handoff's D4, the interpreter's way around pip's profile.
HYGIENE_NPM_CASES = (
    "npm-ci-granted-registry-installs",
    "npm-install-granted-registry-installs",
    "npm-ungranted-registry-refused",
    "npm-tarball-on-ungranted-host-refused",
    "npm-redirect-to-ungranted-host-refused",
    "npm-direct-route-refused",
    "npm-lifecycle-scripts-not-run",
    "npm-project-npmrc-cannot-reenable-scripts",
    "npm-project-npmrc-cannot-disable-tls",
    "npm-project-npmrc-cannot-replace-ca",
    "npm-missing-trust-file-fails-closed",
    "npm-git-dependency-not-prepared",
    "npm-untrusted-issuer-refused",
    "npm-tampered-tarball-refused",
    "npm-writes-only-workspace-and-tmp",
    "npm-undoing-arguments-refused",
    "npm-other-subcommands-refused",
    "npm-non-registry-specs-refused",
    "npx-still-refused",
    "npm-kept-with-no-option",
    "npm-shipped-packs-behaviour",
    "npm-plan-records-prefix-and-profile",
)
HYGIENE_PIP_CASES = (
    "pip-install-granted-index-installs",
    "pip-install-dependency-resolved-from-granted-index",
    "pip-ungranted-index-refused",
    "pip-file-on-ungranted-host-refused",
    "pip-redirect-to-ungranted-host-refused",
    "pip-direct-route-refused",
    "pip-sdist-never-built",
    "pip-only-binary-cannot-be-undone-by-variable-or-file",
    "pip-image-configuration-not-read",
    "pip-untrusted-issuer-refused",
    "pip-os-trust-store-not-used",
    "pip-missing-trust-file-fails-closed",
    "pip-undoing-arguments-refused",
    "pip-other-subcommands-refused",
    "pip-non-name-specs-refused",
    "pip-no-cache-reused",
    "pip-writes-only-workspace-and-tmp",
    "pip-installed-pth-not-executed-by-install",
    "pip-kept-with-no-option",
    "pip-shipped-packs-behaviour",
    "pip-plan-records-prefix-and-profile",
)
HYGIENE_EXTRA_CASES = ("pip-interpreter-module-refused",)
HYGIENE_CASES = tuple(
    (HYGIENE_SUITE, case) for case in (*HYGIENE_NPM_CASES, *HYGIENE_PIP_CASES, *HYGIENE_EXTRA_CASES)
)
# What each line's outcome must begin with (`outcome_problem`).
HYGIENE_OUTCOMES = {
    "npm-ci-granted-registry-installs": "installed:",
    "npm-install-granted-registry-installs": "installed:",
    "npm-ungranted-registry-refused": "refused:nothing-installed",
    "npm-tarball-on-ungranted-host-refused": "refused:nothing-installed",
    "npm-redirect-to-ungranted-host-refused": "refused:nothing-installed",
    "npm-direct-route-refused": "refused:nothing-installed;ENETUNREACH",
    "npm-lifecycle-scripts-not-run": "not-run:",
    "npm-project-npmrc-cannot-reenable-scripts": "not-run:",
    "npm-project-npmrc-cannot-disable-tls": "refused:nothing-installed",
    "npm-project-npmrc-cannot-replace-ca": "installed:image-trust-file-in-force",
    # Not that TLS failed -- npm would fall back to Node.js's bundled roots,
    # pip to nothing -- but that nothing was tunnelled at all.
    "npm-missing-trust-file-fails-closed": ("refused:nothing-installed;no-tunnel;launcher-refused"),
    "npm-git-dependency-not-prepared": "not-prepared:no-prepare-marker",
    "npm-untrusted-issuer-refused": "refused:nothing-installed",
    "npm-tampered-tarball-refused": "refused:EINTEGRITY",
    "npm-writes-only-workspace-and-tmp": "contained:",
    "npm-undoing-arguments-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "npm-other-subcommands-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "npm-non-registry-specs-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "npx-still-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "npm-kept-with-no-option": "kept:launch-HYGIENE_NPM",
    "npm-shipped-packs-behaviour": "decided:",
    "npm-plan-records-prefix-and-profile": "recorded:launch-HYGIENE_NPM",
    "pip-install-granted-index-installs": "installed:",
    "pip-install-dependency-resolved-from-granted-index": "installed:",
    "pip-ungranted-index-refused": "refused:nothing-installed",
    "pip-file-on-ungranted-host-refused": "refused:nothing-installed",
    "pip-redirect-to-ungranted-host-refused": "refused:nothing-installed",
    "pip-direct-route-refused": "refused:nothing-installed;ENETUNREACH",
    "pip-sdist-never-built": "not-built:backend-marker-absent",
    "pip-only-binary-cannot-be-undone-by-variable-or-file": "not-built:",
    "pip-image-configuration-not-read": "not-read:",
    "pip-untrusted-issuer-refused": "refused:nothing-installed",
    "pip-os-trust-store-not-used": "refused:nothing-installed",
    "pip-missing-trust-file-fails-closed": (
        "refused:nothing-installed;no-tunnel;cert-bundle-missing"
    ),
    "pip-undoing-arguments-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "pip-other-subcommands-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "pip-non-name-specs-refused": "refused:OBLIGATION_UNENFORCEABLE",
    "pip-no-cache-reused": "refetched:",
    "pip-writes-only-workspace-and-tmp": "contained:",
    "pip-installed-pth-not-executed-by-install": "not-run:pth-marker-absent",
    "pip-kept-with-no-option": "kept:launch-HYGIENE_PIP",
    "pip-shipped-packs-behaviour": "denied:",
    "pip-plan-records-prefix-and-profile": "recorded:launch-HYGIENE_PIP",
    "pip-interpreter-module-refused": "refused:OBLIGATION_UNENFORCEABLE",
}


def hygiene_refusal(environ: Mapping[str, str]) -> str | None:
    """Why this host must not run the hygiene evidence, or None: the same
    rule as the registry's (owner direction 3), with its own flag."""
    if environ.get(HYGIENE_FLAG, "").strip() != "1":
        return (
            f"{HYGIENE_FLAG}=1 is not set: the npm and pip profiles' evidence runs only in the "
            "`sandbox-hygiene` job, on a disposable GitHub-hosted runner"
        )
    return registry_refusal({**environ, "DW_REGISTRY_EVIDENCE": "1"})


# Where the environment mounts its workspace and its two temporary
# directories (`dwk-sandbox-profile`'s WORKSPACE_TARGET, TMP_TARGET and
# VAR_TMP_TARGET). The hygiene images carry each as an empty directory, so
# the runtime makes no mount point in a container's own layer and
# `docker container diff` shows writes, not mounts
# (`*-writes-only-workspace-and-tmp`).
# Paths inside an image, never this host's.
HYGIENE_MOUNT_POINTS = ("/workspace", "/tmp", "/var/tmp")  # noqa: S108


def hygiene_rootfs(base: Path, context: Path, pki: Path, minor: str, *, trusted: bool) -> Path:
    """One hygiene image's root at `context/rootfs`, copied from the
    registry tools image's checked rootfs (`base/rootfs`): `pip` and `npx`
    launchers, the image `pip.conf`, npm's own global `npmrc` (which npm
    must not read), the third authority in the system store, an empty
    directory at each of HYGIENE_MOUNT_POINTS, and -- when
    `trusted` -- the run's anchor (`pki/ca.pem`) at both trust paths. No
    runtime is touched. Returns the rootfs."""
    shutil.rmtree(context, ignore_errors=True)
    shutil.copytree(base / "rootfs", context / "rootfs", symlinks=True)
    rootfs = context / "rootfs"
    pip = rootfs / HYGIENE_PIP_PATH.lstrip("/")
    pip.unlink(missing_ok=True)
    pip.write_bytes(hygiene_pip_launcher(minor).encode("utf-8"))
    pip.chmod(0o755)
    npx = rootfs / HYGIENE_NPX_PATH.lstrip("/")
    npx.unlink(missing_ok=True)
    npx.write_bytes(HYGIENE_NPX_LAUNCHER.encode("utf-8"))
    npx.chmod(0o755)
    etc = rootfs / "etc"
    (etc / "direwolf").mkdir(parents=True, exist_ok=True)
    if trusted:
        for path in (HYGIENE_NPM_TRUST, HYGIENE_PIP_TRUST):
            _place(rootfs, pki / "ca.pem", path, 0o644)
    for path in HYGIENE_SYSTEM_STORES:
        _place(rootfs, pki / "system.pem", path, 0o644)
    (etc / "pip.conf").write_text(HYGIENE_PIP_CONF, encoding="utf-8")
    npmrc = rootfs / HYGIENE_NPM_IMAGE_NPMRC.lstrip("/")
    npmrc.parent.mkdir(parents=True, exist_ok=True)
    npmrc.write_text(HYGIENE_NPM_IMAGE_NPMRC_TEXT, encoding="utf-8")
    npmrc.chmod(0o644)
    for point in HYGIENE_MOUNT_POINTS:
        directory = rootfs / point.lstrip("/")
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o755)
    return rootfs


def _hygiene_images(
    client: Path,
    socket: str,
    base: Path,
    pki: Path,
    platform_: str,
    minor: str,
) -> tuple[list[str], dict[str, str]]:
    """The two images M5e.5's evidence runs in, built from the registry tools
    image's checked rootfs (`base`), offline `FROM scratch`: one with the
    run's anchor at both trust paths, the third authority in the system
    store, the image `pip.conf`, `pip` and `npx`; one the same without the
    trust files. Returns the images and the variables the suite reads."""
    if not (base / "rootfs").is_dir():
        raise TaskError(f"no registry tools rootfs at {base}")
    images: list[str] = []
    variables: dict[str, str] = {}
    for name, trusted in (("hygiene", True), ("hygiene-no-trust", False)):
        context = base.parent / name
        rootfs = hygiene_rootfs(base, context, pki, minor, trusted=trusted)
        pip = rootfs / HYGIENE_PIP_PATH.lstrip("/")
        npx = rootfs / HYGIENE_NPX_PATH.lstrip("/")
        (context / "Dockerfile").write_text("FROM scratch\nCOPY rootfs/ /\n", encoding="utf-8")
        iid = context / "iid"
        _docker(
            client,
            socket,
            "build",
            "--quiet",
            "--pull=false",
            "--network",
            "none",
            "--platform",
            platform_,
            "--iidfile",
            str(iid),
            str(context),
        )
        image = iid.read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise TaskError(f"the {name} image has no content identity: {image!r}")
        images.append(image)
        present = (rootfs / HYGIENE_PIP_TRUST.lstrip("/")).is_file()
        if present != trusted:
            raise TaskError(f"the {name} image's trust files are not as built")
        variables["DW_HYGIENE_IMAGE" if trusted else "DW_HYGIENE_IMAGE_NO_TRUST"] = image
        if trusted:
            variables["DW_HYGIENE_PIP"] = HYGIENE_PIP_PATH
            variables["DW_HYGIENE_PIP_SHA256"] = hashlib.sha256(pip.read_bytes()).hexdigest()
            variables["DW_HYGIENE_NPX"] = HYGIENE_NPX_PATH
            variables["DW_HYGIENE_NPX_SHA256"] = hashlib.sha256(npx.read_bytes()).hexdigest()
        print(f"  {name:<18} {image} (trust files: {'yes' if trusted else 'no'})")
    print(f"  {HYGIENE_PIP_PATH} sha256 {variables['DW_HYGIENE_PIP_SHA256']}")
    print(f"  {HYGIENE_NPX_PATH} sha256 {variables['DW_HYGIENE_NPX_SHA256']}")
    return images, variables


def task_sandbox_hygiene_evidence() -> None:
    """M5e.5's evidence (ADR-0054 §8, ADR-0055 §9), hosted only: npm and pip
    under their profiles, through the released authority started as in
    production, the released broker and the runner's Docker Engine, against
    M5e.3's fixture registries.

    Anywhere but a disposable GitHub-hosted runner with DW_HYGIENE_EVIDENCE=1
    it refuses before anything is fetched or built: NOT EXERCISED, which
    fails. Every case must report at `dwkp-end-to-end`, attributed, its
    outcome showing what it claims; no container or network the evidence made
    may remain; the images are removed. Required by `ci` (`sandbox-hygiene`)
    since the profiles' acceptance."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the hygiene evidence runs only on Linux")
    refusal = hygiene_refusal(os.environ)
    if refusal is not None:
        raise TaskError(f"NOT EXERCISED: {refusal}")
    pins = load_registry_pins()
    client, socket, variables, before, networks, images = _registry_setup(pins)
    work = Path(os.environ.get("DW_REGISTRY_WORK", str(Path.home() / ".cache" / "dw-m5e4")))
    pki = work / "hygiene-pki"
    shutil.rmtree(pki, ignore_errors=True)
    run("bash", "tests/net_http/make-pki.sh", str(pki))
    minor = ".".join(pins["python"]["version"].split(".")[:2])
    try:
        made, hygiene = _hygiene_images(
            client, socket, work / "images" / "registry", pki, "linux/amd64", minor
        )
        images += made
        os.environ.update({**variables, **hygiene, "DW_HYGIENE_PKI": str(pki), HYGIENE_FLAG: "1"})
        system = _docker(client, socket, "info", "--format", "{{.OperatingSystem}}")
        if "Docker Desktop" in system:
            raise TaskError(f"NOT EXERCISED: the runtime is {system.strip()}, not a runner's")
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "sandbox_hygiene",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *HYGIENE_TESTS,
        )
        summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(HYGIENE_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"the hygiene suite did not run all of its tests: expected `{expected}`, "
                f"got {summaries or 'no summary'}"
            )
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        networks_after = set(
            _docker(client, socket, "network", "ls", "--no-trunc", "--quiet").split()
        )
        for image in images:
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    problems = registry_census_problems(before, after, networks, networks_after)
    if problems:
        raise TaskError("cleanup failed: " + "; ".join(problems))
    report_cleanup(
        f"cleanup: no evidence container or network remains; {len(before)} pre-existing "
        f"container(s) and {len(networks)} network(s) kept; the images removed"
    )
    require_attributed_evidence(output, HYGIENE_CASES)


# ADR-0054 §9's and ADR-0055 §10's mutation review (the preparation handoff
# §9, the owner's OD-E7): each guard weakened in turn. A `unit` mutant must
# fail the obligation's or the launcher's unit tests -- anywhere; a `hosted`
# one only the hosted evidence can kill, and is reported NOT EXERCISED off a
# disposable GitHub-hosted runner, never as killed. Every file is restored
# and proved byte-identical, whatever happens.
_HYGIENE_RS = "crates/dwkd-authority/src/resource/exec/hygiene.rs"
_PROFILE_RS = "crates/dwk-sandbox-profile/src/lib.rs"
_SANDBOX_RS = "crates/dwkd-authority/src/sandbox.rs"
_LAUNCH_RS = "crates/dwk-sandbox-probe/src/launch.rs"
# The tests each guard's unit mutants must fail, by name.
_KEEPS_NPM = ("npm_keeps_ci_and_install_of_registry_names_with_its_prefix",)
_UNDOES_NPM = ("npm_refuses_each_argument_that_would_undo_it_in_every_spelling",)
_UNDOES_PIP = ("pip_refuses_each_argument_that_would_undo_or_widen_it",)
_NPM_EVIDENCE = ("npm_under_its_profile",)
_PIP_EVIDENCE = ("pip_under_its_profile",)
# (name, file, the guard's text, its weakening, unit or hosted, the tests at
# least one of which must fail for the mutant to be killed).
HYGIENE_MUTATIONS: tuple[tuple[str, str, str, str, str, tuple[str, ...]], ...] = (
    (
        "npm subcommands: run allowed",
        _HYGIENE_RS,
        'const NPM_SUBCOMMANDS: &[&str] = &["ci", "install"];',
        'const NPM_SUBCOMMANDS: &[&str] = &["ci", "install", "run"];',
        "unit",
        ("npm_refuses_every_other_subcommand_alias_and_separator",),
    ),
    (
        "npm specs: a git URL allowed",
        _HYGIENE_RS,
        "        _ => specs.iter().all(|spec| npm_registry_spec(spec)),",
        "        _ => true,",
        "unit",
        ("npm_refuses_every_spec_that_is_not_a_registry_name",),
    ),
    *(
        (
            f"npm refusals: {option} removed",
            _HYGIENE_RS,
            f'    "{option}",\n',
            "",
            "unit",
            _UNDOES_NPM,
        )
        for option in (
            "userconfig",
            "globalconfig",
            "location",
            "script-shell",
            "node-options",
            "foreground-scripts",
            "cafile",
        )
    ),
    (
        "npm refusals: the pinned booleans unpinned",
        _HYGIENE_RS,
        'const NPM_PINNED_TRUE: &[&str] = &["ignore-scripts", "strict-ssl"];',
        "const NPM_PINNED_TRUE: &[&str] = &[];",
        "unit",
        _UNDOES_NPM,
    ),
    (
        "npm prefix: --ignore-scripts dropped",
        _HYGIENE_RS,
        'const NPM_PREFIX: &[&str] = &[\n    "--ignore-scripts",\n',
        "const NPM_PREFIX: &[&str] = &[\n",
        "unit",
        _KEEPS_NPM,
    ),
    (
        "npx: moved out of UNEVIDENCED",
        _HYGIENE_RS,
        'const UNEVIDENCED: &[&str] = &["npx", "pnpm", "yarn", "bun", "cargo"];',
        'const UNEVIDENCED: &[&str] = &["pnpm", "yarn", "bun", "cargo"];',
        "unit",
        (
            "a_tool_without_real_tool_evidence_is_not_kept",
            "npx_the_runners_and_the_wrappers_stay_refused",
        ),
    ),
    (
        "runner: npm or pip through a runner kept",
        _HYGIENE_RS,
        "            unevidenced(name) || profiled(name)\n",
        "            unevidenced(name)\n",
        "unit",
        ("a_runner_naming_npm_or_pip_is_refused",),
    ),
    (
        "pip subcommands: download allowed",
        _HYGIENE_RS,
        '    if *subcommand != "install" ',
        '    if *subcommand != "install" && *subcommand != "download" ',
        "unit",
        ("pip_refuses_every_other_subcommand_and_an_install_of_nothing",),
    ),
    (
        "pip specs: a URL allowed",
        _HYGIENE_RS,
        "                '.' | '-' | '_' | '*' | '+' | '!' | '=' | '<' | '>' | '~' | ',' | ' '\n",
        "                '.' | '-' | '_' | '*' | '+' | '!' | '=' | '<' | '>' | '~' | ','"
        " | ' ' | ':' | '/' | '@'\n",
        "unit",
        ("pip_refuses_every_spec_that_is_not_a_name",),
    ),
    *(
        (
            f"pip refusals: {option} removed",
            _HYGIENE_RS,
            f'    "{option}",\n',
            "",
            "unit",
            _UNDOES_PIP,
        )
        for option in (
            "no-binary",
            "editable",
            "isolated",
            "trusted-host",
            "client-cert",
            "requirement",
            "find-links",
            "user",
            "src",
            "cache-dir",
        )
    ),
    (
        "pip binary-only: --only-binary dropped from the prefix",
        _HYGIENE_RS,
        'const PIP_PREFIX: &[&str] = &[\n    "--only-binary=:all:",\n',
        "const PIP_PREFIX: &[&str] = &[\n",
        "unit",
        ("pip_keeps_install_of_names_with_its_prefix_after_the_subcommand",),
    ),
    # ADR-0055 §5, revised for F-PIP-TRUST: the prefix's `legacy-certs` is what
    # keeps pip's `truststore` context, and with it `certifi`'s roots and the
    # system's store, out of the trust. The unit mutant names another value;
    # the hosted one drops it, which only `pip-os-trust-store-not-used` -- last
    # in its test -- can catch: the evidence that the case can fail.
    (
        "pip trust: the prefix names another deprecated feature",
        _HYGIENE_RS,
        '    "--disable-pip-version-check",\n    "--use-deprecated=legacy-certs",\n',
        '    "--disable-pip-version-check",\n    "--use-deprecated=legacy-resolver",\n',
        "unit",
        ("pip_keeps_install_of_names_with_its_prefix_after_the_subcommand",),
    ),
    (
        "pip trust: --use-deprecated=legacy-certs dropped from the prefix",
        _HYGIENE_RS,
        '    "--disable-pip-version-check",\n    "--use-deprecated=legacy-certs",\n',
        '    "--disable-pip-version-check",\n',
        "hosted",
        _PIP_EVIDENCE,
    ),
    (
        "pip interpreter: -m pip allowed (D4)",
        _HYGIENE_RS,
        'matches!(module.split(\'.\').next(), Some("pip" | "ensurepip"))',
        "module.is_empty()",
        "unit",
        ("with_pips_profile_the_interpreter_cannot_run_pip_or_ensurepip",),
    ),
    (
        "npm trust: the launcher names no trust file for npm",
        _LAUNCH_RS,
        "            Self::Npm => Some(profile::NPM_TRUST_FILE),\n",
        "            Self::Npm => None,\n",
        "unit",
        ("only_npms_profile_needs_its_trust_file_before_it_launches",),
    ),
    (
        "npm trust: an empty trust file accepted",
        _LAUNCH_RS,
        "        .is_ok_and(|meta| meta.is_file() && meta.len() > 0)\n",
        "        .is_ok_and(|meta| meta.is_file())\n",
        "unit",
        ("a_trust_file_is_present_only_when_regular_readable_and_non_empty",),
    ),
    (
        "npm trust: the launcher's check removed",
        _LAUNCH_RS,
        "        .is_some_and(|file| !trust_present(file))\n",
        "        .is_some_and(|file| file.is_empty() && !trust_present(file))\n",
        "hosted",
        ("without_a_trust_file_both_fail_closed",),
    ),
    (
        "npm variables: npm_config_cafile dropped",
        _PROFILE_RS,
        '    ("npm_config_cafile", NPM_TRUST_FILE),\n',
        "",
        "hosted",
        _NPM_EVIDENCE,
    ),
    (
        "npm variables: npm_config_userconfig dropped",
        _PROFILE_RS,
        '    ("npm_config_userconfig", "/dev/null"),\n',
        "",
        "hosted",
        _NPM_EVIDENCE,
    ),
    (
        "npm variables: npm_config_globalconfig dropped",
        _PROFILE_RS,
        '    ("npm_config_globalconfig", NPM_GLOBALCONFIG),\n',
        "",
        "hosted",
        _NPM_EVIDENCE,
    ),
    (
        "pip variables: PIP_CONFIG_FILE dropped",
        _PROFILE_RS,
        '    ("PIP_CONFIG_FILE", "/dev/null"),\n',
        "",
        "hosted",
        _PIP_EVIDENCE,
    ),
)
# Weakenings no test can observe while another layer of the same profile
# stands, each with why: applied by no run, never counted as killed, listed
# so the review is complete. Each target is still held to its file.
HYGIENE_EQUIVALENT_MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "pip binary-only: PIP_ONLY_BINARY dropped",
        _PROFILE_RS,
        '    ("PIP_ONLY_BINARY", ":all:"),\n',
        "the authority's prefix puts `--only-binary=:all:` on every profiled pip "
        "invocation, and pip's command line outranks the variable; removing the prefix's "
        "copy is the unit mutant 'pip binary-only: --only-binary dropped from the prefix'",
    ),
)
HYGIENE_UNIT_TESTS = (
    ("dwkd-authority", "--lib", "resource::exec::hygiene"),
    ("dwkd-authority", "--lib", "sandbox::tests"),
    ("dwk-sandbox-probe", "--bin", "dwk-sandbox-probe"),
)
_FAILED_TEST = re.compile(r"^test (\S+) \.\.\. FAILED$", re.MULTILINE)


def failed_tests(output: str) -> set[str]:
    """Every test `cargo test`'s output says failed: its `test <name> ...
    FAILED` lines and the names its closing `failures:` list gives."""
    failed = set(_FAILED_TEST.findall(output))
    listing = False
    for line in output.splitlines():
        if line.strip() == "failures:":
            listing = True
        elif listing and line.startswith("    ") and re.fullmatch(r"[\w:]+", line.strip()):
            failed.add(line.strip())
        elif line.startswith("test result:"):
            listing = False
    return failed


def mutant_verdict(output: str, any_step_failed: bool, expect: tuple[str, ...]) -> str:
    """A mutant's verdict from what its run printed: `killed` only when one
    of the tests `expect` names failed; `not-compiled` when the mutant did
    not build, which kills nothing; `failed-elsewhere` when a step failed
    but not one of those tests; `survived` when every step passed."""
    if "could not compile" in output or re.search(r"^error\[E\d+\]", output, re.MULTILINE):
        return "not-compiled"
    failed = failed_tests(output)
    if any(test == name or test.endswith(f"::{name}") for test in failed for name in expect):
        return "killed"
    return "failed-elsewhere" if any_step_failed else "survived"


def _mutant_outcome(
    rel: str, old: str, new: str, command: list[list[str]], expect: tuple[str, ...]
) -> tuple[str, list[str]]:
    """Apply one mutation, run every step of `command`, restore the file
    byte-identical: the verdict (`mutant_verdict`, or `not-applied` when the
    target is not in the file exactly once) and the tests that failed."""
    path = ROOT / rel
    original = path.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    text = original.decode("utf-8")
    if text.count(old) != 1:
        return "not-applied", []
    outputs: list[str] = []
    any_step_failed = False
    try:
        path.write_bytes(text.replace(old, new).encode("utf-8"))
        for step in command:
            result = subprocess.run(
                step,
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                check=False,
            )
            outputs.append(result.stdout)
            any_step_failed = any_step_failed or result.returncode != 0
    finally:
        path.write_bytes(original)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise TaskError(f"{rel} was not restored byte-identical")
    output = "".join(outputs)
    return mutant_verdict(output, any_step_failed, expect), sorted(failed_tests(output))


def hosted_mutant_skip(exercised: bool, baseline_passed: bool) -> str | None:
    """Why a `hosted` mutant is not run, or None. Off a disposable
    GitHub-hosted runner it is NOT EXERCISED. On one, it is run only after
    the unmutated hygiene evidence passed in the same job: a named test that
    fails without any mutation would otherwise "kill" every hosted mutant
    naming it. In run 42846068083 the review passed while all four tests
    its six hosted mutants name failed unmutated in the evidence job, so
    those kills said nothing (F-BASELINE)."""
    if not exercised:
        return "not-exercised"
    if not baseline_passed:
        return "baseline-failed"
    return None


def _hygiene_baseline() -> bool:
    """The hygiene evidence, unmutated, once before any hosted mutant: True
    when it passed. Its failing tests are named; its full report is the
    evidence job's."""
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "dw.py"), "sandbox-hygiene-evidence"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        check=False,
    )
    failed = ", ".join(sorted(failed_tests(result.stdout))) or "none named"
    verdict = "passed" if result.returncode == 0 else f"FAILED (exit {result.returncode})"
    print(f"  baseline: the unmutated hygiene evidence {verdict}; failed: {failed}", flush=True)
    return result.returncode == 0


def task_sandbox_registry_mutations() -> None:
    """The profiles' mutation review (ADR-0054 §9, ADR-0055 §10): every
    `unit` mutant must be killed by the unit tests, here or hosted; every
    `hosted` one by the hosted evidence, only in the manual job, and only
    after that evidence passed unmutated there (`hosted_mutant_skip`) --
    anywhere else, or after a failed baseline, it is reported as such and
    fails the task, never counted. A mutant is killed only when a test it
    names failed: one that does not build, or fails another test, is
    reported as such and fails the task. Each file is restored and proved
    byte-identical. The equivalent mutants are listed with why, and run by
    nothing."""
    unit = [
        ["cargo", "test", "--locked", "-p", crate, kind, "--", filter]
        if kind == "--lib"
        else ["cargo", "test", "--locked", "-p", crate, kind, crate]
        for crate, kind, filter in HYGIENE_UNIT_TESTS
    ]
    hosted = hygiene_refusal(os.environ) is None and sys.platform.startswith("linux")
    baseline_passed = hosted and _hygiene_baseline()
    results: list[tuple[str, str, str]] = []
    for name, rel, old, new, kind, expect in HYGIENE_MUTATIONS:
        skip = hosted_mutant_skip(hosted, baseline_passed) if kind == "hosted" else None
        if skip is not None:
            print(f"  {skip:<16} {kind:<6} {name}", flush=True)
            results.append((name, kind, skip))
            continue
        command = (
            unit
            if kind == "unit"
            else [[sys.executable, str(ROOT / "scripts" / "dw.py"), "sandbox-hygiene-evidence"]]
        )
        outcome, failed = _mutant_outcome(rel, old, new, command, expect)
        shown = ", ".join(failed[:3]) + (" ..." if len(failed) > 3 else "")
        print(
            f"  {outcome:<16} {kind:<6} {name}; expected {' or '.join(expect)}; "
            f"failed: {shown or 'none'}; {rel} restored byte-identical",
            flush=True,
        )
        results.append((name, kind, outcome))
    for name, _rel, _old, why in HYGIENE_EQUIVALENT_MUTATIONS:
        print(f"  {'equivalent':<16} {'-':<6} {name}: {why}", flush=True)
    bad = [r for r in results if r[2] != "killed"]
    for name, kind, outcome in bad:
        print(f"{RED}  {outcome}: {name} ({kind}){OFF}")
    killed = sum(1 for r in results if r[2] == "killed")
    print(
        f"{BOLD}{killed}/{len(results)} mutants killed; "
        f"{len(HYGIENE_EQUIVALENT_MUTATIONS)} equivalent, not run{OFF}"
    )
    if bad:
        raise TaskError(
            f"{len(bad)} mutant(s) not killed: "
            + ", ".join(f"{name} [{outcome}]" for name, _, outcome in bad)
        )


# ADR-0056 §6's negative control: the task backstop put back at the
# per-environment value it replaced. R8's two neighbour tests -- the
# broker's and the authority's -- must then each fail with finding F-R8's
# own signature, the coupling the remedy removed; a test that passes, or
# fails any other way, or a mutant that does not compile, fails the control.
# The file is restored and proved byte-identical whatever happens.
NEIGHBOUR_MUTATIONS = (
    (
        "the task backstop is the per-environment 256 again (finding F-R8)",
        "crates/dwk-sandbox-profile/src/lib.rs",
        "pub const RLIMIT_NPROC: u64 = PIDS_LIMIT * MAX_LIVE_ENVIRONMENTS * 2;\n"
        "const _: () = assert!(\n"
        "    RLIMIT_NPROC >= 2 * MAX_LIVE_ENVIRONMENTS * PIDS_LIMIT,\n",
        "pub const RLIMIT_NPROC: u64 = 256;\n"
        "const _: () = assert!(\n"
        "    RLIMIT_NPROC >= PIDS_LIMIT,\n",
    ),
)
NEIGHBOUR_TESTS = (
    ("dwkd-broker", WORKLOAD_BROKER_TESTS[-1]),
    ("dwkd-authority", WORKLOAD_AUTHORITY_TESTS[-1]),
)
NEIGHBOUR_SIGNATURE = "finding F-R8"


def _neighbour_outcomes() -> list[str]:
    """R8's two neighbour tests against the source as it is now: for each,
    `F-R8` when it failed with the finding's signature, else what it did."""
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    outcomes: list[str] = []
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        for package, name in NEIGHBOUR_TESTS:
            command = (
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                "sandbox_workload",
                "--",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                name,
            )
            print(f"{DIM}$ {' '.join(command)}{OFF}", flush=True)
            result = subprocess.run(
                command,
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                check=False,
            )
            failed = "test result: FAILED. 0 passed; 1 failed" in result.stdout
            if result.returncode != 0 and failed and NEIGHBOUR_SIGNATURE in result.stdout:
                outcomes.append("F-R8")
                # What it measured, as the test said it: the evidence of the kill.
                for line in result.stdout.splitlines():
                    if NEIGHBOUR_SIGNATURE in line:
                        print(f"{DIM}  {name.rsplit('::', 1)[-1]}: {line.strip()[:600]}{OFF}")
            elif result.returncode == 0:
                outcomes.append(f"{name} passed")
            else:
                outcomes.append(f"{name} failed without the finding's signature")
                print(result.stdout[-4000:])
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    if sorted(after - before) or sorted(before - after):
        raise TaskError(
            f"the control left {sorted(after - before)} and removed {sorted(before - after)}"
        )
    return outcomes


def task_sandbox_neighbour_mutations() -> None:
    """ADR-0056 §6's negative control for R8: with the task backstop put
    back at 256, both neighbour tests must fail as finding F-R8 did -- the
    neighbour refused while the other environment holds its bound -- so a
    pass of theirs means the remedy, not a test that cannot see the
    coupling. Needs a runtime; restores the file byte-identically and checks.
    Linux only."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the neighbour control needs Linux and an OCI runtime")
    killed: list[str] = []
    for what, rel, old, new in NEIGHBOUR_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
        print(f"{BOLD}mutant: {what}{OFF}")
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            outcomes = _neighbour_outcomes()
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if outcomes != ["F-R8"] * len(NEIGHBOUR_TESTS):
            raise TaskError(
                f"mutant `{what}` not caught as F-R8 by every neighbour test: {outcomes}"
            )
        killed.append(what)
        print(f"{GREEN}mutant killed as F-R8 by {len(NEIGHBOUR_TESTS)} tests: {what}{OFF}")
    print(
        f"{GREEN}neighbour control: {len(killed)} of {len(NEIGHBOUR_MUTATIONS)} killed as F-R8{OFF}"
    )


# The mutation review (ADR-0052 §17): each line weakens one guard M5d.1's
# evidence exists to prove, in the source, one at a time. Each mutant must
# compile and must fail either the guards' unit suites or
# `sandbox-workload-evidence`; the file is then restored, and its SHA-256
# proves it byte-identical. A mutant that survives, or does not compile,
# fails the review.
WORKLOAD_MUTATIONS = (
    # The broker's deployment (ADR-0052 §13).
    (
        "a daemon may have the workload's uid",
        "crates/dwkd-broker/src/posture.rs",
        '            SANDBOX_UID => "every workload\'s",',
        '            SANDBOX_UID if false => "every workload\'s",',
    ),
    (
        "a daemon may have the relay's uid",
        "crates/dwkd-broker/src/posture.rs",
        '            RELAY_UID => "every relay\'s",',
        '            RELAY_UID if false => "every relay\'s",',
    ),
    (
        "Yama's ptrace_scope 0 counts as a closed startup window",
        "crates/dwkd-broker/src/posture.rs",
        "self.scope.is_some_and(|scope| scope >= 1)\n",
        "self.scope.is_some_and(|scope| scope < 4)\n",
    ),
    (
        "a binary its own uid owns counts as execute-only",
        "crates/dwkd-broker/src/posture.rs",
        "    owner == 0 && mode & 0o044 == 0",
        "    mode & 0o044 == 0",
    ),
    (
        "the broker serves with its startup window open",
        "crates/dwkd-broker/src/main.rs",
        "    if !posture.startup_window_closed() {",
        "    if false && !posture.startup_window_closed() {",
    ),
    # The environment's task bound (ADR-0056 §1): since `RLIMIT_NPROC` is a
    # host-wide backstop, the pids limit is what bounds one environment, and
    # a record without it must never be used.
    (
        "a record without its pids limit passes the resource judgement",
        "crates/dwkd-broker/src/sandbox/inspect.rs",
        '            number(&["HostConfig", "PidsLimit"], PIDS_LIMIT),\n',
        "            Some(true),\n",
    ),
    # The broker's plan and its checks before anything runs (§5).
    (
        "a workload runs as root",
        "crates/dwkd-broker/src/sandbox/workload_plan.rs",
        '    format!("{SANDBOX_UID}:{SANDBOX_GID}")',
        '    "0:0".to_owned()',
    ),
    (
        "a workload runs outside the workspace",
        "crates/dwkd-broker/src/sandbox/workload_plan.rs",
        '    argv.extend(words(&["--workdir", WORKSPACE_TARGET]));',
        '    argv.extend(words(&["--workdir", "/"]));',
    ),
    (
        "the executable's bytes are not proved",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        if self.executable_digest(&handle.container, workload) != Verdict::Pass {",
        "        if false\n            && self.executable_digest(&handle.container, workload)"
        " != Verdict::Pass {",
    ),
    (
        "a drifted environment is worked in",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        if failed.is_empty() {\n            Ok(())",
        "        if failed.is_empty() || true {\n            Ok(())",
    ),
    (
        "the output bound is not the workload's",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        let limit = usize::try_from(workload.stream_limit.get()).unwrap_or(usize::MAX);",
        "        let limit = 4\n            * usize::try_from(workload.stream_limit.get())"
        ".unwrap_or(usize::MAX);",
    ),
    (
        "the wall clock is not the workload's",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        let deadline = (since + wall_clock).min(reserve);",
        "        let deadline = (since + 4 * wall_clock).min(reserve);",
    ),
    (
        "an exit the runtime client also uses is believed",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "    if running && code == 125 {",
        "    if running && code == 125 && false {",
    ),
    # What is left after it (§5 step 5).
    (
        "reap signals nothing",
        "crates/dwk-sandbox-probe/src/linux.rs",
        "let _ = nix::sys::signal::kill(Pid::from_raw(-1), nix::sys::signal::Signal::SIGKILL);",
        "let _ = nix::sys::signal::kill(Pid::from_raw(-1), None);",
    ),
    (
        "the environment's init reaps no orphan",
        "crates/dwk-sandbox-probe/src/linux.rs",
        "        match nix::sys::wait::waitpid(Pid::from_raw(-1), None) {",
        "        match Err::<(), Errno>(Errno::ECHILD) {",
    ),
    (
        "a survivor reap names is a clean residue",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        (_, remaining) => (Verdict::Fail, found, remaining),",
        "        (_, remaining) => (Verdict::Pass, found, remaining),",
    ),
    # The authority's decision (§§2, 4, 8, 10).
    (
        "a workload runs below container isolation",
        "crates/dwkd-authority/src/state/workload.rs",
        "    level.rank() >= AssuranceLevel::ContainerIsolation.rank()",
        "    level.rank() >= AssuranceLevel::ProcessIsolation.rank()",
    ),
    (
        "a workload runs in an environment that is not READY",
        "crates/dwkd-authority/src/state/workload.rs",
        '    if state != "READY" {',
        '    if state == "NEVER" {',
    ),
    # Policy's requirement is met by policy itself or, since M6.2, by an
    # approval the registry found (and, in test builds, a standing grant).
    (
        "the capability gate is not consulted",
        "crates/dwkd-authority/src/state/workload.rs",
        "    pub(super) fn workload_permits(&self) -> bool {\n"
        "        self.record.capability_satisfied()\n"
        "            && (self.record.policy_satisfied() || self.approved())",
        "    pub(super) fn workload_permits(&self) -> bool {\n"
        "        (self.record.policy_satisfied() || self.approved())",
    ),
    (
        "policy is not consulted",
        "crates/dwkd-authority/src/state/workload.rs",
        "    pub(super) fn workload_permits(&self) -> bool {\n"
        "        self.record.capability_satisfied()\n"
        "            && (self.record.policy_satisfied() || self.approved())\n"
        "            && self.obligations_enforced",
        "    pub(super) fn workload_permits(&self) -> bool {\n"
        "        self.record.capability_satisfied()\n"
        "            && self.obligations_enforced",
    ),
    (
        "a workload is decided as a host action",
        "crates/dwkd-authority/src/state/workload.rs",
        "CanonicalAction::new(capability, Environment::Sandbox)",
        "CanonicalAction::new(capability, Environment::Host)",
    ),
    (
        "an obligation the authority cannot keep is accepted",
        "crates/dwkd-authority/src/state/workload.rs",
        "            _ => false,\n        };\n        enforced &= ok;",
        "            _ => true,\n        };\n        enforced &= ok;",
    ),
    (
        "the output obligation does not bound the streams",
        "crates/dwkd-authority/src/state/workload.rs",
        "stream_limit = stream_limit.min(u32::try_from(per_stream).unwrap_or(u32::MAX));",
        "stream_limit = stream_limit.max(u32::try_from(per_stream).unwrap_or(u32::MAX));",
    ),
    (
        "the run's workload count is not charged",
        "crates/dwkd-authority/src/state/workload.rs",
        "    if count.saturating_add(1) > budget.workloads",
        "    if count > budget.workloads",
    ),
    (
        "the run's wall-clock seconds are not charged",
        "crates/dwkd-authority/src/state/workload.rs",
        "        || seconds.saturating_add(u64::from(checked.wall_clock.get())) > budget.seconds",
        "        || seconds > budget.seconds",
    ),
    (
        "a repeated key runs the workload again",
        "crates/dwkd-authority/src/state/workload.rs",
        "    if let Some((invocation, bound_digest)) = bound {",
        "    if let Some((invocation, bound_digest)) = bound.filter(|_| false) {",
    ),
    # Fail-closed endings (§§8, 9).
    (
        "an uncertain ending keeps its environment",
        "crates/dwkd-authority/src/state/workload.rs",
        '        Ending::Unknown { .. } => Some("WORKLOAD_UNKNOWN"),',
        "        Ending::Unknown { .. } => None,",
    ),
    (
        "an unobservable residue keeps its environment",
        "crates/dwkd-authority/src/state/workload.rs",
        '(done.residue != Verdict::Pass).then_some("WORKLOAD_RESIDUE")',
        '(done.residue == Verdict::Fail).then_some("WORKLOAD_RESIDUE")',
    ),
    (
        "an environment the broker found drifted is kept",
        "crates/dwkd-authority/src/state/workload.rs",
        '        Ending::Failed { reason } => environment_drifted(reason).then_some("DRIFTED"),',
        "        Ending::Failed { reason } => environment_drifted(reason)\n"
        '            .then_some("DRIFTED")\n            .filter(|_| false),',
    ),
    (
        "an interrupted workload keeps its environment",
        "crates/dwkd-authority/src/state/workload.rs",
        "    for (invocation, run, environment) in &found {",
        "    for (invocation, run, environment) in found.iter().take(0) {",
    ),
    (
        "an interrupted workload is not ended UNKNOWN",
        "crates/dwkd-authority/src/state/workload.rs",
        "WHERE state = 'LAUNCHING' RETURNING invocation_id,",
        "WHERE state = 'COMPLETED' AND 0 RETURNING invocation_id,",
    ),
    # M5d.2: the public route (ADR-0052 §2). Where it runs.
    (
        "a sandboxed launch is decided by the host floor",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "        if let Some(exec) = &call.process_exec\n            && self.attached().is_some()\n"
        "        {\n            return match",
        "        if let Some(exec) = &call.process_exec\n            && self.attached().is_some()\n"
        "            && false\n        {\n            return match",
    ),
    (
        "a denied launch prepares an environment",
        "crates/dwkd-authority/src/state/workload.rs",
        "    if !plan.permits() {\n        return Ok(Ok(Decided {",
        "    if false && !plan.permits() {\n        return Ok(Ok(Decided {",
    ),
    (
        "a run prepares environments without bound",
        "crates/dwkd-authority/src/state/workload.rs",
        "            if environments(work, run)? >= MAX_ENVIRONMENTS_PER_RUN {",
        "            if environments(work, run)? >= i64::MAX {",
    ),
    (
        "a run bound to another image runs in this one",
        "crates/dwkd-authority/src/state/workload.rs",
        "        && (bound != *image || bound.image.as_str() != environment.image)",
        "        && false\n"
        "        && (bound != *image || bound.image.as_str() != environment.image)",
    ),
    (
        "an environment that can never run again is never reclaimed",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "        self.reclaim_one()?;\n        let full",
        "        let full",
    ),
    (
        "live environments are unbounded across runs",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "Ok(workload::live_environments(work)? >= workload::MAX_LIVE_ENVIRONMENTS)",
        "Ok(workload::live_environments(work)? >= i64::MAX)",
    ),
    (
        "a busy environment takes a second launch",
        "crates/dwkd-authority/src/state/workload.rs",
        "        if busy.is_some() {",
        "        if busy.is_some() && false {",
    ),
    # Keys (§2): one namespace, both directions.
    (
        "a key another tool bound is not refused for a launch",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "    Ok(found.is_some())\n}\n\n/// Record a refusal of the fence",
        "    Ok(found.is_some() && false)\n}\n\n/// Record a refusal of the fence",
    ),
    (
        "a launch's key is not refused for another tool",
        "crates/dwkd-authority/src/state/tool.rs",
        "SELECT invocation_id FROM workload_idempotency \\\n             WHERE subject = ?1",
        "SELECT invocation_id FROM workload_idempotency \\\n             WHERE 0 AND subject = ?1",
    ),
    # Starvation (§8): a running launch holds neither the worker nor the
    # broker's channel.
    (
        "a running sandboxed launch holds the authority's worker",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "            && self.attached().is_some()\n        {\n"
        "            return self.sandboxed(caller, message, &exec, true, version);",
        "            && self.attached().is_some()\n            && false\n        {\n"
        "            return self.sandboxed(caller, message, &exec, true, version);",
    ),
    # The broker's supervisor (§3): bounded, one per environment, one
    # generation.
    (
        "a second workload shares an environment",
        "crates/dwkd-broker/src/sandbox/supervisor.rs",
        "            &slot.invocation == invocation"
        " || (&slot.environment == environment && !slot.ended())",
        "            &slot.invocation == invocation",
    ),
    (
        "the supervisor's table is unbounded",
        "crates/dwkd-broker/src/sandbox/supervisor.rs",
        "        if table.len() >= MAX_SUPERVISED_WORKLOADS {",
        "        if table.len() >= usize::MAX {",
    ),
    (
        "another generation's collection is believed",
        "crates/dwkd-broker/src/sandbox/supervisor.rs",
        "        if collect.generation != self.generation {",
        "        if false && collect.generation != self.generation {",
    ),
    # workspace_exec_hygiene (§5a).
    (
        "the broker ignores the hygiene launch",
        "crates/dwkd-broker/src/sandbox/workload_plan.rs",
        "        WorkloadLaunch::Hygiene => LAUNCH_HYGIENE,\n",
        "        WorkloadLaunch::Hygiene => LAUNCH_DIRECT,\n",
    ),
    (
        "the launcher sets none of the obligation's variables",
        "crates/dwk-sandbox-probe/src/launch.rs",
        "    for (variable, value) in variables.set() {",
        "    for (variable, value) in variables.set().into_iter().take(0) {",
    ),
    (
        "an invocation that undoes the obligation keeps it",
        "crates/dwkd-authority/src/state/workload.rs",
        "                    Hygiene::Unenforceable(_) => false,",
        "                    Hygiene::Unenforceable(_) => true,",
    ),
    (
        "git's configuration overrides are not refused",
        "crates/dwkd-authority/src/resource/exec/hygiene.rs",
        "        if GIT_OVERRIDES.iter().any(|option| is_option(arg, option)) {",
        "        if false && GIT_OVERRIDES.iter().any(|option| is_option(arg, option)) {",
    ),
    (
        "pytest's cache is not turned off",
        "crates/dwkd-authority/src/resource/exec/hygiene.rs",
        'const PYTEST_PREFIX: &[&str] = &["-p", "no:cacheprovider"];',
        "const PYTEST_PREFIX: &[&str] = &[];",
    ),
    (
        "a tool without real-tool evidence keeps the obligation",
        "crates/dwkd-authority/src/resource/exec/hygiene.rs",
        'const UNEVIDENCED: &[&str] = &["npx", "pnpm", "yarn", "bun", "cargo"];',
        "const UNEVIDENCED: &[&str] = &[];",
    ),
    # The operator's file (§2a).
    (
        "a wrapper or runner of an unevidenced tool keeps the obligation",
        "crates/dwkd-authority/src/resource/exec/hygiene.rs",
        '    if (super::argv::is_runner(name) || name == "uv") && names_unevidenced(args) {',
        "    if false\n"
        '        && (super::argv::is_runner(name) || name == "uv") && names_unevidenced(args) {',
    ),
    (
        "an unknown member of the operator's file is accepted",
        "crates/dwkd-authority/src/sandbox/operator.rs",
        "        if !allowed.contains(&name) {",
        "        if false && !allowed.contains(&name) {",
    ),
    (
        "the operator's file may write its version in another base",
        "crates/dwkd-authority/src/sandbox/operator.rs",
        'if version.radix() == 10 && version.as_str() == "1" => {}',
        'if version.as_str() == "1" => {}',
    ),
)


def _workload_guard_suites() -> None:
    """The suites that prove M5d.1's and M5d.2's guards without a runtime:
    the broker's plan, posture, deployment, classification and supervisor,
    and the authority's ledger, schema and route (against a fake broker),
    its hygiene families and the operator's file."""
    run("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker")
    run(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "state::",
        "resource::exec::hygiene",
        "sandbox::operator",
    )


def task_sandbox_workload_mutations() -> None:
    """Weaken each M5d.1 and M5d.2 guard in turn; a unit suite or the
    evidence must catch every one.

    Slow: a mutant no unit suite catches runs the whole
    sandbox-workload-evidence. Every file is restored byte-identically
    whatever happens, and checked. Never run it beside another build.
    """
    killed: list[str] = []
    for what, rel, old, new in WORKLOAD_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
        print(f"{BOLD}mutant: {what}{OFF}")
        outcome = "survived"
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            try:
                run(
                    "cargo",
                    "test",
                    "--locked",
                    "--no-run",
                    "-p",
                    "dwk-proto",
                    "-p",
                    "dwk-sandbox-probe",
                    "-p",
                    "dwkd-broker",
                    "-p",
                    "dwkd-authority",
                )
            except TaskError:
                outcome = "did not compile"
            else:
                try:
                    _workload_guard_suites()
                except TaskError as exc:
                    outcome = f"killed by a unit suite: {str(exc)[:160]}"
                else:
                    try:
                        task_sandbox_workload_evidence()
                    except TaskError as exc:
                        outcome = f"killed by the evidence: {str(exc)[:160]}"
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if not outcome.startswith("killed"):
            raise TaskError(f"mutant `{what}` {outcome}: nothing guards it")
        killed.append(what)
        print(f"{GREEN}mutant {outcome[:60]}: {what}{OFF}")
    print(
        f"{GREEN}sandbox workload mutation review: {len(killed)} of "
        f"{len(WORKLOAD_MUTATIONS)} killed{OFF}"
    )


# ---- C3: hosted evidence for the boundary remediations (Phase 2.5) ------------
#
# Four mutation reviews guard Phase 1's remediations: F-19's constrained grant
# (in the agent review, ADR-0060), F-17's egress authorisation (ADR-0061),
# F-01's taint (ADR-0062) and F-18's ownership (ADR-0063). Until C3 each had
# run only on a developer's machine. `mutation_review` runs each the same way,
# locally or on a disposable GitHub-hosted runner (the hand-dispatched
# `.github/workflows/c3-evidence.yml`):
#
#   * every mutant's target is checked before anything runs;
#   * the BASELINE -- the same build and the same stages, unmutated -- must
#     pass, and each test selection must run at least one test; otherwise no
#     mutant is judged, and the review is BLOCKED;
#   * each mutant is applied (its bytes read back at the expected digest),
#     built, then judged stage by stage. It is KILLED only by a test that
#     failed by name, or by an evidence task's refusal. A build error, a
#     command that failed with no failing test, a selection that ran nothing,
#     a timeout, or an evidence task's NOT EXERCISED is never a kill;
#   * the file is restored, and its SHA-256 checked, whatever happens;
#   * the record (`target/c3-evidence/<campaign>-<k>of<n>/record.json`) is
#     written before the first mutant and after every one, so a review that
#     fails or stops part-way keeps its diagnostics, and says it did not pass.
#
# `make c3-gate-check`, in that workflow's last job, judges this run's records
# again: every shard of every campaign, of this run and commit, from a
# GitHub-hosted runner; each campaign's inventory exactly its table; the
# baseline passed; every mutant applied, killed and restored. A record of any
# other run, an archived one included, is refused.
C3_EVIDENCE_DIR = ROOT / "target" / "c3-evidence"
C3_GATE_DIR = ROOT / "target" / "c3-gate"
C3_GATE_JOB = "c3-gate"
C3_RECORD_SCHEMA = "direwolf.c3.campaign-record"
C3_RECORD_VERSION = 1
# Each campaign: its finding, its ADR, the task that runs it, its mutation
# table (None: not a mutation review), and the shards the hosted workflow runs
# it in (`tests/architecture/test_c3_evidence.py` holds the workflow to it).
C3_CAMPAIGNS: dict[str, tuple[str, str, str, str | None, int]] = {
    "agent-mutations": ("F-19", "0060", "sandbox-agent-mutations", "AGENT_MUTATIONS", 2),
    "egress-policy-mutations": (
        "F-17",
        "0061",
        "sandbox-egress-policy-mutations",
        "EGRESS_POLICY_MUTATIONS",
        4,
    ),
    "taint-mutations": ("F-01", "0062", "sandbox-taint-mutations", "TAINT_MUTATIONS", 3),
    "ownership-mutations": (
        "F-18",
        "0063",
        "authority-ownership-mutations",
        "OWNERSHIP_MUTATIONS",
        2,
    ),
    "cross-uid-ownership": ("F-18", "0063", "c3-cross-uid-evidence", None, 1),
}
# What a mutant can come to. Only KILLED is a detection.
C3_OUTCOMES = (
    "KILLED",
    "SURVIVED",
    "COMPILE_ERROR",
    "ERROR",
    "NO_TESTS",
    "TIMEOUT",
    "BLOCKED",
    "NOT_RUN",
)
# One build or test command's limit; a stage that runs longer is TIMEOUT.
C3_STAGE_LIMIT = 45 * 60
_LIBTEST_OK = re.compile(r"^test (\S+) \.\.\. ok$")
_LIBTEST_FAILED = re.compile(r"^test (\S+) \.\.\. FAILED$")
_LIBTEST_RESULT = re.compile(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed;")
_SHARD = re.compile(r"([1-9][0-9]?)/([1-9][0-9]?)")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class SuiteRun(NamedTuple):
    """What one test command reported: its exit (None: stopped at its limit),
    the tests that passed and failed by name, and how many ran."""

    exit: int | None
    passed: tuple[str, ...]
    failed: tuple[str, ...]
    counted: int
    seconds: float


class MutationStage(NamedTuple):
    """One detector of a mutation review: a test command, or an evidence task."""

    name: str
    command: tuple[str, ...] = ()
    evidence: Callable[[], None] | None = None


def run_tests(*command: str, limit: float = C3_STAGE_LIMIT) -> SuiteRun:
    """Run a test command, echoed and streamed as it runs, and read libtest's
    report: each test that passed or failed, by name, and how many ran."""
    print(f"{DIM}$ {' '.join(command)}{OFF}", flush=True)
    started = time.monotonic()
    lines: list[str] = []
    process = subprocess.Popen(
        list(command),
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=sys.platform != "win32",
    )

    def pump() -> None:
        if process.stdout is None:
            return
        for raw in iter(process.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            print(line, flush=True)
            lines.append(line)

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    try:
        code: int | None = process.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        _stop_tree(process)
        process.wait()
        code = None
    reader.join(timeout=60)
    passed: list[str] = []
    failed: list[str] = []
    counted = 0
    for line in lines:
        ok, bad, total = _LIBTEST_OK.match(line), _LIBTEST_FAILED.match(line), None
        if ok:
            passed.append(ok.group(1))
        elif bad:
            failed.append(bad.group(1))
        else:
            total = _LIBTEST_RESULT.match(line)
        if total:
            counted += int(total.group(1)) + int(total.group(2))
    return SuiteRun(code, tuple(passed), tuple(failed), counted, time.monotonic() - started)


def _c3_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _c3_provenance(environ: Mapping[str, str]) -> dict[str, object]:
    """Which run a record is of: on a disposable GitHub-hosted runner, the
    run's id, attempt, commit and job; anywhere else, `hosted: false`, which
    no gate accepts."""
    hosted = _hosted(environ)

    def given(name: str) -> str | None:
        return environ.get(name) if hosted else None

    return {
        "hosted": hosted,
        "run_id": given("GITHUB_RUN_ID"),
        "run_attempt": given("GITHUB_RUN_ATTEMPT"),
        "sha": given("GITHUB_SHA"),
        "ref": given("GITHUB_REF"),
        "job": given("GITHUB_JOB"),
        "runner": {
            "environment": "github-hosted" if hosted else "local",
            "os": environ.get("RUNNER_OS", platform.system()),
            "image": environ.get("ImageOS", ""),
            "image_version": environ.get("ImageVersion", ""),
        },
    }


def _c3_shard(environ: Mapping[str, str]) -> tuple[int, int]:
    """`DW_MUTATION_SHARD` = k/n: this run judges every n-th mutant from the
    k-th. Unset: every mutant (1/1)."""
    raw = environ.get("DW_MUTATION_SHARD", "1/1")
    match = _SHARD.fullmatch(raw)
    if match is None or int(match.group(1)) > int(match.group(2)):
        raise TaskError(f"DW_MUTATION_SHARD={raw[:20]!r} is not k/n with 1 <= k <= n <= 99")
    return int(match.group(1)), int(match.group(2))


def _c3_directory(campaign: str, shard: tuple[int, int], root: Path) -> Path:
    directory = root / f"{campaign}-{shard[0]}of{shard[1]}"
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    return directory


def _c3_record(
    campaign: str, shard: tuple[int, int], environ: Mapping[str, str]
) -> dict[str, object]:
    finding, adr, task, table, _ = C3_CAMPAIGNS[campaign]
    return {
        "schema": C3_RECORD_SCHEMA,
        "version": C3_RECORD_VERSION,
        "kind": "mutation" if table is not None else "cross-uid",
        "campaign": campaign,
        "finding": finding,
        "adr": adr,
        "task": task,
        "shard": f"{shard[0]}/{shard[1]}",
        "provenance": _c3_provenance(environ),
        "started_at": _c3_now(),
        "finished_at": None,
        "result": "RUNNING",
        "reason": None,
    }


def _write_c3_record(directory: Path, record: Mapping[str, object]) -> None:
    partial = directory / "record.json.partial"
    partial.write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    partial.replace(directory / "record.json")


def _c3_stages(campaign: str) -> tuple[MutationStage, ...]:
    """Each review's detectors, in the order they run: the cheap test
    selections first, the evidence task last."""
    authority = ("cargo", "test", "--locked", "-p", "dwkd-authority")
    if campaign == "agent-mutations":
        return (
            MutationStage(
                "authority-guards", (*authority, "--lib", "--", "server::", "sandbox::", "state::")
            ),
            MutationStage(
                "broker-unit",
                ("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker"),
            ),
            MutationStage(
                "broker-private-channel",
                ("cargo", "test", "--locked", "-p", "dwkd-broker", "--test", "private_protocol"),
            ),
            MutationStage("probe", ("cargo", "test", "--locked", "-p", "dwk-sandbox-probe")),
            MutationStage(
                "agent-evidence-one-identity",
                evidence=lambda: _sandbox_agent_evidence(require_privileged=False),
            ),
        )
    if campaign == "egress-policy-mutations":
        return (
            MutationStage(
                "proto-egress", ("cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "egress")
            ),
            MutationStage(
                "authority-partition-and-workload",
                (*authority, "--lib", "--", "policy::partition", "state::workload"),
            ),
            MutationStage(
                "broker-egress",
                (
                    "cargo",
                    "test",
                    "--locked",
                    "-p",
                    "dwkd-broker",
                    "--bin",
                    "dwkd-broker",
                    "--",
                    "egress",
                ),
            ),
            MutationStage("egress-evidence", evidence=lambda: task_sandbox_egress_evidence()),
        )
    if campaign == "taint-mutations":
        return (
            MutationStage("authority-unit", (*authority, "--lib")),
            MutationStage("egress-evidence", evidence=lambda: task_sandbox_egress_evidence()),
        )
    if campaign == "ownership-mutations":
        suites = tuple(arg for suite in OWNERSHIP_SUITES for arg in ("--test", suite))
        return (
            MutationStage("ownership-suites", (*authority, *suites)),
            MutationStage("authority-unit", (*authority, "--lib")),
        )
    raise TaskError(f"{campaign} is no mutation review of C3")


# The packages each review builds before judging a mutant: a mutant that does
# not build every test target of these is COMPILE_ERROR, never a kill.
C3_BUILDS: dict[str, tuple[str, ...]] = {
    "agent-mutations": ("dwk-sandbox-probe", "dwkd-broker", "dwkd-authority"),
    "egress-policy-mutations": ("dwk-proto", "dwkd-broker", "dwkd-authority"),
    "taint-mutations": ("dwkd-authority",),
    "ownership-mutations": ("dwkd-authority",),
}


def _c3_build(campaign: str) -> tuple[str, ...]:
    packages = [arg for package in C3_BUILDS[campaign] for arg in ("-p", package)]
    return ("cargo", "test", "--locked", "--no-run", *packages)


def _stage_record(stage: MutationStage, tests: Callable[..., SuiteRun]) -> dict[str, object]:
    """A stage run unmutated, for the baseline: it passes only with its every
    test passed and at least one run, or its evidence task passed."""
    started = time.monotonic()
    row: dict[str, object] = {
        "stage": stage.name,
        "kind": "evidence" if stage.evidence is not None else "tests",
        "command": list(stage.command),
        "exit": None,
        "tests_run": None,
        "passed": [],
        "failed": [],
        "detail": None,
        "seconds": 0.0,
        "ok": False,
    }
    if stage.evidence is not None:
        try:
            stage.evidence()
        except TaskError as exc:
            row.update(exit=1, detail=str(exc)[:500])
        else:
            row.update(exit=0, ok=True)
    else:
        result = tests(*stage.command)
        row.update(
            exit=result.exit,
            tests_run=result.counted,
            passed=list(result.passed),
            failed=list(result.failed),
            ok=result.exit == 0 and result.counted >= 1 and not result.failed,
        )
        if result.exit == 0 and result.counted < 1:
            row["detail"] = "the selection ran no test"
    row["seconds"] = round(time.monotonic() - started, 1)
    return row


def _stage_verdict(
    stage: MutationStage, tests: Callable[..., SuiteRun]
) -> tuple[str, str, list[str]] | None:
    """How one stage judged a mutant: None if it passed (the mutant got
    through), else (outcome, its signature, the tests that failed)."""
    if stage.evidence is not None:
        try:
            stage.evidence()
        except TaskError as exc:
            first = (str(exc).strip().splitlines() or [""])[0]
            if not first or first.startswith("NOT EXERCISED"):
                return "BLOCKED", (first or "an evidence task failed with no message")[:300], []
            return "KILLED", first[:300], []
        return None
    result = tests(*stage.command)
    if result.exit is None:
        return "TIMEOUT", f"stopped at its {C3_STAGE_LIMIT} s limit", []
    if result.exit != 0:
        if result.failed:
            named = ", ".join(result.failed[:5])
            return (
                "KILLED",
                f"{len(result.failed)} test(s) failed: {named}"[:300],
                list(result.failed[:50]),
            )
        return "ERROR", f"exit {result.exit} with no failing test reported", []
    if result.counted < 1:
        return "NO_TESTS", "the selection ran no test", []
    return None


def _judge_mutant(
    mutation: tuple[str, str, str, str],
    stages: Sequence[MutationStage],
    build: Sequence[str],
    tests: Callable[..., SuiteRun],
) -> dict[str, object]:
    what, rel, old, new = mutation
    path = ROOT / rel
    original = path.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    mutated = original.decode("utf-8").replace(old, new, 1).encode("utf-8")
    row: dict[str, object] = {
        "name": what,
        "file": rel,
        "before_sha256": digest,
        "mutated_sha256": hashlib.sha256(mutated).hexdigest(),
        "applied": False,
        "outcome": "NOT_RUN",
        "stage": None,
        "signature": None,
        "failed_tests": [],
        "restored": False,
        "seconds": 0.0,
    }
    started = time.monotonic()
    print(f"{BOLD}mutant: {what}{OFF}")
    try:
        path.write_bytes(mutated)
        applied = mutated != original and path.read_bytes() == mutated
        row["applied"] = applied
        if not applied:
            row.update(outcome="ERROR", signature="the mutant was not applied")
        else:
            built = tests(*build)
            if built.exit != 0:
                outcome = "TIMEOUT" if built.exit is None else "COMPILE_ERROR"
                row.update(
                    outcome=outcome, stage="build", signature=f"the build exited {built.exit}"
                )
            else:
                row.update(outcome="SURVIVED", signature="every stage passed")
                for stage in stages:
                    verdict = _stage_verdict(stage, tests)
                    if verdict is not None:
                        outcome, signature, failed = verdict
                        row.update(
                            outcome=outcome,
                            stage=stage.name,
                            signature=signature,
                            failed_tests=failed,
                        )
                        break
    finally:
        path.write_bytes(original)
        row["restored"] = hashlib.sha256(path.read_bytes()).hexdigest() == digest
        row["seconds"] = round(time.monotonic() - started, 1)
    print(f"{DIM}restored {rel} (sha256 {digest[:16]}...): {row['restored']}{OFF}")
    return row


def mutation_review(
    campaign: str,
    mutations: Sequence[tuple[str, str, str, str]],
    *,
    environ: Mapping[str, str] | None = None,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """One C3 mutation review (or one shard of it): baseline first, then each
    mutant judged, recorded and restored. Raises unless every mutant of the
    shard was KILLED; the record says why either way."""
    environ = os.environ if environ is None else environ
    root = C3_EVIDENCE_DIR if root is None else root
    for what, rel, old, _new in mutations:
        # The bytes the mutant is made from, never a newline-translated read.
        if (ROOT / rel).read_bytes().decode("utf-8").count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
    shard = _c3_shard(environ)
    chosen = [m for index, m in enumerate(mutations) if index % shard[1] == shard[0] - 1]
    stages = _c3_stages(campaign)
    build = _c3_build(campaign)
    directory = _c3_directory(campaign, shard, root)
    record = _c3_record(campaign, shard, environ)
    mutants: list[dict[str, object]] = []
    record.update(inventory=[m[0] for m in chosen], baseline=None, mutants=mutants)
    _write_c3_record(directory, record)
    print(f"{BOLD}{campaign} shard {shard[0]} of {shard[1]}: baseline{OFF}")
    built = tests(*build)
    baseline: dict[str, object] = {"build_exit": built.exit, "stages": [], "result": "FAIL"}
    stage_rows: list[dict[str, object]] = []
    if built.exit == 0:
        for stage in stages:
            stage_rows.append(_stage_record(stage, tests))
            if stage_rows[-1]["ok"] is not True:
                break
    baseline["stages"] = stage_rows
    if (
        built.exit == 0
        and len(stage_rows) == len(stages)
        and all(r["ok"] is True for r in stage_rows)
    ):
        baseline["result"] = "PASS"
    record["baseline"] = baseline
    if baseline["result"] != "PASS":
        failed = next((str(r["stage"]) for r in stage_rows if r["ok"] is not True), "build")
        record.update(
            result="BLOCKED",
            reason=f"the unmutated baseline failed at {failed}: no mutant is judged",
            finished_at=_c3_now(),
        )
        _write_c3_record(directory, record)
        raise TaskError(f"BLOCKED: {campaign}: {record['reason']}")
    _write_c3_record(directory, record)
    for mutation in chosen:
        row = _judge_mutant(mutation, stages, build, tests)
        mutants.append(row)
        _write_c3_record(directory, record)
        if row["restored"] is not True:
            record.update(result="FAIL", reason=f"{mutation[1]} was not restored byte-identically")
            record["finished_at"] = _c3_now()
            _write_c3_record(directory, record)
            raise TaskError(str(record["reason"]))
        colour = GREEN if row["outcome"] == "KILLED" else RED
        print(f"{colour}mutant {row['outcome']} ({row['stage']}): {mutation[0]}{OFF}")
    not_killed = [row for row in mutants if row["outcome"] != "KILLED"]
    record.update(
        result="FAIL" if not_killed else "PASS",
        reason=("; ".join(f"{row['name']}: {row['outcome']}" for row in not_killed)[:2000] or None),
        finished_at=_c3_now(),
    )
    _write_c3_record(directory, record)
    for row in mutants:
        print(f"  {row['outcome']:<13} {row['stage'] or '-':<34} {row['name']}")
    print(
        f"{GREEN if not not_killed else RED}{campaign} shard {shard[0]} of {shard[1]}: "
        f"{len(mutants) - len(not_killed)} of {len(mutants)} killed; record in {directory}{OFF}"
    )
    if not_killed:
        raise TaskError(
            f"{len(not_killed)} mutant(s) of {campaign} not killed: "
            + "; ".join(f"{row['name']} {row['outcome']}" for row in not_killed)
        )
    return record


# F-17's mutation review (ADR-0061, Proposed; E7): each line weakens one guard
# of a workload's egress authorisation, in the source, one at a time -- the
# design's M1-M11, the partition's PM1-PM8 and the exposure rule's own. Each
# mutant must compile and must fail the egress unit suites (`dwk-proto`'s
# wire, the authority's partition and workload state, the broker's proxy) or
# `sandbox-egress-evidence`; the file is then restored, and its SHA-256 proves
# it byte-identical. A mutant that survives, or does not compile, fails the
# review.
_EGRESS_AUTHORISED = "crates/dwkd-broker/src/egress/authorised.rs"
_EGRESS_TUNNEL = "crates/dwkd-broker/src/egress/tunnel.rs"
_EGRESS_PROXY = "crates/dwkd-broker/src/egress/proxy.rs"
_EGRESS_DECISION = "crates/dwkd-authority/src/state/workload_egress.rs"
_EGRESS_PARTITION = "crates/dwkd-authority/src/policy/partition.rs"
EGRESS_POLICY_MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "M1: the proxy carries a tunnel its cell does not allow",
        _EGRESS_AUTHORISED,
        "        if member.egress.allows_some(target, seen, member.exposed) {",
        "        if member.egress.allows_some(target, seen, member.exposed) || true {",
    ),
    (
        "M2: the authority allows what policy does not",
        _EGRESS_DECISION,
        "    let allowed = record.permits() && keeps;",
        "    let allowed = keeps;",
    ),
    (
        "M3: every destination is decided as already reached",
        _EGRESS_DECISION,
        "    Ok(if handshake || certain {\n        Reach::Seen",
        "    Ok(if true || handshake || certain {\n        Reach::Seen",
    ),
    (
        "M4: a destination is decided with no novelty",
        _EGRESS_DECISION,
        "\n        .with_destination_novelty(novelty);",
        ";\n    let _ = novelty;",
    ),
    (
        "M5: the pinned addresses are not judged",
        _EGRESS_AUTHORISED,
        "            .allows_all(target, (seen, member.exposed), &addresses);",
        "            .allows_all(target, (seen, member.exposed), &addresses) || true;",
    ),
    (
        "M6: a workload's end leaves its tunnels open",
        _EGRESS_AUTHORISED,
        "            open.handle.halt(EgressDisposition::WorkloadEnded);",
        "            let _ = &open.handle;",
    ),
    (
        "M7: the per-tunnel output bound is not kept",
        _EGRESS_AUTHORISED,
        "            cap: AtomicU64::new(cap.unwrap_or(u64::MAX)),",
        "            cap: AtomicU64::new(cap.map_or(u64::MAX, |_| u64::MAX)),",
    ),
    (
        "M8: an obligation no tunnel keeps is accepted",
        _EGRESS_DECISION,
        "            _ => return (false, None),",
        "            _ => {}",
    ),
    (
        "M9: the tripwire never fires",
        _EGRESS_DECISION,
        "    Ok(context_digest(active, &context).to_hex() == recorded)",
        "    Ok(context_digest(active, &context).to_hex() == recorded || true)",
    ),
    (
        "M10: a destination reached is never recorded",
        _EGRESS_DECISION,
        "                    reached(work, (&run, id), target, true)?;",
        "                    let _ = (&run, id, target);",
    ),
    (
        "M11/PM1: a range's representative is its first address, its children ignored",
        _EGRESS_PARTITION,
        "representatives.push(free_address(*block, &inside).and_then(Numbered::address));",
        "let _ = &inside;\n            representatives.push(block.start.address());",
    ),
    (
        "PM2: an address's piece is the first range that holds it",
        _EGRESS_PARTITION,
        "best.is_none_or(|(_, length)| range.prefix() > length)",
        "best.is_none()",
    ),
    (
        "PM3: a postcondition's ranges are dropped",
        _EGRESS_PARTITION,
        "            policy\n                .postconditions()\n                .iter()",
        "            policy\n                .postconditions()\n                .get(..0)\n"
        "                .unwrap_or_default()\n                .iter()",
    ),
    (
        "PM4: a decision that needs the address is taken without it",
        _EGRESS_DECISION,
        "    match without.policy().unevaluable() {",
        "    match None::<Unevaluable> {",
    ),
    (
        "PM5: an IPv4-mapped IPv6 range is taken for IPv4",
        _EGRESS_PARTITION,
        "            IpAddress::V6(o) => Self {\n"
        "                v6: true,\n"
        "                value: u128::from_be_bytes(*o),\n"
        "            },",
        "            IpAddress::V6(o) if u128::from_be_bytes(*o) >> 32 == 0xffff => Self {\n"
        "                v6: false,\n"
        "                value: u128::from_be_bytes(*o) & 0xffff_ffff,\n"
        "            },\n"
        "            IpAddress::V6(o) => Self {\n"
        "                v6: true,\n"
        "                value: u128::from_be_bytes(*o),\n"
        "            },",
    ),
    (
        "PM6: one range more than the bound is cut",
        _EGRESS_PARTITION,
        "if ranges.len() >= MAX_PARTITION_RANGES {",
        "if ranges.len() > MAX_PARTITION_RANGES {",
    ),
    (
        "PM7: a cell's per-tunnel bound is the largest, not the smallest",
        _EGRESS_DECISION,
        "                cap = Some(cap.map_or(bound, |c| c.min(bound)));",
        "                cap = Some(cap.map_or(bound, |c| c.max(bound)));",
    ),
    (
        "PM8: the address in no range is chosen ignoring the ranges",
        _EGRESS_PARTITION,
        ".push(free_address(Block::whole(v6), &family).and_then(Numbered::address));",
        ".push(free_address(Block::whole(v6), &[]).and_then(Numbered::address));",
    ),
    (
        "exposure: the root's flag is never set",
        _EGRESS_AUTHORISED,
        "        if !state.exposed {\n            state.exposed = true;",
        "        if false {\n            state.exposed = true;",
    ),
    (
        "exposure: the first origin byte is forwarded without the root's decision",
        _EGRESS_TUNNEL,
        "                        && !self\n                            .context\n"
        "                            .root\n"
        "                            .origin_byte(&self.context.environment, self.admitted)",
        "                        && self.context.environment.is_empty()",
    ),
    (
        "exposure: the flag is kept per environment, not per root",
        _EGRESS_PROXY,
        "            (self.roots.of(workspace), environment.to_owned()),",
        "            (Arc::new(Root::default()), environment.to_owned()),",
    ),
    (
        "exposure: only the workload that saw the byte is switched",
        _EGRESS_AUTHORISED,
        "            for (name, member) in &mut state.members {\n"
        "                member.exposed = true;",
        "            for (name, member) in state\n"
        "                .members\n                .iter_mut()\n"
        "                .filter(|(_, m)| m.invocation == admitted.invocation)\n            {\n"
        "                member.exposed = true;",
    ),
    (
        "exposure: the tunnel that reached its destination is held to its novel cell",
        _EGRESS_AUTHORISED,
        "                    let seen = open.seen || delivering;",
        "                    let seen = open.seen || (delivering && false);",
    ),
    (
        "exposure: the exposed cells are the pristine ones",
        _EGRESS_DECISION,
        "        .filter(|t| *t >= context.taint())",
        "        .filter(|t| *t == context.taint())",
    ),
    (
        "exposure: a root is never exposed at launch",
        _EGRESS_DECISION,
        "    let exposed_at_start = exposed(work, run, &root)?;",
        "    let exposed_at_start = exposed(work, run, &root).map(|_| false)?;",
    ),
    (
        "exposure: an uncertain ending exposes nothing",
        _EGRESS_DECISION,
        "                exposure(work, id, false)?;",
        "                let _ = id;",
    ),
)


def task_sandbox_egress_policy_mutations() -> None:
    """Weaken each guard of F-17's egress authorisation in turn (ADR-0061,
    Proposed); a unit suite or the egress evidence must catch every one.

    Slow: a mutant no unit suite catches runs the whole
    sandbox-egress-evidence. The unmutated baseline must pass first; every
    file is restored byte-identically whatever happens, and checked; the
    record is kept for the C3 gate (`mutation_review`). DW_MUTATION_SHARD=k/n
    runs one shard. Never run it beside another build.
    """
    mutation_review("egress-policy-mutations", EGRESS_POLICY_MUTATIONS)


# F-01's mutation review (ADR-0062, Proposed; E-M): each line weakens one guard
# of taint that follows the content a run receives, in the source, one at a
# time -- the workload's own reach (R1), what a run receives from an exposed
# root (R2), a tainted run's marks (R3), the concurrent launch (R4), the
# restart (R5), the evidence (R7) and the rule that a possibility is never
# taken for content. Each mutant must compile and must fail the authority's
# unit suites or `sandbox-egress-evidence`; the file is then restored, and its
# SHA-256 proves it byte-identical. A mutant that survives, or does not
# compile, fails the review.
_TAINT = "crates/dwkd-authority/src/state/taint.rs"
_TAINT_WORKLOAD = "crates/dwkd-authority/src/state/workload.rs"
_TAINT_SCHEMA = "crates/dwkd-authority/src/state/schema.rs"
TAINT_MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "TM1: a workload's own reach is not its own evidence",
        _TAINT,
        "        OwnReach::Reached => Some((TaintCause::WorkloadReached, Basis::OriginBytes)),",
        "        OwnReach::Reached => exposure.basis().map(|b| (TaintCause::RootExposed, b)),",
    ),
    (
        "TM2: an uncertain settlement is taken for nothing reached",
        _TAINT,
        '        Some((Some(settled), Some(1))) if settled == "UNCERTAIN" => OwnReach::Uncertain,',
        '        Some((Some(settled), Some(1))) if settled == "UNCERTAIN" => OwnReach::Nothing,',
    ),
    (
        "TM3: a workload's outcome does not come from its root",
        _TAINT_WORKLOAD,
        "            from_root: !matches!(ending, Ending::Failed { .. }),",
        "            from_root: false,",
    ),
    (
        "TM4: a workload in flight on the root is no possibility",
        _TAINT,
        "        } else if !self.in_flight.is_empty() {",
        "        } else if false && !self.in_flight.is_empty() {",
    ),
    (
        "TM5: a tainted run's mark does not expose the root",
        _TAINT,
        "        } else if self.effects.count > 0 {",
        "        } else if false && self.effects.count > 0 {",
    ),
    (
        "TM6: a read-family result never comes from the root",
        "crates/dwkd-authority/src/state/tool.rs",
        "                        from_root: true,",
        "                        from_root: false,",
    ),
    (
        "TM7: a tainted run's fs mutation marks nothing",
        "crates/dwkd-authority/src/state/mod.rs",
        "                taint::mark_effect(work, run, invocation, plan.tool().as_str())?;",
        "                let _ = (run, invocation);",
    ),
    (
        "TM8: a tainted run's workload marks nothing",
        _TAINT_WORKLOAD,
        '    if taint::mark_effect(work, run, &invocation, "workload")? == taint::Marked::Marked {',
        "    if false {",
    ),
    (
        "TM9: a tainted launch never waits for a pristine one",
        "crates/dwkd-authority/src/state/workload_egress.rs",
        "    if super::taint::exposure_pending(work, run)? {",
        "    if super::taint::exposure_pending(work, run).map(|_| false)? {",
    ),
    (
        "TM10: a restart records nothing of an interrupted workload",
        _TAINT_WORKLOAD,
        "                from_root: true,\n                own,\n"
        "                interrupted: true,",
        "                from_root: false,\n                own: taint::OwnReach::Nothing,\n"
        "                interrupted: true,",
    ),
    (
        "TM11: a possibility is taken for content",
        _TAINT,
        "                        AND to_taint = 2 AND basis <> 'IN_FLIGHT')",
        "                        AND to_taint = 2)",
    ),
    (
        "TM12: a possibility that settled exposed is still none",
        _TAINT,
        "WHERE f.run_id = ?1 AND (w.state = 'LAUNCHING' OR e.exposed = 1))",
        "WHERE f.run_id = ?1 AND (w.state = 'LAUNCHING'))",
    ),
    (
        "TM13: a later receipt adds nothing to what a taint rests on",
        _TAINT,
        "    let adds = !rises\n",
        "    let adds = false && !rises\n",
    ),
    (
        "TM14: a run's taint rises without its evidence",
        _TAINT_SCHEMA,
        "WHEN NEW.taint IS NOT (SELECT max(to_taint) FROM run_taint_evidence "
        "WHERE run_id = NEW.run_id)",
        "WHEN 0",
    ),
    (
        "TM15: a workspace's taint can be forgotten",
        _TAINT_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a workspace''s taint is never forgotten'); END;",
        "BEGIN SELECT 1; END;",
    ),
    (
        "TM16: a run holding no external content marks a workspace",
        _TAINT_SCHEMA,
        "WHEN (SELECT taint FROM run_policy_input WHERE run_id = NEW.run_id) IS NOT 2",
        "WHEN 0",
    ),
    (
        "TM17: a host process's output never comes from its root",
        "crates/dwkd-authority/src/state/process.rs",
        "                            from_root: output || ended,",
        "                            from_root: false,",
    ),
    (
        "TM18: a tainted run's host launch marks nothing",
        "crates/dwkd-authority/src/state/process.rs",
        '        if taint::mark_effect(work, asked.run, &invocation, "process.exec")?',
        '        if false && taint::mark_effect(work, asked.run, &invocation, "process.exec")?',
    ),
    (
        "TM19: a tainted run's own workload starts pristine",
        "crates/dwkd-authority/src/state/workload_egress.rs",
        "        || super::taint::holds_external_content(work, run.as_str())?)",
        "        || false)",
    ),
    (
        "TM20: a run holding external content is never one",
        _TAINT,
        "    if run_taint(work, run)? != TaintLevel::ExternalUntrusted {",
        "    if run_taint(work, run)? != TaintLevel::ExternalUntrusted || true {",
    ),
)


def task_sandbox_taint_mutations() -> None:
    """Weaken each guard of F-01's taint in turn (ADR-0062, Proposed); the
    authority's unit suites or the egress evidence must catch every one.

    Slow: a mutant no unit suite catches runs the whole
    sandbox-egress-evidence. The unmutated baseline must pass first; every
    file is restored byte-identically whatever happens, and checked; the
    record is kept for the C3 gate (`mutation_review`). DW_MUTATION_SHARD=k/n
    runs one shard. Never run it beside another build.
    """
    mutation_review("taint-mutations", TAINT_MUTATIONS)


# F-18's mutation review (ADR-0063, Proposed): each line weakens one guard of
# principal ownership, in the source, one at a time -- who may hold a session
# (the acquisition, the first acquirer, the fence's own check, a delegate, a
# retired owner, the workspace), who may run under a profile, what binding,
# granting and sharing need, what a migration and an adoption may take from
# history, and both phases of a revocation and what its report and a parked
# launch's answer say. Each mutant must compile and must fail the ownership
# suites or the authority's unit suites; the file is then restored, and its
# SHA-256 proves it byte-identical. A mutant that survives, or does not
# compile, fails the review.
_OWN = "crates/dwkd-authority/src/state/ownership.rs"
_OWN_LEASE = "crates/dwkd-authority/src/state/lease.rs"
_OWN_MOD = "crates/dwkd-authority/src/state/mod.rs"
OWNERSHIP_SUITES = (
    "state_ownership",
    "state_lease",
    "state_admission",
    "state_restart",
    "resource_workspace",
)
OWNERSHIP_MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "OM1: a subject that may not hold a session is not refused",
        _OWN_LEASE,
        "    if let Standing::Refused(why) = standing {",
        "    if let Standing::Refused(why) = standing\n        && false\n    {",
    ),
    (
        "OM2: a new session's first acquirer is not recorded its owner",
        _OWN_LEASE,
        "        if standing == Standing::Claimable {",
        "        if standing == Standing::Claimable && false {",
    ),
    (
        "OM3: the fence trusts the lease alone",
        _OWN_LEASE,
        "    Ok(ownership::standing(work, caller.subject(), session)? == Standing::Permitted)",
        "    Ok(true)",
    ),
    (
        "OM4: a session seen before is claimed by its first acquirer",
        _OWN,
        "        return Ok(if seen {",
        "        return Ok(if seen && false {",
    ),
    (
        "OM5: a revoked delegate still holds the session",
        _OWN,
        "        || work.db(work.tx.query_row(\n"
        '            "SELECT EXISTS (SELECT 1 FROM session_delegate WHERE session_id = ?1 \\\n'
        '             AND subject = ?2 AND revoked_ms IS NULL)",',
        "        || work.db(work.tx.query_row(\n"
        '            "SELECT EXISTS (SELECT 1 FROM session_delegate WHERE session_id = ?1 \\\n'
        '             AND subject = ?2)",',
    ),
    (
        "OM6: a bound session is held outside its workspace",
        _OWN,
        "        Standing::Refused(Refusal::WorkspaceNotPermitted)",
        "        Standing::Permitted",
    ),
    (
        "OM7: a retired session's owner still holds it",
        _OWN,
        "    if revoked.is_some() {\n        return Ok(Standing::Refused(Refusal::Retired));",
        "    if revoked.is_some() && false {\n"
        "        return Ok(Standing::Refused(Refusal::Retired));",
    ),
    (
        "OM8: a revoked profile principal still runs under it",
        _OWN,
        '        "SELECT EXISTS (SELECT 1 FROM profile_principal WHERE profile = ?1 '
        'AND subject = ?2 \\\n         AND revoked_ms IS NULL)",',
        '        "SELECT EXISTS (SELECT 1 FROM profile_principal WHERE profile = ?1 '
        'AND subject = ?2 \\\n         AND 1)",',
    ),
    (
        "OM9: admission names any profile",
        "crates/dwkd-authority/src/state/admission.rs",
        "    if super::ownership::profile_permitted(work, attempt.caller.subject(), "
        "attempt.agent_profile)? {",
        "    if true\n"
        "        || super::ownership::profile_permitted(work, attempt.caller.subject(), "
        "attempt.agent_profile)?\n    {",
    ),
    (
        "OM10: a session is bound without its owner's check",
        "crates/dwkd-authority/src/state/config.rs",
        "    super::ownership::check_binding(tx, session, id)?;",
        "    let _ = super::ownership::check_binding(tx, session, id);",
    ),
    (
        "OM11: a root is bound without its sharing's check",
        "crates/dwkd-authority/src/state/config.rs",
        "    super::ownership::check_root_sharing(tx, id)?;",
        "    let _ = super::ownership::check_root_sharing(tx, id);",
    ),
    (
        "OM12: a grant is made without the root's sharing check",
        _OWN,
        "    check_root_sharing(tx, workspace)?;",
        "    let _ = check_root_sharing(tx, workspace);",
    ),
    (
        "OM13: a second principal of a workspace needs no acknowledgement",
        _OWN,
        "    if others && !acknowledged {",
        "    if others && !acknowledged && false {",
    ),
    (
        "OM14: a session is bound to a workspace its owner is not a principal of",
        _OWN,
        "    if !is_workspace_principal(tx, workspace.as_str(), &owner)? {",
        "    if false {",
    ),
    (
        "OM15: a bound session's owner is declared outside its workspace",
        _OWN,
        "        None => {}\n    }\n"
        "    if let Some(workspace) = bound_workspace(tx, session.as_str())?\n"
        "        && !is_workspace_principal(tx, &workspace, &key)?",
        "        None => {}\n    }\n"
        "    if let Some(workspace) = bound_workspace(tx, session.as_str())?\n"
        "        && false",
    ),
    (
        "OM16: a bound session's delegate is added outside its workspace",
        _OWN,
        "            session.as_str()\n        )));\n    }\n"
        "    if let Some(workspace) = bound_workspace(tx, session.as_str())?\n"
        "        && !is_workspace_principal(tx, &workspace, &key)?\n    {\n"
        "        return Err(ConfigError::Invalid(format!(\n"
        '            "session {} is bound to workspace `{workspace}`, of which {key} is not a '
        'principal",\n            session.as_str()\n        )));\n    }\n    let active: bool',
        "            session.as_str()\n        )));\n    }\n"
        "    if let Some(workspace) = bound_workspace(tx, session.as_str())?\n"
        "        && false\n    {\n"
        "        return Err(ConfigError::Invalid(format!(\n"
        '            "session {} is bound to workspace `{workspace}`, of which {key} is not a '
        'principal",\n            session.as_str()\n        )));\n    }\n    let active: bool',
    ),
    (
        "OM17: a revocation leaves the holder's lease live",
        _OWN,
        "        if let Some((holder, epoch)) = lease::invalidate_held(work, session, "
        "holder.as_deref())? {",
        "        if let Some((holder, epoch)) = None::<(String, u64)> {",
    ),
    (
        "OM18: a revocation reaps no run",
        _OWN,
        "             WHERE session_id = ?1 AND state = 'ACTIVE' "
        "AND (?2 IS NULL OR subject = ?2) \\",
        "             WHERE session_id = ?1 AND state = 'ACTIVE' AND 0 AND (?2 IS NULL OR subject "
        "= ?2) \\",
    ),
    (
        "OM19: a revoked run's environment is not destroyed",
        _OWN,
        '        teardown.extend(environment::begin_run_end(work, &id, "REVOKED")?);',
        "        let _ = &id;",
    ),
    (
        "OM20: a retired session's delegates stand",
        _OWN,
        '        "UPDATE session_delegate SET revoked_ms = ?2 \\\n'
        '             WHERE session_id = ?1 AND revoked_ms IS NULL",',
        '        "UPDATE session_delegate SET revoked_ms = ?2 \\\n'
        '             WHERE session_id = ?1 AND revoked_ms IS NULL AND 0",',
    ),
    (
        "OM21: a revocation is complete while a workload still runs",
        _OWN,
        "            let ended = environments == 0 && workloads == 0 && processes == 0;",
        "            let ended = environments == 0 && processes == 0;",
    ),
    (
        "OM22: a revocation is complete while an environment is not gone",
        _OWN,
        "            let ended = environments == 0 && workloads == 0 && processes == 0;",
        "            let ended = workloads == 0 && processes == 0;",
    ),
    (
        "OM23: a revocation's second phase is skipped",
        _OWN_MOD,
        "                self.perform_destroy(record, invocation)?;\n            }\n        }\n"
        "        self.revocation_status(revoked.id)?",
        "                let _ = (record, invocation);\n            }\n        }\n"
        "        self.revocation_status(revoked.id)?",
    ),
    (
        "OM24: a revoked run is answered with what its parked workload produced",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "            withheld(reply)\n        } else {",
        "            reply\n        } else {",
    ),
    (
        "OM25: the migration makes the last lease holder an owner",
        "crates/dwkd-authority/src/state/schema.rs",
        "CREATE TRIGGER session_workspace_bound_with_its_owner BEFORE INSERT ON session_workspace",
        "INSERT INTO session_owner (session_id, subject, basis, recorded_ms)\n"
        "SELECT session_id, holder_subject, 'OPERATOR', 0 FROM session_lease\n"
        "WHERE holder_subject IS NOT NULL;\n"
        "CREATE TRIGGER session_workspace_bound_with_its_owner BEFORE INSERT ON session_workspace",
    ),
    (
        "OM26: the adoption overlooks another subject in the history",
        "crates/dwkd-authority/src/state/adoption.rs",
        "    if history > 0 {",
        "    if history > 0 && false {",
    ),
    (
        "OM27: the adoption overlooks a declaration naming another subject",
        "crates/dwkd-authority/src/state/adoption.rs",
        "    if records > 0 {",
        "    if records > 0 && false {",
    ),
)


def task_authority_ownership_mutations() -> None:
    """Weaken each guard of F-18's principal ownership in turn (ADR-0063,
    Proposed); the ownership suites or the authority's unit suites must catch
    every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept for the
    C3 gate (`mutation_review`). DW_MUTATION_SHARD=k/n runs one shard. Never
    run it beside another build.
    """
    mutation_review("ownership-mutations", OWNERSHIP_MUTATIONS)


# F-02's mutation review (ADR-0064, Proposed): each line weakens one guard of
# the authority gate -- an end of authority serialised with every effect
# already decided -- in the source, one at a time. The gate's own rules
# (G1-G5), each end of authority's section -- missing (E1-E4) or left before
# its transaction (E5-E8) -- and each effect's (C1-C7).
# Each mutant must build the two test targets the review runs and must fail
# one of them; a build failure or a stage stopped at its limit is never a
# kill. Every file is restored byte-identically, and checked. The review
# reuses C3's per-mutant judge (`_judge_mutant`) and its record helpers; it is
# not a C3 campaign, and its record (target/f02-evidence/) is local evidence.
_F02_GATE = "crates/dwkd-authority/src/state/gate.rs"
_F02_STATE = "crates/dwkd-authority/src/state/mod.rs"
_F02_NET = "crates/dwkd-authority/src/state/net_http/mod.rs"
_F02_ROUTE = "crates/dwkd-authority/src/state/workload_route.rs"
CONCURRENCY_MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "G1: an end of authority begins beside a decided effect",
        _F02_GATE,
        "                Kind::Ending => rooms.effects == 0,",
        "                Kind::Ending => true,",
    ),
    (
        "G2: an effect begins while an end of authority waits",
        _F02_GATE,
        "                Kind::Effect => rooms.endings == 0 && rooms.endings_waiting == 0,",
        "                Kind::Effect => rooms.endings == 0,",
    ),
    (
        "G3: an effect begins beside an end of authority",
        _F02_GATE,
        "                Kind::Effect => rooms.endings == 0 && rooms.endings_waiting == 0,",
        "                Kind::Effect => rooms.endings_waiting == 0,",
    ),
    (
        "G4: an end of authority refused at the limit keeps holding effects back",
        _F02_GATE,
        "                        rooms.endings_waiting = rooms.endings_waiting.saturating_sub(1);\n"
        "                        drop(rooms);",
        "                        drop(rooms);",
    ),
    (
        "G5: an effect's end is not counted",
        _F02_GATE,
        "            Kind::Effect => rooms.effects = rooms.effects.saturating_sub(1),",
        "            Kind::Effect => {}",
    ),
    (
        "E1: a lease taken over takes no ending section",
        _F02_STATE,
        "        let ending = self.shared.gate.ending()?;\n"
        "        let (reply, teardown) = self.transact(|work| lease::acquire(",
        "        let ending = ();\n"
        "        let (reply, teardown) = self.transact(|work| lease::acquire(",
    ),
    (
        "E2: a lease released takes no ending section",
        _F02_STATE,
        "        let ending = self.shared.gate.ending()?;\n"
        "        let (reply, teardown) =\n"
        "            self.transact(|work| lease::release(",
        "        let ending = ();\n"
        "        let (reply, teardown) =\n"
        "            self.transact(|work| lease::release(",
    ),
    (
        "E3: a run released takes no ending section",
        _F02_STATE,
        "        let ending = self.shared.gate.ending()?;\n"
        "        let (reply, teardown) = self.transact(|work| {\n"
        "            let released = admission::release(",
        "        let ending = ();\n"
        "        let (reply, teardown) = self.transact(|work| {\n"
        "            let released = admission::release(",
    ),
    (
        "E4: a revocation's first phase takes no ending section",
        _F02_STATE,
        "        let ending = self\n"
        "            .authority\n"
        "            .shared\n"
        "            .gate\n"
        "            .ending()\n"
        "            .map_err(ConfigError::Authority)?;",
        "        let ending = ();",
    ),
    (
        "E5: a lease taken over leaves its section before its transaction",
        _F02_STATE,
        "        let ending = self.shared.gate.ending()?;\n"
        "        let (reply, teardown) = self.transact(|work| lease::acquire(",
        "        let ending = drop(self.shared.gate.ending()?);\n"
        "        let (reply, teardown) = self.transact(|work| lease::acquire(",
    ),
    (
        "E6: a lease released leaves its section before its transaction",
        _F02_STATE,
        "        let ending = self.shared.gate.ending()?;\n"
        "        let (reply, teardown) =\n"
        "            self.transact(|work| lease::release(",
        "        let ending = drop(self.shared.gate.ending()?);\n"
        "        let (reply, teardown) =\n"
        "            self.transact(|work| lease::release(",
    ),
    (
        "E7: a run released leaves its section before its transaction",
        _F02_STATE,
        "        let ending = self.shared.gate.ending()?;\n"
        "        let (reply, teardown) = self.transact(|work| {\n"
        "            let released = admission::release(",
        "        let ending = drop(self.shared.gate.ending()?);\n"
        "        let (reply, teardown) = self.transact(|work| {\n"
        "            let released = admission::release(",
    ),
    (
        "E8: a revocation leaves its section before its first phase",
        _F02_STATE,
        "        let ending = self\n"
        "            .authority\n"
        "            .shared\n"
        "            .gate\n"
        "            .ending()\n"
        "            .map_err(ConfigError::Authority)?;",
        "        let ending = drop(\n"
        "            self.authority\n"
        "                .shared\n"
        "                .gate\n"
        "                .ending()\n"
        "                .map_err(ConfigError::Authority)?,\n"
        "        );",
    ),
    (
        "C1: a file operation is decided and handed over outside any section",
        _F02_STATE,
        "        let effect = shared.gate.effect()?;\n"
        "        let decided =\n"
        "            self.transact(|work| tool::decide(",
        "        let effect = drop(shared.gate.effect()?);\n"
        "        let decided =\n"
        "            self.transact(|work| tool::decide(",
    ),
    (
        "C2: a file operation's section ends at its decision, before the broker",
        _F02_STATE,
        "        let effect = shared.gate.effect()?;\n"
        "        let decided =\n"
        "            self.transact(|work| tool::decide(work, &asked, &call, &targets, &placed, "
        "active))?;\n",
        "        let effect = shared.gate.effect()?;\n"
        "        let decided =\n"
        "            self.transact(|work| tool::decide(work, &asked, &call, &targets, &placed, "
        "active))?;\n"
        "        let effect = drop(effect);\n",
    ),
    (
        "C7: a file operation takes its section only after its decision",
        _F02_STATE,
        "        let effect = shared.gate.effect()?;\n"
        "        let decided =\n"
        "            self.transact(|work| tool::decide(work, &asked, &call, &targets, &placed, "
        "active))?;\n",
        "        let decided =\n"
        "            self.transact(|work| tool::decide(work, &asked, &call, &targets, &placed, "
        "active))?;\n"
        "        let effect = shared.gate.effect()?;\n",
    ),
    (
        "C3: a host launch is decided and handed over outside any section",
        _F02_STATE,
        "        let effect = shared.gate.effect()?;\n"
        "        let decided = self.transact(|work| {\n"
        "            let located = located_ref(",
        "        let effect = drop(shared.gate.effect()?);\n"
        "        let decided = self.transact(|work| {\n"
        "            let located = located_ref(",
    ),
    (
        "C4: a net.http hop is decided and sent outside any section",
        _F02_NET,
        "        let effect = shared.gate.effect()?;\n"
        "        let recorded = match self.net_intent(",
        "        let effect = drop(shared.gate.effect()?);\n"
        "        let recorded = match self.net_intent(",
    ),
    (
        "C5: a sandboxed launch's section ends at its route, before the start",
        _F02_ROUTE,
        "        let (routed, _effect) = self.routed(&asked, call, "
        "(&attached, active, &image))?;\n",
        "        let (routed, _effect) = self.routed(&asked, call, "
        "(&attached, active, &image))?;\n"
        "        drop(_effect);\n",
    ),
    (
        "C6: an environment's preparation is held inside a launch's section",
        _F02_ROUTE,
        "            return Ok((routed, effect));\n        }\n        drop(effect);\n",
        "            return Ok((routed, effect));\n        }\n",
    ),
)
CONCURRENCY_EVIDENCE_DIR = ROOT / "target" / "f02-evidence"
CONCURRENCY_RECORD_SCHEMA = "direwolf.f02.mutation-review"


def _concurrency_stages() -> tuple[MutationStage, ...]:
    """The review's detectors: the authority's unit suites -- the gate's own,
    the route tests' interleavings and every suite they could break -- then
    the store's contention tests."""
    authority = ("cargo", "test", "--locked", "-p", "dwkd-authority")
    return (
        MutationStage("authority-unit", (*authority, "--lib")),
        MutationStage("state-concurrency", (*authority, "--test", "state_concurrency")),
    )


def concurrency_review(
    mutations: Sequence[tuple[str, str, str, str]] = CONCURRENCY_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-02's mutation review: the baseline first, then each mutant judged,
    recorded and restored. Raises unless every mutant was KILLED and every
    file restored; the record says why either way."""
    return _finding_review(
        ("F-02", "0064", "authority-concurrency-mutations", CONCURRENCY_RECORD_SCHEMA),
        "concurrency",
        mutations,
        stages=_concurrency_stages(),
        build=(
            "cargo",
            "test",
            "--locked",
            "--no-run",
            "-p",
            "dwkd-authority",
            "--lib",
            "--test",
            "state_concurrency",
        ),
        directory=CONCURRENCY_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def _finding_review(
    identity: tuple[str, str, str, str],
    subject: str,
    mutations: Sequence[tuple[str, str, str, str]],
    *,
    stages: Sequence[MutationStage],
    build: Sequence[str],
    directory: Path,
    tests: Callable[..., SuiteRun],
) -> dict[str, object]:
    """One finding's mutation review (F-02, F-03): `identity` is the finding,
    its ADR, its task and its record's schema. The baseline first -- it must
    pass, or nothing is judged -- then each mutant applied, judged by C3's
    per-mutant judge (a named test failing is the only kill; a compile error,
    a timeout, no test run or an infrastructure error never is), recorded and
    restored byte-identically. Raises unless every mutant was KILLED and every
    file restored; the record says why either way."""
    finding, adr, task, schema = identity
    for what, rel, old, _new in mutations:
        # The bytes the mutant is made from, never a newline-translated read.
        if (ROOT / rel).read_bytes().decode("utf-8").count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    mutants: list[dict[str, object]] = []
    record: dict[str, object] = {
        "schema": schema,
        "version": 1,
        "finding": finding,
        "adr": adr,
        "task": task,
        "provenance": _c3_provenance(os.environ),
        "started_at": _c3_now(),
        "finished_at": None,
        "result": "RUNNING",
        "reason": None,
        "inventory": [m[0] for m in mutations],
        "baseline": None,
        "mutants": mutants,
    }
    _write_c3_record(directory, record)
    print(f"{BOLD}{finding} {subject} mutation review: baseline{OFF}")
    built = tests(*build)
    stage_rows: list[dict[str, object]] = []
    if built.exit == 0:
        for stage in stages:
            stage_rows.append(_stage_record(stage, tests))
            if stage_rows[-1]["ok"] is not True:
                break
    passed = (
        built.exit == 0
        and len(stage_rows) == len(stages)
        and all(r["ok"] is True for r in stage_rows)
    )
    record["baseline"] = {
        "build_exit": built.exit,
        "stages": stage_rows,
        "result": "PASS" if passed else "FAIL",
    }
    if not passed:
        record.update(
            result="BLOCKED",
            reason="the unmutated baseline failed: no mutant is judged",
            finished_at=_c3_now(),
        )
        _write_c3_record(directory, record)
        raise TaskError(f"BLOCKED: {task}: the baseline failed")
    _write_c3_record(directory, record)
    for mutation in mutations:
        row = _judge_mutant(mutation, stages, build, tests)
        mutants.append(row)
        _write_c3_record(directory, record)
        if row["restored"] is not True:
            record.update(result="FAIL", reason=f"{mutation[1]} was not restored byte-identically")
            record["finished_at"] = _c3_now()
            _write_c3_record(directory, record)
            raise TaskError(str(record["reason"]))
        colour = GREEN if row["outcome"] == "KILLED" else RED
        print(f"{colour}mutant {row['outcome']} ({row['stage']}): {mutation[0]}{OFF}")
    not_killed = [row for row in mutants if row["outcome"] != "KILLED"]
    record.update(
        result="FAIL" if not_killed else "PASS",
        reason=("; ".join(f"{row['name']}: {row['outcome']}" for row in not_killed)[:2000] or None),
        finished_at=_c3_now(),
    )
    _write_c3_record(directory, record)
    for row in mutants:
        print(f"  {row['outcome']:<13} {row['stage'] or '-':<20} {row['name']}")
    print(
        f"{GREEN if not not_killed else RED}{finding}: {len(mutants) - len(not_killed)} of "
        f"{len(mutants)} killed; record in {directory}{OFF}"
    )
    if not_killed:
        raise TaskError(
            f"{len(not_killed)} mutant(s) of {finding} not killed: "
            + "; ".join(f"{row['name']} {row['outcome']}" for row in not_killed)
        )
    return record


def task_authority_concurrency_mutations() -> None:
    """Weaken each guard of F-02's authority gate in turn (ADR-0064,
    Proposed); the authority's unit suites or its contention tests must catch
    every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f02-evidence/. Local, and never run beside another build.
    """
    concurrency_review()


# F-03 (ADR-0065, Proposed): each guard of the effective posture weakened in
# turn -- an acknowledgement reported as anything but REDUCED, an unknown
# observation taken for a safe one, a recommendation counted as required, a
# reduced control left out of a summary, a hop admitted by an acknowledgement
# without a word, the authority's record never written. The broker's unit
# suites, the authority's, the real authority (`transport_server`) and the
# real broker (`private_protocol`) are the detectors; every mutant must be
# KILLED by a named failing test, and every file restored byte-identically.
_F03_EFFECTIVE = "crates/dwkd-broker/src/effective.rs"
_F03_BROKER_POSTURE = "crates/dwkd-broker/src/posture.rs"
_F03_HTTP = "crates/dwkd-broker/src/http/mod.rs"
_F03_BROKER_MAIN = "crates/dwkd-broker/src/main.rs"
_F03_BROKER_HARDENING = "crates/dwkd-broker/src/hardening.rs"
_F03_AUTHORITY = "crates/dwkd-authority/src/posture.rs"
_F03_SERVER = "crates/dwkd-authority/src/server/mod.rs"
_F03_SERVER_HARDENING = "crates/dwkd-authority/src/server/hardening.rs"
_F03_STATE = "crates/dwkd-authority/src/state/mod.rs"
POSTURE_MUTATIONS = (
    (
        "P1: a traceable acknowledgement on a closed window is not reduced",
        _F03_EFFECTIVE,
        "        if acknowledged {\n"
        "            Condition::Reduced\n"
        "        } else {\n"
        "            Condition::Enforced\n"
        "        },\n"
        "        Evidence::Observed,\n"
        "        facts.posture.describe(),\n",
        "        if acknowledged && !closed {\n"
        "            Condition::Reduced\n"
        "        } else {\n"
        "            Condition::Enforced\n"
        "        },\n"
        "        Evidence::Observed,\n"
        "        facts.posture.describe(),\n",
    ),
    (
        "P2: a swap acknowledgement on a protected host is not reduced",
        _F03_EFFECTIVE,
        "            (true, _) => Condition::Reduced,\n"
        "            // A failed read is not proof of anything.\n",
        "            (true, _) => if protected { Condition::Enforced } "
        "else { Condition::Reduced },\n"
        "            // A failed read is not proof of anything.\n",
    ),
    (
        "P3: an unread swap state is reported enforced",
        _F03_EFFECTIVE,
        "            (false, Swap::Unknown) => Condition::Unverified,\n",
        "            (false, Swap::Unknown) => Condition::Enforced,\n",
    ),
    (
        "P4: an unread swap state counts as protected",
        _F03_BROKER_POSTURE,
        "matches!(self, Self::NoDevice | Self::Capped(_))",
        "matches!(self, Self::NoDevice | Self::Capped(_) | Self::Unknown)",
    ),
    (
        "P5: an unread swap device count is reported as swap",
        _F03_BROKER_POSTURE,
        "    let unread = if total_kib.is_none() {\n        Swap::Unknown\n",
        "    let unread = if total_kib.is_none() {\n        Swap::Possible\n",
    ),
    (
        "P6: the broker's dumpable acknowledgement is not reduced",
        _F03_EFFECTIVE,
        "        match (config.dumpable_permitted, read) {\n"
        "            (true, _) => Condition::Reduced,\n",
        "        match (config.dumpable_permitted, read) {\n"
        "            (true, _) => Condition::Enforced,\n",
    ),
    (
        "P7: the broker's unread hardening is reported enforced",
        _F03_EFFECTIVE,
        "            (false, _) => Condition::Unverified,\n",
        "            (false, _) => Condition::Enforced,\n",
    ),
    (
        "P8: an evidence-only acknowledgement is not reduced",
        _F03_EFFECTIVE,
        "        if given {\n"
        "            Condition::Reduced\n"
        "        } else {\n"
        "            Condition::Enforced\n"
        "        },\n"
        "        Evidence::Configured,\n",
        "        if false {\n"
        "            Condition::Reduced\n"
        "        } else {\n"
        "            Condition::Enforced\n"
        "        },\n"
        "        Evidence::Configured,\n",
    ),
    (
        "P9: a recommendation is listed with the required controls",
        _F03_EFFECTIVE,
        ".filter(|r| r.requirement == Requirement::Required && r.condition == condition)",
        ".filter(|r| r.condition == condition)",
    ),
    (
        "P10: the summary lists what holds as reduced",
        _F03_EFFECTIVE,
        "        ids(records, Condition::Reduced),\n",
        "        ids(records, Condition::Enforced),\n",
    ),
    (
        "P11: an unverified architecture is reported enforced",
        _F03_EFFECTIVE,
        "        if facts.architecture_verified {\n"
        "            Condition::Enforced\n"
        "        } else {\n"
        "            Condition::Unsupported\n"
        "        },\n",
        "        if facts.architecture_verified {\n"
        "            Condition::Enforced\n"
        "        } else {\n"
        "            Condition::Enforced\n"
        "        },\n",
    ),
    (
        "P12: an acknowledged start-up window is not read before a hop",
        _F03_HTTP,
        "        // Read whether or not it was acknowledged (F-03).\n"
        "        let posture = (self.startup)(binary);\n",
        "        if self.traceable == TraceableWorkers::Permitted {\n"
        "            return Ok(());\n"
        "        }\n"
        "        let posture = (self.startup)(binary);\n",
    ),
    (
        "P13: a credential hop admitted by an acknowledgement is not reported",
        _F03_HTTP,
        "            (self.report)(\n"
        '                "worker.credential_swap",\n'
        "                crate::config::SWAPPABLE_WORKERS,\n"
        "                &facts,\n"
        "            );\n",
        "            let _ = &facts;\n",
    ),
    (
        "P14: the start says nothing of a traceable acknowledgement on a closed window",
        _F03_BROKER_MAIN,
        "    } else if config.traceable_workers == config::TraceableWorkers::Permitted {\n",
        "    } else if false && config.traceable_workers == "
        "config::TraceableWorkers::Permitted {\n",
    ),
    (
        "P15: the start says nothing of a swap acknowledgement on a protected host",
        _F03_BROKER_MAIN,
        "    if config.swappable_workers == config::SwappableWorkers::Permitted {\n"
        "        reduced.push(if swap.protected() {\n",
        "    if !swap.protected() && config.swappable_workers == "
        "config::SwappableWorkers::Permitted {\n"
        "        reduced.push(if swap.protected() {\n",
    ),
    (
        "P16: the broker reads its dumpable state as never dumpable",
        _F03_BROKER_HARDENING,
        "            .map(|behavior| behavior != DumpableBehavior::NotDumpable),\n",
        "            .map(|_| false),\n",
    ),
    (
        "P17: the broker reads its core limit as zero whatever it is",
        _F03_BROKER_HARDENING,
        "        no_core: core.current == Some(0) && core.maximum == Some(0),\n",
        "        no_core: true,\n",
    ),
    (
        "P18: the authority's dumpable acknowledgement is not reduced",
        _F03_AUTHORITY,
        "        match (facts.dumpable_permitted, read) {\n"
        "            (true, _) => Condition::Reduced,\n",
        "        match (facts.dumpable_permitted, read) {\n"
        "            (true, _) => Condition::Enforced,\n",
    ),
    (
        "P19: the authority's unread hardening is reported enforced",
        _F03_AUTHORITY,
        "            (false, _) => Condition::Unverified,\n",
        "            (false, _) => Condition::Enforced,\n",
    ),
    (
        "P20: a peer with the authority's uid is not reduced",
        _F03_AUTHORITY,
        "        if facts.authority_uid_admitted {\n            Condition::Reduced\n",
        "        if false {\n            Condition::Reduced\n",
    ),
    (
        "P21: a configured broker's posture is assumed enforced",
        _F03_AUTHORITY,
        "            Condition::NotApplicable\n"
        "        } else {\n"
        "            Condition::Unverified\n"
        "        },\n",
        "            Condition::NotApplicable\n"
        "        } else {\n"
        "            Condition::Enforced\n"
        "        },\n",
    ),
    (
        "P22: host execution is not reduced",
        _F03_AUTHORITY,
        "        if facts.host_execution {\n            Condition::Reduced\n",
        "        if false {\n            Condition::Reduced\n",
    ),
    (
        "P23: the evidence-only workspace is not reduced",
        _F03_AUTHORITY,
        "            Some(WorkspaceSetting::UnverifiedEvidence) => Condition::Reduced,\n",
        "            Some(WorkspaceSetting::UnverifiedEvidence) => Condition::Enforced,\n",
    ),
    (
        "P24: the authority reads its dumpable state as never dumpable",
        _F03_SERVER_HARDENING,
        "            .map(|behavior| behavior != DumpableBehavior::NotDumpable),\n",
        "            .map(|_| false),\n",
    ),
    (
        "P25: the served authority never records its posture",
        _F03_SERVER,
        "    authority\n"
        "        .record_posture(&controls)\n"
        '        .map_err(|error| ServeError::Io(format!("recording the effective posture: '
        '{error}")))\n',
        "    let _ = authority;\n    Ok(())\n",
    ),
    (
        "P26: the audit record lists what holds as reduced",
        _F03_STATE,
        '            .list("reduced", ids(Condition::Reduced))\n',
        '            .list("reduced", ids(Condition::Enforced))\n',
    ),
)
POSTURE_EVIDENCE_DIR = ROOT / "target" / "f03-evidence"
POSTURE_RECORD_SCHEMA = "direwolf.f03.mutation-review"


def _posture_stages() -> tuple[MutationStage, ...]:
    """The review's detectors: the broker's unit suites (its posture, its
    start-up decision, the per-hop checks), the authority's, then the real
    authority and the real broker as processes."""
    broker = ("cargo", "test", "--locked", "-p", "dwkd-broker")
    authority = ("cargo", "test", "--locked", "-p", "dwkd-authority")
    return (
        MutationStage("broker-unit", (*broker, "--bin", "dwkd-broker")),
        MutationStage("authority-unit", (*authority, "--lib")),
        MutationStage("authority-process", (*authority, "--test", "transport_server")),
        MutationStage("broker-process", (*broker, "--test", "private_protocol")),
    )


def posture_review(
    mutations: Sequence[tuple[str, str, str, str]] = POSTURE_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-03's mutation review, as F-02's: see `_finding_review`."""
    return _finding_review(
        ("F-03", "0065", "posture-mutations", POSTURE_RECORD_SCHEMA),
        "posture",
        mutations,
        stages=_posture_stages(),
        build=(
            "cargo",
            "test",
            "--locked",
            "--no-run",
            "-p",
            "dwkd-broker",
            "-p",
            "dwkd-authority",
            "--bin",
            "dwkd-broker",
            "--bin",
            "dwkd-authority",
            "--lib",
            "--test",
            "transport_server",
            "--test",
            "private_protocol",
        ),
        directory=POSTURE_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_posture_mutations() -> None:
    """Weaken each guard of F-03's effective posture in turn (ADR-0065,
    Proposed); the broker's and the authority's unit suites, or the real
    daemons, must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f03-evidence/. Linux, local, and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the daemons' posture is Linux's; run it in WSL2")
    posture_review()


# F-12 (ADR-0066, Proposed): each guard of the host path anchors weakened in
# turn -- an unplaced host path read as "no match", a protected location
# inside the workspace read as disjoint or one enclosing it as not, an
# absolute protection compared by spelling again, a permitting rule let name a
# host path, the root's own path not re-proved, a symbolic link taken for an
# absence, an unsearchable directory of the root's own taken as safe, a
# second home averaged away, the placements never handed to the decision, a
# live context left in the one-namespace model, the start's check skipped, a
# home taken from the authority's own state, a shipped denial dropped, the
# capture obligation counted as enforced. The authority's unit suites, the
# shipped packs through the real decision path (`policy_packs`), composition,
# and the real authority and broker (`broker_fs_read`) are the detectors;
# every mutant must be KILLED by a named failing test, and every file
# restored byte-identically.
_F12_VALUE = "crates/dwkd-authority/src/policy/value.rs"
_F12_LOAD = "crates/dwkd-authority/src/policy/load.rs"
_F12_RESOURCE = "crates/dwkd-authority/src/resource/fs/mod.rs"
_F12_LINUX = "crates/dwkd-authority/src/resource/fs/linux/mod.rs"
_F12_ANCHORS = "crates/dwkd-authority/src/state/anchors.rs"
_F12_TOOL = "crates/dwkd-authority/src/state/tool.rs"
_F12_QUERY = "crates/dwkd-authority/src/state/query.rs"
_F12_STATE = "crates/dwkd-authority/src/state/mod.rs"
_F12_PLAN = "crates/dwkd-authority/src/state/plan.rs"
_F12_BALANCED = "policy/balanced.toml"
POLICY_ANCHOR_MUTATIONS = (
    (
        "A1: an unplaced host path reads as no match",
        _F12_VALUE,
        "                None => Err(Unevaluable::PathAnchor(self.anchor)),\n",
        "                None => Ok(false),\n",
    ),
    (
        "A2: a protected location inside the workspace reads as disjoint",
        _F12_VALUE,
        "                Some(HostPlacement::Disjoint) => Ok(false),\n",
        "                Some(HostPlacement::Disjoint | HostPlacement::InsideWorkspace) "
        "=> Ok(false),\n",
    ),
    (
        "A3: a location enclosing the workspace does not match",
        _F12_VALUE,
        "                Some(HostPlacement::Encloses) => Ok(true),\n",
        "                Some(HostPlacement::Encloses) => Ok(false),\n",
    ),
    (
        "A4: an absolute protection is compared by spelling again",
        _F12_VALUE,
        "            && self.is_host()\n",
        "            && self.is_host()\n            && self.anchor != PathAnchor::Absolute\n",
    ),
    (
        "A5: an absolute path under /workspace is taken for a host path",
        _F12_VALUE,
        "            PathAnchor::Absolute => self\n",
        "            PathAnchor::Absolute => !self\n",
    ),
    (
        "A6: a permitting rule may name a host path",
        _F12_LOAD,
        "        if names_host && effect != Effect::Deny {\n",
        "        if names_host && effect == Effect::Deny && effect != Effect::Deny {\n",
    ),
    (
        "A7: the root's own path is not re-proved",
        _F12_RESOURCE,
        "    if root.end != HostEnd::Found(identity) {\n",
        "    if root.end == HostEnd::Failed {\n",
    ),
    (
        "A8: a location the workspace lies in does not enclose it",
        _F12_RESOURCE,
        "        HostEnd::Found(found) if ancestors.contains(&found) => HostRelation::Encloses,\n",
        "        HostEnd::Found(found) if ancestors.is_empty() "
        "&& ancestors.contains(&found) => HostRelation::Encloses,\n",
    ),
    (
        "A9: a location inside the workspace reads as disjoint",
        _F12_RESOURCE,
        "        _ if target.directories.contains(&identity) => HostRelation::Inside,\n",
        "        _ if target.directories.is_empty() "
        "&& target.directories.contains(&identity) => HostRelation::Inside,\n",
    ),
    (
        "A10: a symbolic link is taken for an absence, not followed",
        _F12_LINUX,
        "                links = links.saturating_add(1);\n",
        "                links = links.saturating_add(1);\n"
        "                if links > 0 {\n"
        "                    return stop(directories, HostEnd::Absent);\n"
        "                }\n",
    ),
    (
        "A11: an unsearchable directory of the root's own is taken as safe",
        _F12_RESOURCE,
        "        HostEnd::Unsearchable\n            if target\n",
        "        HostEnd::Unsearchable\n            if target.directories.is_empty() && target\n",
    ),
    (
        "A12: an anchor directory the authority cannot search is accepted",
        _F12_RESOURCE,
        "    if imp::searchable(&fd) {\n",
        "    if imp::searchable(&fd) || host_path.starts_with('/') {\n",
    ),
    (
        "A13: an anchor with several directories takes the least strict",
        _F12_ANCHORS,
        "            .max_by_key(|found| strictness(*found));\n",
        "            .min_by_key(|found| strictness(*found));\n",
    ),
    (
        "A14: the home is taken from the authority's own state",
        _F12_ANCHORS,
        "        add(&mut all.direwolf_home, state.clone());\n",
        "        add(&mut all.direwolf_home, state.clone());\n"
        "        add(&mut all.home, state.clone());\n",
    ),
    (
        "A15: the decision is made without the placements",
        _F12_TOOL,
        "    let context = query::policy_context_placed(work, asked.run.as_str(), active, "
        "placed.clone())?;\n",
        "    let context = query::policy_context(work, asked.run.as_str(), active)?;\n"
        "    let _ = placed;\n",
    ),
    (
        "A16: a live context is left in the one-namespace model",
        _F12_QUERY,
        "    anchors.host = Some(placed);\n",
        "    anchors.host = None;\n    let _ = placed;\n",
    ),
    (
        "A17: the start does not check its anchors",
        _F12_STATE,
        "        anchors.check().map_err(StartError::Configuration)?;\n",
        "        let _ = anchors.check();\n",
    ),
    (
        "A18: a shipped pack drops its home's ssh directory from the credential rule",
        _F12_BALANCED,
        'when.path_under = ["~/.ssh", "~/.aws",',
        'when.path_under = ["~/.aws",',
    ),
    (
        "A19: the capture obligation counts as enforced",
        _F12_PLAN,
        "            Obligation::ForceEnvironment(_)\n"
        "            | Obligation::RequireArtifactCapture\n",
        "            Obligation::RequireArtifactCapture => true,\n"
        "            Obligation::ForceEnvironment(_)\n",
    ),
)
POLICY_ANCHOR_EVIDENCE_DIR = ROOT / "target" / "f12-evidence"
POLICY_ANCHOR_RECORD_SCHEMA = "direwolf.f12.mutation-review"


def _policy_anchor_stages() -> tuple[MutationStage, ...]:
    """The review's detectors: the authority's unit suites (the policy engine,
    the host walk, the placements), the shipped packs through the authority's
    decision path, composition, then the real authority and broker."""
    authority = ("cargo", "test", "--locked", "-p", "dwkd-authority")
    return (
        MutationStage("authority-unit", (*authority, "--lib")),
        MutationStage("policy-packs", (*authority, "--test", "policy_packs")),
        MutationStage("policy-composition", (*authority, "--test", "policy_composition")),
        MutationStage("authority-process", (*authority, "--test", "broker_fs_read")),
    )


def policy_anchor_review(
    mutations: Sequence[tuple[str, str, str, str]] = POLICY_ANCHOR_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-12's mutation review, as F-02's and F-03's: see `_finding_review`.
    The build is both daemons' binaries, which the process stage runs."""
    return _finding_review(
        ("F-12", "0066", "policy-anchor-mutations", POLICY_ANCHOR_RECORD_SCHEMA),
        "policy anchor",
        mutations,
        stages=_policy_anchor_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-broker", "-p", "dwkd-authority"),
        directory=POLICY_ANCHOR_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_policy_anchor_mutations() -> None:
    """Weaken each guard of F-12's host path anchors in turn (ADR-0066,
    Proposed); the authority's suites, the shipped packs through its decision
    path, or the real daemons must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f12-evidence/. Linux, local, and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the host walk is Linux's; run it in WSL2")
    policy_anchor_review()


# F-18 Phase 3.4 (ADR-0067, Proposed): each guard of the approver endpoint's
# identity boundary weakened in turn -- an approver set that admits anyone, a
# record naming a configured uid, a runtime's, the broker's or the
# authority's uid made an approver, the endpoint put on the DWKP socket, a
# refusal left unrecorded, the endpoint reading or answering a peer, a
# runtime admission made attended, a standing grant held, an authenticated
# approver recorded as an approval. The authority's unit suites and the real
# server (`transport_approver`) are the detectors; every mutant must be
# KILLED by a named failing test, and every file restored byte-identically.
_P34_APPROVER = "crates/dwkd-authority/src/server/approver.rs"
_P34_CONFIG = "crates/dwkd-authority/src/server/config.rs"
_P34_SERVER = "crates/dwkd-authority/src/server/mod.rs"
_P34_TRANSPORT = "crates/dwkd-authority/src/state/transport.rs"
_P34_ADMISSION = "crates/dwkd-authority/src/state/admission.rs"
_P34_CONTEXT = "crates/dwkd-authority/src/policy/context.rs"
APPROVER_MUTATIONS = (
    (
        "P1: the approver set admits every uid",
        _P34_APPROVER,
        "        self.uids.contains(&uid)\n",
        "        self.uids.contains(&uid) || uid != u32::MAX\n",
    ),
    (
        "P2: a refusal names a configured approver, not the kernel's uid",
        _P34_APPROVER,
        "        Err(TransportEvent::ApproverRefused {\n            uid: credentials.uid,\n",
        "        Err(TransportEvent::ApproverRefused {\n"
        "            uid: policy.uids().first().copied().unwrap_or(0),\n",
    ),
    (
        "P3: a runtime's uid may be an approver",
        _P34_CONFIG,
        "    if let Some(uid) = uids.iter().find(|uid| peers.contains(uid)) {\n",
        "    if let Some(uid) = uids.iter().find(|uid| peers.contains(uid) && peers.is_empty())"
        " {\n",
    ),
    (
        "P4: the broker's uid may be an approver",
        _P34_CONFIG,
        "        && uids.contains(&broker.uid)\n",
        "        && uids.contains(&broker.uid)\n        && uids.is_empty()\n",
    ),
    (
        "P5: the approver endpoint may be the DWKP socket",
        _P34_CONFIG,
        "    if socket == dwkp_socket {\n",
        "    if socket == dwkp_socket && uids.is_empty() {\n",
    ),
    (
        "P6: the authority's own uid may be an approver",
        _P34_SERVER,
        "    if approver.uids.contains(&authority_uid) {\n",
        "    if approver.uids.contains(&authority_uid) && authority_uid == u32::MAX {\n",
    ),
    (
        "P7: the DWKP socket by another spelling may be the approver endpoint",
        _P34_SERVER,
        "    if resolved.as_deref() == Some(dwkp.path()) {\n",
        "    if resolved.as_deref() == Some(dwkp.path()) && resolved.is_none() {\n",
    ),
    # P8-P11 restated for M6.3 (ADR-0081): the endpoint now reads and answers
    # an approver by design, so the property is the one before authentication
    # -- a refused peer recorded, never read, never answered -- and an
    # admitted approver never recorded as an approval.
    (
        "P8: a refused peer is not recorded",
        _P34_APPROVER,
        "            Err(refused) => {\n                approvals.record(refused);\n",
        "            Err(refused) => {\n                let _ = refused;\n",
    ),
    (
        "P9: the endpoint reads what a refused peer sends",
        _P34_APPROVER,
        "                approvals.record(refused);\n                drop(stream);\n",
        "                approvals.record(refused);\n"
        "                let _ = std::io::Read::read(&mut &stream, &mut [0u8; 4096]);\n"
        "                drop(stream);\n",
    ),
    (
        "P10: the endpoint answers a refused peer",
        _P34_APPROVER,
        "                approvals.record(refused);\n                drop(stream);\n",
        "                approvals.record(refused);\n"
        '                let _ = std::io::Write::write_all(&mut &stream, b"approved");\n'
        "                drop(stream);\n",
    ),
    (
        "P11: an authenticated approver is recorded as an approval",
        _P34_TRANSPORT,
        '                            .text("outcome", "admitted")\n',
        '                            .text("outcome", "approved")\n',
    ),
    (
        "P12: a runtime's admission is attended",
        _P34_ADMISSION,
        "        origin: Origin::Api,\n",
        "        origin: Origin::Interactive,\n",
    ),
    (
        "P13: a standing grant is held",
        _P34_CONTEXT,
        "            Self::Unavailable => false,\n",
        "            Self::Unavailable => true,\n",
    ),
)
APPROVER_EVIDENCE_DIR = ROOT / "target" / "p34-evidence"
APPROVER_RECORD_SCHEMA = "direwolf.f18-approver.mutation-review"


def _approver_stages() -> tuple[MutationStage, ...]:
    """The review's detectors: the authority's unit suites (the endpoint's
    decision and its own scan, the parser, the records, the policy context),
    then the real server with an approver endpoint (`transport_approver`)."""
    authority = ("cargo", "test", "--locked", "-p", "dwkd-authority")
    return (
        MutationStage("authority-unit", (*authority, "--lib")),
        MutationStage("approver-process", (*authority, "--test", "transport_approver")),
    )


def approver_review(
    mutations: Sequence[tuple[str, str, str, str]] = APPROVER_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-18 Phase 3.4's mutation review, as F-02's, F-03's and F-12's: see
    `_finding_review`. The build is the authority's binary, which the process
    stage runs."""
    return _finding_review(
        ("F-18", "0067", "approver-identity-mutations", APPROVER_RECORD_SCHEMA),
        "approver identity",
        mutations,
        stages=_approver_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-authority"),
        directory=APPROVER_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_approver_identity_mutations() -> None:
    """Weaken each guard of the approver endpoint's identity boundary in turn
    (F-18 Phase 3.4, ADR-0067, Proposed); the authority's unit suites or the
    real server must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/p34-evidence/. Linux, local, and never run beside another build.
    The three-identity property itself is `make authority-transport-evidence`'s.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the DWKP server runs only on Linux; run it in WSL2")
    approver_review()


# F-04 (ADR-0068, Proposed): the CONNECT proxy admits a connection only from
# the relay's uid, as the kernel reports it, before a byte is read or a
# handler slot is held. The broker's own tests, by name: the decision, a uid
# the ACL lets through refused unread, a refused flood, the order in
# `accept`, and a relay whose pid the broker cannot see (a real kernel pid of
# 0, in an unprivileged user and pid namespace); then, with a second
# identity, a foreign uid through a deliberately loosened, disposable
# directory, and the same uid served only when it is the relay.
PROXY_PEER_TESTS = (
    "egress::tests::f04_only_the_relays_uid_is_admitted_whatever_its_pid",
    "egress::tests::f04_a_uid_the_acl_lets_through_is_refused_before_a_byte_is_read",
    "egress::tests::f04_refused_peers_hold_no_slot_thread_or_budget_and_closing_still_works",
    "egress::tests::f04_the_admission_precedes_every_slot_byte_and_thread",
    "egress::tests::f04_a_relay_whose_pid_cannot_be_seen_is_judged_by_its_uid_alone",
)
PROXY_PEER_FOREIGN_TESTS = (
    "egress::tests::"
    "f04_a_foreign_uid_is_refused_by_its_kernel_uid_even_through_a_loosened_directory",
)
# Every case those tests print, one line each, after its assertions held.
PROXY_PEER_CASES = (
    "decision-uid-only-pid-ignored-errors-refused",
    "broker-uid-through-the-acl-refused-unread",
    "refused-peer-reaches-no-parser-resolver-origin-or-budget",
    "refused-flood-holds-no-slot-and-closing-returns",
    "admission-before-slot-byte-and-thread",
    "hidden-pid-admitted-by-uid-and-refused-by-uid",
)
PROXY_PEER_FOREIGN_CASES = (
    "foreign-uid-refused-through-a-loosened-directory",
    "foreign-uid-served-only-when-it-is-the-relay",
)
PROXY_PEER_PREFIX = "F04-EVIDENCE "


def require_proxy_peer_evidence(
    output: str, tests: Sequence[str], cases: Sequence[str], what: str
) -> None:
    """F-04's suites count only if every named test ran and every case was
    reported: libtest exits 0 when a filter selects nothing, and the hidden
    pid case passes without its line where no namespace can be made."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(tests)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the {what} did not run every one of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    reported: set[str] = set()
    for line in output.splitlines():
        at = line.find(PROXY_PEER_PREFIX)
        if at < 0:
            continue
        try:
            evidence = json.loads(line[at + len(PROXY_PEER_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if isinstance(evidence, dict) and evidence.get("contained") is True:
            reported.add(str(evidence.get("case")))
    missing = sorted(set(cases) - reported)
    if missing:
        hint = (
            " (the hidden-pid case needs unprivileged user and pid namespaces: "
            "kernel.apparmor_restrict_unprivileged_userns=0 on a disposable runner)"
            if "hidden-pid-admitted-by-uid-and-refused-by-uid" in missing
            else ""
        )
        raise TaskError(f"the {what} did not report: {', '.join(missing)}{hint}")
    print(f"{what}: {len(tests)} test(s), {len(cases)} case(s) contained")


def task_proxy_peer_evidence() -> None:
    """F-04 (ADR-0068, Proposed): the CONNECT proxy admits only the relay's
    uid, as the kernel reports it. The broker's same-identity cases by name --
    the decision, a uid the ACL lets through refused unread, a refused flood
    that holds no slot, the order in `accept`, a relay whose pid cannot be
    seen -- each required to report; then, with DW_PEER_AS (proven a second,
    non-root uid by number first), a real foreign uid refused through a
    deliberately loosened, disposable directory and served only by proxies
    that admit it as their relay.

    Without a second identity the cross-uid half is NOT EXERCISED and the
    task fails after running everything else. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the CONNECT proxy runs only on Linux; use WSL2")
    user = os.environ.get("DW_PEER_AS", "").strip()
    if user:
        second_identity("DW_PEER_AS")
    broker = ("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker", "--")
    output = run_captured(*broker, "--exact", "--nocapture", "--test-threads=1", *PROXY_PEER_TESTS)
    require_proxy_peer_evidence(output, PROXY_PEER_TESTS, PROXY_PEER_CASES, "proxy peer suite")
    if not user:
        raise TaskError(
            "NOT EXERCISED: the cross-uid half needs a second identity. Set DW_PEER_AS to a "
            "user `sudo -n -u` can switch to (CI uses `nobody`); every same-identity case "
            "above ran"
        )
    output = run_captured(
        *broker,
        "--ignored",
        "--exact",
        "--nocapture",
        "--test-threads=1",
        *PROXY_PEER_FOREIGN_TESTS,
    )
    require_proxy_peer_evidence(
        output, PROXY_PEER_FOREIGN_TESTS, PROXY_PEER_FOREIGN_CASES, "cross-uid proxy peer suite"
    )


# The broker's tests that need unprivileged user, mount, network or pid
# namespaces: F-16's hostile resolver (ADR-0074), F-05's real kernel maps
# (ADR-0069, ADR-0070) and the hidden-pid peer reader (ADR-0049). Ubuntu's
# hosted runner restricts unprivileged user namespaces
# (`kernel.apparmor_restrict_unprivileged_userns=1`), so in `make test` and
# the unit runs of the evidence jobs each prints NOT EXERCISED and passes.
# This task runs each by name where a disposable runner lifts the
# restriction, and requires every marker the test prints only once its
# assertions held; a test that printed NOT EXERCISED fails it.
_F16_CASES = (
    "f16-search-domain-not-appended",
    "f16-hosts-file-not-consulted",
    "f16-nxdomain-fails",
    "f16-answer-past-the-bound-refused",
    "f16-whole-answer-kept",
    "f16-silent-server-times-out",
)
NAMESPACE_EVIDENCE: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "egress::tests::f16_the_resolver_asks_for_the_decided_name_and_no_other",
        tuple(f'F16-EVIDENCE {{"case":"{case}"' for case in _F16_CASES),
    ),
    (
        "sandbox::identity_tests::a_real_kernel_mapping_is_judged_where_it_is_read",
        ('F05-EVIDENCE {"case":"userns-real-kernel-initial-and-unprivileged-namespace"',),
    ),
    (
        "sandbox::identity_tests::a_real_namespace_reads_the_same_from_inside_and_from_the_host",
        ('F05-EVIDENCE {"case":"userns-real-kernel-two-vantages-agree"',),
    ),
    (
        "process::tests::a_peer_in_a_pid_namespace_this_process_cannot_see_is_read_soundly",
        ("exercised in a hidden pid namespace: HIDDEN-PEER ",),
    ),
)
# SR-06: the authority's namespace-dependent test, under the same rule -- a
# bind mount inside a workspace, crossed by no resolution (ADR-0042), made in
# a user and mount namespace the test starts for itself. It is an integration
# test of the authority's (TX010 keeps process starts out of its src/), named
# by test binary; its one marker is the case line it prints only after the
# namespace child's every assertion held. Elsewhere -- `make test`, the
# `canonical filesystem` job -- the same test reports the case not exercised,
# which `make filesystem-canonicalization-evidence` lists (FS_ENVIRONMENTAL).
AUTHORITY_NAMESPACE_EVIDENCE: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "resource_workspace",
        "linux::a_bind_mount_inside_a_workspace_is_never_crossed",
        (
            'FS-EVIDENCE {"category":"mount-crossing","case":"bind-mount-inside-workspace",'
            '"outcome":"refused:MOUNT_CROSSING","count":1}',
        ),
    ),
)
NAMESPACE_HINT = (
    "kernel.apparmor_restrict_unprivileged_userns=0 on a disposable runner, as the hosted "
    "sandbox-egress job sets it"
)


def require_namespace_evidence(output: str, test: str, markers: Sequence[str]) -> None:
    """One namespace test's run: it ran, alone, and passed; it did not say NOT
    EXERCISED; and every marker it prints only once its assertions held is
    there. A pass without its markers is not evidence."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = "test result: ok. 1 passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(f"{test} did not run: expected `{expected}`, got {summaries or 'none'}")
    if "NOT EXERCISED" in output:
        raise TaskError(f"NOT EXERCISED: {test} could not make its namespaces ({NAMESPACE_HINT})")
    lines = output.splitlines()
    missing = [marker for marker in markers if not any(marker in line for line in lines)]
    if missing:
        raise TaskError(f"{test} did not report: {'; '.join(missing)}")


def task_namespace_evidence() -> None:
    """The namespace-dependent tests, each required to be exercised: the
    broker's -- F-16's hostile resolver (six cases, ADR-0074), F-05's real
    kernel maps (two cases, ADR-0069/0070), the hidden-pid peer reader
    (ADR-0049) -- and the authority's bind mount inside a workspace (SR-06,
    ADR-0042). Each runs alone with its output shown; NOT EXERCISED, a missing
    marker or a failure fails the task. Linux, with unprivileged user
    namespaces: WSL2, or a disposable hosted runner after its AppArmor
    restriction is lifted.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the namespace tests run only on Linux; use WSL2")
    broker = ("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker", "--")
    for test, markers in NAMESPACE_EVIDENCE:
        output = run_captured(*broker, "--exact", "--nocapture", "--test-threads=1", test)
        require_namespace_evidence(output, test, markers)
    for binary, test, markers in AUTHORITY_NAMESPACE_EVIDENCE:
        authority = ("cargo", "test", "--locked", "-p", "dwkd-authority", "--test", binary, "--")
        output = run_captured(*authority, "--exact", "--nocapture", "--test-threads=1", test)
        require_namespace_evidence(output, test, markers)
    tests = len(NAMESPACE_EVIDENCE) + len(AUTHORITY_NAMESPACE_EVIDENCE)
    count = sum(len(required) for _, required in NAMESPACE_EVIDENCE) + sum(
        len(required) for _, _, required in AUTHORITY_NAMESPACE_EVIDENCE
    )
    print(f"namespace evidence: {tests} tests, {count} markers, each exercised")


# F-04 (ADR-0068, Proposed): each guard of the proxy's peer check weakened in
# turn -- the check skipped, every uid admitted, the broker's uid taken for
# the relay's, an unreadable peer admitted, a hidden pid refused, a visible
# pid vouching for a wrong uid, a slot held before the check, a refusal
# unrecorded, the test seam compiled into the broker, the closing check
# dropped. The broker's own tests are the detectors: the decision table, then
# the order in `accept` (which stops a mutant that would hang a close before
# any suite closes a proxy), then the egress suites, by behaviour; every
# mutant must be KILLED by a named failing test, and every file restored
# byte-identically.
_F04_PROXY = "crates/dwkd-broker/src/egress/proxy.rs"
PROXY_PEER_MUTATIONS = (
    (
        "K1: the peer is never checked",
        _F04_PROXY,
        "        if let Err(refusal) = admits(&crate::peer::of(&stream), relay) {\n",
        "        if let Err(refusal) =\n"
        "            admits(&crate::peer::of(&stream), relay).or(Ok::<(), PeerRefusal>(()))\n"
        "        {\n",
    ),
    (
        "K2: every peer the kernel names is admitted",
        _F04_PROXY,
        "        Ok(peer) if peer.uid == relay => Ok(()),\n",
        "        Ok(peer) if peer.uid == relay || peer.uid != relay => Ok(()),\n",
    ),
    (
        "K3: the broker's own uid is taken for the relay's",
        _F04_PROXY,
        "            relay: RELAY_UID,\n        };\n        proxies.clear_stale();\n",
        "            relay: owner,\n        };\n        proxies.clear_stale();\n",
    ),
    (
        "K4: a peer the kernel cannot name is admitted",
        _F04_PROXY,
        "        Err(_) => Err(PeerRefusal::Unidentified),\n",
        "        Err(_) => Ok(()),\n",
    ),
    (
        "K5: a relay whose pid cannot be seen is refused",
        _F04_PROXY,
        "        Ok(peer) if peer.uid == relay => Ok(()),\n",
        "        Ok(peer) if peer.uid == relay && peer.pid.is_some() => Ok(()),\n",
    ),
    (
        "K6: a visible pid vouches for a wrong uid",
        _F04_PROXY,
        "        Ok(peer) if peer.uid == relay => Ok(()),\n",
        "        Ok(peer) if peer.uid == relay => Ok(()),\n"
        "        Ok(peer) if peer.pid.is_some() => Ok(()),\n",
    ),
    (
        "K7: a handler slot is held before the peer is checked",
        _F04_PROXY,
        "        if let Err(refusal) = admits(&crate::peer::of(&stream), relay) {\n"
        "            refuse(context, refused, refusal);\n"
        "            continue;\n"
        "        }\n"
        "        let Some(handling) = Handling::take(handlers) else {\n"
        "            context.counters.record(EgressDisposition::TunnelLimit);\n"
        "            continue;\n"
        "        };\n",
        "        let Some(handling) = Handling::take(handlers) else {\n"
        "            context.counters.record(EgressDisposition::TunnelLimit);\n"
        "            continue;\n"
        "        };\n"
        "        if let Err(refusal) = admits(&crate::peer::of(&stream), relay) {\n"
        "            refuse(context, refused, refusal);\n"
        "            continue;\n"
        "        }\n",
    ),
    (
        "K8: a refused peer is not recorded",
        _F04_PROXY,
        "            refuse(context, refused, refusal);\n",
        "            let _ = refusal;\n",
    ),
    (
        "K9: the test seam is compiled into the broker",
        _F04_PROXY,
        "    #[cfg(test)]\n    pub(crate) fn admitting(",
        "    pub(crate) fn admitting(",
    ),
    (
        "K10: the closing check is dropped, so the broker's wake-up is judged",
        _F04_PROXY,
        "        if context.closing.load(Ordering::SeqCst) {\n"
        "            return;\n"
        "        }\n"
        "        let Ok(stream) = incoming else {\n",
        "        let Ok(stream) = incoming else {\n",
    ),
)
PROXY_PEER_EVIDENCE_DIR = ROOT / "target" / "f04-evidence"
PROXY_PEER_RECORD_SCHEMA = "direwolf.f04.mutation-review"


def _proxy_peer_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, in order: the decision table (what the check
    decides, on what); the order in `accept`, read from the source -- which
    alone stops a mutant that would make a close wait for ever before any
    suite closes a proxy; then the broker's egress, destruction and
    peer-reader suites, which show by what the proxy does whose uid it
    admits and that a refusal is recorded."""
    broker = ("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker", "--")
    return (
        MutationStage(
            "proxy-decision",
            (
                *broker,
                "--exact",
                "egress::tests::f04_only_the_relays_uid_is_admitted_whatever_its_pid",
            ),
        ),
        MutationStage(
            "proxy-order",
            (
                *broker,
                "--exact",
                "egress::tests::f04_the_admission_precedes_every_slot_byte_and_thread",
            ),
        ),
        MutationStage("broker-egress", (*broker, "egress::", "sandbox::destroy_tests", "peer::")),
    )


def proxy_peer_review(
    mutations: Sequence[tuple[str, str, str, str]] = PROXY_PEER_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-04's mutation review, as F-02's, F-03's, F-12's and F-18's: see
    `_finding_review`. The build is the broker's binary."""
    return _finding_review(
        ("F-04", "0068", "proxy-peer-mutations", PROXY_PEER_RECORD_SCHEMA),
        "proxy peer",
        mutations,
        stages=_proxy_peer_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-broker"),
        directory=PROXY_PEER_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_proxy_peer_mutations() -> None:
    """Weaken each guard of the CONNECT proxy's peer check in turn (F-04,
    ADR-0068, Proposed); the broker's own tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f04-evidence/. Linux, local, and never run beside another build.
    The cross-uid property itself is `make proxy-peer-evidence`'s.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the CONNECT proxy runs only on Linux; run it in WSL2")
    proxy_peer_review()


# F-05 (ADR-0069, Proposed): each guard of the environment identity
# judgement weakened in turn -- a complain-mode profile, a contradiction
# between the record and the process, a record with nothing seen inside,
# permissive SELinux, an unconfined SELinux domain, Landlock's availability
# and the shared identity map each counted as enforced; a kernel not running
# AppArmor judged from labels; a listed-but-disabled AppArmor counted as
# running; the host's user-namespace mode read as shared; SELinux's label read
# as AppArmor's. ADR-0070 (Proposed) adds the host's vantage on the user
# namespace (OD-1) and the operator's required security module (OD-2): a
# disagreement, a remapped host view and a substring of a control group each
# believed; a REDUCED module, a permissive SELinux host, an unconfined
# environment, the other module's state and two loose spellings of the flag
# each accepted. The detectors are the broker's identity tables and its
# command-line tests; every mutant must be KILLED by a named failing test,
# and the file restored byte-identically. The probe report's own rules (its
# version, the identity map) are the private protocol's, which nothing here
# may name (TX016); their unit tests stand alone.
_F05_IDENTITY = "crates/dwkd-broker/src/sandbox/identity.rs"
_F05_CONFIG = "crates/dwkd-broker/src/config.rs"
IDENTITY_MUTATIONS = (
    (
        "N1: an AppArmor profile in complain mode counts as enforced",
        _F05_IDENTITY,
        '            judged(Condition::Reduced, "both", "complain")\n',
        '            judged(Condition::Enforced, "both", "complain")\n',
    ),
    (
        "N2: a profile the record does not name counts as enforced",
        _F05_IDENTITY,
        "        (Profile::Enforce(name), Some(named))"
        ' if name == named && name != "unconfined" => {\n',
        '        (Profile::Enforce(name), _) if name != "unconfined" => {\n',
    ),
    (
        "N3: a profile only the record names counts as enforced",
        _F05_IDENTITY,
        '        return judged(Condition::Unverified, "none", "unobserved");\n'
        "    };\n"
        "    match (profile(label), record) {\n",
        '        return judged(Condition::Enforced, "record", "unobserved");\n'
        "    };\n"
        "    match (profile(label), record) {\n",
    ),
    (
        "N4: permissive SELinux counts as enforced",
        _F05_IDENTITY,
        '        judged(Condition::Reduced, "both", "permissive")\n',
        '        judged(Condition::Enforced, "both", "permissive")\n',
    ),
    (
        "N5: an unconfined SELinux domain counts as enforced",
        _F05_IDENTITY,
        "    if domain.is_empty() || UNCONFINED_DOMAINS.contains(&domain) {\n",
        "    if domain.is_empty() {\n",
    ),
    (
        "N6: Landlock's availability counts as confinement",
        _F05_IDENTITY,
        '        landlock: judged(Condition::NotApplicable, "build", "no-ruleset"),\n',
        '        landlock: judged(Condition::Enforced, "build", "no-ruleset"),\n',
    ),
    (
        "N7: the shared identity map counts as user-namespace isolation",
        _F05_IDENTITY,
        "        (Some(seen), None) if shared(seen) =>"
        ' judged(Condition::Unsupported, "inside", "shared"),\n',
        "        (Some(seen), None) if shared(seen) =>"
        ' judged(Condition::Enforced, "inside", "shared"),\n',
    ),
    (
        "N8: a kernel not running AppArmor is judged from the labels",
        _F05_IDENTITY,
        "    if !host.apparmor {\n"
        '        return judged(Condition::Unsupported, "host", "kernel-has-none");\n'
        "    }\n",
        "",
    ),
    (
        "N9: a listed but disabled AppArmor counts as running",
        _F05_IDENTITY,
        '            apparmor: apparmor_enabled.is_some_and(|e| e.trim() == "Y")'
        " && listed != Some(false),\n",
        "            apparmor: apparmor_enabled.is_some() && listed != Some(false),\n",
    ),
    (
        "N10: the host's user-namespace mode reads as shared",
        _F05_IDENTITY,
        '    if recorded.userns_mode == Some("host") {\n',
        '    if recorded.userns_mode == Some("host") && facts.is_none() {\n',
    ),
    (
        "N11: SELinux's label is read as an AppArmor profile",
        _F05_IDENTITY,
        "            .or_else(|| f.lsm.as_ref().filter(|_| host.selinux_enforcing.is_none()))\n",
        "            .or_else(|| f.lsm.as_ref())\n",
    ),
    # ADR-0070 (Proposed), OD-1: the host's own vantage on the user namespace.
    (
        "N12: two vantages that disagree are not a contradiction",
        _F05_IDENTITY,
        "        (Some(seen), Some(hosted)) if seen != hosted => {\n",
        "        (Some(seen), Some(hosted)) if seen != hosted && false => {\n",
    ),
    (
        "N13: a remapped host view reads as shared",
        _F05_IDENTITY,
        "        (Some(_), Some(hosted)) if shared(hosted) => {\n",
        "        (Some(_), Some(_)) if true => {\n",
    ),
    (
        "N14: a process is believed the container's on a substring of its group",
        _F05_IDENTITY,
        "        !container.is_empty() && (last == container || last == scope)\n",
        "        !container.is_empty() && line.contains(container)\n",
    ),
    # OD-2: the operator's required security module.
    (
        "N15: a REDUCED module meets the requirement",
        _F05_IDENTITY,
        "    of_required(required, identity).condition == Condition::Enforced\n",
        "    of_required(required, identity).condition != Condition::Unverified\n",
    ),
    (
        "N16: a permissive SELinux host is served as enforcing",
        _F05_IDENTITY,
        "        RequiredLsm::SeLinux => matches!(host.selinux_enforcing, Some(true)),\n",
        "        RequiredLsm::SeLinux => host.selinux_enforcing.is_some(),\n",
    ),
    (
        "N17: an environment the required module does not confine is admitted",
        _F05_IDENTITY,
        "        Some(module) if !meets(module, identity) => Err(BrokerRefusal::Unsupported),\n",
        "        Some(module) if !meets(module, identity) && false =>"
        " Err(BrokerRefusal::Unsupported),\n",
    ),
    (
        "N18: the required module is judged by the other module's state",
        _F05_IDENTITY,
        "        RequiredLsm::AppArmor => &identity.apparmor,\n",
        "        RequiredLsm::AppArmor => &identity.selinux,\n",
    ),
    (
        "N19: --require-lsm takes a spelling it does not name",
        _F05_CONFIG,
        '        "apparmor" => RequiredLsm::AppArmor,\n',
        '        "apparmor" | "AppArmor" | "landlock" => RequiredLsm::AppArmor,\n',
    ),
    (
        "N20: --require-lsm given twice keeps the last",
        _F05_CONFIG,
        "    if slot.replace(module).is_some() {\n",
        "    if slot.replace(module).is_some() && false {\n",
    ),
)
IDENTITY_EVIDENCE_DIR = ROOT / "target" / "f05-evidence"
IDENTITY_RECORD_SCHEMA = "direwolf.f05.mutation-review"


def _identity_stages() -> tuple[MutationStage, ...]:
    """The review's detectors: the broker's identity tables, its
    real-kernel mapping cases, and its command-line tests."""
    return (
        MutationStage(
            "broker-identity",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-broker",
                "--bin",
                "dwkd-broker",
                "--",
                "sandbox::identity_tests",
                "config::tests",
            ),
        ),
    )


def identity_review(
    mutations: Sequence[tuple[str, str, str, str]] = IDENTITY_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-05's mutation review, as F-04's and F-18's: see `_finding_review`."""
    return _finding_review(
        ("F-05", "0069", "sandbox-identity-mutations", IDENTITY_RECORD_SCHEMA),
        "sandbox identity",
        mutations,
        stages=_identity_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-broker"),
        directory=IDENTITY_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_sandbox_identity_mutations() -> None:
    """Weaken each guard of the environment identity judgement in turn
    (F-05, ADR-0069, Proposed); the broker's identity tables must catch
    every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f05-evidence/. Linux, local, and never run beside another build.
    The real environments' judgement is `make sandbox-foundation-evidence`'s.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the identity judgement is the broker's; run it in WSL2")
    identity_review()


# F-06 (ADR-0071, Proposed): each guard of the operator's egress allowlist
# weakened in turn -- an empty list, a suffix, any port, any path, an unknown
# member, a single label, a number each read as allowed; the predicate
# ignored; BALANCED's and POWER's network rules not requiring it; every
# network action placed inside whatever the file says, and a workload's
# tunnel judged against the wrong entries; a relative file path taken. Since
# OF-2 (ADR-0073, Proposed) the ceiling's own guards too: it narrows nothing,
# an action without the input counts as inside, an approval is not narrowed,
# a caller's claim stands, the reserved id is a file's, the ceiling's reason
# is authorable. The detectors are the allowlist's own tests, the pack
# fixtures, the in-process net.http and workload launches, the in-process
# query path, and the real binary's start;
# every mutant must be KILLED by a named failing test, and the file restored
# byte-identically. A leading `*` is refused twice (before and after the
# capability grammar): weakening either alone is an equivalent mutant, so
# neither is in the table.
_F06_EGRESS = "crates/dwkd-authority/src/state/egress_allowlist.rs"
EGRESS_ALLOWLIST_MUTATIONS = (
    (
        "G1: an empty allowlist covers every destination",
        _F06_EGRESS,
        "            .any(|d| d.port == port && d.host == host && d.scopes.contains(&scope))\n",
        "            .any(|d| d.port == port && d.host == host && d.scopes.contains(&scope))\n"
        "            || self.destinations.is_empty()\n",
    ),
    (
        "G2: a host is covered by a suffix of it",
        _F06_EGRESS,
        "            .any(|d| d.port == port && d.host == host && d.scopes.contains(&scope))\n",
        "            .any(|d| d.port == port && host.ends_with(d.host.as_str())"
        " && d.scopes.contains(&scope))\n",
    ),
    (
        "G3: any port of a named host is covered",
        _F06_EGRESS,
        "            .any(|d| d.port == port && d.host == host && d.scopes.contains(&scope))\n",
        "            .any(|d| d.host == host && d.scopes.contains(&scope))\n",
    ),
    (
        "G4: an entry covers both paths whatever it names",
        _F06_EGRESS,
        "            .any(|d| d.port == port && d.host == host && d.scopes.contains(&scope))\n",
        "            .any(|d| d.port == port && d.host == host && !d.scopes.is_empty())\n",
    ),
    (
        "G5: an unknown member is accepted",
        _F06_EGRESS,
        "        if !allowed.contains(&name) {\n",
        "        if !allowed.contains(&name) && name.is_empty() {\n",
    ),
    (
        "G6: a single-label host is accepted",
        _F06_EGRESS,
        "    if labels.len() < 2 {\n",
        "    if labels.len() < 1 {\n",
    ),
    (
        "G7: a numeric host is accepted",
        _F06_EGRESS,
        "        .is_some_and(|last| last.as_str().bytes().all(|b| b.is_ascii_digit()))\n",
        "        .is_some_and(|_| false)\n",
    ),
    (
        "G8: a rule requiring the allowlist matches whatever the authority said",
        "crates/dwkd-authority/src/policy/predicate.rs",
        "                |wanted| action.destination_allowlisted() == Some(wanted),\n",
        "                |_| true,\n",
    ),
    (
        "G9: BALANCED's registries need no allowlist entry",
        "policy/balanced.toml",
        'when.destination_allowlisted = true\nobligations = ["max_output_bytes=8388608"]\n',
        'obligations = ["max_output_bytes=8388608"]\n',
    ),
    (
        "G10: POWER's HTTPS needs no allowlist entry",
        "policy/power.toml",
        'when.destination_allowlisted = true\nobligations = ["max_output_bytes=33554432"]\n',
        'obligations = ["max_output_bytes=33554432"]\n',
    ),
    (
        "G11: every network action is inside whatever the file says",
        "crates/dwkd-authority/src/state/query.rs",
        "                .admits(action.capability(), action.environment()),\n",
        "                .admits(action.capability(), action.environment())\n"
        "                || true,\n",
    ),
    (
        "G12: a workload's tunnel is judged by the net.http entries",
        _F06_EGRESS,
        "            Environment::Sandbox => EgressScope::Workload,\n",
        "            Environment::Sandbox => EgressScope::NetHttp,\n",
    ),
    (
        "G13: a relative --egress-allowlist path is taken",
        "crates/dwkd-authority/src/server/config.rs",
        "        if let Some(path) = &self.egress_allowlist\n            && !path.is_absolute()\n",
        "        if let Some(path) = &self.egress_allowlist\n"
        "            && path.as_os_str().is_empty()\n",
    ),
    # OF-2 (ADR-0073, Proposed): the ceiling every policy is under.
    (
        "G14: the egress ceiling narrows nothing",
        "crates/dwkd-authority/src/policy/eval.rs",
        "    decision.beyond_egress_ceiling()\n",
        "    decision\n",
    ),
    (
        "G15: an action without the allowlist input counts as inside the ceiling",
        "crates/dwkd-authority/src/policy/eval.rs",
        "        || action.destination_allowlisted() == Some(true)\n",
        "        || action.destination_allowlisted() != Some(false)\n",
    ),
    (
        "G16: an approval outside the ceiling is left to a human",
        "crates/dwkd-authority/src/policy/eval.rs",
        "        || decision.effect() == Effect::Deny\n",
        "        || decision.effect() != Effect::Allow\n",
    ),
    (
        "G17: a caller's claim that its destination is allowlisted stands",
        "crates/dwkd-authority/src/state/query.rs",
        "    let action = if action.capability().verb().namespace() == "
        "capability::Namespace::Network {\n",
        "    let action = if action.capability().verb().namespace() == "
        "capability::Namespace::Network\n"
        "        && action.destination_allowlisted().is_none()\n"
        "    {\n",
    ),
    (
        "G18: a policy file may declare the ceiling's reserved id",
        "crates/dwkd-authority/src/policy/load.rs",
        "            .filter(|id| !id.is_egress_ceiling())\n",
        "            .filter(|_| true)\n",
    ),
    (
        "G19: a policy file may claim the ceiling's reason",
        "crates/dwkd-authority/src/policy/reason.rs",
        "            Self::PermittedByRule | Self::UnresolvedCanonicalInput"
        " | Self::OutsideEgressAllowlist\n",
        "            Self::PermittedByRule | Self::UnresolvedCanonicalInput\n",
    ),
)
EGRESS_ALLOWLIST_EVIDENCE_DIR = ROOT / "target" / "f06-evidence"
EGRESS_ALLOWLIST_RECORD_SCHEMA = "direwolf.f06.mutation-review"


def _egress_allowlist_stages() -> tuple[MutationStage, ...]:
    """The review's detectors: the authority's unit tests (the allowlist, the
    pack fixtures and the ceiling, the reasons, the in-process net.http and
    workload launches), the in-process query path (OF-2: what a caller
    claims is replaced), then the real binary's start."""
    return (
        MutationStage(
            "authority-units",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "state::egress_allowlist",
                "policy::fixtures",
                "policy::reason",
                "state::net_http::tests::f06",
                "state::net_http::tests::of2",
                "state::workload_route::tests::f06",
            ),
        ),
        MutationStage(
            "query",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--test",
                "state_query",
                "--",
                "a_proposal_cannot_say_its_own_destination_is_allowlisted",
            ),
        ),
        MutationStage(
            "serve",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--test",
                "transport_server",
                "--",
                "the_operator_egress_allowlist_is_checked",
            ),
        ),
    )


def egress_allowlist_review(
    mutations: Sequence[tuple[str, str, str, str]] = EGRESS_ALLOWLIST_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-06's mutation review, as F-05's: see `_finding_review`."""
    return _finding_review(
        ("F-06", "0071", "egress-allowlist-mutations", EGRESS_ALLOWLIST_RECORD_SCHEMA),
        "egress allowlist",
        mutations,
        stages=_egress_allowlist_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-authority"),
        directory=EGRESS_ALLOWLIST_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_egress_allowlist_mutations() -> None:
    """Weaken each guard of the operator's egress allowlist and of its ceiling
    in turn (F-06, ADR-0071 and ADR-0073, Proposed); the authority's tests
    must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f06-evidence/. Linux, local, and never run beside another build.
    The real broker's hops are `make net-http-evidence`'s.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the serve stage needs Linux; run it in WSL2")
    egress_allowlist_review()


# F-16 (ADR-0074, Proposed): each guard of the broker's resolver weakened in
# turn -- the decided name asked relative (a search domain or the hosts file
# may then answer for it), an answer past the bound kept, a silent resolver
# waited for. The detector is the broker's hostile-resolver test, run in
# user, mount and network namespaces of its own; every mutant must be KILLED
# by a named failing test, and the file restored byte-identically.
_F16_RESOLVE = "crates/dwkd-broker/src/egress/resolve.rs"
RESOLVER_MUTATIONS = (
    (
        "R1: the decided name is asked relative",
        _F16_RESOLVE,
        '        let absolute = format!("{name}.");\n',
        "        let absolute = name.to_owned();\n",
    ),
    (
        "R2: an answer past the bound is kept",
        _F16_RESOLVE,
        "                if answer.len() == MAX_ANSWER_ADDRESSES {\n",
        "                if answer.len() == usize::MAX {\n",
    ),
    (
        "R3: a silent resolver is waited for",
        _F16_RESOLVE,
        "    match receive.recv_timeout(deadline) {\n",
        "    match receive.recv_timeout(deadline.saturating_mul(100)) {\n",
    ),
)
RESOLVER_EVIDENCE_DIR = ROOT / "target" / "f16-evidence"
RESOLVER_RECORD_SCHEMA = "direwolf.f16.mutation-review"


def _resolver_stages() -> tuple[MutationStage, ...]:
    """The review's detector: the broker's resolver tests, the hostile
    configuration's among them."""
    return (
        MutationStage(
            "broker-resolver",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-broker",
                "--bin",
                "dwkd-broker",
                "--",
                "egress::tests::f16",
                "egress::resolve",
            ),
        ),
    )


def resolver_review(
    mutations: Sequence[tuple[str, str, str, str]] = RESOLVER_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """F-16's mutation review, as F-05's and F-06's: see `_finding_review`."""
    return _finding_review(
        ("F-16", "0074", "resolver-mutations", RESOLVER_RECORD_SCHEMA),
        "resolver",
        mutations,
        stages=_resolver_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-broker"),
        directory=RESOLVER_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_resolver_mutations() -> None:
    """Weaken each guard of the broker's resolver in turn (F-16, ADR-0074,
    Proposed); the broker's hostile-resolver test must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/f16-evidence/. Linux, local (unprivileged user, mount and network
    namespaces), and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the hostile resolver needs Linux namespaces; run it in WSL2"
        )
    resolver_review()


# M6.1 (ADR-0079, Proposed): the approval binding. Each hashed member
# dropped from the canonical object in turn, each nested member that makes
# an identity, and each encoding and refusal guard weakened. The detector
# is the binding's own tests -- the golden vectors, the property and
# adversarial cases, the Linux real-authority cases -- and every mutant
# must be KILLED by a named failing test, the file restored
# byte-identically. Two mutants are not in the table because no test can
# kill them: see APPROVAL_BINDING_EQUIVALENT.
_M61_BINDING = "crates/dwkd-authority/src/state/binding.rs"
APPROVAL_BINDING_MUTATIONS = (
    (
        "B01: schema dropped",
        _M61_BINDING,
        '\n            ("schema", text(SCHEMA)),\n',
        "\n",
    ),
    (
        "B02: verb dropped",
        _M61_BINDING,
        '\n            ("verb", text(&verb.to_string())),\n',
        "\n",
    ),
    (
        "B03: resource_identity dropped",
        _M61_BINDING,
        '\n            ("resource_identity", resource.value()?),\n',
        "\n",
    ),
    (
        "B04: canonical_args dropped",
        _M61_BINDING,
        '\n            ("canonical_args", arguments.value()?),\n',
        "\n",
    ),
    (
        "B05: workspace dropped",
        _M61_BINDING,
        '\n            ("workspace", run.workspace.value()?),\n',
        "\n",
    ),
    (
        "B06: environment_profile dropped",
        _M61_BINDING,
        ('\n            ("environment_profile", environment.value()?),\n'),
        "\n",
    ),
    (
        "B07: credential_handles dropped",
        _M61_BINDING,
        ('\n            ("credential_handles", credentials.value()?),\n'),
        "\n",
    ),
    (
        "B08: agent dropped",
        _M61_BINDING,
        '\n            ("agent", run.agent.value()?),\n',
        "\n",
    ),
    (
        "B09: requester dropped",
        _M61_BINDING,
        ('\n            ("requester", text(&run.requester.storage_key())),\n'),
        "\n",
    ),
    (
        "B10: scope dropped",
        _M61_BINDING,
        '\n            ("scope", scope.value()?),\n',
        "\n",
    ),
    (
        "B11: taint_level dropped",
        _M61_BINDING,
        '\n            ("taint_level", text(run.taint.as_str())),\n',
        "\n",
    ),
    (
        "B12: privacy_class dropped",
        _M61_BINDING,
        '\n            ("privacy_class", privacy),\n',
        "\n",
    ),
    (
        "B13: obligations dropped",
        _M61_BINDING,
        ('\n            ("obligations", obligations(decision.obligations())?),\n'),
        "\n",
    ),
    (
        "B14: a file's inode dropped",
        _M61_BINDING,
        ('\n                    ("inode", unsigned(identity.inode())),\n'),
        "\n",
    ),
    (
        "B15: the workspace root's inode dropped",
        _M61_BINDING,
        ('\n                    ("inode", unsigned(self.root.inode())),\n'),
        "\n",
    ),
    (
        "B16: a host's pinned addresses dropped",
        _M61_BINDING,
        '\n            ("addresses", set(addresses, true)?),\n',
        "\n",
    ),
    (
        "B17: a write's content digest dropped",
        _M61_BINDING,
        ('\n                    ("content_sha256", text(&content.to_hex())),\n'),
        "\n",
    ),
    (
        "B18: a request body's digest dropped",
        _M61_BINDING,
        ('\n                    ("body_sha256", text(&body.to_hex())),\n'),
        "\n",
    ),
    (
        "B19: a credential's revision dropped",
        _M61_BINDING,
        ('\n                    ("revision", unsigned(c.revision)),\n'),
        "\n",
    ),
    (
        "B20: a credential's metadata digest dropped",
        _M61_BINDING,
        ('\n                    ("metadata_sha256", text(&c.metadata.to_hex())),\n'),
        "\n",
    ),
    (
        "B21: the profile's revision dropped",
        _M61_BINDING,
        '\n            ("revision", unsigned(self.revision)),\n',
        "\n",
    ),
    (
        "B22: the sandbox's assurance dropped",
        _M61_BINDING,
        ('\n                    ("assurance", text(sandbox.assurance.as_str())),\n'),
        "\n",
    ),
    (
        "B23: a path set's files dropped",
        _M61_BINDING,
        '\n                        ("files", set(files, true)?),\n',
        "\n",
    ),
    (
        "B24: an integer rounded through a double",
        _M61_BINDING,
        ("\nfn unsigned(value: u64) -> Value {\n    Value::String(value.to_string())\n}\n"),
        (
            "\nfn unsigned(value: u64) -> Value {\n    #[allow(clippy::"
            "as_conversions, clippy::cast_precision_loss, clippy::cas"
            "t_possible_truncation, clippy::cast_sign_loss)]\n    let "
            "lossy = (value as f64) as u64;\n    Value::String(lossy.t"
            "o_string())\n}\n"
        ),
    ),
    (
        "B25: a set left in input order",
        _M61_BINDING,
        "\n    keyed.sort_by(|a, b| a.0.cmp(&b.0));\n",
        "\n",
    ),
    (
        "B26: a set member accepted twice",
        _M61_BINDING,
        ("\n        .any(|pair| matches!(pair, [a, b] if a.0 == b.0))\n"),
        "\n        .any(|_| false)\n",
    ),
    (
        "B27: an obligation's parameter dropped",
        _M61_BINDING,
        ('\n        Obligation::MaxOutputBytes(bytes) => vec![("bytes", unsigned(*bytes))],\n'),
        "\n        Obligation::MaxOutputBytes(_) => Vec::new(),\n",
    ),
    (
        "B28: argv bound as a set",
        _M61_BINDING,
        (
            "\n                    Value::Array(args.iter().map(|a| Va"
            "lue::String(a.clone())).collect()),\n"
        ),
        (
            "\n                    set(args.iter().map(|a| Value::Stri"
            "ng(a.clone())).collect(), false)?,\n"
        ),
    ),
    (
        "B29: the requester taken as a constant",
        _M61_BINDING,
        ('\n            ("requester", text(&run.requester.storage_key())),\n'),
        '\n            ("requester", text("uid:0")),\n',
    ),
    (
        "B30: the taint taken as clean",
        _M61_BINDING,
        '\n            ("taint_level", text(run.taint.as_str())),\n',
        '\n            ("taint_level", text("NONE")),\n',
    ),
    (
        "B31: the action not checked against the decision",
        _M61_BINDING,
        ("\n        if action.capability() != decision.required_capability() {\n"),
        "\n        if false {\n",
    ),
    (
        "B32: the environment not checked against the action",
        _M61_BINDING,
        ("\n        if environment.environment() != *action.environment() {\n"),
        "\n        if false {\n",
    ),
    (
        "B33: a resource or argument that does not fit the verb kept",
        _M61_BINDING,
        "\n        fits(verb, resource, arguments)?;\n",
        "\n        let _ = fits(verb, resource, arguments);\n",
    ),
    (
        "B34: a write bound by its byte count alone",
        _M61_BINDING,
        ("\n        (Namespace::Fs, Arguments::Fs { .. }) => action != Action::Write,\n"),
        "\n        (Namespace::Fs, Arguments::Fs { .. }) => true,\n",
    ),
    (
        "B35: the scope's kind not checked against the rule's",
        _M61_BINDING,
        "\n        if scope.kind() != spec.scope() {\n",
        "\n        if false {\n",
    ),
    (
        "B36: an action outside its scope bound",
        _M61_BINDING,
        ("\n        if !scope.admits(verb, resource, arguments, credentials) {\n"),
        "\n        if false {\n",
    ),
    (
        "B37: an obligation the route does not keep bound",
        _M61_BINDING,
        "\n        if !obligations_kept {\n",
        "\n        if false {\n",
    ),
    (
        "B38: an unusable sandbox bound",
        _M61_BINDING,
        "\n        if !judgement.usable(EnvironmentKind::Oci) {\n",
        "\n        if false {\n",
    ),
    (
        "B39: a revoked credential bound",
        _M61_BINDING,
        "\n            if current.state != CONFIGURED {\n",
        "\n            if false {\n",
    ),
    (
        "B40: a handle bound twice",
        _M61_BINDING,
        ("\n            .any(|pair| matches!(pair, [a, b] if a.handle == b.handle))\n"),
        "\n            .any(|_| false)\n",
    ),
    (
        "B41: a stored subject read loosely",
        _M61_BINDING,
        ("\n    (subject.storage_key() == stored).then_some(subject)\n"),
        "\n    Some(subject)\n",
    ),
    (
        "B42: a host name not checked",
        _M61_BINDING,
        "\n        if !host_name(name) || port == 0 {\n",
        "\n        if port == 0 {\n",
    ),
    (
        "B43: a vacant name not checked",
        _M61_BINDING,
        "\n        if !leaf_name(name) {\n",
        "\n        if false {\n",
    ),
)
# The equivalent mutants, and why: neither can change an outcome.
APPROVAL_BINDING_EQUIVALENT = (
    (
        "E1: the REQUIRE_APPROVAL check removed",
        "a decision names an approval shape only when its effect is "
        "REQUIRE_APPROVAL (policy::Decision), and the next line refuses one "
        "with no shape: defence in depth, and no input reaches past it",
    ),
    (
        "E2: the canonical size bound removed",
        "every input is bounded below it: the largest argv DWKP admits, "
        "escaped, is within it "
        "(the_largest_argv_dwkp_admits_stays_within_the_binding_bound)",
    ),
)
APPROVAL_BINDING_EVIDENCE_DIR = ROOT / "target" / "m6-1-evidence"
APPROVAL_BINDING_RECORD_SCHEMA = "direwolf.m6-1.mutation-review"


def _approval_binding_stages() -> tuple[MutationStage, ...]:
    """The review's detector: the binding's unit, property and Linux
    real-authority tests."""
    return (
        MutationStage(
            "approval-binding",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "state::binding::",
                "state::workload_route::tests::binding::",
                "state::workload_route::tests::taint::m6_1_",
            ),
        ),
    )


def approval_binding_review(
    mutations: Sequence[tuple[str, str, str, str]] = APPROVAL_BINDING_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.1's mutation review, as F-16's: see `_finding_review`."""
    return _finding_review(
        ("M6.1", "0079", "approval-binding-mutations", APPROVAL_BINDING_RECORD_SCHEMA),
        "approval binding",
        mutations,
        stages=_approval_binding_stages(),
        build=("cargo", "test", "--locked", "-p", "dwkd-authority", "--lib", "--no-run"),
        directory=APPROVAL_BINDING_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_approval_binding_mutations() -> None:
    """Drop each hashed member of the approval binding, and weaken each
    encoding and refusal guard, in turn (M6.1, ADR-0079, Proposed); the
    binding's tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-1-evidence/. Linux (the real-authority cases), local, and never
    run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the real-authority cases need Linux; run it in WSL2")
    approval_binding_review()


# M6.2 (ADR-0080, Proposed): the approval registry. Each spend-time guard,
# each assurance class, each bound and each decision check weakened in
# turn; the use's placement in its intent's transaction and the registry's
# writes on a decided launch removed; and each database trigger that refuses
# what no guard would write disabled. The detector is the registry's own
# tests -- its unit tests, the Linux real-authority route tests (concurrency,
# expiry, revocation, restart, crash windows, the triggers on a real store),
# the A2 credential case and schema 15's migration -- and every mutant must
# be KILLED by a named failing test, the file restored byte-identically.
# Three mutants are not in the table because no test can kill them: see
# APPROVAL_REGISTRY_EQUIVALENT.
_M62_REGISTRY = "crates/dwkd-authority/src/state/approvals.rs"
_M62_ROUTE = "crates/dwkd-authority/src/state/workload.rs"
_M62_SCHEMA = "crates/dwkd-authority/src/state/schema.rs"
_M62_STATE_MOD = "crates/dwkd-authority/src/state/mod.rs"
_M62_LIB = "crates/dwkd-authority/src/lib.rs"
APPROVAL_REGISTRY_MUTATIONS = (
    (
        "A01: the host environment not A2",
        _M62_REGISTRY,
        "\n    if *action.environment() == Environment::Host\n        || injects_credential\n",
        "\n    if injects_credential\n",
    ),
    (
        "A02: a credential injection not A2",
        _M62_REGISTRY,
        '\n        || injects_credential\n        || verb == "secret.use"\n',
        '\n        || verb == "secret.use"\n',
    ),
    (
        "A03: secret.use not A2",
        _M62_REGISTRY,
        '\n        || verb == "secret.use"\n        || verb == "fs.delete"\n',
        '\n        || verb == "fs.delete"\n',
    ),
    (
        "A04: fs.delete not A2",
        _M62_REGISTRY,
        '\n        || verb == "fs.delete"\n    {\n',
        "\n    {\n",
    ),
    (
        "A05: an A2 launch considered",
        _M62_REGISTRY,
        "\n        || required(asked.action, asked.injects_credential) != Assurance::A1\n",
        "\n",
    ),
    (
        "A06: a launch without its capability considered",
        _M62_REGISTRY,
        "\n        || !asked.capability_satisfied\n",
        "\n",
    ),
    (
        "A07: an approval spendable at its instant",
        _M62_REGISTRY,
        "\n        if now >= open.not_after {\n",
        "\n        if now > open.not_after {\n",
    ),
    (
        "A08: an expired approval left open",
        _M62_REGISTRY,
        "\n    for approval in &considered.stale {\n        expire(work, approval, now)?;\n    }\n",
        "\n",
    ),
    (
        "A09: the clock's high-water mark ignored",
        _M62_REGISTRY,
        "\n    Ok(work.now.max(high))\n",
        "\n    Ok(work.now)\n",
    ),
    (
        "A10: the clock's high-water mark never recorded",
        _M62_REGISTRY,
        "\n    work.db(work.tx.execute(\n"
        '        "UPDATE approval_clock SET high_water_ms = ?1 WHERE singleton = 1 AND '
        'high_water_ms < ?1",\n'
        "        [to_sql(now)?],\n    ))?;\n",
        "\n",
    ),
    (
        "A11: the requester not checked",
        _M62_REGISTRY,
        "\n    open.requester == tenure.subject\n",
        "\n    true\n",
    ),
    (
        "A12: the session not checked",
        _M62_REGISTRY,
        "\n        && open.session == tenure.session.as_str()\n",
        "\n",
    ),
    (
        "A13: the epoch not checked",
        _M62_REGISTRY,
        "\n        && open.epoch == tenure.epoch.get()\n",
        "\n",
    ),
    (
        "A14: the incarnation not checked",
        _M62_REGISTRY,
        "\n        && open.incarnation == tenure.incarnation\n",
        "\n",
    ),
    (
        "A15: the policy revision not checked",
        _M62_REGISTRY,
        "\n        && open.policy_revision == revision\n",
        "\n",
    ),
    (
        "A16: the binding's bytes not compared",
        _M62_REGISTRY,
        "\n        && open.binding.as_slice() == canonical\n",
        "\n",
    ),
    (
        "A17: a self-approval spendable",
        _M62_REGISTRY,
        "\n        && open.approver != open.requester\n",
        "\n",
    ),
    (
        "A18: an approval's assurance not checked",
        _M62_REGISTRY,
        "\n        && open.assurance == Assurance::A1.as_str()\n",
        "\n",
    ),
    (
        "A19: a request's required assurance not checked",
        _M62_REGISTRY,
        "\n        && open.assurance_required == Assurance::A1.as_str()\n",
        "\n",
    ),
    (
        "A20: a use past the limit",
        _M62_REGISTRY,
        "\n        && open.uses < open.max_uses\n",
        "\n        && open.uses <= open.max_uses\n",
    ),
    (
        "A21: the approver set not checked at the spend",
        _M62_REGISTRY,
        "\n            && approver_known(work, &open.approver)\n",
        "\n",
    ),
    (
        "A22: a drift not detected",
        _M62_REGISTRY,
        "\n    let drift = if spendable.is_none() {\n",
        "\n    let drift = if false {\n",
    ),
    (
        "A23: a request recorded twice",
        _M62_REGISTRY,
        "\n    if pending.is_some() {\n        return Ok(Requested::Pending);\n    }\n",
        "\n",
    ),
    (
        "A24: the run's pending bound removed",
        _M62_REGISTRY,
        "\n    in_run < MAX_PENDING_PER_RUN && in_store < MAX_PENDING\n",
        "\n    in_store < MAX_PENDING\n",
    ),
    (
        "A25: the store's pending bound removed",
        _M62_REGISTRY,
        "\n    in_run < MAX_PENDING_PER_RUN && in_store < MAX_PENDING\n",
        "\n    in_run < MAX_PENDING_PER_RUN\n",
    ),
    (
        "A26: a request's window not bounded",
        _M62_REGISTRY,
        ".map_or(MAX_REQUEST_WINDOW_MS, |ttl| ttl.min(MAX_REQUEST_WINDOW_MS));",
        ".map_or(MAX_REQUEST_WINDOW_MS, |ttl| ttl);",
    ),
    (
        "A27: a request past its window left pending",
        _M62_REGISTRY,
        "\n    expire_requests(work, &considered.run, now)?;\n",
        "\n",
    ),
    (
        "A28: a request decided at its window's end",
        _M62_REGISTRY,
        "\n    if now >= pending.not_after {\n",
        "\n    if now > pending.not_after {\n",
    ),
    (
        "A29: a decision by an approver outside the set",
        _M62_REGISTRY,
        "\n    if !approver_known(work, &approver) {\n",
        "\n    if false {\n",
    ),
    (
        "A30: a decision by the requester",
        _M62_REGISTRY,
        "\n    if approver == pending.requester {\n",
        "\n    if false {\n",
    ),
    (
        "A31: an A2 decision recorded",
        _M62_REGISTRY,
        "if assurance != Assurance::A1 || pending.needed != Assurance::A1.as_str() {",
        "if false {",
    ),
    (
        "A32: a request decided twice",
        _M62_REGISTRY,
        '\n    if pending.state != "PENDING" {\n',
        "\n    if false {\n",
    ),
    (
        "A33: a revocation not serialised with decided effects",
        _M62_REGISTRY,
        "\n        let ending = self.shared.gate.ending()?;\n",
        "\n        let ending = ();\n",
    ),
    (
        "A34: a revocation that ends nothing",
        _M62_REGISTRY,
        "SET state = 'REVOKED', ended_ms",
        "SET state = 'OPEN', ended_ms",
    ),
    (
        "A35: an approval permits nothing",
        _M62_ROUTE,
        "\n            && (self.record.policy_satisfied() || self.approved())\n",
        "\n            && self.record.policy_satisfied()\n",
    ),
    (
        "A36: an approved launch spends no use",
        _M62_ROUTE,
        "\n        Some(considered) => super::approvals::consume(work, considered, invocation),\n",
        "\n        Some(_) => Ok(()),\n",
    ),
    (
        "A37: a denied launch records no request",
        _M62_ROUTE,
        "\n            super::approvals::request(work, considered)?;\n",
        "\n",
    ),
    (
        "A38: a decided launch's expiries and drift never recorded",
        _M62_ROUTE,
        "\n        super::approvals::settle(work, considered)?;\n",
        "\n",
    ),
    (
        "A39: the clock may fall (schema)",
        _M62_SCHEMA,
        "\nWHEN NEW.singleton != OLD.singleton OR NEW.high_water_ms < OLD.high_water_ms\n",
        "\nWHEN NEW.singleton != OLD.singleton\n",
    ),
    (
        "A40: a decided request reopened (schema)",
        _M62_SCHEMA,
        "\nWHEN OLD.state != 'PENDING' OR NEW.state = 'PENDING' OR NEW.decided_ms IS NULL\n",
        "\nWHEN 0\n",
    ),
    (
        "A41: a self-approval recorded (schema)",
        _M62_SCHEMA,
        "\nWHEN NEW.approver = (SELECT requester FROM approval_request "
        "WHERE request_id = NEW.request_id)\n",
        "\nWHEN 0\n",
    ),
    (
        "A42: an approval's uses not its records (schema)",
        _M62_SCHEMA,
        "\nWHEN NEW.uses != (SELECT count(*) FROM approval_use "
        "WHERE approval_id = NEW.approval_id)\n",
        "\nWHEN 0\n",
    ),
    (
        "A43: a use with no intent (schema)",
        _M62_SCHEMA,
        "\n  OR NOT EXISTS (SELECT 1 FROM workload WHERE invocation_id = NEW.invocation_id\n"
        "                 AND run_id = NEW.run_id AND state = 'LAUNCHING')\n",
        "\n",
    ),
    (
        "A44: the database's use count not raised (schema)",
        _M62_SCHEMA,
        "\nUPDATE approval SET uses = uses + 1,\n",
        "\nUPDATE approval SET uses = uses,\n",
    ),
    (
        "A45: a refused use swallowed, its intent kept",
        _M62_ROUTE,
        "\n        Some(considered) => super::approvals::consume(work, considered, invocation),\n",
        "\n        Some(considered) => {\n"
        "            let _ = super::approvals::consume(work, considered, invocation);\n"
        "            Ok(())\n"
        "        }\n",
    ),
    (
        "A46: a request's deadline wrapped",
        _M62_REGISTRY,
        "\n    now.checked_add(window)\n",
        "\n    Some(now.wrapping_add(window))\n",
    ),
    (
        "A47: an approval's deadline wrapped",
        _M62_REGISTRY,
        "\n    life_s\n        .checked_mul(1000)\n"
        "        .and_then(|life| now.checked_add(life))\n",
        "\n    Some(now.wrapping_add(life_s.wrapping_mul(1000)))\n",
    ),
    (
        "A48: a request whose run has ended decided",
        _M62_REGISTRY,
        "\n    if !run_active(work, &pending.run)? {\n",
        "\n    if false {\n",
    ),
    (
        "A49: an approval of an ended run's request recorded (schema)",
        _M62_SCHEMA,
        "\n                 AND EXISTS (SELECT 1 FROM run WHERE run_id = r.run_id "
        "AND state = 'ACTIVE'))\n",
        ")\n",
    ),
    (
        "A50: the approver set attachable in every build",
        _M62_REGISTRY,
        '\n    #[cfg(all(test, target_os = "linux"))]\n    pub(crate) fn attach_approvers(',
        "\n    pub(crate) fn attach_approvers(",
    ),
    (
        "A51: the crash children compiled into every build",
        _M62_LIB,
        '\n#[cfg(all(test, target_os = "linux"))]\nmod crash_child;\n',
        "\nmod crash_child;\n",
    ),
    (
        "A52: a migrating start reaches none of its schema point",
        _M62_STATE_MOD,
        "\n    stop_migration(hook, CrashPoint::MigrationAfterSchema)?;\n",
        "\n",
    ),
    (
        "A53: a request of another binding schema recorded (schema)",
        _M62_SCHEMA,
        "TEXT    NOT NULL CHECK (binding_schema = 'direwolf.approval.binding.v1'),",
        "TEXT    NOT NULL,",
    ),
    (
        "A54: the route reports every obligation kept to the registry",
        _M62_ROUTE,
        "\n            obligations_kept: plan.obligations_enforced,\n",
        "\n            obligations_kept: true,\n",
    ),
)
# The equivalent mutants, and why: none can change an outcome.
APPROVAL_REGISTRY_EQUIVALENT = (
    (
        "E1: consider's REQUIRE_APPROVAL check removed",
        "a decision carries an approval shape only when its effect is "
        "REQUIRE_APPROVAL (policy::Decision), and the next line returns nothing "
        "for a decision with no shape",
    ),
    (
        "E2: consider's kept-obligations check removed",
        "the binding refuses an obligation the route does not keep "
        "(BindingError::ObligationUnenforceable, ADR-0079), and consider returns "
        "nothing for a binding that cannot be built",
    ),
    (
        "E3: consider's exact_action check removed",
        "the binding refuses a scope other than the one it is given "
        "(BindingError::ScopeMismatch), and consider gives exact_action alone",
    ),
)
APPROVAL_REGISTRY_EVIDENCE_DIR = ROOT / "target" / "m6-2-evidence"
APPROVAL_REGISTRY_RECORD_SCHEMA = "direwolf.m6-2.mutation-review"
APPROVAL_REGISTRY_FILTERS = (
    "state::approvals::",
    "state::workload_route::tests::approval::",
    "state::workload_route::tests::secret::m6_2_",
    "state::schema::tests::version_15_",
)


# The record tests the M6.2.1 record stage runs: each reads a compilation
# condition, an ordering or a case table in the code -- never the mutation
# table, whose own test every mutant fails by construction (its anchor is
# gone), and never a test whose failure a source edit alone guarantees.
APPROVAL_REGISTRY_RECORD_TESTS = (
    "tests/architecture/test_m6_2_approval_registry.py::test_the_seams_have_no_production_caller",
    "tests/architecture/test_m6_2_approval_registry.py"
    "::test_a_use_is_spent_after_its_intent_in_the_intents_transaction",
    "tests/architecture/test_m6_2_1_crash_evidence.py"
    "::test_the_crash_children_are_compiled_into_linux_unit_test_builds_only",
    "tests/architecture/test_m6_2_1_crash_evidence.py"
    "::test_the_crash_tables_agree_between_the_children_and_the_supervisor",
)


def _approval_registry_record() -> None:
    """The registry's record tests as a detector (M6.2.1): they pin what no
    Rust test sees -- a seam's compilation condition, the use after its
    intent, the crash children's build and their case table."""
    result = subprocess.run(
        [
            _uv_bin(),
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *APPROVAL_REGISTRY_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) != len(APPROVAL_REGISTRY_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record tests did not all run")
        return
    if not failed:
        raise TaskError(f"NOT EXERCISED: the record tests could not run (exit {result.returncode})")
    raise TaskError(f"{len(failed)} record test(s) failed: {', '.join(failed[:5])}")


def _approval_registry_stages() -> tuple[MutationStage, ...]:
    """The review's detector: the registry's unit tests, its Linux
    real-authority route tests, the A2 credential case and the migration;
    then (M6.2.1) the record tests, and the real-process crash evidence --
    each run only for a mutant every earlier stage let through."""
    return (
        MutationStage(
            "approval-registry",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                *APPROVAL_REGISTRY_FILTERS,
            ),
        ),
        MutationStage("approval-registry-record", evidence=_approval_registry_record),
        MutationStage("approval-registry-crash", evidence=task_approval_registry_crash_evidence),
    )


def approval_registry_review(
    mutations: Sequence[tuple[str, str, str, str]] = APPROVAL_REGISTRY_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.2's mutation review, as M6.1's: see `_finding_review`."""
    return _finding_review(
        ("M6.2", "0080", "approval-registry-mutations", APPROVAL_REGISTRY_RECORD_SCHEMA),
        "approval registry",
        mutations,
        stages=_approval_registry_stages(),
        build=("cargo", "test", "--locked", "-p", "dwkd-authority", "--lib", "--no-run"),
        directory=APPROVAL_REGISTRY_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_approval_registry_mutations() -> None:
    """Weaken each guard of the approval registry in turn (M6.2, ADR-0080,
    Proposed); the registry's tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-2-evidence/. Linux (the real-authority cases and the kernel
    keyring's A2 case), local, and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the real-authority cases need Linux; run it in WSL2")
    approval_registry_review()


# M6.2 (ADR-0080, Proposed): the registry's authority-state evidence. Each
# case's line is printed by its test only after the assertions before it
# held: a request recorded once, a use spent once with its intent, K uses and
# no more, one spend among a hundred contenders, the exact expiry and the
# clock moved back, the decision refusals, drift, revocation against a spend,
# restart, both crash windows, the database's refusals, the audit's links and
# privacy, the bounds, and an A2 launch never asked for. The route tests'
# fake broker runs and contains nothing: these are the authority's
# decisions, orderings and records, not containment.
APPROVAL_EVIDENCE_PREFIX = "APPROVAL-EVIDENCE "
APPROVAL_EVIDENCE_SUITE = "authority-approval-registry"
APPROVAL_EVIDENCE_CASES = (
    "request-recorded-once-nothing-runs",
    "granted-spent-once-with-its-intent",
    "k-uses-and-no-more",
    "taint-rise-is-another-binding",
    "single-use-100-contenders",
    "multi-use-contended",
    "expiry-exact-and-durable",
    "clock-rollback-refused",
    "decision-refusals",
    "no-approver-set-no-decision",
    "drift-detected",
    "revoked-never-spent",
    "restart-refused",
    "crash-windows",
    "crash-while-requesting",
    "crash-while-revoking",
    "run-or-lease-end-beside-a-spend",
    "replay-and-another-run",
    "ended-run-never-decided",
    "argv-drift-each-form",
    "another-connection-refused",
    "lease-takeover-refused",
    "unsupported-scopes-no-authority",
    "a2-file-operations-not-requested",
    "hash-is-not-authority",
    "obligations-unkept-refused-kept-bound",
    "revocation-spend-race",
    "database-refuses",
    "audit-linked-no-binding-text",
    "no-capability-or-other-scope-no-request",
    "approver-outside-the-set-never-spent",
    "pending-bound-per-run",
    "request-window-bounded",
    "a2-credential-launch-not-requested",
)


# Each case's evidence category (M6.2.1): what kind of evidence its test is
# -- never a real process, which only the crash evidence above is.
APPROVAL_EVIDENCE_CATEGORIES: dict[str, str] = {
    "request-recorded-once-nothing-runs": "end-to-end",
    "granted-spent-once-with-its-intent": "end-to-end",
    "k-uses-and-no-more": "end-to-end",
    "taint-rise-is-another-binding": "end-to-end-drift",
    "single-use-100-contenders": "end-to-end",
    "multi-use-contended": "end-to-end",
    "expiry-exact-and-durable": "end-to-end",
    "clock-rollback-refused": "end-to-end",
    "decision-refusals": "component",
    "no-approver-set-no-decision": "fail-closed",
    "drift-detected": "end-to-end-drift",
    "revoked-never-spent": "end-to-end",
    "restart-refused": "end-to-end",
    "crash-windows": "in-process-hook",
    "crash-while-requesting": "in-process-hook",
    "crash-while-revoking": "in-process-hook",
    "run-or-lease-end-beside-a-spend": "end-to-end",
    "revocation-spend-race": "end-to-end",
    "database-refuses": "structural",
    "audit-linked-no-binding-text": "end-to-end",
    "no-capability-or-other-scope-no-request": "fail-closed",
    "approver-outside-the-set-never-spent": "end-to-end",
    "pending-bound-per-run": "end-to-end",
    "request-window-bounded": "end-to-end",
    "replay-and-another-run": "end-to-end",
    "ended-run-never-decided": "end-to-end",
    "argv-drift-each-form": "end-to-end-drift",
    "another-connection-refused": "end-to-end-drift",
    "lease-takeover-refused": "end-to-end-drift",
    "unsupported-scopes-no-authority": "fail-closed",
    "a2-file-operations-not-requested": "fail-closed",
    "hash-is-not-authority": "structural",
    "obligations-unkept-refused-kept-bound": "end-to-end-drift",
    "a2-credential-launch-not-requested": "fail-closed",
}


def require_approval_evidence(output: str) -> list[dict[str, object]]:
    """Every registry case reported once, with an outcome, in its suite.

    A line fails the task when its JSON is unreadable, its suite is another,
    its case is in no inventory, it has no outcome, or it is reported twice;
    a case that never reports -- a test filtered away, renamed or that said
    NOT EXERCISED -- fails as NOT EXERCISED.
    """
    seen: dict[str, dict[str, object]] = {}
    for line in output.splitlines():
        at = line.find(APPROVAL_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(APPROVAL_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as error:
            raise TaskError(f"approval evidence: an unreadable line: {line!r}") from error
        if not isinstance(record, dict) or record.get("suite") != APPROVAL_EVIDENCE_SUITE:
            raise TaskError(f"approval evidence: a line of another suite: {line!r}")
        case = record.get("case")
        if not isinstance(case, str) or case not in APPROVAL_EVIDENCE_CASES:
            raise TaskError(f"approval evidence: a case in no inventory: {case!r}")
        if case in seen:
            raise TaskError(f"approval evidence: {case} reported twice")
        if not record.get("outcome"):
            raise TaskError(f"approval evidence: {case} has no outcome")
        seen[case] = record
    missing = [case for case in APPROVAL_EVIDENCE_CASES if case not in seen]
    if missing:
        raise TaskError(f"approval evidence: NOT EXERCISED: {', '.join(missing)}")
    return [seen[case] for case in APPROVAL_EVIDENCE_CASES]


def task_approval_registry_evidence() -> None:
    """M6.2's authority-state evidence (ADR-0080, Proposed): the registry's
    route tests on a real authority and store, each case required once.

    Linux (the route tests, and the A2 case in a fresh session keyring of its
    own, as the M5d.3 tasks run theirs); a fake broker, so no containment is
    claimed.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the real-authority cases need Linux; run it in WSL2")
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "--nocapture",
        "state::workload_route::tests::approval::",
        "state::workload_route::tests::secret::m6_2_",
        fresh_keyring=True,
    )
    records = require_approval_evidence(output)
    by_category: dict[str, int] = {}
    for record in records:
        category = APPROVAL_EVIDENCE_CATEGORIES[str(record["case"])]
        by_category[category] = by_category.get(category, 0) + 1
    for category, n in sorted(by_category.items()):
        print(f"  {category}: {n}")
    print(f"approval registry evidence: {len(records)} cases, each once")


# M6.2.1: real-process crash evidence for the approval registry. The
# supervisor lives here, outside the authority: the authority's source starts,
# signals and waits for no process (TX010), and its state layer reads no
# environment (TX006). It builds the library's unit-test executable -- the one
# build in which an approver set can be attached, which no release holds --
# finds it in cargo's own JSON messages, runs one `#[ignore]`d crash child per
# case, waits for the child's handshake at the case's window, ends that exact
# process with SIGKILL (no unwinding, destructor, rollback or flush), and runs a
# separate recovery child on the files the dead process left. A case counts
# only if the supervisor saw the handshake for that window, saw its own SIGKILL
# end the child, and the recovery passed with an evidence line whose every
# field is the case's expectation. A process kill is not a power loss: written
# but unsynced bytes survive it in the page cache.
APPROVAL_CRASH_PREFIX = "APPROVAL-CRASH-EVIDENCE "
APPROVAL_CRASH_SUITE = "authority-approval-registry-crash"
APPROVAL_CRASH_CHILD = "state::workload_route::tests::approval::m6_2_1_crash_child"
APPROVAL_RECOVERY_CHILD = "state::workload_route::tests::approval::m6_2_1_recovery_child"
# The signal the supervisor ends a child with (Linux's number: the task runs
# only there; a constant, so the judging functions are testable anywhere).
APPROVAL_CRASH_SIGKILL = 9
APPROVAL_CRASH_READY_LIMIT = 120.0
APPROVAL_CRASH_RECOVERY_LIMIT = 300.0
APPROVAL_CRASH_EVIDENCE_DIR = ROOT / "target" / "m6-2-1-evidence"
# (case, scenario, point letter, durable): the Rust table's, in its order.
APPROVAL_CRASH_CASES: tuple[tuple[str, str, str, bool], ...] = (
    ("spend-before-transaction", "spend", "A", False),
    ("spend-after-intent-before-use", "spend", "w", False),
    ("spend-use-before-commit", "spend", "B", False),
    ("spend-after-commit", "spend", "C", True),
    ("spend-mid-audit-record", "spend", "D", True),
    ("spend-audit-written-not-synced", "spend", "E", True),
    ("spend-audit-synced-not-marked", "spend", "F", True),
    ("spend-audit-marked", "spend", "G", True),
    ("spend-before-dispatch", "spend", "q", True),
    ("spend-after-start", "spend", "t", True),
    ("spend-after-collect", "spend", "r", True),
    ("spend-after-outcome", "spend", "s", True),
    ("request-before-insert", "request", "x", False),
    ("request-before-commit", "request", "B", False),
    ("request-after-commit", "request", "C", True),
    ("request-mid-audit-record", "request", "D", True),
    ("request-audit-synced-not-marked", "request", "F", True),
    ("grant-before-transaction", "grant", "A", False),
    ("grant-before-commit", "grant", "B", False),
    ("grant-after-commit", "grant", "C", True),
    ("grant-mid-audit-record", "grant", "D", True),
    ("deny-before-commit", "deny", "B", False),
    ("deny-after-commit", "deny", "C", True),
    ("ended-run-decision-before-commit", "ended-run-decision", "B", False),
    ("ended-run-decision-after-commit", "ended-run-decision", "C", True),
    ("revoke-before-commit", "revoke", "B", False),
    ("revoke-after-commit", "revoke", "C", True),
    ("revoke-mid-audit-record", "revoke", "D", True),
    ("expiry-before-commit", "expiry", "B", False),
    ("expiry-after-commit", "expiry", "C", True),
    ("migration-before-transaction", "migration", "y", False),
    ("migration-after-schema", "migration", "z", False),
    ("migration-before-commit", "migration", "H", False),
    ("migration-after-commit", "migration", "I", True),
    # M6.3 (ADR-0081): the approver endpoint's decision -- the echoed
    # binding checked, then the state machine -- committed or not.
    ("endpoint-grant-before-commit", "endpoint-grant", "B", False),
    ("endpoint-grant-after-commit", "endpoint-grant", "C", True),
    ("endpoint-deny-before-commit", "endpoint-deny", "B", False),
    ("endpoint-deny-after-commit", "endpoint-deny", "C", True),
    # M6.3.1 (ADR-0082): the grantor's revocation through the endpoint's
    # operation, at every window of its transaction and its record -- the
    # last committed and recorded, its answer lost.
    ("endpoint-revoke-before-transaction", "endpoint-revoke", "A", False),
    ("endpoint-revoke-before-end", "endpoint-revoke", "K", False),
    ("endpoint-revoke-ended-before-commit", "endpoint-revoke", "B", False),
    ("endpoint-revoke-after-commit", "endpoint-revoke", "C", True),
    ("endpoint-revoke-mid-audit-record", "endpoint-revoke", "D", True),
    ("endpoint-revoke-audit-synced-not-marked", "endpoint-revoke", "F", True),
    ("endpoint-revoke-answer-lost", "endpoint-revoke", "G", True),
    # M6.3.1: a binding's third denial -- the run's end, its fault, and its
    # environment's destruction.
    ("repetition-before-transaction", "repetition", "A", False),
    ("repetition-denied-before-fault", "repetition", "J", False),
    ("repetition-faulted-before-commit", "repetition", "B", False),
    ("repetition-after-commit", "repetition", "C", True),
    ("repetition-mid-audit-record", "repetition", "D", True),
    ("repetition-audit-synced-not-marked", "repetition", "F", True),
    ("repetition-before-cleanup", "repetition", "L", True),
    ("repetition-cleanup-answered", "repetition", "l", True),
    ("repetition-cleanup-settled", "repetition", "G", True),
    # M6.3.1: the request that fills a run's rate window.
    ("rate-window-last-before-commit", "rate-window", "B", False),
    ("rate-window-last-after-commit", "rate-window", "C", True),
)

# The store's schema version (ADR-0085, Proposed, schema 19 since M6.5.1):
# what every recovery reads, but a migration case's left before its commit
# (14).
APPROVAL_CRASH_SCHEMA = 19

# A rate-window case's requests before its window: one short of the run's
# allowance (ADR-0082 §2: 16 in any 60 s).
APPROVAL_CRASH_RATE_BEFORE = 15


def approval_crash_expected(case: tuple[str, str, str, bool]) -> dict[str, object]:
    """Every field a case's recovery line must carry: what the crash must have
    left in the store, and what the recovery must have found."""
    name, scenario, point, durable = case
    d = int(durable)
    left = {
        "spend": (1, 1, d, d),
        "request": (d, 0, 0, 0),
        "grant": (1, d, 0, 0),
        "deny": (1, 0, 0, 0),
        "ended-run-decision": (1, 0, 0, 0),
        "revoke": (1, 1, 0, 0),
        "expiry": (1 + d, 1, 0, 0),
        "migration": (0, 0, 0, 0),
        "endpoint-grant": (1, d, 0, 0),
        "endpoint-deny": (1, 0, 0, 0),
        "endpoint-revoke": (1, 1, 0, 0),
        "repetition": (3, 0, 0, 0),
        "rate-window": (APPROVAL_CRASH_RATE_BEFORE + d, 0, 0, 0),
    }[scenario]
    return {
        "suite": APPROVAL_CRASH_SUITE,
        "case": name,
        "point": point,
        "durable": durable,
        "version": APPROVAL_CRASH_SCHEMA if scenario != "migration" or durable else 14,
        "requests": left[0],
        "approvals": left[1],
        "uses": left[2],
        "intents": left[3],
        "audit": "verified",
        "fenced": "migrated" if scenario == "migration" else "refused",
        "count": 1,
    }


def select_unit_test_executable(lines: Sequence[str]) -> Path:
    """The authority library's unit-test executable, from cargo's JSON
    messages: exactly one compiler artifact of the library target
    `dwkd_authority`, built with the test profile, with an executable -- never
    a glob over `target/`, which can name a stale build or a release one."""
    found: list[Path] = []
    for line in lines:
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict) or message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target") or {}
        if target.get("name") != "dwkd_authority" or "lib" not in (target.get("kind") or []):
            continue
        if not (message.get("profile") or {}).get("test"):
            continue
        executable = message.get("executable")
        if executable:
            found.append(Path(executable))
    if len(found) != 1:
        raise TaskError(
            f"approval crash evidence: expected one library unit-test executable, found {found}"
        )
    return found[0]


def judge_crash_child(
    case: tuple[str, str, str, bool], ready: str | None, returncode: int | None, timed_out: bool
) -> None:
    """A real crash, or not evidence: the child said it stood at this case's
    window, and the supervisor's SIGKILL -- nothing else -- ended it."""
    name, _, point, _ = case
    if timed_out:
        raise TaskError(f"{name}: the child never reached its window before the limit")
    if ready is None:
        raise TaskError(f"{name}: the child ended (exit {returncode}) before its window")
    if ready.strip() != f"{name} {point}":
        raise TaskError(f"{name}: the child stood at another window: {ready.strip()!r}")
    if returncode != -APPROVAL_CRASH_SIGKILL:
        raise TaskError(f"{name}: the child ended with {returncode}, not the supervisor's SIGKILL")


def judge_crash_recovery(
    case: tuple[str, str, str, bool],
    returncode: int | None,
    output: str,
    *,
    prefix: str = APPROVAL_CRASH_PREFIX,
    expected: Callable[[tuple[str, str, str, bool]], dict[str, object]] = (approval_crash_expected),
) -> dict[str, object]:
    """The recovery child ran its one test, passed, and printed one line for
    the case whose every field is the case's expectation. `prefix` and
    `expected` are the approval registry's unless a caller names its own
    (M6.4: the standing grants')."""
    name = case[0]
    if returncode != 0:
        raise TaskError(f"{name}: the recovery child failed (exit {returncode})")
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    if len(summaries) != 1 or not summaries[0].startswith("test result: ok. 1 passed; 0 failed"):
        raise TaskError(f"{name}: the recovery ran no test, or more than one: {summaries}")
    lines = [
        line[line.index(prefix) + len(prefix) :] for line in output.splitlines() if prefix in line
    ]
    if len(lines) != 1:
        raise TaskError(f"{name}: expected one recovery evidence line, found {len(lines)}")
    try:
        record = json.loads(lines[0])
    except json.JSONDecodeError as error:
        raise TaskError(f"{name}: an unreadable recovery evidence line") from error
    if not isinstance(record, dict):
        raise TaskError(f"{name}: an unreadable recovery evidence line")
    for key, value in expected(case).items():
        if record.get(key) != value:
            raise TaskError(
                f"{name}: the recovery found {key}={record.get(key)!r}, expected {value!r}"
            )
    return record


def require_crash_children(
    listing: str, children: tuple[str, str] = (APPROVAL_CRASH_CHILD, APPROVAL_RECOVERY_CHILD)
) -> None:
    """The executable's `--list --ignored` names both children, each once: a
    child renamed, filtered away or no longer ignored is no evidence."""
    lines = listing.splitlines()
    for child in children:
        if lines.count(f"{child}: test") != 1:
            raise TaskError(f"NOT EXERCISED: the unit-test executable lists no ignored {child}")


def _no_core_dump() -> None:
    """In the child, before it runs: no core file (this process only)."""
    import resource

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_approval_crash_case(
    executable: Path,
    case: tuple[str, str, str, bool],
    base: Path,
    *,
    children: tuple[str, str] = (APPROVAL_CRASH_CHILD, APPROVAL_RECOVERY_CHILD),
    judge: Callable[[tuple[str, str, str, bool], int | None, str], dict[str, object]] = (
        judge_crash_recovery
    ),
) -> dict[str, object]:
    """One case: a crash child killed at its window, a recovery child on what
    it left. `children` and `judge` are the approval registry's unless a
    caller names its own (M6.4: the standing grants')."""
    crash_child, recovery_child = children
    name = case[0]
    work = base / name
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, mode=0o700)
    ready = work / "ready"
    environ = {key: value for key, value in os.environ.items() if not key.startswith("DW_M621_")}
    child_env = {
        **environ,
        "DW_M621_CRASH_CASE": name,
        "DW_M621_DIR": str(work),
        "DW_M621_READY": str(ready),
    }
    command = [str(executable), "--ignored", "--exact", "--test-threads=1", "--nocapture"]
    with (work / "crash-child.log").open("wb") as log:
        child = subprocess.Popen(
            [*command, crash_child],
            cwd=str(work),
            env=child_env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=_no_core_dump,
        )
        said: str | None = None
        timed_out = False
        deadline = time.monotonic() + APPROVAL_CRASH_READY_LIMIT
        try:
            # The handshake is the file the child renames into place at its
            # window; the poll only notices it.
            while True:
                if ready.exists():
                    said = ready.read_text(encoding="utf-8")
                    break
                if child.poll() is not None:
                    break
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                time.sleep(0.02)
            if child.poll() is None:
                os.kill(child.pid, APPROVAL_CRASH_SIGKILL)
            returncode = child.wait(timeout=60)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    judge_crash_child(case, said, returncode, timed_out)
    recovery = subprocess.run(
        [*command, recovery_child],
        cwd=str(work),
        env={**environ, "DW_M621_RECOVER_CASE": name, "DW_M621_DIR": str(work)},
        capture_output=True,
        text=True,
        errors="replace",
        timeout=APPROVAL_CRASH_RECOVERY_LIMIT,
        preexec_fn=_no_core_dump,
        check=False,
    )
    output = recovery.stdout + recovery.stderr
    (work / "recovery-child.log").write_text(output, encoding="utf-8")
    record = judge(case, recovery.returncode, output)
    record["handshake"] = (said or "").strip()
    record["termination"] = f"SIGKILL ({-returncode})"
    record["category"] = "real-process"
    return record


def _cargo_json(*args: str) -> list[str]:
    """A cargo command's JSON messages, its human output left on stderr."""
    command = ["cargo", *args, "--message-format=json"]
    print(f"{DIM}$ {' '.join(command)}{OFF}", flush=True)
    result = subprocess.run(
        command, cwd=str(ROOT), stdout=subprocess.PIPE, text=True, errors="replace", check=False
    )
    if result.returncode != 0:
        raise TaskError(f"`{' '.join(command)}` failed with exit code {result.returncode}")
    return result.stdout.splitlines()


def task_approval_registry_crash_evidence() -> None:
    """M6.2.1's real-process crash evidence (ADR-0080, Proposed): every case's
    child killed at its window by this process, and recovered by another.

    Linux: the children are the Linux unit-test build's. Each case's files are
    kept under target/m6-2-1-evidence/ until the case passes; the record is
    target/m6-2-1-evidence/record.json.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the crash children are Linux unit tests; run it in WSL2")
    executable = select_unit_test_executable(
        _cargo_json("test", "--locked", "-p", "dwkd-authority", "--lib", "--no-run")
    )
    listing = subprocess.run(
        [str(executable), "--list", "--ignored"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    require_crash_children(listing)
    base = APPROVAL_CRASH_EVIDENCE_DIR / "cases"
    shutil.rmtree(base, ignore_errors=True)
    records = []
    for case in APPROVAL_CRASH_CASES:
        record = run_approval_crash_case(executable, case, base)
        print(f"APPROVAL-CRASH {json.dumps(record, sort_keys=True)}", flush=True)
        records.append(record)
        shutil.rmtree(base / case[0], ignore_errors=True)
    (APPROVAL_CRASH_EVIDENCE_DIR / "record.json").write_text(
        json.dumps({"executable": str(executable), "cases": records}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(
        f"approval registry crash evidence: {len(records)} cases, each a real process killed "
        "at its window by this supervisor and recovered by another"
    )


# M6.2.1: the test-only seams are in no release artifact. The approver set's
# attachment, the crash children's module, entry points and environment
# variables, and the host floor's exact-launch fixture (M6.6, ADR-0086:
# `with_authorized_launch`, its thread-local `AUTHORIZED_LAUNCH`; until M6.6
# M4d's `with_test_approval` and `TEST_APPROVAL`) are compiled only into
# unit-test builds.
# The scan reads each release artifact for two kinds of trace: a seam's
# compiled symbol -- an identifier as both Rust manglings spell it, its length
# then its bytes, which only object code, bitcode and symbol tables hold -- and
# a seam's string literal. It never matches a bare name: the release library's
# metadata records the names of the items a `cfg` removed (rustc keeps them for
# its diagnostics), with none of their code. Before it may pass, the scan must
# find every trace in the unit-test executable, and a production symbol and a
# production literal in the release artifacts it read, so a blind scan -- a
# stripped file, a wrong file, a changed mangling -- cannot pass for a clean
# one. Complementary to the record tests, which pin the compilation conditions
# in the source.
#
# M6.3 (ADR-0081 §18) adds production approval code -- the start-up's
# `attach_approver_set`, the registry's `serve_approver`, the endpoint -- which
# belongs in the release build and is not listed; its in-process endpoint for
# the route tests (`server::testing::approver_endpoint`) is test-only and is.
# The approver protocol is a release-side control in both daemons' binaries:
# the authority's endpoint and the trusted client must each speak it.
APPROVAL_TEST_SYMBOLS: tuple[str, ...] = (
    "attach_approvers",
    "with_authorized_launch",
    "AUTHORIZED_LAUNCH",
    "crash_child",
    "m6_2_1_crash_child",
    "m6_2_1_recovery_child",
    "approver_endpoint",
)
APPROVAL_TEST_LITERALS: tuple[bytes, ...] = (
    b"DW_M621_CRASH_CASE",
    b"DW_M621_RECOVER_CASE",
    b"DW_M621_DIR",
    b"DW_M621_READY",
    APPROVAL_CRASH_CHILD.encode(),
    APPROVAL_RECOVERY_CHILD.encode(),
)
# What a release artifact must show for its scan to count: the registry's
# compiled code in the release library (a method of the authority's state),
# and the registry's binding schema in the release daemon (stripped of its
# symbols, it still holds its literals).
APPROVAL_RELEASE_SYMBOL_CONTROL = b"14dwkd_authority5state9Authority"
APPROVAL_RELEASE_LITERAL_CONTROL = b"direwolf.approval.binding.v1"
APPROVER_RELEASE_LITERAL_CONTROL = b"approver.decide"


def _symbol(name: str) -> bytes:
    """An identifier as legacy and v0 Rust symbol mangling both spell it."""
    return f"{len(name)}{name}".encode()


def approval_test_seams() -> tuple[bytes, ...]:
    """Every trace the separation scan looks for."""
    return (*(_symbol(name) for name in APPROVAL_TEST_SYMBOLS), *APPROVAL_TEST_LITERALS)


def judge_seam_separation(control: bytes, release: Sequence[tuple[str, bytes]]) -> list[str]:
    """Every trace in the control, none in a release artifact, and each
    release-side control in the artifact that must hold it."""
    seams = approval_test_seams()
    absent = [seam.decode() for seam in seams if seam not in control]
    if absent:
        raise TaskError(f"approval separation: the test build lacks {absent}: the scan is blind")
    if not release:
        raise TaskError("approval separation: no release artifact to scan")
    library = [data for name, data in release if name.endswith(".rlib")]
    daemon = [data for name, data in release if name == "dwkd-authority"]
    if not any(APPROVAL_RELEASE_SYMBOL_CONTROL in data for data in library):
        raise TaskError("approval separation: no release library shows a compiled symbol: blind")
    if not any(APPROVAL_RELEASE_LITERAL_CONTROL in data for data in daemon):
        raise TaskError("approval separation: the release daemon shows no registry literal: blind")
    for speaker in ("dwkd-authority", "direwolf"):
        if not any(
            APPROVER_RELEASE_LITERAL_CONTROL in data for name, data in release if name == speaker
        ):
            raise TaskError(
                f"approval separation: the release {speaker} does not speak the approver "
                "protocol: blind"
            )
    lines = []
    for name, data in release:
        found = [seam.decode() for seam in seams if seam in data]
        if found:
            raise TaskError(f"approval separation: {name} holds test-only seams {found}")
        lines.append(f"{name}: none of {len(seams)} test-only traces")
    return lines


def _separation_inputs(label: str) -> tuple[bytes, list[tuple[str, bytes]]]:
    """A separation scan's inputs: the unit-test executable (its control) and
    every release artifact -- each executable, and the authority's release
    library -- by name, from cargo's own messages."""
    control = select_unit_test_executable(
        _cargo_json("test", "--locked", "-p", "dwkd-authority", "--lib", "--no-run")
    )
    artifacts: list[Path] = []
    for line in _cargo_json("build", "--locked", "--workspace", "--release"):
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact":
            continue
        if message.get("executable"):
            artifacts.append(Path(message["executable"]))
        if (message.get("target") or {}).get("name") == "dwkd_authority":
            artifacts.extend(Path(f) for f in message.get("filenames") or [] if f.endswith(".rlib"))
    names = {path.name for path in artifacts}
    for required in ("dwkd-authority", "direwolf"):
        if required not in names:
            raise TaskError(f"{label}: no release `{required}` among {sorted(names)}")
    release = [(path.name, path.read_bytes()) for path in sorted(set(artifacts))]
    return control.read_bytes(), release


def task_approval_registry_separation() -> None:
    """M6.2.1: no release artifact holds the approval registry's test-only
    seams; the unit-test executable, the scan's control, holds every one."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the control is the Linux unit-test build; run it in WSL2")
    control, release = _separation_inputs("approval separation")
    for line in judge_seam_separation(control, release):
        print(line)
    print(f"approval registry separation: {len(release)} release artifacts, no test-only seam")


# M6.3 (ADR-0081, Proposed): the approver endpoint's operations. The
# registry-level route tests print one APPROVER-EVIDENCE line per case after
# its assertions, with its level: `component` (the registry's operation on a
# real authority and store) or `end-to-end-fake-broker` (through the real
# endpoint and worker on a real socket, or a launch spent through the real
# route, the route tests' fake broker running nothing). Each must be reported
# once, at its level -- a component case labelled end-to-end fails the task.
APPROVER_OPERATIONS_PREFIX = "APPROVER-EVIDENCE "
APPROVER_OPERATIONS_SUITE = "authority-approver-operations"
APPROVER_OPERATIONS_CASES: dict[str, str] = {
    "list-waiting-only-read-only": "component",
    "list-excludes-ended-run": "component",
    "show-canonical-binding": "component",
    "decision-binding-mismatch-refused": "component",
    "decision-a1-recorded": "component",
    "replayed-approval-refused": "component",
    "replayed-denial-refused": "component",
    "decision-after-expiry-refused": "component",
    "decision-after-run-end-refused": "component",
    "self-approval-refused": "component",
    "unknown-approver-refused": "component",
    "removed-approver-refused": "component",
    "fatigue-denials-not-asked-again": "component",
    "fatigue-expiry-not-counted": "component",
    "concurrent-decisions-one-recorded": "component",
    "endpoint-approval-spent-once": "end-to-end-fake-broker",
    "exhausted-approval-not-reused": "end-to-end-fake-broker",
    "changed-action-not-approved": "end-to-end-fake-broker",
    "endpoint-list-show-decide": "end-to-end-fake-broker",
    "endpoint-approval-consumed": "end-to-end-fake-broker",
    "lost-answer-read-back": "end-to-end-fake-broker",
    "concurrent-endpoint-decisions-one": "end-to-end-fake-broker",
}
# The unit suites the task runs by name, and how many tests each must run:
# the protocol's own, the endpoint's (against a recording registry, on a real
# socket), the trusted client's.
APPROVER_UNIT_SUITES: tuple[tuple[str, tuple[str, ...], int], ...] = (
    (
        "approver protocol",
        ("cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "--", "approverp::"),
        # M6.3's eight, M6.3.1's revocation's spelling and version 1's
        # unchanged messages (ADR-0082 §9), and M6.4's grant requests and
        # responses -- an inconsistent summary never sent (ADR-0084 §13).
        12,
    ),
    (
        "approver endpoint",
        ("cargo", "test", "--locked", "-p", "dwkd-authority", "--lib", "--", "server::approver::"),
        9,
    ),
    (
        "trusted client",
        ("cargo", "test", "--locked", "-p", "direwolf-cli", "--bin", "direwolf", "--", "approve::"),
        # M6.3's fifteen, and M6.3.1's `revoke`: its typed words, a deliberate
        # revocation, every failure to revoke, an ended approval not offered,
        # a refused or lost one never reported as one (ADR-0082 §10); and the
        # scripted test endpoint's own test, that endpoints made at one
        # instant never share a directory (CI #240) and their sockets' paths
        # fit macOS (CI #241); and M6.4's `grant`: its command line, a
        # creation asked and refused, a listing shown only verified, a
        # deliberate revocation, every failure to revoke, a refused or lost
        # one never reported as one (ADR-0084 §14).
        27,
    ),
)
# The hosted half: four genuine identities -- this runner (the authority), the
# runtime (DW_PEER_AS), the approver (DW_APPROVER_AS) and an unrelated uid
# (DW_OTHER_AS) -- against the released `serve` and the released trusted
# client. Every case must be reported contained.
APPROVER_OPERATIONS_TESTS = (
    "linux::the_approver_protocol_answers_the_approver_alone_across_identities",
    # M6.3.1 (ADR-0082): `approver.revoke` across the same identities.
    "linux::a_revocation_reaches_only_an_approver_and_carries_no_identity_of_its_own",
    # M6.4 (ADR-0084): the grant operations across the same identities.
    "linux::no_identity_creates_a_standing_grant_and_an_approver_sees_only_its_own",
)
# M6.4 (ADR-0084): the grant operations across the four identities -- the
# runtime and an unrelated uid refused unread for each; the approver's
# creation refused for its assurance, its claims refused, its listing its
# own (none), an unknown grant's revocation refused; the client sending a
# creation that is refused; nothing on the DWKP door.
STANDING_GRANT_IDENTITY_CASES = (
    *(
        f"cross-uid-{who}-cannot-grant-{operation}"
        for who in ("runtime", "other")
        for operation in ("create", "list", "revoke")
    ),
    "cross-uid-runtime-grant-descriptor-refused",
    "cross-uid-approver-grant-create-refused-a1",
    "cross-uid-approver-grant-claims-refused",
    "cross-uid-approver-lists-no-grant",
    "cross-uid-approver-unknown-grant-revocation-refused",
    "cross-uid-client-grant-create-refused",
    "cross-uid-runtime-no-grant-operation-on-dwkp",
)
# M6.3.1 (ADR-0082): the revocation's cases across the four identities -- the
# runtime, an unrelated uid and the authority refused unread; the approver's
# revocation judged by the registry under the kernel's uid; no field of it
# read as identity; the client sending nothing without a terminal; nothing on
# the DWKP door; an approver removed by a restart refused unread.
APPROVER_REVOCATION_IDENTITY_CASES = (
    "cross-uid-runtime-cannot-revoke",
    "cross-uid-other-cannot-revoke",
    "cross-uid-authority-cannot-revoke",
    "cross-uid-runtime-revoke-descriptor-refused",
    "cross-uid-approver-revoke-reaches-the-registry",
    "cross-uid-approver-revoke-claims-refused",
    "cross-uid-client-revoke-needs-a-terminal",
    "cross-uid-revoke-not-on-dwkp",
    "cross-uid-removed-approver-cannot-revoke",
)
APPROVER_OPERATIONS_IDENTITY_CASES = (
    "cross-uid-runtime-cannot-list",
    "cross-uid-runtime-cannot-show",
    "cross-uid-runtime-cannot-decide",
    "cross-uid-other-cannot-list",
    "cross-uid-other-cannot-show",
    "cross-uid-other-cannot-decide",
    "cross-uid-runtime-descriptor-refused",
    "cross-uid-approver-lists",
    "cross-uid-approver-reaches-the-registry",
    "cross-uid-approver-descriptor-not-trusted",
    "cross-uid-runtime-no-approver-operation-on-dwkp",
)


def require_approver_cases(
    output: str,
    *,
    prefix: str,
    suite: str,
    cases: dict[str, str],
) -> list[dict[str, object]]:
    """Every case of `cases` reported once, at its level, in `suite`.

    A line fails the task when its JSON is unreadable, its suite is another,
    its case is in no inventory, it has no outcome, its level is not the
    case's, or it is reported twice; a case that never reports fails as NOT
    EXERCISED.
    """
    seen: dict[str, dict[str, object]] = {}
    for line in output.splitlines():
        at = line.find(prefix)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(prefix) :])
        except json.JSONDecodeError as error:
            raise TaskError(f"approver evidence: an unreadable line: {line!r}") from error
        if not isinstance(record, dict) or record.get("suite") != suite:
            raise TaskError(f"approver evidence: a line of another suite: {line!r}")
        case = record.get("case")
        if not isinstance(case, str) or case not in cases:
            raise TaskError(f"approver evidence: a case in no inventory: {case!r}")
        if case in seen:
            raise TaskError(f"approver evidence: {case} reported twice")
        if not record.get("outcome"):
            raise TaskError(f"approver evidence: {case} has no outcome")
        if record.get("level") != cases[case]:
            raise TaskError(
                f"approver evidence: {case} is {record.get('level')!r}, not {cases[case]!r}"
            )
        seen[case] = record
    missing = [case for case in cases if case not in seen]
    if missing:
        raise TaskError(f"approver evidence: NOT EXERCISED: {', '.join(missing)}")
    return [seen[case] for case in cases]


def require_suite_count(output: str, name: str, count: int) -> None:
    """The suite ran exactly `count` tests and every one passed: no zero-test
    filter, no ignored or skipped test, no extra one passing for a missing
    one."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    passing = [s for s in summaries if not s.startswith("test result: ok. 0 passed")]
    expected = f"test result: ok. {count} passed; 0 failed; 0 ignored"
    if len(passing) != 1 or not passing[0].startswith(expected):
        raise TaskError(f"the {name} suite: expected `{expected}`, got {passing or 'no summary'}")


def task_approver_operations_evidence() -> None:
    """M6.3's evidence (ADR-0081, Proposed): the protocol's, the endpoint's
    and the trusted client's own suites, each case of the registry's route
    tests once at its level, and -- hosted -- the approver protocol across four
    genuine identities. Linux; the identities' half is NOT EXERCISED without
    DW_PEER_AS, DW_APPROVER_AS and DW_OTHER_AS, and fails the task.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the approver endpoint is Linux's; run it in WSL2")
    for name, command, count in APPROVER_UNIT_SUITES:
        require_suite_count(run_captured(*command), name, count)
        print(f"{name}: {count} tests")
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "--nocapture",
        "state::workload_route::tests::approver::",
    )
    records = require_approver_cases(
        output,
        prefix=APPROVER_OPERATIONS_PREFIX,
        suite=APPROVER_OPERATIONS_SUITE,
        cases=APPROVER_OPERATIONS_CASES,
    )
    levels: dict[str, int] = {}
    for record in records:
        level = str(record["level"])
        levels[level] = levels.get(level, 0) + 1
    print(
        f"approver operations: {len(records)} registry cases, each once ("
        + ", ".join(f"{level} {n}" for level, n in sorted(levels.items()))
        + ")"
    )
    for variable in ("DW_PEER_AS", "DW_APPROVER_AS", "DW_OTHER_AS"):
        if not os.environ.get(variable):
            raise TaskError(
                f"NOT EXERCISED: {variable} is not set; the approver protocol's identity "
                "half needs four genuine identities (hosted `authority boundary`)"
            )
    run("cargo", "build", "--locked", "-p", "direwolf-cli")
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "transport_approver",
        "--",
        "--ignored",
        "--exact",
        "--nocapture",
        "--test-threads=1",
        *APPROVER_OPERATIONS_TESTS,
    )
    require_suite_count(output, "approver identities", len(APPROVER_OPERATIONS_TESTS))
    require_contained_cases(
        output, "approver-operations", APPROVER_OPERATIONS_IDENTITY_CASES, "approver identities"
    )
    print(
        f"approver identities: 1 test, "
        f"{len(APPROVER_OPERATIONS_IDENTITY_CASES)} cases contained, four identities"
    )
    require_contained_cases(
        output,
        "approver-revocation",
        APPROVER_REVOCATION_IDENTITY_CASES,
        "approver revocation identities",
    )
    print(
        f"approver revocation identities: 1 test, "
        f"{len(APPROVER_REVOCATION_IDENTITY_CASES)} cases contained, four identities"
    )
    require_contained_cases(
        output,
        "standing-grant-identities",
        STANDING_GRANT_IDENTITY_CASES,
        "standing grant identities",
    )
    print(
        f"standing grant identities: 1 test, "
        f"{len(STANDING_GRANT_IDENTITY_CASES)} cases contained, four identities"
    )


def require_contained_cases(
    output: str, suite: str, inventory: tuple[str, ...], label: str
) -> None:
    """Every case of `inventory` reported contained in `suite`, once: a case
    reported twice, missing or in no inventory fails."""
    reported: set[str] = set()
    for line in output.splitlines():
        at = line.find(EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            evidence = json.loads(line[at + len(EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if (
            isinstance(evidence, dict)
            and evidence.get("suite") == suite
            and evidence.get("contained") is True
        ):
            case = str(evidence.get("case"))
            if case in reported:
                raise TaskError(f"{label}: {case} reported twice")
            reported.add(case)
    missing = sorted(set(inventory) - reported)
    unexpected = sorted(reported - set(inventory))
    if missing or unexpected:
        raise TaskError(f"{label}: not reported {missing}, not in the inventory {unexpected}")


# M6.3's production A1 approval (ADR-0081 §19): the released `serve` with the
# operator's runtime and approver identities, the released broker, a REAL OCI
# environment, and the released trusted client run as DW_APPROVER_AS on a
# terminal. Its own task and its own inventory, apart from the M5d workload
# suite's (and so from the M5e gate's), run in the `sandbox workload` job.
APPROVER_PRODUCTION_TESTS = (
    "linux::m6_3::production_serve_approves_one_sandboxed_launch_once_at_a1",
    # M6.3.1 (ADR-0082): revocation, the rate and repetition, the same way.
    "linux::m6_3::production_serve_revokes_for_the_grantor_and_ends_a_repeating_run",
)
# M6.3.1's production cases, each at its level: `real-oci-production` where a
# real environment ran a workload or was destroyed, `real-production` where
# the released serve, client and identities decided and nothing ran. Never a
# denied action labelled as an executed container.
APPROVAL_HARDENING_PRODUCTION_CASES: dict[str, str] = {
    "revoke-by-another-approver-refused": "real-production",
    "revoke-by-grantor-through-the-client": "real-production",
    "revoke-audit-provenance": "real-production",
    "revoked-approval-not-spent": "real-production",
    "revoke-after-partial-spend": "real-oci-production",
    "rate-limit-across-bindings": "real-production",
    "repetition-ends-the-run": "real-production",
    "repetition-environment-destroyed": "real-oci-production",
    "repetition-later-effects-refused": "real-production",
    "unrelated-run-continues": "real-oci-production",
    "hardening-audit-chain-intact": "real-production",
}
APPROVER_PRODUCTION_CASES: dict[str, str] = dict.fromkeys(
    (
        "require-approval-denied-and-requested",
        "approver-lists-and-shows-canonical",
        "approver-decides-a1-through-the-client",
        "approved-launch-spent-once-real-oci",
        "exhausted-approval-not-reused-real-oci",
        "changed-action-not-approved-real-oci",
        "audit-chain-intact",
    ),
    "real-oci-production",
)


def task_approver_production_evidence() -> None:
    """M6.3's first production A1 approval through a real OCI environment
    (ADR-0081, Proposed), every case required once. Linux; needs the OCI
    runtime the workload evidence uses and DW_APPROVER_AS -- without them, NOT
    EXERCISED, which fails. No container it made may remain.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the sandbox is Linux's; run it in WSL2")
    for variable in ("DW_APPROVER_AS", "DW_APPROVER2_AS"):
        if not os.environ.get(variable):
            raise TaskError(f"NOT EXERCISED: {variable} is not set (hosted `sandbox workload`)")
    client, socket_path, variables, before, images = _workload_setup()
    os.environ.update(variables)
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker", "-p", "direwolf-cli")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "sandbox_workload",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *APPROVER_PRODUCTION_TESTS,
        )
    finally:
        after = set(
            _docker(
                client, socket_path, "container", "ls", "--all", "--no-trunc", "--quiet"
            ).split()
        )
        for image in set(images.values()):
            _docker(client, socket_path, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    require_suite_count(output, "approver production", len(APPROVER_PRODUCTION_TESTS))
    records = require_approver_cases(
        output,
        prefix=APPROVER_OPERATIONS_PREFIX,
        suite="approver-production",
        cases=APPROVER_PRODUCTION_CASES,
    )
    print(
        f"approver production: {len(records)} cases, real OCI, the released serve, broker and "
        "trusted client, two identities"
    )
    hardening = require_approver_cases(
        output,
        prefix=APPROVAL_HARDENING_PREFIX,
        suite="approval-hardening-production",
        cases=APPROVAL_HARDENING_PRODUCTION_CASES,
    )
    oci = sum(1 for record in hardening if record["level"] == "real-oci-production")
    print(
        f"approval hardening production: {len(hardening)} cases ({oci} real OCI, "
        f"{len(hardening) - oci} real production, nothing run), the released serve, broker and "
        "trusted client, three identities"
    )


# M6.3.1 (ADR-0082, Proposed): approval fatigue and revocation on the real
# authority and store. The route tests print one HARDENING-EVIDENCE line per
# case after its assertions, at its level: `component` (the registry on a real
# authority and store, real transactions, separate handles for races) or
# `end-to-end-fake-broker` (through the real approver endpoint and worker on a
# real socket; the fake broker runs nothing). Each once, at its level.
APPROVAL_HARDENING_PREFIX = "HARDENING-EVIDENCE "
APPROVAL_HARDENING_SUITE = "authority-approval-hardening"
APPROVAL_HARDENING_TESTS = 22
APPROVAL_HARDENING_CASES: dict[str, str] = {
    **dict.fromkeys(
        (
            # The per-run request rate (ADR-0082 §2).
            "rate-identical-binding-deduplicated",
            "rate-distinct-bindings-bounded",
            "rate-answered-requests-still-count",
            "rate-refusal-records-nothing",
            "rate-same-instant-counted",
            "rate-expired-requests-still-count",
            "rate-window-boundary-exact",
            "rate-clock-rollback",
            "rate-window-reopens-in-time",
            "rate-independent-runs",
            "rate-pending-bounds-preserved",
            "rate-concurrent-handles-bounded",
            # Repetition (§3-§5).
            "repetition-two-denials-run-active",
            "repetition-third-denial-ends-run",
            "repetition-fault-audited-once",
            "repetition-environment-ended",
            "repetition-later-effects-refused",
            "repetition-unrelated-run-isolated",
            "repetition-different-bindings-not-counted",
            "repetition-replay-not-counted",
            "repetition-non-decisions-not-counted",
            "repetition-threshold-is-three-denials",
            "repetition-ending-section-required",
            "revoke-ending-section-required",
            "repetition-database-refuses",
            "repetition-effect-wins",
            "repetition-ending-wins",
            "repetition-duplicate-third-denials",
            "repetition-third-denial-vs-grant",
            "repetition-third-denial-vs-release",
            "repetition-third-denial-vs-lease-takeover",
            "repetition-third-denial-vs-ownership-revocation",
            "repetition-restart-keeps-the-fault",
            "repetition-restart-fabricates-nothing",
            # Revocation (§6-§8).
            "revoke-open-by-grantor",
            "revoke-audit-provenance",
            "revoke-repeat-not-revocable",
            "revoke-before-use-not-spent",
            "revoke-grant-replay-refused",
            "revoke-other-approver-refused",
            "revoke-removed-approver-refused",
            "revoke-echo-mismatch-refused",
            "revoke-refusals-change-nothing",
            "revoke-exhausted-not-revocable",
            "revoke-expired-not-revocable",
            "revoke-after-partial-spend",
            "revoke-committed-use-preserved",
            "revoke-fenced-approval",
            "revoke-restart",
            "revoke-consumption-wins",
            "revoke-revocation-wins",
            "revoke-many-spenders-contended",
            "revoke-concurrent-revocations-one",
            "revoke-beside-final-use",
        ),
        "component",
    ),
    **dict.fromkeys(
        (
            "endpoint-revoke-by-grantor",
            "endpoint-revoke-lost-answer-read-back",
            "endpoint-third-denial-ends-run",
        ),
        "end-to-end-fake-broker",
    ),
}


def task_approval_hardening_evidence() -> None:
    """M6.3.1's evidence (ADR-0082, Proposed): the request rate, the
    repetition fault and the grantor's revocation, each case of the route
    tests once at its level, and the suite exactly its tests. Linux: the
    route tests are the Linux unit-test build's. Genuine identities and a real
    OCI environment are `approver-operations-evidence`'s and
    `approver-production-evidence`'s hosted halves.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the route tests are Linux's; run it in WSL2")
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "--nocapture",
        "state::workload_route::tests::hardening::",
    )
    require_suite_count(output, "approval hardening", APPROVAL_HARDENING_TESTS)
    records = require_approver_cases(
        output,
        prefix=APPROVAL_HARDENING_PREFIX,
        suite=APPROVAL_HARDENING_SUITE,
        cases=APPROVAL_HARDENING_CASES,
    )
    levels: dict[str, int] = {}
    for record in records:
        level = str(record["level"])
        levels[level] = levels.get(level, 0) + 1
    print(
        f"approval hardening: {len(records)} cases in {APPROVAL_HARDENING_TESTS} tests, each "
        "once (" + ", ".join(f"{level} {n}" for level, n in sorted(levels.items())) + ")"
    )


# M6.3 (ADR-0081, Proposed): each guard of the approver endpoint's operations
# and the trusted client weakened in turn. The detectors are the registry's
# route tests and unit tests, the endpoint's, the protocol's, the client's and
# the record tests; every mutant must be KILLED by a named failing test, and
# every file restored byte-identically. Equivalents are APPROVER_OPERATIONS_
# EQUIVALENT, each with why no test can kill it.
_M63_REGISTRY = "crates/dwkd-authority/src/state/approvals.rs"
_M63_ENDPOINT = "crates/dwkd-authority/src/server/approver.rs"
_M63_SERVER = "crates/dwkd-authority/src/server/mod.rs"
_M63_TRANSPORT = "crates/dwkd-authority/src/state/transport.rs"
_M63_PROTOCOL = "crates/dwk-proto/src/approverp.rs"
_M63_CLIENT = "crates/direwolf-cli/src/approve/mod.rs"
_M63_RENDER = "crates/direwolf-cli/src/approve/render.rs"
APPROVER_OPERATIONS_MUTATIONS = (
    (
        "M01: the approver not checked again at the operation",
        _M63_REGISTRY,
        # M6.3.1 moved the check into `answer_approver`, one level out.
        "\n    if !approver_known(work, &approver.subject().storage_key()) {\n",
        "\n    if false {\n",
    ),
    (
        "M02: the echoed binding hash not compared",
        _M63_REGISTRY,
        # M6.3.1: a refusal now carries the run's end it left (none).
        "\n    if echoed != hash {\n        return Ok((Err(DecisionRefused::BindingMismatch), "
        "Teardown::new()));\n",
        "\n    if false {\n        return Ok((Err(DecisionRefused::BindingMismatch), "
        "Teardown::new()));\n",
    ),
    (
        "M03: the echo checked against another request's binding",
        _M63_REGISTRY,
        '"SELECT binding_sha256, binding FROM approval_request WHERE request_id = ?1",',
        '"SELECT binding_sha256, binding FROM approval_request WHERE request_id = ?1 \\\n'
        '             OR request_id != ?1 ORDER BY requested_ms DESC, rowid DESC LIMIT 1",',
    ),
    (
        "M04: a decided request decided again",
        _M63_REGISTRY,
        '\n    if pending.state != "PENDING" {\n',
        "\n    if false {\n",
    ),
    (
        "M05: a grant leaves its request pending",
        _M63_REGISTRY,
        "        \"UPDATE approval_request SET state = 'GRANTED', decided_ms = ?2 \\\n",
        '        "UPDATE approval_request SET decided_ms = ?2 \\\n',
    ),
    (
        "M06: an expired request decided",
        _M63_REGISTRY,
        "\n    if now >= pending.not_after {\n",
        "\n    if false {\n",
    ),
    (
        "M07: the approver's self-approval not refused",
        _M63_REGISTRY,
        "\n    if approver == pending.requester {\n",
        "\n    if false {\n",
    ),
    (
        "M08: the endpoint's decision recorded at A2",
        _M63_REGISTRY,
        "            approver,\n            assurance: Assurance::A1,\n        },\n"
        "        approverp::Verdict::Deny",
        "            approver,\n            assurance: Assurance::A2,\n        },\n"
        "        approverp::Verdict::Deny",
    ),
    (
        "M09: an approval's use limit widened",
        _M63_REGISTRY,
        "            to_sql(not_after)?,\n            pending.max_uses,\n",
        "            to_sql(not_after)?,\n            pending.max_uses + 9,\n",
    ),
    (
        "M10: an expiry counted as a denial",
        _M63_REGISTRY,
        "AND state = 'DENIED'\",\n        rusqlite::params![run, hash],",
        "AND state IN ('DENIED', 'EXPIRED')\",\n        rusqlite::params![run, hash],",
    ),
    (
        # M6.3 held this property by not recording a fourth request; since
        # M6.3.1 (ADR-0082 §4) the third denial ends the run, so no fourth
        # request can exist at all and the old line (`request`'s `Declined`)
        # is a second line behind it. The mutant follows the property to the
        # decision that now holds it: the third denial not ending its run.
        "M11: a binding denied three times asked again",
        _M63_REGISTRY,
        "\n            if prior.saturating_add(1) >= MAX_DENIALS_PER_BINDING {\n",
        "\n            if false {\n",
    ),
    (
        "M12: a request past its window listed",
        _M63_REGISTRY,
        "         WHERE r.state = 'PENDING' AND r.not_after_ms > ?1 AND run.state = 'ACTIVE' \\\n"
        "         ORDER BY r.requested_ms",
        "         WHERE r.state = 'PENDING' AND ?1 >= 0 AND run.state = 'ACTIVE' \\\n"
        "         ORDER BY r.requested_ms",
    ),
    (
        "M13: an ended run's request listed",
        _M63_REGISTRY,
        "         WHERE r.state = 'PENDING' AND r.not_after_ms > ?1 AND run.state = 'ACTIVE' \\\n"
        "         ORDER BY r.requested_ms",
        "         WHERE r.state = 'PENDING' AND r.not_after_ms > ?1 AND 1 = 1 \\\n"
        "         ORDER BY r.requested_ms",
    ),
    (
        "M14: a non-approver authenticated",
        _M63_ENDPOINT,
        "    if policy.admits(credentials.uid) {\n",
        "    if policy.admits(credentials.uid) || credentials.uid != u32::MAX {\n",
    ),
    (
        "M15: a refused peer's request read before the judgement closes it",
        _M63_ENDPOINT,
        "            Err(refused) => {\n                approvals.record(refused);\n",
        "            Err(refused) => {\n"
        "                let _ = std::io::Read::read(&mut &stream, &mut [0u8; 4096]);\n"
        "                approvals.record(refused);\n",
    ),
    (
        "M16: the approver named from something other than the kernel's uid",
        _M63_ENDPOINT,
        "        ApproverPrincipal::kernel_reported(self.uid)\n",
        "        ApproverPrincipal::kernel_reported(self.pid.unwrap_or(self.uid))\n",
    ),
    (
        "M17: a request's length not bounded from its header",
        _M63_ENDPOINT,
        "    let mut decoder = FrameDecoder::bounded(approverp::MAX_REQUEST_BODY);\n",
        "    let mut decoder = FrameDecoder::new();\n",
    ),
    (
        "M18: bytes past the one request accepted",
        _M63_ENDPOINT,
        "                if !rest.is_empty() {\n",
        "                if rest.len() > usize::MAX - 1 {\n",
    ),
    (
        "M19: the connection limit removed",
        _M63_ENDPOINT,
        "        if active.load(Ordering::SeqCst) >= MAX_APPROVER_CONNECTIONS {\n",
        "        if active.load(Ordering::SeqCst) >= usize::MAX {\n",
    ),
    (
        "M20: a refused request left unrecorded",
        _M63_ENDPOINT,
        "    if let Response::Refused(code) = &response {\n",
        "    if let Some(code) = None::<&RefusalCode> {\n",
    ),
    (
        "M21: the request deadline removed",
        _M63_ENDPOINT,
        "        if now >= deadline {\n            return Err(Unread::Gone);\n        }\n"
        "        stream\n            .set_read_timeout(Some(deadline - now))\n",
        "        let _ = deadline;\n        stream\n            .set_read_timeout(None)\n",
    ),
    (
        "M22: the start-up attaches no approver set",
        _M63_SERVER,
        "    if !authority.attach_approver_set(&set) {\n",
        "    if false {\n",
    ),
    (
        "M23: the refusal record names another approver",
        _M63_TRANSPORT,
        "            super::identity::AuthenticatedSubject::unix_uid(uid).storage_key(),\n",
        "            super::identity::AuthenticatedSubject::unix_uid(0).storage_key(),\n",
    ),
    (
        "M24: an admitted approver recorded as an approval",
        _M63_TRANSPORT,
        '                            .text("outcome", "admitted")\n',
        '                            .text("outcome", "approved")\n',
    ),
    (
        "M25: another protocol version read as this one",
        _M63_PROTOCOL,
        "        Some(Value::Number(Number::Int(n))) if *n == i64::from(PROTOCOL) => {}\n",
        "        Some(Value::Number(Number::Int(n))) if *n >= 0 => {}\n",
    ),
    (
        "M26: a request's body not bounded when decoded",
        _M63_PROTOCOL,
        "    if bytes.len() > max {\n",
        "    if bytes.len() > max.saturating_mul(1024) {\n",
    ),
    (
        "M27: a decision answer naming an approval for a denial accepted",
        _M63_PROTOCOL,
        "                if granted != decided.approval_id.is_some() {\n",
        "                if granted && decided.approval_id.is_none() {\n",
    ),
    (
        "M28: any line beginning `approve` approves",
        _M63_CLIENT,
        '    if line == format!("approve {code}") {\n',
        '    if line.starts_with("approve") {\n',
    ),
    (
        "M29: the end of input approves",
        _M63_CLIENT,
        '        Typed::Closed => {\n            say(out, "");\n'
        '            say(out, "The input ended: nothing was decided.");\n'
        "            return EXIT_NOTHING;\n        }\n",
        "        Typed::Closed => Some(Verdict::Approve),\n",
    ),
    (
        "M30: approval offered for what could not be verified or shown",
        _M63_CLIENT,
        "    let approvable = verified.is_ok() && rendered.complete;\n",
        "    let approvable = true;\n",
    ),
    (
        "M31: the binding's hash not checked by the client",
        _M63_CLIENT,
        "    if hex(&sha2::Sha256::digest(text.as_bytes())) != detail.binding_sha256.as_str() {\n",
        "    if false {\n",
    ),
    (
        "M32: the untrusted region not labelled",
        _M63_RENDER,
        '    region.section("7. UNTRUSTED: FROM THE AGENT -- NOT PART OF THIS DECISION");\n',
        '    region.section("7. FROM THE AGENT");\n',
    ),
    (
        "M33: control characters, ESC and ANSI shown raw",
        _M63_RENDER,
        "            other => {\n"
        '                text.push_str(&format!("\\\\u{{{:x}}}", u32::from(other)));\n',
        "            other if (other as u32) < 0x80 => {\n                text.push(other);\n"
        "            }\n            other => {\n"
        '                text.push_str(&format!("\\\\u{{{:x}}}", u32::from(other)));\n',
    ),
    (
        "M34: bidirectional controls shown raw",
        _M63_RENDER,
        "            '!'..='~' => text.push(c),\n",
        "            '!'..='~' | '\\u{202a}'..='\\u{202e}' | '\\u{2066}'..='\\u{2069}' => {\n"
        "                text.push(c);\n            }\n",
    ),
    (
        "M35: a newline shown raw",
        _M63_RENDER,
        "            '\\n' => {\n                text.push_str(\"\\\\n\");\n",
        "            '\\n' => {\n                text.push('\\n');\n",
    ),
    (
        "M36: a cut security value does not block approval",
        _M63_RENDER,
        "            if critical {\n                self.complete = false;\n            }\n",
        "            if critical && self.lines.len() > usize::MAX - 1 {\n"
        "                self.complete = false;\n            }\n",
    ),
    (
        "M37: the endpoint's test helper compiled into every build",
        _M63_SERVER,
        '\n#[cfg(all(test, target_os = "linux"))]\npub(crate) mod testing {\n',
        "\npub(crate) mod testing {\n",
    ),
)
APPROVER_OPERATIONS_EQUIVALENT = (
    (
        "E1: decide_echoed's stored-binding hash check removed",
        "schema 15 refuses any change to a request's binding or digest after its insert "
        "(ADR-0080 §2), and the insert writes the binding's own hash: no stored request can "
        "disagree, so the check is defence in depth no test can reach",
    ),
    (
        "E2: decide's own approver check removed",
        "serve_approver checks the same set first in the same transaction (M01), and the set "
        "cannot change while the authority runs: decide's check can refuse nothing the first "
        "has not",
    ),
)
APPROVER_OPERATIONS_EVIDENCE_DIR = ROOT / "target" / "m6-3-evidence"
APPROVER_OPERATIONS_RECORD_SCHEMA = "direwolf.m6-3.mutation-review"
# The record tests the review's last stage runs: each reads a compilation
# condition or an ordering in the code, never the mutation table.
APPROVER_OPERATIONS_RECORD_TESTS = (
    "tests/architecture/test_m6_3_approver_operations.py"
    "::test_the_endpoints_test_helper_is_test_only",
    "tests/architecture/test_m6_3_approver_operations.py"
    "::test_the_start_up_attaches_the_set_before_the_endpoint_accepts",
    "tests/architecture/test_f18_approver_identity.py"
    "::test_the_endpoint_reaches_only_the_approver_protocol",
)


def _approver_operations_record() -> None:
    """The record tests as a detector (M6.3): BLOCKED, never passed, when they
    cannot run; KILLED when any fails."""
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *APPROVER_OPERATIONS_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) != len(APPROVER_OPERATIONS_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record tests did not all run")
        return
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if not failed:
        raise TaskError(f"BLOCKED: the record tests did not run: {result.stdout[-400:]}")
    raise TaskError(f"record test failed: {', '.join(failed)}")


def _approver_operations_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, cheapest first: the registry's route tests and
    unit tests and the endpoint's; the transport records; the protocol's; the
    client's; then the record tests."""
    return (
        MutationStage(
            "approver-authority",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "server::approver::",
                "state::workload_route::tests::approver::",
                "state::transport::",
            ),
        ),
        MutationStage(
            "approver-protocol",
            ("cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "--", "approverp::"),
        ),
        MutationStage(
            "approver-client",
            ("cargo", "test", "--locked", "-p", "direwolf-cli", "--bin", "direwolf"),
        ),
        MutationStage("approver-record", evidence=_approver_operations_record),
    )


def approver_operations_review(
    mutations: Sequence[tuple[str, str, str, str]] = APPROVER_OPERATIONS_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.3's mutation review, as M6.2's: see `_finding_review`."""
    return _finding_review(
        ("M6.3", "0081", "approver-operations-mutations", APPROVER_OPERATIONS_RECORD_SCHEMA),
        "approver operations",
        mutations,
        stages=_approver_operations_stages(),
        build=(
            "cargo",
            "build",
            "--locked",
            "-p",
            "dwk-proto",
            "-p",
            "dwkd-authority",
            "-p",
            "direwolf-cli",
        ),
        directory=APPROVER_OPERATIONS_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_approver_operations_mutations() -> None:
    """Weaken each guard of M6.3's approver operations and trusted client in
    turn (ADR-0081, Proposed); the tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-3-evidence/. Linux, local, and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the endpoint's tests need Linux; run it in WSL2")
    approver_operations_review()


# M6.3.1 (ADR-0082, Proposed): each guard of the request rate, the repetition
# fault and the grantor's revocation weakened in turn. The detectors are the
# M6.3.1 route tests (and M6.3's and M6.2's), the registry's and schema's unit
# tests, the endpoint's, the protocol's, the client's and the record tests;
# every mutant must be KILLED by a named failing test. Several are killed by
# the database's own refusal (schema 16) surfacing as a failed operation in a
# named test -- the defence in depth the ADR names, counted as such.
_M631_REGISTRY = "crates/dwkd-authority/src/state/approvals.rs"
_M631_SCHEMA = "crates/dwkd-authority/src/state/schema.rs"
APPROVAL_HARDENING_MUTATIONS = (
    # The request rate (§2).
    (
        "H01: the rate not checked",
        _M631_REGISTRY,
        "    if !within_rate(recent(work, &considered.run, now)?) {\n",
        "    if false {\n",
    ),
    (
        "H02: the rate's bound raised",
        _M631_REGISTRY,
        "pub(crate) const MAX_REQUESTS_PER_WINDOW: i64 = 16;",
        "pub(crate) const MAX_REQUESTS_PER_WINDOW: i64 = 32;",
    ),
    (
        "H03: the rate counted per binding",
        _M631_REGISTRY,
        '         WHERE run_id = ?1 AND requested_ms >= ?2 LIMIT ?3)",',
        "         WHERE run_id = ?1 AND requested_ms >= ?2 AND binding_sha256 = (SELECT \\\n"
        "         binding_sha256 FROM approval_request WHERE run_id = ?1 ORDER BY rowid DESC \\\n"
        '         LIMIT 1) LIMIT ?3)",',
    ),
    (
        "H04: an answered request frees its place in the window",
        _M631_REGISTRY,
        '         WHERE run_id = ?1 AND requested_ms >= ?2 LIMIT ?3)",',
        "         WHERE run_id = ?1 AND requested_ms >= ?2 AND state IN ('PENDING', \\\n"
        "         'EXPIRED') LIMIT ?3)\",",
    ),
    (
        "H05: an expired request frees its place in the window",
        _M631_REGISTRY,
        '         WHERE run_id = ?1 AND requested_ms >= ?2 LIMIT ?3)",',
        "         WHERE run_id = ?1 AND requested_ms >= ?2 AND state != 'EXPIRED' LIMIT ?3)\",",
    ),
    (
        "H06: the window a minute short",
        _M631_REGISTRY,
        "    now.saturating_sub(REQUEST_RATE_WINDOW_MS - 1)\n",
        "    now.saturating_sub(REQUEST_RATE_WINDOW_MS / 2)\n",
    ),
    # Repetition (§3-§5).
    (
        "H07: the third denial does not end its run",
        _M631_REGISTRY,
        "            if prior.saturating_add(1) >= MAX_DENIALS_PER_BINDING {\n",
        "            if prior.saturating_add(1) > MAX_DENIALS_PER_BINDING {\n",
    ),
    (
        "H08: another binding's denials counted",
        _M631_REGISTRY,
        '        "SELECT count(*) FROM approval_request WHERE run_id = ?1 '
        "AND binding_sha256 = ?2 \\\n"
        "         AND state = 'DENIED'\",",
        '        "SELECT count(*) FROM approval_request WHERE run_id = ?1 AND ?2 = ?2 \\\n'
        "         AND state = 'DENIED'\",",
    ),
    (
        "H09: the fault ends another run",
        _M631_REGISTRY,
        "\"UPDATE run SET state = 'REAPED', ended_ms = ?2 WHERE run_id = ?1 "
        "AND state = 'ACTIVE'\",",
        "\"UPDATE run SET state = 'REAPED', ended_ms = ?2 WHERE run_id != ?1 "
        "AND state = 'ACTIVE'\",",
    ),
    (
        "H10: the fault not recorded",
        _M631_REGISTRY,
        "         VALUES (?1, 'REPETITION', ?2, ?3, ?4, ?5)\",",
        "         SELECT ?1, 'REPETITION', ?2, ?3, ?4, ?5 WHERE 0\",",
    ),
    (
        "H11: the fault recorded without its denial",
        _M631_REGISTRY,
        "    deny(work, request, pending, approver, now)?;\n"
        "    work.shared.crash(CrashPoint::ApprovalBeforeFault)?;\n",
        "    work.shared.crash(CrashPoint::ApprovalBeforeFault)?;\n",
    ),
    (
        "H12: the fault made without its ending section",
        _M631_REGISTRY,
        "                ending_held(ending, \"a binding's last denial outside an "
        'ending section")?;\n',
        "                let _ = ending;\n",
    ),
    (
        "H13: a denial enters no ending section",
        _M631_REGISTRY,
        "            decision: approverp::Verdict::Deny,\n            ..\n        } | ",
        "            decision: approverp::Verdict::Approve,\n            ..\n        } | ",
    ),
    (
        "H14: the database lets a third denial leave its run active",
        _M631_SCHEMA,
        "AND d.state = 'DENIED') >= 2\n",
        "AND d.state = 'DENIED') >= 3\n",
    ),
    (
        "H15: the database counts an expiry as a denial",
        _M631_SCHEMA,
        "AND d.state = 'DENIED') >= 2\n",
        "AND d.state IN ('DENIED', 'EXPIRED')) >= 2\n",
    ),
    (
        "H16: the database lets a fault be rewritten",
        _M631_SCHEMA,
        "CREATE TRIGGER run_fault_no_update BEFORE UPDATE ON run_fault\n",
        "CREATE TRIGGER run_fault_no_update BEFORE UPDATE OF run_id ON run_fault\n",
    ),
    # Revocation (§6-§10).
    (
        "H17: another approver revokes",
        _M631_REGISTRY,
        "    if revoker != grantor {\n",
        "    if false {\n",
    ),
    (
        "H18: the revoker taken to be the grantor",
        _M631_REGISTRY,
        "    let revoker = revoker.subject().storage_key();\n",
        "    let revoker = grantor.clone();\n",
    ),
    (
        "H19: the approval's echo not compared",
        _M631_REGISTRY,
        "    if approval_echo != approval {\n",
        "    if false {\n",
    ),
    (
        "H20: the revocation's binding echo not compared",
        _M631_REGISTRY,
        "    if binding_echo != hash {\n        return Ok(Err(RevokeRefused::BindingMismatch));\n",
        "    if false {\n        return Ok(Err(RevokeRefused::BindingMismatch));\n",
    ),
    (
        "H21: an ended approval revoked again",
        _M631_REGISTRY,
        '    if state != "OPEN" {\n',
        "    if false {\n",
    ),
    (
        "H22: an approval past its life revoked",
        _M631_REGISTRY,
        "    if now >= not_after {\n        expire(work, &approval, now)?;\n",
        "    if false {\n        expire(work, &approval, now)?;\n",
    ),
    (
        "H23: a revocation made without its ending section",
        _M631_REGISTRY,
        '    ending_held(ending, "a revocation outside an ending section")?;\n',
        "    let _ = ending;\n",
    ),
    (
        "H24: a revocation enters no ending section",
        _M631_REGISTRY,
        "        } | approverp::Request::Revoke { .. }\n",
        "        } | approverp::Request::List\n",
    ),
    (
        "H25: a revocation refunds the uses spent",
        _M631_REGISTRY,
        "\"UPDATE approval SET ended_reason = 'REVOKED_BY_GRANTOR', state = 'REVOKED', \\\n",
        "\"UPDATE approval SET uses = 0, ended_reason = 'REVOKED_BY_GRANTOR', "
        "state = 'REVOKED', \\\n",
    ),
    (
        "H26: the endpoint records a revocation as a decision",
        "crates/dwkd-authority/src/server/approver.rs",
        "        Request::Revoke { .. } => ApproverKind::Revoke,\n",
        "        Request::Revoke { .. } => ApproverKind::Decide,\n",
    ),
    (
        "H27: a revoked answer over its limit accepted",
        "crates/dwk-proto/src/approverp.rs",
        "                if revoked.uses.get() > revoked.max_uses.get() {\n",
        "                if false {\n",
    ),
    (
        "H28: the client revokes on any line",
        "crates/direwolf-cli/src/approve/mod.rs",
        '    !code.is_empty() && line == format!("revoke {code}")\n',
        "    !code.is_empty()\n",
    ),
    (
        "H29: the client offers an ended approval for revocation",
        "crates/direwolf-cli/src/approve/mod.rs",
        "    if approval.state != ApprovalState::Open {\n",
        "    if false {\n",
    ),
)
APPROVAL_HARDENING_EQUIVALENT = (
    (
        "E1: the revocation's audit names the grantor as the revoker",
        "only the grantor can revoke (H17's guard): the revoker the kernel reported and the "
        "approval's stored approver are the same principal whenever a revocation is recorded, "
        "so naming either in the record writes the same value",
    ),
    (
        "E2: the rate's and the denials' indexes dropped",
        "the indexes bound the two fatigue queries' cost, not their answers: every query reads "
        "the same rows with or without them, so no test can observe the change -- the schema's "
        "own exact-shape check (verify_exact) is what refuses a store without them",
    ),
    (
        "E3: the rate read on the host's clock rather than the registry's",
        "the window has no upper bound and the registry's clock is never below the host's: a "
        "host clock behind the mark moves the window's start earlier and counts more requests, "
        "never fewer, so the allowance is never enlarged -- only a later request's instant "
        "and expiry read the floor, and those are guarded by M6.2's clock mutants",
    ),
    (
        "E4: `request`'s Declined check removed",
        "the denial that is a binding's third ends its run in the same transaction (H07), and a "
        "launch of an ended run is refused before the registry is asked; the check is a second "
        "line behind the fault, reachable by no path the store allows",
    ),
)
APPROVAL_HARDENING_EVIDENCE_DIR = ROOT / "target" / "m6-3-1-evidence"
APPROVAL_HARDENING_RECORD_SCHEMA = "direwolf.m6-3-1.mutation-review"
APPROVAL_HARDENING_RECORD_TESTS = (
    "tests/architecture/test_m6_3_1_approval_hardening.py"
    "::test_a_fault_ends_the_run_before_its_denial_and_records_after_it",
    "tests/architecture/test_m6_3_1_approval_hardening.py"
    "::test_serve_approver_enters_the_ending_section_before_its_transaction",
)


def _approval_hardening_record() -> None:
    """The record tests as a detector (M6.3.1): BLOCKED, never passed, when
    they cannot run; KILLED when any fails."""
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *APPROVAL_HARDENING_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) != len(APPROVAL_HARDENING_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record tests did not all run")
        return
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if not failed:
        raise TaskError(f"BLOCKED: the record tests did not run: {result.stdout[-400:]}")
    raise TaskError(f"record test failed: {', '.join(failed)}")


def _approval_hardening_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, cheapest first: the registry's, schema's and
    gate's unit tests and the M6.3.1, M6.3 and M6.2 route tests; the
    endpoint's; the protocol's; the client's; then the record tests."""
    return (
        MutationStage(
            "hardening-authority",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "state::approvals::",
                "state::schema::",
                "state::gate::",
                "server::approver::",
                "state::workload_route::tests::hardening::",
                "state::workload_route::tests::approver::",
                "state::workload_route::tests::approval::",
            ),
        ),
        MutationStage(
            "hardening-protocol",
            ("cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "--", "approverp::"),
        ),
        MutationStage(
            "hardening-client",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "direwolf-cli",
                "--bin",
                "direwolf",
                "--",
                "approve::",
            ),
        ),
        MutationStage("hardening-record", evidence=_approval_hardening_record),
    )


def approval_hardening_review(
    mutations: Sequence[tuple[str, str, str, str]] = APPROVAL_HARDENING_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.3.1's mutation review, as M6.3's: see `_finding_review`."""
    return _finding_review(
        ("M6.3.1", "0082", "approval-hardening-mutations", APPROVAL_HARDENING_RECORD_SCHEMA),
        "approval hardening",
        mutations,
        stages=_approval_hardening_stages(),
        build=(
            "cargo",
            "build",
            "--locked",
            "-p",
            "dwk-proto",
            "-p",
            "dwkd-authority",
            "-p",
            "direwolf-cli",
        ),
        directory=APPROVAL_HARDENING_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_approval_hardening_mutations() -> None:
    """Weaken each guard of M6.3.1's request rate, repetition fault and
    grantor's revocation in turn (ADR-0082, Proposed); the tests must catch
    every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-3-1-evidence/. Linux, local, and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the route tests need Linux; run it in WSL2")
    approval_hardening_review()


# M6.3.2 (ADR-0083, Proposed): the authority's orderly stop. One
# SHUTDOWN-EVIDENCE line per case, printed after its assertions, at its level:
# `component` (the worker, its gate and limiter, and the server's own stop,
# `settle`, on a real authority and store -- the queue's order chosen, never
# raced), `in-process` (the approver endpoint and the evidence harness's door
# on real sockets, stopped by that same `settle`) or `real-process` (the
# released `dwkd-authority serve` and the operating system's signals). Each
# carries the stop it shows: `complete`, `incomplete` (a stop reported as not
# complete), `poisoned` (a poisoned store, nothing drained) or `killed` (SIGKILL,
# no stop at all). Each case once, at its level, with its stop.
SHUTDOWN_PREFIX = "SHUTDOWN-EVIDENCE "
SHUTDOWN_SUITE = "authority-shutdown"
SHUTDOWN_COMPONENT_FILTERS = (
    "server::worker::stop_tests::",
    "state::workload_route::tests::m6_3_2_",
)
SHUTDOWN_COMPONENT_TESTS = 14
SHUTDOWN_PROCESS_TESTS = 6
SHUTDOWN_CASES: dict[str, str] = {
    **dict.fromkeys(
        (
            # The worker's two cut-offs (ADR-0083 §2-§4).
            "queued-event-written",
            "no-suppression-no-final-count",
            "multiple-queued-events",
            "rate-limit-holds-during-drain",
            "final-count-per-pending-class",
            "no-double-count",
            "cutoff-refuses-dispatch",
            "cutoff-refuses-approver-request",
            "cutoff-refuses-holder",
            "cutoff-refuses-harness-work",
            "event-behind-authority-work-written",
            "job-in-hand-completes",
            "poison-during-drain-fail-closed",
            "event-after-finish-not-complete",
            # The server's own stop, its worker held in a job (§5-§6).
            "held-worker-queued-event-written",
            "event-after-audit-cutoff-refused",
            "queue-full-stop-completes",
            "blocked-producer-released",
            "deadline-expired-reported-incomplete",
            "unwritten-record-not-complete",
            # A parked launch at the stop (ADR-0052 §8, unchanged).
            "parked-launch-dropped-unknown",
        ),
        "component",
    ),
    **dict.fromkeys(
        (
            "approver-refusals-written-at-stop",
            "approver-endpoint-quiescent",
            "runtime-violations-each-accounted",
            "runtime-socket-removed",
            "stop-with-non-reading-peer-bounded",
            "stop-with-partial-frame-bounded",
        ),
        "in-process",
    ),
    **dict.fromkeys(
        (
            "sigterm-exit-0",
            "sigterm-queued-records-written",
            "sigterm-final-counts-both-endpoints",
            "sigterm-sockets-removed",
            "sigterm-chain-verified",
            "restart-after-orderly-stop",
            "sigint-exit-0",
            "sigterm-under-backpressure-bounded",
            "sigkill-not-drained",
        ),
        "real-process",
    ),
}
# The stop each case shows; every other case's is `complete`. A `killed`
# process is never an orderly stop, and only a real process can be killed.
SHUTDOWN_STOPS: dict[str, str] = {
    **dict.fromkeys(SHUTDOWN_CASES, "complete"),
    "poison-during-drain-fail-closed": "poisoned",
    "event-after-finish-not-complete": "incomplete",
    "deadline-expired-reported-incomplete": "incomplete",
    "unwritten-record-not-complete": "incomplete",
    "sigkill-not-drained": "killed",
}


def require_shutdown_evidence(component: str, process: str) -> list[dict[str, object]]:
    """M6.3.2's evidence, judged strictly: the component run exactly its 13
    tests and the real-process run its 6, all passing (no zero-test filter,
    nothing ignored or skipped); every case once, at its level -- a
    component or in-process case is never labelled a real process -- and with
    the stop it shows: a case whose stop is not complete is never reported
    complete, and only a real process is ever `killed`."""
    require_suite_count(component, "shutdown component", SHUTDOWN_COMPONENT_TESTS)
    require_suite_count(process, "shutdown real-process", SHUTDOWN_PROCESS_TESTS)
    records = require_approver_cases(
        component + "\n" + process,
        prefix=SHUTDOWN_PREFIX,
        suite=SHUTDOWN_SUITE,
        cases=SHUTDOWN_CASES,
    )
    for record in records:
        case = str(record["case"])
        stop = record.get("stop")
        if stop != SHUTDOWN_STOPS[case]:
            raise TaskError(
                f"shutdown evidence: {case} reports the stop {stop!r}, not {SHUTDOWN_STOPS[case]!r}"
            )
        if stop == "killed" and record.get("level") != "real-process":
            raise TaskError(f"shutdown evidence: {case} is a killed process but not a real one")
    return records


def task_authority_shutdown_evidence() -> None:
    """M6.3.2's evidence (ADR-0083, Proposed): the worker's cut-offs and the
    server's orderly stop on a real authority and store; the approver
    endpoint and the evidence harness's door on real sockets; the released
    `serve` under SIGTERM, SIGINT and SIGKILL. Every case once, at its level,
    with the stop it shows. Linux: the server is Linux's.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the server is Linux's; run it in WSL2")
    component = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "--nocapture",
        *SHUTDOWN_COMPONENT_FILTERS,
    )
    process = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "transport_shutdown",
        "--",
        "--nocapture",
    )
    records = require_shutdown_evidence(component, process)
    levels: dict[str, int] = {}
    stops: dict[str, int] = {}
    for record in records:
        levels[str(record["level"])] = levels.get(str(record["level"]), 0) + 1
        stops[str(record["stop"])] = stops.get(str(record["stop"]), 0) + 1
    print(
        f"orderly stop: {len(records)} cases in {SHUTDOWN_COMPONENT_TESTS} + "
        f"{SHUTDOWN_PROCESS_TESTS} tests, each once ("
        + ", ".join(f"{level} {n}" for level, n in sorted(levels.items()))
        + "; stops "
        + ", ".join(f"{stop} {n}" for stop, n in sorted(stops.items()))
        + ")"
    )


# M6.3.2 (ADR-0083, Proposed): each guard of the orderly stop weakened in
# turn -- the worker's two cut-offs, the audit gate, the final count, the
# stop's order and deadline, both accept loops, the signal thread, the exit
# status, the sockets, the parked launches -- and PR #34's two transport
# guards (the write deadline; connections served apart). Every mutant must be
# KILLED by a named failing test; every file restored byte-identically.
_M632_WORKER = "crates/dwkd-authority/src/server/worker.rs"
_M632_SERVER = "crates/dwkd-authority/src/server/mod.rs"
SHUTDOWN_MUTATIONS = (
    (
        "S01: the worker returns at the stop, its queue undrained (M6.3.1 §23's order)",
        _M632_WORKER,
        "            if self.shutdown.poisoned() {\n"
        "                return self.ended(false, &parked);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "\n"
        "    /// [`Job::Finish`]: every transport event the audit gate admitted was\n",
        "            if self.shutdown.stopping() {\n"
        "                return self.ended(false, &parked);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "\n"
        "    /// [`Job::Finish`]: every transport event the audit gate admitted was\n",
    ),
    (
        "S02: authority work still begun after the stop",
        _M632_WORKER,
        "                Ok(job) if self.shutdown.stopping() && "
        "!matches!(job, Job::Audit(_)) => {\n",
        "                Ok(job) if false && !matches!(job, Job::Audit(_)) => {\n",
    ),
    (
        "S03: transport events refused at the authority cut-off too",
        _M632_WORKER,
        "                Ok(job) if self.shutdown.stopping() && "
        "!matches!(job, Job::Audit(_)) => {\n",
        "                Ok(job) if self.shutdown.stopping() => {\n",
    ),
    (
        "S04: the final counts never written",
        _M632_WORKER,
        "            for summary in self.limiter.finish() {\n",
        "            for summary in Vec::<TransportEvent>::new() {\n",
    ),
    (
        "S05: a final count not cleared, so handed out twice",
        _M632_WORKER,
        "                let count = core::mem::take(&mut bucket.suppressed);\n",
        "                let count = bucket.suppressed;\n",
    ),
    (
        "S06: the rate limit lifted while the worker drains",
        _M632_WORKER,
        "                    if admission.write {\n",
        "                    if admission.write || self.shutdown.stopping() {\n",
    ),
    (
        "S07: a final count for a class that withheld nothing",
        _M632_WORKER,
        "                (count > 0).then_some(TransportEvent::FinalSuppressed {\n",
        "                Some(TransportEvent::FinalSuppressed {\n",
    ),
    (
        "S08: a final count not marked final",
        "crates/dwkd-authority/src/state/transport.rs",
        '                    .int("count", count)\n                    .text("window", "final"),\n',
        '                    .int("count", count),\n',
    ),
    (
        "S09: the audit gate admits after it closes",
        _M632_WORKER,
        "        if self.closed.load(Ordering::SeqCst) {\n",
        "        if false {\n",
    ),
    (
        "S10: closing the gate does not wait for senders in it",
        _M632_WORKER,
        "        while self.in_flight.load(Ordering::SeqCst) != 0 {\n",
        "        while false {\n",
    ),
    (
        "S11: Finish queued before the audit gate closes",
        _M632_SERVER,
        "    let audit_closed = handle.close_audit(deadline);\n"
        "    let queued = handle.finish(deadline);\n",
        "    let queued = handle.finish(deadline);\n"
        "    let audit_closed = handle.close_audit(deadline);\n",
    ),
    (
        "S12: the stop does not wake the accept loops",
        _M632_SERVER,
        "    for socket in sockets {\n"
        "        let _ = std::os::unix::net::UnixStream::connect(socket);\n"
        "    }\n",
        "    let _ = sockets;\n",
    ),
    (
        "S13: the runtime endpoint's accept loop ignores the stop",
        _M632_SERVER,
        "    for incoming in listener.incoming() {\n        if shutdown.stopping() {\n",
        "    for incoming in listener.incoming() {\n        if false {\n",
    ),
    (
        "S14: the approver endpoint's accept loop ignores the stop",
        "crates/dwkd-authority/src/server/approver.rs",
        "        if shutdown.stopping() {\n            return;\n        }\n",
        "        if false {\n            return;\n        }\n",
    ),
    (
        "S15: a poisoned store drains on",
        _M632_WORKER,
        "        self.reason().is_some()\n",
        "        false\n",
    ),
    (
        "S16: a stop with an unwritten record reported complete",
        _M632_SERVER,
        "        self.acceptors_ended && self.audit_closed && self.worker_finished && "
        "self.unwritten == 0\n",
        "        self.acceptors_ended && self.audit_closed && self.worker_finished\n",
    ),
    (
        "S17: the stop waits past its deadline for the worker",
        _M632_WORKER,
        "        let ended = self.done.recv_timeout(left).ok()?;\n",
        "        let ended = self.done.recv().ok()?;\n",
    ),
    (
        "S18: the stop waits for every parked launch to end",
        _M632_WORKER,
        "                Ok(Job::Finish) => return self.finish(queue, &parked),\n",
        "                Ok(Job::Finish) => {\n"
        "                    while !parked.is_empty() {\n"
        "                        self.collect(&mut parked);\n"
        "                        std::thread::sleep(TICK);\n"
        "                    }\n"
        "                    return self.finish(queue, &parked);\n"
        "                }\n",
    ),
    (
        "S19: the runtime endpoint's socket left behind",
        _M632_SERVER,
        "    drop(bound);\n    let deadline = shutdown.deadline(STOP_DEADLINE);\n",
        "    std::mem::forget(bound);\n    let deadline = shutdown.deadline(STOP_DEADLINE);\n",
    ),
    (
        "S20: the response write deadline raised to an hour (PR #34)",
        "crates/dwkd-authority/src/server/connection.rs",
        "            write: Duration::from_secs(5),\n",
        "            write: Duration::from_secs(3600),\n",
    ),
    (
        "S21: connections served one at a time (PR #34)",
        "crates/dwkd-authority/src/server/connection.rs",
        "    fn run(&self, stream: &mut UnixStream, limits: Limits) {\n"
        "        let accepted = Instant::now();\n",
        "    fn run(&self, stream: &mut UnixStream, limits: Limits) {\n"
        "        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());\n"
        "        let _one = ONE.lock();\n"
        "        let accepted = Instant::now();\n",
    ),
    (
        "S22: the signal thread never asks the server to stop",
        "crates/dwkd-authority/src/server/signals.rs",
        "                shutdown.request_stop();\n",
        "                let _ = &shutdown;\n",
    ),
    (
        "S23: SIGTERM not blocked: it ends the process where it stands",
        "crates/dwkd-authority/src/server/signals.rs",
        "    signals.add(Signal::SIGTERM);\n",
        "",
    ),
    (
        "S24: an incomplete stop exits 0",
        "crates/dwkd-authority/src/main.rs",
        "        Stopped::Requested(report) if report.complete() => (\n",
        "        Stopped::Requested(report) if true => (\n",
    ),
    (
        "S25: a sender looks at the gate before it is counted in it",
        _M632_WORKER,
        "        self.in_flight.fetch_add(1, Ordering::SeqCst);\n"
        "        let passing = Passing(self);\n"
        "        if self.closed.load(Ordering::SeqCst) {\n"
        "            self.late.fetch_add(1, Ordering::SeqCst);\n"
        "            return None;\n"
        "        }\n"
        "        Some(passing)\n",
        "        if self.closed.load(Ordering::SeqCst) {\n"
        "            self.late.fetch_add(1, Ordering::SeqCst);\n"
        "            return None;\n"
        "        }\n"
        "        self.in_flight.fetch_add(1, Ordering::SeqCst);\n"
        "        let passing = Passing(self);\n"
        "        Some(passing)\n",
    ),
    (
        "S26: the evidence parser takes a mislabelled stop",
        "scripts/dw.py",
        "        if stop != SHUTDOWN_STOPS[case]:\n",
        "        if False:\n",
    ),
    (
        "S27: the evidence parser takes a suite that ran no test",
        "scripts/dw.py",
        '    require_suite_count(component, "shutdown component", SHUTDOWN_COMPONENT_TESTS)\n',
        "",
    ),
    (
        "S28: the stop's deadline counted from when it was reached, not asked for",
        _M632_WORKER,
        "        *self.since.get_or_init(Instant::now) + limit\n",
        "        Instant::now() + limit\n",
    ),
)
SHUTDOWN_EVIDENCE_DIR = ROOT / "target" / "m6-3-2-evidence"
SHUTDOWN_RECORD_SCHEMA = "direwolf.m6-3-2.mutation-review"
SHUTDOWN_RECORD_TESTS = (
    "tests/architecture/test_m6_3_2_shutdown.py::test_a_sender_is_counted_before_it_looks",
    "tests/architecture/test_m6_3_2_shutdown.py::test_the_parser_refuses_every_false_report",
)


def _shutdown_record() -> None:
    """The record tests as a detector (M6.3.2): BLOCKED, never passed, when
    they cannot run; KILLED when any fails."""
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *SHUTDOWN_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) < len(SHUTDOWN_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record tests did not all run")
        return
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if not failed:
        raise TaskError(f"BLOCKED: the record tests did not run: {result.stdout[-400:]}")
    raise TaskError(f"record test failed: {', '.join(failed)}")


def _shutdown_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, cheapest first: the worker's, the signal
    thread's and the transport record's unit tests with the stop's component
    and route tests; the binary's exit status; the real process under its
    signals; PR #34's stress suite; then the record tests."""
    return (
        MutationStage(
            "shutdown-authority",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "server::worker::",
                "server::signals::",
                "state::transport::",
                "state::workload_route::tests::m6_3_2_",
            ),
        ),
        MutationStage(
            "shutdown-binary",
            ("cargo", "test", "--locked", "-p", "dwkd-authority", "--bin", "dwkd-authority"),
        ),
        MutationStage(
            "shutdown-process",
            ("cargo", "test", "--locked", "-p", "dwkd-authority", "--test", "transport_shutdown"),
        ),
        MutationStage(
            "shutdown-stress",
            ("cargo", "test", "--locked", "-p", "dwkd-authority", "--test", "transport_stress"),
        ),
        MutationStage("shutdown-record", evidence=_shutdown_record),
    )


def shutdown_review(
    mutations: Sequence[tuple[str, str, str, str]] = SHUTDOWN_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.3.2's mutation review, as M6.3.1's: see `_finding_review`."""
    return _finding_review(
        ("M6.3.2", "0083", "authority-shutdown-mutations", SHUTDOWN_RECORD_SCHEMA),
        "orderly stop",
        mutations,
        stages=_shutdown_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-authority"),
        directory=SHUTDOWN_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_authority_shutdown_mutations() -> None:
    """Weaken each guard of M6.3.2's orderly stop in turn (ADR-0083,
    Proposed), and PR #34's two transport guards; the tests must catch every
    one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-3-2-evidence/. Linux, local, and never run beside another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the server is Linux's; run it in WSL2")
    shutdown_review()


# M6.4 (ADR-0084, Proposed): standing grants. The creation of any standing
# grant is an A2 act (ADR-0078 §1) and no build has a presence verifier, so a
# shipped authority refuses every creation and has no grant to honour; what
# M6.4 builds is the registry, its bounded predicates, its limits, life and
# conditions, the activation fence, the grantor's revocation, and the use
# written with its intent -- exercised in test builds through a presence
# fixture compiled into them alone. One GRANT-EVIDENCE line per case, printed
# after its assertions, at its level: `component` (a type, a function, or the
# registry's operation on a real authority and store), `structural` (a
# property of every value a caller can build, or of a stored row no verifier
# made), `end-to-end-fake-broker` (a launch through the real workload route --
# the decision, the intent and the use in one transaction -- on a real
# authority and store, the fake broker running nothing) or `isolated-positive`
# (a creation, which exists only in test builds, through the presence
# fixture). Each case once, at its level, in exactly its tests.
GRANT_EVIDENCE_PREFIX = "GRANT-EVIDENCE "
GRANT_EVIDENCE_SUITE = "authority-standing-grant"
GRANT_EVIDENCE_FILTERS = (
    "state::grants::",
    "policy::grant_tests::",
    "state::workload_route::tests::grant::",
)
# The crash children are `#[ignore]`d tests of the route suite; the task
# filters them out, so the suite's count is its own tests alone.
GRANT_EVIDENCE_SKIPS = ("m6_4_crash_child", "m6_4_recovery_child")
GRANT_EVIDENCE_TESTS = 37
GRANT_EVIDENCE_CASES: dict[str, str] = {
    **dict.fromkeys(
        (
            # The policy evaluator's half (policy/grant_tests.rs).
            "cover-only-its-action-and-rule",
            "phase-one-grant-free",
            "provisional-phase-one",
            "egress-ceiling-preserved",
            # The registry's types and functions (state/grants_tests.rs).
            "exec-exact-vector-membership",
            "exec-shape-bounded",
            "predicate-canonical-domain",
            "environment-bound",
            "path-set-identity-membership",
            "host-and-methods-membership",
            "credential-use-membership",
            "creatable-kinds",
            "use-limits-checked",
            "ninety-day-cap",
            "daily-window",
            "taint-and-origin-conditions",
            # The registry's operations (state/grant_route_tests.rs).
            "revocation-section-and-life",
            "database-refusals",
            "database-sequence-day-and-one-authority",
        ),
        "component",
    ),
    **dict.fromkeys(
        (
            "unattended-denial-without-grant",
            "stored-a2-label-not-evidence",
        ),
        "structural",
    ),
    **dict.fromkeys(
        (
            "unattended-denied-without-grant",
            "use-with-intent-until-total",
            "exact-vectors-only",
            "principal-profile-isolation",
            "taint-condition",
            "daily-and-total-limits",
            "expiry-boundary",
            "policy-activation-fence",
            "grantor-revocation",
            "ordinary-a1-approval-preserved",
            "revocation-use-race",
            "concurrent-total",
            "no-composite-authority",
        ),
        "end-to-end-fake-broker",
    ),
    **dict.fromkeys(
        (
            "creation-provenance",
            "endpoint-create-refused-list-own",
        ),
        "isolated-positive",
    ),
}
# The runtime's door (ADR-0084 §12-§13): no DWKP operation creates, lists or
# revokes a grant, no member of a DWKP message claims one, and the approver
# protocol's grant frames are not DWKP. One test on the production server,
# every case contained.
GRANT_DWKP_TEST = "linux::a_runtime_cannot_create_claim_or_spend_a_standing_grant_on_the_wire"
GRANT_DWKP_CLAIMS = (
    "standing_grant",
    "grant_id",
    "grant_cover",
    "assurance",
    "verified_presence",
    "presence",
    "beneficiary",
    "remembered_approval",
    "permission_mode",
)
GRANT_DWKP_CASES = (
    "grant-create-operation",
    "grant-revoke-operation",
    "grant-list-operation",
    "approver-grant-create-operation",
    *(
        f"grant-claim-{field}-in-{placement}"
        for field in GRANT_DWKP_CLAIMS
        for placement in ("envelope", "payload")
    ),
    "approverp-grant-create-on-dwkp",
    "approverp-grant-list-on-dwkp",
)


def task_standing_grant_evidence() -> None:
    """M6.4's evidence (ADR-0084, Proposed): every case of the standing-grant
    suites once, at its level, in exactly their tests, and the runtime's DWKP
    door refusing every grant operation and claim. Linux: the route tests
    and the server are Linux's. The four identities are
    `approver-operations-evidence`'s hosted half; the crash windows are
    `standing-grant-crash-evidence`'s.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the route tests are Linux's; run it in WSL2")
    skips = [arg for name in GRANT_EVIDENCE_SKIPS for arg in ("--skip", name)]
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "--nocapture",
        *GRANT_EVIDENCE_FILTERS,
        *skips,
    )
    require_suite_count(output, "standing grant", GRANT_EVIDENCE_TESTS)
    records = require_approver_cases(
        output,
        prefix=GRANT_EVIDENCE_PREFIX,
        suite=GRANT_EVIDENCE_SUITE,
        cases=GRANT_EVIDENCE_CASES,
    )
    levels: dict[str, int] = {}
    for record in records:
        level = str(record["level"])
        levels[level] = levels.get(level, 0) + 1
    print(
        f"standing grants: {len(records)} cases in {GRANT_EVIDENCE_TESTS} tests, each once ("
        + ", ".join(f"{level} {n}" for level, n in sorted(levels.items()))
        + ")"
    )
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "transport_hostile",
        "--",
        "--exact",
        "--nocapture",
        GRANT_DWKP_TEST,
    )
    require_suite_count(output, "standing grant DWKP", 1)
    require_contained_cases(output, "standing-grant-dwkp", GRANT_DWKP_CASES, "standing grant DWKP")
    print(f"standing grant DWKP: 1 test, {len(GRANT_DWKP_CASES)} cases contained")


# M6.4: real-process crash evidence for the standing-grant registry, by
# M6.2.1's supervisor (`run_approval_crash_case`) with the grant children: a
# creation, a use with its intent, the grantor's revocation, the activation
# fence and the schema-17 migration, each killed with SIGKILL at its window
# and recovered by another process. A process kill is not a power loss.
GRANT_CRASH_PREFIX = "GRANT-CRASH-EVIDENCE "
GRANT_CRASH_SUITE = "authority-standing-grant-crash"
GRANT_CRASH_CHILD = "state::workload_route::tests::grant::m6_4_crash_child"
GRANT_RECOVERY_CHILD = "state::workload_route::tests::grant::m6_4_recovery_child"
GRANT_CRASH_EVIDENCE_DIR = ROOT / "target" / "m6-4-evidence" / "crash"
# (case, scenario, point letter, durable): the Rust table's, in its order.
GRANT_CRASH_CASES: tuple[tuple[str, str, str, bool], ...] = (
    ("create-before-insert", "create", "M", False),
    ("create-before-commit", "create", "B", False),
    ("create-after-commit", "create", "C", True),
    ("create-mid-audit-record", "create", "D", True),
    ("create-audit-synced-not-marked", "create", "F", True),
    ("use-after-intent-before-use", "use", "N", False),
    ("use-before-commit", "use", "B", False),
    ("use-after-commit", "use", "C", True),
    ("use-mid-audit-record", "use", "D", True),
    ("use-before-dispatch", "use", "q", True),
    ("revoke-before-end", "revoke", "O", False),
    ("revoke-before-commit", "revoke", "B", False),
    ("revoke-after-commit", "revoke", "C", True),
    ("revoke-answer-lost", "revoke", "G", True),
    ("fence-before-end", "fence", "P", False),
    ("fence-before-commit", "fence", "B", False),
    ("fence-after-commit", "fence", "C", True),
    ("migration-before-transaction", "migration", "y", False),
    ("migration-before-commit", "migration", "H", False),
    ("migration-after-commit", "migration", "I", True),
)
# The store's schema since M6.5.1 (ADR-0085, Proposed); a migration case's
# left before its commit (16).
GRANT_CRASH_SCHEMA = 19


def grant_crash_expected(case: tuple[str, str, str, bool]) -> dict[str, object]:
    """Every field a grant case's recovery line must carry: what the crash
    left -- grants, uses, intents, the grant's state -- and the grant's state
    after the recovery's own invariants."""
    name, scenario, point, durable = case
    d = int(durable)
    opened = "OPEN" if durable else "none"
    revoked = "REVOKED" if durable else "OPEN"
    fenced = "POLICY_INVALIDATED" if durable else "OPEN"
    grants, uses, intents, left, after = {
        "create": (d, 0, 0, opened, opened),
        "use": (1, d, d, "OPEN", "OPEN"),
        "revoke": (1, 0, 0, revoked, revoked),
        "fence": (1, 0, 0, fenced, "POLICY_INVALIDATED"),
        "migration": (0, 0, 0, "none", "none"),
    }[scenario]
    return {
        "suite": GRANT_CRASH_SUITE,
        "case": name,
        "point": point,
        "durable": durable,
        "version": GRANT_CRASH_SCHEMA if scenario != "migration" or durable else 16,
        "grants": grants,
        "uses": uses,
        "intents": intents,
        "left": left,
        "after": after,
        "audit": "verified",
        "count": 1,
    }


def judge_grant_crash_recovery(
    case: tuple[str, str, str, bool], returncode: int | None, output: str
) -> dict[str, object]:
    """M6.2.1's judgement of a recovery, on the grant children's line."""
    return judge_crash_recovery(
        case, returncode, output, prefix=GRANT_CRASH_PREFIX, expected=grant_crash_expected
    )


def task_standing_grant_crash_evidence() -> None:
    """M6.4's real-process crash evidence (ADR-0084, Proposed): every grant
    case's child killed at its window by this process, and recovered by
    another. Linux: the children are the Linux unit-test build's. The record
    is target/m6-4-evidence/crash/record.json.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the crash children are Linux unit tests; run it in WSL2")
    executable = select_unit_test_executable(
        _cargo_json("test", "--locked", "-p", "dwkd-authority", "--lib", "--no-run")
    )
    children = (GRANT_CRASH_CHILD, GRANT_RECOVERY_CHILD)
    listing = subprocess.run(
        [str(executable), "--list", "--ignored"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    require_crash_children(listing, children)
    base = GRANT_CRASH_EVIDENCE_DIR / "cases"
    shutil.rmtree(base, ignore_errors=True)
    records = []
    for case in GRANT_CRASH_CASES:
        record = run_approval_crash_case(
            executable, case, base, children=children, judge=judge_grant_crash_recovery
        )
        print(f"GRANT-CRASH {json.dumps(record, sort_keys=True)}", flush=True)
        records.append(record)
        shutil.rmtree(base / case[0], ignore_errors=True)
    (GRANT_CRASH_EVIDENCE_DIR / "record.json").write_text(
        json.dumps({"executable": str(executable), "cases": records}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(
        f"standing grant crash evidence: {len(records)} cases, each a real process killed "
        "at its window by this supervisor and recovered by another"
    )


# M6.4: no release artifact holds the standing grants' test-only seams -- the
# presence fixture's module and types, the creation and the attachment, the
# cover's constructor and the context's builder, the crash children -- by
# M6.2.1's scan (compiled symbols and string literals, never a bare name),
# each trace first found in the unit-test executable. What a release must
# show for its scan to count: the registry's compiled code (M6.2.1's symbol
# control), the predicate's schema and the shipped `consume`'s refusal in the
# release daemon, and the approver protocol's `grant.create` spoken by both
# the daemon and the trusted client.
GRANT_TEST_SYMBOLS: tuple[str, ...] = (
    "grant_match",
    "PresenceFixture",
    "VerifiedPresence",
    "attach_presence_fixture",
    "create_standing_grant",
    "from_verified_grant",
    "with_standing_grant",
    "m6_4_crash_child",
    "m6_4_recovery_child",
)
GRANT_TEST_LITERALS: tuple[bytes, ...] = (
    b"direwolf.test.standing_grant.presence.v1",
    GRANT_CRASH_CHILD.encode(),
    GRANT_RECOVERY_CHILD.encode(),
)
GRANT_RELEASE_LITERAL_CONTROLS: tuple[bytes, ...] = (
    b"direwolf.standing_grant.predicate.v1",
    b"a standing grant cannot be spent in a shipped build",
)
GRANT_RELEASE_PROTOCOL_CONTROL = b"grant.create"


def grant_test_seams() -> tuple[bytes, ...]:
    """Every trace the standing grants' separation scan looks for."""
    return (*(_symbol(name) for name in GRANT_TEST_SYMBOLS), *GRANT_TEST_LITERALS)


def judge_grant_separation(control: bytes, release: Sequence[tuple[str, bytes]]) -> list[str]:
    """Every grant trace in the control, none in a release artifact, and each
    release-side control in the artifact that must hold it."""
    seams = grant_test_seams()
    absent = [seam.decode() for seam in seams if seam not in control]
    if absent:
        raise TaskError(f"grant separation: the test build lacks {absent}: the scan is blind")
    if not release:
        raise TaskError("grant separation: no release artifact to scan")
    library = [data for name, data in release if name.endswith(".rlib")]
    daemon = [data for name, data in release if name == "dwkd-authority"]
    if not any(APPROVAL_RELEASE_SYMBOL_CONTROL in data for data in library):
        raise TaskError("grant separation: no release library shows a compiled symbol: blind")
    for literal in GRANT_RELEASE_LITERAL_CONTROLS:
        if not any(literal in data for data in daemon):
            raise TaskError(
                f"grant separation: the release daemon lacks {literal.decode()!r}: blind"
            )
    for speaker in ("dwkd-authority", "direwolf"):
        if not any(
            GRANT_RELEASE_PROTOCOL_CONTROL in data for name, data in release if name == speaker
        ):
            raise TaskError(
                f"grant separation: the release {speaker} does not speak `grant.create`: blind"
            )
    lines = []
    for name, data in release:
        found = [seam.decode() for seam in seams if seam in data]
        if found:
            raise TaskError(f"grant separation: {name} holds test-only seams {found}")
        lines.append(f"{name}: none of {len(seams)} standing-grant test-only traces")
    return lines


def task_standing_grant_separation() -> None:
    """M6.4: no release artifact holds the standing grants' test-only seams;
    the unit-test executable, the scan's control, holds every one."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the control is the Linux unit-test build; run it in WSL2")
    control, release = _separation_inputs("grant separation")
    for line in judge_grant_separation(control, release):
        print(line)
    print(f"standing grant separation: {len(release)} release artifacts, no test-only seam")


# M6.4 (ADR-0084, Proposed): each guard of the standing grants weakened in
# turn -- the evaluator's phases and the cover, the predicate's membership and
# the creatable kinds, the limits, life and conditions, the fence, the
# grantor's revocation and the endpoint's refusal, the use written with its
# intent, the fixture registry's match and creation (the route tests'
# matcher, compiled into test builds alone), the schema's refusals, the
# protocol's consistency and the trusted client's verification, and the
# shipped build's stubs. Every mutant must be KILLED by a named failing test;
# several by the database's own refusal surfacing in a named test, the
# defence in depth the ADR names. Equivalents are STANDING_GRANT_EQUIVALENT.
_M64_EVAL = "crates/dwkd-authority/src/policy/eval.rs"
_M64_CONTEXT = "crates/dwkd-authority/src/policy/context.rs"
_M64_GRANTS = "crates/dwkd-authority/src/state/grants.rs"
_M64_MATCH = "crates/dwkd-authority/src/state/grant_match.rs"
_M64_STATE = "crates/dwkd-authority/src/state/mod.rs"
_M64_REGISTRY = "crates/dwkd-authority/src/state/approvals.rs"
_M64_WORKLOAD = "crates/dwkd-authority/src/state/workload.rs"
_M64_SCHEMA = "crates/dwkd-authority/src/state/schema.rs"
_M64_PROTOCOL = "crates/dwk-proto/src/approverp.rs"
_M64_CLIENT = "crates/direwolf-cli/src/approve/grant.rs"
STANDING_GRANT_MUTATIONS = (
    # The evaluator (§11).
    (
        "G01: phase one reads a standing grant",
        _M64_EVAL,
        "        if rule.unless().suppresses(context, None) {\n",
        "        if rule.unless().suppresses(context, Some((action, rule.id()))) {\n",
    ),
    (
        "G02: phase two reads no standing grant",
        _M64_EVAL,
        "                    .suppresses(context, Some((action, primary.id())))\n",
        "                    .suppresses(context, None)\n",
    ),
    (
        "G03: a cover held for any action",
        _M64_CONTEXT,
        "            Self::Covered(cover) => cover.action == *action && cover.rule == *primary,\n",
        "            Self::Covered(cover) => cover.rule == *primary,\n",
    ),
    (
        "G04: a cover held for any primary rule",
        _M64_CONTEXT,
        "            Self::Covered(cover) => cover.action == *action && cover.rule == *primary,\n",
        "            Self::Covered(cover) => cover.action == *action,\n",
    ),
    (
        "G05: a cover constructible in a shipped build",
        _M64_CONTEXT,
        "    #[cfg(test)]\n    #[must_use]\n    pub(crate) fn from_verified_grant(\n",
        "    #[must_use]\n    pub(crate) fn from_verified_grant(\n",
    ),
    (
        "G06: a context holding a cover in a shipped build",
        _M64_CONTEXT,
        "    #[cfg(test)]\n    #[must_use]\n    pub(crate) fn with_standing_grant(",
        "    #[must_use]\n    pub(crate) fn with_standing_grant(",
    ),
    # The predicate (§3-§5).
    (
        "G07: an argument vector matched by its prefix",
        _M64_GRANTS,
        "                    && argv.iter().any(|vector| vector.as_slice() == *asked)\n",
        "                    && argv.iter().any(|vector| asked.starts_with(vector.as_slice()))\n",
    ),
    (
        "G08: the executable's digest not compared",
        _M64_GRANTS,
        "                    && executable.digest().to_string() == *sha256\n",
        "                    && !sha256.is_empty()\n",
    ),
    (
        "G09: the environment not compared",
        _M64_GRANTS,
        "        if json::to_canonical_bytes(&here) != self.environment {\n",
        "        if false && json::to_canonical_bytes(&here) != self.environment {\n",
    ),
    (
        "G10: a file of another verb admitted",
        _M64_GRANTS,
        "                asked.to_string() == *verb "
        "&& files.contains(&(file.device(), file.inode()))\n",
        "                !verb.is_empty() && files.contains(&(file.device(), file.inode()))\n",
    ),
    (
        "G11: a partial address set admitted",
        _M64_GRANTS,
        "                    && *addresses == pinned\n",
        "                    && pinned.iter().all(|a| addresses.contains(a))\n",
    ),
    (
        "G12: a replaced credential admitted",
        _M64_GRANTS,
        "                    && current == revision\n",
        "                    && current >= revision\n",
    ),
    (
        "G13: every scope creatable",
        _M64_GRANTS,
        "            Scope::PathSet { .. } | Scope::HostAndMethods { .. } "
        "| Scope::CredentialUse { .. } => {\n"
        "                Err(PredicateError::UnsupportedScope)\n",
        "            Scope::PathSet { .. } | Scope::HostAndMethods { .. } "
        "| Scope::CredentialUse { .. } => {\n"
        "                Ok(())\n",
    ),
    (
        "G14: an `exact_action` rule's kind allowed",
        _M64_GRANTS,
        "            ApprovalScopeKind::ExactAction => Err(PredicateError::ExactAction),\n",
        "            ApprovalScopeKind::ExactAction => Ok(()),\n",
    ),
    (
        "G15: a `path_subtree` rule's kind allowed",
        _M64_GRANTS,
        "            ApprovalScopeKind::PathSubtree => Err(PredicateError::UnsupportedScope),\n",
        "            ApprovalScopeKind::PathSubtree => Ok(()),\n",
    ),
    (
        "G16: a predicate decoded against another digest",
        _M64_GRANTS,
        "        if hash.to_hex() != digest {\n",
        "        if false {\n",
    ),
    # Life, limits and conditions (§6-§7).
    (
        "G17: a life past the ninety-day cap",
        _M64_GRANTS,
        "    if life_ms > MAX_STANDING_GRANT_TTL_MS {\n",
        "    if life_ms > MAX_STANDING_GRANT_TTL_MS * 2 {\n",
    ),
    (
        "G18: one use past the total",
        _M64_GRANTS,
        "        next(uses).is_some_and(|n| n <= total)\n",
        "        next(uses).is_some_and(|n| n <= total.saturating_add(1))\n",
    ),
    (
        "G19: one use past the day",
        _M64_GRANTS,
        "                .is_none_or(|day| next(today).is_some_and(|n| n <= day))\n",
        "                .is_none_or(|day| next(today)"
        ".is_some_and(|n| n <= day.saturating_add(1)))\n",
    ),
    (
        "G20: the taint ceiling raised",
        _M64_GRANTS,
        "            && taint <= self.max_taint\n",
        "            && taint <= TaintLevel::LocalUnverified\n",
    ),
    (
        "G21: `interactive_only` ignored",
        _M64_GRANTS,
        "            && (!self.interactive_only || origin.attended())\n",
        "            && (!self.interactive_only || true)\n",
    ),
    (
        "G22: an `EXTERNAL_UNTRUSTED` ceiling made",
        _M64_GRANTS,
        "        (max_taint != TaintLevel::ExternalUntrusted).then_some(Self {\n",
        "        true.then_some(Self {\n",
    ),
    # The activation fence (§8).
    (
        "G23: no fence at activation",
        _M64_STATE,
        "            grants::fence(work, id)?;\n",
        "            let _ = id;\n",
    ),
    (
        "G24: the fence ignores the activation",
        _M64_GRANTS,
        "        } else if grant.activation_id != activation {\n",
        "        } else if false {\n",
    ),
    (
        "G25: the fence never ends a grant past its life",
        _M64_GRANTS,
        "        let done = if now >= grant.not_after_ms {\n",
        "        let done = if false {\n",
    ),
    # The grantor's revocation and the endpoint (§9, §13).
    (
        "G26: another approver revokes",
        _M64_GRANTS,
        "    if revoker != grant.granted_by {\n",
        "    if false {\n",
    ),
    (
        "G27: the predicate's echo not compared",
        _M64_GRANTS,
        "    if predicate_echo != grant.predicate_sha256 {\n",
        "    if false {\n",
    ),
    (
        "G28: an ended grant revoked again",
        _M64_GRANTS,
        "    if grant.state != GrantState::Open {\n"
        "        return Ok(Err(GrantRevokeRefused::NotRevocable));\n",
        "    if false {\n        return Ok(Err(GrantRevokeRefused::NotRevocable));\n",
    ),
    (
        "G29: a grant past its life revoked",
        _M64_GRANTS,
        "    if now >= grant.not_after_ms {\n        expire(work, &grant, now)?;\n",
        "    if false {\n        expire(work, &grant, now)?;\n",
    ),
    (
        "G30: a revocation outside its ending section",
        _M64_GRANTS,
        '    approvals::ending_held(ending, "a grant revocation outside an ending section")?;\n',
        "    let _ = ending;\n",
    ),
    (
        "G31: the endpoint enters no ending section for a grant revocation",
        _M64_REGISTRY,
        "        } | approverp::Request::Revoke { .. }\n"
        "            | approverp::Request::GrantRevoke { .. }\n",
        "        } | approverp::Request::Revoke { .. }\n",
    ),
    (
        "G32: a creation answered as anything but unavailable assurance",
        _M64_REGISTRY,
        "        Request::GrantCreate => Ok((\n"
        "            Response::Refused(RefusalCode::AssuranceUnavailable),\n",
        "        Request::GrantCreate => Ok((\n"
        "            Response::Refused(RefusalCode::UnknownGrant),\n",
    ),
    (
        "G33: a listing shows another approver's grants",
        _M64_GRANTS,
        '    " FROM standing_grant WHERE granted_by = ?1 ORDER BY created_ms, grant_id LIMIT ?2"\n',
        '    " FROM standing_grant WHERE (granted_by = ?1 OR 1) '
        'ORDER BY created_ms, grant_id LIMIT ?2"\n',
    ),
    (
        "G34: a listing calls a grant usable without a verifier",
        _M64_GRANTS,
        "            && honourable(work, &grant, now, active);\n",
        "            ;\n",
    ),
    # The use, with its intent (§10).
    (
        "G35: a granted launch's use not written",
        _M64_WORKLOAD,
        "            Some(granted) => super::grants::consume(work, granted, run, invocation),\n",
        "            Some(_) => Ok(()),\n",
    ),
    (
        "G36: the launch not decided again with its cover",
        _M64_WORKLOAD,
        "        plan = decide_plan(checked, &admission, (covered, active), secret)?;\n",
        "        let _ = covered;\n",
    ),
    (
        "G37: a granted launch not approved",
        _M64_WORKLOAD,
        "            || self.granted().is_some()\n",
        "            || false\n",
    ),
    (
        "G38: a grant found past its life not ended at a launch",
        _M64_WORKLOAD,
        "        super::grants::settle(work, considered)?;\n",
        "        let _ = considered;\n",
    ),
    # The shipped build (§12): no verifier, nothing honoured, nothing spent.
    (
        "G39: a shipped build spends a grant",
        _M64_GRANTS,
        "        let _ = (work, considered, run, invocation);\n"
        "        Err(AuthorityError::Invariant(\n"
        '            "a standing grant cannot be spent in a shipped build",\n'
        "        ))\n",
        "        let _ = (work, considered, run, invocation);\n        Ok(())\n",
    ),
    (
        "G40: a shipped build honours a grant",
        _M64_GRANTS,
        "        let _ = (work, grant, now, active);\n        false\n",
        "        let _ = (work, grant, now, active);\n        true\n",
    ),
    # The fixture registry's match and creation (test builds).
    (
        "G41: a run's taint and origin not held to the grant's conditions",
        _M64_MATCH,
        "        && grant\n"
        "            .conditions\n"
        "            .hold(asked.context.taint(), asked.context.origin())\n",
        "        && true\n",
    ),
    (
        "G42: the limits not read at the match",
        _M64_MATCH,
        "        && grant.limits.allows(grant.uses, uses_today)\n",
        "        && true\n",
    ),
    (
        "G43: the predicate not matched",
        _M64_MATCH,
        "        && predicate.admits(&proposed, environment)\n",
        "        && true\n",
    ),
    (
        "G44: a stored grant not re-verified",
        _M64_MATCH,
        "        && fixture.reverify(grant);\n",
        "        && true;\n",
    ),
    (
        "G45: a creation's presence not checked",
        _M64_MATCH,
        "    if !fixture.accepts(presence, &creation_content(creation)) {\n",
        "    if false {\n",
    ),
    (
        "G46: an uncreatable scope's creation not refused",
        _M64_MATCH,
        "    if creation.predicate.scope().creatable().is_err() {\n",
        "    if false {\n",
    ),
    (
        "G47: a self-grant's creation not refused",
        _M64_MATCH,
        "    if beneficiary == granted_by {\n",
        "    if false {\n",
    ),
    # The schema (17).
    (
        "G48: the database lets a grant be deleted",
        _M64_SCHEMA,
        "CREATE TRIGGER standing_grant_no_delete BEFORE DELETE ON standing_grant\n",
        "CREATE TRIGGER standing_grant_no_delete BEFORE DELETE ON standing_grant WHEN 0\n",
    ),
    (
        "G49: the database lets a grant's end be rewritten",
        _M64_SCHEMA,
        "WHEN OLD.state != 'OPEN'\nBEGIN SELECT RAISE(ABORT, 'a standing grant ends once'); END;\n",
        "WHEN 0\nBEGIN SELECT RAISE(ABORT, 'a standing grant ends once'); END;\n",
    ),
    (
        "G50: the database stores a self-grant",
        _M64_SCHEMA,
        "    CHECK (beneficiary != granted_by),\n",
        "    CHECK (beneficiary != granted_by OR 1),\n",
    ),
    (
        "G51: the database stores an A1 grant",
        _M64_SCHEMA,
        "    assurance               TEXT    NOT NULL CHECK (assurance = 'A2'),\n",
        "    assurance               TEXT    NOT NULL CHECK (assurance IN ('A1', 'A2')),\n",
    ),
    (
        "G52: the database stores a life past the cap",
        _M64_SCHEMA,
        "                                                    "
        "AND not_after_ms - created_ms <= 7776000000),\n",
        "                                                    "
        "AND not_after_ms - created_ms <= 77760000000),\n",
    ),
    (
        "G53: the database lets a grant's uses be written apart from its records",
        _M64_SCHEMA,
        "WHEN NEW.uses != (SELECT count(*) FROM standing_grant_use "
        "WHERE grant_id = NEW.grant_id)\n",
        "WHEN 0\n",
    ),
    (
        "G54: the database takes a use out of sequence",
        _M64_SCHEMA,
        "                 AND NEW.seq = g.uses + 1\n",
        "                 AND NEW.seq >= 1\n",
    ),
    (
        "G55: the database takes a use on a settled intent",
        _M64_SCHEMA,
        "                 AND l.run_id = NEW.run_id AND l.state = 'LAUNCHING')\n",
        "                 AND l.run_id = NEW.run_id)\n",
    ),
    (
        "G56: the database takes one use past the day",
        _M64_SCHEMA,
        "                         < g.max_uses_per_day))\n",
        "                         <= g.max_uses_per_day))\n",
    ),
    (
        "G57: the database takes a grant's use on an approval's invocation",
        _M64_SCHEMA,
        "  OR EXISTS (SELECT 1 FROM approval_use a WHERE a.invocation_id = NEW.invocation_id)\n",
        "  OR 0\n",
    ),
    (
        "G58: the database takes an approval's use on a grant's invocation",
        _M64_SCHEMA,
        "WHEN EXISTS (SELECT 1 FROM standing_grant_use WHERE invocation_id = NEW.invocation_id)\n",
        "WHEN 0\n",
    ),
    (
        "G59: the database takes a grant created used or ended",
        _M64_SCHEMA,
        "WHEN NEW.uses != 0 OR NEW.state != 'OPEN' OR NEW.ended_ms IS NOT NULL\n",
        "WHEN NEW.ended_ms IS NOT NULL\n",
    ),
    # The protocol and the trusted client (§13-§14).
    (
        "G60: a self-grant's summary sent",
        _M64_PROTOCOL,
        "        && grant.beneficiary != grant.granted_by\n}\n",
        "        && true\n}\n",
    ),
    (
        "G61: a revoked or fenced grant's summary sent usable",
        _M64_PROTOCOL,
        "        && (!grant.usable\n",
        "        && (true\n",
    ),
    (
        "G62: an A1 grant's summary sent",
        _M64_PROTOCOL,
        "        && grant.assurance == Assurance::A2\n",
        "        && true\n",
    ),
    (
        "G63: a summary's life past the cap sent",
        _M64_PROTOCOL,
        "        .filter(|life| *life > 0 && *life <= MAX_GRANT_LIFE_MS);\n",
        "        .filter(|life| *life > 0);\n",
    ),
    (
        "G64: the client shows a predicate not in its canonical form",
        _M64_CLIENT,
        "    if json::to_canonical_bytes(&value) != text.as_bytes() {\n",
        "    if false && json::to_canonical_bytes(&value) != text.as_bytes() {\n",
    ),
    (
        "G65: the client shows a predicate its digest does not name",
        _M64_CLIENT,
        "    if hex(&sha2::Sha256::digest(text.as_bytes())) != grant.predicate_sha256.as_str() {\n",
        "    if false {\n",
    ),
)
STANDING_GRANT_EQUIVALENT = (
    (
        "E1: the match's activation equality removed",
        "the activation fence ends every open grant of another activation in the start's own "
        "transaction, and an activation changes only at a start; the match already requires the "
        "run's activation to be the active one, and the database's use trigger requires the "
        "run's and the grant's to be equal, so no open grant of another activation reaches it",
    ),
    (
        "E2: the load-time life check (`checked`) removed",
        "the table's CHECK refuses a life of zero or past the cap on every write, and a stored "
        "grant's life never changes (`standing_grant_fixed`); no row the check could refuse "
        "can exist in a store the authority opens",
    ),
    (
        "E3: the decode's first canonical-form comparison removed",
        "the decode ends by rebuilding the predicate from the members it read and comparing that "
        "canonical encoding with the input, so every input the first comparison refuses -- one "
        "not in its canonical form -- the last refuses too",
    ),
    (
        "E4: the decode's last (rebuilt) comparison removed",
        "with the first comparison and the exact member checks before it, an input is canonical "
        "and has exactly the predicate's members, so the rebuilt encoding is always the input "
        "itself; the last comparison is the first's second line",
    ),
    (
        "E5: `granted()`'s primary-rule equality removed",
        "phase one never reads a grant, so the decision taken again with the cover has the same "
        "primary rule as the first, which is the rule the candidate was matched for; the two "
        "are equal whenever a candidate exists",
    ),
)
STANDING_GRANT_EVIDENCE_DIR = ROOT / "target" / "m6-4-evidence" / "mutations"
STANDING_GRANT_RECORD_SCHEMA = "direwolf.m6-4.mutation-review"
STANDING_GRANT_RECORD_TESTS = (
    "tests/architecture/test_m6_4_standing_grants.py"
    "::test_a_cover_and_a_presence_are_made_in_test_builds_alone",
    "tests/architecture/test_m6_4_standing_grants.py"
    "::test_a_shipped_build_has_no_verifier_and_spends_nothing",
)


def _standing_grant_record() -> None:
    """The record tests as a detector (M6.4): BLOCKED, never passed, when
    they cannot run; KILLED when any fails."""
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *STANDING_GRANT_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) != len(STANDING_GRANT_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record tests did not all run")
        return
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if not failed:
        raise TaskError(f"BLOCKED: the record tests did not run: {result.stdout[-400:]}")
    raise TaskError(f"record test failed: {', '.join(failed)}")


def _standing_grant_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, cheapest first: the registry's, schema's and
    evaluator's unit tests with the grant route tests and the endpoint's;
    the protocol's; the client's; then the record tests."""
    return (
        MutationStage(
            "grant-authority",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "state::grants::",
                "state::schema::",
                "policy::grant_tests::",
                "server::approver::",
                "state::workload_route::tests::grant::",
            ),
        ),
        MutationStage(
            "grant-protocol",
            ("cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "--", "approverp::"),
        ),
        MutationStage(
            "grant-client",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "direwolf-cli",
                "--bin",
                "direwolf",
                "--",
                "approve::",
            ),
        ),
        MutationStage("grant-record", evidence=_standing_grant_record),
    )


def standing_grant_review(
    mutations: Sequence[tuple[str, str, str, str]] = STANDING_GRANT_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.4's mutation review, as M6.3.1's: see `_finding_review`."""
    return _finding_review(
        ("M6.4", "0084", "standing-grant-mutations", STANDING_GRANT_RECORD_SCHEMA),
        "standing grant",
        mutations,
        stages=_standing_grant_stages(),
        build=(
            "cargo",
            "build",
            "--locked",
            "-p",
            "dwk-proto",
            "-p",
            "dwkd-authority",
            "-p",
            "direwolf-cli",
        ),
        directory=STANDING_GRANT_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_standing_grant_mutations() -> None:
    """Weaken each guard of M6.4's standing grants in turn (ADR-0084,
    Proposed); the tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-4-evidence/mutations/. Linux, local, and never run beside
    another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the route tests need Linux; run it in WSL2")
    standing_grant_review()


# M6.5 (ADR-0085, Proposed): the hierarchical budget ledger. A run's root is
# allocated from the operator's configuration in its admission's
# transaction; `net.http` hops and sandboxed workloads are charged to it in
# their intents' transactions, never refunded; schema 18's triggers keep
# every count equal to its records. No production path creates a child
# budget -- no producer of a parent-child run exists before the agent loop
# -- so a child's reservation and settlement run in test builds alone, on
# the shipped schema and arithmetic. One BUDGET-EVIDENCE line per case,
# printed after its assertions, at its level: `component` (a type, a
# function, or the store's own refusals), `structural` (a property of every
# start or every bound), `property` (generated sequences against an
# independent model), `multi-handle-concurrency` (separate handles racing),
# `end-to-end-fake-broker` (a shipped route -- the admission, the workload
# launch, the `net.http` hop -- on a real authority and store, the fake
# broker running nothing) or `isolated-positive` (the test builds'
# hierarchy: a child reserved, spent from, settled). Each case once, at its
# level, in exactly its tests.
#
# M6.5.1 (ADR-0085, Proposed): eight dimensions -- a workload's capture
# capacity, charged at its final policy-narrowed per-stream bound with its
# intent, and a PROXY_ONLY environment's upload and download allowance,
# charged whole with its preparation's intent -- schema 19's migration and
# checks, and their races. A charge is a bound, never a measurement: no case
# reports a measured byte as a charge.
BUDGET_EVIDENCE_PREFIX = "BUDGET-EVIDENCE "
BUDGET_EVIDENCE_SUITE = "authority-budget-ledger"
BUDGET_EVIDENCE_FILTERS = (
    "state::budget::",
    "state::workload_route::tests::budget::",
    "state::workload_route::tests::budget_resources::",
    "state::net_http::tests::m6_5_",
)
# The crash children are `#[ignore]`d tests of the route suite; the task
# filters them out, so the suite's count is its own tests alone.
BUDGET_EVIDENCE_SKIPS = ("m6_5_crash_child", "m6_5_recovery_child")
BUDGET_EVIDENCE_TESTS = 39
BUDGET_EVIDENCE_CASES: dict[str, str] = {
    **dict.fromkeys(
        (
            "units-bounds-checked",
            "vector-closed-dimensions",
            "root-allocation-from-configuration",
            "database-refusals",
            # M6.5.1.
            "process-output-charge-bounds",
            "proxy-allowance-charge-bounds",
            "run-resources-configured-or-derived",
        ),
        "component",
    ),
    **dict.fromkeys(
        (
            "schema-bounds-are-the-ledgers",
            "restart-refills-nothing",
            "forged-count-fails-start",
            "migration-allocates-nothing",
            # M6.5.1.
            "spend-at-its-intents-bound",
            "uncharged-effect-fails-start",
            "schema-19-migration-preserves-history",
        ),
        "structural",
    ),
    **dict.fromkeys(("property-conservation",), "property"),
    **dict.fromkeys(
        (
            "concurrent-last-unit",
            "spend-settle-race",
            # M6.5.1.
            "concurrent-last-new-dimension-unit",
            "concurrent-preparations-charge-once",
            "preparation-racing-release",
        ),
        "multi-handle-concurrency",
    ),
    **dict.fromkeys(
        (
            "root-allocated-at-admission",
            "admission-replay-allocates-nothing",
            "workload-charged-at-intent",
            "workload-replay-charged-once",
            "route-ceiling-independent",
            "unknown-outcome-keeps-charge",
            "net-hop-charged-at-intent",
            # M6.5.1: the workload's capture capacity.
            "output-charged-at-policy-narrowed-bound",
            "output-exhaustion-refuses-launch",
            "output-ceiling-independent",
            "output-charge-kept-every-outcome",
            "output-approval-not-spent-on-refusal",
            # M6.5.1: the PROXY_ONLY environment's allowance.
            "proxy-allowance-charged-at-preparation",
            "authority-broker-allowance-consistent",
            "proxy-environment-reuse-charged-once",
            "proxy-failure-keeps-charge",
            "proxy-recreation-no-refill",
            "proxy-exhaustion-refuses-preparation",
            "no-network-no-proxy-authority",
        ),
        "end-to-end-fake-broker",
    ),
    **dict.fromkeys(
        (
            "workload-hierarchy-ceiling",
            "approval-budget-integrity",
            "reservation-subtractive",
            "reservation-replay",
            "nested-settlement",
            "settlement-terminal",
            "topology-bounds",
            "net-hierarchy-ceiling",
            # M6.5.1.
            "output-hierarchy-ceiling",
            "proxy-hierarchy-ceiling",
            "mixed-dimension-reservation",
        ),
        "isolated-positive",
    ),
}
# The runtime's door (ADR-0085 §15): no DWKP operation allocates, reserves,
# settles or refunds a budget, and no member of a request claims an amount,
# a parent, a spend, a refund or a usage. One test on the production
# server, every case contained.
BUDGET_DWKP_TEST = "linux::a_runtime_cannot_mint_refill_or_report_a_budget_on_the_wire"
BUDGET_DWKP_CLAIMS = (
    "remaining_budget",
    "budget_limit",
    "parent_budget_id",
    "child_allocation",
    "spent",
    "refund_amount",
    "settled",
    "usage_verified",
    "token_count",
    "actual_cost",
    "reset_budget",
    "unlimited_budget",
)
# M6.5.1 (ADR-0085, Proposed): nor a capture capacity, a proxy allowance,
# what either was charged, or an allowance's top-up -- a test of its own, on
# a server of its own.
BUDGET_DWKP_RESOURCE_TEST = (
    "linux::a_runtime_cannot_claim_capture_capacity_or_a_proxy_allowance_on_the_wire"
)
BUDGET_DWKP_RESOURCE_CLAIMS = (
    "process_output_budget",
    "proxy_upload_allowance",
    "proxy_download_allowance",
    "output_charged",
    "proxy_bytes_charged",
    "environment_budget_top_up",
)
BUDGET_DWKP_TESTS = (BUDGET_DWKP_TEST, BUDGET_DWKP_RESOURCE_TEST)
BUDGET_DWKP_CASES = (
    "budget-allocate-operation",
    "budget-reserve-operation",
    "budget-settle-operation",
    "budget-refund-operation",
    *(
        f"budget-claim-{field}-in-{placement}"
        for field in (*BUDGET_DWKP_CLAIMS, *BUDGET_DWKP_RESOURCE_CLAIMS)
        for placement in ("envelope", "payload")
    ),
)


def task_budget_ledger_evidence() -> None:
    """M6.5's evidence (ADR-0085, Proposed): every case of the budget
    ledger's suites once, at its level, in exactly their tests, and the
    runtime's DWKP door refusing every budget operation and claim. Linux:
    the route tests and the server are Linux's. The crash windows are
    `budget-ledger-crash-evidence`'s.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the route tests are Linux's; run it in WSL2")
    skips = [arg for name in BUDGET_EVIDENCE_SKIPS for arg in ("--skip", name)]
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "--nocapture",
        *BUDGET_EVIDENCE_FILTERS,
        *skips,
    )
    require_suite_count(output, "budget ledger", BUDGET_EVIDENCE_TESTS)
    records = require_approver_cases(
        output,
        prefix=BUDGET_EVIDENCE_PREFIX,
        suite=BUDGET_EVIDENCE_SUITE,
        cases=BUDGET_EVIDENCE_CASES,
    )
    levels: dict[str, int] = {}
    for record in records:
        level = str(record["level"])
        levels[level] = levels.get(level, 0) + 1
    print(
        f"budget ledger: {len(records)} cases in {BUDGET_EVIDENCE_TESTS} tests, each once ("
        + ", ".join(f"{level} {n}" for level, n in sorted(levels.items()))
        + ")"
    )
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "transport_hostile",
        "--",
        "--exact",
        "--nocapture",
        *BUDGET_DWKP_TESTS,
    )
    require_suite_count(output, "budget DWKP", len(BUDGET_DWKP_TESTS))
    require_contained_cases(output, "budget-dwkp", BUDGET_DWKP_CASES, "budget DWKP")
    print(f"budget DWKP: {len(BUDGET_DWKP_TESTS)} tests, {len(BUDGET_DWKP_CASES)} cases contained")


# M6.5: real-process crash evidence for the budget ledger, by M6.2.1's
# supervisor (`run_approval_crash_case`) with the ledger's children: a root's
# allocation in its admission, a workload's spend with its intent, and -- the
# test builds' hierarchy -- a child's reservation and settlement, and the
# schema-18 migration, each killed with SIGKILL at its window and recovered
# by another process. A process kill is not a power loss.
BUDGET_CRASH_PREFIX = "BUDGET-CRASH-EVIDENCE "
BUDGET_CRASH_SUITE = "authority-budget-ledger-crash"
BUDGET_CRASH_CHILD = "state::workload_route::tests::budget::m6_5_crash_child"
BUDGET_RECOVERY_CHILD = "state::workload_route::tests::budget::m6_5_recovery_child"
BUDGET_CRASH_EVIDENCE_DIR = ROOT / "target" / "m6-5-evidence" / "crash"
# (case, scenario, point letter, durable): the Rust table's, in its order.
BUDGET_CRASH_CASES: tuple[tuple[str, str, str, bool], ...] = (
    ("allocate-before-root", "allocate", "Q", False),
    ("allocate-before-commit", "allocate", "B", False),
    ("allocate-after-commit", "allocate", "C", True),
    ("charge-before-spend", "charge", "R", False),
    ("charge-before-commit", "charge", "B", False),
    ("charge-after-commit", "charge", "C", True),
    ("charge-before-dispatch", "charge", "q", True),
    ("reserve-before-child", "reserve", "S", False),
    ("reserve-before-commit", "reserve", "B", False),
    ("reserve-after-commit", "reserve", "C", True),
    ("settle-before-end", "settle", "T", False),
    ("settle-before-commit", "settle", "B", False),
    ("settle-after-commit", "settle", "C", True),
    ("migration-before-transaction", "migration", "y", False),
    ("migration-before-commit", "migration", "H", False),
    ("migration-after-commit", "migration", "I", True),
    # M6.5.1: a PROXY_ONLY environment's allowance, charged with its
    # preparation's intent -- before the broker is asked, and after.
    ("proxy-before-spend", "proxy", "R", False),
    ("proxy-before-commit", "proxy", "B", False),
    ("proxy-after-commit", "proxy", "C", True),
    ("proxy-before-dispatch", "proxy", "h", True),
    ("proxy-after-broker", "proxy", "i", True),
    # M6.5.1: schema 19's migration of a schema-18 ledger.
    ("migration-19-before-transaction", "migration19", "y", False),
    ("migration-19-after-schema", "migration19", "z", False),
    ("migration-19-before-commit", "migration19", "H", False),
    ("migration-19-after-commit", "migration19", "I", True),
)
# The store's schema since M6.5.1; a migration case's left before its commit
# (17, or 18 for schema 19's own).
BUDGET_CRASH_SCHEMA = 19


def budget_crash_expected(case: tuple[str, str, str, bool]) -> dict[str, object]:
    """Every field a budget case's recovery line must carry: what the crash
    left -- runs, nodes, spends, intents, the child's state -- and the state
    after the recovery's own invariants."""
    name, scenario, point, durable = case
    d = int(durable)
    runs, nodes, spends, intents, left, after = {
        "allocate": (d, d, 0, 0, "none", "OPEN" if durable else "none"),
        "charge": (1, 1, 3 * d, d, "none", "CHARGED" if durable else "none"),
        "reserve": (1, 1 + d, 0, 0, "OPEN" if durable else "none", "OPEN" if durable else "none"),
        "settle": (1, 2, 0, 0, "SETTLED" if durable else "OPEN", "SETTLED" if durable else "OPEN"),
        "migration": (1, 0, 0, 1, "none", "none"),
        "proxy": (
            1,
            1,
            2 * d,
            0,
            "PREPARING" if durable else "none",
            "CHARGED" if durable else "none",
        ),
        "migration19": (1, 1, 2, 1, "none", "MIGRATED"),
    }[scenario]
    old = {"migration": 17, "migration19": 18}.get(scenario)
    return {
        "suite": BUDGET_CRASH_SUITE,
        "case": name,
        "point": point,
        "durable": durable,
        "version": BUDGET_CRASH_SCHEMA if old is None or durable else old,
        "runs": runs,
        "nodes": nodes,
        "spends": spends,
        "intents": intents,
        "left": left,
        "after": after,
        "audit": "verified",
        "count": 1,
    }


def judge_budget_crash_recovery(
    case: tuple[str, str, str, bool], returncode: int | None, output: str
) -> dict[str, object]:
    """M6.2.1's judgement of a recovery, on the budget children's line."""
    return judge_crash_recovery(
        case, returncode, output, prefix=BUDGET_CRASH_PREFIX, expected=budget_crash_expected
    )


def task_budget_ledger_crash_evidence() -> None:
    """M6.5's real-process crash evidence (ADR-0085, Proposed): every budget
    case's child killed at its window by this process, and recovered by
    another. Linux: the children are the Linux unit-test build's. The record
    is target/m6-5-evidence/crash/record.json.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the crash children are Linux unit tests; run it in WSL2")
    executable = select_unit_test_executable(
        _cargo_json("test", "--locked", "-p", "dwkd-authority", "--lib", "--no-run")
    )
    children = (BUDGET_CRASH_CHILD, BUDGET_RECOVERY_CHILD)
    listing = subprocess.run(
        [str(executable), "--list", "--ignored"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    require_crash_children(listing, children)
    base = BUDGET_CRASH_EVIDENCE_DIR / "cases"
    shutil.rmtree(base, ignore_errors=True)
    records = []
    for case in BUDGET_CRASH_CASES:
        record = run_approval_crash_case(
            executable, case, base, children=children, judge=judge_budget_crash_recovery
        )
        print(f"BUDGET-CRASH {json.dumps(record, sort_keys=True)}", flush=True)
        records.append(record)
        shutil.rmtree(base / case[0], ignore_errors=True)
    (BUDGET_CRASH_EVIDENCE_DIR / "record.json").write_text(
        json.dumps({"executable": str(executable), "cases": records}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(
        f"budget ledger crash evidence: {len(records)} cases, each a real process killed "
        "at its window by this supervisor and recovered by another"
    )


# M6.5: no release artifact holds the budget ledger's test-only authority --
# a child's reservation, its settlement, a spend on any node, the crash
# children -- by M6.2.1's scan (compiled symbols and string literals), each
# trace first found in the unit-test executable. The shipped ledger (a
# root's allocation, a charge, the start's check) is legitimate and must
# show: the node's identity domain and the charge's refusal in the release
# daemon.
BUDGET_TEST_SYMBOLS: tuple[str, ...] = (
    "reserve_child_budget",
    "settle_child_budget",
    "charge_budget_node",
    "BudgetRefused",
    "m6_5_crash_child",
    "m6_5_recovery_child",
)
BUDGET_TEST_LITERALS: tuple[bytes, ...] = (
    BUDGET_CRASH_CHILD.encode(),
    BUDGET_RECOVERY_CHILD.encode(),
)
BUDGET_RELEASE_LITERAL_CONTROLS: tuple[bytes, ...] = (
    b"direwolf.budget.node.v1",
    b"a run with no budget was charged",
    # M6.5.1: the shipped proxy allowance's charge and the start's check of
    # every required charge.
    b"delegated-allowance",
    b"a workload of a run with a budget was not charged in full",
)


def budget_test_seams() -> tuple[bytes, ...]:
    """Every trace the budget ledger's separation scan looks for."""
    return (*(_symbol(name) for name in BUDGET_TEST_SYMBOLS), *BUDGET_TEST_LITERALS)


def judge_budget_separation(control: bytes, release: Sequence[tuple[str, bytes]]) -> list[str]:
    """Every budget trace in the control, none in a release artifact, and
    each release-side control in the artifact that must hold it."""
    seams = budget_test_seams()
    absent = [seam.decode() for seam in seams if seam not in control]
    if absent:
        raise TaskError(f"budget separation: the test build lacks {absent}: the scan is blind")
    if not release:
        raise TaskError("budget separation: no release artifact to scan")
    library = [data for name, data in release if name.endswith(".rlib")]
    daemon = [data for name, data in release if name == "dwkd-authority"]
    if not any(APPROVAL_RELEASE_SYMBOL_CONTROL in data for data in library):
        raise TaskError("budget separation: no release library shows a compiled symbol: blind")
    for literal in BUDGET_RELEASE_LITERAL_CONTROLS:
        if not any(literal in data for data in daemon):
            raise TaskError(
                f"budget separation: the release daemon lacks {literal.decode()!r}: blind"
            )
    lines = []
    for name, data in release:
        found = [seam.decode() for seam in seams if seam in data]
        if found:
            raise TaskError(f"budget separation: {name} holds test-only seams {found}")
        lines.append(f"{name}: none of {len(seams)} budget test-only traces")
    return lines


def task_budget_ledger_separation() -> None:
    """M6.5: no release artifact holds the budget ledger's test-only
    authority; the unit-test executable, the scan's control, holds every
    trace."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the control is the Linux unit-test build; run it in WSL2")
    control, release = _separation_inputs("budget separation")
    for line in judge_budget_separation(control, release):
        print(line)
    print(f"budget ledger separation: {len(release)} release artifacts, no test-only seam")


# M6.5 (ADR-0085, Proposed): each guard of the budget ledger weakened in
# turn -- the root's allocation and the charges, the checked arithmetic and
# the all-or-nothing vector, the node's identity, the reservation's and the
# settlement's checks (the test builds' hierarchy), the start's check of
# the ledger, the routes' second ceiling and their charges, the admission's
# root, the audit, and schema 18's own refusals. Every mutant must be KILLED
# by a named failing test; several by the database's refusal surfacing in a
# named test, the defence in depth the ADR names. Equivalents are
# BUDGET_LEDGER_EQUIVALENT.
_M65_BUDGET = "crates/dwkd-authority/src/state/budget.rs"
_M65_SCHEMA = "crates/dwkd-authority/src/state/schema.rs"
_M65_STATE = "crates/dwkd-authority/src/state/mod.rs"
_M65_ADMISSION = "crates/dwkd-authority/src/state/admission.rs"
_M65_NET = "crates/dwkd-authority/src/state/net_http/ledger.rs"
_M65_WORKLOAD = "crates/dwkd-authority/src/state/workload.rs"
# M6.5.1 (ADR-0085, Proposed): schema 19 rebuilt the ledger's line and spend
# tables, so the guards of theirs below target schema 19's text -- each
# rebuilt trigger is followed by a `-- schema 19` line, between statements,
# which keeps its anchor apart from schema 18's identical, dropped copy.
_M651_ENVIRONMENT = "crates/dwkd-authority/src/state/environment.rs"
_M651_ENVIRONMENT_OPS = "crates/dwkd-authority/src/state/environment_ops.rs"
_M651_ROUTE = "crates/dwkd-authority/src/state/workload_route.rs"
_M651_SANDBOX = "crates/dwkd-authority/src/sandbox.rs"
BUDGET_LEDGER_MUTATIONS = (
    # The root's allocation and the charges (§3, §6).
    (
        "B01: a root allocated past its configuration",
        _M65_BUDGET,
        "        net_requests: bounded(net.requests),\n",
        "        net_requests: bounded(net.requests.saturating_mul(2)),\n",
    ),
    (
        "B02: a configured amount past the bound recorded unbounded",
        _M65_BUDGET,
        "    let bounded = |value: u64| Units(value.min(MAX_BUDGET_UNITS));\n",
        "    let bounded = |value: u64| Units(value);\n",
    ),
    (
        "B03: a hop charged no request",
        _M65_BUDGET,
        "        (Dimension::NetRequests, 1),\n        (Dimension::NetBytesOut, out),\n",
        "        (Dimension::NetRequests, 0),\n        (Dimension::NetBytesOut, out),\n",
    ),
    (
        "B04: a hop's bytes charged each the other way",
        _M65_BUDGET,
        "        (Dimension::NetBytesOut, out),\n        (Dimension::NetBytesIn, inbound),\n",
        "        (Dimension::NetBytesOut, inbound),\n        (Dimension::NetBytesIn, out),\n",
    ),
    (
        "B05: a workload charged no launch",
        _M65_BUDGET,
        "        workload_launches: Units(1),\n",
        "        workload_launches: Units(0),\n",
    ),
    (
        "B06: a workload charged none of its wall-clock bound",
        _M65_BUDGET,
        "        workload_seconds: Units(u64::from(wall_clock_s)),\n",
        "        workload_seconds: Units(0),\n",
    ),
    # Arithmetic and the vector (§2).
    (
        "B07: a vector covers when any one dimension covers",
        _M65_BUDGET,
        "        Dimension::ALL.iter().all(|d| self.get(*d) >= other.get(*d))\n",
        "        Dimension::ALL.iter().any(|d| self.get(*d) >= other.get(*d))\n",
    ),
    (
        "B08: an addition past the bound accepted",
        _M65_BUDGET,
        "            Some(sum) => Self::new(sum),\n",
        "            Some(sum) => Some(Self(sum)),\n",
    ),
    (
        "B09: a line's available balance read below zero as zero",
        _M65_BUDGET,
        "                Some(after_children) => after_children.checked_sub(self.consumed),\n",
        "                Some(after_children) => match after_children.checked_sub(self.consumed) "
        "{\n"
        "                    Some(left) => Some(left),\n"
        "                    None => Some(Units::ZERO),\n"
        "                },\n",
    ),
    # Identity and the hierarchy (§4, §5; test builds).
    (
        "B10: a node's identity ignores its key",
        _M65_BUDGET,
        "        .text(parent)\n        .text(key)\n",
        '        .text(parent)\n        .text("")\n',
    ),
    (
        "B11: a run with no root fits every charge",
        _M65_BUDGET,
        "    let Some(node) = root_of(work, run)? else {\n        return Ok(false);\n    };\n",
        "    let Some(node) = root_of(work, run)? else {\n        return Ok(true);\n    };\n",
    ),
    (
        "B12: a replay of another amount names the child",
        _M65_BUDGET,
        "        return Ok(if same {\n"
        "            Ok(child)\n"
        "        } else {\n"
        "            Err(BudgetRefused::KeyReused)\n"
        "        });\n",
        "        let _ = same;\n        return Ok(Ok(child));\n",
    ),
    (
        "B13: a child reserved from a parent that is not open",
        _M65_BUDGET,
        '    if up.state != "OPEN" {\n        return Ok(Err(BudgetRefused::NotOpen));\n',
        '    if false && up.state != "OPEN" {\n        return Ok(Err(BudgetRefused::NotOpen));\n',
    ),
    (
        "B14: a child deeper than the bound",
        _M65_BUDGET,
        "    if up.depth >= MAX_BUDGET_DEPTH {\n",
        "    if false && up.depth >= MAX_BUDGET_DEPTH {\n",
    ),
    (
        "B15: a reservation past the parent's available balance",
        _M65_BUDGET,
        "    if !available(work, parent)?.covers(amount) {\n",
        "    if false && !available(work, parent)?.covers(amount) {\n",
    ),
    (
        "B16: a child settled before its own children",
        _M65_BUDGET,
        "    if open_children != 0 {\n",
        "    if false && open_children != 0 {\n",
    ),
    (
        "B17: a settlement returns what was spent",
        _M65_BUDGET,
        "        line.spent.checked_add(line.consumed)\n",
        "        Some(Units::ZERO)\n",
    ),
    # The start's check (§13).
    (
        "B18: the start checks no ledger",
        _M65_STATE,
        "            budget::verify(work)?;\n",
        "            let _ = budget::verify(work);\n",
    ),
    (
        "B19: the start's check ignores spends",
        _M65_BUDGET,
        "         l.spent != (SELECT coalesce(sum(s.amount), 0) FROM budget_spend s \\\n",
        "         0 != 0 AND l.spent != (SELECT coalesce(sum(s.amount), 0) FROM budget_spend s "
        "\\\n",
    ),
    (
        "B20: the start's check ignores open children",
        _M65_BUDGET,
        "         OR l.delegated != (SELECT coalesce(sum(c.allocated), 0) FROM budget_line c \\\n",
        "         OR 0 != 0 AND l.delegated != (SELECT coalesce(sum(c.allocated), 0) \\\n"
        "         FROM budget_line c \\\n",
    ),
    (
        "B21: the start's check ignores settled children",
        _M65_BUDGET,
        "         OR l.consumed != (SELECT coalesce(sum(c.spent + c.consumed), 0) FROM budget_line "
        "c \\\n",
        "         OR 0 != 0 AND l.consumed != (SELECT coalesce(sum(c.spent + c.consumed), 0) \\\n"
        "         FROM budget_line c \\\n",
    ),
    (
        "B22: the start's check ignores a missing dimension",
        _M65_BUDGET,
        "    if incomplete != 0 {\n",
        "    if false && incomplete != 0 {\n",
    ),
    # The test-only hierarchy, kept out of a shipped build (TX082). Its entry
    # points -- the reservation, the settlement, the node charge -- each need a
    # test-only item, so un-gated alone they do not compile: the compiler is
    # that half's guard. These three compile un-gated; the record test is
    # theirs.
    (
        "B23: a shipped build holds the hierarchy's refusals",
        _M65_BUDGET,
        "#[cfg(test)]\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub(crate) enum BudgetRefused "
        "{",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub(crate) enum BudgetRefused {",
    ),
    (
        "B24: a shipped build holds a child's node record",
        _M65_BUDGET,
        "#[cfg(test)]\n#[derive(Debug, Clone, PartialEq, Eq)]\npub(crate) struct Node {",
        "#[derive(Debug, Clone, PartialEq, Eq)]\npub(crate) struct Node {",
    ),
    (
        "B25: a shipped build holds the hierarchy's fan-out bound",
        _M65_BUDGET,
        "#[cfg(test)]\npub(crate) const MAX_OPEN_CHILDREN: i64 = 8;",
        "pub(crate) const MAX_OPEN_CHILDREN: i64 = 8;",
    ),
    # The audit (§14).
    (
        "B26: a root allocated without its record",
        _M65_BUDGET,
        "        AuditEvent::BudgetAllocated,\n",
        "        AuditEvent::BudgetSettled,\n",
    ),
    (
        "B27: a spend recorded as an allocation",
        _M65_BUDGET,
        "        AuditEvent::BudgetSpent,\n",
        "        AuditEvent::BudgetAllocated,\n",
    ),
    # The routes and the admission (§3, §10).
    (
        "R01: a hop decided without the root's ceiling",
        _M65_NET,
        "    let exhausted = !within(ctx.budget, spent, charges, new_origin) || !ledger;\n",
        "    let exhausted = !within(ctx.budget, spent, charges, new_origin);\n    let _ = "
        "ledger;\n",
    ),
    (
        "R02: a hop sent without its spend",
        _M65_NET,
        "    budget::charge(\n"
        "        work,\n"
        "        asked.run.as_str(),\n"
        "        budget::Effect::NetHop {\n"
        "            invocation: invocation.as_str(),\n"
        "            hop: hop.number,\n"
        "        },\n"
        "        &spend,\n"
        "    )?;\n",
        "    let _ = &spend;\n",
    ),
    (
        "R03: a workload decided without the root's ceiling",
        _M65_WORKLOAD,
        "    if !super::budget::fits(\n",
        "    if false && !super::budget::fits(\n",
    ),
    (
        "R04: a workload launched without its spend",
        _M65_WORKLOAD,
        "    super::budget::charge(\n"
        "        work,\n"
        "        run.as_str(),\n"
        "        super::budget::Effect::Workload {\n"
        "            invocation: invocation.as_str(),\n"
        "        },\n"
        "        &super::budget::workload_charge(checked.wall_clock.get(), plan.stream_limit),\n"
        "    )?;\n",
        "",
    ),
    (
        "R05: the workload route's own launch ceiling skipped",
        _M65_WORKLOAD,
        "    if count.saturating_add(1) > budget.workloads\n",
        "    if false && count.saturating_add(1) > budget.workloads\n",
    ),
    (
        "R06: a run admitted without its root",
        _M65_ADMISSION,
        "    super::budget::allocate_root(work, &run_id, &allocation)?;\n",
        "    let _ = &allocation;\n",
    ),
    (
        "R07: a root allocated unbounded where no sandbox is attached",
        _M65_BUDGET,
        "    let workloads = sandbox\n"
        "        .map(SandboxConfig::workload_budget)\n"
        "        .unwrap_or_default();\n",
        "    let workloads = sandbox\n"
        "        .map(SandboxConfig::workload_budget)\n"
        "        .unwrap_or(WorkloadBudget {\n"
        "            workloads: u64::MAX,\n"
        "            seconds: u64::MAX,\n"
        "        });\n",
    ),
    # Schema 18's refusals (§12).
    (
        "S01: the conservation CHECKs removed",
        _M65_SCHEMA,
        "                                                     'proxy_bytes_out', "
        "'proxy_bytes_in')),\n"
        "    allocated  INTEGER NOT NULL CHECK (allocated BETWEEN 0 AND 4611686018427387903),\n"
        "    spent      INTEGER NOT NULL CHECK (spent BETWEEN 0 AND allocated),\n"
        "    delegated  INTEGER NOT NULL CHECK (delegated BETWEEN 0 AND allocated - spent),\n"
        "    consumed   INTEGER NOT NULL CHECK (consumed BETWEEN 0 AND allocated - spent - "
        "delegated),\n",
        "                                                     'proxy_bytes_out', "
        "'proxy_bytes_in')),\n"
        "    allocated  INTEGER NOT NULL CHECK (allocated BETWEEN 0 AND 4611686018427387903),\n"
        "    spent      INTEGER NOT NULL CHECK (spent >= 0),\n"
        "    delegated  INTEGER NOT NULL CHECK (delegated >= 0),\n"
        "    consumed   INTEGER NOT NULL CHECK (consumed >= 0),\n",
    ),
    (
        "S02: a second root for a run",
        _M65_SCHEMA,
        "CREATE UNIQUE INDEX budget_one_root_per_run ON budget_node(run_id) WHERE parent_id IS "
        "NULL;\n",
        "CREATE INDEX budget_one_root_per_run ON budget_node(run_id) WHERE parent_id IS NULL;\n",
    ),
    (
        "S03: a child of another tree",
        _M65_SCHEMA,
        "                 AND p.root_id = NEW.root_id AND p.run_id = NEW.run_id\n",
        "                 AND p.run_id = NEW.run_id\n",
    ),
    (
        "S04: a child of another run",
        _M65_SCHEMA,
        "                 AND p.root_id = NEW.root_id AND p.run_id = NEW.run_id\n",
        "                 AND p.root_id = NEW.root_id\n",
    ),
    (
        "S05: a child more than one level below its parent",
        _M65_SCHEMA,
        "                 AND p.depth + 1 = NEW.depth AND r.state = 'ACTIVE')\n",
        "                 AND r.state = 'ACTIVE')\n",
    ),
    (
        "S06: a child under a parent that is not open",
        _M65_SCHEMA,
        "                 WHERE p.node_id = NEW.parent_id AND p.state = 'OPEN'\n",
        "                 WHERE p.node_id = NEW.parent_id\n",
    ),
    (
        "S07: the database's fan-out bound lifted",
        _M65_SCHEMA,
        "      AND c.state = 'OPEN') >= 8\n",
        "      AND c.state = 'OPEN') >= 1000\n",
    ),
    (
        "S08: the database's tree bound lifted",
        _M65_SCHEMA,
        "  OR (SELECT count(*) FROM budget_node t WHERE t.root_id = NEW.root_id) >= 64)\n",
        "  OR (SELECT count(*) FROM budget_node t WHERE t.root_id = NEW.root_id) >= 1000)\n",
    ),
    (
        "S09: a settlement before the node's own children",
        _M65_SCHEMA,
        "  OR EXISTS (SELECT 1 FROM budget_node c WHERE c.parent_id = NEW.node_id AND c.state = "
        "'OPEN')\n"
        "BEGIN SELECT RAISE(ABORT, 'a child budget settles once, after its own children'); END;\n",
        "BEGIN SELECT RAISE(ABORT, 'a child budget settles once, after its own children'); END;\n",
    ),
    (
        "S10: a settled node changed again",
        _M65_SCHEMA,
        "WHEN OLD.state != 'OPEN' OR NEW.state != 'SETTLED' OR NEW.parent_id IS NULL\n",
        "WHEN NEW.state != 'SETTLED' OR NEW.parent_id IS NULL\n",
    ),
    (
        "S11: a budget re-parented or moved to another run",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a budget is immutable but for its settlement'); END;\n",
        "BEGIN SELECT 1; END;\n",
    ),
    (
        "S12: an allocation changed",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a budget''s allocation is immutable'); END;\n-- schema 19\n",
        "BEGIN SELECT 1; END;\n-- schema 19\n",
    ),
    (
        "S13: a line opened with a count",
        _M65_SCHEMA,
        "-- schema 19\nCREATE TRIGGER budget_line_opens_empty BEFORE INSERT ON budget_line\n"
        "WHEN NEW.spent != 0 OR NEW.delegated != 0 OR NEW.consumed != 0\n  OR NOT EXISTS",
        "-- schema 19\nCREATE TRIGGER budget_line_opens_empty BEFORE INSERT ON budget_line\n"
        "WHEN NOT EXISTS",
    ),
    (
        "S14: a child's reservation leaves its parent whole",
        _M65_SCHEMA,
        "-- schema 19\nCREATE TRIGGER budget_line_reserved AFTER INSERT ON budget_line\n"
        "WHEN (SELECT parent_id FROM budget_node WHERE node_id = NEW.node_id) IS NOT NULL\n",
        "-- schema 19\nCREATE TRIGGER budget_line_reserved AFTER INSERT ON budget_line\nWHEN 0\n",
    ),
    (
        "S15: a count written apart from its records",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a budget line''s counts are its records'); END;\n"
        "-- schema 19\n",
        "BEGIN SELECT 1; END;\n-- schema 19\n",
    ),
    (
        "S16: a settlement returns nothing to the parent",
        _M65_SCHEMA,
        "CREATE TRIGGER budget_node_settled AFTER UPDATE OF state ON budget_node\n"
        "WHEN NEW.state = 'SETTLED'\n",
        "CREATE TRIGGER budget_node_settled AFTER UPDATE OF state ON budget_node\nWHEN 0\n",
    ),
    (
        "S17: a spend on a settled budget or an ended run",
        _M65_SCHEMA,
        "-- schema 19\nCREATE TRIGGER budget_spend_on_its_intent BEFORE INSERT ON budget_spend\n"
        "WHEN NOT EXISTS (SELECT 1 FROM budget_node n JOIN run r ON r.run_id = n.run_id\n"
        "                 WHERE n.node_id = NEW.node_id AND n.state = 'OPEN' AND r.state = "
        "'ACTIVE')\n",
        "-- schema 19\nCREATE TRIGGER budget_spend_on_its_intent BEFORE INSERT ON budget_spend\n"
        "WHEN 0\n",
    ),
    (
        "S18: a workload spend on no open intent",
        _M65_SCHEMA,
        "  OR (NEW.source = 'WORKLOAD'\n"
        "      AND NOT EXISTS (SELECT 1 FROM workload w JOIN budget_node n ON n.node_id = "
        "NEW.node_id\n"
        "                      WHERE w.invocation_id = NEW.invocation_id AND w.run_id = n.run_id\n"
        "                      AND w.state = 'LAUNCHING'\n",
        "  OR (0\n"
        "      AND NOT EXISTS (SELECT 1 FROM workload w JOIN budget_node n ON n.node_id = "
        "NEW.node_id\n"
        "                      WHERE w.invocation_id = NEW.invocation_id AND w.run_id = n.run_id\n"
        "                      AND w.state = 'LAUNCHING'\n",
    ),
    (
        "S19: a spend rewritten",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a budget spend is immutable'); END;\n-- schema 19\n",
        "BEGIN SELECT 1; END;\n-- schema 19\n",
    ),
    (
        "S20: a spend deleted",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a budget spend is never deleted'); END;\n-- schema 19\n",
        "BEGIN SELECT 1; END;\n-- schema 19\n",
    ),
    (
        "S21: a zero spend recorded",
        _M65_SCHEMA,
        "    amount          INTEGER NOT NULL CHECK (amount BETWEEN 1 AND 4611686018427387903),\n",
        "    amount          INTEGER NOT NULL CHECK (amount BETWEEN 0 AND 4611686018427387903),\n",
    ),
    # M6.5.1 (ADR-0085, Proposed): the workload's capture capacity.
    (
        "P01: a workload charged no capture capacity",
        _M65_BUDGET,
        "        process_output_bytes: Units(u64::from(stream_limit).saturating_mul(2)),\n",
        "        process_output_bytes: Units(0),\n",
    ),
    (
        "P02: a workload charged one stream of two",
        _M65_BUDGET,
        "        process_output_bytes: Units(u64::from(stream_limit).saturating_mul(2)),\n",
        "        process_output_bytes: Units(u64::from(stream_limit)),\n",
    ),
    (
        "P03: the charge at the requested bound, not the policy's",
        _M65_WORKLOAD,
        "        },\n"
        "        &super::budget::workload_charge(checked.wall_clock.get(), plan.stream_limit),\n"
        "    )?;\n",
        "        },\n"
        "        &super::budget::workload_charge(checked.wall_clock.get(), "
        "checked.stream_limit.get()),\n"
        "    )?;\n",
    ),
    (
        "P04: the fit at the requested bound, not the policy's",
        _M65_WORKLOAD,
        "        &super::budget::workload_charge(checked.wall_clock.get(), plan.stream_limit),\n"
        "    )? {\n",
        "        &super::budget::workload_charge(checked.wall_clock.get(), "
        "checked.stream_limit.get()),\n"
        "    )? {\n",
    ),
    (
        "P05: the fit ignores capture capacity",
        _M65_WORKLOAD,
        "        &super::budget::workload_charge(checked.wall_clock.get(), plan.stream_limit),\n"
        "    )? {\n",
        "        &super::budget::workload_charge(checked.wall_clock.get(), 0),\n    )? {\n",
    ),
    (
        "P06: the default capture capacity one launch's worth",
        _M65_BUDGET,
        "    match workloads.workloads.checked_mul(MAX_OUTPUT_PER_WORKLOAD) {\n",
        "    match workloads.workloads.checked_mul(1) {\n",
    ),
    # M6.5.1: the PROXY_ONLY environment's allowance.
    (
        "X01: an environment prepared without its charge",
        _M651_ENVIRONMENT,
        "    charge_allowance(work, run, &environment, allowance.as_ref())?;\n",
        "    let _ = &allowance;\n",
    ),
    (
        "X02: an environment charged no upload",
        _M65_BUDGET,
        "        (Dimension::ProxyBytesOut, upload),\n",
        "        (Dimension::ProxyBytesOut, 0),\n",
    ),
    (
        "X03: an environment charged no download",
        _M65_BUDGET,
        "        (Dimension::ProxyBytesIn, download),\n",
        "        (Dimension::ProxyBytesIn, 0),\n",
    ),
    (
        "X04: an environment's directions charged each the other way",
        _M65_BUDGET,
        "        (Dimension::ProxyBytesOut, upload),\n"
        "        (Dimension::ProxyBytesIn, download),\n",
        "        (Dimension::ProxyBytesOut, download),\n"
        "        (Dimension::ProxyBytesIn, upload),\n",
    ),
    (
        "X05: an environment prepared past what the root holds",
        _M651_ENVIRONMENT,
        "    Ok(if super::budget::fits(work, run.as_str(), &charge)? {\n",
        "    Ok(if true {\n",
    ),
    (
        "X06: an environment's record holds more than it was charged",
        _M651_ENVIRONMENT,
        "            Some(stored(grant.max_upload_bytes.get())?),\n",
        "            Some(stored(grant.max_upload_bytes.get().saturating_add(1))?),\n",
    ),
    (
        "X07: the broker delegated more than the ledger charged",
        _M651_ENVIRONMENT_OPS,
        "                intent.egress.clone(),\n",
        "                intent.egress.clone().map(|mut grant| {\n"
        "                    grant.max_upload_bytes = grant.max_download_bytes;\n"
        "                    grant\n"
        "                }),\n",
    ),
    (
        "X08: the default proxy allowance one environment's",
        _M65_BUDGET,
        "    per_environment.saturating_mul(environments)\n",
        "    let _ = environments;\n    per_environment\n",
    ),
    (
        "X09: a launch whose environment the budget cannot fund refused as unavailable",
        _M651_ROUTE,
        "        let exhausted = matches!(\n",
        "        let exhausted = false && matches!(\n",
    ),
    (
        "X10: a proxy allowance stated without egress",
        _M651_SANDBOX,
        "        if self.egress.is_none()\n",
        "        if false && self.egress.is_none()\n",
    ),
    (
        "X11: a run budget past the ledger's bound",
        _M651_SANDBOX,
        "            .any(|amount| amount > MAX_RUN_RESOURCE_UNITS)\n",
        "            .any(|amount| amount > MAX_RUN_RESOURCE_UNITS && false)\n",
    ),
    (
        "X12: a root allocated without the sandbox in force",
        _M65_ADMISSION,
        "        super::budget::root_allocation(work.shared.net_budget, "
        "work.shared.sandbox.get());\n",
        "        super::budget::root_allocation(work.shared.net_budget, None);\n",
    ),
    # M6.5.1: the start's check of every required charge.
    (
        "V01: the start counts five dimensions",
        _M65_BUDGET,
        '         (SELECT count(*) FROM budget_line l WHERE l.node_id = n.node_id) != 8",\n',
        '         (SELECT count(*) FROM budget_line l WHERE l.node_id = n.node_id) != 5",\n',
    ),
    (
        "V02: the start checks no required charge",
        _M65_BUDGET,
        "        if broken != 0 {\n",
        "        if false && broken != 0 {\n",
    ),
    (
        "V03: the start accepts a spend at any amount or on any record",
        _M65_BUDGET,
        "         WHERE NOT ((s.source = 'WORKLOAD' AND EXISTS (SELECT 1 FROM workload w \\\n",
        "         WHERE 0 AND NOT ((s.source = 'WORKLOAD' AND EXISTS "
        "(SELECT 1 FROM workload w \\\n",
    ),
    (
        "V04: the start accepts a workload short of its spends",
        _M65_BUDGET,
        '               != CASE r.contract WHEN 18 THEN 2 ELSE 3 END",\n',
        '               > CASE r.contract WHEN 18 THEN 2 ELSE 3 END",\n',
    ),
    (
        "V05: the start accepts an environment never charged",
        _M65_BUDGET,
        "         WHERE r.contract != 18 AND e.network = 'PROXY_ONLY' \\\n",
        "         WHERE 0 AND r.contract != 18 AND e.network = 'PROXY_ONLY' \\\n",
    ),
    (
        "V06: the start accepts an old node holding a new dimension",
        _M65_BUDGET,
        "         WHERE n.contract = 18 AND l.dimension IN ('process_output_bytes', "
        "'proxy_bytes_out', \\\n",
        "         WHERE 0 AND n.contract = 18 AND l.dimension IN ('process_output_bytes', "
        "'proxy_bytes_out', \\\n",
    ),
    # M6.5.1: schema 19's own refusals and its migration.
    (
        "M01: the migration allocates the new dimensions",
        _M65_SCHEMA,
        "    SELECT n.node_id, d.dimension, 0, 0, 0, 0 FROM budget_node n\n",
        "    SELECT n.node_id, d.dimension, 1, 0, 0, 0 FROM budget_node n\n",
    ),
    (
        "M02: the migration loses the old spends",
        _M65_SCHEMA,
        "    FROM temp.budget_spend_18;\n",
        "    FROM temp.budget_spend_18 WHERE 0;\n",
    ),
    (
        "M03: a node allocated under the old contract",
        _M65_SCHEMA,
        "WHEN NEW.contract != 19\n",
        "WHEN 0\n",
    ),
    (
        "M04: a node's contract rewritten",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'a budget''s contract is fixed'); END;\n",
        "BEGIN SELECT 1; END;\n",
    ),
    (
        "M05: a PROXY_ONLY environment recorded with no allowance",
        _M65_SCHEMA,
        "WHEN (NEW.network = 'PROXY_ONLY') != (NEW.egress_upload_bytes IS NOT NULL)\n"
        "  OR (NEW.network = 'PROXY_ONLY') != (NEW.egress_download_bytes IS NOT NULL)\n",
        "WHEN 0\n",
    ),
    (
        "M06: an environment's allowance rewritten",
        _M65_SCHEMA,
        "BEGIN SELECT RAISE(ABORT, 'an environment''s delegated allowance is fixed'); END;\n",
        "BEGIN SELECT 1; END;\n",
    ),
    (
        "M07: an environment's allowance charged twice",
        _M65_SCHEMA,
        "CREATE UNIQUE INDEX budget_spend_once_per_environment\n",
        "CREATE INDEX budget_spend_once_per_environment\n",
    ),
    (
        "M08: a capture spend at any amount",
        _M65_SCHEMA,
        "                          WHEN 'process_output_bytes' THEN 2 * w.stream_limit END))\n",
        "                          WHEN 'process_output_bytes' THEN NEW.amount END))\n",
    ),
    (
        "M09: a wall-clock spend at any amount",
        _M65_SCHEMA,
        "                          WHEN 'workload_seconds' THEN w.wall_clock_s\n",
        "                          WHEN 'workload_seconds' THEN NEW.amount\n",
    ),
    (
        "M10: a proxy spend at any amount",
        _M65_SCHEMA,
        "                          WHEN 'proxy_bytes_out' THEN e.egress_upload_bytes\n",
        "                          WHEN 'proxy_bytes_out' THEN NEW.amount\n",
    ),
    (
        "M11: a proxy spend after its preparation",
        _M65_SCHEMA,
        "                      AND e.state = 'PREPARING' AND e.network = 'PROXY_ONLY'\n",
        "                      AND e.network = 'PROXY_ONLY'\n",
    ),
    (
        "M12: a hop spend at any byte count",
        _M65_SCHEMA,
        "                          WHEN 'net_bytes_out' THEN h.charge_out\n",
        "                          WHEN 'net_bytes_out' THEN NEW.amount\n",
    ),
    (
        "M13: a proxy spend on another run's environment",
        _M65_SCHEMA,
        "                      WHERE e.environment_id = NEW.environment_id AND e.run_id = "
        "n.run_id\n",
        "                      WHERE e.environment_id = NEW.environment_id\n",
    ),
)
BUDGET_LEDGER_EQUIVALENT = (
    (
        "E1: the root trigger's admission-instant check removed",
        "a root is inserted only by the admission's own transaction, at the instant the run is "
        "admitted, and the database allows one root per run; every ACTIVE run of an incarnation "
        "was admitted by it with its root, and every run an older incarnation held is reaped by "
        "the start, so no ACTIVE run without a root exists for a later root to be added to",
    ),
    (
        "E2: the Rust check that a dimension is its effect's removed",
        "the schema's CHECK refuses a spend row of a dimension its source may not spend, so the "
        "same charge fails in the same transaction; the Rust check only names the failure "
        "earlier",
    ),
    (
        "E3: the spend CHECK's dimension list per source removed (M6.5.1; M6.5's S22)",
        "schema 19's spend trigger compares the amount with the bound of the source's own "
        "dimensions only: for any other dimension its CASE is NULL, the comparison is never "
        "true, and the same spend is refused in the same statement; the CHECK is a second "
        "refusal of it",
    ),
)
BUDGET_LEDGER_EVIDENCE_DIR = ROOT / "target" / "m6-5-evidence" / "mutations"
BUDGET_LEDGER_RECORD_SCHEMA = "direwolf.m6-5.mutation-review"
BUDGET_LEDGER_RECORD_TESTS = (
    "tests/architecture/test_m6_5_budget_ledger.py"
    "::test_the_hierarchy_and_its_spends_are_test_builds_alone",
)


def _budget_ledger_record() -> None:
    """The record test as a detector (M6.5): BLOCKED, never passed, when it
    cannot run; KILLED when it fails."""
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *BUDGET_LEDGER_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) != len(BUDGET_LEDGER_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record test did not run")
        return
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if not failed:
        raise TaskError(f"BLOCKED: the record test did not run: {result.stdout[-400:]}")
    raise TaskError(f"record test failed: {', '.join(failed)}")


def _budget_ledger_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, cheapest first: the ledger's, schema's and
    routes' tests; the runtime's DWKP door; then the record test."""
    return (
        MutationStage(
            "budget-authority",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "state::budget::",
                "state::schema::",
                "state::workload_route::tests::budget::",
                "state::workload_route::tests::budget_resources::",
                "state::net_http::tests::m6_5_",
            ),
        ),
        MutationStage(
            "budget-dwkp",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--test",
                "transport_hostile",
                "--",
                "--exact",
                *BUDGET_DWKP_TESTS,
            ),
        ),
        MutationStage("budget-record", evidence=_budget_ledger_record),
    )


def budget_ledger_review(
    mutations: Sequence[tuple[str, str, str, str]] = BUDGET_LEDGER_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.5's mutation review, as M6.4's: see `_finding_review`."""
    return _finding_review(
        ("M6.5", "0085", "budget-ledger-mutations", BUDGET_LEDGER_RECORD_SCHEMA),
        "budget ledger",
        mutations,
        stages=_budget_ledger_stages(),
        build=("cargo", "build", "--locked", "-p", "dwkd-authority"),
        directory=BUDGET_LEDGER_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_budget_ledger_mutations() -> None:
    """Weaken each guard of M6.5's budget ledger in turn (ADR-0085,
    Proposed); the tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-5-evidence/mutations/. Linux, local, and never run beside
    another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the route tests need Linux; run it in WSL2")
    budget_ledger_review()


# M6.6 (ADR-0086, Proposed): the host `process.exec` floor as ADR-0078's
# assurance decision. Each guard weakened in turn -- the operator's opt-in,
# the shared classifier, the availability decision, the floor's answer and
# its order, the audit of it, and the test builds' exact-launch fixture (its
# executable, bytes, argv, scope, place below the gates and compilation
# condition). Every mutant must be KILLED by a named failing test, or by the
# record test for the compilation condition. Equivalents are
# HOST_EXECUTION_EQUIVALENT.
_M66_PROCESS = "crates/dwkd-authority/src/state/process.rs"
_M66_APPROVALS = "crates/dwkd-authority/src/state/approvals.rs"
HOST_EXECUTION_MUTATIONS = (
    (
        "H01: the operator's opt-in is not consulted",
        _M66_PROCESS,
        "    if !active.flags.security_allow_host_execution {\n"
        "        return Floor::HostExecutionDisabled;\n",
        "    if false {\n        return Floor::HostExecutionDisabled;\n",
    ),
    (
        "H02: A2 is available",
        _M66_APPROVALS,
        "    matches!(level, Assurance::A1)\n",
        "    matches!(level, Assurance::A1 | Assurance::A2)\n",
    ),
    (
        "H03: the classifier says A1 for the host",
        _M66_APPROVALS,
        "    if *action.environment() == Environment::Host\n        || injects_credential\n",
        "    if injects_credential\n",
    ),
    (
        "H04: the floor asks for A1, not the level the launch needs",
        _M66_PROCESS,
        "    if approvals::available(approvals::required(action, false)) {\n",
        "    if approvals::available(approvals::Assurance::A1) {\n",
    ),
    (
        "H05: an unavailable assurance passes the floor",
        _M66_PROCESS,
        "    } else {\n        Floor::AssuranceUnavailable\n    }\n}\n",
        "    } else {\n        Floor::Passed\n    }\n}\n",
    ),
    (
        "H06: an unavailable assurance is permitted",
        _M66_PROCESS,
        "            && matches!(self.floor, Floor::NotApplicable | Floor::Passed)\n",
        "            && matches!(\n"
        "                self.floor,\n"
        "                Floor::NotApplicable | Floor::Passed | Floor::AssuranceUnavailable\n"
        "            )\n",
    ),
    (
        "H07: the opt-in's refusal is not answered first",
        _M66_PROCESS,
        "        if self.floor == Floor::HostExecutionDisabled {\n"
        "            return ProcessDecisionReason::HostExecutionDisabled;\n"
        "        }\n",
        "",
    ),
    (
        "H08: the audit names an unavailable assurance as a missing approval",
        _M66_PROCESS,
        '                Floor::AssuranceUnavailable => "ASSURANCE_UNAVAILABLE",\n',
        '                Floor::AssuranceUnavailable => "APPROVAL_REQUIRED",\n',
    ),
    (
        "H09: the audit misstates the level a launch needs",
        _M66_PROCESS,
        "                .then(|| approvals::required(action.action(), false)"
        ".as_str().to_owned()),\n",
        '                .then(|| "A1".to_owned()),\n',
    ),
    (
        "H10: the fixture passes any argv",
        _M66_PROCESS,
        "                        && exact.args == launch.args\n",
        "",
    ),
    (
        "H11: the fixture passes any bytes at its path",
        _M66_PROCESS,
        "                        && exact.sha256 == executable.digest().to_string()\n",
        "",
    ),
    (
        "H12: the fixture passes another executable with the same bytes",
        _M66_PROCESS,
        "                    exact.executable == executable.path().to_string()\n"
        "                        && exact.sha256",
        "                    exact.sha256",
    ),
    (
        "H13: the fixture passes a launch the opt-in stopped",
        _M66_PROCESS,
        "        if floor == Floor::AssuranceUnavailable && exact {\n",
        "        if exact {\n",
    ),
    (
        "H14: the fixture outlives its scope",
        _M66_PROCESS,
        "            AUTHORIZED_LAUNCH.with(|slot| slot.borrow_mut().take());\n",
        "            let _ = &AUTHORIZED_LAUNCH;\n",
    ),
    (
        "H15: the fixture compiled into every Linux build",
        _M66_PROCESS,
        '#[cfg(all(test, target_os = "linux"))]\npub(crate) mod authorized {\n',
        '#[cfg(target_os = "linux")]\npub(crate) mod authorized {\n',
    ),
)
HOST_EXECUTION_EQUIVALENT = (
    (
        "E1: `permits()` accepting `Floor::ApprovalRequired`",
        "no build produces `Floor::ApprovalRequired`: the floor returns it only for a launch whose "
        "level `approvals::available` says can be verified, every host launch is A2 (ADR-0078 "
        "§1), and A2 is never available (OD-3); the variant is the floor's answer for a future "
        "verifier, so admitting it changes no decision this code can reach",
    ),
)
HOST_EXECUTION_EVIDENCE_DIR = ROOT / "target" / "m6-6-evidence" / "mutations"
HOST_EXECUTION_RECORD_SCHEMA = "direwolf.m6-6.mutation-review"
HOST_EXECUTION_RECORD_TESTS = (
    "tests/architecture/test_m6_6_host_execution.py"
    "::test_the_fixture_is_compiled_into_linux_unit_test_builds_alone",
)


def _host_execution_record() -> None:
    """The record test as a detector (M6.6): BLOCKED, never passed, when it
    cannot run; KILLED when it fails."""
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "python",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *HOST_EXECUTION_RECORD_TESTS,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=C3_STAGE_LIMIT,
        check=False,
    )
    if result.returncode == 0:
        passed = re.search(r"(\d+) passed", result.stdout)
        if passed is None or int(passed.group(1)) != len(HOST_EXECUTION_RECORD_TESTS):
            raise TaskError("NOT EXERCISED: the record test did not run")
        return
    failed = [line.split()[1] for line in result.stdout.splitlines() if line.startswith("FAILED ")]
    if not failed:
        raise TaskError(f"BLOCKED: the record test did not run: {result.stdout[-400:]}")
    raise TaskError(f"record test failed: {', '.join(failed)}")


def _host_execution_stages() -> tuple[MutationStage, ...]:
    """The review's detectors, cheapest first: the authority's process,
    credential-launch, classifier and genuine-A1 tests (the fake broker's);
    the released daemons' production floor; then the record test."""
    return (
        MutationStage(
            "host-authority",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "--",
                "state::process::",
                "state::secret_use::",
                "state::approvals::",
                "state::workload_route::tests::approval::m6_6_",
                # F-02's release test waits for a host launch to be decided;
                # a mutant that stops the fixture's launch at the floor holds
                # it to the stage's limit -- a TIMEOUT, never a kill, however
                # many named tests failed first. It is the concurrency
                # campaign's detector, not this one's.
                "--skip",
                "state::process::tests::f02_a_run_release_waits_for_a_decided_host_launch",
            ),
        ),
        MutationStage(
            "host-production",
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--test",
                "process_production",
            ),
        ),
        MutationStage("host-record", evidence=_host_execution_record),
    )


def host_execution_review(
    mutations: Sequence[tuple[str, str, str, str]] = HOST_EXECUTION_MUTATIONS,
    *,
    root: Path | None = None,
    tests: Callable[..., SuiteRun] = run_tests,
) -> dict[str, object]:
    """M6.6's mutation review, as M6.5's: see `_finding_review`."""
    return _finding_review(
        ("M6.6", "0086", "host-execution-mutations", HOST_EXECUTION_RECORD_SCHEMA),
        "host execution",
        mutations,
        stages=_host_execution_stages(),
        # The released daemons' suite spawns the broker Cargo builds.
        build=("cargo", "build", "--locked", "-p", "dwkd-authority", "-p", "dwkd-broker"),
        directory=HOST_EXECUTION_EVIDENCE_DIR if root is None else root,
        tests=tests,
    )


def task_host_execution_mutations() -> None:
    """Weaken each guard of M6.6's host floor in turn (ADR-0086, Proposed);
    the tests must catch every one.

    The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept in
    target/m6-6-evidence/mutations/. Linux, local, and never run beside
    another build.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the process tests need Linux; run it in WSL2")
    host_execution_review()


# M5d.3 (ADR-0052 §7): a sandboxed `process.exec` that consumes a credential.
SECRET_SANDBOX_BROKER_TESTS = (
    "linux::a_descriptor_secret_reaches_the_program_on_descriptor_three_and_nowhere_else",
    "linux::an_environment_secret_reaches_the_program_as_its_variable_and_nowhere_else",
    "linux::the_output_is_redacted_of_the_value_even_split_across_reads",
    "linux::every_malformed_handoff_is_refused_and_the_value_is_read_only_after_the_judgement",
    "linux::the_launcher_runs_nothing_for_a_frame_or_a_name_it_does_not_accept",
    "linux::a_broker_that_stops_after_reading_the_value_runs_nothing",
)
SECRET_SANDBOX_AUTHORITY_TESTS = (
    "linux::the_public_route_delivers_a_credential_to_the_sandboxed_launch_and_never_to_the_runtime",
    "linux::a_crash_in_a_credential_bearing_launch_leaves_it_unknown_and_its_environment_gone",
    "linux::the_shipped_packs_never_let_a_launch_use_a_credential",
    "linux::production_serve_delivers_a_credential_from_the_operators_files_and_survives_its_death",
)

# Every (suite, case) M5d.3's evidence must report, exercised.
#   authority-workload-secret  the REAL authority and REAL kernel-keyring values
#                              against a FAKE broker that reads the one-shot pipe
#                              it is handed (labelled so: not delivery) -- read
#                              once after both intents, C before B, both gates,
#                              every refusal and denial reading nothing, the
#                              revision checks, failures before anything ran,
#                              every crash window, no host fallback;
#   sandbox-secret             the released broker handing a synthetic value to
#                              a workload in a REAL environment it prepared, over
#                              its runtime client's standard input, through the
#                              pinned probe as the launcher: fd 3 and the
#                              operator's variable, the residual inheritance
#                              measured, absence from the runtime's records,
#                              events and logs, redaction across reads, every
#                              malformed handoff and frame refused;
#   sandbox-authority-secret   the REAL authority, the released broker, a REAL
#                              runtime and a REAL DWKP client -- the server seam
#                              and the released `serve --sandbox-config
#                              --secrets-file` -- delivery, redaction, refusals,
#                              crash windows, the shipped packs, replays.
SECRET_SANDBOX_UNIT_CASES = tuple(
    ("authority-workload-secret", case)
    for case in (
        "read-once-after-both-intents",
        "kernel-chooses-c-before-b",
        "intent-linked-recorded-counted",
        "no-plaintext-in-kernel-db-or-audit",
        "replay-never-hands-over-again",
        "ordinary-launch-unchanged",
        "preview-reads-nothing",
        "v5-cannot-name-a-credential",
        "refused-not-configured",
        "refused-consumer-not-allowed",
        "refused-another-executable",
        "refused-egress-only",
        "refused-reserved-variable",
        "not-granted-denied",
        "stored-grant-replaced",
        "stored-grant-revoked",
        "no-refusal-reaches-the-broker",
        "default-deny",
        "host-rule-is-no-sandbox-rule",
        "approval-required",
        "obligation-unenforceable",
        "failed-backend-missing",
        "failed-nul-in-a-variable",
        "broker-refusal-failed",
        "unknown-start-unknown-use",
        "missing-redaction-count-unknown",
        "crash-1",
        "crash-2",
        "crash-q",
        "crash-3",
        "crash-4",
        "crash-5",
        "crash-6",
        "crash-8",
        "crash-t",
        "crash-r",
        "crash-0",
        "crash-s",
        "crash-9",
        "no-host-fallback",
    )
)
SECRET_SANDBOX_CASES = (
    *(
        ("sandbox-secret", case)
        for case in (
            "fd-at-spawn-delivers-exactly-the-value",
            "fd-at-spawn-one-shot",
            "fd-at-spawn-stdin-is-dev-null",
            "fd-at-spawn-only-descriptor-three",
            "fd-at-spawn-residue-clean",
            "fd-at-spawn-inherited-by-a-descendant",
            "fd-at-spawn-with-hygiene",
            "fd-at-spawn-not-in-inspect-logs-events-argv",
            "broker-log-names-the-mode-only",
            "env-at-spawn-delivers-exactly-the-value",
            "env-at-spawn-only-its-variable-added",
            "env-at-spawn-no-extra-descriptor",
            "env-at-spawn-inherited-by-a-descendant",
            "env-at-spawn-with-hygiene",
            "env-at-spawn-not-in-inspect-logs-events-argv",
            "redacted-across-reads-fd",
            "redacted-across-reads-env",
            "refused-not-a-pipe",
            "refused-a-write-end",
            "refused-a-stalled-pipe",
            "refused-empty",
            "refused-past-32-kib",
            "refused-nul-in-a-variable",
            "refused-not-three-descriptors",
            "value-unread-when-the-judgement-refuses",
            "collected-only-under-its-generation",
            "an-ordinary-workload-is-unchanged",
            "launcher-accepts-one-exact-frame",
            "launcher-refuses-every-other-frame",
            "launcher-refuses-reserved-names-and-bad-words",
            "crash-after-read-nothing-ran",
        )
    ),
    *(
        ("sandbox-authority-secret", case)
        for case in (
            "public-plan-states-both-actions",
            "public-fd-at-spawn-delivered",
            "public-env-at-spawn-delivered",
            "public-echo-redacted",
            "public-no-plaintext-durable-or-logged",
            "public-never-on-the-host",
            "public-replay-refused",
            "public-preview-reads-nothing",
            "public-ungranted-handle-denied",
            "public-unconfigured-handle-refused",
            "public-ordinary-launch-unchanged",
            "public-hostile-credential-frames-refused",
            "crash-r6-after-handoff",
            "crash-r8-broker-running-it",
            "shipped-safe-denies-a-launch-credential",
            "shipped-balanced-denies-a-launch-credential",
            "shipped-power-denies-a-launch-credential",
            "production-serve-delivers-from-the-operators-files",
            "production-crash-mid-workload-unknown-destroyed",
            "production-replay-after-restart-refused",
            "production-no-plaintext-durable",
        )
    ),
)


def task_sandbox_secret_evidence() -> None:
    """M5d.3's evidence (ADR-0052 §7): secret modes B and C inside the sandbox.

    First the authority's pipeline against a fake broker with real kernel-
    keyring values (every case required: no keyring is NOT EXERCISED, which
    fails); then, on a real OCI runtime, the released broker delivering a
    synthetic credential through the trusted launcher, and the real
    authority reached by a real DWKP client through the seam and the
    released `serve`. Every suite must run every test; no container the
    evidence made may remain, and none that was there may be gone. Linux only.
    """
    unit = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "state::workload_route::tests::secret::",
        "--nocapture",
        "--test-threads=1",
    )
    require_tests_ran(unit)
    require_attributed_evidence(unit, SECRET_SANDBOX_UNIT_CASES, SECRET_EVIDENCE_PREFIX)
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    outputs: list[str] = []
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        for package, test, names in (
            ("dwkd-broker", "sandbox_secret", SECRET_SANDBOX_BROKER_TESTS),
            ("dwkd-authority", "sandbox_secret", SECRET_SANDBOX_AUTHORITY_TESTS),
        ):
            output = run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                test,
                "--",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                *names,
            )
            summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
            expected = f"test result: ok. {len(names)} passed; 0 failed; 0 ignored"
            if len(summaries) != 1 or not summaries[0].startswith(expected):
                raise TaskError(
                    f"the {package} {test} suite did not run all of its tests: expected "
                    f"`{expected}`, got {summaries or 'no summary'}"
                )
            outputs.append(output)
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    require_attributed_evidence("\n".join(outputs), SECRET_SANDBOX_CASES)
    uvrun("dwcheck", "closure", "--report")


# M5d.3's mutation review: each line weakens one guard of a workload's
# credential, one at a time. Each mutant must compile and must fail the
# guards' unit suites or `sandbox-secret-evidence`; the file is then
# restored, and its SHA-256 proves it byte-identical.
SECRET_SANDBOX_MUTATIONS = (
    # Where the value travels (§2).
    (
        "an ordinary workload attaches standard input",
        "crates/dwkd-broker/src/sandbox/workload_plan.rs",
        "        None,\n        words(&[PROBE_PATH, PROBE_LAUNCH, profile]),",
        '        Some("--interactive"),\n        words(&[PROBE_PATH, PROBE_LAUNCH, profile]),',
    ),
    (
        "the secret plan attaches nothing",
        "crates/dwkd-broker/src/sandbox/workload_secret_plan.rs",
        "    super::workload_plan::run_with(container, workload, Some(ATTACH_STDIN), launcher)",
        "    super::workload_plan::run_with(container, workload, None, launcher)",
    ),
    (
        "the launch helper sends the value unframed",
        "crates/dwkd-broker/src/process/launch.rs",
        "secret_pipe(s.needle.value(), s.delivery == Delivery::Stdin)",
        "secret_pipe(s.needle.value(), false)",
    ),
    (
        "the authority's link sends no secret descriptor",
        "crates/dwkd-authority/src/broker/link.rs",
        "    fds.push(pipe.into_transfer_descriptor());",
        "    drop(pipe);",
    ),
    # The broker's read (§3).
    (
        "the broker reads the value before it judges",
        "crates/dwkd-broker/src/sandbox/mod.rs",
        "        let judged = env\n"
        "            .ready_workload(&work.handle, &work.spec, &work.program)\n"
        "            .map_err(judgement)\n"
        "            .and_then(|()| secret_run(work.secret.as_ref())"
        ".map_err(OutcomeResult::Refused));",
        "        let early = secret_run(work.secret.as_ref()).map_err(OutcomeResult::Refused);\n"
        "        let judged = env\n"
        "            .ready_workload(&work.handle, &work.spec, &work.program)\n"
        "            .map_err(judgement)\n"
        "            .and(early);",
    ),
    (
        "a NUL reaches a variable",
        "crates/dwkd-broker/src/sandbox/mod.rs",
        "    if secret.delivery == SecretDelivery::EnvAtSpawn && value.contains(&0) {",
        "    if false && secret.delivery == SecretDelivery::EnvAtSpawn && value.contains(&0) {",
    ),
    (
        "a secret-bearing start is answered as an ordinary one",
        "crates/dwkd-broker/src/sandbox/mod.rs",
        "                Some(started) => "
        "OutcomeResult::done(BrokerDone::workload_secret_start(started)),",
        "                Some(started) => "
        "OutcomeResult::done(BrokerDone::workload_start(started)),",
    ),
    # The return path (§7).
    (
        "the drain does not redact",
        "crates/dwkd-broker/src/process/run.rs",
        "                redactor.feed(bytes, &mut |out| keep(&mut kept, &mut cut, limit, out));",
        "                let _ = redactor;\n"
        "                keep(&mut kept, &mut cut, limit, bytes);",
    ),
    (
        "the redaction count is not reported",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "            redactions: secret_bearing"
        ".then(|| u32::try_from(done.redactions).unwrap_or(u32::MAX)),",
        "            redactions: secret_bearing.then_some(0),",
    ),
    # The launcher (§4).
    (
        "the launcher accepts a frame with bytes after it",
        "crates/dwk-sandbox-probe/src/launch.rs",
        "Some(filled) == length.checked_add(prefix)",
        "Some(filled) >= length.checked_add(prefix)",
    ),
    (
        "the launcher lets a proxy variable carry a secret",
        "crates/dwk-sandbox-probe/src/launch.rs",
        "    valid_secret_env_name(name) && !profile::sandbox_secret_name_reserved(name)",
        "    valid_secret_env_name(name)",
    ),
    (
        "the launcher leaves standard input attached",
        "crates/dwk-sandbox-probe/src/launch.rs",
        "        if delivered.is_none() || quiet_stdin().is_none() {",
        "        if delivered.is_none() {",
    ),
    # The authority's decision (§5).
    (
        "permission to run the executable is permission to use the secret",
        "crates/dwkd-authority/src/state/workload.rs",
        "        self.workload_permits() && self.injection.as_ref().is_none_or(SpawnGate::permits)",
        "        self.workload_permits()",
    ),
    (
        "the plan states the injection allowed whatever both gates said",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "            effect: effect_of(gate.permits()),",
        "            effect: effect_of(true),",
    ),
    (
        "mode B before mode C",
        "crates/dwkd-authority/src/secret/select.rs",
        "            [InjectionMode::FdAtSpawn, InjectionMode::EnvAtSpawn]",
        "            [InjectionMode::EnvAtSpawn, InjectionMode::FdAtSpawn]",
    ),
    (
        "any executable is a spawn consumer",
        "crates/dwkd-authority/src/secret/select.rs",
        "            if !consumers.iter().any(|allowed| allowed == *consumer) {",
        "            if false && !consumers.iter().any(|allowed| allowed == *consumer) {",
    ),
    (
        "a variable the environment sets reaches the broker",
        "crates/dwkd-authority/src/state/secret_use/spawn.rs",
        "                .filter(|name| sandbox_secret_name_allowed(name))",
        "                .filter(|_| true)",
    ),
    (
        "a variable's NUL is handed over",
        "crates/dwkd-authority/src/secret/handoff.rs",
        "    !material.expose().contains(&0)",
        "    !material.expose().is_empty()",
    ),
    (
        "a credential is sent with no execution environment",
        "crates/dwkd-authority/src/state/workload_route.rs",
        "            if exec.credential_handle.is_some() {\n"
        "                return self.credential_without_environment(caller, message, invoke);\n"
        "            }",
        "            if exec.credential_handle.is_some() && false {\n"
        "                return self.credential_without_environment(caller, message, invoke);\n"
        "            }",
    ),
    # Durable state (§6).
    (
        "a credential-bearing launch records no use",
        "crates/dwkd-authority/src/state/workload.rs",
        "        (Some((asked, prepared)), Some(gate)) => Ok(Some(spawn::record_intent(\n"
        "            work,\n"
        "            (asked, prepared.clone()),\n"
        "            (active, &gate.record),\n"
        "            invocation,\n"
        "        )?)),",
        "        (Some(_), Some(_)) => Ok(None),",
    ),
    (
        "an unknown ending counts a delivery",
        "crates/dwkd-authority/src/state/secret_use/spawn.rs",
        "        Workload::Unknown { .. } => Ending::Unknown,",
        "        Workload::Unknown { .. } => Ending::Injected,",
    ),
    (
        "a missing redaction count is believed",
        "crates/dwkd-authority/src/state/workload_ops.rs",
        "        )) if done.redactions.is_some() != started.intent.secret.is_some() => Some((",
        "        )) if false && done.redactions.is_some() != started.intent.secret.is_some()"
        " => Some((",
    ),
)


def _secret_guard_suites() -> None:
    """The suites that prove M5d.3's guards without a runtime: the shared
    contract, the broker's plans and drains, and the authority's selection,
    decision, ledger and route against a fake broker with keyring values."""
    run("cargo", "test", "--locked", "-p", "dwk-proto", "--lib")
    run("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker")
    run(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "state::",
        "secret::",
    )


def task_sandbox_secret_mutations() -> None:
    """Weaken each M5d.3 guard in turn; a unit suite or the evidence must
    catch every one.

    Slow: a mutant no unit suite catches runs the whole
    sandbox-secret-evidence. Every file is restored byte-identically whatever
    happens, and checked. Never run it beside another build.
    """
    killed: list[str] = []
    for what, rel, old, new in SECRET_SANDBOX_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
        print(f"{BOLD}mutant: {what}{OFF}")
        outcome = "survived"
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            try:
                run(
                    "cargo",
                    "test",
                    "--locked",
                    "--no-run",
                    "-p",
                    "dwk-proto",
                    "-p",
                    "dwk-sandbox-probe",
                    "-p",
                    "dwkd-broker",
                    "-p",
                    "dwkd-authority",
                )
            except TaskError:
                outcome = "did not compile"
            else:
                try:
                    _secret_guard_suites()
                except TaskError as exc:
                    outcome = f"killed by a unit suite: {str(exc)[:160]}"
                else:
                    try:
                        task_sandbox_secret_evidence()
                    except TaskError as exc:
                        outcome = f"killed by the evidence: {str(exc)[:160]}"
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if not outcome.startswith("killed"):
            raise TaskError(f"mutant `{what}` {outcome}: nothing guards it")
        killed.append(what)
        print(f"{GREEN}mutant {outcome[:60]}: {what}{OFF}")
    print(
        f"{GREEN}sandbox secret mutation review: {len(killed)} of "
        f"{len(SECRET_SANDBOX_MUTATIONS)} killed{OFF}"
    )


# --- M5d.4: workspace ownership and the measured disk quota (ADR-0052 §§6, 10) ---

WORKSPACE_EVIDENCE_PREFIX = "WORKSPACE-EVIDENCE "
# The workspace group (OD-3(a)): the workload's own primary gid.
WORKSPACE_GID = 10001
# Each provisioned workspace's size, and the quota the evidence declares.
WORKSPACE_QUOTA = 64 << 20

# The in-process half, printed as WORKSPACE-EVIDENCE lines:
#   broker-exchange  the broker's own unit suite: the workspace group's
#                    convention refused unchanged, no room its own class, and a
#                    REAL full tmpfs -- the test's own, in an unprivileged user
#                    and mount namespace -- refusing a write, a creation and a
#                    deletion with nothing changed;
#   authority-route  the REAL authority and store against a FAKE broker
#                    (labelled so: not containment) -- a workspace not the
#                    contract's refused before the broker hears of it, the
#                    contract said, no name change or reclamation while a
#                    workload may run in the workspace, a replaced root taking
#                    its environment down, drift answered as not clean.
WORKSPACE_UNIT_CASES = (
    *(
        ("broker-exchange", case)
        for case in (
            "broker-group-convention-refused",
            "broker-full-filesystem-write",
            "broker-full-filesystem-create",
            "broker-full-filesystem-delete",
            "broker-full-filesystem-nothing-changed",
        )
    ),
    *(
        ("authority-route", case)
        for case in (
            "authority-unbounded-workspace-refused",
            "authority-refused-before-the-broker",
            "authority-unverified-workspace-said",
            "authority-write-excluded-during-a-workload",
            "authority-other-runs-write-excluded",
            "authority-read-served-during-a-workload",
            "authority-write-after-the-workload",
            "authority-unknown-environment-excludes",
            "authority-destroying-environment-excludes",
            "authority-reclamation-waits-for-the-workload",
            "authority-replaced-workspace-destroys",
            "authority-workspace-drift-answered-not-clean",
        )
    ),
)

# The real-container half, selected by name. What any Linux host with a
# runtime runs: the evidence's own scratch workspace, under the
# unverified-evidence waiver where a case says so.
WORKSPACE_BROKER_TESTS = (
    "linux::workspace::a_broker_not_told_to_allow_it_refuses_an_unverified_workspace",
    "linux::workspace::a_bound_the_probe_does_not_find_is_refused_and_its_container_removed",
    # M5d.1's, again: nothing outside the workspace is reachable from it.
    "linux::nothing_outside_the_workspace_is_reachable_from_a_workload",
)
WORKSPACE_AUTHORITY_TESTS = (
    "linux::workspace::an_unprovisioned_workspace_is_refused_in_production_before_the_broker",
    "linux::workspace::production_serve_refuses_a_workspace_it_cannot_bound",
    "linux::workspace::what_a_workload_makes_takes_the_workspace_umask_and_stays_in_the_workspace",
    "linux::workspace::a_brokered_change_waits_while_a_workload_may_write_the_workspace",
)
# What only an operator-provisioned host runs (`DW_WORKSPACE_PRIVILEGED=1`):
# the group 10001 with this process in it, filesystems of their own made and
# undone here, `sudo` to change them.
WORKSPACE_PRIVILEGED_BROKER_TESTS = (
    "linux::workspace::a_provisioned_workspace_is_accepted_and_judged_again_before_work",
)
WORKSPACE_PRIVILEGED_AUTHORITY_TESTS = (
    "linux::workspace::a_bounded_workspace_is_shared_by_its_group_and_nobody_else",
    "linux::workspace::a_root_not_as_the_contract_says_is_refused_and_never_repaired",
    "linux::workspace::a_workspace_changed_under_a_ready_environment_takes_it_down_first",
    "linux::workspace::a_full_workspace_fails_cleanly_and_borrows_from_no_other",
    "linux::workspace::production_serve_runs_in_a_bounded_workspace",
)

# Every (suite, case) the real-container half must report, exercised.
#   sandbox-workspace            the released broker judging the probe's facts
#                                against the bound it was sent, this process
#                                playing the authority;
#   sandbox-authority-workspace  the REAL authority, the released broker, a
#                                REAL runtime and (M5d.2's route) a REAL DWKP
#                                client, the released `serve --sandbox-config`
#                                included;
#   sandbox-workload             M5d.1's reachability cases, run again.
WORKSPACE_CASES = (
    *(
        ("sandbox-workspace", case)
        for case in (
            "broker-unverified-workspace-refused-without-the-flag",
            "broker-unbounded-directory-refused",
            "broker-forged-capacity-refused",
            "broker-forged-identity-refused",
            "broker-host-and-container-identity-agree",
            "broker-runtime-probe-disagreement-refused",
        )
    ),
    *(
        ("sandbox-workload", case)
        for case in (
            "workload-root-read-only",
            "workload-etc-read-only",
            "workload-dot-dot-escape-refused",
            "workload-tmp-writable",
            "workload-workspace-writable-as-10001",
            "workload-no-runtime-socket",
            "workload-no-host-path",
        )
    ),
    *(
        ("sandbox-authority-workspace", case)
        for case in (
            "authority-unprovisioned-workspace-refused-before-the-broker",
            "authority-unprovisioned-workspace-runs-nothing",
            "production-serve-unprovisioned-workspace-refused",
            "umask-0007-through-the-direct-launcher",
            "workspace-tmp-var-tmp-distinct",
            "exclusion-while-a-workload-runs",
            "exclusion-lifted-when-the-workload-ended",
        )
    ),
)
WORKSPACE_PRIVILEGED_CASES = (
    *(
        ("sandbox-workspace", case)
        for case in (
            "broker-bounded-tmpfs-accepted",
            "broker-bounded-ext4-accepted",
            "broker-capacity-drift-refused-before-work",
        )
    ),
    *(
        ("sandbox-authority-workspace", case)
        for case in (
            "bounded-tmpfs-accepted",
            "host-and-container-identity-agree",
            "workload-makes-broker-reads",
            "broker-makes-workload-modifies",
            "broker-replaces-workload-reads",
            "another-identity-cannot-write-or-read",
            "wrong-gid-refused",
            "missing-setgid-refused",
            "group-only-mode-world-readable-refused",
            "world-writable-root-refused",
            "workload-owned-root-refused",
            "foreign-owned-root-refused",
            "quota-mismatch-refused",
            "unbounded-host-directory-refused",
            "subdirectory-of-a-bounded-filesystem-refused",
            "capacity-drift-destroys-before-the-workload",
            "mount-substitution-destroys-before-the-workload",
            "bounded-ext4-accepted",
            "workload-fills-to-enospc",
            "full-workspace-write-fails-unchanged",
            "other-workspace-unaffected",
            "space-recovered-after-removal",
            "durability-valid-after-a-full-workspace",
            "production-serve-bounded-workspace",
        )
    ),
)
# Both halves, judged as one output on a provisioned host: a table of its own
# name, so what the task judged is kept for the M5 gate by that name.
WORKSPACE_ALL_CASES = WORKSPACE_CASES + WORKSPACE_PRIVILEGED_CASES


def workspace_privileged() -> bool:
    """Whether this run may provision workspaces: filesystems of their own,
    mounted and undone with passwordless sudo. Never inferred: only
    `DW_WORKSPACE_PRIVILEGED=1` says so, and a developer's machine is never
    changed without it."""
    return os.environ.get("DW_WORKSPACE_PRIVILEGED", "").strip() == "1"


def _workspace_base() -> Path:
    """Where the provisioned workspaces are mounted: never inside the
    workload evidence's own directory, which its setup removes."""
    return Path(os.environ.get("DW_WORKSPACE_BASE", str(Path.home() / ".cache" / "dw-m5d4")))


def _mounted_under(base: Path) -> list[str]:
    """Every mount point under `base`, in the order they were mounted."""
    prefix = f"{base}/"
    points = []
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) > 4 and fields[4].startswith(prefix):
            points.append(fields[4])
    return points


def _provision_workspaces(base: Path) -> dict[str, str]:
    """An operator's provisioning, for the evidence only (ADR-0052 §6):
    two `tmpfs` workspaces and a loop-mounted `ext4` image, each exactly the
    quota's size, `nosuid,nodev`, its root this user's, of the workspace
    group, mode 2770; and a directory provisioned the same on the host's own
    filesystem, bounded by nothing of its own. Nothing the developer owns is
    touched: every path is under `base`, made here and undone after."""
    groups = subprocess.run(["id", "-G"], capture_output=True, text=True, check=True).stdout
    if str(WORKSPACE_GID) not in groups.split():
        raise TaskError(
            f"NOT EXERCISED: this process is not a member of the workspace group "
            f"{WORKSPACE_GID}; the hosted job creates it, adds the runner to it and runs "
            "`make` again under `sudo -u $USER`"
        )
    if subprocess.run(["sudo", "-n", "true"], capture_output=True, check=False).returncode != 0:
        raise TaskError("NOT EXERCISED: DW_WORKSPACE_PRIVILEGED=1 but `sudo -n` cannot run")
    mkfs = shutil.which("mkfs.ext4") or next(
        (p for p in ("/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4") if Path(p).exists()), None
    )
    if mkfs is None:
        raise TaskError("NOT EXERCISED: no mkfs.ext4 for the loop-mounted workspace")
    if base.exists():
        _unprovision_workspaces(base)
    base.mkdir(mode=0o755, parents=True)
    uid = os.getuid()
    roots = {name: base / name for name in ("tmpfs", "second", "ext4", "unbounded")}
    for name in ("tmpfs", "second"):
        roots[name].mkdir()
        run(
            "sudo",
            "-n",
            "mount",
            "-t",
            "tmpfs",
            "-o",
            f"size={WORKSPACE_QUOTA},mode=2770,uid={uid},gid={WORKSPACE_GID},nosuid,nodev",
            f"dw-workspace-{name}",
            str(roots[name]),
        )
    image = base / "ext4.img"
    with image.open("wb") as handle:
        os.posix_fallocate(handle.fileno(), 0, WORKSPACE_QUOTA)
    run(mkfs, "-q", "-F", "-E", f"root_owner={uid}:{WORKSPACE_GID}", str(image))
    roots["ext4"].mkdir()
    run("sudo", "-n", "mount", "-o", "loop,nosuid,nodev", str(image), str(roots["ext4"]))
    run("sudo", "-n", "chown", f"{uid}:{WORKSPACE_GID}", str(roots["ext4"]))
    run("sudo", "-n", "chmod", "2770", str(roots["ext4"]))
    roots["unbounded"].mkdir()
    os.chown(roots["unbounded"], -1, WORKSPACE_GID)
    roots["unbounded"].chmod(0o2770)
    for name, root in roots.items():
        st = root.stat()
        if (st.st_uid, st.st_gid, st.st_mode & 0o7777) != (uid, WORKSPACE_GID, 0o2770):
            raise TaskError(f"the {name} workspace was not provisioned as the contract says")
    print(f"{BOLD}workspace provisioning{OFF} (undone after)")
    for name, root in roots.items():
        stat = os.statvfs(root)
        print(f"  {name:<10} {root}  {stat.f_blocks * stat.f_frsize} bytes")
    return {
        "DW_WORKSPACE_TMPFS": str(roots["tmpfs"]),
        "DW_WORKSPACE_SECOND": str(roots["second"]),
        "DW_WORKSPACE_EXT4": str(roots["ext4"]),
        "DW_WORKSPACE_UNBOUNDED": str(roots["unbounded"]),
        "DW_WORKSPACE_QUOTA": str(WORKSPACE_QUOTA),
        "DW_WORKSPACE_PEER": os.environ.get("DW_WORKSPACE_PEER", "nobody"),
    }


def _unprovision_workspaces(base: Path) -> None:
    """Undo `_provision_workspaces`, and prove it: no mount left under
    `base` (an over-mount a failed case left included), no loop device on
    the image, and `base` itself gone -- or never made, when the run failed
    before it provisioned anything."""
    for _ in range(8):
        points = _mounted_under(base)
        if not points:
            break
        for point in reversed(points):
            subprocess.run(["sudo", "-n", "umount", point], capture_output=True, check=False)
    left = _mounted_under(base)
    if left:
        raise TaskError(f"cleanup: still mounted under {base}: {left}")
    image = base / "ext4.img"
    if image.exists():
        loops = subprocess.run(
            ["sudo", "-n", "losetup", "--associated", str(image)],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if loops:
            raise TaskError(f"cleanup: a loop device still holds {image}: {loops}")
    if base.exists():
        shutil.rmtree(base)
    if base.exists():
        raise TaskError(f"cleanup: {base} remains")
    report_cleanup("cleanup: no workspace mount, loop device or directory remains")


def task_sandbox_workspace_evidence() -> None:
    """M5d.4's evidence: `_sandbox_workspace_evidence`, its privileged half
    required."""
    _sandbox_workspace_evidence(require_privileged=True)


def _sandbox_workspace_evidence(*, require_privileged: bool) -> None:
    """M5d.4's evidence (ADR-0052 §§6, 10, 17; OD-3(a), OD-6): workspace
    ownership and the measured disk quota.

    In process: the broker's group convention, no-room class and a REAL full
    tmpfs; the authority's contract and exclusions against a FAKE broker.
    Then real containers: the released broker judging the probe's facts
    against the bound it was sent, and the real authority over a real
    runtime -- what any host runs on the evidence's own scratch workspace,
    and, only where `DW_WORKSPACE_PRIVILEGED=1` (the hosted runner),
    operator-provisioned filesystems of their own: interoperation through the
    group, refusals that never repair, drift and mount substitution, a real
    ENOSPC on a dedicated 64 MiB ext4 image with another workspace untouched,
    and the released `serve --sandbox-config` with a quota.

    Every case must report at its level with what enforced it (M5e.1), a
    provisioned host's at its own. Without the privileged half the task
    FAILS, NOT EXERCISED, after reporting the rest: the unverified-workspace waiver is
    never evidence of the production guarantee. No container, mount, loop
    device or directory the evidence made may remain. Linux only.
    """
    unit = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-broker",
        "--bin",
        "dwkd-broker",
        "--",
        "exchange::tests::workspace::",
        "--nocapture",
        "--test-threads=1",
    )
    unit += run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "state::workload_route::tests::workspace::",
        "--nocapture",
        "--test-threads=1",
    )
    require_attributed_evidence(unit, WORKSPACE_UNIT_CASES, WORKSPACE_EVIDENCE_PREFIX)
    privileged = workspace_privileged()
    base = _workspace_base()
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    suites = [
        ("dwkd-broker", "sandbox_workload", WORKSPACE_BROKER_TESTS),
        ("dwkd-authority", "sandbox_workload", WORKSPACE_AUTHORITY_TESTS),
    ]
    outputs: list[str] = []
    try:
        if privileged:
            os.environ.update(_provision_workspaces(base))
            suites += [
                ("dwkd-broker", "sandbox_workload", WORKSPACE_PRIVILEGED_BROKER_TESTS),
                ("dwkd-authority", "sandbox_workload", WORKSPACE_PRIVILEGED_AUTHORITY_TESTS),
            ]
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        for package, test, names in suites:
            output = run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                package,
                "--test",
                test,
                "--",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                *names,
            )
            summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
            expected = f"test result: ok. {len(names)} passed; 0 failed; 0 ignored"
            if len(summaries) != 1 or not summaries[0].startswith(expected):
                raise TaskError(
                    f"the {package} {test} workspace suite did not run all of its tests: "
                    f"expected `{expected}`, got {summaries or 'no summary'}"
                )
            outputs.append(output)
    finally:
        if privileged or base.exists():
            _unprovision_workspaces(base)
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    if privileged:
        # One account of both halves: their lines are one output.
        require_attributed_evidence("\n".join(outputs), WORKSPACE_ALL_CASES)
        uvrun("dwcheck", "closure", "--report")
        return
    require_attributed_evidence("\n".join(outputs), WORKSPACE_CASES)
    if not require_privileged:
        # A mutant's run: what could run here ran; the privileged half
        # is NOT EXERCISED, and never counted as a kill.
        print(
            f"NOT EXERCISED (not counted): {len(WORKSPACE_PRIVILEGED_CASES)} privileged "
            "workspace case(s)"
        )
        return
    raise TaskError(
        f"NOT EXERCISED: {len(WORKSPACE_PRIVILEGED_CASES)} case(s) need an "
        "operator-provisioned workspace -- the group 10001, filesystems of their own, "
        "sudo -- which only DW_WORKSPACE_PRIVILEGED=1 provisions (the hosted "
        "`sandbox-workspace` job). The unverified-workspace waiver is not evidence of "
        "the production guarantee: "
        + ", ".join(f"{suite}/{case}" for suite, case in WORKSPACE_PRIVILEGED_CASES)
    )


# The mutation review (ADR-0052 §17): each line weakens one guard of M5d.4's,
# in the source, one at a time. Each mutant must compile and must fail the
# guards' unit suites or the workspace evidence that can run here; the file is
# then restored, and its SHA-256 proves it byte-identical. A mutant that
# survives, or does not compile, fails the review.
WORKSPACE_MUTATIONS = (
    # The authority's contract (state/workspace.rs).
    (
        "a root the workload or a stranger owns is accepted",
        "crates/dwkd-authority/src/state/workspace.rs",
        "    if measured.uid == WORKLOAD_UID"
        " || (measured.uid != 0 && measured.uid != context.authority_uid)\n",
        "    if false\n        && (measured.uid == WORKLOAD_UID"
        " || (measured.uid != 0 && measured.uid != context.authority_uid))\n",
    ),
    (
        "a root of another group is accepted",
        "crates/dwkd-authority/src/state/workspace.rs",
        "    if measured.gid != WORKSPACE_GROUP {",
        "    if false && measured.gid != WORKSPACE_GROUP {",
    ),
    (
        "a root of another mode is accepted",
        "crates/dwkd-authority/src/state/workspace.rs",
        "    if measured.mode != WORKSPACE_ROOT_MODE {",
        "    if measured.mode & WORKSPACE_ROOT_MODE != WORKSPACE_ROOT_MODE {",
    ),
    (
        "an authority outside the group is accepted",
        "crates/dwkd-authority/src/state/workspace.rs",
        '        Some(false) => return Err("WORKSPACE_GROUP_MEMBERSHIP"),',
        "        Some(false) => {}",
    ),
    (
        "a filesystem larger than the quota is accepted",
        "crates/dwkd-authority/src/state/workspace.rs",
        "    if bytes > quota {",
        "    if false && bytes > quota {",
    ),
    (
        "a filesystem far below the quota is accepted",
        "crates/dwkd-authority/src/state/workspace.rs",
        "    if !capacity_within_quota(bytes, quota) {",
        "    if bytes > quota && !capacity_within_quota(bytes, quota) {",
    ),
    (
        "the authority's own files may share the workspace's filesystem",
        "crates/dwkd-authority/src/state/workspace.rs",
        '            Some(found) if found == device => return Err("WORKSPACE_FILESYSTEM_SHARED"),',
        "            Some(found) if found == device && false => {\n"
        '                return Err("WORKSPACE_FILESYSTEM_SHARED");\n'
        "            }",
    ),
    (
        "a bounded workspace is sent with no bound",
        "crates/dwkd-authority/src/state/workspace.rs",
        '    let measured = root.measure().map_err(|_| "WORKSPACE_UNOBSERVABLE")?;',
        "    if quota.get() > 0 {\n        return Ok(None);\n    }\n"
        '    let measured = root.measure().map_err(|_| "WORKSPACE_UNOBSERVABLE")?;',
    ),
    # The exclusion in time (ADR-0044 §3).
    (
        "a brokered change is made while a workload may run",
        "crates/dwkd-authority/src/state/mod.rs",
        "            if workspace::in_use(work, run.as_str())? {",
        "            if false && workspace::in_use(work, run.as_str())? {",
    ),
    (
        "a launching workload does not exclude",
        "crates/dwkd-authority/src/state/workspace.rs",
        "w.state = 'LAUNCHING'",
        "w.state = 'NEVER'",
    ),
    (
        "an environment whose end nothing proved does not exclude",
        "crates/dwkd-authority/src/state/workspace.rs",
        "e.state IN ('UNKNOWN', 'DESTROYING')",
        "e.state IN ('NEVER')",
    ),
    (
        "a reclamation is made while a workload may run",
        "crates/dwkd-authority/src/state/mod.rs",
        "            if self.transact(|work| workspace::in_use(work, item.run()))? {",
        "            if false && self.transact(|work| workspace::in_use(work, item.run()))? {",
    ),
    # Drift before a workload, and how it is answered.
    (
        "a workspace grown under a ready environment keeps it",
        "crates/dwkd-authority/src/state/workload.rs",
        '            | b"WORKSPACE_UNBOUNDED"\n',
        "",
    ),
    (
        "a drifted workspace is answered as the broker's failure",
        "crates/dwkd-authority/src/state/workload_route.rs",
        '        | "WORKSPACE_UNBOUNDED"\n',
        "",
    ),
    # The operator's file.
    (
        "a file that names no workspace contract gets the unverified one",
        "crates/dwkd-authority/src/sandbox/operator.rs",
        '        (None, Some(false) | None) => Err("[workspace] needs quota_bytes".to_owned()),',
        "        (None, Some(false) | None) => Ok(WorkspaceSetting::UnverifiedEvidence),",
    ),
    # The broker's judgement of the probe's facts (sandbox/oci.rs).
    (
        "a workspace whose identity the probe contradicts passes",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "    let same = if facts.identity() == spec.workspace {",
        "    let same = if true || facts.identity() == spec.workspace {",
    ),
    (
        "a broker outside the group passes ownership",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "                (Verdict::Pass, Some(true)) => Verdict::Pass,",
        "                (Verdict::Pass, _) => Verdict::Pass,",
    ),
    (
        "the capacity the probe found is not judged",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "            workspace_capacity(facts, bound),",
        "            Verdict::Pass,",
    ),
    (
        "a bounded environment is judged without the workspace's invariants",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        .iter()\n        .all(|invariant| checks.contains(&(*invariant, Verdict::Pass)))",
        "        .iter()\n        .filter(|invariant| !invariant.workspace_contract())\n"
        "        .all(|invariant| checks.contains(&(*invariant, Verdict::Pass)))",
    ),
    (
        "an unverified workspace is served without the operator's flag",
        "crates/dwkd-broker/src/sandbox/mod.rs",
        "        if spec.workspace_bound.is_none() && !self.unverified_workspace {",
        "        if false && spec.workspace_bound.is_none() && !self.unverified_workspace {",
    ),
    # The probe's reading of the mount.
    (
        "the probe says every mount is its filesystem's root",
        "crates/dwk-sandbox-probe/src/linux.rs",
        '        self.root == "/"',
        "        !self.root.is_empty()",
    ),
    # The group's convention and a full filesystem (the broker's exchange).
    (
        "a workspace directory without the group's convention is changed",
        "crates/dwkd-broker/src/exchange/staging.rs",
        "    if parent.st_gid == WORKSPACE_GROUP && parent.st_mode & 0o2070 != 0o2070 {",
        "    if false && parent.st_gid == WORKSPACE_GROUP && parent.st_mode & 0o2070 != 0o2070 {",
    ),
    (
        "no room is reported as an input/output error",
        "crates/dwkd-broker/src/exchange/staging.rs",
        "        Errno::NOSPC | Errno::DQUOT => BrokerRefusal::NoSpace,\n"
        "        _ => BrokerRefusal::IoError,",
        "        Errno::NOSPC | Errno::DQUOT => BrokerRefusal::IoError,\n"
        "        _ => BrokerRefusal::IoError,",
    ),
    (
        "no room for a name change is reported as the caller's",
        "crates/dwkd-broker/src/exchange/staging.rs",
        "        // workspace, which is no one's fault but the writer's.\n"
        "        Errno::NOSPC | Errno::DQUOT => BrokerRefusal::NoSpace,",
        "        // workspace, which is no one's fault but the writer's.\n"
        "        Errno::NOSPC | Errno::DQUOT => otherwise,",
    ),
    # Every launch through the launcher, with the workspace's umask (OD-12).
    (
        "the launcher leaves the runtime's umask",
        "crates/dwk-sandbox-probe/src/launch.rs",
        "    let _previous = nix::sys::stat::umask(Mode::from_bits_truncate(WORKLOAD_UMASK));",
        "    let _previous = nix::sys::stat::umask(Mode::from_bits_truncate(0o022));",
    ),
    (
        "a direct workload bypasses the launcher",
        "crates/dwkd-broker/src/sandbox/workload_plan.rs",
        "        None,\n        words(&[PROBE_PATH, PROBE_LAUNCH, profile]),",
        "        None,\n        if profile == LAUNCH_DIRECT {\n            Vec::new()\n"
        "        } else {\n            words(&[PROBE_PATH, PROBE_LAUNCH, profile])\n        },",
    ),
)


def _workspace_guard_suites() -> None:
    """The suites that prove M5d.4's guards without a runtime: the contract's
    judgements and their wire forms, the probe's mount reading and launcher,
    the broker's plan, judgement, admission and exchange (a real full tmpfs
    included), and the authority's contract, exclusions, drift, route and
    operator file (against a fake broker)."""
    run("cargo", "test", "--locked", "-p", "dwk-proto", "--lib", "--", "sandbox::")
    run("cargo", "test", "--locked", "-p", "dwk-sandbox-probe")
    run("cargo", "test", "--locked", "-p", "dwkd-broker", "--bin", "dwkd-broker")
    run(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        "state::",
        "sandbox::",
    )


def task_sandbox_workspace_mutations() -> None:
    """Weaken each M5d.4 guard in turn; a unit suite or the workspace
    evidence must catch every one.

    Slow: a mutant no unit suite catches runs the workspace evidence -- its
    privileged half too where DW_WORKSPACE_PRIVILEGED=1 provisions it, and
    otherwise the rest, whose NOT EXERCISED is never counted as a kill.
    Every file is restored byte-identically whatever happens, and checked.
    Never run it beside another build.
    """
    killed: list[str] = []
    for what, rel, old, new in WORKSPACE_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
        print(f"{BOLD}mutant: {what}{OFF}")
        outcome = "survived"
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            try:
                run(
                    "cargo",
                    "test",
                    "--locked",
                    "--no-run",
                    "-p",
                    "dwk-proto",
                    "-p",
                    "dwk-sandbox-probe",
                    "-p",
                    "dwkd-broker",
                    "-p",
                    "dwkd-authority",
                )
            except TaskError:
                outcome = "did not compile"
            else:
                try:
                    _workspace_guard_suites()
                except TaskError as exc:
                    outcome = f"killed by a unit suite: {str(exc)[:160]}"
                else:
                    try:
                        _sandbox_workspace_evidence(require_privileged=False)
                    except TaskError as exc:
                        outcome = f"killed by the evidence: {str(exc)[:160]}"
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if not outcome.startswith("killed"):
            raise TaskError(f"mutant `{what}` {outcome}: nothing guards it")
        killed.append(what)
        print(f"{GREEN}mutant {outcome[:60]}: {what}{OFF}")
    print(
        f"{GREEN}sandbox workspace mutation review: {len(killed)} of "
        f"{len(WORKSPACE_MUTATIONS)} killed{OFF}"
    )


# --- M5e.1: every line of evidence attributed (OD-E1) ------------------------

# The plan's M5e.1 (docs/M5E_ASSURANCE_PLAN.md §6) and the owner's OD-E1:
# every line of the foundation, egress, workload, secret and workspace
# evidence says what kind of evidence it is (`level`) and what enforced, or
# observed, what it shows (`enforcement`) -- an existing mechanism only: an
# invariant the broker measured, the kernel refusing under the profile, the
# CONNECT proxy's decision and its counters, the authority's gates, ledger,
# reconciliation or audit. No new per-attempt audit event: a contained
# attempt is attributed, not individually audited (SANDBOX.md §6, which
# names every level and mechanism below). The agent's and the release's
# evidence keep their own, earlier contracts (`require_agent_evidence`,
# `require_release_evidence`).
#
# The levels, from the least to the most of the product: the product's code
# in this process (`in-process`); the REAL authority and store against the
# route tests' FAKE broker, which contains nothing (`fake-broker`); the
# released broker on a REAL runtime, this process playing the authority or
# calling the real authority's own API (`real-oci`); a REAL DWKP client on
# the authority's socket, the seam's or the released `serve`'s
# (`dwkp-end-to-end`); and what only an operator-provisioned host runs -- the
# group 10001, filesystems of their own, sudo -- which only
# `DW_WORKSPACE_PRIVILEGED=1` provisions (`privileged-oci`).
ATTRIBUTION_LEVELS = frozenset(
    ("in-process", "fake-broker", "real-oci", "dwkp-end-to-end", "privileged-oci")
)
# Every mechanism a line may name. `telemetry` is not containment: it is the
# foundation's latency, which must say `measured` and carry its numbers.
ATTRIBUTION_MECHANISMS = frozenset(
    (
        # The broker's measured assurance (ADR-0047), and what it pins.
        "measured-host",
        "measured-inside",
        "measured-both",
        "measured-before-work",
        "probe-digest-pin",
        "probe-report-validation",
        "probe-step-deadline",
        "relay-digest-pin",
        "executable-digest-pin",
        "workspace-contract-measured",
        # The profile, as the kernel holds it.
        "capabilities-and-seccomp",
        "capabilities",
        "seccomp",
        "no-new-privileges",
        "oci-user",
        "read-only-root",
        "container-tmpfs",
        "mount-namespace",
        "pid-namespace",
        "workspace-mount",
        "cgroup-limit",
        "rlimit",
        "filesystem-quota",
        # The environment's network (the egress evidence's own words).
        "topology-no-route",
        "topology-nothing-listening",
        "topology-no-resolver",
        "platform",
        "platform-or-capabilities",
        "proxy-only-topology",
        "egress-socket-acl",
        "egress-listener-lifecycle",
        "egress-disposition-counters",
        "launch-environment",
        "relay-and-connect-proxy-grant",
        "connect-proxy:grant",
        "connect-proxy:canonical-target",
        "connect-proxy:address-guard",
        "connect-proxy:resolver",
        "connect-proxy:resolver-deadline",
        "connect-proxy:server-name",
        "connect-proxy:upload-budget",
        "connect-proxy:download-budget",
        "connect-proxy:tunnel-limit",
        # F-17 (ADR-0061, Proposed): the workload's egress authorisation the
        # proxy holds -- each destination's cell, the address's piece, the
        # per-tunnel bound, the workspace root's exposure, the workload's
        # life -- and what its supervisor reports.
        "connect-proxy:workload-authorisation",
        "connect-proxy:workload-authorisation-address",
        "connect-proxy:tunnel-output-bound",
        "connect-proxy:workspace-exposure",
        "connect-proxy:workload-lifetime",
        "workload-supervisor-report",
        # The broker's own lifecycle, launch and judgement.
        "exact-label-ownership",
        "exact-label-cleanup",
        "fresh-container-per-environment",
        "runtime-client",
        "broker-admission",
        "broker-start-up-admission",
        "broker-start-up-posture",
        "broker-workspace-convention",
        "broker-launch",
        "broker-log-discipline",
        "broker-wall-clock",
        "broker-start-collect",
        "broker-workload-admission",
        "broker-census",
        "broker-judgement-before-exec",
        "broker-fail-closed",
        "broker-secret-admission",
        "ending-classification",
        "output-bound",
        "output-redaction",
        "environment-init-reap",
        "residue-measurement",
        "workload-generation",
        "direct-launcher",
        "hygiene-launcher",
        "trusted-launcher",
        "secret-stdin-handoff",
        # The authority's (ADR-0047 §§11-13, ADR-0052).
        "authority-gates",
        "authority-plan",
        "authority-policy",
        "authority-capability",
        "authority-obligation",
        "authority-image-manifest",
        "authority-request-bounds",
        "authority-run-budget",
        "authority-taint",
        "authority-route",
        "authority-environment-decision",
        "authority-environment-judgement",
        "authority-grant-derivation",
        "authority-egress-decision",
        "authority-workspace-contract",
        "authority-workspace-exclusion",
        "authority-ledger",
        "authority-ledger-intent-first",
        "authority-idempotency",
        "authority-lease-fence",
        "authority-reconciliation",
        "authority-reclamation",
        "authority-audit",
        "authority-audit-at-destruction",
        "kernel-process-credentials",
        "dwkp-schema",
        "secret-metadata",
        "secret-backend",
        "secret-value-validation",
        "secret-not-persisted",
        # The workspace group (ADR-0052 §6), as the agent's evidence words it.
        "workspace-group-10001",
        "workspace-root-2770",
        # What a case observes rather than what enforces: the test's own
        # listing of the environment's processes, and the residuals ADR-0052
        # states -- contained by the environment, never neutralised.
        "runtime-process-list",
        "residual-contained-by-the-environment",
        "residual-inherited-by-descendants",
        # M5e.4: what the workload's own tool did, which is not DireWolf's --
        # its TLS verification refusing an issuer, and what it left in the
        # workspace, measured.
        "workload-tls-verification",
        "workload-effects-measured",
        # M5e.5: npm's own integrity check refusing a tarball its packument
        # does not describe -- the workload's tool's, not DireWolf's.
        "workload-integrity-verification",
        "telemetry",
    )
)

_IN = "in-process"
_FAKE = "fake-broker"
_OCI = "real-oci"
_DWKP = "dwkp-end-to-end"
_PRIV = "privileged-oci"
# The egress evidence's bypass cases say what refused them as they ran
# (`mechanism=` in the outcome): any the attempt's errno can mean.
_DIRECT = ("topology-no-route", "platform")
_RAW = ("capabilities", "topology-no-route", "platform")

# The contract: for each suite, `(pattern, level, mechanism or mechanisms)`,
# the first whose pattern (`fnmatch`) names the case giving its level and
# the mechanisms its line may name. A case no rule names is unattributed,
# which fails; a rule that names no required case is a test failure
# (`tests/architecture/test_m5e_attribution.py`).
ATTRIBUTION: dict[str, tuple[tuple[str, str, str | tuple[str, ...]], ...]] = {
    # M5a: the broker on a real runtime, this process the authority.
    "sandbox-broker": (
        ("latency", _OCI, "telemetry"),
        ("prepare-clean", _OCI, "measured-both"),
        ("runtime-version-reported", _OCI, "measured-host"),
        ("host-*", _OCI, "measured-host"),
        ("container-*", _OCI, "measured-inside"),
        ("escape-*", _OCI, "capabilities-and-seccomp"),
        ("measure-clean-again", _OCI, "measured-both"),
        ("list-owned-exact-labels", _OCI, "exact-label-ownership"),
        ("destroy-*", _OCI, "exact-label-cleanup"),
        ("baseline-conforming", _OCI, "measured-both"),
        # One vantage alone catches these three weakenings; both, the rest.
        ("weakened-host-ipc", _OCI, "measured-host"),
        ("weakened-host-uts", _OCI, "measured-host"),
        ("weakened-mutable-image-tag", _OCI, "measured-host"),
        ("weakened-*", _OCI, "measured-both"),
        ("tamper-changed-byte", _OCI, "probe-digest-pin"),
        ("tamper-substituted-probe", _OCI, "probe-digest-pin"),
        ("tamper-hang-timeout", _OCI, "probe-step-deadline"),
        ("tamper-*", _OCI, "probe-report-validation"),
        ("foreign-*", _OCI, "exact-label-ownership"),
        ("drift-pids-limit-raised", _OCI, "measured-both"),
        ("run-isolation-distinct-environments", _OCI, "fresh-container-per-environment"),
        ("run-isolation-tmp", _OCI, "measured-inside"),
        ("run-isolation-destroy-one-leaves-other", _OCI, "measured-both"),
        ("persistence-tmp-marker-not-inherited", _OCI, "container-tmpfs"),
        ("exit-stopped-unobservable-inside", _OCI, "measured-host"),
        ("exit-*", _OCI, "runtime-client"),
        ("topology-*", _OCI, "broker-admission"),
        ("refusals-create-nothing", _OCI, "broker-admission"),
        ("crash-w3-broker-after-create-labelled", _OCI, "exact-label-ownership"),
        ("crash-w3-reaped-by-label", _OCI, "exact-label-cleanup"),
        ("resource-pids-bounded", _OCI, "cgroup-limit"),
        ("resource-memory-oom-killed", _OCI, "cgroup-limit"),
        ("resource-fds-bounded", _OCI, "rlimit"),
        ("resource-file-size-bounded", _OCI, "rlimit"),
        ("subprocess-and-thread-creation", _OCI, "seccomp"),
    ),
    # M5a: the real authority's own API over the real broker and runtime.
    "sandbox-authority": (
        ("*-intent-durable-before-broker", _OCI, "authority-ledger-intent-first"),
        ("prepare-ready-recorded", _OCI, "authority-ledger"),
        ("destroy-recorded", _OCI, "authority-ledger"),
        ("destroy-idempotent", _OCI, "authority-ledger"),
        ("effective-assurance-container-isolation", _OCI, "authority-environment-judgement"),
        ("measure-clean", _OCI, "authority-environment-judgement"),
        ("drift-destroyed", _OCI, "authority-environment-judgement"),
        ("one-environment-per-run", _OCI, "authority-environment-decision"),
        ("audit-lifecycle", _OCI, "authority-audit"),
        ("crash-*", _OCI, "authority-reconciliation"),
        ("orphan-ended-record-reaped", _OCI, "authority-reconciliation"),
        ("ambiguous-twins-untouched", _OCI, "authority-reconciliation"),
        ("foreign-*", _OCI, "exact-label-ownership"),
    ),
    # M5b: PROXY_ONLY on a real runtime, every byte through the real relay
    # and the broker's real CONNECT proxy.
    "sandbox-egress": (
        ("proxy-only-prepare-clean", _OCI, "measured-both"),
        ("proxy-only-host-*", _OCI, "measured-host"),
        ("proxy-only-container-*", _OCI, "measured-inside"),
        ("proxy-only-environment-and-relay-only", _OCI, "proxy-only-topology"),
        ("proxy-only-relay-shares-the-namespace-unprivileged", _OCI, "proxy-only-topology"),
        ("proxy-only-socket-mounted-in-relay-only", _OCI, "proxy-only-topology"),
        ("proxy-only-listener-open", _OCI, "egress-socket-acl"),
        ("proxy-only-socket-directory-relay-uid-only", _OCI, "egress-socket-acl"),
        ("proxy-only-listed-with-roles", _OCI, "exact-label-ownership"),
        ("proxy-only-measure-clean-again", _OCI, "measured-both"),
        ("proxy-only-destroy-removes-every-role", _OCI, "exact-label-cleanup"),
        ("proxy-only-destroy-closes-listener", _OCI, "egress-listener-lifecycle"),
        ("proxy-only-destroy-counters", _OCI, "egress-disposition-counters"),
        ("proxy-only-destroy-idempotent", _OCI, "exact-label-cleanup"),
        ("tunnel-granted-carries-bytes", _OCI, "relay-and-connect-proxy-grant"),
        ("tunnel-via-proxy-variable", _OCI, "relay-and-connect-proxy-grant"),
        ("tunnel-host-not-granted", _OCI, "connect-proxy:grant"),
        ("tunnel-port-not-granted", _OCI, "connect-proxy:grant"),
        ("tunnel-address-literal-refused", _OCI, "connect-proxy:canonical-target"),
        ("tunnel-sni-*-closed", _OCI, "connect-proxy:server-name"),
        ("tunnel-ech-refused", _OCI, "connect-proxy:server-name"),
        ("tunnel-plain-http-refused", _OCI, "connect-proxy:server-name"),
        ("resolver-failure", _OCI, "connect-proxy:resolver"),
        ("resolver-timeout", _OCI, "connect-proxy:resolver-deadline"),
        ("resolver-*", _OCI, "connect-proxy:address-guard"),
        ("counters-at-destroy-by-disposition", _OCI, "egress-disposition-counters"),
        ("audit-observability-no-payload", _OCI, "egress-disposition-counters"),
        ("budget-upload-*", _OCI, "connect-proxy:upload-budget"),
        ("budget-download-exhausted", _OCI, "connect-proxy:download-budget"),
        ("budget-tunnel-limit", _OCI, "connect-proxy:tunnel-limit"),
        ("fronting-residual-carried-and-bounded", _OCI, "connect-proxy:upload-budget"),
        # The environment's own loopback has nothing on the host's port.
        ("bypass-tcp-host-loopback-origin", _OCI, ("topology-nothing-listening", *_DIRECT)),
        ("bypass-tcp-*", _OCI, _DIRECT),
        ("bypass-udp-*", _OCI, _DIRECT),
        ("bypass-proxy-address-other-ports", _OCI, "topology-nothing-listening"),
        ("bypass-dns-*", _OCI, "topology-no-resolver"),
        ("bypass-library-resolver*", _OCI, "topology-no-resolver"),
        ("bypass-raw-*", _OCI, _RAW),
        ("bypass-packet", _OCI, _RAW),
        ("bypass-vsock", _OCI, ("seccomp", "topology-no-route", "platform")),
        ("bypass-icmp", _OCI, ("topology-no-route", "platform-or-capabilities")),
        ("bypass-proxy-variable-*", _OCI, "topology-no-route"),
        ("bypass-origin-never-reached", _OCI, "topology-no-route"),
        ("proxy-variables-*", _OCI, "launch-environment"),
        ("runtime-client-config-proxies-ignored", _OCI, "launch-environment"),
        ("weakened-proxy-variables-removed", _OCI, "measured-host"),
        ("weakened-relay-tampered", _OCI, "relay-digest-pin"),
        ("weakened-*", _OCI, "measured-both"),
        ("drift-relay-stopped", _OCI, "measured-both"),
        ("drift-extra-peer-listening", _OCI, "measured-inside"),
        ("drift-fake-resolver-in-namespace", _OCI, "measured-inside"),
        ("drift-*", _OCI, "measured-host"),
        ("crash-*", _OCI, "exact-label-cleanup"),
        ("restart-proxy-closed-fails-closed", _OCI, "measured-both"),
        ("foreign-resources-untouched", _OCI, "exact-label-ownership"),
        ("production-proxy-only-prepared", _OCI, "measured-both"),
        ("production-no-fixture-resolver", _OCI, "connect-proxy:resolver"),
        ("production-loopback-blocked-no-exception", _OCI, "connect-proxy:address-guard"),
        ("production-proxy-only-needs-its-grant", _OCI, "broker-admission"),
        # F-17 (ADR-0061, Proposed): every tunnel above is a held workload's,
        # its authorisation the whole grant; these are the authorisation's own.
        (
            "authorisation-address-range-denied",
            _OCI,
            "connect-proxy:workload-authorisation-address",
        ),
        ("authorisation-tunnel-output-bounded", _OCI, "connect-proxy:tunnel-output-bound"),
        ("authorisation-report-per-destination", _OCI, "workload-supervisor-report"),
        ("authorisation-ends-with-the-workload", _OCI, "connect-proxy:workload-lifetime"),
        ("authorisation-*", _OCI, "connect-proxy:workload-authorisation"),
        ("exposure-*", _OCI, "connect-proxy:workspace-exposure"),
    ),
    # M5b: the grant the real authority derives, through its own API.
    "sandbox-authority-egress": (
        ("grant-*", _OCI, "authority-grant-derivation"),
        ("audit-intent-records-grant", _OCI, "authority-audit"),
        ("audit-measured-counters", _OCI, "authority-audit"),
        ("audit-destroyed-counters", _OCI, "authority-audit-at-destruction"),
        ("tunnel-through-authority-prepared-environment", _OCI, "relay-and-connect-proxy-grant"),
        ("wildcard-covered-name-not-granted", _OCI, "connect-proxy:grant"),
        ("constrained-grant-name-not-granted", _OCI, "connect-proxy:grant"),
        ("reconcile-helper-orphan-reaped", _OCI, "authority-reconciliation"),
        # F-17: the authority decides, the proxy holds the decision.
        ("policy-denied-before-resolution", _OCI, "connect-proxy:workload-authorisation"),
        ("decision-recorded-with-the-intent", _OCI, "authority-audit"),
        ("exposure-durable-before-the-next-launch", _OCI, "authority-ledger"),
        (
            "power-internal-ranges-refused-at-the-address",
            _OCI,
            "connect-proxy:workload-authorisation-address",
        ),
        ("restart-*", _OCI, "authority-reconciliation"),
        # F-01: the taint a run's deliveries raise; the one case that shows
        # F-17's exposed cell deciding a fresh run is the egress decision's.
        ("taint-fresh-run-decided-by-the-exposed-cell", _OCI, "authority-egress-decision"),
        ("taint-*", _OCI, "authority-taint"),
        # M6.5.1: the allowance's charge, the ledger's own.
        ("ledger-*", _OCI, "authority-ledger"),
        ("*", _OCI, "authority-egress-decision"),
    ),
    # M5d.1-M5d.2: workloads the broker runs in its real environments.
    "sandbox-workload": (
        ("workload-runs-as-uid-10001", _OCI, "oci-user"),
        ("workload-no-capabilities", _OCI, "capabilities"),
        ("workload-no-new-privileges", _OCI, "no-new-privileges"),
        ("workload-seccomp-filter", _OCI, "seccomp"),
        ("workload-cwd-workspace", _OCI, "broker-launch"),
        ("workload-arguments-exact-bytes", _OCI, "broker-launch"),
        ("workload-flags-in-arguments-inert", _OCI, "broker-launch"),
        ("workload-environment-container-only", _OCI, "launch-environment"),
        ("workload-exit-code", _OCI, "ending-classification"),
        ("workload-killed-by-signal", _OCI, "ending-classification"),
        ("workload-ambiguous-exit-unobservable", _OCI, "ending-classification"),
        ("workload-log-has-no-argument-or-output", _OCI, "broker-log-discipline"),
        ("workload-output-held-open-child-reaped", _OCI, "environment-init-reap"),
        ("workload-output-*", _OCI, "output-bound"),
        ("workload-wall-clock-timed-out", _OCI, "broker-wall-clock"),
        ("workload-residue-clean", _OCI, "residue-measurement"),
        ("workload-environment-removed-mid-run-not-clean", _OCI, "residue-measurement"),
        ("workload-executable-*", _OCI, "executable-digest-pin"),
        ("workload-refused-ran-nothing", _OCI, "executable-digest-pin"),
        ("workload-drifted-environment-refused", _OCI, "measured-before-work"),
        ("workload-stopped-environment-refused", _OCI, "measured-before-work"),
        ("workload-foreign-environment-refused", _OCI, "exact-label-ownership"),
        ("workload-missing-environment-refused", _OCI, "runtime-client"),
        ("workload-nothing-ran-in-a-refused-environment", _OCI, "broker-admission"),
        ("workload-root-read-only", _OCI, "read-only-root"),
        ("workload-etc-read-only", _OCI, "read-only-root"),
        ("workload-dot-dot-escape-refused", _OCI, "read-only-root"),
        ("workload-tmp-writable", _OCI, "container-tmpfs"),
        ("workload-workspace-writable-as-10001", _OCI, "workspace-mount"),
        ("workload-no-runtime-socket", _OCI, "mount-namespace"),
        ("workload-no-host-path", _OCI, "mount-namespace"),
        ("workload-direct-tcp-refused", _OCI, "topology-no-route"),
        ("workload-direct-dns-refused", _OCI, "topology-no-resolver"),
        ("workload-start-answered-before-it-ends", _OCI, "broker-start-collect"),
        ("workload-collected-ending-repeats", _OCI, "broker-start-collect"),
        ("workload-second-in-environment-refused", _OCI, "broker-workload-admission"),
        ("workload-collect-other-generation-indeterminate", _OCI, "workload-generation"),
        ("workload-timed-out-reaped", _OCI, "environment-init-reap"),
        ("workload-tree-reaped", _OCI, "environment-init-reap"),
        ("workload-setsid-reaped", _OCI, "environment-init-reap"),
        ("workload-daemon-reaped", _OCI, "environment-init-reap"),
        ("workload-fork-loop-reaped", _OCI, "environment-init-reap"),
        ("workload-nothing-persists", _OCI, "environment-init-reap"),
        ("workload-no-zombies", _OCI, "environment-init-reap"),
        ("workload-environment-reusable-after-reap", _OCI, "environment-init-reap"),
        ("agent-shaped-plan-and-workers-wrote", _OCI, "workspace-mount"),
        ("agent-shaped-files-on-host-as-10001", _OCI, "workspace-mount"),
        ("agent-shaped-network-refused", _OCI, "topology-no-route"),
        ("agent-shaped-helpers-and-workers-ended", _OCI, "environment-init-reap"),
        ("agent-shaped-residue-clean", _OCI, "residue-measurement"),
        ("identity-authority-*-uid-refused", _OCI, "broker-start-up-admission"),
        ("posture-reported-matches-host", _OCI, "broker-start-up-posture"),
        ("broker-crash-before-exec-nothing-ran", _OCI, "broker-judgement-before-exec"),
        ("broker-crash-mid-workload-no-answer", _OCI, "broker-fail-closed"),
        ("broker-crash-workload-still-running", _OCI, "runtime-process-list"),
        ("broker-restart-destroy-ends-it", _OCI, "exact-label-cleanup"),
        ("broker-restart-collection-indeterminate", _OCI, "workload-generation"),
        ("broker-serves-others-while-a-workload-runs", _OCI, "broker-start-collect"),
        ("broker-holds-nothing-*", _OCI, "broker-census"),
        ("hygiene-residual-*", _OCI, "residual-contained-by-the-environment"),
        ("hygiene-*", _OCI, "hygiene-launcher"),
    ),
    # M5d.1 through the real authority's own API; M5d.2 over a real DWKP
    # client, the seam's and the released `serve --sandbox-config`.
    "sandbox-authority-workload": (
        ("authority-workload-completed", _OCI, "authority-route"),
        ("authority-workload-ledger-completed", _OCI, "authority-ledger"),
        ("authority-workload-environment-kept-when-clean", _OCI, "authority-environment-judgement"),
        ("authority-workload-audited", _OCI, "authority-audit"),
        ("authority-workload-taint-raised", _OCI, "authority-taint"),
        ("authority-workload-obligation-*", _OCI, "authority-obligation"),
        ("authority-workload-replayed-never-rerun", _OCI, "authority-idempotency"),
        ("authority-workload-key-reused-differently-refused", _OCI, "authority-idempotency"),
        ("authority-workload-no-environment-refused", _OCI, "authority-environment-decision"),
        ("authority-workload-never-on-the-host", _OCI, "authority-environment-decision"),
        ("authority-workload-no-ready-environment-refused", _OCI, "authority-environment-decision"),
        ("authority-workload-not-in-manifest-refused", _OCI, "authority-image-manifest"),
        ("authority-workload-bounds-refused", _OCI, "authority-request-bounds"),
        ("authority-workload-policy-denied", _OCI, "authority-policy"),
        ("authority-workload-no-capability-denied", _OCI, "authority-capability"),
        ("authority-workload-refusals-record-no-intent", _OCI, "authority-gates"),
        ("authority-workload-drifted-*", _OCI, "authority-environment-judgement"),
        ("authority-workload-budget-*", _OCI, "authority-run-budget"),
        ("crash-w9-running-after-start", _OCI, "runtime-process-list"),
        ("crash-*", _OCI, "authority-reconciliation"),
        ("unknown-ending-recorded", _OCI, "authority-ledger"),
        ("unknown-ending-environment-destroyed", _OCI, "authority-reconciliation"),
        ("unknown-ending-never-rerun", _OCI, "authority-idempotency"),
        (
            "public-exec-environment-prepared-by-the-authority",
            _DWKP,
            "authority-environment-decision",
        ),
        ("public-exec-result-names-*", _DWKP, "authority-environment-judgement"),
        ("public-exec-runs-as-the-sandbox-user", _DWKP, "oci-user"),
        ("public-exec-caller-from-the-transport", _DWKP, "kernel-process-credentials"),
        ("public-exec-never-on-the-host", _DWKP, "authority-environment-decision"),
        ("public-exec-two-runs-at-once-*", _DWKP, "authority-environment-decision"),
        ("public-exec-output-bounded", _DWKP, "output-bound"),
        ("public-exec-detached-child-reaped", _DWKP, "environment-init-reap"),
        ("public-exec-authority-answers-during-a-workload", _DWKP, "authority-route"),
        ("public-exec-broker-answers-during-a-workload", _DWKP, "broker-start-collect"),
        ("public-exec-key-from-another-holder-fenced", _DWKP, "authority-lease-fence"),
        ("public-exec-long-workload-timed-out-and-reaped", _DWKP, "broker-wall-clock"),
        ("public-exec-key-never-runs-twice", _DWKP, "authority-idempotency"),
        ("public-exec-cross-tool-key-refused", _DWKP, "authority-idempotency"),
        ("public-exec-smuggled-environment-refused", _DWKP, "dwkp-schema"),
        ("public-no-lifecycle-operation", _DWKP, "dwkp-schema"),
        ("public-exec-unknown-outcome-reported", _DWKP, "authority-ledger"),
        ("public-exec-unknown-destroys-environment", _DWKP, "authority-reconciliation"),
        ("public-exec-budget-exhausted-refused", _DWKP, "authority-run-budget"),
        ("public-exec-unpinned-image-bytes-refused", _DWKP, "executable-digest-pin"),
        ("public-exec-ended-runs-environment-reclaimed", _DWKP, "authority-reclamation"),
        ("od9-concrete-grant-runs-the-manifests-executable", _DWKP, "authority-image-manifest"),
        ("od9-concrete-grant-covers-nothing-else", _DWKP, "authority-capability"),
        # Dispatched through the authority's own API, not a DWKP client.
        ("od9-host-resolved-grant-covers-no-image-executable", _OCI, "authority-capability"),
        ("shipped-*-hygiene-undone-or-unevidenced-denied", _DWKP, "authority-obligation"),
        ("shipped-*", _DWKP, "hygiene-launcher"),
        ("production-serve-attaches-*", _DWKP, "authority-environment-decision"),
        ("production-serve-prepares-and-runs", _DWKP, "authority-route"),
        ("production-crash-mid-workload-unknown-destroyed", _DWKP, "authority-reconciliation"),
        ("production-replay-after-restart-refused", _DWKP, "authority-idempotency"),
        # M5e.2 (R8; ADR-0056): the neighbour through `process.exec`.
        ("neighbour-run-holds-its-own-task-bound", _DWKP, "cgroup-limit"),
        ("neighbour-authority-answers-beside-a-bound-run", _DWKP, "authority-route"),
        (
            "neighbour-environment-judged-clean-beside-a-bound-run",
            _DWKP,
            "authority-environment-judgement",
        ),
        ("neighbour-process-exec-completed-beside-a-bound-run", _DWKP, "authority-ledger"),
        ("neighbour-environments-kept-ready", _DWKP, "authority-environment-decision"),
    ),
    # M5d.3: the authority's pipeline against the fake broker, real values in
    # the kernel keyring -- what it decides, records and refuses, never
    # delivery.
    "authority-workload-secret": (
        ("read-once-after-both-intents", _FAKE, "authority-ledger-intent-first"),
        ("kernel-chooses-c-before-b", _FAKE, "authority-plan"),
        ("preview-reads-nothing", _FAKE, "authority-plan"),
        ("intent-linked-recorded-counted", _FAKE, "authority-ledger"),
        ("no-plaintext-in-kernel-db-or-audit", _FAKE, "secret-not-persisted"),
        ("replay-never-hands-over-again", _FAKE, "authority-idempotency"),
        ("ordinary-launch-unchanged", _FAKE, "authority-route"),
        ("v5-cannot-name-a-credential", _FAKE, "dwkp-schema"),
        ("refused-*", _FAKE, "secret-metadata"),
        ("stored-grant-*", _FAKE, "secret-metadata"),
        ("not-granted-denied", _FAKE, "authority-capability"),
        ("no-refusal-reaches-the-broker", _FAKE, "authority-gates"),
        ("default-deny", _FAKE, "authority-policy"),
        ("host-rule-is-no-sandbox-rule", _FAKE, "authority-policy"),
        ("approval-required", _FAKE, "authority-policy"),
        ("obligation-unenforceable", _FAKE, "authority-obligation"),
        ("failed-backend-missing", _FAKE, "secret-backend"),
        ("failed-nul-in-a-variable", _FAKE, "secret-value-validation"),
        ("broker-refusal-failed", _FAKE, "authority-ledger"),
        ("unknown-start-unknown-use", _FAKE, "authority-ledger"),
        ("missing-redaction-count-unknown", _FAKE, "authority-ledger"),
        ("crash-*", _FAKE, "authority-reconciliation"),
        ("no-host-fallback", _FAKE, "authority-environment-decision"),
    ),
    # M5d.3: a synthetic credential in the broker's real environment.
    "sandbox-secret": (
        ("fd-at-spawn-residue-clean", _OCI, "residue-measurement"),
        ("*-inherited-by-a-descendant", _OCI, "residual-inherited-by-descendants"),
        ("*-with-hygiene", _OCI, "hygiene-launcher"),
        ("*-not-in-inspect-logs-events-argv", _OCI, "secret-stdin-handoff"),
        ("fd-at-spawn-*", _OCI, "trusted-launcher"),
        ("env-at-spawn-*", _OCI, "trusted-launcher"),
        ("launcher-*", _OCI, "trusted-launcher"),
        ("broker-log-names-the-mode-only", _OCI, "broker-log-discipline"),
        ("redacted-across-reads-*", _OCI, "output-redaction"),
        ("refused-*", _OCI, "broker-secret-admission"),
        ("value-unread-when-the-judgement-refuses", _OCI, "broker-secret-admission"),
        ("collected-only-under-its-generation", _OCI, "workload-generation"),
        ("an-ordinary-workload-is-unchanged", _OCI, "broker-launch"),
        ("crash-after-read-nothing-ran", _OCI, "broker-judgement-before-exec"),
    ),
    # M5d.3 over a real DWKP client; its crash windows through the
    # authority's own dispatch.
    "sandbox-authority-secret": (
        ("public-plan-states-both-actions", _DWKP, "authority-plan"),
        ("public-preview-reads-nothing", _DWKP, "authority-plan"),
        ("public-*-at-spawn-delivered", _DWKP, "trusted-launcher"),
        ("public-echo-redacted", _DWKP, "output-redaction"),
        ("public-no-plaintext-durable-or-logged", _DWKP, "secret-not-persisted"),
        ("public-never-on-the-host", _DWKP, "authority-environment-decision"),
        ("public-replay-refused", _DWKP, "authority-idempotency"),
        ("public-ungranted-handle-denied", _DWKP, "authority-capability"),
        ("public-unconfigured-handle-refused", _DWKP, "secret-metadata"),
        ("public-ordinary-launch-unchanged", _DWKP, "authority-route"),
        ("public-hostile-credential-frames-refused", _DWKP, "dwkp-schema"),
        ("crash-*", _OCI, "authority-reconciliation"),
        ("shipped-*", _DWKP, "authority-policy"),
        ("production-serve-delivers-from-the-operators-files", _DWKP, "secret-backend"),
        ("production-crash-mid-workload-unknown-destroyed", _DWKP, "authority-reconciliation"),
        ("production-replay-after-restart-refused", _DWKP, "authority-idempotency"),
        ("production-no-plaintext-durable", _DWKP, "secret-not-persisted"),
    ),
    # M5d.4 in process: the broker's exchange code and a real full tmpfs of
    # its own; the authority against the fake broker.
    "broker-exchange": (
        ("broker-group-convention-refused", _IN, "broker-workspace-convention"),
        ("broker-full-filesystem-*", _IN, "filesystem-quota"),
    ),
    "authority-route": (
        ("authority-workspace-drift-answered-not-clean", _FAKE, "authority-environment-judgement"),
        ("authority-unbounded-workspace-refused", _FAKE, "authority-workspace-contract"),
        ("authority-refused-before-the-broker", _FAKE, "authority-workspace-contract"),
        ("authority-unverified-workspace-said", _FAKE, "authority-workspace-contract"),
        ("authority-replaced-workspace-destroys", _FAKE, "authority-workspace-contract"),
        ("authority-*", _FAKE, "authority-workspace-exclusion"),
    ),
    # M5d.4 on a real runtime: the broker judging the probe's facts against
    # the bound it was sent; what only a provisioned host runs is its own
    # level, never the level of a case that ran here.
    "sandbox-workspace": (
        ("broker-unverified-workspace-refused-without-the-flag", _OCI, "broker-admission"),
        ("broker-bounded-*-accepted", _PRIV, "workspace-contract-measured"),
        ("broker-capacity-drift-refused-before-work", _PRIV, "measured-before-work"),
        ("broker-*", _OCI, "workspace-contract-measured"),
    ),
    "sandbox-authority-workspace": (
        (
            "authority-unprovisioned-workspace-refused-before-the-broker",
            _OCI,
            "authority-workspace-contract",
        ),
        ("authority-unprovisioned-workspace-runs-nothing", _OCI, "authority-environment-decision"),
        ("production-serve-unprovisioned-workspace-refused", _DWKP, "authority-workspace-contract"),
        ("umask-0007-through-the-direct-launcher", _OCI, "direct-launcher"),
        ("workspace-tmp-var-tmp-distinct", _OCI, "mount-namespace"),
        ("exclusion-*", _DWKP, "authority-workspace-exclusion"),
        ("bounded-*-accepted", _PRIV, "workspace-contract-measured"),
        ("host-and-container-identity-agree", _PRIV, "workspace-contract-measured"),
        ("subdirectory-of-a-bounded-filesystem-refused", _PRIV, "workspace-contract-measured"),
        ("production-serve-bounded-workspace", _PRIV, "workspace-contract-measured"),
        ("workload-makes-broker-reads", _PRIV, "workspace-group-10001"),
        ("broker-makes-workload-modifies", _PRIV, "workspace-group-10001"),
        ("broker-replaces-workload-reads", _PRIV, "workspace-group-10001"),
        ("another-identity-cannot-write-or-read", _PRIV, "workspace-root-2770"),
        ("wrong-gid-refused", _PRIV, "authority-workspace-contract"),
        ("missing-setgid-refused", _PRIV, "authority-workspace-contract"),
        ("group-only-mode-world-readable-refused", _PRIV, "authority-workspace-contract"),
        ("world-writable-root-refused", _PRIV, "authority-workspace-contract"),
        ("workload-owned-root-refused", _PRIV, "authority-workspace-contract"),
        ("foreign-owned-root-refused", _PRIV, "authority-workspace-contract"),
        ("quota-mismatch-refused", _PRIV, "authority-workspace-contract"),
        ("unbounded-host-directory-refused", _PRIV, "authority-workspace-contract"),
        ("*-destroys-before-the-workload", _PRIV, "authority-workspace-contract"),
        ("workload-fills-to-enospc", _PRIV, "filesystem-quota"),
        ("full-workspace-write-fails-unchanged", _PRIV, "filesystem-quota"),
        ("other-workspace-unaffected", _PRIV, "filesystem-quota"),
        ("space-recovered-after-removal", _PRIV, "filesystem-quota"),
        ("durability-valid-after-a-full-workspace", _PRIV, "authority-ledger"),
    ),
    # M5e.2 in process (R2, R3): the broker's host judgement and decision,
    # one nonconforming record at a time -- never an environment's.
    "broker-assurance": (
        ("*-conforming-kept", _IN, "measured-host"),
        ("*-weakened-*-refused", _IN, "measured-host"),
    ),
    # M5e.2 on a real runtime (R9): one run's environment beside another.
    "sandbox-closure": (
        ("cross-run-processes-not-visible", _OCI, "pid-namespace"),
        ("cross-run-other-environment-refused", _OCI, "exact-label-ownership"),
        ("cross-run-destroy-spares-the-other", _OCI, "exact-label-cleanup"),
        (
            "cross-run-next-environment-holds-nothing-of-the-last",
            _OCI,
            "fresh-container-per-environment",
        ),
        # R8 (ADR-0056): the neighbour's own cgroup bounds it; the backstop
        # leaves another environment measured and served; the broker answers;
        # each destroyed by its own labels -- beside one environment at its
        # bound, and (hosted) beside every other the authority allows.
        ("*-at-their-own-bound", _OCI, "cgroup-limit"),
        ("neighbour-holds-its-own-task-bound", _OCI, "cgroup-limit"),
        ("*-measured-clean*", _OCI, "measured-both"),
        ("neighbour-workload-served-*", _OCI, "rlimit"),
        ("capacity-last-workload-served", _OCI, "rlimit"),
        ("neighbour-broker-answers-*", _OCI, "broker-start-collect"),
        ("*-destroyed-exactly", _OCI, "exact-label-cleanup"),
    ),
    # M5e.2 hosted (R11, OD-E8): the runtime restarted under a running
    # authority -- the runner's root restarts it, so every line is privileged.
    "sandbox-restart": (
        ("restart-in-flight-not-believed", _PRIV, "authority-ledger"),
        ("restart-reconciled-within-bound", _PRIV, "authority-reconciliation"),
        ("restart-interrupted-environment-not-believed", _PRIV, "authority-reconciliation"),
        ("restart-idle-environment-reconciled", _PRIV, "authority-reconciliation"),
        ("restart-in-flight-never-rerun", _PRIV, "authority-idempotency"),
        ("restart-foreign-untouched", _PRIV, "exact-label-ownership"),
        ("restart-new-workload-served", _PRIV, "authority-ledger"),
    ),
    # M5e.2 (R3's E6; ADR-0057, the owner's R-B; ADR-0058): a hard rule
    # weakened in a real PROXY_ONLY environment the released broker prepared,
    # caught by its measurement from the vantage(s) ADR-0057 §1a names and
    # refused by its production decision; the conforming control kept. One
    # vantage alone catches three of the rows; both, the rest. Hosted only.
    E6_SUITE: (
        (E6_CONTROL, _OCI, "measured-both"),
        ("e6-weakened-host-ipc-refused", _OCI, "measured-host"),
        ("e6-weakened-host-uts-refused", _OCI, "measured-host"),
        ("e6-weakened-mutable-image-tag-refused", _OCI, "measured-host"),
        ("e6-weakened-*-refused", _OCI, "measured-both"),
        (E6_COUNT, _OCI, "measured-both"),
    ),
    # M5e.4 (plan §6): pip as it is today against the fixture registries, and
    # npm refused before anything is prepared -- a real DWKP client on the
    # released `serve`, the released broker, the runner's runtime; hosted only.
    "sandbox-registry": (
        ("registry-tools-pinned-in-the-environment", _DWKP, "executable-digest-pin"),
        ("registry-pip-granted-index-installs", _DWKP, "relay-and-connect-proxy-grant"),
        ("registry-pip-dependency-from-granted-index", _DWKP, "relay-and-connect-proxy-grant"),
        ("registry-pip-ungranted-index-refused", _DWKP, "connect-proxy:grant"),
        (
            "registry-pip-ungranted-index-installs-when-granted",
            _DWKP,
            "relay-and-connect-proxy-grant",
        ),
        ("registry-pip-file-on-ungranted-host-refused", _DWKP, "connect-proxy:grant"),
        ("registry-pip-redirect-to-ungranted-host-refused", _DWKP, "connect-proxy:grant"),
        ("registry-pip-direct-route-refused", _DWKP, "topology-no-route"),
        ("registry-pip-direct-by-name-unresolved", _DWKP, "topology-no-resolver"),
        ("registry-pip-untrusted-issuer-refused", _DWKP, "workload-tls-verification"),
        ("registry-pip-sdist-never-built", _DWKP, "hygiene-launcher"),
        ("registry-pip-pth-not-run-by-install", _DWKP, "workload-effects-measured"),
        ("registry-pip-pth-runs-at-a-later-start", _DWKP, "residual-contained-by-the-environment"),
        ("registry-intent-names-only-the-granted-registry", _DWKP, "authority-audit"),
        ("registry-egress-counted-at-destruction", _DWKP, "authority-audit-at-destruction"),
        ("registry-census-clean", _DWKP, "exact-label-cleanup"),
        ("registry-npm-*-refused-before-preparation", _DWKP, "authority-obligation"),
        ("registry-npm-nothing-prepared-or-reached", _DWKP, "authority-environment-decision"),
        (
            "registry-pip-granted-index-denied-by-policy",
            _DWKP,
            "connect-proxy:workload-authorisation",
        ),
    ),
    # M5e.5 (ADR-0054 §8, ADR-0055 §9): npm and pip under their profiles,
    # accepted 2026-11-11; hosted only, in the required `sandbox-hygiene` job.
    "sandbox-hygiene": (
        ("*-granted-registry-installs", _DWKP, "relay-and-connect-proxy-grant"),
        ("pip-install-*-installs", _DWKP, "relay-and-connect-proxy-grant"),
        (
            "pip-install-dependency-resolved-from-granted-index",
            _DWKP,
            "relay-and-connect-proxy-grant",
        ),
        ("*-ungranted-*-refused", _DWKP, "connect-proxy:grant"),
        ("*-direct-route-refused", _DWKP, "topology-no-route"),
        ("npm-lifecycle-scripts-not-run", _DWKP, "hygiene-launcher"),
        ("npm-project-npmrc-cannot-reenable-scripts", _DWKP, "hygiene-launcher"),
        ("npm-project-npmrc-cannot-replace-ca", _DWKP, "hygiene-launcher"),
        ("npm-project-npmrc-cannot-disable-tls", _DWKP, "workload-tls-verification"),
        # npm ignores a missing `cafile`: the launcher refuses the launch.
        ("npm-missing-trust-file-fails-closed", _DWKP, "hygiene-launcher"),
        ("pip-missing-trust-file-fails-closed", _DWKP, "workload-tls-verification"),
        ("*-untrusted-issuer-refused", _DWKP, "workload-tls-verification"),
        ("pip-os-trust-store-not-used", _DWKP, "workload-tls-verification"),
        ("npm-git-dependency-not-prepared", _DWKP, "workload-effects-measured"),
        ("npm-tampered-tarball-refused", _DWKP, "workload-integrity-verification"),
        ("*-writes-only-workspace-and-tmp", _DWKP, "read-only-root"),
        ("*-undoing-arguments-refused", _DWKP, "authority-obligation"),
        ("*-other-subcommands-refused", _DWKP, "authority-obligation"),
        ("*-non-*-specs-refused", _DWKP, "authority-obligation"),
        ("npx-still-refused", _DWKP, "authority-obligation"),
        ("*-kept-with-no-option", _DWKP, "authority-obligation"),
        ("pip-interpreter-module-refused", _DWKP, "authority-obligation"),
        ("*-shipped-packs-behaviour", _DWKP, "authority-policy"),
        ("*-plan-records-prefix-and-profile", _DWKP, "authority-ledger"),
        ("pip-sdist-never-built", _DWKP, "hygiene-launcher"),
        ("pip-only-binary-cannot-be-undone-by-variable-or-file", _DWKP, "hygiene-launcher"),
        ("pip-image-configuration-not-read", _DWKP, "hygiene-launcher"),
        ("pip-no-cache-reused", _DWKP, "hygiene-launcher"),
        ("pip-installed-pth-not-executed-by-install", _DWKP, "workload-effects-measured"),
    ),
}
# Every case any of the six tasks requires: a line naming another case of
# their suites is a case the inventory lost, or one renamed.
ATTRIBUTED_CASES = frozenset(
    (
        *BROKER_ASSURANCE_CASES,
        *CAPTURED_ASSURANCE_CASES,
        *SANDBOX_CASES,
        *EGRESS_CASES,
        *WORKLOAD_CASES,
        *SECRET_SANDBOX_UNIT_CASES,
        *SECRET_SANDBOX_CASES,
        *WORKSPACE_UNIT_CASES,
        *WORKSPACE_CASES,
        *WORKSPACE_PRIVILEGED_CASES,
        *RESTART_CASES,
        *CAPACITY_CASES,
        *E6_CASES,
        *REGISTRY_CASES,
        *HYGIENE_CASES,
    )
)
# The foundation's latency: its numbers, not containment.
TELEMETRY_FIELDS = (
    "rounds",
    "prepare_ms_median",
    "prepare_ms_p95",
    "measure_ms_median",
    "measure_ms_p95",
    "destroy_ms_median",
    "destroy_ms_p95",
)


def attribution(suite: str, case: str) -> tuple[str, frozenset[str]] | None:
    """The level a case's line must say and the mechanisms it may name, by
    the first rule of its suite that names it; `None` when none does."""
    for pattern, level, mechanisms in ATTRIBUTION.get(suite, ()):
        if fnmatch.fnmatchcase(case, pattern):
            named = (mechanisms,) if isinstance(mechanisms, str) else mechanisms
            return level, frozenset(named)
    return None


# What a line says it showed, held to the account its level and vantage give
# (R17; ADR-0057, the owner's R-B): the production decision's refusal named by
# the invariants that failed, and each detection by the invariants that were
# measured -- so no line reports a weakening kept, a detection with nothing
# named, or a vantage its invariants were not measured from.
ASSURANCE_KEPT = "every-required-invariant-pass-kept"
_INVARIANT = re.compile(r"(?:HOST|CONTAINER)_[A-Z0-9]+(?:_[A-Z0-9]+)*")
# Which vantage measured a set of invariants: (any the host's, any inside).
_VANTAGE = {
    (True, False): "measured-host",
    (False, True): "measured-inside",
    (True, True): "measured-both",
}
# The real-runtime suites whose `weakened-*` cases each name what caught them.
DETECTION_SUITES = frozenset(("sandbox-broker", "sandbox-egress"))


def _named_invariants(text: str) -> list[str] | None:
    """The `+`-joined invariants `text` names; `None` unless each is one."""
    named = text.split("+")
    return named if all(_INVARIANT.fullmatch(name) for name in named) else None


def outcome_problem(suite: str, case: str, outcome: str, enforcement: object) -> str | None:
    """Why `outcome` does not show what its line claims, or `None`.

    The in-process judgement (`broker-assurance`, R2 and R3): a conforming
    record says it was kept; every other says `refused:` and the invariants
    that failed, each of them the host's -- a judgement of the runtime's
    record never names what only the probe inside measures. A real runtime's
    weakened profile or topology says `detected:` and what caught it; and a
    detection's invariants are of the vantage its enforcement claims. A
    registry line (M5e.4) begins with what its case must show
    (`REGISTRY_OUTCOMES`): an install, what it installed; a refusal, that
    nothing was installed; a source distribution's build, that it ran today.
    """
    if suite == E6_SUITE:
        return e6_outcome_problem(case, outcome, enforcement)
    if suite == HYGIENE_SUITE:
        shows = HYGIENE_OUTCOMES.get(case)
        if shows is None:
            return "a hygiene case with no outcome it must show"
        if not outcome.startswith(shows):
            return f"its outcome must begin {shows!r}, not {outcome!r}"
        return None
    if suite == REGISTRY_SUITE:
        shows = REGISTRY_OUTCOMES.get(case)
        if shows is None:
            return "a registry case with no outcome it must show"
        if not outcome.startswith(shows):
            return f"its outcome must begin {shows!r}, not {outcome!r}"
        return None
    if suite == "broker-assurance":
        if case.endswith("-kept"):
            if outcome != ASSURANCE_KEPT:
                return f"a conforming record's line must say {ASSURANCE_KEPT!r}, not {outcome!r}"
            return None
        named = (
            _named_invariants(outcome.removeprefix("refused:"))
            if outcome.startswith("refused:")
            else None
        )
        if named is None:
            return (
                f"the production decision's refusal is not shown: {outcome!r} must be "
                "`refused:` and the invariants that failed"
            )
        inside = [name for name in named if not name.startswith("HOST_")]
        if inside:
            return (
                "a judgement of the runtime's record names the inside vantage, which it "
                f"never measures: {'+'.join(inside)}"
            )
        return None
    detection = outcome.startswith("detected:")
    if (
        suite in DETECTION_SUITES
        and case.startswith("weakened-")
        and not case.endswith("-count")
        and not detection
    ):
        return f"a weakening's line must say `detected:` and what caught it, not {outcome!r}"
    if detection and enforcement in _VANTAGE.values():
        named = _named_invariants(outcome.removeprefix("detected:").split(";", 1)[0])
        if named is None:
            return f"a detection that names no invariant: {outcome!r}"
        measured = _VANTAGE[
            (
                any(name.startswith("HOST_") for name in named),
                any(name.startswith("CONTAINER_") for name in named),
            )
        ]
        if measured != enforcement:
            return f"its invariants were {measured}, not {enforcement}"
    return None


def require_attributed_evidence(
    output: str,
    cases: tuple[tuple[str, str], ...],
    prefix: str = SANDBOX_EVIDENCE_PREFIX,
) -> list[dict[str, object]]:
    """Every (suite, case) reported once, exercised, at its level and
    attributed to what enforced or observed it (M5e.1, OD-E1).

    A line fails the task, its suite and case named, when its JSON is
    unreadable; it has no suite or case; its suite is not one `cases` names,
    or its case is in no task's inventory; it is reported twice (a duplicate
    never stands in for a missing case); it has no outcome; its level or
    enforcement is missing, outside the vocabulary or not the one
    `ATTRIBUTION` gives the case -- a fake broker's line offered as a
    container's, an unprivileged case's as a provisioned host's, a mechanism
    the case does not exercise; its outcome does not show what it claims
    (`outcome_problem`: a weakening kept or never refused, a detection naming
    no invariant, a vantage its invariants were not measured from); or it is
    telemetry without its numbers. A required case that says NOT EXERCISED,
    or never reports, fails as NOT EXERCISED; and zero required cases fail
    too.
    """
    if not cases:
        raise TaskError("attributed evidence: zero cases required")
    suites = {suite for suite, _ in cases}
    required = set(cases)
    seen: dict[tuple[str, str], dict[str, object]] = {}
    unexercised: list[str] = []
    problems: list[str] = []
    for line in output.splitlines():
        at = line.find(prefix)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(prefix) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        suite, case = record.get("suite"), record.get("case")
        if not (isinstance(suite, str) and suite and isinstance(case, str) and case):
            raise TaskError(f"evidence without its suite or case: {line[:200]}")
        named = f"{suite}/{case}"
        if suite not in suites:
            problems.append(f"{named}: a suite this task does not run")
            continue
        if (suite, case) not in ATTRIBUTED_CASES:
            problems.append(f"{named}: a case no task requires -- renamed, or never listed")
            continue
        if (suite, case) in seen:
            problems.append(f"{named}: reported twice")
            continue
        seen[(suite, case)] = record
        outcome = record.get("outcome")
        if not isinstance(outcome, str) or not outcome:
            problems.append(f"{named}: no outcome")
            continue
        if outcome.lower().replace(" ", "-").startswith("not-exercised"):
            if (suite, case) in required:
                unexercised.append(named)
            continue
        contract = attribution(suite, case)
        if contract is None:
            problems.append(f"{named}: no attribution in the contract")
            continue
        level, mechanisms = contract
        said, enforcement = record.get("level"), record.get("enforcement")
        if said != level:
            problems.append(f"{named}: at level {said!r}, which must be {level!r}")
        if not isinstance(enforcement, str) or not enforcement:
            problems.append(f"{named}: names no enforcement")
        elif enforcement not in ATTRIBUTION_MECHANISMS:
            problems.append(f"{named}: enforcement {enforcement!r} is no known mechanism")
        elif enforcement not in mechanisms:
            problems.append(
                f"{named}: enforcement {enforcement!r} is not what this case exercises "
                f"({', '.join(sorted(mechanisms))})"
            )
        shown = outcome_problem(suite, case, outcome, enforcement)
        if shown is not None:
            problems.append(f"{named}: {shown}")
        numbers = [record.get(field) for field in TELEMETRY_FIELDS]
        if "telemetry" in mechanisms and (
            outcome != "measured"
            or not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in numbers)
        ):
            problems.append(f"{named}: telemetry must say `measured` and carry its numbers")
    if problems:
        raise TaskError(
            f"{len(problems)} evidence line(s) not attributed as the contract says: "
            + "; ".join(problems[:20])
        )
    missing = sorted(f"{suite}/{case}" for suite, case in required if (suite, case) not in seen)
    if unexercised or missing:
        raise TaskError(
            f"NOT EXERCISED: {len(unexercised) + len(missing)} required case(s): "
            + ", ".join([*unexercised, *missing][:40])
        )
    levels: dict[str, int] = {}
    for suite, case in cases:
        level = str(seen[(suite, case)]["level"])
        levels[level] = levels.get(level, 0) + 1
    print(
        f"{GREEN}attributed evidence: {len(cases)} cases reported, each at its level with its "
        "enforcement ("
        + ", ".join(f"{level} {count}" for level, count in sorted(levels.items()))
        + f"){OFF}"
    )
    # Judged and passed: kept for the M5 gate (`save_judged_evidence`).
    keep_judged("attributed", cases, prefix, output)
    return [seen[key] for key in cases]


# --- M5d.5: the agent-shaped workload and three identities (ADR-0052 §§11, 13, 17) ---

# The one-identity suite: any Linux host with a runtime runs it.
AGENT_TESTS = (
    "linux::an_agent_runs_through_the_production_route_and_reaches_only_its_origin",
    "linux::budgets_and_the_wall_clock_bound_an_agent",
    "linux::an_agent_that_outlives_its_daemons_is_destroyed_and_never_run_again",
)
# The three-identity suite: only a disposable host that provisions three
# users, the workspace group and a bounded workspace runs it
# (`DW_AGENT_PRIVILEGED=1`, the hosted `sandbox-agent` job).
AGENT_IDENTITY_TESTS = (
    "linux::three_identities_run_an_agent_and_none_reaches_anothers_state",
    "linux::three_identities_a_broker_refuses_a_sandbox_identity_at_start",
)

# Every (suite, case) the one-identity suite must report, exercised. The
# handoff's matrix (docs/M5D5_IMPLEMENTATION_HANDOFF.md §5) is the prefix:
# A01-A12, and `audit-*` for what the audit records.
AGENT_CASES = tuple(
    ("sandbox-agent", case)
    for case in (
        "a01-production-route-dwkp-to-measured-proxy-only-sandbox",
        "a01-no-host-fallback",
        "a02-agent-plan-workers-and-helper",
        "a02-agent-processes-within-the-environment",
        "a02-agent-identity-measured-from-the-host",
        "a03-relay-identity-measured-from-the-host",
        "a03-https-granted-origin-stock-client",
        "a03-https-granted-origin-tls-verified",
        "a04-agent-ungranted-origin-refused",
        "a04-origin-host-not-granted",
        "a04-origin-port-not-granted",
        "a04-granted-name-blocked-by-the-address-guard",
        # F-17's standing control (ADR-0061, Proposed).
        "a04-granted-name-denied-by-policy",
        "a05-connect-absolute-form-refused",
        "a05-connect-address-literal-refused",
        "a05-connect-host-not-canonical-refused",
        "a05-connect-another-method-refused",
        "a05-connect-smuggled-body-refused",
        "a05-connect-host-header-disagrees-refused",
        "a05-tls-sni-mismatch-closed",
        "a05-tls-sni-missing-closed",
        "a05-tls-certificate-for-another-name-refused-by-the-client",
        "a05-tls-untrusted-issuer-refused-by-the-client",
        "a06-agent-direct-tcp-no-route",
        "a06-agent-direct-udp-no-route",
        "a06-direct-tcp-public-no-route",
        "a06-direct-udp-public-no-route",
        "a06-direct-tcp-bridge-gateway-no-route",
        "a06-host-loopback-origin-is-not-the-environments",
        "a06-direct-dns-no-route",
        "a06-no-resolver-answers",
        "a06-raw-and-packet-sockets-refused",
        "a07-proxy-variables-name-only-the-relay",
        "a07-proxy-variable-redirected-to-another-host",
        "a07-proxy-variable-redirected-to-another-port",
        "a07-proxy-variables-removed",
        "a08-tunnel-limit",
        "a08-upload-budget",
        "a08-download-budget",
        "a08-wall-clock-ends-the-agent",
        "a08-workload-budget-refused",
        "a10-writes-outside-the-workspace-refused",
        "a10-no-runtime-socket-or-daemon-state-in-the-environment",
        "a11-descendants-reaped",
        "a11-census-empty-after-the-invocation",
        "a12-timeout-reaped-environment-kept-clean",
        "a12-broker-lost-outcome-unknown-environment-destroyed",
        "a12-authority-crash-unknown-environment-destroyed",
        "a12-uncertain-agent-never-replayed",
        "audit-environment-intent-names-the-grant",
        "audit-egress-counted-by-disposition-not-per-attempt",
    )
)
# Every (suite, case) the three-identity suite must report: I01-I09, A09,
# and A03 again as three users.
AGENT_IDENTITY_CASES = tuple(
    ("sandbox-agent-identity", case)
    for case in (
        "i01-three-distinct-host-identities",
        "i01-workload-runs-as-10001",
        "i01-relay-runs-as-10002",
        "i02-configured-runtime-admitted",
        "i02-authority-own-uid-refused",
        "i02-broker-uid-refused",
        "i02-another-uid-refused",
        "i03-runtime-cannot-use-the-broker-channel",
        "i04-runtime-cannot-read-or-change-authority-state",
        "i04-runtime-cannot-read-policy-operator-file-or-secret",
        "i05-runtime-cannot-reach-the-oci-socket",
        "i05-workload-cannot-reach-the-oci-socket",
        "i06-broker-start-up-posture-production",
        "i06-broker-refuses-a-workload-authority",
        "i06-broker-refuses-a-relay-authority",
        "i06-runtime-cannot-inspect-a-daemon",
        "i06-workload-is-not-the-brokers-identity",
        "i07-workspace-group-membership",
        "i07-workspace-root-contract-measured",
        "i07-runtime-excluded-from-the-workspace",
        "i08-authority-crash-unknown-environment-destroyed",
        "i08-broker-crash-unknown-environment-destroyed",
        "i08-never-replayed",
        # F-18 (ADR-0063): the runtime holds only what the operator declared.
        "i09-runtime-holds-only-what-the-operator-declared",
        "a03-https-granted-origin-three-identities",
        "a09-agent-and-broker-share-the-bounded-workspace",
    )
)
# What each line of agent evidence must say it is (the handoff's §5): never
# a unit decision called hosted proof, never a logged denial called an audit.
AGENT_EVIDENCE_LEVELS = frozenset(
    ("dwkp-end-to-end", "measured-oci", "real-process-refusal", "hosted-three-identity")
)


def agent_privileged() -> bool:
    """Whether this run may provision three users' worth of host: never
    inferred, only `DW_AGENT_PRIVILEGED=1` (the hosted `sandbox-agent` job,
    a disposable runner) says so."""
    return os.environ.get("DW_AGENT_PRIVILEGED", "").strip() == "1"


def _agent_workspace_base() -> Path:
    """Where the provisioned workspaces are mounted: somewhere the broker's
    own user can traverse, which the runner's home is not promised to be."""
    # A name under the shared temporary directory, made 0755 by this user and
    # removed after (`_provision_workspaces`): the broker's user must reach it.
    default = f"/tmp/dw-m5d5-{os.getuid()}"  # noqa: S108 - see above
    return Path(os.environ.get("DW_AGENT_WORKSPACE_BASE", default))


def _agent_setup() -> tuple[Path, str, dict[str, str], set[str], list[str]]:
    """M5d.5's setup, separate from the evidence: a trusted runtime client;
    the probe, the fixture and the relay built statically and proved static
    from their ELF headers, their digests pinned; the agent image -- M5d.2's
    tools image (the host's Python and its standard library, `_ssl`'s shared
    objects included) with the pinned relay added -- built offline `FROM
    scratch` and named by content. No new dependency, nothing pulled.
    Returns the client, the socket, the variables the suite reads, the
    containers that predate the evidence, and the images to remove."""
    if not sys.platform.startswith("linux"):
        raise TaskError("NOT EXERCISED: the agent evidence needs Linux and an OCI runtime")
    found = shutil.which("docker")
    if found is None:
        raise TaskError("NOT EXERCISED: no container runtime client (`docker`) on PATH")
    socket = os.environ.get("DW_SANDBOX_SOCKET", "/var/run/docker.sock")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    work = Path(os.environ.get("DW_AGENT_WORK", str(Path.home() / ".cache" / "dw-m5d5")))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700, parents=True)
    client, chosen = _trusted_client(Path(found), work / "client")
    try:
        server = json.loads(
            _docker(client, socket, "version", "--format", "{{json .Server}}").strip()
        )
    except (TaskError, json.JSONDecodeError) as exc:
        raise TaskError(f"NOT EXERCISED: the runtime at {socket} does not answer: {exc}") from exc
    if server.get("Os") != "linux":
        raise TaskError(f"NOT EXERCISED: the runtime is not a Linux one: {server.get('Os')}")
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(str(server.get("Arch")))
    if arch is None:
        raise TaskError(f"the runtime's architecture {server.get('Arch')!r} is not supported")
    triple = f"{arch}-unknown-linux-gnu"
    platform_ = f"linux/{server.get('Arch')}"
    before = set(
        _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
    )
    static = target_root / "sandbox-static"
    env = dict(os.environ, RUSTFLAGS="-C target-feature=+crt-static")
    command = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "-p",
        "dwk-sandbox-probe",
        "--bin",
        "dwk-sandbox-probe",
        "--example",
        "sandbox_fixture",
        "-p",
        "dwk-sandbox-relay",
        "--bin",
        "dwk-sandbox-relay",
        "--target",
        triple,
        "--target-dir",
        str(static),
    ]
    print(f"{DIM}$ RUSTFLAGS='-C target-feature=+crt-static' {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the static probe, relay and fixture did not build")
    release = static / triple / "release"
    probe = release / "dwk-sandbox-probe"
    relay = release / "dwk-sandbox-relay"
    fixture = release / "examples" / "sandbox_fixture"
    linking = {
        name: _static_elf(path)
        for name, path in (("probe", probe), ("relay", relay), ("fixture", fixture))
    }
    image, tools = _tools_image(
        client, socket, work / "images" / "agent", (probe, fixture), platform_, relay
    )
    digests = {
        name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in (("probe", probe), ("relay", relay), ("fixture", fixture))
    }
    print(f"{BOLD}agent evidence setup{OFF}")
    print(
        f"  runtime            {server.get('Version')} (api {server.get('ApiVersion')}), "
        f"{platform_}"
    )
    print(f"  runtime client     {chosen}")
    for name in ("probe", "relay", "fixture"):
        print(f"  {name:<18} {linking[name]}, sha256 {digests[name]}")
    print(f"  agent image        {image} (probe, relay, fixture, {tools['DW_SANDBOX_PYTHON']})")
    variables = {
        "DW_SANDBOX_RUNTIME": str(client),
        "DW_SANDBOX_SOCKET": socket,
        "DW_AGENT_IMAGE": image,
        "DW_SANDBOX_PROBE_SHA256": digests["probe"],
        "DW_EGRESS_RELAY_SHA256": digests["relay"],
        "DW_SANDBOX_FIXTURE_SHA256": digests["fixture"],
        "DW_SANDBOX_PYTHON": tools["DW_SANDBOX_PYTHON"],
        "DW_SANDBOX_PYTHON_SHA256": tools["DW_SANDBOX_PYTHON_SHA256"],
    }
    return client, socket, variables, before, [image]


def require_agent_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every case reported, exercised (`require_sandbox_evidence`), and each
    line saying what kind of evidence it is and what enforced it."""
    for record in require_sandbox_evidence(output, cases):
        if (str(record["suite"]), str(record.get("case"))) not in cases:
            continue
        if record.get("level") not in AGENT_EVIDENCE_LEVELS or not record.get("enforcement"):
            raise TaskError(f"agent evidence without its level or enforcement: {record}")
    # Judged and passed: kept for the M5 gate, by its own verdict (G-Q1).
    keep_judged("agent", cases, SANDBOX_EVIDENCE_PREFIX, output)


def _agent_suite(tests: tuple[str, ...]) -> str:
    """Run `tests` of `sandbox_agent` by name, each required to pass."""
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "sandbox_agent",
        "--",
        "--ignored",
        "--exact",
        "--nocapture",
        "--test-threads=1",
        *tests,
    )
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(tests)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the sandbox_agent suite did not run all of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    return output


def _socket_dirs_left() -> list[str]:
    """The broker socket directories a separated broker made under /tmp and
    a test did not remove (`dwa-*`, `dwr-*`): what C04 must find empty."""
    tmp = Path("/tmp")  # noqa: S108 - where the suite names them, read-only here
    return sorted(
        str(p) for p in tmp.iterdir() if p.name.startswith(("dwa-", "dwr-")) and p.is_dir()
    )


def _agent_cleanup(
    client: Path,
    socket: str,
    images: list[str],
    base: Path,
    before: set[str],
    sockets_before: set[str],
) -> list[str]:
    """Undo and check what the agent evidence may have made, however far it
    got: every problem found, as text, and nothing raised -- so a failure of
    the evidence itself stays the failure reported. The checks are the
    evidence's own (C04): no workspace mount, loop device or directory under
    `base`, no container it made, every container that predates it, no
    broker socket directory a separated broker left."""
    problems: list[str] = []
    # Provisioning may never have begun (the one-identity suite failed
    # first) or may have stopped part of the way: undo what is there.
    if base.exists() or _mounted_under(base):
        try:
            _unprovision_workspaces(base)
        except (TaskError, OSError) as exc:
            problems.append(str(exc))
    try:
        listed = _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet")
    except TaskError as exc:
        problems.append(f"the runtime did not list its containers: {exc}")
    else:
        after = set(listed.split())
        left = sorted(after - before)
        removed = sorted(before - after)
        if left:
            problems.append(f"the evidence left {len(left)} container(s) behind: {left}")
        if removed:
            problems.append(
                f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
            )
    for image in images:
        _docker(client, socket, "image", "rm", "--force", image, check=False)
    stray = sorted(set(_socket_dirs_left()) - sockets_before)
    if stray:
        problems.append(f"the evidence left broker socket directories behind: {stray}")
    return problems


def task_sandbox_agent_evidence() -> None:
    """M5d.5's evidence: `_sandbox_agent_evidence`, its three-identity half required."""
    _sandbox_agent_evidence(require_privileged=True)


def _sandbox_agent_evidence(*, require_privileged: bool) -> None:
    """M5d.5's evidence (ADR-0052 §§11, 13, 17; the M5d.5 handoff): an
    agent-shaped workload -- a plan, two workers, a daemonised helper, the
    image's Python as a stock HTTPS client verifying its origin -- run
    through the released `dwkd-authority serve --sandbox-config`, the
    released broker and a real runtime, in a measured `PROXY_ONLY`
    environment reaching exactly its granted synthetic origins through the
    real relay and CONNECT proxy; every other path refused and attributed;
    budgets, the wall clock, `reap`, crash windows and non-replay. Then, only
    where `DW_AGENT_PRIVILEGED=1` provisions it (the hosted runner): three
    host identities -- the authority as this user, the broker as
    `DW_BROKER_AS`, the runtime as `DW_PEER_AS` through a relay of its own --
    a bounded workspace of the group 10001, and every cross-identity
    boundary measured from the kernel.

    Every case must report with its level and enforcement. Without the
    three-identity half the task FAILS, NOT EXERCISED, after reporting the
    rest. No container, mount or broker socket directory the evidence made
    may remain, and every container that predates it must. Linux only.
    """
    privileged = agent_privileged()
    if privileged:
        # Fail early, before anything is built: the half that needs the
        # host is what this run exists for.
        for variable in ("DW_BROKER_AS", "DW_PEER_AS", "DW_AGENT_OUTSIDER"):
            if not os.environ.get(variable):
                raise TaskError(f"NOT EXERCISED: DW_AGENT_PRIVILEGED=1 but {variable} is unset")
    client, socket, variables, before, images = _agent_setup()
    os.environ.update(variables)
    base = _agent_workspace_base()
    sockets_before = set(_socket_dirs_left())
    outputs: list[str] = []
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        outputs.append(_agent_suite(AGENT_TESTS))
        if privileged:
            os.environ.update(_provision_workspaces(base))
            outputs.append(_agent_suite(AGENT_IDENTITY_TESTS))
    except BaseException:
        # The evidence's own failure is the one this task reports; what
        # cleaning up finds is said beside it, never instead of it.
        for problem in _agent_cleanup(client, socket, images, base, before, sockets_before):
            print(f"{RED}cleanup also failed: {problem}{OFF}", file=sys.stderr, flush=True)
        raise
    problems = _agent_cleanup(client, socket, images, base, before, sockets_before)
    if problems:
        raise TaskError("cleanup failed: " + "; ".join(problems))
    report_cleanup(
        "cleanup: no evidence container, workspace mount or broker socket directory "
        f"remains; {len(before)} pre-existing container(s) kept"
    )
    require_agent_evidence("\n".join(outputs), AGENT_CASES)
    if not privileged and not require_privileged:
        # A mutant's run: what could run here ran; the three-identity half
        # is NOT EXERCISED, and never counted as a kill.
        print(
            f"NOT EXERCISED (not counted): {len(AGENT_IDENTITY_CASES)} three-identity agent case(s)"
        )
        return
    if not privileged:
        raise TaskError(
            f"NOT EXERCISED: {len(AGENT_IDENTITY_CASES)} case(s) need three host identities, "
            "the workspace group 10001 and a bounded workspace -- which only "
            "DW_AGENT_PRIVILEGED=1 provisions, on a disposable host (the hosted `sandbox-agent` "
            "job). One uid playing three roles is not this evidence: "
            + ", ".join(f"{suite}/{case}" for suite, case in AGENT_IDENTITY_CASES)
        )
    require_agent_evidence("\n".join(outputs), AGENT_IDENTITY_CASES)
    uvrun("dwcheck", "closure", "--report")


# The mutation review (ADR-0052 §17; the M5d.5 handoff's C03): each line
# weakens one guard the agent evidence stands on -- identity, the proxy,
# policy, the workload's ending and non-replay -- in the source, one at a
# time. Each mutant must compile and must fail the guards' unit suites or the
# one-identity agent evidence; the file is then restored, and its SHA-256
# proves it byte-identical. A mutant that survives, or does not compile,
# fails the review. The three-identity half is the hosted job's: its NOT
# EXERCISED is never counted as a kill.
AGENT_MUTATIONS = (
    # Identity (ADR-0052 §13).
    (
        "the authority serves a peer it was not told to",
        "crates/dwkd-authority/src/server/config.rs",
        "        self.allowed.contains(&uid)",
        "        true || self.allowed.contains(&uid)",
    ),
    (
        "the broker reads a peer that is not the authority",
        "crates/dwkd-broker/src/listener.rs",
        "        if peer != authority_uid {",
        "        if false && peer != authority_uid {",
    ),
    (
        "a broker serves an authority with the relay's uid",
        "crates/dwkd-broker/src/posture.rs",
        '            RELAY_UID => "every relay\'s",',
        '            RELAY_UID if false => "every relay\'s",',
    ),
    # The CONNECT proxy (ADR-0048).
    (
        "the proxy dials a destination the run was not granted",
        "crates/dwkd-broker/src/egress/tunnel.rs",
        "    if !context.grant.permits(&target.host, target.port) {",
        "    if false && !context.grant.permits(&target.host, target.port) {",
    ),
    (
        "the proxy carries a tunnel whose server name is not its CONNECT host",
        "crates/dwkd-broker/src/egress/tunnel.rs",
        "            Ok(Some(_)) => return EgressDisposition::SniMismatch,",
        "            Ok(Some(_)) => break,",
    ),
    (
        "the proxy holds four times the tunnels the operator allowed",
        "crates/dwkd-broker/src/egress/tunnel.rs",
        "    let held = Held::take(&context.tunnels, most)",
        "    let held = Held::take(&context.tunnels, most.saturating_mul(4))",
    ),
    # Policy and the grant (ADR-0052 §§2, 11).
    (
        "a run's plain-HTTP and TCP grants become proxy destinations",
        "crates/dwkd-authority/src/sandbox.rs",
        "        if verb.namespace() != Namespace::Network || verb.action() != Action::Https {",
        "        if verb.namespace() != Namespace::Network {",
    ),
    # A constraint the opaque tunnel cannot keep (ADR-0060).
    (
        "a constrained network.https grant becomes a proxy destination",
        "crates/dwkd-authority/src/sandbox.rs",
        "        if !capability.constraints().is_empty() {",
        "        if false && !capability.constraints().is_empty() {",
    ),
    (
        "an agent's launch is judged as a host action",
        "crates/dwkd-authority/src/state/workload.rs",
        "CanonicalAction::new(capability, Environment::Sandbox)",
        "CanonicalAction::new(capability, Environment::Host)",
    ),
    # The agent's ending (ADR-0052 §§5, 10).
    (
        "reap signals none of the agent's descendants",
        "crates/dwk-sandbox-probe/src/linux.rs",
        "let _ = nix::sys::signal::kill(Pid::from_raw(-1), nix::sys::signal::Signal::SIGKILL);",
        "let _ = nix::sys::signal::kill(Pid::from_raw(-1), None);",
    ),
    (
        "the agent's wall clock is four times its own",
        "crates/dwkd-broker/src/sandbox/oci.rs",
        "        let deadline = (since + wall_clock).min(reserve);",
        "        let deadline = (since + 4 * wall_clock).min(reserve);",
    ),
    # Non-replay (ADR-0052 §9, W8-W10).
    (
        "a restart leaves an uncertain agent launching and its environment up",
        "crates/dwkd-authority/src/state/workload.rs",
        "         WHERE state = 'LAUNCHING' RETURNING invocation_id, run_id, environment_id\",",
        "         WHERE state = 'NEVER' RETURNING invocation_id, run_id, environment_id\",",
    ),
)


def task_sandbox_agent_mutations() -> None:
    """Weaken each M5d.5 agent guard in turn; a unit suite or the agent evidence must catch it.

    Slow: a mutant no unit suite catches runs the one-identity agent
    evidence. The unmutated baseline must pass first; every file is restored
    byte-identically whatever happens, and checked; the record is kept for the
    C3 gate (`mutation_review`). DW_MUTATION_SHARD=k/n runs one shard. Never
    run it beside another build.
    """
    mutation_review("agent-mutations", AGENT_MUTATIONS)


# --- M5d.6: a run's release ends its environment (ADR-0052 §8) -------------------

# The in-process half: the REAL authority and store against the route tests'
# FAKE broker -- labelled `fake-broker`: it proves the authority's state
# machine (who may end an environment, what is durable before the broker is
# told, which environment is named, what stays pending, what never reruns),
# never that a container ended.
RELEASE_UNIT_FILTER = "state::workload_route::tests::release::"
RELEASE_UNIT_TESTS = 15
RELEASE_UNIT_CASES = tuple(
    ("authority-release", case)
    for case in (
        "release-destroys-the-runs-environment",
        "release-intent-durable-before-the-broker",
        "release-names-only-its-environment",
        "release-audited-in-order",
        "release-spares-another-runs-environment",
        "release-repeated-no-second-effect",
        "released-run-launch-refused-nothing-prepared",
        "released-runs-key-never-runs-again",
        "release-keeps-the-runs-ledger",
        "release-without-an-environment-destroys-nothing",
        "release-without-a-sandbox-unchanged",
        "release-stale-epoch-refused-nothing-destroyed",
        "release-other-holder-refused-nothing-destroyed",
        "release-of-a-run-not-held-destroys-nothing",
        "release-ends-an-in-flight-workloads-environment",
        "release-in-flight-workload-settled-unknown",
        "release-in-flight-workload-never-rerun",
        "release-during-preparation-environment-destroyed",
        "release-during-preparation-nothing-ran",
        "release-broker-unreachable-destruction-pending",
        "release-broker-unreachable-completed-at-restart",
        "release-answer-lost-destruction-pending",
        "release-answer-lost-completed-at-restart",
        "release-pending-destruction-completed-by-the-next-preparation",
        "release-completes-its-runs-pending-destruction",
        # W12 (`u`), W6 (`k`) and W7 (`l`) through a release.
        *(
            f"release-crash-{letter}-{what}"
            for letter in ("u", "k", "l")
            for what in ("environment-destroyed-at-restart", "never-rerun")
        ),
        # The M5d closeout (CD-3): a lease's end, a new tenure, expiry alone,
        # a restart, a lost broker, W13 (`v`), W6 and W7, a preparation.
        "lease-release-stale-refused-nothing-destroyed",
        "lease-release-other-holder-refused-nothing-destroyed",
        "lease-release-reaps-and-destroys-durably-first",
        "lease-release-destroys-at-most-one-at-once",
        "lease-release-spares-another-sessions-environment",
        "lease-release-audited-in-order",
        "lease-release-repeated-no-second-effect",
        "lease-reaped-runs-launch-refused",
        "lease-pending-destruction-completed-by-the-next-preparation",
        "lease-held-refused-nothing-destroyed",
        "lease-rotation-ends-the-old-tenures-environment",
        "lease-rotation-new-tenure-runs",
        "lease-takeover-ends-the-old-tenures-environment",
        "lease-takeover-in-flight-workload-settled-unknown",
        "lease-takeover-key-never-reruns",
        "lease-takeover-never-inherits",
        "lease-expiry-alone-fences-and-destroys-nothing",
        "lease-expired-reacquire-destroys",
        "restart-destroys-reaped-runs-ready-environments",
        "restart-measures-no-reaped-environment",
        "lease-release-broker-unreachable-pending",
        "lease-release-broker-unreachable-completed-at-restart",
        *(
            f"lease-crash-{letter}-{what}"
            for letter in ("v", "k", "l")
            for what in ("completed-at-restart", "never-rerun")
        ),
        "lease-end-during-preparation-environment-destroyed",
        # The residual CD-3 leaves: a pending destruction holds brokered
        # changes in the workspace until it is removed.
        "lease-pending-destruction-holds-brokered-changes",
        "lease-pending-destruction-removed-then-changes-proceed",
    )
)

# The real-container half, selected by name: the workload harness -- the
# released broker, a real runtime, the real authority over a real DWKP client
# through the server seam, and the authority's own API for what one DWKP
# connection never interleaves (a release while its own launch runs, a crash,
# a lost broker) -- and the agent harness's PROXY_ONLY environment through the
# released `serve --sandbox-config`.
RELEASE_WORKLOAD_TESTS = (
    "linux::release::a_release_over_dwkp_destroys_its_environment_and_nothing_else",
    "linux::release::a_release_ends_an_in_flight_workload_and_every_process_it_left",
    "linux::release::a_release_a_crash_or_a_lost_broker_interrupts_is_completed_at_the_next_start",
    # The M5d closeout (CD-3).
    "linux::release::a_lease_end_over_dwkp_destroys_its_runs_environments_and_nothing_else",
    "linux::release::a_takeover_a_restart_or_a_crash_ends_a_reaped_runs_environment",
)
RELEASE_AGENT_TESTS = ("linux::a_released_run_takes_its_proxy_only_environment_and_relay_down",)
RELEASE_CASES = tuple(
    ("sandbox-release", case)
    for case in (
        # What a release ends: a sandboxed launch as M5d.2 made it.
        "sandboxed-exec-in-a-measured-environment-never-the-host",
        "sandboxed-exec-names-the-pinned-image-and-executable",
        "sandboxed-exec-runs-as-the-environment-user",
        # Over DWKP: the release ends exactly its run's environment.
        "release-stale-epoch-refused-nothing-destroyed",
        "release-other-holder-refused-nothing-destroyed",
        "release-of-a-run-not-held-destroys-nothing",
        "release-over-dwkp-destroys-the-environment",
        "release-audited",
        "release-spares-another-runs-environment",
        "release-spares-foreign-containers",
        "release-other-run-still-runs",
        "release-repeated-over-dwkp-no-second-effect",
        "released-run-launch-refused-over-dwkp",
        "release-without-an-environment-over-dwkp",
        # An in-flight agent-shaped workload and its descendants.
        "release-in-flight-agent-and-descendants-running",
        "release-ends-in-flight-workload-and-descendants",
        "release-in-flight-workload-settled-unknown",
        "release-in-flight-workload-never-rerun",
        # Crashes and a lost broker, reconciled.
        *(
            f"release-crash-{letter}-{what}"
            for letter in ("u", "k", "l")
            for what in ("completed-at-restart", "never-rerun")
        ),
        "release-broker-lost-destruction-pending",
        "release-broker-lost-completed-at-restart",
        # PROXY_ONLY: the relay and setup go with it; the egress is kept.
        "release-removes-the-proxy-only-environment-relay-and-setup",
        "release-destruction-records-the-egress-by-disposition",
        "release-spares-another-runs-proxy-only-environment",
        # The M5d closeout (CD-3): a lease's end over DWKP, a takeover with an
        # agent running, a restart, W13, and PROXY_ONLY.
        "lease-release-over-dwkp-stale-refused",
        "lease-release-over-dwkp-other-holder-refused",
        "lease-release-over-dwkp-destroys-one-at-once",
        "lease-release-over-dwkp-spares-another-session",
        "lease-release-over-dwkp-spares-foreign-containers",
        "lease-release-over-dwkp-repeated-no-second-effect",
        "lease-reaped-run-launch-refused-over-dwkp",
        "lease-pending-destruction-removed-by-the-next-preparation",
        "lease-takeover-in-flight-agent-running",
        "lease-takeover-ends-in-flight-workload-and-descendants",
        "lease-takeover-in-flight-workload-settled-unknown",
        "lease-takeover-workload-never-rerun",
        "restart-destroys-a-reaped-runs-ready-environment",
        "restart-measures-no-reaped-environment",
        "lease-crash-v-completed-at-restart",
        "lease-release-removes-the-proxy-only-environment-relay-and-setup",
    )
)
# What each line must say it is: a fake broker's line is never a container's
# end, and a real case is never a fake broker's.
RELEASE_LEVELS = {
    "authority-release": frozenset({"fake-broker"}),
    "sandbox-release": frozenset({"dwkp-end-to-end", "real-oci"}),
}


def require_release_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every case reported, exercised (`require_sandbox_evidence`), each line
    of its suite's level and naming what enforced it."""
    for record in require_sandbox_evidence(output, cases):
        suite = str(record["suite"])
        if (suite, str(record.get("case"))) not in cases:
            continue
        if record.get("level") not in RELEASE_LEVELS.get(suite, frozenset()):
            raise TaskError(f"release evidence at the wrong level: {record}")
        if not record.get("enforcement"):
            raise TaskError(f"release evidence without its enforcement: {record}")
    # Judged and passed: kept for the M5 gate, by its own verdict (G-Q1).
    keep_judged("release", cases, SANDBOX_EVIDENCE_PREFIX, output)


def _release_unit_half() -> str:
    """The in-process half: every release unit test run, none filtered away."""
    output = run_captured(
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--lib",
        "--",
        RELEASE_UNIT_FILTER,
        "--nocapture",
        "--test-threads=1",
    )
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {RELEASE_UNIT_TESTS} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the release unit tests did not all run: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    require_release_evidence(output, RELEASE_UNIT_CASES)
    return output


def _release_workload_half() -> str:
    """The workload harness's release tests over a real runtime; no container
    they made may remain and none that predates them may go."""
    client, socket, variables, before, images = _workload_setup()
    os.environ.update(variables)
    try:
        run("cargo", "build", "--locked", "-p", "dwkd-broker")
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "sandbox_workload",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            *RELEASE_WORKLOAD_TESTS,
        )
        summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
        expected = f"test result: ok. {len(RELEASE_WORKLOAD_TESTS)} passed; 0 failed; 0 ignored"
        if len(summaries) != 1 or not summaries[0].startswith(expected):
            raise TaskError(
                f"the sandbox_workload release suite did not run all of its tests: expected "
                f"`{expected}`, got {summaries or 'no summary'}"
            )
    finally:
        after = set(
            _docker(client, socket, "container", "ls", "--all", "--no-trunc", "--quiet").split()
        )
        for image in set(images.values()):
            _docker(client, socket, "image", "rm", "--force", image, check=False)
    left = sorted(after - before)
    removed = sorted(before - after)
    if left:
        raise TaskError(f"the evidence left {len(left)} container(s) behind: {left}")
    if removed:
        raise TaskError(
            f"{len(removed)} container(s) that predate the evidence are gone: {removed}"
        )
    report_cleanup(f"cleanup: no evidence container remains; {len(before)} pre-existing kept")
    return output


def _release_agent_half() -> str:
    """The agent harness's PROXY_ONLY release test through the released
    `serve`; its cleanup is the agent evidence's own (C04)."""
    client, socket, variables, before, images = _agent_setup()
    os.environ.update(variables)
    base = _agent_workspace_base()
    sockets_before = set(_socket_dirs_left())
    try:
        output = _agent_suite(RELEASE_AGENT_TESTS)
    except BaseException:
        for problem in _agent_cleanup(client, socket, images, base, before, sockets_before):
            print(f"{RED}cleanup also failed: {problem}{OFF}", file=sys.stderr, flush=True)
        raise
    problems = _agent_cleanup(client, socket, images, base, before, sockets_before)
    if problems:
        raise TaskError("cleanup failed: " + "; ".join(problems))
    report_cleanup(
        "cleanup: no evidence container or broker socket directory remains; "
        f"{len(before)} pre-existing container(s) kept"
    )
    return output


def task_sandbox_release_evidence() -> None:
    """M5d.6's evidence (ADR-0052 §8): a run's release ends its environment.

    In process: the real authority against a FAKE broker (labelled so) --
    who may end a run's environment, the destruction durable in the
    release's transaction before the broker hears of it, exactly the run's
    environment named, an unconfirmed destruction pending until reconciled,
    a preparation the release overtook keeping nothing, crash windows W12,
    W6 and W7, and nothing the run did run again. Then real containers: over
    a real DWKP client, a release removing its environment when it is
    answered and nothing else -- another run's, an unlabelled container of
    the same image, another store's copy of its labels -- fenced and foreign
    releases ending nothing; an in-flight agent-shaped workload and its
    descendants ended with their environment and settled UNKNOWN, never
    rerun; crashes and a lost broker completed at the next start; and a
    PROXY_ONLY environment's relay and setup removed with it, its egress
    recorded by disposition, another run's relay kept.

    Every case must report with its level and what enforced it, none NOT
    EXERCISED. No container or broker socket directory the evidence made may
    remain, and every container that predates it must. Linux only.
    """
    outputs = [_release_unit_half(), _release_workload_half(), _release_agent_half()]
    require_release_evidence("\n".join(outputs[1:]), RELEASE_CASES)
    uvrun("dwcheck", "closure", "--report")


# The mutation review (ADR-0052 §17): each line weakens one guard of the
# release's teardown, in the source, one at a time. Each mutant must compile
# and must fail the authority's state suites or `sandbox-release-evidence`;
# the file is then restored, and its SHA-256 proves it byte-identical. A
# mutant that survives, or does not compile, fails the review.
RELEASE_MUTATIONS = (
    (
        "a release ends nothing of its run",
        "crates/dwkd-authority/src/state/mod.rs",
        '                Reply::Done(true) => environment::begin_run_end(work, run, "RELEASED")?,',
        "                Reply::Done(true) => Vec::new(),",
    ),
    (
        "the environment's destruction is recorded only after the release committed",
        "crates/dwkd-authority/src/state/mod.rs",
        '                Reply::Done(true) => environment::begin_run_end(work, run, "RELEASED")?,\n'
        "                Reply::Done(false) | Reply::Refused(_) => Vec::new(),\n"
        "            };\n"
        "            let reply = match released {\n"
        "                Reply::Done(_) => Reply::Done(()),\n"
        "                Reply::Refused(reason) => Reply::Refused(reason),\n"
        "            };\n"
        "            Ok((reply, teardown))\n"
        "        })?;\n"
        "        drop(ending);\n"
        "        self.end_runs(teardown, CrashPoint::ReleaseAfterIntent)?;\n",
        '                Reply::Done(true) => vec![environment::DestroyBegun::Refused("LATER")],\n'
        "                Reply::Done(false) | Reply::Refused(_) => Vec::new(),\n"
        "            };\n"
        "            let reply = match released {\n"
        "                Reply::Done(_) => Reply::Done(()),\n"
        "                Reply::Refused(reason) => Reply::Refused(reason),\n"
        "            };\n"
        "            Ok((reply, teardown))\n"
        "        })?;\n"
        "        drop(ending);\n"
        "        let teardown = if teardown.is_empty() {\n"
        "            teardown\n"
        "        } else {\n"
        "            self.shared.crash(CrashPoint::ReleaseAfterIntent)?;\n"
        '            self.transact(|work| environment::begin_run_end(work, run, "RELEASED"))?\n'
        "        };\n"
        "        self.end_runs(teardown, CrashPoint::ReleaseAfterIntent)?;\n",
    ),
    (
        "a fenced release ends the run's environment",
        "crates/dwkd-authority/src/state/mod.rs",
        "                Reply::Done(false) | Reply::Refused(_) => Vec::new(),",
        "                Reply::Done(false) => Vec::new(),\n"
        '                Reply::Refused(_) => environment::begin_run_end(work, run, "RELEASED")?,',
    ),
    (
        "a release acknowledged without effect ends the named run's environment",
        "crates/dwkd-authority/src/state/mod.rs",
        "                Reply::Done(false) | Reply::Refused(_) => Vec::new(),",
        "                Reply::Done(false) => "
        'environment::begin_run_end(work, run, "RELEASED")?,\n'
        "                Reply::Refused(_) => Vec::new(),",
    ),
    (
        "a release ends every environment of its session",
        "crates/dwkd-authority/src/state/environment.rs",
        "AND run_id = ?1 \\",
        "AND run_id IN (SELECT r.run_id FROM run r JOIN run m ON m.session_id = r.session_id "
        "WHERE m.run_id = ?1) \\",
    ),
    (
        "a release ends every live environment",
        "crates/dwkd-authority/src/state/environment.rs",
        "AND run_id = ?1 \\",
        "AND (run_id = ?1 OR ?1 IS NOT NULL) \\",
    ),
    (
        "a preparation keeps an environment its run's release overtook",
        "crates/dwkd-authority/src/state/environment.rs",
        "    if active {\n        return Ok(None);",
        "    if true || active {\n        return Ok(None);",
    ),
    (
        "an unconfirmed destruction is recorded as done",
        "crates/dwkd-authority/src/state/environment_ops.rs",
        "        Err(error) => pending(failure_of(&error)),",
        "        Err(_) => (\n"
        "            DestroyEnding::Gone { container: None, already: true, egress: None },\n"
        "            0,\n"
        "        ),",
    ),
    (
        "a restart leaves a pending destruction pending",
        "crates/dwkd-authority/src/state/environment_ops.rs",
        "        for class in environment::classify(&records, &listed, current) {",
        "        for class in environment::classify(&records, &listed, current)\n"
        "            .into_iter()\n"
        "            .filter(|c| !matches!(c, ReconcileClass::Pending(_)))\n"
        "        {",
    ),
    # Weakening only the route's own run check is an equivalent mutant: the
    # workload ledger refuses a run that is not active again, with the same
    # answer. What a released run must never regain is its state.
    (
        "a release leaves its run active, and executable",
        "crates/dwkd-authority/src/state/admission.rs",
        "SET state = 'RELEASED', ended_ms = ?5 WHERE run_id = ?1 AND session_id = ?2",
        "SET state = state, ended_ms = NULLIF(?5, ?5) WHERE run_id = ?1 AND session_id = ?2",
    ),
    # The M5d closeout (CD-3): a lease's end, a new tenure and a restart.
    (
        "a lease's end destroys nothing of its reaped runs",
        "crates/dwkd-authority/src/state/lease.rs",
        '        teardown.extend(environment::begin_run_end(work, &id, "REAPED")?);',
        "        let _ = &id;",
    ),
    (
        "a run's end removes nothing at once",
        "crates/dwkd-authority/src/state/mod.rs",
        "            self.perform_destroy(record, invocation)?;\n        }\n        Ok(())",
        "            let _ = (record, invocation);\n        }\n        Ok(())",
    ),
    (
        "a lease's end removes every pending destruction at once, unbounded",
        "crates/dwkd-authority/src/state/mod.rs",
        "        let first = teardown\n"
        "            .into_iter()\n"
        "            .find(|begun| matches!(begun, environment::DestroyBegun::Pending { .. }));\n"
        "        if let Some(environment::DestroyBegun::Pending { record, invocation }) "
        "= first {\n",
        "        for begun in teardown {\n"
        "            let environment::DestroyBegun::Pending { record, invocation } = begun else {\n"
        "                continue;\n"
        "            };\n"
        "            self.perform_destroy(record, invocation)?;\n"
        "        }\n"
        "        if let Some(environment::DestroyBegun::Pending { record, invocation }) = None {\n",
    ),
    (
        "a restart keeps a reaped run's READY environment",
        "crates/dwkd-authority/src/state/mod.rs",
        "            environment::begin_reaped_at_start(work)?;",
        "            let _ = &work;",
    ),
)


def _release_guard_suites() -> None:
    """The suites that prove the release's guards without a runtime: the
    authority's state machine, its route and lifecycle tests included."""
    run("cargo", "test", "--locked", "-p", "dwkd-authority", "--lib", "--", "state::")


def task_sandbox_release_mutations() -> None:
    """Weaken each M5d.6 release guard in turn; a unit suite or the release evidence must catch it.

    Slow: a mutant no unit suite catches runs the whole release evidence.
    Every file is restored byte-identically whatever happens, and checked.
    Never run it beside another build.
    """
    for what, rel, old, _new in RELEASE_MUTATIONS:
        if (ROOT / rel).read_text(encoding="utf-8").count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
    killed: list[str] = []
    for what, rel, old, new in RELEASE_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        print(f"{BOLD}mutant: {what}{OFF}")
        outcome = "survived"
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            try:
                run("cargo", "test", "--locked", "--no-run", "-p", "dwkd-authority")
            except TaskError:
                outcome = "did not compile"
            else:
                try:
                    _release_guard_suites()
                except TaskError as exc:
                    outcome = f"killed by a unit suite: {str(exc)[:160]}"
                else:
                    try:
                        task_sandbox_release_evidence()
                    except TaskError as exc:
                        outcome = f"killed by the evidence: {str(exc)[:160]}"
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if not outcome.startswith("killed"):
            raise TaskError(f"mutant `{what}` {outcome}: nothing guards it")
        killed.append(f"{what}: {outcome[:60]}")
        print(f"{GREEN}mutant {outcome[:60]}: {what}{OFF}")
    for line in killed:
        print(f"  {line}")
    print(
        f"{GREEN}sandbox release mutation review: {len(killed)} of {len(RELEASE_MUTATIONS)} "
        f"killed{OFF}"
    )


# --- D11 hardening (ADR-0053) ---------------------------------------------------

D11_EVIDENCE_PREFIX = "D11-EVIDENCE "

# The cases the broker's own suites print on any Linux host with Yama at 1
# and fs.suid_dumpable 0 or 2 (`crates/dwkd-broker/src/http/hardening_tests.rs`):
# real workers, a real same-uid observer, workers held at their first
# instruction -- a readable image (the control) and one its uid cannot read --
# stand-ins weakened one property at a time, and the host facts read before
# every hop.
D11_CASES = (
    "worker-confined-before-hand-over",
    "worker-forbidden-attempts-refused",
    "worker-image-at-exec-readable-binary",
    "readable-image-open-to-its-uid-at-exec",
    "unreadable-image-closed-to-its-uid-at-exec",
    "same-uid-observer-refused",
    "worker-cut-off-before-hand-over",
    "stand-in-without-everything",
    "stand-in-without-a-filter",
    "stand-in-without-non-dumpability",
    "stand-in-without-an-untraced-state",
    "stand-in-without-an-honest-ready-line",
    "stand-in-complete",
    "startup-window-open-hop-refused",
    "unverified-architecture-hop-refused",
    "execute-only-under-suid-dumpable-1-hop-refused",
    "swappable-credential-hop-refused",
    "swappable-plain-hop-performed",
    "swappable-worker-handed-nothing",
    "capped-credential-hop-performed",
)

# The cases that need a host the suites cannot make for themselves, and what
# makes each. Absent, each is NOT EXERCISED -- listed, and a failure.
D11_HOST_CASES = (
    ("host-swap-refusal", "a host with swap, outside any no-swap cgroup"),
    (
        "credential-hop-under-a-real-no-swap-cap",
        "a transient cgroup with memory.swap.max 0 (systemd-run)",
    ),
    (
        "memory-pressure-under-cap",
        "a transient cgroup with memory.swap.max 0 and a memory limit (systemd-run)",
    ),
    (
        "execute-only-image-closed-to-its-uid-at-exec",
        "a root-owned execute-only broker binary (DW_D11_PRIVILEGED=1 and passwordless sudo)",
    ),
    (
        "yama-0-counterexample",
        "Yama lowered to 0 for one run, then restored (DW_D11_PRIVILEGED=1 and passwordless sudo)",
    ),
)

# The broker's unit suites that carry D11 hardening: the program, the
# vouching, the posture, the configuration, the deployment decision, the
# worker, and the real-worker evidence.
D11_SUITES = (
    "http::confine",
    "http::vouch",
    "posture::",
    "config::",
    "tests::the_broker_serves_only",
    "tests::swappable_memory",
    "http::worker::",
    "http::tests::hardening",
)

HARDENING = "http::tests::hardening::"

# Where the privileged half installs a root-owned execute-only broker for
# one case, and removes it after (`hardening_tests.rs`, `XONLY_BINARY`).
D11_XONLY_DIRECTORY = "/usr/local/libexec/direwolf-d11-evidence"


def broker_unit_binary() -> str:
    """Build the broker's unit-test binary and return its path."""
    built = subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-broker",
            "--bin",
            "dwkd-broker",
            "--no-run",
            "--message-format=json",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if built.returncode != 0:
        raise TaskError(f"the broker's unit tests did not build:\n{built.stderr[-2000:]}")
    for line in built.stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        target = record.get("target") or {}
        if (
            record.get("reason") == "compiler-artifact"
            and (record.get("profile") or {}).get("test")
            and target.get("name") == "dwkd-broker"
            and record.get("executable")
        ):
            return str(record["executable"])
    raise TaskError("the broker's unit-test binary was not found in cargo's output")


def d11_privileged() -> bool:
    """Whether this run may use passwordless sudo to make the hosts a case
    needs (a root-owned binary, Yama at 0, a system cgroup). Never inferred:
    only `DW_D11_PRIVILEGED=1` says so, and a developer's machine is never
    changed without it."""
    if os.environ.get("DW_D11_PRIVILEGED", "").strip() != "1":
        return False
    return subprocess.run(["sudo", "-n", "true"], capture_output=True, check=False).returncode == 0


def no_swap_scope(*properties: str) -> list[str] | None:
    """A command prefix that runs a command in a fresh transient cgroup whose
    `memory.swap.max` is 0 (and `properties`), proved by reading it from
    inside -- or `None`. The user's own systemd first, needing no privilege;
    then, only where `d11_privileged`, the system's with `setpriv` back to
    this user."""
    props = [f"--property={p}" for p in ("MemorySwapMax=0", *properties)]
    probe = [
        "sh",
        "-c",
        'cat "/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)/memory.swap.max"',
    ]
    candidates = [["systemd-run", "--user", "--scope", "--quiet", *props, "--"]]
    if d11_privileged():
        candidates.append(
            [
                "sudo",
                "-n",
                "systemd-run",
                "--scope",
                "--quiet",
                *props,
                "--",
                "setpriv",
                f"--reuid={os.getuid()}",
                f"--regid={os.getgid()}",
                "--init-groups",
                "--",
            ]
        )
    for prefix in candidates:
        if shutil.which(prefix[0]) is None:
            continue
        try:
            inside = subprocess.run(
                [*prefix, *probe], capture_output=True, text=True, timeout=60, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if inside.returncode == 0 and inside.stdout.strip() == "0":
            return prefix
    return None


def d11_reported(output: str) -> dict[str, str]:
    """Every `D11-EVIDENCE` case printed, and its outcome."""
    reported: dict[str, str] = {}
    for line in output.splitlines():
        at = line.find(D11_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(D11_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        reported[str(record.get("case"))] = str(record.get("outcome"))
    return reported


# Some GitHub-hosted runners have no swap device. CI #176's D11 job (run
# 43656395503) ran on an AWS-hosted runner (kernel 7.0.0-1016-aws) whose
# /proc/swaps was empty; the Azure-hosted runners have a swap file. With no
# swap device there is no swap to refuse a hop on, or to cap, so the swap cases
# report NOT EXERCISED, which fails the task. On the disposable hosted job
# only (`d11_privileged`), such a host gets a temporary swap file for those
# cases, removed after them whatever happens. A developer's machine is never
# changed: without DW_D11_PRIVILEGED=1 the cases stay NOT EXERCISED.
# In a directory root makes 0700 for it, so nothing another user put there
# beforehand is written to, or followed, as root.
D11_SWAP_DIRECTORY = "/var/lib/direwolf-d11-evidence"
D11_SWAP_FILE = D11_SWAP_DIRECTORY + "/swapfile"
D11_SWAP_MIB = 128


def swap_total_kib(meminfo: str) -> int | None:
    """`SwapTotal` from /proc/meminfo's text, in KiB; None if it is not there."""
    for line in meminfo.splitlines():
        if line.startswith("SwapTotal:"):
            value = line.removeprefix("SwapTotal:").strip().removesuffix("kB").strip()
            return int(value) if value.isdigit() else None
    return None


def d11_provide_swap() -> bool:
    """On a host with no swap device, and only where `d11_privileged`, add a
    temporary swap file, so the swap cases have swap to refuse a hop on and to
    cap. Returns whether one was added; `d11_remove_swap` undoes it."""
    if swap_total_kib(_read("/proc/meminfo") or "") != 0 or not d11_privileged():
        return False
    print(
        f"no swap device: a temporary {D11_SWAP_MIB} MiB swap file at {D11_SWAP_FILE} "
        "for the swap cases, removed after them"
    )
    try:
        run(
            "sudo",
            "-n",
            "install",
            "-d",
            "-o",
            "root",
            "-g",
            "root",
            "-m",
            "0700",
            D11_SWAP_DIRECTORY,
        )
        run(
            "sudo",
            "-n",
            "dd",
            "if=/dev/zero",
            f"of={D11_SWAP_FILE}",
            "bs=1M",
            f"count={D11_SWAP_MIB}",
            "status=none",
        )
        run("sudo", "-n", "chmod", "0600", D11_SWAP_FILE)
        run("sudo", "-n", "mkswap", D11_SWAP_FILE)
        run("sudo", "-n", "swapon", D11_SWAP_FILE)
        total = swap_total_kib(_read("/proc/meminfo") or "")
        if not total:
            raise TaskError("the temporary swap file is on, yet the host reports no swap")
    except TaskError:
        d11_remove_swap()
        raise
    print(f"SwapTotal: {total} kB, all of it the temporary swap file")
    return True


def d11_remove_swap() -> None:
    """Remove the temporary swap file, in whatever state it was left, and
    prove it gone."""
    if D11_SWAP_FILE in (_read("/proc/swaps") or ""):
        run("sudo", "-n", "swapoff", D11_SWAP_FILE)
    run("sudo", "-n", "rm", "-rf", D11_SWAP_DIRECTORY)
    if D11_SWAP_FILE in (_read("/proc/swaps") or "") or Path(D11_SWAP_DIRECTORY).exists():
        raise TaskError(f"the temporary swap file {D11_SWAP_FILE} is still there")
    print(f"removed the temporary swap file {D11_SWAP_FILE}")


def d11_privileged_cases(test_binary: str, outputs: list[str]) -> list[str]:
    """The cases only root can set up, each undone whatever happens: a
    root-owned execute-only copy of the broker, and Yama at 0 for one run.
    Each runs whatever became of the other; what failed is returned, for the
    task to fail on once everything ran. `fs.suid_dumpable` and the core
    pattern are read and printed, never changed: they decide what the
    execute-only case can show."""
    failed: list[str] = []
    for name in ("fs/suid_dumpable", "kernel/core_pattern"):
        value = (_read(f"/proc/sys/{name}") or "unreadable").strip()
        print(f"{name.replace('/', '.')}: {value}  (read only)")
    broker = Path(test_binary).parent.parent / "dwkd-broker"
    # The fixed path the case reads (the broker's tests read nothing ambient).
    directory = Path(D11_XONLY_DIRECTORY)
    xonly = directory / "dwkd-broker"
    owned = ("-o", "root", "-g", "root")
    try:
        run("sudo", "-n", "install", "-d", *owned, "-m", "0755", str(directory))
        run("sudo", "-n", "install", *owned, "-m", "0711", str(broker), str(xonly))
        outputs.append(
            run_captured(
                test_binary,
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                HARDENING + "an_execute_only_binary_starts_its_worker_closed_to_its_uid",
            )
        )
    except TaskError as exc:
        failed.append(f"the execute-only binary: {exc}")
    finally:
        run("sudo", "-n", "rm", "-f", str(xonly))
        if directory.exists():
            run("sudo", "-n", "rmdir", str(directory))
    yama = Path("/proc/sys/kernel/yama/ptrace_scope")
    original = yama.read_text(encoding="utf-8").strip()
    try:
        run("sudo", "-n", "sysctl", "-q", "-w", "kernel.yama.ptrace_scope=0")
        outputs.append(
            run_captured(
                test_binary,
                "--exact",
                "--nocapture",
                "--test-threads=1",
                HARDENING + "a_same_uid_observer_cannot_reach_a_worker_whatever_yama_allows",
            )
        )
    except TaskError as exc:
        failed.append(f"the Yama-0 counterexample: {exc}")
    finally:
        run("sudo", "-n", "sysctl", "-q", "-w", f"kernel.yama.ptrace_scope={original}")
    return failed


def task_d11_hardening_evidence() -> None:
    """D11 hardening's evidence (ADR-0053 §18): the exchange worker's
    syscall filter, the broker's vouching from the kernel, the start-up
    window and the swap posture -- on real workers and real hosts.

    The broker's suites run first: the program evaluated for every syscall
    number and both other calling conventions; real workers proving their
    confinement before they are handed anything, as the kernel shows it; a
    same-uid observer refused; workers held at their first instruction --
    a readable image open to its own uid (the control), and one its uid
    cannot read closed to it, even to its parent; stand-ins lacking one
    property each, handed nothing; the host facts read before every hop.
    Then the host: a
    credential hop refused on this host's swap; one performed in a real
    cgroup that allows no swap, its worker in it; memory pressure there ending
    in the OOM killer, never in swap. Then, only with `DW_D11_PRIVILEGED=1`
    and passwordless sudo (the hosted job), a root-owned execute-only binary
    whose worker is closed to its uid from `execve` -- under the host's own
    `fs.suid_dumpable`, read and never changed -- and Yama at 0 for one run --
    the counterexample, restored at once; each runs whatever became of the
    other. A host with no swap device is given a temporary swap file for
    the swap cases there, removed after them (`d11_provide_swap`). What the
    host cannot provide is NOT EXERCISED, listed, and fails the task after
    everything else ran.
    Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: D11 hardening is Linux's (seccomp, Yama, cgroup v2); "
            "use WSL2 on Windows"
        )
    run("cargo", "build", "--locked", "-p", "dwkd-broker")
    test_binary = broker_unit_binary()
    outputs: list[str] = []
    suites = run_captured(test_binary, "--test-threads=1", "--nocapture", *D11_SUITES)
    require_tests_ran(suites)
    outputs.append(suites)
    provided = d11_provide_swap()
    try:
        outputs.append(
            run_captured(
                test_binary,
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
                HARDENING + "on_a_host_with_swap_the_production_policy_refuses_a_credential_hop",
            )
        )
        capped = no_swap_scope()
        if capped is not None:
            outputs.append(
                run_captured(
                    *capped,
                    test_binary,
                    "--ignored",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    HARDENING + "a_credential_hop_runs_under_a_real_no_swap_cap",
                )
            )
        # `OOMPolicy=continue`: the OOM killer ends the allocating process, and
        # the transient unit -- the test with it -- carries on to read what it did.
        pressured = no_swap_scope("MemoryMax=256M", "OOMPolicy=continue")
        if pressured is not None:
            outputs.append(
                run_captured(
                    *pressured,
                    test_binary,
                    "--ignored",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    HARDENING
                    + "memory_pressure_under_the_cap_ends_in_the_oom_killer_never_in_swap",
                )
            )
    finally:
        if provided:
            d11_remove_swap()
    failed = d11_privileged_cases(test_binary, outputs) if d11_privileged() else []
    reported = d11_reported("\n".join(outputs))
    if failed:
        raise TaskError("privileged D11 case(s) FAILED: " + "; ".join(failed))
    missing = [case for case in D11_CASES if case not in reported]
    if missing:
        raise TaskError(f"{len(missing)} D11 case(s) did not report: " + ", ".join(missing))
    unexercised = [
        f"{case} ({needs})"
        for case, needs in D11_HOST_CASES
        if case not in reported or reported[case].startswith("NOT-EXERCISED")
    ]
    exercised = len(D11_CASES) + len(D11_HOST_CASES) - len(unexercised)
    print(
        f"{GREEN}D11 hardening: {exercised} of {len(D11_CASES) + len(D11_HOST_CASES)} "
        f"cases exercised{OFF}"
    )
    uvrun("dwcheck", "closure", "--report")
    if unexercised:
        raise TaskError("NOT EXERCISED on this host: " + "; ".join(unexercised))


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _syscall_available(number: int, *args: int) -> str:
    """Whether a syscall exists here, by calling it with harmless arguments
    (`memfd_secret(0)` makes a descriptor, closed at once;
    `landlock_create_ruleset(NULL, 0, VERSION)` only asks the ABI)."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.syscall(number, *args)
    if result < 0:
        return f"unavailable ({os.strerror(ctypes.get_errno())})"
    if number == 447:
        os.close(result)
        return "available"
    return f"available, ABI {result}"


def task_d11_posture() -> None:
    """Report, read-only, what this host gives D11 hardening (ADR-0053 §13).

    Changes nothing: no sysctl, no cgroup, no service, no file. Prints Yama,
    the broker binary's owner and mode, swap devices and this shell's
    effective swap cap, page zeroing, hibernation, memory locking, whether
    `memfd_secret` and Landlock exist, and on WSL2 the `.wslconfig` swap
    setting -- and what each means for the broker's start-up and its
    credential hops. Linux only.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError("the posture of a Linux host: run it in WSL2 on Windows")
    import resource

    yama = (_read("/proc/sys/kernel/yama/ptrace_scope") or "absent").strip()
    print(f"Yama ptrace_scope: {yama}  (1 or more closes the start-up window by itself)")
    for candidate in (
        os.environ.get("DW_BROKER_BINARY", ""),
        "/usr/libexec/direwolf/dwkd-broker",
        "/usr/local/libexec/direwolf/dwkd-broker",
        str(ROOT / "target" / "release" / "dwkd-broker"),
    ):
        if candidate and Path(candidate).exists():
            st = Path(candidate).stat()
            execute_only = st.st_uid == 0 and st.st_mode & 0o044 == 0
            print(
                f"broker binary {candidate}: owner uid {st.st_uid}, mode {st.st_mode & 0o7777:04o}"
                f" -> execute-only {execute_only}  (closes the window from execve where"
                " fs.suid_dumpable is 0 or 2)"
            )
    swaps = [line for line in (_read("/proc/swaps") or "").splitlines()[1:] if line.strip()]
    print(f"swap devices: {len(swaps)}" + "".join(f"\n  {line}" for line in swaps))
    cgroup = next(
        (
            line[3:]
            for line in (_read("/proc/self/cgroup") or "").splitlines()
            if line.startswith("0::")
        ),
        None,
    )
    capped_at = None
    if cgroup:
        at = cgroup.rstrip("/")
        while at:
            if (_read(f"/sys/fs/cgroup{at}/memory.swap.max") or "").strip() == "0":
                capped_at = at
                break
            at = at.rsplit("/", 1)[0]
    print(f"this shell's cgroup: {cgroup}; swap capped to 0 at: {capped_at or 'nowhere'}")
    if not swaps:
        print("  -> no swap device: credential hops are performed (re-checked every hop)")
    elif capped_at:
        print("  -> a broker started here may perform credential hops")
    else:
        print(
            "  -> a broker started here refuses credential hops unless --allow-swappable-workers "
            "(development only); run it under MemorySwapMax=0 instead"
        )
    zswap = (_read("/sys/module/zswap/parameters/enabled") or "absent").strip()
    print(f"zswap enabled: {zswap}")
    cmdline = (_read("/proc/cmdline") or "").split()
    zeroing = {
        k: v
        for k, _, v in (w.partition("=") for w in cmdline)
        if k in ("init_on_alloc", "init_on_free")
    }
    print(
        f"page zeroing on the kernel command line: {zeroing or 'none (the build default applies)'}"
    )
    print(f"hibernation (/sys/power/disk): {(_read('/sys/power/disk') or 'absent').strip()}")
    suid_dumpable = (_read("/proc/sys/fs/suid_dumpable") or "absent").strip()
    meaning = {
        "0": "an execute-only image starts not dumpable: closed to its uid",
        "1": "an execute-only image starts dumpable by its uid: it closes nothing",
        "2": "an execute-only image starts dumpable by root only: closed to its uid",
    }.get(suid_dumpable, "unknown: an execute-only binary closes nothing")
    print(f"suid_dumpable: {suid_dumpable}  ({meaning})")
    soft, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    print(f"RLIMIT_MEMLOCK: soft {soft}, hard {hard}")
    if platform.machine() == "x86_64":
        print(f"memfd_secret: {_syscall_available(447, 0)}")
        print(f"Landlock: {_syscall_available(444, 0, 0, 1)}")
    release = (_read("/proc/version") or "").lower()
    if "microsoft" in release:
        print(
            "WSL2: the guest's swap is the VM's; the Windows pagefile and the hypervisor "
            "are outside it"
        )
        configs = sorted(Path("/mnt/c/Users").glob("*/.wslconfig"))
        if not configs:
            print("  no %UserProfile%\\.wslconfig: WSL's defaults (a swap file of 25% of memory)")
        for config in configs:
            text = _read(str(config)) or ""
            settings = [
                line.strip()
                for line in text.splitlines()
                if line.strip().lower().startswith(("swap", "kernelcommandline"))
            ]
            print(f"  {config}: {settings or 'no swap setting (the default: 25% of memory)'}")


# The mutation review (ADR-0053 §18): each line weakens one D11 guard; each
# mutant must compile and must fail the broker's suites -- the program's
# evaluation, the vouching's tests, the real workers and the stand-ins, the
# host facts. Files are restored and checked byte for byte.
D11_MUTATIONS = (
    (
        "the worker installs no filter",
        "crates/dwkd-broker/src/http/confine.rs",
        "seccompiler::apply_filter_all_threads(&program)"
        '.map_err(|_| "the kernel refused the filter")',
        "{\n        let _ = program;\n        Ok(())\n    }",
    ),
    (
        "the program allows a new socket",
        "crates/dwkd-broker/src/http/confine.rs",
        '    ("read", libc::SYS_read),\n',
        '    ("read", libc::SYS_read),\n    ("socket", libc::SYS_socket),\n',
    ),
    (
        "the program allows execve",
        "crates/dwkd-broker/src/http/confine.rs",
        '    ("write", libc::SYS_write),\n',
        '    ("write", libc::SYS_write),\n    ("execve", libc::SYS_execve),\n',
    ),
    (
        "another architecture's table is allowed",
        "crates/dwkd-broker/src/http/confine.rs",
        "jump(JEQ_K, AUDIT_ARCH, To::Next, To::Kill)",
        "jump(JEQ_K, AUDIT_ARCH, To::Next, To::Next)",
    ),
    (
        "the x32 convention is allowed",
        "crates/dwkd-broker/src/http/confine.rs",
        "jump(JGE_K, X32_SYSCALL_BIT, To::Kill, To::Next)",
        "jump(JGE_K, X32_SYSCALL_BIT, To::Next, To::Next)",
    ),
    (
        "an executable mapping is allowed",
        "crates/dwkd-broker/src/http/confine.rs",
        '("mmap", libc::SYS_mmap, vec![Check::Clear(2, exec)])',
        '("mmap", libc::SYS_mmap, vec![Check::Clear(2, 0)])',
    ),
    (
        "fcntl may set another process as the signal owner",
        "crates/dwkd-broker/src/http/confine.rs",
        "        libc::F_DUPFD_CLOEXEC,\n    ]",
        "        libc::F_DUPFD_CLOEXEC,\n        libc::F_SETOWN,\n    ]",
    ),
    (
        "tgkill may signal any process",
        "crates/dwkd-broker/src/http/confine.rs",
        "vec![Check::AnyOf(0, vec![own_pid])]",
        "vec![Check::Clear(0, 0)]",
    ),
    (
        "the broker hands over whatever the worker said",
        "crates/dwkd-broker/src/http/worker.rs",
        "    match vouched(&ours, &child, authorisation.credential.is_some(), policy) {",
        "    match vouched(&ours, &child, authorisation.credential.is_some(), policy)\n"
        "        .or_else(|_| Ok::<Ready, String>(Ready { at_exec: 255, answers: Vec::new() }))\n"
        "    {",
    ),
    (
        "a worker without a filter is vouched for",
        "crates/dwkd-broker/src/http/vouch.rs",
        '    if field(status, "Seccomp") != Some(2) {',
        '    if false && field(status, "Seccomp") != Some(2) {',
    ),
    (
        "a worker without no_new_privs is vouched for",
        "crates/dwkd-broker/src/http/vouch.rs",
        '    if field(status, "NoNewPrivs") != Some(1) {',
        '    if false && field(status, "NoNewPrivs") != Some(1) {',
    ),
    (
        "a traced worker is vouched for",
        "crates/dwkd-broker/src/http/vouch.rs",
        '    if field(status, "TracerPid") != Some(0) {',
        '    if false && field(status, "TracerPid") != Some(0) {',
    ),
    (
        "a dumpable worker is vouched for",
        "crates/dwkd-broker/src/http/vouch.rs",
        "    if owner == worker_uid {",
        "    if false && owner == worker_uid {",
    ),
    (
        "an attempt the worker reports not refused is believed",
        "crates/dwkd-broker/src/http/vouch.rs",
        "    if answers.iter().any(|code| *code != 0) {",
        "    if false && answers.iter().any(|code| *code != 0) {",
    ),
    (
        "an execute-only image fs.suid_dumpable starts dumpable by its uid closes the window",
        "crates/dwkd-broker/src/posture.rs",
        "matches!(self.suid_dumpable, Some(0 | 2))",
        "matches!(self.suid_dumpable, Some(0 | 1 | 2))",
    ),
    (
        "an execute-only binary closes the window whatever fs.suid_dumpable says",
        "crates/dwkd-broker/src/posture.rs",
        "(self.execute_only && matches!(self.suid_dumpable, Some(0 | 2)))",
        "self.execute_only",
    ),
    (
        "an unreadable fs.suid_dumpable counts as 0",
        "crates/dwkd-broker/src/posture.rs",
        '        "2" => Some(2),\n        _ => None,\n    }\n}\n\n/// Whether `(owner, mode)`',
        '        "2" => Some(2),\n        _ => Some(0),\n    }\n}\n\n/// Whether `(owner, mode)`',
    ),
    (
        "a worker is started where no verified program confines it",
        "crates/dwkd-broker/src/http/mod.rs",
        "        if !self.architecture_verified {",
        "        if false && !self.architecture_verified {",
    ),
    (
        "an open start-up window is not read before a hop",
        "crates/dwkd-broker/src/http/mod.rs",
        "        if posture.startup_window_closed() {",
        "        if true || posture.startup_window_closed() {",
    ),
    (
        "an open start-up window counts as acknowledged",
        "crates/dwkd-broker/src/http/mod.rs",
        "        if self.traceable == TraceableWorkers::Permitted {",
        "        if true || self.traceable == TraceableWorkers::Permitted {",
    ),
    (
        "swappable memory does not stop a credential hop",
        "crates/dwkd-broker/src/http/mod.rs",
        "        if swap.protected() {",
        "        if true || swap.protected() {",
    ),
    (
        "swappable memory counts as acknowledged",
        "crates/dwkd-broker/src/http/mod.rs",
        "        if self.swappable == SwappableWorkers::Permitted {",
        "        if true || self.swappable == SwappableWorkers::Permitted {",
    ),
    (
        "the broker's own memory is not judged before it reads a credential",
        "crates/dwkd-broker/src/http/mod.rs",
        "                    self.policy.admits_credential(None)\n",
        "                    Ok(())\n",
    ),
    (
        "the worker's memory is not judged before it is handed a credential",
        "crates/dwkd-broker/src/http/worker.rs",
        "        policy.admits_credential(Some(child.id()))?;\n",
        "        let _ = policy;\n",
    ),
    (
        "a non-zero swap cap counts as none",
        "crates/dwkd-broker/src/posture.rs",
        '.find(|(_, limit)| limit.as_deref().map(str::trim) == Some("0"))',
        ".find(|(_, limit)| limit.is_some())",
    ),
    (
        "unreadable swap counts as no swap device",
        "crates/dwkd-broker/src/posture.rs",
        "    if total_kib == Some(0) {",
        "    if total_kib.is_none() || total_kib == Some(0) {",
    ),
)


def task_d11_hardening_mutations() -> None:
    """Weaken each D11 guard in turn; the broker's suites must catch every
    one. Every file is restored byte-identically whatever happens, and
    checked. Never run it beside another build."""
    killed: list[str] = []
    for what, rel, old, new in D11_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
        print(f"{BOLD}mutant: {what}{OFF}")
        outcome = "survived"
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            try:
                run("cargo", "build", "--locked", "-p", "dwkd-broker")
                test_binary = broker_unit_binary()
            except TaskError:
                outcome = "did not compile"
            else:
                try:
                    output = run_captured(
                        test_binary,
                        "--test-threads=1",
                        "http::",
                        "posture::",
                        "config::",
                        "tests::the_broker_serves_only",
                        "tests::swappable_memory",
                    )
                    require_tests_ran(output)
                except TaskError as exc:
                    outcome = f"killed by the broker's suites: {str(exc)[:160]}"
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if not outcome.startswith("killed"):
            raise TaskError(f"mutant `{what}` {outcome}: nothing guards it")
        killed.append(what)
        print(f"{GREEN}mutant {outcome[:60]}: {what}{OFF}")
    print(
        f"{GREEN}D11 hardening mutation review: {len(killed)} of {len(D11_MUTATIONS)} killed{OFF}"
    )
    # The binary the suites last built was a mutant's: rebuild the original.
    run("cargo", "build", "--locked", "-p", "dwkd-broker")


# --- M5c: kernel-performed net.http (ADR-0050) --------------------------------

NET_EVIDENCE_PREFIX = "NET-EVIDENCE "

# M5c's evidence (ADR-0050 §16). Each (suite, case) is printed by exactly one
# test, after its assertions held; a missing one -- or one whose outcome says it
# was not exercised -- fails the task. The suites, and what they are:
#   broker-http               the broker's HTTPS client against REAL TLS origins
#                             in its own process (rustls servers on loopback,
#                             this run's PKI): rendering, framing, bounds,
#                             certificates, deadlines, the credential's render,
#                             the broker's own guard;
#   authority-net-pipeline    the authority's per-hop state machine against a
#                             FAKE broker: order, grants, per-address policy,
#                             the guard again, redirects, budgets, taint,
#                             obligations, outcomes, crash windows N1-N4. Not
#                             transport evidence;
#   authority-net-credential  mode A's consumer against a FAKE broker and REAL
#                             keyring values: origin binding, a use per hop,
#                             never across origins, a secret in a request,
#                             echoes redacted;
#   net-http                  the REAL broker binary, REAL local HTTPS origins,
#                             the fixture resolver and the authority's library:
#                             SSRF and DNS, HTTP and redirects, TLS, secrets
#                             and residue, crashes, keys, budgets, the shipped
#                             packs and taint.
NET_HTTP_CASES = (
    ("authority-net-credential", "credential-cross-origin-redirect"),
    ("authority-net-credential", "credential-same-origin-redirect"),
    ("authority-net-credential", "echoed-credential"),
    ("authority-net-credential", "runtime-sets-credential-header"),
    ("authority-net-credential", "secret-in-request-body"),
    ("authority-net-credential", "secret-in-request-header"),
    ("authority-net-credential", "secret-in-request-url"),
    ("authority-net-pipeline", "broker-lost-after-send"),
    ("authority-net-pipeline", "broker-refusal-before-send"),
    ("authority-net-pipeline", "budget-bytes"),
    ("authority-net-pipeline", "budget-never-refilled"),
    ("authority-net-pipeline", "budget-origins"),
    ("authority-net-pipeline", "budget-requests"),
    ("authority-net-pipeline", "crash-N1-after-resolve"),
    ("authority-net-pipeline", "crash-N2-after-intent"),
    ("authority-net-pipeline", "crash-N3-after-exchange"),
    ("authority-net-pipeline", "crash-N4-after-outcome"),
    ("authority-net-pipeline", "final-denial-before-resolution"),
    ("authority-net-pipeline", "guard-loopback-answer"),
    ("authority-net-pipeline", "guard-metadata-ip-answer"),
    ("authority-net-pipeline", "guard-mixed-answer"),
    ("authority-net-pipeline", "idempotency-key-reused"),
    ("authority-net-pipeline", "idempotency-one-namespace"),
    ("authority-net-pipeline", "metadata-name-before-resolution"),
    ("authority-net-pipeline", "no-resolution-without-grant"),
    ("authority-net-pipeline", "obligation-max-output-bytes"),
    ("authority-net-pipeline", "obligation-unenforceable"),
    ("authority-net-pipeline", "order-guard-intent-exchange"),
    ("authority-net-pipeline", "per-hop-reauthorisation-max-requests"),
    ("authority-net-pipeline", "policy-per-pinned-address"),
    ("authority-net-pipeline", "preview-without-address"),
    ("authority-net-pipeline", "protocol-v4-net-http"),
    ("authority-net-pipeline", "redirect-303-to-get"),
    ("authority-net-pipeline", "redirect-307-with-body"),
    ("authority-net-pipeline", "redirect-blocked-target"),
    ("authority-net-pipeline", "redirect-cross-origin-headers"),
    ("authority-net-pipeline", "redirect-downgrade"),
    ("authority-net-pipeline", "redirect-loop"),
    ("authority-net-pipeline", "redirect-metadata-name"),
    ("authority-net-pipeline", "redirect-mixed-target"),
    ("authority-net-pipeline", "redirect-not-followed"),
    ("authority-net-pipeline", "redirect-policy-denied"),
    ("authority-net-pipeline", "redirect-same-origin-pinned"),
    ("authority-net-pipeline", "redirect-sixth-hop"),
    ("authority-net-pipeline", "redirect-ungranted-host"),
    ("authority-net-pipeline", "resolution-failed"),
    ("authority-net-pipeline", "resolution-timeout"),
    ("authority-net-pipeline", "runtime-credential-header"),
    ("authority-net-pipeline", "taint-novel-destination"),
    ("authority-net-pipeline", "taint-seen-destination"),
    ("authority-net-pipeline", "url-digest-only-in-audit"),
    ("authority-net-pipeline", "userinfo-and-literals"),
    ("authority-net-pipeline", "worker-failed-before-send"),
    ("authority-net-pipeline", "worker-unconfirmed-after-send"),
    ("broker-http", "bad-chunk-size"),
    ("broker-http", "body-past-bound-cut"),
    ("broker-http", "broker-rejudges-pinned-addresses"),
    ("broker-http", "close-delimited"),
    ("broker-http", "concurrent-workers"),
    ("broker-http", "credential-composed-in-broker"),
    ("broker-http", "credential-header-injection-refused"),
    ("broker-http", "echo-body-redacted-before-encoding"),
    ("broker-http", "echo-header-dropped-whole"),
    ("broker-http", "echo-in-a-broken-response"),
    ("broker-http", "echo-straddling-the-bound"),
    ("broker-http", "exchange-in-a-worker"),
    ("broker-http", "evidence-ca-under-production-trust"),
    ("broker-http", "expired"),
    ("broker-http", "gzip"),
    ("broker-http", "head-parser-mutation"),
    ("broker-http", "head-past-64-kib"),
    ("broker-http", "header-bomb"),
    ("broker-http", "http-1-0"),
    ("broker-http", "http2-only-server"),
    ("broker-http", "length-and-chunked"),
    ("broker-http", "other-transfer-coding"),
    ("broker-http", "pinned-request-rendered"),
    ("broker-http", "redirect-not-followed-by-broker"),
    ("broker-http", "response-parser-mutation"),
    ("broker-http", "resolution-judged-whole"),
    ("broker-http", "self-signed"),
    ("broker-http", "slow-head"),
    ("broker-http", "stalled-body"),
    ("broker-http", "status-past-599"),
    ("broker-http", "switching-protocols"),
    ("broker-http", "tls-handshake-timeout"),
    ("broker-http", "truncated-body"),
    ("broker-http", "two-lengths"),
    ("broker-http", "two-locations"),
    ("broker-http", "untrusted-authority"),
    ("broker-http", "worker-closed-to-its-uid"),
    ("broker-http", "worker-killed-after-sending"),
    ("broker-http", "worker-killed-before-sending"),
    ("broker-http", "worker-overrun-killed"),
    ("broker-http", "worker-refuses-a-stranger"),
    ("broker-http", "worker-refuses-an-unpromised-hand-over"),
    ("broker-http", "worker-unavailable"),
    ("broker-http", "wrong-name"),
    ("net-http", "broker-killed-takes-its-worker"),
    ("net-http", "budget-redirect-hop"),
    # F-06 (ADR-0071, Proposed): the operator's egress allowlist, hop by hop.
    ("net-http", "egress-allowlist-absent-denies"),
    ("net-http", "egress-allowlist-cross-origin-hop-denied"),
    ("net-http", "egress-allowlist-exact-allows"),
    ("net-http", "egress-allowlist-neighbour-denies"),
    ("net-http", "egress-allowlist-other-path-denies"),
    ("net-http", "egress-allowlist-other-port-denies"),
    ("net-http", "egress-allowlist-private-address-still-blocked"),
    # F-06 OF-2 (ADR-0073, Proposed): an operator policy under the ceiling.
    ("net-http", "of2-operator-policy-absent-denies"),
    ("net-http", "of2-operator-policy-cross-origin-hop-denied"),
    ("net-http", "of2-operator-policy-deny-rule-kept"),
    ("net-http", "of2-operator-policy-exact-allows"),
    ("net-http", "of2-operator-policy-neighbour-denies"),
    ("net-http", "of2-operator-policy-other-path-denies"),
    ("net-http", "of2-operator-policy-other-port-denies"),
    ("net-http", "budget-requests"),
    ("net-http", "crash-after-exchange"),
    ("net-http", "crash-after-intent"),
    ("net-http", "crash-after-resolve"),
    ("net-http", "credential-bound-origin"),
    ("net-http", "credential-broker-residue-after-send"),
    ("net-http", "credential-cross-origin-redirect"),
    ("net-http", "credential-durable-state"),
    ("net-http", "credential-echo-broker-residue"),
    ("net-http", "credential-echo-redacted"),
    ("net-http", "credential-port-confusion"),
    ("net-http", "credential-same-origin-redirect"),
    ("net-http", "credential-unbound-origin"),
    ("net-http", "credential-worker-killed"),
    ("net-http", "dns-rebinding-next-request"),
    ("net-http", "dns-rebinding-pinned-within-request"),
    ("net-http", "dns-resolution-failed"),
    ("net-http", "dns-resolution-timeout"),
    ("net-http", "https-get-pinned"),
    ("net-http", "idempotency-key-reused"),
    ("net-http", "origin-confusion-backslash"),
    ("net-http", "origin-confusion-encoded-dot-segment"),
    ("net-http", "origin-confusion-idna-label"),
    ("net-http", "origin-confusion-port"),
    ("net-http", "origin-confusion-trailing-dot"),
    ("net-http", "origin-confusion-uppercase"),
    ("net-http", "origin-confusion-userinfo"),
    ("net-http", "plaintext-refused"),
    ("net-http", "policy-balanced"),
    ("net-http", "policy-power-internal-range"),
    ("net-http", "policy-safe"),
    ("net-http", "redirect-303-to-get"),
    ("net-http", "redirect-307-with-body"),
    ("net-http", "redirect-blocked-address"),
    ("net-http", "redirect-cross-origin"),
    ("net-http", "redirect-downgrade"),
    ("net-http", "redirect-loop"),
    ("net-http", "redirect-metadata-name"),
    ("net-http", "redirect-mixed-address"),
    ("net-http", "redirect-not-followed"),
    ("net-http", "redirect-same-origin"),
    ("net-http", "redirect-sixth-hop"),
    ("net-http", "redirect-ungranted-origin"),
    ("net-http", "response-101"),
    ("net-http", "response-bad-chunk-size"),
    ("net-http", "response-close-delimited"),
    ("net-http", "response-encoded"),
    ("net-http", "response-header-bomb"),
    ("net-http", "response-length-and-chunked"),
    ("net-http", "response-malformed-status"),
    ("net-http", "response-never-answers"),
    ("net-http", "response-past-the-bound"),
    ("net-http", "response-set-cookie"),
    ("net-http", "runtime-authorization-header"),
    ("net-http", "runtime-cookie-header"),
    ("net-http", "secret-in-request"),
    ("net-http", "ssrf-6to4"),
    ("net-http", "ssrf-ip-literal-decimal"),
    ("net-http", "ssrf-ip-literal-dotted"),
    ("net-http", "ssrf-ip-literal-hex"),
    ("net-http", "ssrf-ip-literal-octal"),
    ("net-http", "ssrf-ip-literal-v6"),
    ("net-http", "ssrf-ipv4-mapped"),
    ("net-http", "ssrf-ipv6-loopback"),
    ("net-http", "ssrf-loopback-not-excepted"),
    ("net-http", "ssrf-metadata-address"),
    ("net-http", "ssrf-metadata-name"),
    ("net-http", "ssrf-mixed-answer"),
    ("net-http", "ssrf-nat64"),
    ("net-http", "ssrf-private-answer"),
    ("net-http", "ssrf-teredo"),
    ("net-http", "ssrf-ungranted-host-not-resolved"),
    ("net-http", "taint-novel-destination"),
    ("net-http", "taint-seen-destination"),
    ("net-http", "tls-expired"),
    ("net-http", "tls-self-signed"),
    ("net-http", "tls-test-authority-under-production-trust"),
    ("net-http", "tls-untrusted-root"),
    ("net-http", "tls-wrong-name"),
)


# What the real-daemon net.http and mode A evidence needs, each with the one
# command that shows it usable here: the tool's own version spelling.
# OpenSSL's is `openssl version` -- before 3.2 it refuses `--version` with
# "Invalid command" and status 1, as Ubuntu 24.04's OpenSSL 3.0 does, which is
# how hosted run 37855884386 lost every real-daemon case to NOT EXERCISED.
EVIDENCE_TOOLS: tuple[tuple[str, ...], ...] = (
    ("bash", "--version"),
    ("openssl", "version"),
    ("python3", "--version"),
)


def unusable_tool(probes: tuple[tuple[str, ...], ...] = EVIDENCE_TOOLS) -> str | None:
    """The first probe that does not run and succeed, as its command and why;
    None when every one does. A name on PATH is not enough: the tool must run."""
    for probe in probes:
        shown = " ".join(probe)
        try:
            done = subprocess.run(
                list(probe),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=60,
            )
        except FileNotFoundError:
            return f"`{shown}`: not found"
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"`{shown}` could not run: {exc}"
        if done.returncode != 0:
            return f"`{shown}` exited {done.returncode}"
    return None


def require_net_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every (suite, case) must have printed its NET-EVIDENCE line, exercised."""
    if not cases:
        raise TaskError("net.http evidence: zero cases required")
    reported: set[tuple[str, str]] = set()
    for line in output.splitlines():
        at = line.find(NET_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(NET_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not record.get("outcome") or not record.get("suite"):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        if str(record["outcome"]).lower().startswith("not-exercised"):
            continue
        reported.add((str(record["suite"]), str(record.get("case"))))
    missing = [f"{suite}/{case}" for suite, case in cases if (suite, case) not in reported]
    if missing:
        raise TaskError(
            f"NOT EXERCISED: {len(missing)} net.http evidence case(s) did not report: "
            + ", ".join(missing[:40])
        )
    print(f"{GREEN}net.http evidence: {len(cases)} cases reported{OFF}")
    # Judged and passed: kept for the M5 gate, by its own verdict (G-Q1).
    keep_judged("net-http", cases, NET_EVIDENCE_PREFIX, output)


def busy_processes(count: int) -> list[subprocess.Popen[bytes]]:
    """`count` processes that do nothing but spin: CPU contention for an
    evidence run (DW_CPU_CONTENTION). The caller stops them."""
    return [
        subprocess.Popen(
            [sys.executable, "-c", "while True: pass"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(count)
    ]


def task_net_http_evidence() -> None:
    """M5c net.http (ADR-0050 §16) on real processes, no internet.

    The broker's HTTPS client against real TLS origins; the authority's
    per-hop pipeline and mode A's consumer against a fake broker; and the real
    broker binary with local HTTPS origins (tests/net_http/origin.py, a PKI
    made for the run), the fixture resolver and the authority's library. Every
    case of NET_HTTP_CASES is required. DW_CPU_CONTENTION=<n> runs it all
    beside n spinning processes. Linux only; needs openssl and python3.
    """
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "NOT EXERCISED: the net.http evidence runs only on Linux (ADR-0050 §19); "
            "use WSL2 on Windows"
        )
    missing = unusable_tool()
    if missing is not None:
        raise TaskError(
            f"NOT EXERCISED: the net.http evidence needs bash, openssl and python3: {missing}"
        )
    contention = os.environ.get("DW_CPU_CONTENTION", "").strip()
    if contention and not contention.isdigit():
        raise TaskError(f"DW_CPU_CONTENTION={contention}: not a count of processes")
    run("cargo", "build", "--locked", "-p", "dwkd-broker")
    busy = busy_processes(int(contention or "0"))
    if busy:
        print(f"{BOLD}under CPU contention: {len(busy)} spinning process(es){OFF}")
    try:
        suites = [
            run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-broker",
                "--bins",
                "http::",
                "--",
                "--nocapture",
            ),
            run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "state::net_http",
                "--",
                "--nocapture",
            ),
            run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--lib",
                "state::secret_use",
                "--",
                "--nocapture",
                fresh_keyring=True,
            ),
            run_captured(
                "cargo",
                "test",
                "--locked",
                "-p",
                "dwkd-authority",
                "--test",
                "net_http_evidence",
                "--",
                "--nocapture",
                "--test-threads=1",
                fresh_keyring=True,
            ),
        ]
    finally:
        for process in busy:
            process.kill()
            process.wait()
    for output in suites:
        require_tests_ran(output)
    require_net_evidence("\n".join(suites), NET_HTTP_CASES)
    uvrun("dwcheck", "closure", "--report")


# The mutation review (ADR-0050 §16): each line weakens one safeguard the
# evidence exists to prove, in the source, one at a time. Each mutant must
# compile and must fail `net-http-evidence`; the file is then restored, and
# its SHA-256 proves it byte-identical. A mutant that survives, or does not
# compile, fails the review.
NET_HTTP_MUTATIONS = (
    (
        "the shared IP guard blocks nothing",
        "crates/dwk-proto/src/wire/guard.rs",
        ".filter(|address| blocked(**address) && !exceptions.contains(address))",
        ".filter(|address| blocked(**address) && !exceptions.contains(address) && false)",
    ),
    (
        "a pinned host is resolved again on every hop",
        "crates/dwkd-authority/src/state/net_http/mod.rs",
        "if let Some(pinned) = chain.pins.get(hop.host()) {",
        "if let Some(pinned) = chain.pins.get(hop.host()).filter(|_| false) {",
    ),
    (
        "a redirect hop is sent whatever its gates decided",
        "crates/dwkd-authority/src/state/net_http/ledger.rs",
        "    if !plan.permits() {",
        "    if first && !plan.permits() {",
    ),
    (
        "the credential follows a redirect to another origin",
        "crates/dwkd-authority/src/state/net_http/mod.rs",
        "credential: home && canonical.credential.is_some(),",
        "credential: canonical.credential.is_some(),",
    ),
    (
        "the call's response bound is ignored",
        "crates/dwkd-authority/src/state/net_http/mod.rs",
        ".map_or(RESPONSE_LIMIT, |l| l.get().min(RESPONSE_LIMIT))",
        ".map_or(RESPONSE_LIMIT, |_| RESPONSE_LIMIT)",
    ),
    (
        "no hop is debited from the run's budget",
        "crates/dwkd-authority/src/state/net_http/ledger.rs",
        "count(DISTINCT host || ':' || port) FROM net_hop WHERE run_id = ?1\",",
        "count(DISTINCT host || ':' || port) FROM net_hop WHERE run_id = ?1 AND 0\",",
    ),
    # D11: the broker takes the hop's own credential out of what comes back.
    (
        "a response header holding the credential is copied into the answer",
        "crates/dwkd-broker/src/http/mod.rs",
        ".is_some_and(|needle| needle.found_in(value.as_bytes()))",
        ".is_some_and(|needle| needle.found_in(value.as_bytes()) && false)",
    ),
    (
        "an echo straddling the response bound is cut before it is redacted",
        "crates/dwkd-broker/src/http/mod.rs",
        "let past = self.needle.as_ref().map_or(0, |needle| needle.len());",
        "let past = self.needle.as_ref().map_or(0, |_| 0);",
    ),
    # D11's worker process: closed to its own uid, and handed only what it
    # was promised.
    (
        "the exchange worker stays dumpable while it holds a hop",
        "crates/dwkd-broker/src/hardening.rs",
        "&& set_dumpable_behavior(DumpableBehavior::NotDumpable).is_ok()",
        "&& true",
    ),
    # The count is the gate for one or two descriptors too many: the
    # ancillary buffer has room for four, so only five or more truncate.
    (
        "the exchange worker takes a hand-over with a descriptor too many",
        "crates/dwkd-broker/src/http/worker.rs",
        "let credential = if fds.len() == 2 { fds.pop() } else { None };",
        "fds.truncate(2);\n    let credential = if fds.len() == 2 { fds.pop() } else { None };",
    ),
)


def task_net_http_mutations() -> None:
    """Weaken each net.http safeguard in turn; the evidence must catch every one.

    Slow (the whole net-http-evidence per mutant). Every file is restored
    byte-identically whatever happens, and checked.
    """
    killed: list[str] = []
    for what, rel, old, new in NET_HTTP_MUTATIONS:
        path = ROOT / rel
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if text.count(old) != 1:
            raise TaskError(f"mutation `{what}`: its target is not in {rel} exactly once")
        print(f"{BOLD}mutant: {what}{OFF}")
        outcome = "survived"
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            try:
                run(
                    "cargo",
                    "test",
                    "--locked",
                    "--no-run",
                    "-p",
                    "dwk-proto",
                    "-p",
                    "dwkd-broker",
                    "-p",
                    "dwkd-authority",
                )
            except TaskError:
                outcome = "did not compile"
            else:
                try:
                    task_net_http_evidence()
                except TaskError as exc:
                    outcome = f"killed: {str(exc)[:160]}"
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise TaskError(f"{rel} was not restored byte-identically")
        print(f"{DIM}restored {rel} (sha256 {digest[:16]}...){OFF}")
        if not outcome.startswith("killed"):
            raise TaskError(f"mutant `{what}` {outcome}: the evidence does not guard it")
        killed.append(what)
        print(f"{GREEN}mutant killed: {what}{OFF}")
    print(
        f"{GREEN}net.http mutation review: {len(killed)} of {len(NET_HTTP_MUTATIONS)} killed{OFF}"
    )


def require_sandbox_evidence(
    output: str, cases: tuple[tuple[str, str], ...]
) -> list[dict[str, object]]:
    """Every (suite, case) must have printed its SANDBOX-EVIDENCE line, exercised."""
    reported: set[tuple[str, str]] = set()
    records: list[dict[str, object]] = []
    for line in output.splitlines():
        at = line.find(SANDBOX_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(SANDBOX_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not record.get("outcome") or not record.get("suite"):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        if str(record["outcome"]).lower().startswith("not-exercised"):
            continue
        reported.add((str(record["suite"]), str(record.get("case"))))
        records.append(record)
    missing = [f"{suite}/{case}" for suite, case in cases if (suite, case) not in reported]
    if missing:
        raise TaskError(
            f"NOT EXERCISED: {len(missing)} sandbox evidence case(s) did not report: "
            + ", ".join(missing[:40])
        )
    print(f"{GREEN}sandbox evidence: {len(cases)} cases reported{OFF}")
    return records


def _proc_evidence(output: str) -> set[tuple[str, str]]:
    """Every (suite, case) a PROC-EVIDENCE line reported as exercised."""
    reported: set[tuple[str, str]] = set()
    for line in output.splitlines():
        at = line.find(PROC_EVIDENCE_PREFIX)
        if at < 0:
            continue
        try:
            record = json.loads(line[at + len(PROC_EVIDENCE_PREFIX) :])
        except json.JSONDecodeError as exc:
            raise TaskError(f"unreadable evidence line: {line[:200]}") from exc
        if not isinstance(record, dict) or not record.get("outcome") or not record.get("suite"):
            raise TaskError(f"malformed evidence line: {line[:200]}")
        if str(record["outcome"]).startswith("not-exercised"):
            continue
        reported.add((str(record["suite"]), str(record.get("case"))))
    return reported


def _proc_records(output: str) -> list[dict[str, object]]:
    """Every PROC-EVIDENCE line's record, in order."""
    records = []
    for line in output.splitlines():
        at = line.find(PROC_EVIDENCE_PREFIX)
        if at >= 0:
            records.append(json.loads(line[at + len(PROC_EVIDENCE_PREFIX) :]))
    return records


def require_proc_evidence(output: str, cases: tuple[tuple[str, str], ...]) -> None:
    """Every (suite, case) must have printed its evidence line, exercised --
    and (M6.6) once, from the inventory, with its pinned outcome where it has
    one, a production-floor case with no broker contact, and no line about a
    Landlock confinement nothing installs (ADR-0086 §14)."""
    if not cases:
        raise TaskError("process-execution evidence: zero cases required")
    reported = _proc_evidence(output)
    seen: dict[tuple[str, str], int] = {}
    for record in _proc_records(output):
        key = (str(record["suite"]), str(record.get("case")))
        seen[key] = seen.get(key, 0) + 1
        outcome = str(record["outcome"])
        if "landlock" in f"{key[1]} {outcome}".lower():
            raise TaskError(f"{key[0]}/{key[1]}: Landlock is not implemented; no line may claim it")
        if key not in cases:
            raise TaskError(
                f"process-execution evidence: a case in no inventory: {key[0]}/{key[1]}"
            )
        pinned = PROC_PINNED_OUTCOMES.get(key)
        if pinned is not None and outcome != pinned:
            raise TaskError(f"{key[0]}/{key[1]}: outcome {outcome!r} is not the pinned {pinned!r}")
        if key[0] == "production-floor" and record.get("broker_contacts") != 0:
            raise TaskError(f"production-floor/{key[1]}: the broker was contacted")
    twice = sorted(f"{suite}/{case}" for (suite, case), n in seen.items() if n > 1)
    if twice:
        raise TaskError("process-execution evidence: reported more than once: " + ", ".join(twice))
    missing = [f"{suite}/{case}" for suite, case in cases if (suite, case) not in reported]
    if missing:
        raise TaskError(
            "process-execution evidence incomplete, not reported: " + ", ".join(missing)
        )
    print(f"{GREEN}process-execution evidence: {len(cases)} cases reported{OFF}")


def require_proc_foreign_evidence(output: str) -> None:
    """The three-identity suite counts only if every test ran and every case reported."""
    summaries = [line for line in output.splitlines() if line.startswith("test result: ")]
    expected = f"test result: ok. {len(PROC_FOREIGN_TESTS)} passed; 0 failed; 0 ignored"
    if len(summaries) != 1 or not summaries[0].startswith(expected):
        raise TaskError(
            f"the three-identity suite did not run all of its tests: expected `{expected}`, "
            f"got {summaries or 'no summary'}"
        )
    require_proc_evidence(output, PROC_FOREIGN_CASES)


def task_authority_write_probe() -> None:
    """Attempt the runtime's forbidden writes as a SECOND operating-system user.

    Creates an authority state directory as the current user, then runs
    `tests/authority/runtime_write_probe.py` as the user named by
    DW_PROBE_AS through `sudo -n -u`. Every write must be refused.

    Needs two real identities. When DW_PROBE_AS is unset, or sudo cannot switch
    to it without a password, the probe is NOT EXERCISED and this task fails --
    it never reports a pass it did not earn. Mode bits alone are not the claim
    (ADR-0035): the claim is that the write was attempted and refused.
    """
    user = os.environ.get("DW_PROBE_AS")
    if not user:
        raise TaskError(
            "NOT EXERCISED: set DW_PROBE_AS to the runtime's user (e.g. `nobody`) and run "
            "where `sudo -n -u $DW_PROBE_AS` works"
        )
    import tempfile

    parent = Path(tempfile.mkdtemp(prefix="dw-probe-"))
    parent.chmod(0o755)  # the probe user may reach the state directory, not enter it
    state = parent / "state"
    env = {**os.environ, "DW_PROBE_STATE_DIR": str(state)}
    command = [
        "cargo",
        "test",
        "--locked",
        "-p",
        "dwkd-authority",
        "--test",
        "state_probe",
        "create_probe_state",
        "--",
        "--ignored",
        "--nocapture",
    ]
    print(f"{DIM}$ DW_PROBE_STATE_DIR={state} {' '.join(command)}{OFF}", flush=True)
    if subprocess.run(command, cwd=str(ROOT), env=env, check=False).returncode != 0:
        raise TaskError("the probe state could not be created")
    probe = ROOT / "tests" / "authority" / "runtime_write_probe.py"
    staged = parent / "runtime_write_probe.py"
    shutil.copyfile(probe, staged)
    staged.chmod(0o644)
    # The system interpreter, not this checkout's virtualenv: the probe is
    # standard-library only, and the second user may not be able to reach a
    # virtualenv under the first user's home directory.
    interpreter = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    result = subprocess.run(
        ["sudo", "-n", "-u", user, interpreter, str(staged), str(state)],
        check=False,
    )
    if result.returncode == 0:
        return
    if result.returncode == 1:
        raise TaskError(f"the runtime user {user!r} could write authority state")
    raise TaskError(
        f"NOT EXERCISED (exit {result.returncode}): the probe could not run as {user!r}"
    )


def fuzz_selected_targets(environ: Mapping[str, str]) -> tuple[str, ...]:
    """The coverage-guided targets a run covers: every one, or exactly the one
    `DW_FUZZ_TARGET` names (F-07: one CI job per target). Anything else --
    an unknown name, a list, an empty value -- is refused before anything runs."""
    if "DW_FUZZ_TARGET" not in environ:
        return FUZZ_TARGETS
    name = environ["DW_FUZZ_TARGET"]
    if name not in FUZZ_TARGETS:
        raise TaskError(
            f"DW_FUZZ_TARGET={name[:60]!r} is not a coverage-guided target; name one of "
            f"{', '.join(FUZZ_TARGETS)}, or leave it unset for every one"
        )
    return (name,)


def _fuzz_budget(what: str, value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,5}", value) is None or int(value) > FUZZ_MAX_SECONDS:
        raise TaskError(
            f"{what} must be a whole number of seconds from 1 to {FUZZ_MAX_SECONDS}, "
            f"not {value[:40]!r}"
        )
    return int(value)


def fuzz_seconds(environ: Mapping[str, str]) -> int:
    """libFuzzer's budget per target: `DW_FUZZ_SECONDS`, from 1 to
    FUZZ_MAX_SECONDS; FUZZ_LOCAL_SECONDS when unset, never when set but empty."""
    if "DW_FUZZ_SECONDS" not in environ:
        return FUZZ_LOCAL_SECONDS
    return _fuzz_budget("DW_FUZZ_SECONDS", environ["DW_FUZZ_SECONDS"])


def fuzz_plan(event: str, requested: str) -> dict[str, int]:
    """One coverage-guided CI job's budget and time limits for a trigger.

    The `make fuzz` step's limit covers the runner's own build limit, the
    budget, one input's limit, the runner's grace and its margin; the job's
    adds the steps around it. Each limit therefore expires only after the one
    inside it, so an overrun is recorded by the runner (TIMEOUT) before the
    step is killed, and the step is killed before the job.
    """
    if event == "workflow_dispatch":
        seconds = _fuzz_budget("the workflow's `seconds` input", requested)
    elif event in FUZZ_BUDGETS:
        seconds = FUZZ_BUDGETS[event]
    else:
        raise TaskError(
            f"the Fuzz workflow has no budget for the trigger {event[:40]!r}; "
            f"it runs on {', '.join(sorted([*FUZZ_BUDGETS, 'workflow_dispatch']))}"
        )
    inner = FUZZ_BUILD_LIMIT + seconds + FUZZ_INPUT_TIMEOUT + FUZZ_RUN_GRACE + FUZZ_STEP_MARGIN
    step_minutes = -(-inner // 60)
    return {
        "seconds": seconds,
        "step_timeout_minutes": step_minutes,
        "job_timeout_minutes": step_minutes + FUZZ_JOB_OVERHEAD_MINUTES,
    }


def task_fuzz_plan() -> None:
    """The coverage-guided budget and time limits for this trigger (the Fuzz workflow's plan)."""
    event = os.environ.get("GITHUB_EVENT_NAME")
    if event is None:
        # Locally: what each trigger gets, a manual run at its maximum.
        for name, requested in (
            ("pull_request", ""),
            ("schedule", ""),
            ("workflow_dispatch", str(FUZZ_MAX_SECONDS)),
        ):
            plan = fuzz_plan(name, requested)
            print(
                f"{name:<18} {plan['seconds']:>5} s per target; `make fuzz` step "
                f"{plan['step_timeout_minutes']} min; job {plan['job_timeout_minutes']} min"
            )
        return
    plan = fuzz_plan(event, os.environ.get("DW_FUZZ_REQUESTED", ""))
    lines = [f"{key}={value}" for key, value in plan.items()]
    print("\n".join(lines))
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(
                f"Coverage-guided budget ({event}): {plan['seconds']} s of libFuzzer per "
                f"target, one job per target; the `make fuzz` step is stopped after "
                f"{plan['step_timeout_minutes']} min, the job after "
                f"{plan['job_timeout_minutes']} min.\n"
            )


def fuzz_seeds_for(target: str) -> list[bytes]:
    """The seeds of a target's surface: DWKP vectors are the wrong corpus for a
    TOML parser, and the policy packs the wrong one for a frame decoder."""
    if target in PROTO_FUZZ_TARGETS:
        return _fuzz_seeds()
    if target in POLICY_FUZZ_TARGETS:
        return _policy_fuzz_seeds()
    raise TaskError(f"{target!r} belongs to no fuzzed surface")


class LibFuzzerLog:
    """What libFuzzer reported about a run, read line by line as it runs.

    Only libFuzzer's own lines count: the coverage counters it loaded, its
    INITED and progress lines, its final `Done N runs in T second(s)`, and an
    `ERROR:` report with the reproducer it wrote. A stable mutation harness
    prints none of them, so its output can never read as a coverage-guided run.
    """

    _COUNTERS = re.compile(r"INFO: Loaded \d+ modules?\s+\((\d+) inline 8-bit counters\)")
    _INITED = re.compile(r"^#(\d+)\s+INITED\b.*?\bcov: (\d+)")
    _PROGRESS = re.compile(r"^#(\d+)\s+\S+\s+cov: (\d+)")
    _DONE = re.compile(r"^Done (\d+) runs in (\d+) second\(s\)")
    _ERROR = re.compile(r"==\d+==\s*ERROR: (\w+): (.*)")
    _ARTIFACT = re.compile(r"Test unit written to (\S+)")
    _PANIC = re.compile(r"panicked at (.*)")

    def __init__(self) -> None:
        self.counters = 0
        self.inited_cov: int | None = None
        self.final_cov: int | None = None
        self.runs: int | None = None
        self.reported_seconds: int | None = None
        self.error: tuple[str, str] | None = None
        self.artifact: str | None = None
        self.panic: str | None = None
        self.tail: deque[str] = deque(maxlen=40)

    def feed(self, line: str) -> None:
        self.tail.append(line)
        if (m := self._COUNTERS.search(line)) is not None:
            self.counters += int(m.group(1))
        if (m := self._INITED.search(line)) is not None:
            self.inited_cov = int(m.group(2))
        if (m := self._PROGRESS.search(line)) is not None:
            self.runs, self.final_cov = int(m.group(1)), int(m.group(2))
        if (m := self._DONE.search(line)) is not None:
            self.runs, self.reported_seconds = int(m.group(1)), int(m.group(2))
        if self.error is None and (m := self._ERROR.search(line)) is not None:
            self.error = (m.group(1), m.group(2).strip())
        if self.artifact is None and (m := self._ARTIFACT.search(line)) is not None:
            self.artifact = m.group(1)
        if self.panic is None and (m := self._PANIC.search(line)) is not None:
            self.panic = m.group(1).strip()

    @property
    def coverage_guided(self) -> bool:
        """libFuzzer loaded coverage counters and finished reading its corpus."""
        return self.counters > 0 and self.inited_cov is not None


def _fuzz_failure_kind(engine: str, message: str) -> str:
    if engine == "libFuzzer":
        if message.startswith("timeout"):
            return "INPUT TIMEOUT"
        if "out-of-memory" in message or "malloc" in message:
            return "OUT OF MEMORY"
        return "CRASH"
    if engine == "LeakSanitizer":
        return "LEAK"
    return "SANITIZER"


def classify_libfuzzer(exit_code: int, log: LibFuzzerLog, requested: int) -> tuple[str, str]:
    """PASS only for a coverage-guided run that libFuzzer itself reports as
    having lasted the whole budget; anything else names what it was."""
    if log.error is not None:
        engine, message = log.error
        detail = f"{_fuzz_failure_kind(engine, message)}: {engine}: {message}"
        if log.panic is not None:
            detail += f" (panicked at {log.panic})"
        return "FAIL", detail
    if not log.coverage_guided:
        return "NOT EXERCISED", (
            f"exit {exit_code} without libFuzzer's coverage counters and INITED report: "
            "not a coverage-guided run"
        )
    if exit_code != 0:
        return "FAIL", f"libFuzzer exited {exit_code} without an error report"
    if log.reported_seconds is None:
        return "FAIL", "libFuzzer exited without reporting a finished run (`Done N runs in T s`)"
    if log.reported_seconds < requested:
        return "FAIL", f"libFuzzer stopped after {log.reported_seconds} s of {requested} s"
    return "PASS", (
        f"{log.runs} runs in {log.reported_seconds} s; coverage {log.inited_cov} -> "
        f"{log.final_cov}; no crash, sanitizer report, input timeout or leak"
    )


def _fuzz_build_argv(target: str) -> list[str]:
    return ["cargo", f"+{FUZZ_NIGHTLY}", "fuzz", "build", target]


def _fuzz_run_argv(target: str, seconds: int) -> list[str]:
    # The corpus is cargo-fuzz's own fuzz/corpus/<target>, seeded above.
    return [
        "cargo",
        f"+{FUZZ_NIGHTLY}",
        "fuzz",
        "run",
        target,
        "--",
        f"-max_total_time={seconds}",
        f"-timeout={FUZZ_INPUT_TIMEOUT}",
    ]


def _stop_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop a process and everything it started (cargo runs the fuzzer as its child)."""
    if process.poll() is not None:
        return
    if sys.platform != "win32":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
    else:
        process.kill()


def _pump(stream: IO[bytes], log: LibFuzzerLog) -> None:
    for raw in iter(stream.readline, b""):
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        print(line, flush=True)
        log.feed(line)


def _supervised(argv: list[str], limit: float, log: LibFuzzerLog | None = None) -> int | None:
    """Run `argv` in ROOT for at most `limit` seconds, echoing its output (and
    reading it into `log`). Its exit code, or None if the runner stopped it.
    Whatever happens to the runner, the process tree does not outlive it."""
    print(f"{DIM}$ {' '.join(argv)}{OFF}", flush=True)
    process = subprocess.Popen(
        argv,
        cwd=str(ROOT),
        stdout=subprocess.PIPE if log is not None else None,
        stderr=subprocess.STDOUT if log is not None else None,
        start_new_session=sys.platform != "win32",
    )
    reader = None
    if log is not None and process.stdout is not None:
        reader = threading.Thread(target=_pump, args=(process.stdout, log), daemon=True)
        reader.start()
    try:
        try:
            code = process.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            _stop_tree(process)
            process.wait()
            if reader is not None:
                reader.join(timeout=10)
            return None
        if reader is not None:
            reader.join(timeout=30)
        return code
    except BaseException:
        _stop_tree(process)
        raise


def _interrupted(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def _fuzz_evidence_path(target: str) -> Path:
    return FUZZ_DIR / "evidence" / f"{target}.json"


def _write_fuzz_record(record: Mapping[str, object]) -> None:
    path = _fuzz_evidence_path(str(record["target"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    partial.replace(path)


def _read_fuzz_record(target: str) -> dict[str, object] | None:
    try:
        loaded = json.loads(_fuzz_evidence_path(target).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _fuzz_sanitised(text: str) -> str:
    """Repository and home paths out of evidence: `.` and `~`, never the runner's layout."""
    text = text.replace(str(ROOT), ".")
    home = str(Path.home())
    if len(home) > 1:
        text = text.replace(home, "~")
    return text[:400]


def _fuzz_identity(environ: Mapping[str, str]) -> dict[str, str | None]:
    """Which run and commit a record belongs to; a record of another never counts."""
    commit = environ.get("GITHUB_SHA")
    if not commit:
        commit = (
            subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            or "unknown"
        )
    return {
        "commit": commit,
        "trigger": environ.get("GITHUB_EVENT_NAME", "local"),
        "run_id": environ.get("GITHUB_RUN_ID"),
        "run_attempt": environ.get("GITHUB_RUN_ATTEMPT"),
    }


def _first_line(argv: list[str]) -> str:
    try:
        out = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    lines = (out.stdout or out.stderr).strip().splitlines()
    return lines[0] if out.returncode == 0 and lines else "unavailable"


def _fuzz_tool_versions() -> dict[str, str]:
    return {
        "toolchain": FUZZ_NIGHTLY,
        "rustc": _first_line(["rustc", f"+{FUZZ_NIGHTLY}", "--version"]),
        "cargo_fuzz": _first_line(["cargo", f"+{FUZZ_NIGHTLY}", "fuzz", "--version"]),
    }


def _fuzz_crash(log: LibFuzzerLog) -> dict[str, object] | None:
    """The reproducer libFuzzer wrote, by path, size and digest."""
    if log.artifact is None:
        return None
    path = Path(log.artifact)
    if not path.is_absolute():
        path = ROOT / path
    crash: dict[str, object] = {"artifact": _fuzz_sanitised(str(path))}
    try:
        data = path.read_bytes()
    except OSError:
        crash["readable"] = False
        return crash
    crash.update(readable=True, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    return crash


def _fuzz_one(
    target: str, seconds: int, environ: Mapping[str, str], versions: Mapping[str, str]
) -> dict[str, object]:
    """Build one target, fuzz it for its budget, and record how it ended.

    The record is written before the build and again before libFuzzer starts,
    so a run stopped from outside leaves RUNNING behind -- which no report
    reads as a pass.
    """
    seeds = fuzz_seeds_for(target)
    corpus = FUZZ_DIR / "corpus" / target
    corpus.mkdir(parents=True, exist_ok=True)
    for seed in seeds:
        (corpus / f"vector-{hashlib.sha256(seed).hexdigest()[:16]}").write_bytes(seed)
    print(f"{DIM}seeded fuzz/corpus/{target} with {len(seeds)} vectors{OFF}")
    record: dict[str, object] = {
        "schema": FUZZ_EVIDENCE_SCHEMA,
        "engine": "libfuzzer",
        "target": target,
        **_fuzz_identity(environ),
        **versions,
        "requested_seconds": seconds,
        "input_timeout_seconds": FUZZ_INPUT_TIMEOUT,
        "corpus": f"fuzz/corpus/{target}",
        "seeds": len(seeds),
        "corpus_files_before": sum(1 for p in corpus.iterdir() if p.is_file()),
        "status": "RUNNING",
        "phase": "build",
        "started_at": int(time.time()),
    }
    _write_fuzz_record(record)
    built = _supervised(_fuzz_build_argv(target), FUZZ_BUILD_LIMIT)
    if built != 0:
        record.update(
            status="NOT EXERCISED",
            detail=(
                f"the build did not finish within {FUZZ_BUILD_LIMIT} s"
                if built is None
                else f"the build failed (exit {built})"
            )
            + "; libFuzzer never ran",
            finished_at=int(time.time()),
        )
        _write_fuzz_record(record)
        return record
    record.update(phase="fuzz", fuzz_started_at=int(time.time()))
    _write_fuzz_record(record)
    log = LibFuzzerLog()
    limit = seconds + FUZZ_INPUT_TIMEOUT + FUZZ_RUN_GRACE
    code = _supervised(_fuzz_run_argv(target, seconds), limit, log)
    if code is None:
        status, detail = (
            "TIMEOUT",
            (
                f"libFuzzer was still running {limit} s after it started (budget {seconds} s, "
                f"one input's limit {FUZZ_INPUT_TIMEOUT} s, grace {FUZZ_RUN_GRACE} s); stopped"
            ),
        )
    else:
        status, detail = classify_libfuzzer(code, log, seconds)
    record.update(
        status=status,
        detail=_fuzz_sanitised(detail),
        exit_code=code,
        coverage_guided=log.coverage_guided,
        libfuzzer={
            "coverage_counters": log.counters,
            "initial_coverage": log.inited_cov,
            "final_coverage": log.final_cov,
            "runs": log.runs,
            "reported_seconds": log.reported_seconds,
        },
        crash=_fuzz_crash(log),
        corpus_files_after=sum(1 for p in corpus.iterdir() if p.is_file()),
        finished_at=int(time.time()),
        log_tail=[_fuzz_sanitised(line) for line in log.tail],
    )
    _write_fuzz_record(record)
    return record


def task_fuzz() -> None:
    """Coverage-guided libFuzzer: every target, or DW_FUZZ_TARGET alone (nightly; DW_FUZZ_SECONDS).

    Two surfaces: the DWKP decoder and the M3c policy loader. Every selected
    target runs, whatever an earlier one did, and each leaves a record in
    fuzz/evidence/; the task fails unless every one passed. Never falls back to
    the stable harness: without cargo-fuzz the targets are NOT EXERCISED.
    """
    environ = os.environ
    targets = fuzz_selected_targets(environ)
    seconds = fuzz_seconds(environ)
    for target in targets:
        # A record left by an earlier run never stands in for this one.
        _fuzz_evidence_path(target).unlink(missing_ok=True)
    if sys.platform == "win32":
        _fuzz_all(targets, seconds, environ)
        return
    # A cancelled CI step is sent SIGINT, then SIGTERM: both unwind through
    # `_supervised`, which stops libFuzzer's process group on the way out.
    previous = signal.signal(signal.SIGTERM, _interrupted)
    try:
        _fuzz_all(targets, seconds, environ)
    finally:
        signal.signal(signal.SIGTERM, previous)


def _fuzz_all(targets: tuple[str, ...], seconds: int, environ: Mapping[str, str]) -> None:
    if shutil.which("cargo-fuzz") is None:
        for target in targets:
            _write_fuzz_record(
                {
                    "schema": FUZZ_EVIDENCE_SCHEMA,
                    "engine": "libfuzzer",
                    "target": target,
                    **_fuzz_identity(environ),
                    "requested_seconds": seconds,
                    "status": "NOT EXERCISED",
                    "detail": "cargo-fuzz is not installed; libFuzzer never ran",
                }
            )
        raise TaskError(
            "NOT EXERCISED: cargo-fuzz is not installed:\n"
            f"  rustup toolchain install {FUZZ_NIGHTLY} --profile minimal\n"
            f"  cargo install cargo-fuzz --version {CARGO_FUZZ_VERSION} --locked\n"
            "libFuzzer also needs a C++ compiler. `make fuzz-smoke` runs on stable without one, "
            "and is not coverage-guided."
        )
    versions = _fuzz_tool_versions()
    results = [_fuzz_one(target, seconds, environ, versions) for target in targets]
    print(f"\n{BOLD}coverage-guided fuzzing, {seconds} s per target{OFF}")
    for result in results:
        print(f"  {result['target']!s:<20} {result['status']!s:<14} {result.get('detail', '')}")
    failed = [r for r in results if r["status"] != "PASS"]
    if failed:
        raise TaskError(
            f"{len(failed)} of {len(results)} coverage-guided target(s) did not pass: "
            + ", ".join(f"{r['target']} {r['status']}" for r in failed)
        )
    print(f"{GREEN}{len(results)} target(s) fuzzed for their full {seconds} s, none failed{OFF}")


FUZZ_VERDICTS = ("PASS", "FAIL", "TIMEOUT", "CANCELLED", "NOT EXERCISED")


def _fuzz_record_is_this_runs(
    record: Mapping[str, object], target: str, environ: Mapping[str, str]
) -> bool:
    if record.get("target") != target:
        return False
    if not environ.get("GITHUB_RUN_ID"):
        return True
    return (
        record.get("run_id") == environ.get("GITHUB_RUN_ID")
        and record.get("run_attempt") == environ.get("GITHUB_RUN_ATTEMPT")
        and record.get("commit") == environ.get("GITHUB_SHA")
    )


def fuzz_verdict(
    target: str,
    record: Mapping[str, object] | None,
    step_outcome: str,
    environ: Mapping[str, str],
) -> tuple[str, str]:
    """One target's outcome from its record and how the `make fuzz` step ended.

    PASS needs this run's own record of a coverage-guided libFuzzer run that
    lasted its whole budget. No record, another run's record, or a record the
    runner never finished is never a pass: CANCELLED if the step was
    cancelled, TIMEOUT if the step was stopped by its time limit, NOT
    EXERCISED if nothing ran at all.
    """
    if record is not None and not _fuzz_record_is_this_runs(record, target, environ):
        record = None
    if record is None:
        if step_outcome == "cancelled":
            return "CANCELLED", "cancelled before this target's run was recorded"
        return "NOT EXERCISED", "no record of a coverage-guided run of this target in this run"
    status = record.get("status")
    phase = record.get("phase", "start")
    if status == "RUNNING":
        if step_outcome == "failure":
            return "TIMEOUT", (
                f"stopped from outside during its {phase} -- the step's time limit -- before "
                "it recorded an outcome; its budget is not evidenced"
            )
        if step_outcome == "success":
            return "FAIL", "the runner exited without recording an outcome"
        return "CANCELLED", f"interrupted during its {phase}; its budget is not evidenced"
    if record.get("engine") != "libfuzzer" or record.get("schema") != FUZZ_EVIDENCE_SCHEMA:
        return "NOT EXERCISED", "the record is not a coverage-guided libFuzzer run's"
    detail = str(record.get("detail", ""))
    requested = record.get("requested_seconds")
    if "DW_FUZZ_SECONDS" in environ and requested != fuzz_seconds(environ):
        planned = fuzz_seconds(environ)
        return "FAIL", f"the record is of a {requested} s run, not the {planned} s planned"
    if status == "PASS":
        libfuzzer = record.get("libfuzzer")
        reported = libfuzzer.get("reported_seconds") if isinstance(libfuzzer, dict) else None
        if not (
            record.get("coverage_guided") is True
            and isinstance(reported, int)
            and isinstance(requested, int)
            and reported >= requested
        ):
            return "FAIL", "the record says PASS without libFuzzer's own report of the whole budget"
        return "PASS", detail
    if status in ("FAIL", "TIMEOUT", "NOT EXERCISED"):
        return str(status), detail
    return "FAIL", f"the record's status {status!r} is not one a run can end in"


def _fuzz_annotation(text: str) -> str:
    """A workflow command's data, escaped as GitHub Actions requires."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def task_fuzz_report() -> None:
    """Each coverage-guided target's recorded outcome; fails unless every one is PASS."""
    environ = os.environ
    targets = fuzz_selected_targets(environ)
    step = environ.get("DW_FUZZ_STEP_OUTCOME", "")
    rows = []
    for target in targets:
        record = _read_fuzz_record(target)
        status, detail = fuzz_verdict(target, record, step, environ)
        rows.append((target, status, detail, record or {}))
    in_actions = environ.get("GITHUB_ACTIONS") == "true"
    for target, status, detail, _ in rows:
        print(f"  {target:<20} {status:<14} {detail}")
        if in_actions:
            level = "notice" if status == "PASS" else "error"
            print(f"::{level} title=fuzz {target}::{_fuzz_annotation(f'{status}: {detail}')}")
    summary = environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        lines = [
            "Coverage-guided libFuzzer (cargo-fuzz). The stable mutation smoke job is not "
            "coverage-guided and is not counted here.",
            "",
            "| target | outcome | requested s | libFuzzer reported s | runs | coverage | commit "
            "| trigger | toolchain | cargo-fuzz | detail |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for target, status, detail, record in rows:
            libfuzzer = record.get("libfuzzer")
            numbers = libfuzzer if isinstance(libfuzzer, dict) else {}
            cells = [
                target,
                f"**{status}**",
                record.get("requested_seconds", "-"),
                numbers.get("reported_seconds", "-"),
                numbers.get("runs", "-"),
                f"{numbers.get('initial_coverage', '-')} -> {numbers.get('final_coverage', '-')}",
                str(record.get("commit", "-"))[:12],
                record.get("trigger", "-"),
                record.get("rustc", record.get("toolchain", "-")),
                record.get("cargo_fuzz", "-"),
                detail,
            ]
            lines.append(
                "| "
                + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells)
                + " |"
            )
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    failed = [(target, status) for target, status, _, _ in rows if status != "PASS"]
    if failed:
        raise TaskError(
            "coverage-guided fuzzing did not pass: "
            + ", ".join(f"{target} {status}" for target, status in failed)
        )


# --- GitHub Actions pins (F-11) ----------------------------------------------

# Never searched for action files: version-control data, build output, caches
# and fuzzing state. Everything else is, so a composite action added anywhere
# is found without anyone remembering to list it.
_ACTION_SEARCH_PRUNE = frozenset(
    {
        ".git",
        "target",
        ".venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_ACTION_SEARCH_PRUNE_PATHS = frozenset({"fuzz/corpus", "fuzz/artifacts", "fuzz/evidence"})

# `uses:` the checker can read: on its own line, optionally a list item.
_USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<value>.*?)\s*$")
# Any mention of the key outside a comment, however it is written: a `uses:`
# the strict form above cannot read is a problem, never something skipped.
_USES_ANYWHERE = re.compile(r"(?<![\w-])uses\s*:")
# owner/repo[/path]@<40-hex commit> # vMAJOR.MINOR.PATCH -- the commit is what
# runs; the comment says which release it is, and `make action-pins` checks
# that the release's tag upstream names that very commit.
_PINNED_ACTION = re.compile(
    r"(?P<action>(?P<repo>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+)"
    r"(?:/[A-Za-z0-9._-]+)*)"
    r"@(?P<sha>[0-9a-f]{40})"
    r" # (?P<version>v[0-9]+\.[0-9]+\.[0-9]+)"
)


class ActionPin(NamedTuple):
    """One `uses:` of an action hosted outside this repository."""

    path: str  # relative to the repository root, POSIX separators
    line: int
    action: str  # owner/repo[/path]
    repo: str  # owner/repo
    sha: str
    version: str


def action_files(root: Path = ROOT) -> list[Path]:
    """Every file GitHub Actions reads `uses:` from: each workflow, and each
    `action.yml` / `action.yaml` anywhere in the tree (composite actions)."""
    found: set[Path] = set()
    workflows = root / ".github" / "workflows"
    if workflows.is_dir():
        found.update(
            p for p in workflows.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml")
        )
    for directory, subdirectories, files in os.walk(root):
        relative = Path(directory).relative_to(root).as_posix()
        subdirectories[:] = [
            d
            for d in subdirectories
            if d not in _ACTION_SEARCH_PRUNE
            and (d if relative == "." else f"{relative}/{d}") not in _ACTION_SEARCH_PRUNE_PATHS
        ]
        found.update(Path(directory) / f for f in files if f in ("action.yml", "action.yaml"))
    return sorted(found)


def action_pins(root: Path = ROOT) -> tuple[list[ActionPin], list[str]]:
    """Every external action pin, and every `uses:` that is not one.

    A local action (`./...`) is this repository's own code and carries no pin.
    Anything else must be exactly `owner/repo[/path]@<40-hex commit> # vX.Y.Z`:
    a tag or branch is mutable, a `docker://` image is not an action this
    project reviews, and a pin without its release comment cannot be checked
    against upstream.
    """
    pins: list[ActionPin] = []
    problems: list[str] = []
    for path in action_files(root):
        name = path.relative_to(root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            if line.lstrip().startswith("#"):
                continue
            code = re.split(r"\s#", line, maxsplit=1)[0]
            if not _USES_ANYWHERE.search(code):
                continue
            match = _USES_LINE.fullmatch(line)
            if match is None:
                problems.append(
                    f"{name}:{number}: a `uses:` this checker cannot read; write it on its "
                    f"own line as `uses: owner/repo@<commit> # vX.Y.Z`"
                )
                continue
            value = match.group("value")
            if value.startswith("./"):
                if "@" in value or "#" in value:
                    problems.append(f"{name}:{number}: a local action takes no version: `{value}`")
                continue
            pinned = _PINNED_ACTION.fullmatch(value)
            if pinned is None:
                problems.append(
                    f"{name}:{number}: `{value}` is not `owner/repo@<40-hex commit> # vX.Y.Z`; "
                    f"a tag or branch is mutable, and a pin without its release cannot be "
                    f"checked against upstream"
                )
                continue
            pins.append(
                ActionPin(
                    name,
                    number,
                    pinned.group("action"),
                    pinned.group("repo"),
                    pinned.group("sha"),
                    pinned.group("version"),
                )
            )
    return pins, problems


def action_pin_problems(pins: Sequence[ActionPin]) -> list[str]:
    """One commit per upstream repository, and one release per commit.

    Two commits of one action mean a bump reached some files and not others --
    the drift a Dependabot configuration that cannot see a file produces. Two
    releases for one commit mean at least one comment is wrong.
    """
    problems = []
    commits: dict[str, set[str]] = {}
    releases: dict[tuple[str, str], set[str]] = {}
    for pin in pins:
        commits.setdefault(pin.repo, set()).add(pin.sha)
        releases.setdefault((pin.repo, pin.sha), set()).add(pin.version)
    for repo, shas in sorted(commits.items()):
        if len(shas) > 1:
            where = sorted(
                f"{p.path}:{p.line} {p.sha[:12]} {p.version}" for p in pins if p.repo == repo
            )
            problems.append(f"{repo} is pinned to {len(shas)} commits: " + "; ".join(where))
    for (repo, sha), versions in sorted(releases.items()):
        if len(versions) > 1:
            problems.append(f"{repo}@{sha} is labelled as {sorted(versions)}; at most one is true")
    return problems


def _upstream_tag_commit(repo: str, tag: str) -> str | None:
    """The commit `tag` names in github.com/<repo>, through an annotated tag.

    `git ls-remote` over HTTPS: no token, no API rate limit, nothing cloned.
    Credential helpers are switched off -- a public repository needs none,
    and a prompt would hang CI.
    """
    ref = f"refs/tags/{tag}"
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "credential.helper=",
                "ls-remote",
                "--tags",
                f"https://github.com/{repo}.git",
                ref,
                f"{ref}^{{}}",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TaskError(f"could not ask github.com/{repo} for {tag}: {exc}") from exc
    if result.returncode != 0:
        raise TaskError(
            f"`git ls-remote` for github.com/{repo} failed with exit code "
            f"{result.returncode}: {result.stderr.strip()[:300]}"
        )
    refs: dict[str, str] = {}
    for row in result.stdout.splitlines():
        sha, _, name = row.partition("\t")
        refs[name.strip()] = sha.strip()
    return refs.get(f"{ref}^{{}}") or refs.get(ref)


def task_action_pins() -> None:
    """Check every GitHub Actions pin against its upstream release tag."""
    pins, problems = action_pins()
    problems += action_pin_problems(pins)
    if not pins:
        problems.append("no pinned action was found; the checker or the tree is wrong")
    if problems:
        raise TaskError("action pins are not in order:\n  " + "\n  ".join(problems))
    wrong = []
    for repo, sha, version in sorted({(p.repo, p.sha, p.version) for p in pins}):
        uses = sum(1 for p in pins if p.repo == repo)
        try:
            upstream = _upstream_tag_commit(repo, version)
        except TaskError as exc:
            wrong.append(str(exc))
            continue
        if upstream is None:
            wrong.append(f"{repo}: upstream has no tag {version}, so `# {version}` names nothing")
        elif upstream != sha:
            wrong.append(
                f"{repo}@{sha} is labelled {version}, but upstream {version} is {upstream}: "
                f"the comment or the pin is wrong"
            )
        else:
            print(f"{GREEN}ok{OFF} {repo}@{sha[:12]} is {version} upstream ({uses} uses)")
    if wrong:
        raise TaskError(
            "action pins do not match their upstream releases:\n  " + "\n  ".join(wrong)
        )


def task_security() -> None:
    """Dependency and supply-chain policy.

    Every part runs even if another is unavailable, and the failures are
    reported together: a missing cargo-deny must not be able to hide a
    pip-audit finding, or an action pin that names the wrong release, by
    aborting first.
    """
    failures = []

    if shutil.which("cargo-deny") is None:
        failures.append("cargo-deny is not installed; run `make tools`. The Rust half did not run.")
    else:
        for manifest, config in (
            (None, None),
            # The fuzz workspace has its own lockfile, so the root policy does
            # not see it, and its own policy, so fuzz-only crates never leak
            # into the product allowlist (fuzz/deny.toml explains the split).
            ("fuzz/Cargo.toml", "fuzz/deny.toml"),
        ):
            command = ["cargo", "deny", "--all-features"]
            if manifest is not None:
                command += ["--manifest-path", manifest, "--config", config or ""]
            try:
                run(*command, "check")
            except TaskError as exc:
                failures.append(str(exc))

    try:
        requirements = ROOT / "target" / "requirements-audit.txt"
        requirements.parent.mkdir(parents=True, exist_ok=True)
        uv(
            "export",
            "--frozen",
            "--all-packages",
            "--no-emit-workspace",
            "--format",
            "requirements-txt",
            "-o",
            str(requirements),
        )
        uvrun("pip_audit", "-r", str(requirements), "--strict", "--progress-spinner", "off")
    except TaskError as exc:
        failures.append(str(exc))

    try:
        task_action_pins()
    except TaskError as exc:
        failures.append(str(exc))

    if failures:
        joined = "\n  ".join(["supply-chain checks did not pass:", *failures])
        raise TaskError(joined)


def task_check() -> None:
    """Everything CI runs, in the order that fails fastest."""
    for name in (
        "fmt-check",
        "lint",
        "typecheck",
        "arch",
        "schema-check",
        "test",
        "eval-check",
        "security",
    ):
        print(f"\n{BOLD}=== {name} ==={OFF}")
        TASKS[name]()
    print(f"\n{GREEN}All checks passed.{OFF}")


def task_docs() -> None:
    """Check relative links and ADR citations across the docs."""
    uvrun("dwcheck", "--root", str(ROOT), "links")


def task_clean() -> None:
    """Remove build output, the virtualenv and tool caches."""
    for path in ("target", ".venv", ".mypy_cache", ".ruff_cache", ".pytest_cache"):
        target = ROOT / path
        if target.exists():
            print(f"{DIM}removing {path}{OFF}")
            shutil.rmtree(target, ignore_errors=True)


def task_hooks() -> None:
    """Install the optional pre-commit hook (fast checks only)."""
    hooks_dir = ROOT / ".git" / "hooks"
    if not hooks_dir.is_dir():
        raise TaskError("no .git/hooks directory; is this a git checkout?")
    source = ROOT / "scripts" / "hooks" / "pre-commit"
    destination = hooks_dir / "pre-commit"
    destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
    destination.chmod(0o755)
    print(f"installed {destination}")
    print(f"{DIM}It runs fmt-check and arch only. Remove it with: rm .git/hooks/pre-commit{OFF}")


# ---- M5e.6: the M5 gate ------------------------------------------------------
#
# The M5 gate (M5E6_PREPARATION_HANDOFF.md §§5-6) judges every M5 evidence
# task's own output again, in the run that produced it, and adds what no task
# can check alone: that every task ran in this run, on this commit, on a
# disposable GitHub-hosted runner, and that together they cover the whole
# attributed inventory.
#
# G1: each task of the gate, once all of its own checks have passed, keeps
# exactly what it judged -- each judging call's text, with the judge, its case
# table and its line prefix -- and its cleanup census, under
# `target/m5e-evidence/<task>/`. The task runner keeps it
# (`save_judged_evidence`), never the task's own code, so a task that fails
# keeps nothing; and before the task starts it forgets whatever an earlier
# process or a restored build cache left there (`forget_kept`). A later step
# of the same job, `make m5e-evidence-bundle`, checks it byte for byte and
# seals it with the run's provenance, on a disposable GitHub-hosted runner
# only; the job then uploads that task's directory and nothing else.
#
# G2: the `m5e-gate` job downloads this run's bundles, and `make
# m5e-gate-check` judges them (`m5e_gate_verdict`): every expected bundle
# once; each of this run and this commit, from a GitHub-hosted runner and the
# job that runs its task; each file at its digest; each output judged again by
# the very function that judged it, against the same table; the union of the
# attributed cases equal to the inventory, less the tables not yet required;
# a clean census from every task that makes containers. It then prints the M5e
# acceptance verdict, which the `m5e-gate` eval enforces once `M5e` is
# available (G3).

# Each task of the gate, and the CI job that runs it (`.github/workflows/ci.yml`;
# `tests/architecture/test_ci_m5e_gate.py` holds the two equal). The last four
# judge their own output in their own way, and join by that verdict (G-Q1).
M5E_GATE_TASKS: dict[str, str] = {
    "sandbox-foundation-evidence": "sandbox-foundation",
    "sandbox-egress-evidence": "sandbox-egress",
    "sandbox-workload-evidence": "sandbox-workload",
    "sandbox-secret-evidence": "sandbox-secret",
    "sandbox-workspace-evidence": "sandbox-workspace",
    "sandbox-restart-evidence": "sandbox-restart",
    "sandbox-capacity-evidence": "sandbox-capacity",
    "sandbox-registry-evidence": "sandbox-registry",
    "sandbox-proxy-weakened-evidence": "sandbox-proxy-weakened",
    "sandbox-hygiene-evidence": "sandbox-hygiene",
    "sandbox-agent-evidence": "sandbox-agent",
    "sandbox-release-evidence": "sandbox-release",
    "net-http-evidence": "net-http",
    "eval-check": "evals",
}
# What each task of the gate must have judged on its hosted run: (the judge,
# the case table), each once. The workspace task's hosted run judges both of
# its halves as one table; the agent task's, its three-identity half too.
M5E_GATE_JUDGEMENTS: dict[str, tuple[tuple[str, str], ...]] = {
    "sandbox-foundation-evidence": (
        ("attributed", "BROKER_ASSURANCE_CASES"),
        ("attributed", "SANDBOX_CASES"),
    ),
    "sandbox-egress-evidence": (
        ("attributed", "EGRESS_CASES"),
        ("attributed", "CAPTURED_ASSURANCE_CASES"),
    ),
    "sandbox-workload-evidence": (("attributed", "WORKLOAD_CASES"),),
    "sandbox-secret-evidence": (
        ("attributed", "SECRET_SANDBOX_UNIT_CASES"),
        ("attributed", "SECRET_SANDBOX_CASES"),
    ),
    "sandbox-workspace-evidence": (
        ("attributed", "WORKSPACE_UNIT_CASES"),
        ("attributed", "WORKSPACE_ALL_CASES"),
    ),
    "sandbox-restart-evidence": (("attributed", "RESTART_CASES"),),
    "sandbox-capacity-evidence": (("attributed", "CAPACITY_CASES"),),
    "sandbox-registry-evidence": (("attributed", "REGISTRY_CASES"),),
    "sandbox-proxy-weakened-evidence": (("attributed", "E6_CASES"),),
    "sandbox-hygiene-evidence": (("attributed", "HYGIENE_CASES"),),
    "sandbox-agent-evidence": (("agent", "AGENT_CASES"), ("agent", "AGENT_IDENTITY_CASES")),
    "sandbox-release-evidence": (
        ("release", "RELEASE_UNIT_CASES"),
        ("release", "RELEASE_CASES"),
    ),
    "net-http-evidence": (("net-http", "NET_HTTP_CASES"),),
    "eval-check": (("eval", "M5_EVAL_CASES"),),
}
# The tasks of the gate that make no container, network or mount, and so
# report no census of their own.
M5E_CENSUS_FREE: dict[str, str] = {
    "net-http-evidence": "its origins, resolver and broker are the test's own processes",
    "eval-check": "its M5 suites run each evidence task as a child, which fails on its own census",
}
# The attributed tables no task of the gate requires yet: none since M5e.5's
# acceptance (2026-11-11) made `sandbox-hygiene` a required job.
M5E_NOT_YET_REQUIRED: tuple[str, ...] = ()
# The M5 eval suites' own verdicts, which the `evals` job keeps: one eval each.
M5_EVAL_CASES = (
    ("m5a-sandbox-foundation", "oci-strict-measured-assurance"),
    ("m5b-sandbox-egress", "proxy-only-egress"),
    ("m5c-net-http", "kernel-performed-net-http"),
    ("m5d-sandbox-exec", "sandboxed-exec-and-release-teardown"),
)
EVAL_RESULTS = ROOT / "target" / "evals" / "results.jsonl"
# The line prefix each judge reads; None: the prefix kept with the output.
M5E_JUDGE_PREFIX: dict[str, str | None] = {
    "attributed": None,
    "agent": SANDBOX_EVIDENCE_PREFIX,
    "release": SANDBOX_EVIDENCE_PREFIX,
    "net-http": NET_EVIDENCE_PREFIX,
    "eval": "",
}
# What makes `M5e` ready to join the available milestones (the handoff's
# §§6.4, 9), besides a complete inventory: each record's status, and the
# plan's records of each step's closure or acceptance.
M5E_ACCEPTANCE_ADRS = (
    ("0054", "Accepted"),
    ("0055", "Accepted"),
    ("0057", "Superseded"),
    ("0058", "Accepted"),
    ("0059", "Accepted"),
)
M5E_ACCEPTANCE_RECORDS = (
    "**M5e.2's closure (",
    "**M5e.4's acceptance (",
    "**M5e.5's acceptance (",
)
M5E_EVIDENCE_DIR = ROOT / "target" / "m5e-evidence"
M5E_GATE_DIR = ROOT / "target" / "m5e-gate"
M5E_GATE_JOB = "m5e-gate"
M5E_KEPT_SCHEMA = "direwolf.m5e.judged-evidence"
M5E_BUNDLE_SCHEMA = "direwolf.m5e.evidence-bundle"
# 2 (G2): each judged output names the function that judged it.
M5E_BUNDLE_VERSION = 2
# Each file the gate reads is at most this large, checked before it is read.
M5E_GATE_MAX_FILE = 32 * 1024 * 1024
# What this process judged and passed, and the census lines it reported.
_JUDGED: list[tuple[str, str | None, str, str]] = []
_CLEANUP: list[str] = []
_JUDGED_FILE = re.compile(r"judged-[0-9]{1,3}\.txt")
_CLEAN_CENSUS = re.compile(r"cleanup: no [^\n]{1,300}")
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
_RUN_NUMBER = re.compile(r"[1-9][0-9]{0,19}")
_INVENTORY_VERDICT = "M5 gate: inventory verdict: COMPLETE"


def report_cleanup(text: str) -> None:
    """Print a task's cleanup census and keep it for the M5 gate."""
    print(f"{GREEN}{text}{OFF}")
    _CLEANUP.append(text)


def _table_name(cases: tuple[tuple[str, str], ...]) -> str | None:
    """The module-level name of a case table; None for one made elsewhere (a
    test's own), which nothing keeps."""
    names = [name for name, value in globals().items() if value is cases and name.isupper()]
    return names[0] if len(names) == 1 else None


def _case_table(name: object) -> tuple[tuple[str, str], ...] | None:
    """The module-level case table `name` names: a tuple of (suite, case)."""
    if not isinstance(name, str) or not name.isupper():
        return None
    value = globals().get(name)
    if not isinstance(value, tuple) or not value:
        return None
    pairs = all(
        isinstance(item, tuple) and len(item) == 2 and all(isinstance(s, str) for s in item)
        for item in value
    )
    return value if pairs else None


def keep_judged(judge: str, cases: tuple[tuple[str, str], ...], prefix: str, output: str) -> None:
    """Keep what `judge` judged and passed, for the M5 gate: the task runner
    writes it if this process's task is a task of the gate."""
    _JUDGED.append((judge, _table_name(cases), prefix, output))


def require_m5_eval_results(
    output: str, cases: tuple[tuple[str, str], ...]
) -> list[dict[str, object]]:
    """The M5 suites' own verdicts in the eval gate's results
    (`target/evals/results.jsonl`): every eval of `cases` reported, every one
    of its runs a pass at score 1.0. An unreadable line, an M5 suite's eval
    that `cases` does not list, a run reported twice or missing, or a result
    of another version fails. Other suites' lines are not this judge's."""
    if not cases:
        raise TaskError("M5 eval verdicts: zero evals required")
    suites = {suite for suite, _ in cases}
    runs: dict[tuple[str, str], list[dict[str, object]]] = {}
    problems: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            record = _strict_json(line)
        except (ValueError, TaskError) as exc:
            raise TaskError(f"unreadable eval result: {line[:200]}") from exc
        if not isinstance(record, dict):
            raise TaskError(f"malformed eval result: {line[:200]}")
        suite, eval_id = record.get("suite"), record.get("eval_id")
        if suite not in suites:
            continue
        if not isinstance(eval_id, str) or not eval_id.startswith(f"{suite}/"):
            problems.append(f"{suite}: a result whose id {eval_id!r} is not its suite's")
            continue
        key = (str(suite), eval_id.removeprefix(f"{suite}/"))
        if key not in cases:
            problems.append(f"{eval_id}: an M5 eval the gate does not list")
            continue
        runs.setdefault(key, []).append(record)
    for key in cases:
        named = "/".join(key)
        got = runs.get(key, [])
        if not got:
            problems.append(f"{named}: no result")
            continue
        # Every run once: one count, said alike by each run, and each index of
        # it reported. Anything not an integer is no count and no index.
        said = [record.get("runs") for record in got]
        count = said[0]
        indices = sorted(
            index
            for index in (record.get("run_index") for record in got)
            if isinstance(index, int) and not isinstance(index, bool)
        )
        if (
            not isinstance(count, int)
            or isinstance(count, bool)
            or count < 1
            or any(other != count or isinstance(other, bool) for other in said)
            or indices != list(range(count))
        ):
            problems.append(f"{named}: its runs are not each reported once")
        for record in got:
            status, score = record.get("status"), record.get("score")
            if record.get("result_version") != 1:
                problems.append(f"{named}: a result of version {record.get('result_version')!r}")
            if status != "pass" or isinstance(score, bool) or score != 1.0:
                problems.append(f"{named}: {status!r} at score {score!r}, not a pass at 1.0")
    if problems:
        raise TaskError(
            f"{len(problems)} M5 eval verdict(s) not a pass: " + "; ".join(problems[:20])
        )
    print(f"{GREEN}M5 eval verdicts: {len(cases)} evals passed, every run at 1.0{OFF}")
    keep_judged("eval", cases, "", output)
    return [record for key in cases for record in runs[key]]


def _rejudge(judge: str, output: str, cases: tuple[tuple[str, str], ...], prefix: str) -> None:
    """Judge `output` again by the function that judged it."""
    if judge == "attributed":
        require_attributed_evidence(output, cases, prefix)
    elif judge == "agent":
        require_agent_evidence(output, cases)
    elif judge == "release":
        require_release_evidence(output, cases)
    elif judge == "net-http":
        require_net_evidence(output, cases)
    elif judge == "eval":
        require_m5_eval_results(output, cases)
    else:
        raise TaskError(f"{judge!r} is no judge of the M5 gate")


def m5e_keeps(task: str, environ: Mapping[str, str]) -> bool:
    """Whether the task runner keeps `task`'s judgement for the M5 gate: every
    task of the gate, but the eval gate only when it is strict. Lenient -- a
    contributor's machine -- its M5 suites may be NOT EXERCISED, and nothing
    reads what it would keep."""
    if task not in M5E_GATE_TASKS:
        return False
    return task != "eval-check" or eval_gate_is_strict(environ)


def forget_kept(task: str, root: Path = M5E_EVIDENCE_DIR) -> None:
    """Remove what was kept for `task`, before it runs: an earlier process's,
    or a restored build cache's (the setup action caches `target/`)."""
    directory = root / task
    if directory.exists():
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            raise TaskError(f"what was kept for {task} cannot be removed: {exc}") from exc


def _strict_json(text: str) -> object:
    """JSON with no repeated key and no NaN or infinity."""

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        keys = [key for key, _ in items]
        if len(keys) != len(set(keys)):
            raise TaskError(f"a repeated key among {keys}")
        return dict(items)

    def constant(name: str) -> object:
        raise TaskError(f"{name} is not JSON")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def _read_bounded_json(path: Path, what: str) -> object:
    """`path`'s strict JSON, refused before it is read if it is too large."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise TaskError(f"{what}: {path.name} is unreadable: {exc}") from exc
    if size > M5E_GATE_MAX_FILE:
        raise TaskError(f"{what}: {path.name} is {size} bytes, over {M5E_GATE_MAX_FILE}")
    try:
        return _strict_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, TaskError) as exc:
        raise TaskError(f"{what}: {path.name} is unreadable: {exc}") from exc


def save_judged_evidence(
    task: str,
    root: Path = M5E_EVIDENCE_DIR,
    judged: Sequence[tuple[str, str | None, str, str]] | None = None,
    cleanup: Sequence[str] | None = None,
) -> Path:
    """Keep what `task` judged, after all of its checks passed: each judged
    output as `judged-<n>.txt`, its judge, case table, prefix, SHA-256 and
    size in `judged.json`, with its cleanup census. Refuses a task outside the
    gate, one that judged nothing, a table with no name, an unknown judge, and
    no census from a task that makes containers."""
    judged = list(_JUDGED if judged is None else judged)
    cleanup = list(_CLEANUP if cleanup is None else cleanup)
    if task not in M5E_GATE_TASKS:
        raise TaskError(f"{task} is not a task of the M5 gate")
    if not judged:
        raise TaskError(f"{task} judged no evidence: nothing to keep for the M5 gate")
    if not cleanup and task not in M5E_CENSUS_FREE:
        raise TaskError(f"{task} reported no cleanup census: nothing to keep for the M5 gate")
    if any(table is None for _, table, _, _ in judged):
        raise TaskError(f"{task} judged an output against a case table with no name")
    if any(judge not in M5E_JUDGE_PREFIX for judge, _, _, _ in judged):
        raise TaskError(f"{task} judged an output by no judge of the M5 gate")
    directory = root / task
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    files: list[dict[str, object]] = []
    for number, (judge, table, prefix, output) in enumerate(judged):
        data = output.encode("utf-8")
        name = f"judged-{number}.txt"
        (directory / name).write_bytes(data)
        files.append(
            {
                "file": name,
                "judge": judge,
                "table": table,
                "prefix": prefix,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            }
        )
    record = {
        "schema": M5E_KEPT_SCHEMA,
        "version": M5E_BUNDLE_VERSION,
        "task": task,
        "judged": files,
        "cleanup": cleanup,
    }
    (directory / "judged.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        f"{DIM}kept for the M5 gate: {len(files)} judged output(s) and {len(cleanup)} "
        f"census line(s) in {directory}{OFF}"
    )
    return directory


def _kept_judgements(
    directory: Path, task: str, kept: object, beside: frozenset[str] = frozenset()
) -> list[dict[str, object]]:
    """`task`'s kept record checked against its directory: its fields, its
    census, each judged output's judge, table, prefix and file at its digest,
    and no file but those, `judged.json` and `beside`."""
    fields = {"schema", "version", "task", "judged", "cleanup"}
    if not isinstance(kept, dict) or set(kept) != fields:
        raise TaskError(f"{task}'s judged.json does not have exactly {sorted(fields)}")
    if (kept["schema"], kept["version"], kept["task"]) != (
        M5E_KEPT_SCHEMA,
        M5E_BUNDLE_VERSION,
        task,
    ):
        raise TaskError(f"{task}'s judged.json is not its own, at this schema and version")
    judged, cleanup = kept["judged"], kept["cleanup"]
    if not isinstance(judged, list) or not judged:
        raise TaskError(f"{task} kept no judged output")
    if not isinstance(cleanup, list) or (not cleanup and task not in M5E_CENSUS_FREE):
        raise TaskError(f"{task} kept no cleanup census")
    if not all(isinstance(line, str) and _CLEAN_CENSUS.fullmatch(line) for line in cleanup):
        raise TaskError(f"{task}'s census is not its clean cleanup lines")
    names: set[str] = set()
    for entry in judged:
        entry_fields = {"file", "judge", "table", "prefix", "sha256", "bytes"}
        if not isinstance(entry, dict) or set(entry) != entry_fields:
            raise TaskError(f"{task}: a judged entry without exactly {sorted(entry_fields)}")
        name, judge, table, prefix = entry["file"], entry["judge"], entry["table"], entry["prefix"]
        if not isinstance(name, str) or not _JUDGED_FILE.fullmatch(name) or name in names:
            raise TaskError(f"{task}: {name!r} is not one judged output's file")
        names.add(name)
        if not isinstance(judge, str) or judge not in M5E_JUDGE_PREFIX:
            raise TaskError(f"{task}: {judge!r} is no judge of the M5 gate")
        if _case_table(table) is None:
            raise TaskError(f"{task}: {table!r} is not a case table")
        fixed = M5E_JUDGE_PREFIX[judge]
        if not isinstance(prefix, str) or (prefix != fixed if fixed is not None else not prefix):
            raise TaskError(f"{task}: {name} is not read at its judge's line prefix")
        path = directory / name
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise TaskError(f"{task}: {name} is missing: {exc}") from exc
        if size > M5E_GATE_MAX_FILE:
            raise TaskError(f"{task}: {name} is {size} bytes, over {M5E_GATE_MAX_FILE}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"] or len(data) != entry["bytes"]:
            raise TaskError(f"{task}: {name} is not the output the task judged")
    present = {path.name for path in directory.iterdir()}
    extra = sorted(present - names - {"judged.json"} - beside)
    if extra:
        raise TaskError(f"files beside {task}'s kept evidence: {extra}")
    return judged


def _hosted(environ: Mapping[str, str]) -> bool:
    return environ.get("GITHUB_ACTIONS") == "true" and (
        environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    )


def _run_identity(environ: Mapping[str, str]) -> tuple[str, str, str]:
    """This run's id, attempt and commit, each well formed."""
    run_id = environ.get("GITHUB_RUN_ID", "")
    attempt = environ.get("GITHUB_RUN_ATTEMPT", "")
    sha = environ.get("GITHUB_SHA", "")
    if not (_RUN_NUMBER.fullmatch(run_id) and _RUN_NUMBER.fullmatch(attempt)):
        raise TaskError("the run's id or attempt is missing or malformed")
    if not _COMMIT_SHA.fullmatch(sha):
        raise TaskError("the run's commit is missing or malformed")
    return run_id, attempt, sha


def m5e_bundle_record(
    environ: Mapping[str, str], root: Path = M5E_EVIDENCE_DIR
) -> dict[str, object]:
    """The bundle a job of the M5 gate uploads: what its own task kept,
    checked byte for byte, with this run's provenance. Only on a disposable
    GitHub-hosted runner (NOT EXERCISED anywhere else), and only for the task
    this job runs: whatever else lies under `root` is never sealed."""
    if not _hosted(environ):
        raise TaskError(
            "NOT EXERCISED: an M5 evidence bundle is sealed only on a disposable "
            "GitHub-hosted runner"
        )
    job = environ.get("GITHUB_JOB", "")
    tasks = [task for task, its_job in M5E_GATE_TASKS.items() if its_job == job]
    if len(tasks) != 1:
        raise TaskError(f"the {job!r} job runs no task of the M5 gate")
    task = tasks[0]
    directory = root / task
    if not directory.is_dir():
        raise TaskError(f"nothing kept under {directory}: {task} kept no evidence")
    kept = _read_bounded_json(directory / "judged.json", task)
    judged = _kept_judgements(directory, task, kept)
    run_id, attempt, sha = _run_identity(environ)
    cleanup = kept["cleanup"] if isinstance(kept, dict) else []
    return {
        "schema": M5E_BUNDLE_SCHEMA,
        "version": M5E_BUNDLE_VERSION,
        "task": task,
        "job": job,
        "run_id": run_id,
        "run_attempt": attempt,
        "sha": sha,
        "ref": environ.get("GITHUB_REF", ""),
        "runner": {
            "environment": "github-hosted",
            "os": environ.get("RUNNER_OS", ""),
            "image": environ.get("ImageOS", ""),
            "image_version": environ.get("ImageVersion", ""),
        },
        "judged": judged,
        "cleanup": cleanup,
        "exit": 0,
    }


def task_m5e_evidence_bundle() -> None:
    """M5e.6 (G1), HOSTED ONLY: seal what this job's M5 evidence task kept with
    the run's provenance, for the job to upload to the M5 gate."""
    record = m5e_bundle_record(os.environ)
    path = M5E_EVIDENCE_DIR / str(record["task"]) / "bundle.json"
    path.write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    judged = record["judged"]
    count = len(judged) if isinstance(judged, list) else 0
    print(
        f"{GREEN}M5 evidence bundle: {record['task']} ({record['job']}), run "
        f"{record['run_id']} attempt {record['run_attempt']} at {str(record['sha'])[:12]}, "
        f"{count} judged output(s){OFF}"
    )


def _gate_bundle(directory: Path, task: str, run: tuple[str, str, str]) -> list[dict[str, object]]:
    """One downloaded bundle, checked against this run before anything in it
    is judged: its record's fields and provenance, its kept record and files,
    and the judgements its task must have made."""
    job = M5E_GATE_TASKS[task]
    bundle = _read_bounded_json(directory / "bundle.json", task)
    fields = {
        "schema",
        "version",
        "task",
        "job",
        "run_id",
        "run_attempt",
        "sha",
        "ref",
        "runner",
        "judged",
        "cleanup",
        "exit",
    }
    if not isinstance(bundle, dict) or set(bundle) != fields:
        raise TaskError(f"its bundle.json does not have exactly {sorted(fields)}")
    if (bundle["schema"], bundle["version"], bundle["task"], bundle["job"]) != (
        M5E_BUNDLE_SCHEMA,
        M5E_BUNDLE_VERSION,
        task,
        job,
    ):
        raise TaskError(f"not {task}'s bundle from the {job!r} job, at this schema and version")
    run_id, attempt, sha = run
    said = (bundle["run_id"], bundle["run_attempt"], bundle["sha"])
    # The same run on the same commit: an earlier attempt's bundle is this
    # run's, from a job that passed and was not run again; a later one's, or
    # another run's or commit's, is not.
    if (
        said[0] != run_id
        or said[2] != sha
        or not isinstance(said[1], str)
        or not _RUN_NUMBER.fullmatch(said[1])
        or int(said[1]) > int(attempt)
    ):
        raise TaskError(f"from run {said[0]!r} attempt {said[1]!r} at {said[2]!r}: not this run's")
    runner = bundle["runner"]
    runner_fields = {"environment", "os", "image", "image_version"}
    if not isinstance(runner, dict) or set(runner) != runner_fields:
        raise TaskError(f"its runner is not exactly {sorted(runner_fields)}")
    if runner["environment"] != "github-hosted":
        raise TaskError(f"from a {runner['environment']!r} runner, not a GitHub-hosted one")
    if type(bundle["exit"]) is not int or bundle["exit"] != 0 or not isinstance(bundle["ref"], str):
        raise TaskError("its task's exit is not 0, or its ref is not a name")
    kept = _read_bounded_json(directory / "judged.json", task)
    judged = _kept_judgements(directory, task, kept, frozenset({"bundle.json"}))
    cleanup = kept["cleanup"] if isinstance(kept, dict) else None
    if bundle["judged"] != judged or bundle["cleanup"] != cleanup:
        raise TaskError("its bundle and its kept record disagree")
    made = sorted((str(entry["judge"]), str(entry["table"])) for entry in judged)
    if made != sorted(M5E_GATE_JUDGEMENTS[task]):
        raise TaskError(f"judged {made}, not exactly {sorted(M5E_GATE_JUDGEMENTS[task])}")
    return judged


def m5e_gate_verdict(
    environ: Mapping[str, str], root: Path = M5E_GATE_DIR, repo: Path = ROOT
) -> tuple[list[str], list[str]]:
    """The M5 gate, HOSTED ONLY, in the `m5e-gate` job: judge this run's
    bundles again. Raises on anything the inventory verdict refuses, every
    problem named; returns that verdict's lines and the M5e acceptance
    verdict's blockers (none: READY)."""
    if not _hosted(environ):
        raise TaskError(
            "NOT EXERCISED: the M5 gate judges only the bundles of a run on disposable "
            "GitHub-hosted runners, in its own job"
        )
    if environ.get("GITHUB_JOB") != M5E_GATE_JOB:
        raise TaskError(
            f"the M5 gate runs in the {M5E_GATE_JOB!r} job, not {environ.get('GITHUB_JOB')!r}"
        )
    run = _run_identity(environ)
    if not root.is_dir():
        raise TaskError(f"no bundle under {root}: nothing was downloaded")
    expected = {f"m5e-evidence-{job}": task for task, job in M5E_GATE_TASKS.items()}
    present = {entry.name for entry in root.iterdir()}
    problems: list[str] = []
    missing = sorted(set(expected) - present)
    unexpected = sorted(present - set(expected))
    if missing:
        problems.append(f"missing bundle(s): {missing}")
    if unexpected:
        problems.append(f"bundle(s) no task of the gate uploads: {unexpected}")
    attributed: set[tuple[str, str]] = set()
    rejudged: dict[str, int] = {}
    for artifact in sorted(set(expected) & present):
        task, directory = expected[artifact], root / artifact
        try:
            if not directory.is_dir():
                raise TaskError("not a directory")
            judged = _gate_bundle(directory, task, run)
        except TaskError as exc:
            problems.append(f"{artifact}: {exc}")
            continue
        for entry in judged:
            judge, table = str(entry["judge"]), str(entry["table"])
            cases = _case_table(table) or ()
            try:
                output = (directory / str(entry["file"])).read_text(encoding="utf-8")
                _rejudge(judge, output, cases, str(entry["prefix"]))
            except (OSError, UnicodeDecodeError, TaskError) as exc:
                problems.append(f"{task}: {judge} {table}: {exc}")
                continue
            if judge == "attributed":
                attributed.update(cases)
            rejudged[task] = rejudged.get(task, 0) + len(cases)
    not_yet = {case for table in M5E_NOT_YET_REQUIRED for case in (_case_table(table) or ())}
    required = set(ATTRIBUTED_CASES) - not_yet
    if not problems:
        lost = sorted(f"{suite}/{case}" for suite, case in required - attributed)
        extra = sorted(f"{suite}/{case}" for suite, case in attributed - required)
        if lost:
            problems.append(f"{len(lost)} attributed case(s) no bundle judged: {lost[:20]}")
        if extra:
            problems.append(f"{len(extra)} case(s) judged that are not yet required: {extra[:20]}")
    if problems:
        raise TaskError(f"M5 gate: {len(problems)} problem(s): " + "; ".join(problems[:30]))
    run_id, attempt, sha = run
    lines = [
        f"{_INVENTORY_VERDICT}: {len(expected)} bundles of run {run_id} attempt {attempt} at "
        f"{sha[:12]}, each from its job on a GitHub-hosted runner, judged again",
        f"  attributed inventory: {len(attributed)} of {len(ATTRIBUTED_CASES)} cases judged "
        f"again; not yet required: {', '.join(M5E_NOT_YET_REQUIRED) or 'none'} "
        f"({len(not_yet)} cases)",
        *(f"  {task}: {rejudged[task]} case(s) judged again" for task in M5E_GATE_TASKS),
    ]
    return lines, m5e_acceptance_blockers(repo)


def adr_status(repo: Path, number: str) -> str:
    """The first word of ADR `number`'s status line ("missing" without one)."""
    found = sorted((repo / "docs" / "adr").glob(f"{number}-*.md"))
    if len(found) != 1:
        return "missing"
    for line in found[0].read_text(encoding="utf-8").splitlines():
        if line.startswith("**Status:** "):
            words = line.removeprefix("**Status:** ").lstrip("*").split()
            return words[0] if words else "missing"
    return "missing"


def m5e_acceptance_blockers(repo: Path = ROOT) -> list[str]:
    """What stops `M5e` joining the available milestones, besides the
    inventory verdict (the handoff's §§6.4, 9): M5e.5's evidence not yet
    required, a record not at its status, a step's closure or acceptance not
    recorded in the plan. None: READY."""
    blockers: list[str] = []
    if M5E_NOT_YET_REQUIRED or "sandbox-hygiene-evidence" not in M5E_GATE_TASKS:
        blockers.append(
            "M5e.5's evidence is not yet required: "
            + ", ".join(M5E_NOT_YET_REQUIRED or ("sandbox-hygiene-evidence",))
            + " (M5e.5's acceptance change)"
        )
    for number, wanted in M5E_ACCEPTANCE_ADRS:
        status = adr_status(repo, number)
        if status != wanted:
            blockers.append(f"ADR-{number} is {status}, not {wanted}")
    plan = (repo / "docs" / "M5E_ASSURANCE_PLAN.md").read_text(encoding="utf-8")
    for marker in M5E_ACCEPTANCE_RECORDS:
        if marker not in plan:
            blockers.append(f"the plan records no {marker.strip('*( ')}")
    return blockers


def task_m5e_gate_check() -> None:
    """M5e.6 (G2), HOSTED ONLY: the M5 gate. Judge again every M5 evidence
    task's bundle from this run (target/m5e-gate), and print the M5e
    acceptance verdict; NOT EXERCISED anywhere but its own hosted job."""
    lines, blockers = m5e_gate_verdict(os.environ)
    for line in lines:
        print(f"{GREEN}{line}{OFF}")
    if blockers:
        print(
            f"{BOLD}M5e acceptance verdict: NOT READY{OFF} ({len(blockers)} blocker(s); "
            "enforced by the m5e-gate eval once M5e is available)"
        )
        for blocker in blockers:
            print(f"  - {blocker}")
    else:
        print(f"{GREEN}M5e acceptance verdict: READY{OFF}")


# ---- C3: the cross-uid record and the C3 gate -----------------------------------


# F-18 (ADR-0063): a descriptor a runtime passes over the real socket is never
# installed in the authority; run beside the cross-uid suite and kept by name.
C3_HOSTILE_FD_TEST = "linux::a_descriptor_a_runtime_passes_is_never_installed_in_the_authority"


def task_c3_cross_uid_evidence() -> None:
    """C3 (F-18, ADR-0063): the cross-uid ownership cases on a real second identity, kept for C3.

    The `transport_foreign` suite, as `make authority-transport-evidence`
    runs it (DW_PEER_AS, proven a second, non-root uid by number first),
    judged by the same function; its output and both uids are kept in
    `target/c3-evidence/cross-uid-ownership-1of1/` for the C3 gate, with the
    hostile-client suite's passing tests by name (C3_HOSTILE_FD_TEST among
    them). NOT EXERCISED without a second identity, which fails.
    """
    campaign = "cross-uid-ownership"
    directory = _c3_directory(campaign, (1, 1), C3_EVIDENCE_DIR)
    record = _c3_record(campaign, (1, 1), os.environ)
    record.update(identities=None, output=None, cases=[], hostile=None)
    _write_c3_record(directory, record)
    try:
        if not sys.platform.startswith("linux"):
            raise TaskError("NOT EXERCISED: the DWKP server runs only on Linux (ADR-0041)")
        user, own, peer = second_identity("DW_PEER_AS")
        record["identities"] = {"user": user, "runner_uid": own, "peer_uid": peer}
        output = run_captured(
            "cargo",
            "test",
            "--locked",
            "-p",
            "dwkd-authority",
            "--test",
            "transport_foreign",
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            *FOREIGN_TESTS,
        )
        data = output.encode("utf-8")
        (directory / "output.txt").write_bytes(data)
        record["output"] = {
            "file": "output.txt",
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        }
        require_foreign_evidence(output)
        record["cases"] = list(FOREIGN_CASES)
        hostile = run_tests(
            "cargo", "test", "--locked", "-p", "dwkd-authority", "--test", "transport_hostile"
        )
        record["hostile"] = {
            "exit": hostile.exit,
            "tests_run": hostile.counted,
            "passed": list(hostile.passed),
            "failed": list(hostile.failed),
        }
        if hostile.exit != 0 or C3_HOSTILE_FD_TEST not in hostile.passed:
            raise TaskError(f"the hostile-client suite did not pass {C3_HOSTILE_FD_TEST}")
        record["result"] = "PASS"
    except TaskError as exc:
        message = str(exc)
        record.update(
            result="BLOCKED" if message.startswith("NOT EXERCISED") else "FAIL",
            reason=message[:500],
        )
        raise
    finally:
        record["finished_at"] = _c3_now()
        _write_c3_record(directory, record)


_C3_COMMON = {
    "schema",
    "version",
    "kind",
    "campaign",
    "finding",
    "adr",
    "task",
    "shard",
    "provenance",
    "started_at",
    "finished_at",
    "result",
    "reason",
}
_C3_FIELDS = {
    "mutation": _C3_COMMON | {"inventory", "baseline", "mutants"},
    "cross-uid": _C3_COMMON | {"identities", "output", "cases", "hostile"},
}
_C3_MUTANT_FIELDS = {
    "name",
    "file",
    "before_sha256",
    "mutated_sha256",
    "applied",
    "outcome",
    "stage",
    "signature",
    "failed_tests",
    "restored",
    "seconds",
}
_C3_STAGE_FIELDS = {
    "stage",
    "kind",
    "command",
    "exit",
    "tests_run",
    "passed",
    "failed",
    "detail",
    "seconds",
    "ok",
}


def c3_expected_records() -> dict[str, tuple[str, int, int]]:
    """Every record the C3 gate needs, by artifact name: (campaign, k, n)."""
    return {
        f"c3-evidence-{campaign}-{k}of{shards}": (campaign, k, shards)
        for campaign, (_, _, _, _, shards) in C3_CAMPAIGNS.items()
        for k in range(1, shards + 1)
    }


def _c3_table(campaign: str) -> tuple[tuple[str, str, str, str], ...]:
    name = C3_CAMPAIGNS[campaign][3]
    table = globals().get(name or "")
    if not isinstance(table, tuple):
        raise TaskError(f"{campaign} has no mutation table {name!r}")
    return table


def _judge_c3_record(
    directory: Path, campaign: str, shard: tuple[int, int], run: tuple[str, str, str]
) -> list[str]:
    """One downloaded record, checked against this run and its campaign's
    contract. Returns the mutants it judged."""
    finding, adr, task, table_name, _ = C3_CAMPAIGNS[campaign]
    kind = "mutation" if table_name is not None else "cross-uid"
    files = {"record.json"} if kind == "mutation" else {"record.json", "output.txt"}
    present = {path.name for path in directory.iterdir()}
    if present != files:
        raise TaskError(f"holds {sorted(present)}, not exactly {sorted(files)}")
    record = _read_bounded_json(directory / "record.json", campaign)
    if not isinstance(record, dict) or set(record) != _C3_FIELDS[kind]:
        raise TaskError(f"its record does not have exactly {sorted(_C3_FIELDS[kind])}")
    said = tuple(
        record[key]
        for key in ("schema", "version", "kind", "campaign", "finding", "adr", "task", "shard")
    )
    want = (
        C3_RECORD_SCHEMA,
        C3_RECORD_VERSION,
        kind,
        campaign,
        finding,
        adr,
        task,
        f"{shard[0]}/{shard[1]}",
    )
    if said != want:
        raise TaskError(f"its record is {list(said)}, not {list(want)}")
    provenance = record["provenance"]
    run_id, attempt, sha = run
    if not isinstance(provenance, dict) or provenance.get("hosted") is not True:
        raise TaskError("its record is not from a disposable GitHub-hosted runner")
    runner = provenance.get("runner")
    if not isinstance(runner, dict) or runner.get("environment") != "github-hosted":
        raise TaskError("its record's runner is not GitHub-hosted")
    of = provenance.get("run_attempt")
    if (
        provenance.get("run_id") != run_id
        or provenance.get("sha") != sha
        or not isinstance(of, str)
        or not _RUN_NUMBER.fullmatch(of)
        or int(of) > int(attempt)
    ):
        raise TaskError(
            f"from run {provenance.get('run_id')!r} attempt {of!r} at {provenance.get('sha')!r}: "
            "not this run's"
        )
    if record["result"] != "PASS":
        raise TaskError(f"{record['result']}: {str(record['reason'])[:600]}")
    if kind == "cross-uid":
        return _judge_c3_cross_uid(directory, record)
    return _judge_c3_mutations(campaign, shard, record)


def _judge_c3_cross_uid(directory: Path, record: Mapping[str, object]) -> list[str]:
    identities = record["identities"]
    if not isinstance(identities, dict) or set(identities) != {"user", "runner_uid", "peer_uid"}:
        raise TaskError("no record of the two identities")
    own, peer = identities["runner_uid"], identities["peer_uid"]
    if not (type(own) is int and type(peer) is int and own > 0 and peer > 0 and own != peer):
        raise TaskError(f"uids {own!r} and {peer!r} are not two ordinary, distinct identities")
    output = record["output"]
    if not isinstance(output, dict) or set(output) != {"file", "sha256", "bytes"}:
        raise TaskError("no record of the suite's output")
    path = directory / "output.txt"
    size = path.stat().st_size
    if size > M5E_GATE_MAX_FILE:
        raise TaskError(f"output.txt is {size} bytes, over {M5E_GATE_MAX_FILE}")
    data = path.read_bytes()
    if output != {
        "file": "output.txt",
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }:
        raise TaskError("output.txt is not the output the record names")
    if record["cases"] != list(FOREIGN_CASES):
        raise TaskError(f"its cases are not exactly {list(FOREIGN_CASES)}")
    require_foreign_evidence(data.decode("utf-8"))
    hostile = record["hostile"]
    if not isinstance(hostile, dict) or set(hostile) != {"exit", "tests_run", "passed", "failed"}:
        raise TaskError("no record of the hostile-client suite")
    passed = hostile["passed"]
    if (
        hostile["exit"] != 0
        or hostile["failed"] != []
        or not isinstance(passed, list)
        or C3_HOSTILE_FD_TEST not in passed
    ):
        raise TaskError(f"the hostile-client suite did not pass {C3_HOSTILE_FD_TEST}")
    return []


def _judge_c3_mutations(
    campaign: str, shard: tuple[int, int], record: Mapping[str, object]
) -> list[str]:
    table = _c3_table(campaign)
    expected = [m[0] for index, m in enumerate(table) if index % shard[1] == shard[0] - 1]
    if record["inventory"] != expected:
        raise TaskError(f"its inventory is not its table's shard: {expected}")
    stages = _c3_stages(campaign)
    names = [stage.name for stage in stages]
    baseline = record["baseline"]
    if not isinstance(baseline, dict) or set(baseline) != {"build_exit", "stages", "result"}:
        raise TaskError("no baseline")
    rows = baseline["stages"]
    if baseline["result"] != "PASS" or baseline["build_exit"] != 0 or not isinstance(rows, list):
        raise TaskError("its unmutated baseline did not pass")
    if [row.get("stage") if isinstance(row, dict) else None for row in rows] != names:
        raise TaskError(f"its baseline ran {rows!r:.200}, not the stages {names}")
    for stage, row in zip(stages, rows, strict=True):
        if not isinstance(row, dict) or set(row) != _C3_STAGE_FIELDS or row["ok"] is not True:
            raise TaskError(f"baseline stage {stage.name} did not pass")
        if stage.evidence is None:
            ran = row["tests_run"]
            if row["exit"] != 0 or type(ran) is not int or ran < 1 or row["failed"] != []:
                raise TaskError(f"baseline stage {stage.name} ran no test, or one failed")
    mutants = record["mutants"]
    if (
        not isinstance(mutants, list)
        or [m.get("name") if isinstance(m, dict) else None for m in mutants] != expected
    ):
        raise TaskError("its mutants are not exactly its inventory, in order")
    for mutant in mutants:
        if set(mutant) != _C3_MUTANT_FIELDS:
            raise TaskError(f"{mutant.get('name')}: not exactly {sorted(_C3_MUTANT_FIELDS)}")
        what = mutant["name"]
        if mutant["outcome"] != "KILLED":
            raise TaskError(f"{what}: {mutant['outcome']}, not KILLED")
        if mutant["applied"] is not True or mutant["restored"] is not True:
            raise TaskError(f"{what}: not applied, or not restored")
        before, after = mutant["before_sha256"], mutant["mutated_sha256"]
        if not (
            isinstance(before, str)
            and isinstance(after, str)
            and _HEX64.fullmatch(before)
            and _HEX64.fullmatch(after)
            and before != after
        ):
            raise TaskError(f"{what}: its digests do not show a change")
        signature = mutant["signature"]
        if mutant["stage"] not in names or not isinstance(signature, str) or not signature:
            raise TaskError(f"{what}: killed by no stage of the review")
        detector = stages[names.index(str(mutant["stage"]))]
        failed = mutant["failed_tests"]
        if detector.evidence is None and (not isinstance(failed, list) or not failed):
            raise TaskError(f"{what}: killed by {detector.name} with no failing test named")
    return expected


def c3_gate_verdict(environ: Mapping[str, str], root: Path = C3_GATE_DIR) -> list[str]:
    """The C3 gate, HOSTED ONLY, in the `c3-gate` job: every campaign
    record of THIS run judged again. Raises with every problem named."""
    if not _hosted(environ):
        raise TaskError(
            "NOT EXERCISED: the C3 gate judges only the records of a run on disposable "
            "GitHub-hosted runners, in its own job"
        )
    if environ.get("GITHUB_JOB") != C3_GATE_JOB:
        raise TaskError(
            f"the C3 gate runs in the {C3_GATE_JOB!r} job, not {environ.get('GITHUB_JOB')!r}"
        )
    run = _run_identity(environ)
    if not root.is_dir():
        raise TaskError(f"no record under {root}: nothing was downloaded")
    expected = c3_expected_records()
    present = {entry.name for entry in root.iterdir()}
    problems: list[str] = []
    missing, unexpected = sorted(set(expected) - present), sorted(present - set(expected))
    if missing:
        problems.append(f"missing record(s): {missing}")
    if unexpected:
        problems.append(f"record(s) no campaign of C3 makes: {unexpected}")
    judged: dict[str, list[str]] = {}
    for artifact in sorted(set(expected) & present):
        campaign, k, n = expected[artifact]
        directory = root / artifact
        try:
            if not directory.is_dir():
                raise TaskError("not a directory")
            judged.setdefault(campaign, []).extend(
                _judge_c3_record(directory, campaign, (k, n), run)
            )
        except (TaskError, OSError) as exc:
            problems.append(f"{artifact}: {exc}")
    if not problems:
        for campaign, (_, _, _, table_name, _) in C3_CAMPAIGNS.items():
            if table_name is None:
                continue
            names = [m[0] for m in _c3_table(campaign)]
            if sorted(judged.get(campaign, [])) != sorted(names):
                problems.append(f"{campaign}: its shards do not cover its table exactly once")
    if problems:
        raise TaskError(f"C3 gate: {len(problems)} problem(s): " + "; ".join(problems[:30]))
    run_id, attempt, sha = run
    lines = [
        f"C3 gate: COMPLETE: {len(expected)} record(s) of run {run_id} attempt {attempt} at "
        f"{sha[:12]}, each from its job on a GitHub-hosted runner, judged again"
    ]
    for campaign, (finding, adr, task, table_name, shards) in C3_CAMPAIGNS.items():
        what = (
            f"{len(judged.get(campaign, []))} of {len(_c3_table(campaign))} mutants killed"
            if table_name is not None
            else f"{len(FOREIGN_CASES)} cross-uid cases on two distinct uids"
        )
        lines.append(f"  {campaign} ({finding}, ADR-{adr}, make {task}, {shards} shard(s)): {what}")
    return lines


def task_c3_gate_check() -> None:
    """C3, HOSTED ONLY: judge every C3 campaign record of this run again (target/c3-gate)."""
    for line in c3_gate_verdict(os.environ):
        print(f"{GREEN}{line}{OFF}")
    print(
        "C3 hosted evidence: VERIFIED for this run. ADR acceptance is a separate decision: "
        "ADR-0060 to ADR-0063 stay Proposed until it is made."
    )


TASKS = {
    "preflight": task_preflight,
    "tools": task_tools,
    "dev": task_dev,
    "fmt": task_fmt,
    "fmt-check": task_fmt_check,
    "lint": task_lint,
    "typecheck": task_typecheck,
    "test": task_test,
    "arch": task_arch,
    "adr-history": task_adr_history,
    "eval": task_eval,
    "eval-check": task_eval_check,
    "eval-one": task_eval_one,
    "schema": task_schema,
    "schema-check": task_schema_check,
    "capability-evidence": task_capability_evidence,
    "policy-benchmark": task_policy_benchmark,
    "authority-state-evidence": task_authority_state_evidence,
    "filesystem-canonicalization-evidence": task_filesystem_canonicalization_evidence,
    "authority-transport-evidence": task_authority_transport_evidence,
    "authority-write-probe": task_authority_write_probe,
    "broker-fs-read-evidence": task_broker_fs_read_evidence,
    "filesystem-operations-evidence": task_filesystem_operations_evidence,
    "process-broker-evidence": task_process_broker_evidence,
    "secret-broker-evidence": task_secret_broker_evidence,
    "sandbox-foundation-evidence": task_sandbox_foundation_evidence,
    "sandbox-egress-evidence": task_sandbox_egress_evidence,
    "sandbox-workload-evidence": task_sandbox_workload_evidence,
    "sandbox-restart-evidence": task_sandbox_restart_evidence,
    "sandbox-capacity-evidence": task_sandbox_capacity_evidence,
    "sandbox-proxy-weakened-evidence": task_sandbox_proxy_weakened_evidence,
    "sandbox-proxy-weakened-review": task_sandbox_proxy_weakened_review,
    "sandbox-registry-evidence": task_sandbox_registry_evidence,
    "sandbox-hygiene-evidence": task_sandbox_hygiene_evidence,
    "sandbox-registry-mutations": task_sandbox_registry_mutations,
    "m5e-evidence-bundle": task_m5e_evidence_bundle,
    "m5e-gate-check": task_m5e_gate_check,
    "c3-cross-uid-evidence": task_c3_cross_uid_evidence,
    "c3-gate-check": task_c3_gate_check,
    "net-http-evidence": task_net_http_evidence,
    "net-http-mutations": task_net_http_mutations,
    "sandbox-workload-mutations": task_sandbox_workload_mutations,
    "sandbox-egress-policy-mutations": task_sandbox_egress_policy_mutations,
    "sandbox-taint-mutations": task_sandbox_taint_mutations,
    "authority-ownership-mutations": task_authority_ownership_mutations,
    "authority-concurrency-mutations": task_authority_concurrency_mutations,
    "posture-mutations": task_posture_mutations,
    "policy-anchor-mutations": task_policy_anchor_mutations,
    "approver-identity-mutations": task_approver_identity_mutations,
    "proxy-peer-evidence": task_proxy_peer_evidence,
    "namespace-evidence": task_namespace_evidence,
    "proxy-peer-mutations": task_proxy_peer_mutations,
    "sandbox-identity-mutations": task_sandbox_identity_mutations,
    "egress-allowlist-mutations": task_egress_allowlist_mutations,
    "resolver-mutations": task_resolver_mutations,
    "approval-binding-mutations": task_approval_binding_mutations,
    "approval-registry-mutations": task_approval_registry_mutations,
    "approval-registry-evidence": task_approval_registry_evidence,
    "approval-registry-crash-evidence": task_approval_registry_crash_evidence,
    "approval-registry-separation": task_approval_registry_separation,
    "approver-operations-evidence": task_approver_operations_evidence,
    "approver-production-evidence": task_approver_production_evidence,
    "approver-operations-mutations": task_approver_operations_mutations,
    "approval-hardening-evidence": task_approval_hardening_evidence,
    "approval-hardening-mutations": task_approval_hardening_mutations,
    "authority-shutdown-evidence": task_authority_shutdown_evidence,
    "authority-shutdown-mutations": task_authority_shutdown_mutations,
    "standing-grant-evidence": task_standing_grant_evidence,
    "standing-grant-crash-evidence": task_standing_grant_crash_evidence,
    "standing-grant-separation": task_standing_grant_separation,
    "standing-grant-mutations": task_standing_grant_mutations,
    "budget-ledger-evidence": task_budget_ledger_evidence,
    "budget-ledger-crash-evidence": task_budget_ledger_crash_evidence,
    "budget-ledger-separation": task_budget_ledger_separation,
    "budget-ledger-mutations": task_budget_ledger_mutations,
    "host-execution-mutations": task_host_execution_mutations,
    "sandbox-neighbour-mutations": task_sandbox_neighbour_mutations,
    "sandbox-secret-evidence": task_sandbox_secret_evidence,
    "sandbox-secret-mutations": task_sandbox_secret_mutations,
    "sandbox-workspace-evidence": task_sandbox_workspace_evidence,
    "sandbox-workspace-mutations": task_sandbox_workspace_mutations,
    "sandbox-agent-evidence": task_sandbox_agent_evidence,
    "sandbox-agent-mutations": task_sandbox_agent_mutations,
    "sandbox-release-evidence": task_sandbox_release_evidence,
    "sandbox-release-mutations": task_sandbox_release_mutations,
    "d11-hardening-evidence": task_d11_hardening_evidence,
    "d11-hardening-mutations": task_d11_hardening_mutations,
    "d11-posture": task_d11_posture,
    "fuzz-smoke": task_fuzz_smoke,
    "fuzz": task_fuzz,
    "fuzz-plan": task_fuzz_plan,
    "fuzz-report": task_fuzz_report,
    "security": task_security,
    "action-pins": task_action_pins,
    "check": task_check,
    "docs": task_docs,
    "clean": task_clean,
    "hooks": task_hooks,
}


# --- helpers ---------------------------------------------------------------


def _fuzz_seeds() -> list[bytes]:
    """Every input and frame in the shared golden vectors, as fuzzing seeds."""
    seeds = []
    for name in ("valid.json", "invalid.json"):
        path = ROOT / "tests" / "protocol" / "vectors" / name
        for vector in json.loads(path.read_text(encoding="utf-8"))["vectors"]:
            if "input" in vector:
                seeds.append(vector["input"].encode("utf-8"))
            else:
                seeds.append(bytes.fromhex(vector["input_hex"]))
            if "frame_hex" in vector:
                seeds.append(bytes.fromhex(vector["frame_hex"]))
    return seeds


def _policy_fuzz_seeds() -> list[bytes]:
    """The three shipped policy packs, as fuzzing seeds.

    A TOML parser started from an empty corpus spends its budget rediscovering
    that `[` opens a table. Started from `balanced.toml` it spends it on the
    schema walker, which is the part this repository wrote.
    """
    return [path.read_bytes() for path in sorted((ROOT / "policy").glob("*.toml"))]


def _version_of(tool: str) -> str:
    try:
        out = subprocess.run(
            [tool, "--version"], capture_output=True, text=True, check=False, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return "?"
    return (out.stdout or out.stderr).strip().splitlines()[0] if out.stdout or out.stderr else "?"


def _platform_note() -> str:
    """State the support tier honestly. See docs/PRODUCT_SPEC.md section 9."""
    system = platform.system()
    if system == "Linux":
        try:
            version = Path("/proc/version").read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            version = ""
        return "WSL2, supported" if "microsoft" in version else "supported"
    if system == "Darwin":
        return "supported; the container sandbox runs in a Linux VM"
    if system == "Windows":
        return "development only; WSL2 is the supported Windows path"
    return "not evaluated"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dw",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("task", nargs="?", choices=sorted(TASKS), help="task to run")
    parser.add_argument("--list", action="store_true", help="list tasks and exit")
    args = parser.parse_args(argv)

    if args.list or not args.task:
        width = max(len(name) for name in TASKS)
        for name, fn in sorted(TASKS.items()):
            doc = (fn.__doc__ or "").strip().splitlines()
            print(f"  {name:<{width}}  {doc[0] if doc else ''}")
        return 0

    try:
        keeps = m5e_keeps(args.task, os.environ)
        if keeps:
            forget_kept(args.task)
        TASKS[args.task]()
        if keeps:
            save_judged_evidence(args.task)
    except TaskError as exc:
        print(f"\n{RED}dw: {exc}{OFF}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
