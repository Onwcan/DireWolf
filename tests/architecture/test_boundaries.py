"""Prove that the architecture boundary checks reject known violations.

The acceptance criterion for M1 is not "we configured a checker". It is "we
demonstrated the checker rejects a known violation" -- for every rule, not just
for one.

``tests/architecture/fixtures/violations/`` is a miniature repository that
breaks every rule in ``architecture.toml`` at once. These tests point the *real*
rules at that tree and assert each rule fires. If someone deletes a rule, or
writes one whose paths never match anything, a test here fails.

Scope note: these rules are development hygiene, not containment. See
``tests/architecture/README.md``.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from dwcheck.checks_adr import _accepted_content, _immutable_adrs, check_adr, check_adr_history
from dwcheck.checks_links import check_links
from dwcheck.checks_manifests import (
    check_crates,
    check_lockfile_closure,
    check_python_dependencies,
)
from dwcheck.checks_python import check_python_imports, check_text
from dwcheck.checks_version import check_version
from dwcheck.cli import main
from dwcheck.config import ArchitectureConfig, load

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES = REPO_ROOT / "architecture.toml"
VIOLATIONS = REPO_ROOT / "tests" / "architecture" / "fixtures" / "violations"


def _all_findings(config: ArchitectureConfig) -> list[str]:
    findings = [
        *check_python_imports(config),
        *check_text(config),
        *check_python_dependencies(config),
        *check_crates(config),
        *check_lockfile_closure(config),
        *check_links(config.root, config.docs_exempt_paths),
        *check_adr(config),
        *check_version(config),
    ]
    return [f.rule for f in findings]


@pytest.fixture(scope="module")
def violation_rules() -> list[str]:
    return _all_findings(load(VIOLATIONS, RULES))


def _declared_rule_ids() -> list[str]:
    raw = tomllib.loads(RULES.read_text(encoding="utf-8"))
    ids: list[str] = []
    for section in ("python_rules", "text_rules", "dependency_rules", "crate_rules"):
        for rule in raw.get(section, []):
            ids.append(str(rule["id"]))
    return ids


# --- the repository itself passes -----------------------------------------


def test_the_repository_passes_every_check() -> None:
    assert main(["--root", str(REPO_ROOT), "all"]) == 0


# --- every declared rule is capable of firing ------------------------------


@pytest.mark.parametrize("rule_id", _declared_rule_ids())
def test_each_declared_rule_rejects_its_violation(rule_id: str, violation_rules: list[str]) -> None:
    """A rule that never fires against the fixture is a rule that does nothing.

    If you are adding a rule, add the violation it is meant to catch to
    tests/architecture/fixtures/violations/ in the same commit.
    """
    assert rule_id in violation_rules, (
        f"{rule_id} did not fire against the violation fixture; "
        f"either the rule matches nothing or the fixture does not exercise it"
    )


@pytest.mark.parametrize(
    "rule_id",
    [
        "RS000-workspace",  # a crate directory outside the workspace
        "RS004-authority-dependency-allowlist",  # TCB dependency outside the allowlist
        "RS005-workspace-dependency-inheritance",  # per-crate version pin
        "RS006-authority-dependency-closure",  # a TCB dependency arriving transitively
        "RS007-authority-plane-is-undependable",  # a new crate bridging the two daemons
        "RS008-shared-crate-allowlist",  # a helper crate both daemons link
        "RS009-shared-crate-is-a-leaf",  # the shared wire crate linking in-tree code
        "ADR001-accepted-adr-modified",  # an accepted ADR edited after acceptance
        "ADR002-adr-not-recorded",  # an accepted ADR no digest covers
        "ADR003-recorded-adr-missing",  # a digest for an ADR that is gone
        "DOC001-broken-relative-link",
        "DOC002-missing-adr",
        "VER003-version-drift",
    ],
)
def test_built_in_rules_reject_their_violation(rule_id: str, violation_rules: list[str]) -> None:
    """Rules the checker implements directly rather than reading from config."""
    assert rule_id in violation_rules


# --- the specific violations that matter most ------------------------------


def test_broker_cannot_depend_on_authority(violation_rules: list[str]) -> None:
    """ADR-0018: linking authority into the broker would make policy evaluation,
    capability minting and approval matching reachable from the process that is
    supposed to decide nothing."""
    assert "RS002-broker-cannot-reach-authority-internals" in violation_rules


def test_the_tcb_dependency_claim_covers_the_transitive_closure(
    violation_rules: list[str],
) -> None:
    """ADR-0019's claim is about everything linked into `dwkd-authority`, not
    only what its manifest names. Nobody adds an HTTP stack to a TCB on
    purpose; it arrives through something that looked harmless."""
    assert "RS006-authority-dependency-closure" in violation_rules


def test_authority_cannot_depend_on_the_broker(violation_rules: list[str]) -> None:
    """ADR-0018: the split exists so the broker's dependency tree -- a container
    client, TLS, content parsers -- stays out of the address space holding the
    MAC key and the secrets."""
    assert "RS001-authority-depends-on-nothing-in-tree" in violation_rules


def test_cognition_cannot_reach_for_sockets_or_exec(violation_rules: list[str]) -> None:
    """ADR-0000: there is exactly one path from cognition to effect."""
    assert "PY001-runtime-has-no-ambient-effects" in violation_rules


def test_the_eval_harness_cannot_be_imported_by_product_code(
    violation_rules: list[str],
) -> None:
    """M2.5 adds a test-only execution-environment double and a process-control
    harness. Either one imported from the runtime would be a second path from
    cognition to effect wearing test-infrastructure clothes."""
    assert "PY003-product-code-does-not-import-the-eval-harness" in violation_rules


def test_an_agent_framework_is_rejected_in_both_forms(violation_rules: list[str]) -> None:
    """As an import and as a declared dependency -- docs/ARCHITECTURE.md §2."""
    assert "PY002-no-agent-framework-imports" in violation_rules
    assert "DEP001-no-agent-framework-dependency" in violation_rules


def test_provider_names_outside_the_adapter_package_are_rejected(
    violation_rules: list[str],
) -> None:
    """Goal G3: swapping providers changes configuration, not core code."""
    assert "TX001-provider-names-confined" in violation_rules


def test_every_provider_m7_names_is_a_confined_name() -> None:
    """TX001's patterns are G3's measure, so a provider M7 names as a target
    (docs/ROADMAP.md M7) that no pattern matches could be branched on in core
    code unseen. Each target, spelled as code spells it, must match; the
    ordinary words the qualified patterns are written to spare must not."""
    raw = tomllib.loads(RULES.read_text(encoding="utf-8"))
    (rule,) = [r for r in raw["text_rules"] if r["id"] == "TX001-provider-names-confined"]
    patterns = [re.compile(pattern) for pattern in rule["patterns"]]
    targets = [
        "anthropic",
        "openai",
        "gemini",
        "bedrock",
        "vertex_ai",
        "Vertex AI",
        "azure",
        "huggingface",
        "hugging_face",
        "Hugging Face",
        "openrouter",
        "groq",
        "mistral",
        "deepseek",
        "xai",
        "together_ai",
        "fireworks-ai",
        "cerebras",
        "sambanova",
        "perplexity_ai",
        "cohere",
        "ollama",
        "vllm",
        "lm_studio",
        "lmstudio",
        "LM Studio",
        "llama.cpp",
        "llama_cpp",
        "llama-server",
        "sglang",
        "nvidia_nim",
        "NVIDIA NIM",
        # Deferred, not a target, and confined all the same.
        "litellm",
    ]
    unmatched = [name for name in targets if not any(p.search(name) for p in patterns)]
    assert not unmatched, f"M7 targets TX001 does not confine: {unmatched}"
    ordinary = [
        "work together",
        "a graph vertex",
        "the corpus perplexity",
        "fireworks",
        "a nimble parser",
        "the llama",
    ]
    flagged = [text for text in ordinary if any(p.search(text) for p in patterns)]
    assert not flagged, f"ordinary words TX001 would reject: {flagged}"


def test_a_new_crate_cannot_bridge_the_two_daemons(violation_rules: list[str]) -> None:
    """The named direction rules only cover the crates that exist. The way the
    ADR-0018 boundary would actually be lost is a crate added later to share a
    little code between authority and broker, which breaks no named rule
    because no named rule is about it."""
    assert "RS007-authority-plane-is-undependable" in violation_rules


def test_the_wire_contract_crate_cannot_reach_for_effects(violation_rules: list[str]) -> None:
    """dwk-proto is linked into the TCB from M3 and into both daemons. Decoding
    a message must not be able to open a socket, a file or a process."""
    assert "TX002-proto-has-no-ambient-effects" in violation_rules


def test_the_capability_core_cannot_reach_for_effects(violation_rules: list[str]) -> None:
    """The capability core is a pure function of its arguments: parse, compare,
    narrow. A filesystem read there would be the start of the mistake ADR-0037
    exists to prevent -- deciding authority from a path by looking at the path,
    before M4's canonicaliser exists to do it safely. The fixture does exactly
    that, in four lines."""
    assert "TX003-capability-core-has-no-ambient-effects" in violation_rules


def test_capability_core_findings_skip_the_comment_that_names_the_ban() -> None:
    """As for TX002: the module must be able to document what it must not do."""
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule.startswith("TX003")]
    assert [f.line for f in findings] == [4], "the doc comment naming std::fs is not a finding"


def test_the_policy_core_cannot_read_the_environment(violation_rules: list[str]) -> None:
    """A policy rule writes `${WORKSPACE}`, which looks like shell and is not:
    it is a closed symbolic anchor resolved from kernel-owned state. If the
    engine could ask the process environment what it means, whoever sets the
    variable would decide which directory every workspace rule governs -- and
    pinning the workspace root by (dev, ino) at admission exists precisely
    because the NAME can be made to lie. The fixture asks the environment."""
    assert "TX004-policy-core-has-no-ambient-effects" in violation_rules


def test_policy_core_findings_skip_the_comment_that_names_the_ban() -> None:
    """As for TX002 and TX003."""
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule.startswith("TX004")]
    lines = [f.line for f in findings]
    assert 3 not in lines, "the doc comment naming std::env is not a finding"
    assert lines, "the fixture must produce at least one TX004 finding"


def test_the_pure_cores_cannot_reach_the_store(violation_rules: list[str]) -> None:
    """M3d's storage stays in the state layer. The fixture's policy module
    imports rusqlite and calls into crate::state."""
    assert "TX005-the-pure-cores-never-touch-the-store" in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule.startswith("TX005")]
    lines = sorted(f.line for f in findings)
    assert lines == [4, 9], "the import and the call; never the doc comment naming them"


def test_the_state_layer_builds_no_sql_from_values(violation_rules: list[str]) -> None:
    """ADR-0035: every value is a bound parameter. The fixture splices a table
    name into a statement and asks for its own process id."""
    rule = "TX006-state-sql-is-static-and-the-state-layer-has-no-ambient-effects"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    lines = sorted(f.line for f in findings)
    assert lines == [6, 11], "the format! and std::process; never the doc comment"


def test_the_transport_cannot_become_a_second_authority_engine(
    violation_rules: list[str],
) -> None:
    """TX007 (M3e): a TCP fallback, a call into the policy core and a peek at a
    request's epoch are each a finding in the server module -- and the comment
    that names them is not."""
    rule = "TX007-the-transport-is-an-adapter"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    texts = " ".join(f.message for f in findings)
    assert "TcpListener" in texts and "crate::policy" in texts and "epoch" in texts
    assert all("FIXTURE" not in f.message for f in findings), "a comment line was a finding"


def test_rustix_is_named_only_at_the_reviewed_syscall_boundaries(
    violation_rules: list[str],
) -> None:
    """TX008 (narrowed by ADR-0042, and by ADR-0049, which moved peer
    credentials to nix): rustix outside its reviewed files is a finding --
    including in `resource/fs/mod.rs`,
    the portable half of the same resolver, one directory up. The fixture's
    `resource/fs/linux/mod.rs` uses rustix and is NOT a finding, which proves
    the exemption names that file rather than silencing the rule; the
    binary's `use rustix as _;` acknowledgement is not a finding either."""
    rule = "TX008-rustix-only-at-reviewed-syscall-boundaries"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert findings and all("as _" not in f.message for f in findings)
    assert {f.path for f in findings} == {
        "crates/dwkd-authority/src/stray_peer.rs",
        "crates/dwkd-authority/src/resource/fs/mod.rs",
    }, sorted({f.path for f in findings})


def test_only_the_state_layer_reaches_the_filesystem_resolver(
    violation_rules: list[str],
) -> None:
    """TX011 (M4a): the policy engine calling `resource::fs` -- by path and by
    a brace import -- is a finding. TX004 bans `std::fs` in the policy core;
    this bans the back door through the one module allowed to look."""
    rule = "TX011-only-the-state-layer-reaches-the-resolver"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert sorted((f.path, f.line) for f in findings) == [
        ("crates/dwkd-authority/src/policy/exec_lookup.rs", 5),
        ("crates/dwkd-authority/src/policy/exec_lookup.rs", 8),
        ("crates/dwkd-authority/src/policy/resolve.rs", 6),
        ("crates/dwkd-authority/src/policy/resolve.rs", 9),
    ], "the imports and the calls, of both resolvers; never the doc comments naming them"


def test_the_nfc_crate_is_confined_to_the_name_checker(violation_rules: list[str]) -> None:
    """TX012 (M4a): unicode_normalization named in the policy engine is a
    second canonicaliser. The fixture's `use ... as _;` acknowledgement and
    the fixture's `resource/fs/names.rs`, which may name it, are not findings."""
    rule = "TX012-unicode-normalization-is-confined-to-the-name-checker"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert [(f.path, f.line) for f in findings] == [
        ("crates/dwkd-authority/src/policy/fold.rs", 6),
    ]


def test_the_wire_contract_links_no_unicode_database(violation_rules: list[str]) -> None:
    """RS016 (M4a): unicode-normalization is on the authority's allowlist, so
    RS004 is silent about it in dwk-proto -- and RS016 is not. ADR-0034 keeps
    the wire contract free of a Unicode database."""
    rule = "RS016-the-wire-contract-links-no-unicode-database"
    assert rule in violation_rules
    findings = [f for f in check_crates(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert [f.path for f in findings] == ["crates/dwk-proto/Cargo.toml"]
    assert "unicode-normalization" in findings[0].message
    rs004 = [
        f.message
        for f in check_crates(load(VIOLATIONS, RULES))
        if f.rule.startswith("RS004") and f.path == "crates/dwk-proto/Cargo.toml"
    ]
    assert not any("unicode-normalization" in m for m in rs004), rs004


def _paths(rule: str) -> set[str]:
    return {f.path for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule}


def test_a_second_listener_is_rejected(violation_rules: list[str]) -> None:
    """TX009 (refined by ADR-0043): each daemon listens in exactly one place.

    A second authority listener, a second broker listener, a broker TCP
    listener and a CLI helper daemon are each findings; the broker's reviewed
    `listener.rs` is not -- the exemption names that one file, so a sibling is
    not reviewed by sitting beside it."""
    rule = "TX009-one-listener-per-daemon"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/dwkd-authority/src/debug_socket.rs",
        "crates/dwkd-broker/src/second_listener.rs",
        "crates/dwkd-broker/src/tcp.rs",
        "crates/direwolf-cli/src/helper.rs",
    }, sorted(_paths(rule))


def test_the_broker_grows_no_authority_and_no_other_input(violation_rules: list[str]) -> None:
    """TX013 (M4b): DWKP dispatch, a store, a key library, `kernel.db`, `unsafe`
    and a TCP socket in the broker are each findings -- and the broker's
    reviewed listener is not. Starting a process is TX021-TX023's (M4d)."""
    rule = "TX013-the-broker-decides-nothing-records-nothing-and-reaches-nothing"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    texts = " ".join(f.message for f in findings)
    for needle in ("dwkp", "rusqlite", "kernel", "unsafe", "TcpListener", "hmac"):
        assert needle in texts, needle
    assert {f.path for f in findings} == {
        "crates/dwkd-broker/src/dispatch.rs",
        "crates/dwkd-broker/src/tcp.rs",
        "crates/dwkd-broker/src/hash.rs",
        "crates/dwkd-broker/src/process/shell.rs",
        # M5b's dial outside the tunnel names a TCP stream too (TX037's own).
        "crates/dwkd-broker/src/dial_elsewhere.rs",
    }
    # A digest is TX018's, not TX013's.
    assert not any("sha2" in f.message for f in findings)


def test_only_the_broker_link_hands_out_a_descriptor(violation_rules: list[str]) -> None:
    """TX014 (M4b): releasing a checked descriptor, or naming `SCM_RIGHTS`,
    outside the broker link is a finding; the fixture's `broker/link.rs`,
    which does both, is not."""
    rule = "TX014-only-the-broker-link-hands-out-a-descriptor"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert sorted((f.path, f.line) for f in findings) == [
        ("crates/dwkd-authority/src/state/leak.rs", 5),
        ("crates/dwkd-authority/src/state/leak.rs", 8),
    ], "the release and the SCM_RIGHTS name; never the doc comment"


def test_the_broker_opens_nothing_by_path(violation_rules: list[str]) -> None:
    """TX015 (M4b): a path-based open in the broker is a second canonicaliser;
    the listener, which creates its own lock file, is exempt by name, and so
    are `exchange/mutate.rs` and `exchange/staging.rs`, which TX019 binds
    instead (M4c)."""
    rule = "TX015-the-broker-reads-only-what-it-is-handed"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/dwkd-broker/src/dispatch.rs",
        "crates/dwkd-broker/src/hash.rs",
    }, sorted(_paths(rule))


def test_the_broker_hashes_in_one_file(violation_rules: list[str]) -> None:
    """TX018 (M4c): a digest crate anywhere in the broker but the patch
    operations is a finding; the fixture `exchange/mutate.rs`, which hashes,
    is not."""
    rule = "TX018-the-broker-hashes-only-to-prove-a-revision"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-broker/src/hash.rs"}


def test_the_broker_changes_names_only_relative_to_held_directories(
    violation_rules: list[str],
) -> None:
    """TX019 (M4c): in the files that change names -- the operations and the
    staging directory -- a path, the working directory, `openat2` resolution
    or a copy-and-delete fallback is each a finding -- line by line, and the
    relative `openat` beside them is not."""
    rule = "TX019-the-broker-changes-names-only-inside-directories-it-holds"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    mutate = "crates/dwkd-broker/src/exchange/mutate.rs"
    staging = "crates/dwkd-broker/src/exchange/staging.rs"
    assert {f.path for f in findings} == {mutate, staging}
    texts = " ".join(f.message for f in findings if f.path == mutate)
    for needle in ("std::fs", "CWD", "PathBuf", "openat2", "copy_file_range"):
        assert needle in texts, needle
    lines = {f.line for f in findings if f.path == mutate}
    assert 6 not in lines, "a relative openat on a held directory is the sanctioned form"
    staged = {f.line for f in findings if f.path == staging}
    assert staged == {9, 13}, sorted(staged)


def test_the_cognition_side_cannot_name_the_private_channel(violation_rules: list[str]) -> None:
    """TX016 (M4b): the runtime or the CLI naming the private protocol's module
    or its message kinds is a finding -- and (M4d) its process messages and the
    broker's launch-helper mode, and (M5c D11) its exchange-worker mode."""
    rule = "TX016-the-cognition-side-cannot-name-the-private-channel"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/direwolf-cli/src/helper.rs",
        "runtime/src/direwolf/broker_reach.py",
    }
    texts = " ".join(m for p, _, m in _findings(rule) if p.endswith("broker_reach.py"))
    for needle in ("broker.fs_read", "broker.process_start", "exec-helper", "http-worker"):
        assert needle in texts, needle


def test_a_new_declaration_means_only_what_the_resolver_found(
    violation_rules: list[str],
) -> None:
    """TX017 (M4b): naming the grammar-only reader of stored grants outside the
    one module that re-reads them is a finding; its doc-comment mention is not."""
    rule = "TX017-a-new-declaration-means-only-what-the-resolver-found"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert sorted((f.path, f.line) for f in findings) == [
        ("crates/dwkd-authority/src/state/grammar_grant.rs", 5),
    ]


def test_the_authority_starts_no_process(violation_rules: list[str]) -> None:
    """TX010: no `Command`, and no user switching, anywhere in the authority --
    but the argv classifier, which spells runner names as data, is exempt by
    name, and TX020 binds it instead."""
    rule = "TX010-the-authority-executes-nothing"
    assert rule in violation_rules
    findings = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule]
    assert all("FIXTURE" not in f.message for f in findings)
    assert _paths(rule) == {
        "crates/dwkd-authority/src/escalate.rs",
        "crates/dwkd-authority/src/signal.rs",
        "crates/dwkd-authority/src/resource/exec/run.rs",
    }, sorted(_paths(rule))
    signal = {line for p, line, _ in _findings(rule) if p.endswith("signal.rs")}
    assert signal == {5, 10, 13}, sorted(signal)


# --- M4d: process execution (ADR-0045) --------------------------------------


def _findings(rule: str) -> list[tuple[str, int, str]]:
    return sorted(
        (f.path, f.line, f.message) for f in check_text(load(VIOLATIONS, RULES)) if f.rule == rule
    )


def test_the_executable_module_runs_nothing(violation_rules: list[str]) -> None:
    """TX020: `Command`, `spawn` or a raw exec anywhere in the authority's
    executable module is a finding -- including the argv classifier, which
    TX010 exempts for the runner names it spells."""
    rule = "TX020-the-authority-resolves-an-executable-and-runs-nothing"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/dwkd-authority/src/resource/exec/run.rs",
        "crates/dwkd-authority/src/resource/exec/argv.rs",
    }, sorted(_paths(rule))
    assert all("FIXTURE" not in m for _, _, m in _findings(rule))


def test_the_broker_starts_a_process_only_in_its_launch_module(
    violation_rules: list[str],
) -> None:
    """TX021: `Command` anywhere in the broker but `process/launch.rs` is a
    finding; the fixture's `launch.rs`, which spawns the helper, is not."""
    rule = "TX021-the-broker-starts-a-process-in-one-place"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/dwkd-broker/src/dispatch.rs",
        "crates/dwkd-broker/src/process/shell.rs",
    }, sorted(_paths(rule))


def test_no_shell_no_pre_exec_no_raw_exec_no_inherited_environment(
    violation_rules: list[str],
) -> None:
    """TX022: a shell literal, `pre_exec`, `libc`, a hand-rolled `fork`, an
    exec through `/proc/self/fd/<n>` and an inherited environment are each
    findings, line by line; `clone()` and the `use nix as _;` beside them are
    not, and neither is the doc comment that names them all."""
    rule = "TX022-no-shell-no-pre-exec-no-raw-exec-no-inherited-environment"
    assert rule in violation_rules
    shell = "crates/dwkd-broker/src/process/shell.rs"
    findings = [(p, line, m) for p, line, m in _findings(rule) if p == shell]
    lines = {line for _, line, _ in findings}
    assert lines == {8, 13, 17, 21, 25}, sorted(lines)
    texts = " ".join(m for _, _, m in findings)
    for needle in ("/bin/sh", "pre_exec", "libc", "/proc/self/fd/", "envs"):
        assert needle in texts, needle
    # D11 hardening's TX051 fixture names `libc` outside the filter module too,
    # and M5d.3's TX056 fixture a shell beside the secret plan's one word.
    second_filter = "crates/dwkd-broker/src/http/second_filter.rs"
    stdin_plan = "crates/dwkd-broker/src/sandbox/workload_secret_plan.rs"
    assert _paths(rule) == {
        "crates/dwkd-broker/src/dispatch.rs",
        shell,
        second_filter,
        stdin_plan,
    }, sorted(_paths(rule))


def test_only_the_launch_helper_executes(violation_rules: list[str]) -> None:
    """TX023: `execveat` outside the launch helper is a finding; the
    fixture's `process/helper.rs`, which calls it, is not. Where `nix` may be
    named at all is TX043's since ADR-0049."""
    rule = "TX023-only-the-launch-helper-executes"
    assert rule in violation_rules
    findings = _findings(rule)
    assert {(p, line) for p, line, _ in findings} == {
        ("crates/dwkd-broker/src/process/shell.rs", 29),
    }
    texts = " ".join(m for _, _, m in findings)
    assert "execveat" in texts


def test_nix_is_named_only_by_the_launch_helper_and_the_peer_readers(
    violation_rules: list[str],
) -> None:
    """TX043 (ADR-0049): `nix` in the authority outside `server/peer.rs`, or
    in the broker outside `peer.rs` and the launch helper, is a finding.
    The fixture's `server/peer.rs`, `peer.rs` and `process/helper.rs` name it
    and are NOT findings, which proves the exemptions name those files; a
    `use nix as _;` acknowledgement is not a finding either. M6.3.2
    (ADR-0083): the signal thread's `server/signals.rs` names it and is not a
    finding; a signal mask in `server/signal_elsewhere.rs` is."""
    rule = "TX043-nix-only-in-the-launch-helper-and-the-peer-readers"
    assert rule in violation_rules
    findings = _findings(rule)
    assert {(p, line) for p, line, _ in findings} == {
        ("crates/dwkd-authority/src/peer_elsewhere.rs", 7),
        ("crates/dwkd-authority/src/server/signal_elsewhere.rs", 5),
        ("crates/dwkd-authority/src/server/signal_elsewhere.rs", 6),
        ("crates/dwkd-broker/src/process/shell.rs", 29),
    }, findings
    assert all("as _" not in m for _, _, m in findings)


def test_the_operator_stop_is_taken_in_one_place(violation_rules: list[str]) -> None:
    """TX075 (M6.3.2, ADR-0083): a signal mask or wait outside the signal
    thread's file is a finding, whatever crate it comes from; the fixture's
    `server/signals.rs`, which blocks the signals, is not -- the exemption
    names that one file."""
    rule = "TX075-the-operator-stop-is-taken-in-one-place"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/signal_elsewhere.rs", 5),
        ("crates/dwkd-authority/src/server/signal_elsewhere.rs", 7),
    }


def test_the_signal_thread_touches_no_authority_state(violation_rules: list[str]) -> None:
    """TX076 (M6.3.2, ADR-0083): the signal thread's file naming the
    authority's state or audit, or any of `nix` but its signal mask, is a
    finding on each line that does; its comment naming them is not, nor is
    its `nix::sys::signal` line."""
    rule = "TX076-the-signal-thread-touches-no-authority-state"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/signals.rs", 6),
        ("crates/dwkd-authority/src/server/signals.rs", 9),
        ("crates/dwkd-authority/src/server/signals.rs", 10),
    }


def test_a_stored_executable_identity_is_read_in_one_module(
    violation_rules: list[str],
) -> None:
    """TX024: naming the grammar-only reader of a stored executable identity
    outside `state/scopes.rs`, or minting an identity outside the resolver,
    is a finding; the resolver's own file and the one re-reader are not."""
    rule = "TX024-an-executable-identity-is-minted-by-the-resolver"
    assert rule in violation_rules
    assert [(p, line) for p, line, _ in _findings(rule)] == [
        # M5d.1 (ADR-0052 §2): an image identity minted outside the ledger.
        ("crates/dwkd-authority/src/state/image_exec.rs", 5),
        ("crates/dwkd-authority/src/state/stored_exec.rs", 6),
        ("crates/dwkd-authority/src/state/stored_exec.rs", 13),
    ]


def test_the_m4d_exemptions_name_files_not_directories() -> None:
    """The reviewed M4d files are exempt by name; a sibling dropped beside
    them is not reviewed by being there."""
    import tomllib

    raw = tomllib.loads(RULES.read_text(encoding="utf-8"))
    for rule in raw["text_rules"]:
        for exempt in rule.get("exempt_paths", []):
            if "/process/" in exempt or "/resource/exec/" in exempt:
                assert exempt.endswith(".rs"), (rule["id"], exempt)


def test_the_m5a_boundaries_each_catch_their_violation(violation_rules: list[str]) -> None:
    """M5a (ADR-0047): the sandbox plan spells no weakening, the probe
    reaches nothing, the profile is data, no public path names the
    environment API, and no runtime flag crosses the private wire -- each
    rule firing on exactly its fixture, and the reviewed probe-digest file
    staying exempt from TX018."""
    expected = {
        "TX032-the-sandbox-plan-spells-no-weakening": {"crates/dwkd-broker/src/sandbox/plan.rs"},
        "TX033-the-probe-reports-and-reaches-nothing": {"crates/dwk-sandbox-probe/src/linux.rs"},
        "TX034-the-sandbox-profile-is-data": {"crates/dwk-sandbox-profile/src/lib.rs"},
        # M5c (ADR-0050) extends TX035 to the net.http evidence's exception
        # list; its fixture is the second file the rule catches.
        "TX035-no-public-path-reaches-an-execution-environment": {
            "crates/dwkd-authority/src/server/sandbox_route.rs",
            "crates/dwkd-authority/src/server/net_evidence_route.rs",
            # M5d.1 (ADR-0052 §2): the workload API is in-process too.
            "crates/dwkd-authority/src/server/workload_route.rs",
        },
        # M5c (ADR-0050) extends TX036 to the net.http hop; its fixture is the
        # second file the rule catches.
        "TX036-no-runtime-flag-crosses-the-private-wire": {
            "crates/dwk-proto/src/brokerp/sandbox_flags.rs",
            "crates/dwk-proto/src/brokerp/http_flags.rs",
            # M5d.1 (ADR-0052 §3): a workload's run carries no flag either.
            "crates/dwk-proto/src/brokerp/workload_flags.rs",
        },
    }
    for rule, paths in expected.items():
        assert rule in violation_rules, rule
        assert _paths(rule) == paths, (rule, sorted(_paths(rule)))
    # Every banned spelling in the fixture plan is caught, line by line.
    plan_lines = {
        line for _path, line, _message in _findings("TX032-the-sandbox-plan-spells-no-weakening")
    }
    assert len(plan_lines) >= 4, sorted(plan_lines)


def test_the_m5b_boundaries_each_catch_their_violation(violation_rules: list[str]) -> None:
    """M5b (ADR-0048): the broker dials only from the tunnel, the egress path
    terminates no TLS and injects nothing, the relay is a byte pump, only the
    setup holds a capability and its plan spells no other weakening, and no
    ambient proxy setting reaches an environment -- each rule firing on
    exactly its fixture."""
    expected = {
        "TX037-the-broker-dials-only-from-the-tunnel": {"crates/dwkd-broker/src/dial_elsewhere.rs"},
        "TX038-the-egress-path-terminates-no-tls-and-injects-nothing": {
            "crates/dwkd-broker/src/egress/tls.rs"
        },
        "TX039-the-relay-is-a-byte-pump": {"crates/dwk-sandbox-relay/src/linux.rs"},
        # M5a's weakened plan fixture adds a capability too: TX040 catches it
        # as well as TX032.
        "TX040-only-the-setup-holds-a-capability": {
            "crates/dwkd-broker/src/sandbox/cap.rs",
            "crates/dwkd-broker/src/sandbox/plan.rs",
        },
        "TX041-the-relay-plan-spells-no-other-weakening": {
            "crates/dwkd-broker/src/sandbox/relay_plan.rs"
        },
        "TX042-no-ambient-proxy-setting-reaches-an-environment": {
            "crates/dwkd-broker/src/egress/ambient.rs"
        },
    }
    for rule, paths in expected.items():
        assert rule in violation_rules, rule
        assert _paths(rule) == paths, (rule, sorted(_paths(rule)))
    # The relay plan's second capability, its privilege and the host network
    # are each caught; the egress grant's resolver and exceptions too.
    assert len(_findings("TX041-the-relay-plan-spells-no-other-weakening")) >= 3
    assert len(_findings("TX036-no-runtime-flag-crosses-the-private-wire")) >= 4


def test_the_m5b_exemptions_name_files_not_directories() -> None:
    """The reviewed egress files are exempt by name: a sibling dropped into
    `egress/` is not reviewed by being there."""
    import tomllib

    raw = tomllib.loads(RULES.read_text(encoding="utf-8"))
    for rule in raw["text_rules"]:
        for exempt in rule.get("exempt_paths", []):
            if "/egress" in exempt or "relay_plan" in exempt:
                assert exempt.endswith(".rs"), (rule["id"], exempt)


def test_the_m5c_boundaries_each_catch_their_violation(violation_rules: list[str]) -> None:
    """M5c (ADR-0050): TLS and HTTP crates only in the broker's HTTPS client,
    a credential header composed in one place, no ambient setting or held
    state in the client, no outbound socket or resolution in the authority,
    one address guard, and no client configuration on the private wire --
    each rule firing on exactly its fixture."""
    expected = {
        "TX044-tls-and-http-crates-only-in-the-brokers-https-client": {
            "crates/dwkd-authority/src/net_client.rs",
            "crates/dwkd-broker/src/fetch.rs",
            # M5b's TLS-terminating proxy fixture names a TLS crate too.
            "crates/dwkd-broker/src/egress/tls.rs",
        },
        "TX045-a-credential-header-is-composed-in-one-place": {
            "crates/dwkd-broker/src/http/shortcut.rs",
            # M5b's injecting proxy fixture writes a credential header too.
            "crates/dwkd-broker/src/egress/tls.rs",
        },
        "TX046-the-https-client-reads-no-ambient-setting-and-holds-nothing": {
            "crates/dwkd-broker/src/http/ambient.rs",
            # Exempt from TX013 and TX044 by name, and caught here.
            "crates/dwkd-broker/src/http/tls.rs",
        },
        "TX047-the-authority-opens-no-outbound-socket-and-resolves-no-name": {
            "crates/dwkd-authority/src/net_client.rs",
            # The TCP listener of TX009's fixture is an authority socket too.
            "crates/dwkd-authority/src/server/mod.rs",
        },
        "TX048-one-address-guard": {"crates/dwkd-authority/src/policy/private_ranges.rs"},
        # M5c D11: the exchange worker is started by the HTTPS client alone.
        "TX049-the-exchange-worker-is-started-only-by-the-https-client": {
            "crates/dwkd-broker/src/exchange/start_worker.rs"
        },
    }
    for rule, paths in expected.items():
        assert rule in violation_rules, rule
        assert _paths(rule) == paths, (rule, sorted(_paths(rule)))
    # Each ambient setting, each address-table form and each client knob on
    # the private wire is caught on its own line.
    ambient = {
        line
        for path, line, _ in _findings(
            "TX046-the-https-client-reads-no-ambient-setting-and-holds-nothing"
        )
        if path.endswith("http/ambient.rs")
    }
    assert ambient == {5, 6, 7, 8}, sorted(ambient)
    assert {line for _, line, _ in _findings("TX048-one-address-guard")} == {5, 8, 9}
    http_flags = {
        line
        for path, line, _ in _findings("TX036-no-runtime-flag-crosses-the-private-wire")
        if path.endswith("brokerp/http_flags.rs")
    }
    assert http_flags == {6, 7, 8, 9}, sorted(http_flags)


def test_the_m5d_boundaries_each_catch_their_violation(violation_rules: list[str]) -> None:
    """M5d.1 (ADR-0052 §15): the workload's command line spells no
    weakening, a workload carries no flag, user or variable on the private
    wire, and no public path names the workload API -- each rule firing on
    exactly its fixture, every banned word on its own line."""
    rule = "TX050-the-workload-plan-spells-no-weakening"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-broker/src/sandbox/workload_plan.rs"}
    # Root, privilege, a variable from the caller, a terminal -- and
    # (M5d.2) the variable's word itself, a launcher that is not the probe,
    # and an obligation's variable spelled on the command line.
    assert {line for _, line, _ in _findings(rule)} == {8, 9, 10, 11, 12, 14, 15}
    workload_flags = {
        line
        for path, line, _ in _findings("TX036-no-runtime-flag-crosses-the-private-wire")
        if path.endswith("brokerp/workload_flags.rs")
    }
    # M5d.2: a launcher, and the obligation's variables, too.
    assert workload_flags == {5, 6, 7, 8, 9, 10, 11}, sorted(workload_flags)
    route = {
        line
        for path, line, _ in _findings("TX035-no-public-path-reaches-an-execution-environment")
        if path.endswith("server/workload_route.rs")
    }
    # M5d.2: the private start's name is the broker link's alone, too.
    assert route == {3, 4, 7}, sorted(route)


def test_the_secret_plan_alone_attaches_standard_input(violation_rules: list[str]) -> None:
    """M5d.3 (ADR-0052 §7): the word that attaches the runtime client's
    standard input is the secret plan's alone, long or short, alone or
    combined; and the secret plan spells nothing else the ordinary one may
    not -- each rule firing on exactly its fixture, on every banned line."""
    rule = "TX055-only-the-secret-plan-attaches-standard-input"
    assert rule in violation_rules
    stdin = "crates/dwkd-broker/src/sandbox/environment_stdin.rs"
    # TX050's own fixture attaches a terminal and stdin (`-it`): caught here too.
    ordinary = "crates/dwkd-broker/src/sandbox/workload_plan.rs"
    assert _paths(rule) == {stdin, ordinary}
    assert {line for path, line, _ in _findings(rule) if path == stdin} == {6, 7, 8}
    assert {line for path, line, _ in _findings(rule) if path == ordinary} == {12}
    rule = "TX056-the-secret-plan-spells-no-other-weakening"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-broker/src/sandbox/workload_secret_plan.rs"}
    # Root, a variable option and its word, its short spelling, a shell --
    # never the one word the plan exists to spell (line 6).
    assert {line for _, line, _ in _findings(rule)} == {8, 9, 10, 11, 13}


def test_the_m5d4_boundaries_each_catch_their_violation(violation_rules: list[str]) -> None:
    """M5d.4 (ADR-0052 §§6, 10): the authority's workspace code repairs
    nothing, the contract's modes are spelled once, and the unverified
    workspace is acknowledged in one place per daemon -- each rule firing on
    exactly its fixture, on every banned line, and never on a comment."""
    rule = "TX057-the-workspace-contract-repairs-nothing"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/state/workspace_repair.rs"}
    # A mode, an owner and a mount -- not the comment naming chmod (line 6).
    assert {line for _, line, _ in _findings(rule)} == {3, 4, 5}
    rule = "TX058-the-workspace-modes-are-spelled-once"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-broker/src/sandbox/workspace_mode.rs"}
    assert {line for _, line, _ in _findings(rule)} == {2, 4, 5}
    rule = "TX059-the-unverified-workspace-is-acknowledged-in-one-place"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-broker/src/sandbox/waiver.rs", 3),
        ("crates/dwkd-authority/src/server/waiver.rs", 3),
    }


def test_the_hygiene_profiles_have_no_switch(violation_rules: list[str]) -> None:
    """ADR-0054 and ADR-0055, accepted 2026-11-11: npm's and pip's profiles
    are the obligation itself, so the evidence-only option that once switched
    them on is gone -- the fixture's setter call, its parse of a name and its
    spelling of the option are each caught, and the comment naming them is
    not."""
    rule = "TX060-the-hygiene-profiles-have-no-switch"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/server/profile_switch.rs"}
    assert {line for _, line, _ in _findings(rule)} == {3, 7, 10}


def test_the_runtime_endpoint_receives_no_descriptor(violation_rules: list[str]) -> None:
    """F-18 (ADR-0063, Proposed): the runtime's DWKP endpoint reads bytes; a
    way to receive a descriptor -- `recvmsg`, an ancillary buffer, an owned
    control message, `SCM_RIGHTS` -- in the server is caught on every line, and
    the doc comment naming the terminal it would let through is not."""
    rule = "TX061-the-runtime-endpoint-receives-no-descriptor"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/server/descriptor_receive.rs"}
    assert {line for _, line, _ in _findings(rule)} == {4, 5, 6, 7}


def test_the_runtime_path_selects_no_origin_and_records_no_approval(
    violation_rules: list[str],
) -> None:
    """F-18 (ADR-0063, Proposed): an attended origin, or an insert into an
    approval record, in the runtime's state or server path is caught; the
    production `Origin::Api` and `Origin::parse` are not."""
    rule = "TX062-the-runtime-path-selects-no-origin-and-records-no-approval"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/state/origin_select.rs"}
    assert {line for _, line, _ in _findings(rule)} == {5, 8}


def test_the_runtime_endpoint_takes_its_subject_from_the_kernel(
    violation_rules: list[str],
) -> None:
    """F-18 (ADR-0063, Proposed): in the server a subject is made only as
    `unix_uid(peer.uid)`, from the kernel's report; one made from anything
    else is caught."""
    rule = "TX063-the-runtime-endpoint-takes-its-subject-from-the-kernel"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/server/subject_claim.rs"}
    assert {line for _, line, _ in _findings(rule)} == {5}


def test_the_approver_endpoint_reaches_only_the_approver_protocol(
    violation_rules: list[str],
) -> None:
    """M6.3 (ADR-0081), TX065's successor under ADR-0067 §7: in the approver
    endpoint, a DWKP decode, a dispatch and a level of its own are caught on
    every line; the fixture's doc comment naming them is not. (Before M6.3
    the rule caught any read, write or decode at all: the endpoint held no
    operation.)"""
    rule = "TX065-the-approver-endpoint-reaches-only-the-approver-protocol"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/server/approver.rs"}
    assert {line for _, line, _ in _findings(rule)} == {5, 6, 7}


def test_only_the_worker_reaches_the_approver_operations(violation_rules: list[str]) -> None:
    """M6.3 (ADR-0081): a server path other than the worker naming
    `serve_approver` is caught; the comment naming it is not."""
    rule = "TX069-only-the-worker-reaches-the-approver-operations"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/approver_shortcut.rs", 6)
    }


def test_only_the_approver_endpoint_names_an_approver(violation_rules: list[str]) -> None:
    """M6.3 (ADR-0081): an approver made outside the endpoint -- from any uid
    a caller holds -- is caught; the comment naming the constructor is not."""
    rule = "TX070-only-the-approver-endpoint-names-an-approver"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/approver_shortcut.rs", 6),
        # M6.3.1 (ADR-0082): a revoker taken from a field of a request.
        ("crates/dwkd-authority/src/server/revoke_shortcut.rs", 5),
    }


def test_only_the_start_up_attaches_the_operators_approvers(
    violation_rules: list[str],
) -> None:
    """M6.3 (ADR-0081): the state layer attaching an approver set of its own
    is caught; the comment naming the attachment is not."""
    rule = "TX071-only-the-start-up-attaches-the-operators-approvers"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/approver_attach.rs", 4)
    }


def test_history_is_never_read_as_authority(violation_rules: list[str]) -> None:
    """F-18 (ADR-0063, Proposed): only the schema and the single-principal
    adoption name `ownership_observation`; a decision that reads it -- the
    fixture makes a session's last observed subject its owner -- is caught,
    and its doc comment is not."""
    rule = "TX064-history-is-never-read-as-authority"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/state/history_grant.rs"}
    assert {line for _, line, _ in _findings(rule)} == {4}


def test_the_approval_binding_grants_nothing(violation_rules: list[str]) -> None:
    """M6.1 (ADR-0079): the binding module reads, encodes and
    hashes. An allowance, a store write, a permit check, a reach into the
    broker or a protocol message in it is caught on every line; the
    fixture's doc comment naming them is not."""
    rule = "TX066-the-approval-binding-grants-nothing"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/dwkd-authority/src/state/binding.rs"}
    assert {line for _, line, _ in _findings(rule)} == {5, 6, 7, 8, 9}


def test_only_the_state_layer_names_the_approval_binding(violation_rules: list[str]) -> None:
    """M6.1 (ADR-0079): the DWKP server building a binding from a
    request, or the runtime spelling the binding's schema, is caught; the
    comments naming them are not."""
    rule = "TX067-only-the-state-layer-names-the-approval-binding"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/dwkd-authority/src/server/binding_shortcut.rs",
        "runtime/src/direwolf/binding_claim.py",
    }
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/binding_shortcut.rs", 4),
        ("crates/dwkd-authority/src/server/binding_shortcut.rs", 5),
        ("runtime/src/direwolf/binding_claim.py", 3),
    }


def test_only_the_registry_writes_approvals_and_nothing_reaches_its_decision(
    violation_rules: list[str],
) -> None:
    """M6.2 (ADR-0080): the CLI deciding an approval, attaching an approver
    set or reaching the set past its attachment, and the runtime resetting a
    spent approval or forging a use, are caught on every line; the comments
    naming them are not."""
    rule = "TX068-only-the-registry-writes-approvals-and-nothing-reaches-its-decision"
    assert rule in violation_rules
    assert _paths(rule) == {
        "crates/direwolf-cli/src/approve.rs",
        "runtime/src/direwolf/approval_reset.py",
        # M6.3.1 (ADR-0082): the server ending an approval itself.
        "crates/dwkd-authority/src/server/revoke_shortcut.rs",
    }
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/direwolf-cli/src/approve.rs", 4),
        ("crates/direwolf-cli/src/approve.rs", 5),
        ("crates/direwolf-cli/src/approve.rs", 6),
        ("runtime/src/direwolf/approval_reset.py", 3),
        ("runtime/src/direwolf/approval_reset.py", 4),
        ("crates/dwkd-authority/src/server/revoke_shortcut.rs", 6),
    }


def test_only_the_registry_records_a_runs_repetition_fault(violation_rules: list[str]) -> None:
    """M6.3.1 (ADR-0082): a fault recorded, or erased, outside the registry's
    gated third denial is caught on every line; the comment naming the write
    is not."""
    rule = "TX072-only-the-registry-records-a-runs-repetition-fault"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/fault_shortcut.rs", 5),
        ("crates/dwkd-authority/src/state/fault_shortcut.rs", 6),
    }


def test_only_the_approver_protocol_reaches_a_revocation(violation_rules: list[str]) -> None:
    """M6.3.1 (ADR-0082): the server reaching the production revocation past
    the registry, and the runtime making an `approver.revoke` of its own, are
    caught; the comments naming them are not."""
    rule = "TX073-only-the-approver-protocol-reaches-a-revocation"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/revoke_shortcut.rs", 5),
        ("runtime/src/direwolf/revoke_request.py", 3),
    }


def test_the_fatigue_bounds_are_the_registrys_own(violation_rules: list[str]) -> None:
    """M6.3.1 (ADR-0082): a fatigue bound redefined outside the registry, and
    a variable named to switch one, are caught; the comment is not."""
    rule = "TX074-the-fatigue-bounds-are-the-registrys-own"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/rate_override.rs", 4),
        ("crates/dwkd-authority/src/server/rate_override.rs", 5),
    }


def test_only_the_registry_writes_standing_grants(violation_rules: list[str]) -> None:
    """M6.4 (ADR-0084): a grant reopened, and a use refunded, outside the
    registry are caught; the comment naming the write is not."""
    rule = "TX077-only-the-registry-writes-standing-grants"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/grant_shortcut.rs", 4),
        ("crates/dwkd-authority/src/state/grant_shortcut.rs", 5),
    }


def test_a_grant_cover_is_made_in_test_builds_alone(violation_rules: list[str]) -> None:
    """M6.4 (ADR-0084): a cover made, and a context said to hold one, in the
    server are caught; the comment naming the constructor is not."""
    rule = "TX078-a-grant-cover-is-made-in-test-builds-alone"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/grant_cover.rs", 4),
        ("crates/dwkd-authority/src/server/grant_cover.rs", 5),
    }


def test_no_presence_is_verified_outside_the_test_fixture(violation_rules: list[str]) -> None:
    """M6.4 (ADR-0084): a creation vouched for outside the test-only fixture
    is caught; the comment naming the fixture is not."""
    rule = "TX079-no-presence-is-verified-outside-the-test-fixture"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/presence_claim.rs", 4),
    }


def test_only_the_approver_protocol_reaches_a_grant_operation(
    violation_rules: list[str],
) -> None:
    """M6.4 (ADR-0084): the server revoking a grant past the registry, and the
    runtime asking for one itself, are caught; the comment is not."""
    rule = "TX080-only-the-approver-protocol-reaches-a-grant-operation"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/grant_revoke_shortcut.rs", 4),
        ("runtime/src/direwolf/grant_request.py", 3),
    }


def test_only_the_ledger_writes_budgets(violation_rules: list[str]) -> None:
    """M6.5 (ADR-0085): a spend forgotten, and a spend's record removed,
    outside the ledger are caught -- and (M6.5.1) capture capacity refunded,
    and the broker giving an allowance back; the comments naming the writes
    are not."""
    rule = "TX081-only-the-ledger-writes-budgets"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/budget_refill.rs", 4),
        ("crates/dwkd-authority/src/state/budget_refill.rs", 5),
        ("crates/dwkd-authority/src/state/output_refund.rs", 4),
        ("crates/dwkd-broker/src/egress/allowance_refund.rs", 4),
    }


def test_the_budget_hierarchy_is_test_builds_alone(violation_rules: list[str]) -> None:
    """M6.5 (ADR-0085): a child's budget reserved by the server is caught;
    the comment naming the reservation is not."""
    rule = "TX082-the-budget-hierarchy-is-test-builds-alone"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/server/child_budget.rs", 4),
    }


def test_only_admission_and_the_routes_reach_the_ledger(violation_rules: list[str]) -> None:
    """M6.5 (ADR-0085): a root allocated past the admission, and the ceiling
    imported by a path with no intent, are caught; the comment is not."""
    rule = "TX083-only-admission-and-the-routes-reach-the-ledger"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/budget_topup.rs", 4),
        ("crates/dwkd-authority/src/state/budget_topup.rs", 5),
        ("crates/dwkd-authority/src/state/environment_topup.rs", 5),
    }


def test_only_the_preparation_records_an_environments_allowance(
    violation_rules: list[str],
) -> None:
    """M6.5.1 (ADR-0085): an environment's allowance widened outside its
    preparation is caught; the comment naming the column is not."""
    rule = "TX084-only-the-preparation-records-an-environments-allowance"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/environment_topup.rs", 6),
    }


def test_the_host_floor_passes_in_test_builds_alone(violation_rules: list[str]) -> None:
    """M6.6 (ADR-0086): a passed floor produced outside the fixture is
    caught; the comment naming it is not."""
    rule = "TX085-the-host-floor-passes-in-test-builds-alone"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/host_pass.rs", 4),
    }


def test_only_the_host_floor_asks_whether_an_assurance_is_available(
    violation_rules: list[str],
) -> None:
    """M6.6 (ADR-0086): a route asking the availability decision itself is
    caught; the comment is not."""
    rule = "TX086-only-the-host-floor-asks-whether-an-assurance-is-available"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/assurance_shortcut.rs", 4),
    }


def test_the_host_route_spends_no_approval_grant_or_budget(violation_rules: list[str]) -> None:
    """M6.6 (ADR-0086): the host route considering an approval is caught;
    the comment is not."""
    rule = "TX087-the-host-route-spends-no-approval-grant-or-budget"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/process.rs", 4),
    }


def test_the_sandboxed_route_never_reaches_the_host_route(violation_rules: list[str]) -> None:
    """M6.6 (ADR-0086): a sandboxed launch falling back to the host route is
    caught; the comment is not."""
    rule = "TX088-the-sandboxed-route-never-reaches-the-host-route"
    assert rule in violation_rules
    assert {(path, line) for path, line, _ in _findings(rule)} == {
        ("crates/dwkd-authority/src/state/workload_route.rs", 4),
    }


def test_the_server_seam_is_named_only_by_the_server(violation_rules: list[str]) -> None:
    """M5d.2 (ADR-0052 §17): `serve_authority` and `Served::operate` -- the
    evidence's door -- are named by the server module alone; the CLI fixture
    naming them is caught on every line."""
    rule = "TX054-the-server-seam-is-named-only-by-the-server"
    assert rule in violation_rules
    assert _paths(rule) == {"crates/direwolf-cli/src/seam.rs"}
    assert {line for _, line, _ in _findings(rule)} == {3, 4, 5}


def test_the_operator_sandbox_is_attached_in_one_place(violation_rules: list[str]) -> None:
    """M5d.2 (ADR-0052 §2a): only `server/sandbox.rs` attaches the operator's
    execution environment; the server naming the attachment or the
    configuration anywhere else is a finding -- and the lifecycle itself is
    still TX035's, wherever it is named."""
    rule = "TX053-the-operator-sandbox-is-attached-in-one-place"
    assert rule in violation_rules
    assert [(p, line) for p, line, _ in _findings(rule)] == [
        ("crates/dwkd-authority/src/server/sandbox_attach.rs", 3),
        ("crates/dwkd-authority/src/server/sandbox_attach.rs", 4),
    ]


SERVER = REPO_ROOT / "crates" / "dwkd-authority" / "src" / "server"


def _unix_only_server_items(mod_rs: str) -> tuple[set[str], set[str]]:
    """The items `server/mod.rs` defines only under a Unix or Linux `cfg`,
    and the submodules it declares on every target."""
    gated: set[str] = set()
    everywhere: set[str] = set()
    pending = False
    for line in mod_rs.splitlines():
        text = line.strip()
        if text.startswith("#[cfg(") and ("unix" in text or "linux" in text) and "not(" not in text:
            pending = True
            continue
        if text.startswith(("//", "#[")) or not text:
            continue
        item = re.match(
            r"(?:pub(?:\([a-z]+\))?\s+)?(?:mod|fn|struct|enum|const|static|type)\s+(\w+)", text
        )
        if item:
            name = item.group(1)
            if pending:
                gated.add(name)
            elif text.startswith(("mod ", "pub mod ", "pub(crate) mod ")) and text.endswith(";"):
                everywhere.add(name)
        pending = False
    return gated, everywhere


def _names_from_super(source: str) -> set[str]:
    """What a submodule takes from `super`: `super::x` paths and the names in
    `use super::{...}`."""
    code = "\n".join(line for line in source.splitlines() if not line.strip().startswith("//"))
    names = set(re.findall(r"\bsuper::(\w+)", code))
    for group in re.findall(r"\buse\s+super::\{([^}]*)\}", code):
        names.update(n.strip().split(" ")[0] for n in group.split(",") if n.strip())
    return names


def test_a_server_module_built_everywhere_names_nothing_unix_only() -> None:
    """M5d.2's hosted Windows failure: `server/sandbox.rs` was declared on
    every target but imported `log`, which the server defines only for Unix
    (E0432 on windows-latest). The DWKP server is Unix-only and refuses
    elsewhere; a submodule declared without a platform gate must name none of
    the Unix-only items beside it, or it breaks the reduced-assurance Windows
    build. Hygiene for a Linux host that cannot build Windows; hosted Windows
    CI is the evidence."""
    gated, everywhere = _unix_only_server_items((SERVER / "mod.rs").read_text(encoding="utf-8"))
    assert {"log", "start", "socket", "worker"} <= gated, sorted(gated)
    assert "sandbox" in gated, "server/sandbox.rs attaches only within the Unix start-up"
    for module in sorted(everywhere):
        path = SERVER / f"{module}.rs"
        if not path.exists():
            path = SERVER / module / "mod.rs"
        named = _names_from_super(path.read_text(encoding="utf-8")) & gated
        assert not named, f"server/{module} is built on every target but names {sorted(named)}"


def test_the_d11_hardening_boundary_catches_its_violation(violation_rules: list[str]) -> None:
    """D11 hardening (ADR-0053 §15): the exchange worker's syscall filter is
    one module -- a second program, raw `libc` or a seccomp constant
    anywhere else is a finding, each on its own line; a comment or a
    `use … as _;` acknowledgement is not."""
    rule = "TX051-the-exchange-workers-syscall-filter-is-one-module"
    assert rule in violation_rules
    second_filter = "crates/dwkd-broker/src/http/second_filter.rs"
    # TX022's shell fixture names raw `libc` too, which TX051 forbids
    # everywhere but the filter module.
    assert _paths(rule) == {second_filter, "crates/dwkd-broker/src/process/shell.rs"}
    assert {line for path, line, _ in _findings(rule) if path == second_filter} == {4, 7, 8, 9}
    # The filter module's own exemptions are bounded: constants and attempts,
    # never a `libc` call or a process started.
    bound = "TX052-the-filter-module-only-names-constants-and-attempts"
    assert bound in violation_rules
    assert _paths(bound) == {"crates/dwkd-broker/src/http/confine.rs"}
    assert {line for _, line, _ in _findings(bound)} == {7, 8}


def test_the_m5c_exemptions_name_files_not_directories() -> None:
    """The reviewed HTTPS client's files are exempt by name: a sibling dropped
    into `http/` is not reviewed by being there, and the client dials from
    `http/connect.rs` alone. D11 hardening's filter module is exempt from the
    dial rule for one reason -- the worker's proof attempts `socket` and
    `connect` to see the filter refuse them -- and TX052 holds it to that: no
    TCP or UDP type, no address, no resolver."""
    import tomllib

    raw = tomllib.loads(RULES.read_text(encoding="utf-8"))
    for rule in raw["text_rules"]:
        for exempt in rule.get("exempt_paths", []):
            if "/http" in exempt:
                assert exempt.endswith(".rs"), (rule["id"], exempt)
    dial = next(r for r in raw["text_rules"] if r["id"].startswith("TX037-"))
    assert sorted(e for e in dial["exempt_paths"] if "/http/" in e) == [
        "crates/dwkd-broker/src/http/confine.rs",
        "crates/dwkd-broker/src/http/connect.rs",
        "crates/dwkd-broker/src/http/tests.rs",
    ]
    bound = next(r for r in raw["text_rules"] if r["id"].startswith("TX052-"))
    assert bound["paths"] == ["crates/dwkd-broker/src/http/confine.rs"]
    assert bound["exempt_paths"] == []
    assert any("TcpStream" in pattern and "Ipv4Addr" in pattern for pattern in bound["patterns"])
    tls = next(r for r in raw["text_rules"] if r["id"].startswith("TX038-"))
    assert tls["exempt_paths"] == [], "the egress path stays TLS-free"


def test_a_helper_crate_shared_by_both_daemons_is_rejected(violation_rules: list[str]) -> None:
    """RS007 catches a crate that depends on the daemons. It cannot see a crate
    the daemons depend on -- "a few helpers" linked into both -- which is the
    other way the ADR-0018 split erodes. RS008 allows exactly [crates].shared,
    and RS009 keeps each shared crate a leaf so it cannot carry a bridge in."""
    assert "RS008-shared-crate-allowlist" in violation_rules
    assert "RS009-shared-crate-is-a-leaf" in violation_rules


def test_proto_findings_name_only_what_is_linked() -> None:
    """The fixture's dwk-proto dev-depends on proptest. That must not be an
    RS004 finding: dev-dependencies are never linked into the crate."""
    findings = check_crates(load(VIOLATIONS, RULES))
    proto = [f.message for f in findings if f.path == "crates/dwk-proto/Cargo.toml"]
    assert any("serde_json" in m for m in proto), proto
    assert not any("proptest" in m for m in proto), proto
    text = [f for f in check_text(load(VIOLATIONS, RULES)) if f.rule.startswith("TX002")]
    assert [f.line for f in text] == [4], "the doc comment naming std::net is not a finding"


def test_an_edit_to_an_accepted_adr_is_detected(violation_rules: list[str]) -> None:
    """ADRs are the record of what was decided and why. An appended note changes
    that record; it happened once, during M2, to ADR-0019, and no gate caught
    it. The digest manifest is the tripwire for that; the gate is the history
    anchor, which `tools/dwcheck/tests/test_checks.py` covers, because proving
    it needs a repository with a history rather than a fixture directory."""
    assert "ADR001-accepted-adr-modified" in violation_rules


def test_every_accepted_adr_in_this_repository_matches_its_recorded_digest() -> None:
    """The positive case: this repository's own ADRs are unmodified."""
    assert check_adr(load(REPO_ROOT, RULES)) == []


def test_every_accepted_adr_matches_the_revision_that_accepted_it() -> None:
    """The control, on this repository. Skipped where the history is not there
    to check -- a shallow CI checkout, or an unpacked release -- because a
    weaker anchor reported as a pass is the failure this whole check removes.
    The `architecture` CI job checks out at full depth and passes
    `--require-adr-history`, so the skip cannot hide a regression there."""
    findings = check_adr_history(load(REPO_ROOT, RULES), require_history=True)
    if [f.rule for f in findings] == ["ADR007-adr-history-unavailable"]:
        pytest.skip(findings[0].message)
    assert findings == []


def test_the_history_anchor_actually_covers_this_repositorys_adrs() -> None:
    """A check that anchors nothing passes, which is the shape every other test
    here would still be happy with: repoint `[adr].directory` at an empty path
    and ADR001-ADR007 all go quiet. So assert that history really did produce
    anchors, and that they are ADRs from this repository."""
    config = load(REPO_ROOT, RULES)
    assert config.adr.directory == "docs/adr"
    anchored, where = _accepted_content(REPO_ROOT, "HEAD", config.adr.directory)
    if not where:
        pytest.skip("no ADR history here (shallow checkout or unpacked release)")

    on_disk = {path.name for path in _immutable_adrs(config)}
    assert set(anchored) <= on_disk, sorted(set(anchored) - on_disk)
    assert len(anchored) >= 30, (
        f"only {len(anchored)} accepted ADRs are anchored to a revision; "
        f"{len(on_disk)} are accepted on disk"
    )


def test_the_required_boundary_rules_are_all_declared() -> None:
    """Deleting a rule from architecture.toml would otherwise reduce coverage
    silently: every *declared* rule is tested, so a rule that is gone is a rule
    that is no longer tested, and nothing goes red.

    Removing an entry from this list is a deliberate act with a reviewer. See
    CODEOWNERS.
    """
    required = {
        "PY001-runtime-has-no-ambient-effects",
        "PY002-no-agent-framework-imports",
        "PY003-product-code-does-not-import-the-eval-harness",
        "TX001-provider-names-confined",
        "TX002-proto-has-no-ambient-effects",
        "TX003-capability-core-has-no-ambient-effects",
        "TX004-policy-core-has-no-ambient-effects",
        "TX005-the-pure-cores-never-touch-the-store",
        "TX006-state-sql-is-static-and-the-state-layer-has-no-ambient-effects",
        "TX007-the-transport-is-an-adapter",
        "TX008-rustix-only-at-reviewed-syscall-boundaries",
        "TX009-one-listener-per-daemon",
        "TX010-the-authority-executes-nothing",
        "TX011-only-the-state-layer-reaches-the-resolver",
        "TX012-unicode-normalization-is-confined-to-the-name-checker",
        "TX013-the-broker-decides-nothing-records-nothing-and-reaches-nothing",
        "TX014-only-the-broker-link-hands-out-a-descriptor",
        "TX015-the-broker-reads-only-what-it-is-handed",
        "TX016-the-cognition-side-cannot-name-the-private-channel",
        "TX017-a-new-declaration-means-only-what-the-resolver-found",
        "TX018-the-broker-hashes-only-to-prove-a-revision",
        "TX019-the-broker-changes-names-only-inside-directories-it-holds",
        "TX032-the-sandbox-plan-spells-no-weakening",
        "TX033-the-probe-reports-and-reaches-nothing",
        "TX034-the-sandbox-profile-is-data",
        "TX035-no-public-path-reaches-an-execution-environment",
        "TX036-no-runtime-flag-crosses-the-private-wire",
        "TX037-the-broker-dials-only-from-the-tunnel",
        "TX038-the-egress-path-terminates-no-tls-and-injects-nothing",
        "TX039-the-relay-is-a-byte-pump",
        "TX040-only-the-setup-holds-a-capability",
        "TX041-the-relay-plan-spells-no-other-weakening",
        "TX042-no-ambient-proxy-setting-reaches-an-environment",
        "TX043-nix-only-in-the-launch-helper-and-the-peer-readers",
        "TX044-tls-and-http-crates-only-in-the-brokers-https-client",
        "TX045-a-credential-header-is-composed-in-one-place",
        "TX046-the-https-client-reads-no-ambient-setting-and-holds-nothing",
        "TX047-the-authority-opens-no-outbound-socket-and-resolves-no-name",
        "TX048-one-address-guard",
        "TX051-the-exchange-workers-syscall-filter-is-one-module",
        "TX052-the-filter-module-only-names-constants-and-attempts",
        "TX057-the-workspace-contract-repairs-nothing",
        "TX058-the-workspace-modes-are-spelled-once",
        "TX059-the-unverified-workspace-is-acknowledged-in-one-place",
        "TX060-the-hygiene-profiles-have-no-switch",
        "TX061-the-runtime-endpoint-receives-no-descriptor",
        "TX062-the-runtime-path-selects-no-origin-and-records-no-approval",
        "TX063-the-runtime-endpoint-takes-its-subject-from-the-kernel",
        "TX064-history-is-never-read-as-authority",
        "TX065-the-approver-endpoint-reaches-only-the-approver-protocol",
        "TX066-the-approval-binding-grants-nothing",
        "TX067-only-the-state-layer-names-the-approval-binding",
        "TX068-only-the-registry-writes-approvals-and-nothing-reaches-its-decision",
        "TX069-only-the-worker-reaches-the-approver-operations",
        "TX070-only-the-approver-endpoint-names-an-approver",
        "TX071-only-the-start-up-attaches-the-operators-approvers",
        "TX072-only-the-registry-records-a-runs-repetition-fault",
        "TX073-only-the-approver-protocol-reaches-a-revocation",
        "TX074-the-fatigue-bounds-are-the-registrys-own",
        "TX075-the-operator-stop-is-taken-in-one-place",
        "TX076-the-signal-thread-touches-no-authority-state",
        "TX077-only-the-registry-writes-standing-grants",
        "TX078-a-grant-cover-is-made-in-test-builds-alone",
        "TX079-no-presence-is-verified-outside-the-test-fixture",
        "TX080-only-the-approver-protocol-reaches-a-grant-operation",
        "TX081-only-the-ledger-writes-budgets",
        "TX082-the-budget-hierarchy-is-test-builds-alone",
        "TX083-only-admission-and-the-routes-reach-the-ledger",
        "TX084-only-the-preparation-records-an-environments-allowance",
        "TX085-the-host-floor-passes-in-test-builds-alone",
        "TX086-only-the-host-floor-asks-whether-an-assurance-is-available",
        "TX087-the-host-route-spends-no-approval-grant-or-budget",
        "TX088-the-sandboxed-route-never-reaches-the-host-route",
        "DEP001-no-agent-framework-dependency",
        "DEP002-runtime-has-no-transport-dependency",
        "RS001-authority-depends-on-nothing-in-tree",
        "RS002-broker-cannot-reach-authority-internals",
        "RS003-cli-holds-no-authority",
        "RS016-the-wire-contract-links-no-unicode-database",
    }
    missing = required - set(_declared_rule_ids())
    assert not missing, f"boundary rules removed from architecture.toml: {sorted(missing)}"


def test_the_authority_dependency_allowlist_is_still_declared() -> None:
    """An empty allowlist is the claim. A *deleted* allowlist is no claim."""
    config = load(REPO_ROOT, RULES)
    assert config.authority_crates == ("dwkd-authority", "dwk-proto")
    assert "dwkd-authority" in config.crates.undependable
    assert "dwkd-broker" in config.crates.undependable
    assert config.crates.shared == ("dwk-proto",)


# --- the checker's own failure modes ---------------------------------------


def test_checker_exits_nonzero_on_the_violation_fixture() -> None:
    exit_code = main(["--root", str(VIOLATIONS), "--rules", str(RULES), "all"])
    assert exit_code == 1


def test_unreadable_rules_file_is_an_error_not_a_pass(tmp_path: Path) -> None:
    """A checker that treats a missing config as "nothing to check" is worse
    than no checker: it reports success."""
    missing = tmp_path / "nope.toml"
    assert main(["--root", str(REPO_ROOT), "--rules", str(missing), "all"]) == 2


def test_unsupported_schema_version_is_an_error(tmp_path: Path) -> None:
    rules = tmp_path / "architecture.toml"
    rules.write_text("schema_version = 999\n", encoding="utf-8")
    assert main(["--root", str(REPO_ROOT), "--rules", str(rules), "all"]) == 2


def _tcb_linked_closure() -> set[str]:
    """Everything third-party reachable from the authority plane, computed from
    the lockfile independently of `dwcheck`.

    Optional edges the workspace does not enable are skipped, using the same
    reviewed list `dwcheck` uses -- see `[[authority.optional_edges]]` in
    architecture.toml for why the lockfile over-approximates. Reading the list
    rather than hard-coding it means a stale entry shows up as a disagreement
    between this and `cargo tree`, not as a silently wrong assertion.

    The two in-tree authority crates are expanded from their OWN manifests'
    normal and build sections, never from their lock entries: a lock entry
    lists dev-dependencies too, and since M3d links `dwk-proto` into the
    authority, following its lock entry would walk into `serde_json` and the
    derive stack, which test `dwk-proto` and are never linked.

    A lockfile does not record dependency kinds, so the result is the runtime
    closure AND the build-only closure together (M3d's `cc` and friends).
    Separating them is the exact gate's job, from the resolved graph.
    """
    rules = tomllib.loads((REPO_ROOT / "architecture.toml").read_text(encoding="utf-8"))
    excluded = {(e["parent"], e["child"]) for e in rules["authority"].get("optional_edges", [])}
    lock = tomllib.loads((REPO_ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    # Keyed by (name, version): a lockfile may hold two versions of a crate
    # whose dependencies differ, and one version's edges are not another's
    # (M4e: getrandom 0.2 in the authority, 0.3 elsewhere).
    versions: dict[str, list[str]] = {}
    for package in lock.get("package", []):
        versions.setdefault(str(package["name"]), []).append(str(package["version"]))

    def resolve(dependency: str) -> list[tuple[str, str]]:
        parts = dependency.split(" ")
        if len(parts) >= 2:
            return [(parts[0], parts[1])]
        return [(parts[0], version) for version in versions.get(parts[0], [])]

    edges = {
        (str(p["name"]), str(p["version"])): [
            node
            for d in p.get("dependencies", [])
            for node in resolve(str(d))
            if (str(p["name"]), node[0]) not in excluded
        ]
        for p in lock.get("package", [])
    }
    manifests = {
        "dwkd-authority": REPO_ROOT / "crates/dwkd-authority/Cargo.toml",
        "dwk-proto": REPO_ROOT / "crates/dwk-proto/Cargo.toml",
    }
    linked: set[str] = set()
    seen: set[tuple[str, str]] = set()
    for crate, manifest in manifests.items():
        declared = tomllib.loads(manifest.read_text(encoding="utf-8"))
        own = [node for node in edges if node[0] == crate]
        assert own, f"{crate} is missing from Cargo.lock"
        # Target-specific tables count: `[target.'cfg(...)'.dependencies]` is
        # how M3e declares rustix, and a closure that skipped them would miss
        # the peer-credential syscall layer entirely -- a fail-open found by
        # this very test when rustix arrived.
        tables = [declared, *declared.get("target", {}).values()]
        names = {
            name
            for table in tables
            for section in ("dependencies", "build-dependencies")
            for name in table.get(section, {})
            if name not in manifests
        }
        # The crate's own lock entry says which VERSION each name is; its
        # manifest says which names are linked (the lock entry lists
        # dev-dependencies too).
        stack = [dep for node in own for dep in edges[node] if dep[0] in names]
        while stack:
            node = stack.pop()
            if node not in seen:
                seen.add(node)
                linked.add(node[0])
                stack.extend(edges.get(node, []))
    return linked


def test_the_tcb_destined_closure_equals_the_reviewed_allowlist() -> None:
    """ADR-0019, as amended by ADR-0035 and ADR-0038.

    Until M3c this asserted the closure was EMPTY. M3c links a TOML parser, so
    the claim changes shape -- and it changes to "the closure equals the list
    somebody reviewed", not to "the authority may use dependencies".

    RS006 already fails on a crate in the closure and not in the allowlist.
    This pins the other direction: a stale allowlist entry, for a crate no
    longer linked, is also a finding. An allowlist that drifts away from
    reality stops being a review and becomes a list.
    """
    authority = tomllib.loads((REPO_ROOT / "architecture.toml").read_text(encoding="utf-8"))[
        "authority"
    ]
    runtime = set(authority["allowed_third_party"])
    build = set(authority["allowed_build_third_party"])
    assert not runtime & build, "a crate is either linked or build-only, never both"
    allowlist = runtime | build
    assert _tcb_linked_closure() == allowlist, (
        "the authority's linked closure and its reviewed allowlist disagree; "
        "adding to the closure needs a new ADR amending ADR-0019, and removing "
        "from it needs the allowlist entry removed in the same commit"
    )


def test_the_tcb_closure_has_only_the_reviewed_proc_macros_and_native_code() -> None:
    """ADR-0035 section 2 promised the policy parser arrives with "no
    serde_derive, no syn, no quote, no proc-macro2", and until M4e the whole
    closure had none. M4e changes that, and says so (ADR-0046 §25): age 0.11.5
    formats its messages through i18n-embed, whose derive and embedding macros
    bring serde, serde_derive, syn, quote and proc-macro2 -- run on the build
    machine, never linked into the binary. The assertion is now that the
    proc-macro set is EXACTLY the reviewed one: a new derive stack is a new
    decision.

    Native code is a different sentence now. Until M3c this asserted there was
    NONE, and said M3d's SQLite would arrive "with its own ADR saying so". It
    has (ADR-0039): the bundled amalgamation behind `libsqlite3-sys`, compiled
    by `cc`, and `libc` where `cpufeatures` needs it. M3e adds the syscall layer
    for peer credentials (ADR-0041): `rustix`, and `linux-raw-sys` beneath it --
    Rust, no C, but the layer that talks to the kernel directly. The assertion
    is that the native, syscall and build-executing set is EXACTLY that -- a
    second C library, a second syscall wrapper, or a second tool that runs a
    compiler, is a new decision and fails here until one is recorded.
    `#![forbid(unsafe_code)]` reaches none of it.
    """
    closure = _tcb_linked_closure()
    reviewed_proc_macro_stack = {
        "serde",
        "serde_derive",
        "syn",
        "quote",
        "proc-macro2",
        "curve25519-dalek-derive",
        "displaydoc",
        "futures-macro",
        "i18n-embed-fl",
        "i18n-embed-impl",
        "pin-project-internal",
        "proc-macro-error-attr2",
        "proc-macro-error2",
        "rust-embed-impl",
        "rustversion",
        "thiserror-impl",
        "zeroize_derive",
        "zerocopy-derive",
    }
    # A macro crate is spelled like one; the reviewed stack is named above.
    derive_like = {n for n in closure if n.endswith(("-derive", "_derive", "-macro", "-macros"))}
    derive_like |= closure & {"serde", "syn", "quote", "proc-macro2"}
    unreviewed = sorted(derive_like - reviewed_proc_macro_stack)
    assert not unreviewed, f"the authority's closure gained unreviewed macros: {unreviewed}"
    assert reviewed_proc_macro_stack <= closure, (
        "a reviewed macro left the closure: update ADR-0046"
    )
    # M4e's platform FFI: the kernel keyring (raw keyctl syscalls through
    # libc) and, on macOS, Security.framework through its -sys crates. No C
    # is compiled for either.
    ffi = {"linux-keyutils", "core-foundation-sys", "security-framework-sys"}
    assert closure & ffi == ffi, sorted(closure & ffi)
    native_or_compiler = {
        "cc",
        "libc",
        "libsqlite3-sys",
        "openssl-sys",
        "bindgen",
        "cmake",
        "pkg-config",
        "vcpkg",
        "rustix",
        "linux-raw-sys",
    }
    assert closure & native_or_compiler == {
        "cc",
        "libc",
        "libsqlite3-sys",
        "pkg-config",
        "vcpkg",
        "rustix",
        "linux-raw-sys",
    }, sorted(closure & native_or_compiler)
