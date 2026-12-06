"""Every mutation campaign's anchors are in their files exactly once.

A mutation campaign (`scripts/dw.py`, each `*_MUTATIONS` table) applies each
mutant by replacing its anchor -- a span of source text -- and refuses to
start when an anchor is not in its file exactly once. An anchor that a later
change leaves behind therefore stops its campaign before the first mutant,
and no other check notices: five of the workload campaign's anchors matched
nothing from M6.2 and M5e.5 until 2026-12-06. This test reads every table, so
a change that moves an anchor's text fails `make test` instead of a campaign
run later.

The five workload mutants re-anchored on 2026-12-06 keep the violation each
was written to show, against the code as it is now.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dw  # noqa: E402  - imported after the path is extended

TABLES = sorted(
    name
    for name, value in vars(dw).items()
    if name.endswith("_MUTATIONS") and isinstance(value, tuple)
)

# The campaigns as of 2026-12-06. A new table joins the check without a change
# here; one that disappears is noticed.
KNOWN = {
    "AGENT_MUTATIONS",
    "APPROVAL_BINDING_MUTATIONS",
    "APPROVAL_HARDENING_MUTATIONS",
    "APPROVAL_REGISTRY_MUTATIONS",
    "APPROVER_MUTATIONS",
    "APPROVER_OPERATIONS_MUTATIONS",
    "CONCURRENCY_MUTATIONS",
    "D11_MUTATIONS",
    "EGRESS_ALLOWLIST_MUTATIONS",
    "EGRESS_POLICY_MUTATIONS",
    "HYGIENE_EQUIVALENT_MUTATIONS",
    "HYGIENE_MUTATIONS",
    "IDENTITY_MUTATIONS",
    "NEIGHBOUR_MUTATIONS",
    "NET_HTTP_MUTATIONS",
    "OWNERSHIP_MUTATIONS",
    "POLICY_ANCHOR_MUTATIONS",
    "POSTURE_MUTATIONS",
    "PROXY_PEER_MUTATIONS",
    "RELEASE_MUTATIONS",
    "RESOLVER_MUTATIONS",
    "SECRET_SANDBOX_MUTATIONS",
    "SHUTDOWN_MUTATIONS",
    "STANDING_GRANT_MUTATIONS",
    "TAINT_MUTATIONS",
    "WORKLOAD_MUTATIONS",
    "WORKSPACE_MUTATIONS",
}


def test_every_known_campaign_is_read() -> None:
    assert set(TABLES) >= KNOWN, sorted(KNOWN - set(TABLES))


@pytest.mark.parametrize("table", TABLES)
def test_each_anchor_is_in_its_file_exactly_once(table: str) -> None:
    mutants = getattr(dw, table)
    assert mutants, table
    names = [mutant[0] for mutant in mutants]
    assert len(names) == len(set(names)), table
    stale = []
    for mutant in mutants:
        what, rel, old, new = mutant[:4]
        assert all(isinstance(part, str) for part in (what, rel, old, new)), (table, what)
        assert old and old != new, (table, what)
        path = REPO_ROOT / rel
        assert path.is_file(), (table, what, rel)
        count = path.read_bytes().decode("utf-8").count(old)
        if count != 1:
            stale.append(f"{what} ({rel}): {count} matches")
    assert not stale, f"{table}: {stale}"


def _workload(what: str) -> tuple[str, str, str]:
    found = [mutant for mutant in dw.WORKLOAD_MUTATIONS if mutant[0] == what]
    assert len(found) == 1, what
    _, rel, old, new = found[0]
    return rel, old, new


def test_the_reanchored_workload_mutants_keep_their_violations() -> None:
    assert len(dw.WORKLOAD_MUTATIONS) == 53
    # The capability gate dropped; policy -- met by policy itself or by an
    # approval the registry found -- kept.
    rel, old, new = _workload("the capability gate is not consulted")
    assert rel == "crates/dwkd-authority/src/state/workload.rs"
    assert "self.record.capability_satisfied()" in old
    assert "capability_satisfied" not in new
    assert "(self.record.policy_satisfied() || self.approved())" in new
    # Policy dropped, an approval with it: nothing but the capability gate
    # and the obligations decides.
    rel, old, new = _workload("policy is not consulted")
    assert rel == "crates/dwkd-authority/src/state/workload.rs"
    assert "(self.record.policy_satisfied() || self.approved())" in old
    assert "policy_satisfied" not in new and "approved" not in new
    assert "self.record.capability_satisfied()" in new and "self.obligations_enforced" in new
    # The plain hygiene launch run through the direct profile.
    rel, old, new = _workload("the broker ignores the hygiene launch")
    assert rel == "crates/dwkd-broker/src/sandbox/workload_plan.rs"
    assert old == "        WorkloadLaunch::Hygiene => LAUNCH_HYGIENE,\n"
    assert new == "        WorkloadLaunch::Hygiene => LAUNCH_DIRECT,\n"
    # The launcher sets none of the variables its profile names, the hygiene
    # ones among them.
    rel, old, new = _workload("the launcher sets none of the obligation's variables")
    assert rel == "crates/dwk-sandbox-probe/src/launch.rs"
    assert old == "    for (variable, value) in variables.set() {"
    assert new == "    for (variable, value) in variables.set().into_iter().take(0) {"
    launch = (REPO_ROOT / rel).read_text(encoding="utf-8")
    assert "Self::Hygiene | Self::Npm | Self::Pip => profile::HYGIENE_ENVIRONMENT," in launch
    # Every tool without real-tool evidence kept; npm has a profile instead.
    rel, old, new = _workload("a tool without real-tool evidence keeps the obligation")
    assert rel == "crates/dwkd-authority/src/resource/exec/hygiene.rs"
    assert old == 'const UNEVIDENCED: &[&str] = &["npx", "pnpm", "yarn", "bun", "cargo"];'
    assert new == "const UNEVIDENCED: &[&str] = &[];"
