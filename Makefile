# DireWolf developer commands.
#
# These are the documented interface.  Each target delegates to
# scripts/dw.py, which prints every command it runs; `make` is a thin,
# familiar front door and not a second source of truth.  Native Windows has no
# `make`, so contributors there run `python scripts/dw.py <task>` directly --
# the tasks are identical, and CI runs the same ones.

PY := python3
ifeq (,$(shell command -v python3 2>/dev/null))
PY := python
endif
DW := $(PY) scripts/dw.py

.DEFAULT_GOAL := help
.PHONY: help dev check test lint fmt fmt-check typecheck arch adr-history schema schema-check \
        eval eval-check eval-one capability-evidence policy-benchmark \
        authority-state-evidence filesystem-canonicalization-evidence \
        authority-transport-evidence authority-write-probe broker-fs-read-evidence \
        filesystem-operations-evidence process-broker-evidence secret-broker-evidence \
        sandbox-foundation-evidence sandbox-egress-evidence sandbox-egress-policy-mutations \
        sandbox-taint-mutations authority-ownership-mutations authority-concurrency-mutations posture-mutations \
        policy-anchor-mutations approver-identity-mutations proxy-peer-evidence \
        proxy-peer-mutations sandbox-identity-mutations egress-allowlist-mutations \
        resolver-mutations namespace-evidence approval-binding-mutations \
        approval-registry-mutations approval-registry-evidence \
        approval-registry-crash-evidence approval-registry-separation \
        approver-operations-evidence approver-production-evidence approver-operations-mutations \
        approval-hardening-evidence approval-hardening-mutations \
        authority-shutdown-evidence authority-shutdown-mutations \
        standing-grant-evidence standing-grant-crash-evidence \
        standing-grant-separation standing-grant-mutations \
        budget-ledger-evidence budget-ledger-crash-evidence \
        budget-ledger-separation budget-ledger-mutations host-execution-mutations \
        m6-adversarial-evidence m6-adversarial-mutations m6-gate-check \
        sandbox-workload-evidence \
        net-http-evidence net-http-mutations sandbox-workload-mutations sandbox-secret-evidence \
        sandbox-secret-mutations sandbox-workspace-evidence sandbox-workspace-mutations \
        sandbox-agent-evidence sandbox-agent-mutations sandbox-release-evidence \
        sandbox-release-mutations sandbox-restart-evidence sandbox-capacity-evidence \
        sandbox-proxy-weakened-evidence sandbox-proxy-weakened-review \
        sandbox-registry-evidence sandbox-hygiene-evidence sandbox-registry-mutations m5e-evidence-bundle m5e-gate-check \
        c3-cross-uid-evidence c3-gate-check \
        sandbox-neighbour-mutations d11-hardening-evidence d11-hardening-mutations d11-posture fuzz-smoke fuzz fuzz-plan fuzz-report security action-pins docs \
        preflight tools hooks clean

help:            ## List available commands
	@$(DW) --list

dev:             ## Set up or verify a development checkout (idempotent)
	@$(DW) dev

check:           ## Every gate CI runs: format, lint, types, boundaries, tests, deps
	@$(DW) check

fmt:             ## Format Rust and Python in place
	@$(DW) fmt

fmt-check:       ## Fail if anything is unformatted
	@$(DW) fmt-check

lint:            ## clippy -D warnings, and ruff check
	@$(DW) lint

typecheck:       ## mypy --strict
	@$(DW) typecheck

test:            ## cargo test and pytest
	@$(DW) test

arch:            ## Architecture boundary checks (hygiene, not containment)
	@$(DW) arch

adr-history:     ## Accepted ADRs against the history that accepted them (CI: DW_ADR_BASE_REF, DW_ADR_BEFORE)
	@$(DW) adr-history

schema:          ## Regenerate schemas/ from dwk-proto and Python bindings from schemas/
	@$(DW) schema

schema-check:    ## Fail if generated schemas, docs or Python bindings are stale
	@$(DW) schema-check

eval:            ## Run every evaluation suite (deterministic; no model calls)
	@$(DW) eval

eval-check:      ## The eval merge gate: deterministic subset vs the baseline
	@$(DW) eval-check

eval-one:        ## Re-run one eval: make eval-one ID=<eval id> [SEED=<n>]
	@$(DW) eval-one

capability-evidence: ## The 10^6 delegation-chain capability campaign (DW_EVIDENCE_SEED replays)
	@$(DW) capability-evidence

policy-benchmark: ## The 300-rule policy evaluation benchmark (release; p99 < 200us)
	@$(DW) policy-benchmark

authority-state-evidence: ## M3d real-file state evidence: crash windows, audit, contention, latency
	@$(DW) authority-state-evidence

filesystem-canonicalization-evidence: ## M4a real-fs resolver evidence: symlinks, races, roots (Linux)
	@$(DW) filesystem-canonicalization-evidence

authority-transport-evidence: ## M3e real-process DWKP evidence; cross-uid half needs DW_PEER_AS
	@$(DW) authority-transport-evidence

authority-write-probe: ## Attempt runtime writes to authority state as DW_PROBE_AS (two identities)
	@$(DW) authority-write-probe

broker-fs-read-evidence: ## M4b real-process brokered fs.read evidence; three identities need DW_BROKER_AS, DW_PEER_AS
	@$(DW) broker-fs-read-evidence

filesystem-operations-evidence: ## M4c filesystem tools: plans, atomicity, races, crashes; three identities need DW_BROKER_AS, DW_PEER_AS, DW_WRITE_GROUP
	@$(DW) filesystem-operations-evidence

process-broker-evidence: ## M4d process execution: re-proof, races, output, kill, crashes; three identities need DW_BROKER_AS, DW_PEER_AS
	@$(DW) process-broker-evidence

secret-broker-evidence: ## M4e secrets: backends, mode A, the injection primitive, redaction, residue, crashes; three identities need DW_BROKER_AS, DW_PEER_AS, core contract DW_M4E_CORE_EVIDENCE=1
	@$(DW) secret-broker-evidence

sandbox-foundation-evidence: ## M5a real OCI containers: strict profile measured, weakened profiles, probe tamper, lifecycle, foreign safety; M5e.2 every hard rule judged in process, PROXY_ONLY included
	@$(DW) sandbox-foundation-evidence

sandbox-egress-evidence: ## M5b PROXY_ONLY on real OCI containers: relay, CONNECT proxy, guard, pinning, SNI, budgets, bypasses, weakened topologies; F-17 each workload's egress authorisation, decided by policy, the run's novelty and the workspace's exposure
	@$(DW) sandbox-egress-evidence

sandbox-egress-policy-mutations: ## F-17 mutation review (ADR-0061, Proposed): each guard of a workload's egress authorisation weakened in turn must fail a unit suite or sandbox-egress-evidence (slow)
	@$(DW) sandbox-egress-policy-mutations

sandbox-taint-mutations: ## F-01 mutation review (ADR-0062, Proposed): each guard of taint that follows the content a run receives weakened in turn must fail the authority's unit suites or sandbox-egress-evidence (slow)
	@$(DW) sandbox-taint-mutations

authority-ownership-mutations: ## F-18 mutation review (ADR-0063, Proposed): each guard of principal ownership -- sessions, profiles, workspaces, the migration, the adoption, both phases of a revocation -- weakened in turn must fail the ownership or unit suites (slow)
	@$(DW) authority-ownership-mutations

authority-concurrency-mutations: ## F-02 mutation review (ADR-0064, Proposed): each guard of the authority gate -- an end of authority serialised with every effect already decided -- weakened in turn must fail the authority's unit or contention suites (slow)
	@$(DW) authority-concurrency-mutations

posture-mutations: ## F-03 mutation review (ADR-0065, Proposed): each guard of the effective posture -- an acknowledgement always reduced, an unread fact never safe, a recommendation never required, the authority's record written -- weakened in turn must fail the broker's or the authority's suites (slow, Linux)
	@$(DW) posture-mutations

policy-anchor-mutations: ## F-12 mutation review (ADR-0066, Proposed): each guard of the host path anchors -- an unplaced or overlapping protection never a non-match, an absolute one placed on the host, a host path only in a denial, the anchors checked at start -- weakened in turn must fail the authority's suites or the real daemons (slow, Linux)
	@$(DW) policy-anchor-mutations

approver-identity-mutations: ## F-18 Phase 3.4 mutation review (ADR-0067, Proposed): each guard of the approver endpoint's identity boundary -- approvers only the operator's uids, never a runtime's, the broker's or the authority's, never the DWKP socket, every peer recorded by the kernel's uid, nothing read or answered, runtime admissions unattended, no standing grant -- weakened in turn must fail the authority's suites or the real server (slow, Linux)
	@$(DW) approver-identity-mutations

proxy-peer-evidence: ## F-04 (ADR-0068, Proposed): the CONNECT proxy admits only the relay's kernel-reported uid -- the decision, a uid the ACL lets through refused unread, a refused flood holding no slot, the order in accept, a relay whose pid cannot be seen; with DW_PEER_AS, a real foreign uid through a loosened, disposable directory (Linux)
	@$(DW) proxy-peer-evidence

namespace-evidence: ## F-16, F-05, ADR-0049: the broker's tests that need unprivileged user/mount/network/pid namespaces, each run alone and required to report its markers -- the hostile resolver's six cases, two real kernel maps, a hidden-pid peer; NOT EXERCISED fails (Linux; hosted: the sandbox-egress job after it lifts the AppArmor restriction)
	@$(DW) namespace-evidence

proxy-peer-mutations: ## F-04 mutation review (ADR-0068, Proposed): each guard of the CONNECT proxy's peer check -- skipped, every uid admitted, the broker's uid taken for the relay's, an unreadable peer admitted, a hidden pid refused, a visible pid vouching, a slot before the check, a refusal unrecorded, the test seam in the broker, the closing check dropped -- weakened in turn must fail the broker's tests (slow, Linux)
	@$(DW) proxy-peer-mutations

sandbox-identity-mutations: ## F-05 mutation review (ADR-0069, Proposed): each guard of the environment identity judgement -- complain, a contradiction, a record alone, permissive SELinux, an unconfined domain, Landlock and the shared identity map never enforced; AppArmor judged only where the kernel runs it; the host mode never shared; SELinux's label never AppArmor's -- weakened in turn must fail the broker's identity tables (Linux)
	@$(DW) sandbox-identity-mutations

egress-allowlist-mutations: ## F-06 mutation review (ADR-0071, Proposed): each guard of the operator's egress allowlist -- an empty list, a suffix, any port, any path, an unknown member, a single label or a number never allowed; the predicate never ignored; BALANCED and POWER never without it; each path judged by its own entries; a relative file never taken -- weakened in turn must fail the authority's tests (Linux)
	@$(DW) egress-allowlist-mutations

resolver-mutations: ## F-16 mutation review (ADR-0074, Proposed): each guard of the broker's resolver -- the decided name asked absolute, an answer past the bound refused, a silent resolver abandoned at the deadline -- weakened in turn must fail the broker's hostile-resolver test (Linux namespaces)
	@$(DW) resolver-mutations

approval-binding-mutations: ## M6.1 mutation review (ADR-0079, Proposed): each hashed member of the approval binding dropped in turn, and each encoding and refusal guard -- integers kept exact, sets sorted and duplicate-free, obligations with their parameters, credentials at their revisions, the environment, the requester, the scope -- weakened in turn must fail the binding's tests (Linux)
	@$(DW) approval-binding-mutations

approval-registry-mutations: ## M6.2 mutation review (ADR-0080, Proposed): each spend-time guard of the approval registry -- requester, session, tenure, policy revision, binding, approver set, self-approval, assurance, uses, expiry, the clock's high-water mark -- each A2 class, bound and decision check, the use's place in its intent's transaction and each database trigger weakened in turn must fail the registry's tests (Linux)
	@$(DW) approval-registry-mutations

approval-registry-evidence: ## M6.2 authority-state evidence (ADR-0080, Proposed): the approval registry's route tests on a real authority and store -- one spend among a hundred contenders, K uses, exact expiry, the clock moved back, revocation, restart, crash windows, the database's refusals, an A2 launch never asked for -- each case required once (Linux; a fake broker, no containment claimed)
	@$(DW) approval-registry-evidence

approval-registry-crash-evidence: ## M6.2.1 real-process crash evidence (ADR-0080, Proposed): each case's child -- a spend, a request, a decision, a revocation, an expiry, a migrating start -- killed with SIGKILL at its window by this supervisor, and the files it left recovered by another process, every invariant asserted (Linux)
	@$(DW) approval-registry-crash-evidence

approval-registry-separation: ## M6.2.1: no release artifact holds the approval registry's test-only seams -- the approver set's attachment, the crash children's variables and entry points -- each first found in the unit-test build (Linux)
	@$(DW) approval-registry-separation

approver-operations-evidence: ## M6.3 (ADR-0081, Proposed): the approver protocol's, endpoint's and trusted client's suites, each registry route case once at its level, and -- hosted, four identities (DW_PEER_AS, DW_APPROVER_AS, DW_OTHER_AS) -- the approver protocol answering the approver alone (Linux)
	@$(DW) approver-operations-evidence

approver-production-evidence: ## M6.3: the first production A1 approval -- the released serve, broker and trusted client, a REAL OCI environment, the approver as DW_APPROVER_AS -- every case once (Linux, hosted)
	@$(DW) approver-production-evidence

approver-operations-mutations: ## M6.3 mutation review (ADR-0081, Proposed): each guard of the approver operations and the trusted client weakened in turn must fail a named test (Linux)
	@$(DW) approver-operations-mutations

approval-hardening-evidence: ## M6.3.1 (ADR-0082, Proposed): approval fatigue and revocation on the real authority and store -- the per-run request rate, the repetition fault that ends a run on a binding's third explicit denial, the grantor's revocation, their races at ADR-0064's gate -- each case once at its level (Linux)
	@$(DW) approval-hardening-evidence

approval-hardening-mutations: ## M6.3.1 mutation review (ADR-0082, Proposed): each guard of the request rate, the repetition fault and the grantor's revocation -- in the registry, the schema, the endpoint, the protocol and the trusted client -- weakened in turn must fail a named test (Linux)
	@$(DW) approval-hardening-mutations

authority-shutdown-evidence: ## M6.3.2 (ADR-0083, Proposed): the authority's orderly stop -- the worker's two cut-offs, every queued transport record written or counted, the final counts, the parked launch left UNKNOWN, both endpoints quiet, the released serve under SIGTERM, SIGINT and SIGKILL -- each case once at its level (Linux)
	@$(DW) authority-shutdown-evidence

authority-shutdown-mutations: ## M6.3.2 mutation review (ADR-0083, Proposed): each guard of the orderly stop, and PR #34's two transport guards, weakened in turn must fail a named test (Linux)
	@$(DW) authority-shutdown-mutations

standing-grant-evidence: ## M6.4 (ADR-0084, Proposed): standing grants -- the evaluator's phases and the cover, the predicate, limits, life and conditions, the activation fence, the grantor's revocation, the use with its intent, creation only through the test fixture -- each case once at its level, and the runtime's DWKP door refusing every grant operation and claim (Linux; a fake broker, no containment claimed)
	@$(DW) standing-grant-evidence

standing-grant-crash-evidence: ## M6.4 real-process crash evidence (ADR-0084, Proposed): each case's child -- a creation, a use with its intent, the grantor's revocation, the activation fence, the schema-17 migration -- killed with SIGKILL at its window, and the files it left recovered by another process (Linux)
	@$(DW) standing-grant-crash-evidence

standing-grant-separation: ## M6.4: no release artifact holds the standing grants' test-only seams -- the presence fixture, the creation, the cover's constructor, the crash children -- each first found in the unit-test build (Linux)
	@$(DW) standing-grant-separation

standing-grant-mutations: ## M6.4 mutation review (ADR-0084, Proposed): each guard of the standing grants -- the evaluator, the predicate, the limits, the fence, the revocation, the use, the schema, the protocol, the trusted client and the shipped stubs -- weakened in turn must fail a named test (Linux)
	@$(DW) standing-grant-mutations

budget-ledger-evidence: ## M6.5 (ADR-0085, Proposed): the hierarchical budget ledger -- the root allocated at admission from configuration, net.http hops and workloads charged with their intents and never refunded, subtractive reservations, exact settlement, the bounds, the database's own refusals, conservation against a reference model, the last unit under contention, a restart that refills nothing -- each case once at its level, and the runtime's DWKP door refusing every budget operation and claim (Linux; a fake broker, no containment claimed)
	@$(DW) budget-ledger-evidence

budget-ledger-crash-evidence: ## M6.5 real-process crash evidence (ADR-0085, Proposed): each case's child -- a root's allocation, a charge with its intent, a reservation, a settlement, the schema-18 migration -- killed with SIGKILL at its window, and the files it left recovered by another process (Linux)
	@$(DW) budget-ledger-crash-evidence

budget-ledger-separation: ## M6.5: no release artifact holds the budget hierarchy's test-only seams -- the reservation, the settlement, the node charge, the refusal type, the crash children -- each first found in the unit-test build (Linux)
	@$(DW) budget-ledger-separation

budget-ledger-mutations: ## M6.5 mutation review (ADR-0085, Proposed): each guard of the budget ledger -- the units and vectors, the root's allocation, the charges and their routes, the reservation and settlement checks, the start's verification, the schema's checks and triggers, the runtime's door -- weakened in turn must fail a named test (Linux)
	@$(DW) budget-ledger-mutations

host-execution-mutations: ## M6.6 mutation review (ADR-0086, Proposed): each guard of the host process.exec floor -- the opt-in, the shared A2 classifier, the availability decision, the floor's answer and audit, the test builds' exact-launch fixture -- weakened in turn must fail a named test (Linux)
	@$(DW) host-execution-mutations

m6-adversarial-evidence: ## M6.7: the cross-boundary route tests -- approvals, standing grants and the budget ledger in one authority context -- each case once, at its level, with its invariants and observed outcome (Linux; a fake broker: no containment claimed)
	@$(DW) m6-adversarial-evidence

m6-adversarial-mutations: ## M6.7 mutation review: each cross-boundary seam -- another run's approval or root, a revoked approval, a preview's request -- and M6.6's H02 against F-02's bounded host release test, weakened in turn must fail a named test (Linux)
	@$(DW) m6-adversarial-mutations

m6-gate-check: ## M6.7, OFFLINE and READ-ONLY: judge hosted job logs (DW_M6_GATE_LOGS, at revision DW_M6_GATE_REVISION) against the M6 acceptance matrix; never runs a job, never stands in for one
	@$(DW) m6-gate-check

sandbox-workload-evidence: ## M5d.1-M5d.2 workloads in real OCI environments: identity, bounds, wall clock, process trees ended, digests, drift, escapes, an agent-shaped workload, the authority's gates, ledger and crash windows; the public process.exec over real DWKP, serve --sandbox-config, the hygiene launcher with real git/Python/pytest; M5e.2 cross-run isolation
	@$(DW) sandbox-workload-evidence

sandbox-workload-mutations: ## M5d.1-M5d.2 mutation review: each workload guard weakened in turn must fail a unit suite or sandbox-workload-evidence (slow)
	@$(DW) sandbox-workload-mutations

sandbox-secret-evidence: ## M5d.3 secret modes B/C in a real OCI environment: a synthetic credential through the trusted launcher on fd 3 or the operator's variable, absent from argv, records, events and logs, redacted on return; the authority's pipeline, crash windows and the shipped packs, over real DWKP and serve --secrets-file
	@$(DW) sandbox-secret-evidence

sandbox-secret-mutations: ## M5d.3 mutation review: each credential guard weakened in turn must fail a unit suite or sandbox-secret-evidence (slow)
	@$(DW) sandbox-secret-mutations

sandbox-workspace-evidence: ## M5d.4 workspace ownership and measured quota: group 10001 interop, refusals never repaired, drift and mount substitution, real ENOSPC on a dedicated 64 MiB fs; provisioned cases need DW_WORKSPACE_PRIVILEGED=1 (hosted)
	@$(DW) sandbox-workspace-evidence

sandbox-workspace-mutations: ## M5d.4 mutation review: each workspace guard weakened in turn must fail a unit suite or sandbox-workspace-evidence (slow)
	@$(DW) sandbox-workspace-mutations

sandbox-agent-evidence: ## M5d.5 an agent-shaped workload in PROXY_ONLY over real DWKP and the released serve: granted HTTPS only, every other path refused and attributed, budgets, reap, crashes, no replay; three host identities need DW_AGENT_PRIVILEGED=1, DW_BROKER_AS, DW_PEER_AS, DW_AGENT_OUTSIDER (hosted)
	@$(DW) sandbox-agent-evidence

sandbox-agent-mutations: ## M5d.5 mutation review: each identity, proxy, policy, cleanup and non-replay guard weakened in turn must fail a unit suite or sandbox-agent-evidence (slow)
	@$(DW) sandbox-agent-mutations

sandbox-release-evidence: ## M5d.6 a run's release ends its environment: durable before the broker, exactly its own, an in-flight workload and its descendants ended, crashes and a lost broker reconciled, nothing replayed, other runs and foreign containers kept; a fake broker, then real OCI over real DWKP and the released serve
	@$(DW) sandbox-release-evidence

sandbox-release-mutations: ## M5d.6 mutation review: each release guard weakened in turn must fail a unit suite or sandbox-release-evidence (slow)
	@$(DW) sandbox-release-mutations

sandbox-restart-evidence: ## M5e.2 R11, HOSTED ONLY: restarts the runner's Docker Engine under a running authority; refuses anywhere but a disposable GitHub-hosted runner (DW_RUNTIME_RESTART=1)
	@$(DW) sandbox-restart-evidence

sandbox-capacity-evidence: ## M5e.2 R8 at the cap, HOSTED ONLY: every live environment the authority allows, all but one at their own task bound, the last prepared, measured and served (ADR-0056); refuses anywhere but a disposable GitHub-hosted runner (DW_CAPACITY_EVIDENCE=1)
	@$(DW) sandbox-capacity-evidence

sandbox-proxy-weakened-evidence: ## M5e.2 R3's E6, HOSTED ONLY: every oci-strict hard rule weakened in turn in a real PROXY_ONLY environment the released broker prepares, measured from both vantages and refused (ADR-0057's R-B, ADR-0058); refuses anywhere but a disposable GitHub-hosted runner (DW_E6_EVIDENCE=1)
	@$(DW) sandbox-proxy-weakened-evidence

sandbox-proxy-weakened-review: ## M5e.2 R3's E6, offline: verify a downloaded hosted sandbox-proxy-weakened job log, every observation from its bytes (DW_E6_LOG=<file>); needs no runtime
	@$(DW) sandbox-proxy-weakened-review

sandbox-registry-evidence: ## M5e.4, HOSTED ONLY: pip as it is today against the fixture registries, npm refused before anything is prepared; builds the registry tools image from its checksum-verified pins; refuses anywhere but a disposable GitHub-hosted runner (DW_REGISTRY_EVIDENCE=1)
	@$(DW) sandbox-registry-evidence

sandbox-hygiene-evidence: ## M5e.5, HOSTED ONLY: npm and pip under their profiles (ADR-0054 §8, ADR-0055 §9, accepted); refuses anywhere but a disposable GitHub-hosted runner (DW_HYGIENE_EVIDENCE=1); required by ci (sandbox-hygiene)
	@$(DW) sandbox-hygiene-evidence

m5e-evidence-bundle: ## M5e.6 (G1), HOSTED ONLY: seal what this job's M5 evidence task kept (target/m5e-evidence/<task>) with the run's provenance, for the job to upload to the M5 gate; NOT EXERCISED anywhere but a disposable GitHub-hosted runner
	@$(DW) m5e-evidence-bundle

m5e-gate-check: ## M5e.6 (G2), HOSTED ONLY: the M5 gate -- judge again every bundle this run's evidence jobs uploaded (target/m5e-gate) and print the M5e acceptance verdict; NOT EXERCISED anywhere but its own job on a GitHub-hosted runner
	@$(DW) m5e-gate-check

c3-cross-uid-evidence: ## C3 (F-18, ADR-0063): the cross-uid ownership cases on a real second identity (DW_PEER_AS), kept with both uids for the C3 gate
	@$(DW) c3-cross-uid-evidence

c3-gate-check: ## C3, HOSTED ONLY: judge every campaign record of this run's C3 workflow again (target/c3-gate); NOT EXERCISED anywhere but its own job on a GitHub-hosted runner
	@$(DW) c3-gate-check

sandbox-registry-mutations: ## M5e.5's mutation review (ADR-0054 §9, ADR-0055 §10): unit mutants anywhere; hosted ones only in the manual job, NOT EXERCISED elsewhere
	@$(DW) sandbox-registry-mutations

sandbox-neighbour-mutations: ## M5e.2 R8 negative control (ADR-0056 §6): the task backstop put back at 256 must fail both neighbour tests as finding F-R8 (needs a runtime)
	@$(DW) sandbox-neighbour-mutations

d11-hardening-evidence: ## D11 hardening: the worker's syscall filter, vouching from the kernel, start-up window, swap posture; real workers, observers, cgroups; root-only cases need DW_D11_PRIVILEGED=1
	@$(DW) d11-hardening-evidence

d11-hardening-mutations: ## D11 hardening mutation review: each guard weakened in turn must fail the broker's suites (slow)
	@$(DW) d11-hardening-mutations

d11-posture:     ## Read-only: what this host gives D11 hardening (Yama, binary mode, swap, cgroup, page zeroing, WSL2)
	@$(DW) d11-posture

net-http-evidence: ## M5c net.http, no internet: SSRF/DNS, redirects, TLS, credential binding and residue, crashes, budgets (DW_CPU_CONTENTION=n adds load)
	@$(DW) net-http-evidence

net-http-mutations: ## M5c mutation review: each net.http safeguard weakened in turn must fail net-http-evidence (slow)
	@$(DW) net-http-mutations

fuzz-smoke:      ## Stable mutation fuzzing of dwk-proto (not coverage-guided)
	@$(DW) fuzz-smoke

fuzz:            ## Coverage-guided cargo-fuzz run, every target or DW_FUZZ_TARGET alone (nightly; DW_FUZZ_SECONDS)
	@$(DW) fuzz

fuzz-plan:       ## The coverage-guided budget and time limits per trigger (the Fuzz workflow's plan)
	@$(DW) fuzz-plan

fuzz-report:     ## Each coverage-guided target's recorded outcome (fuzz/evidence/); fails unless PASS
	@$(DW) fuzz-report

security:        ## cargo-deny, pip-audit and the action pins (needs the network)
	@$(DW) security

action-pins:     ## Every GitHub Actions pin against its upstream release tag (network)
	@$(DW) action-pins

docs:            ## Check relative links and ADR citations
	@$(DW) docs

preflight:       ## Report the toolchain this machine has
	@$(DW) preflight

tools:           ## Install cargo-hosted tools the gates need
	@$(DW) tools

hooks:           ## Install the optional fast pre-commit hook
	@$(DW) hooks

clean:           ## Remove build output and the virtualenv
	@$(DW) clean
