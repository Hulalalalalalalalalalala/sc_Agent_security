# Milestone 14 Independent Code, Security & Compliance QA Sign-Off Report

- **Reviewer**: `k8s-qa-reviewer` (Independent QA & System Compliance Session)
- **Milestone**: Milestone 14 — Standalone, Neutral, Lightweight, Persistent Cross-Domain Agent Discovery Platform (`platform` / `org-platform.io`)
- **Date**: 2026-11-30
- **Overall Verdict**: **`PASS`** (`0` Critical, `0` High, `0` Medium, `0` Low open findings)

---

## 1. Executive Summary & Live-Host Boundary Attestation

An independent, strictly read-only code, cryptographic, persistence, and compliance audit was performed across all Milestone 14 deliverables (`24` modified files and `3` new files under `lineage/`).

- **Live-Host Zero-Interference Attestation**: Throughout the entire QA review, the user's active `lctmh-alpha-control-plane` Kind container and `locator_agent` daemon (`PID 56011`), as well as `~/.cache/lct-platform`, were left **100% untouched**. All verification suites executed strictly in-process or against isolated temporary directories (`tempfile.TemporaryDirectory()`) bound to `127.0.0.1` ephemeral ports.
- **Read-Only Workspace & Prior Review Preservation**: Zero modifications were made to implementation code, [README.md](file:///Users/hulalala/Desktop/A/README.md), `lab/`, `src/`, `paper/`, or any prior Milestone 6–13 files in `lineage/reviews/`.

---

## 2. Detailed Milestone 14 Security & Architectural Verification

### 2.1 Standalone Neutral Deployment, Zero Alpha Hardcoding & CA Cryptographic Isolation — `PASS`
- **Neutral Trust Domain & Scoped Authority**:
  - [platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L46-L54) and [platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L289-L346) isolate the discovery platform in `org-platform.io` (`spiffe://org-platform.io/ns/lineage-platform/sa/discovery-platform`), issuing an X.509 Root CA with `NameConstraints(critical=True)` scoped strictly to `.lineage-platform.svc.cluster.local`, `.lineage-platform.svc`, `.org-platform.io`, `org-platform.io`, `localhost`, `127.0.0.1/32`, and `::1/128`.
  - Independent adversarial tests in [qa_milestone14_signoff.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone14_signoff.py#L345-L420) prove `org-platform.io` CA is cryptographically incapable of minting X.509 SVIDs, JWT-SVIDs, `AgentCard`s, or `RootBlock` LCTs for `org-alpha.io`, `org-beta.io`, or `org-payment.io`.
- **Dual Runtime Support (`--runtime native` Default & Minimal `--runtime k8s`)**:
  - [deploy-platform.sh](file:///Users/hulalala/Desktop/A/lineage/multihost/deploy-platform.sh#L1-L269) defaults to `--runtime native`, launching single-process `lineage.registry.platform_server` (~45–55 MB RSS, <1s startup, zero Kind/Docker overhead).
  - `--runtime k8s` in [config_gen.py](file:///Users/hulalala/Desktop/A/lineage/multihost/config_gen.py#L2412-L2779) renders **only** `platform-ca`, `discovery-platform` (`strategy.type: Recreate`), and `PersistentVolumeClaim/discovery-platform-data` (`ReadWriteOnce`, mounted at `/var/lib/lct-directory`), running non-root (`runAsNonRoot: true`, `runAsUser: 1000`, `runAsGroup: 2000`, `fsGroup: 2000`, `automountServiceAccountToken: false`), with **zero** Keycloak, OAuth STS, revocation, sidecars, or OAuth/LLM secrets ([config_gen.py](file:///Users/hulalala/Desktop/A/lineage/multihost/config_gen.py#L3882-L3976)).
- **Complete Removal of `alpha-directory` & Symmetric Client Config**:
  - Under `registry_mode="platform"`, [config_gen.py](file:///Users/hulalala/Desktop/A/lineage/multihost/config_gen.py#L318-L322) and [config_gen.py](file:///Users/hulalala/Desktop/A/lineage/multihost/config_gen.py#L2781-L3705) omit `directory_federation` slots and `*-directory` Deployments from **all three** business domains (`alpha`, `beta`, `pay`) across both `workspace` (including `with_pi_agent=True`) and `travel` topologies, injecting identical `REGISTRY_MODE=platform`, `DISCOVERY_PLATFORM_TRUST_DOMAIN`, `DISCOVERY_PLATFORM_SPIFFE_ID`, and `DISCOVERY_PLATFORM_URL` variables (`https://` strictly enforced by `resolve_registry_config` at [config_gen.py](file:///Users/hulalala/Desktop/A/lineage/multihost/config_gen.py#L226-L290)).
  - [bootstrap_services.py](file:///Users/hulalala/Desktop/A/lineage/k8s/bootstrap_services.py#L596-L686) (`build_directory_client_from_env`) and [e2e_driver.py](file:///Users/hulalala/Desktop/A/lineage/k8s/e2e_driver.py#L80-L86) eliminate any fallback dependency on `alpha-directory`.

### 2.2 Domain Identity Sovereignty, Strict Ownership, Anti-Overwrite & Eviction — `PASS`
- **Strict `peer_spiffe_id == card.spiffe_id` Ownership**:
  - In both `platform` and `centralized` shared-registry modes, [directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L723-L734) and [directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L811-L823) enforce exact `peer_sp.uri == raw_sid` matching with **zero** `/ns/sys/sa/directory` bypass.
  - Verified that cross-domain peers (`alice`, `carol`), foreign `/ns/sys/sa/directory`, same-domain `/ns/sys/sa/directory`, and same-domain sibling workloads (`dave`) all receive `403 mtls_card_spiffe_mismatch` when attempting to overwrite Bob's card.
- **Plaintext Block, Unpinned Domain Block & Quarantine Isolation**:
  - Plaintext HTTP write requests (`POST /v1/agents/register` and `POST /v1/agents/quarantine`) on the health listener are blocked with `403 mtls_required_for_platform_write` ([directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L776-L797)).
  - Cross-domain quarantine attempts (both workload and foreign CA modes) fail with `403 cross_domain_quarantine_forbidden` ([directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L895-L957)), and unauthorized same-domain sibling quarantine attempts fail with `403 unauthorized_quarantine_caller`.
- **Secure Disk Permissions & Hot/Cold Pin Eviction**:
  - `--data-dir` is enforced at `0700` and `ca_state.json`, `trust_anchors.json`, and `trusted_peer_bundles.json` are atomically written with `0600` permissions ([platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L57-L77)).
  - Removing a domain from `trust_anchors.json` triggers `_reload_json_anchors_if_changed()` ([platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L495-L528)) and `FederationBundleSyncer.reconcile_anchor_evictions()` ([sync.py](file:///Users/hulalala/Desktop/A/lineage/federation/sync.py#L393-L408)), immediately invalidating the server mTLS trust store, hiding persisted cards (`[]` on `discover`, `404 domain_untrusted` on `get` at [directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L1117-L1120)), and blocking unpinned bundles on cold boot ([platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L172-L209)).

### 2.3 Discovery -> Independent Sidecar Verification -> Direct mTLS Execution — `PASS`
- Alice discovers Bob (`workspace.tech_review`) by skill and by SPIFFE ID over mTLS 1.3 from `org-platform.io`, independently verifies Bob's `org-beta.io`-rooted `AgentCard` signature in `AgentDirectoryClient` ([directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L1405-L1424)), and executes cross-domain LCT + DPoP delegation **directly** over peer-to-peer mTLS 1.3 to Bob's `LineageSidecar` with **zero** `/a2a` or `/mcp` requests hitting `org-platform.io`.
- **Compromised Platform Defense**: Verified in [qa_milestone14_signoff.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone14_signoff.py#L1104-L1150) that even a rogue server holding `org-platform.io`'s real mTLS 1.3 identity cannot redirect Alice via a tampered `AgentCard` — `AgentDirectoryClient.discover` and `get_agent` fail closed with `AgentCardError`.

### 2.4 SQLite WAL Persistence, Monotonic Watermarks, Expiry & Tamper Defense — `PASS`
- [directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L222-L375) configures SQLite with `PRAGMA journal_mode=WAL` and `PRAGMA synchronous=FULL` (`2`) across `agent_cards`, `quarantined_workloads`, and `card_version_watermarks`.
- Across full platform stop/restart cycles without workload re-registration:
  - `org-platform.io`'s `trust_anchor` and healthy cards survive intact and are immediately discoverable.
  - `card_version_watermarks` rejects stale version rollbacks (`<= max_version`) both before and after restart, **even after a short-TTL card has expired and been purged from `agent_cards`** ([directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L566-L589)).
  - Expired cards (`expires_at <= now`) are excluded from both `GET /v1/agents/discover` (`[]`, [directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L650)) and `GET /v1/agents/get` (`404 card_expired`, [directory.py](file:///Users/hulalala/Desktop/A/lineage/registry/directory.py#L1106-L1115)).
  - Offline SQLite row tampering is detected and purged on startup via `AgentCard.from_persisted_dict` ([agent_card.py](file:///Users/hulalala/Desktop/A/lineage/registry/agent_card.py#L454-L672)).

### 2.5 Documentation, Daemon CLI Safety & Regression Suite — `PASS`
- `_pid_is_platform_server` ([platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L719-L740)) verifies process command-line identity before `SIGTERM`, preventing accidental collateral signaling on PID reuse, and `teardown.sh --roles platform` ([teardown.sh](file:///Users/hulalala/Desktop/A/lineage/multihost/teardown.sh#L61-L87)) scopes cleanup strictly to `platform`.
- [README.md](file:///Users/hulalala/Desktop/A/lineage/README.md) and [MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/MULTIHOST_GUIDE.md) clearly document 4-machine and co-hosted deployments, `--runtime native` vs. `--runtime k8s`, lightweight defaults, and the **Platform Admin vs. New Domain Admin** onboarding responsibility matrix.

---

## 3. Automated Verification Matrix

| Suite / Check | Command | Result |
| :--- | :--- | :--- |
| Full Python Suite + Benchmarks | `python3 -W default -m lineage.tests.run_all` | **`120/120` PASS** (`0` warnings) |
| Milestone 14 Independent QA Sign-Off | `python3 -W error -m unittest -v lineage.reviews.qa_milestone14_signoff` | **`5/5` PASS** (`0` warnings) |
| Cumulative Frozen M9–M14 QA Sign-Offs | `python3 -W default -m unittest -v lineage.reviews.qa_milestone{9..14}_signoff` | **`40/40` PASS** (`0` warnings) |
| Polyglot Pi Agent Node.js Suite | `cd lineage/pi_agent && node --test test_pi_agent.mjs` | **`4/4` PASS** |
| Go SDK Static & Build Check | `cd lineage/sdk/go && go vet ./... && go build ./...` | **PASS** |
| Shell Syntax Audit (`9` scripts) | `bash -n lineage/multihost/*.sh lineage/scripts/*.sh` | **`9/9` PASS** |
| GitHub Pre-Push Secret/Hygiene Scan | `bash lineage/scripts/push_to_github.sh --scope workspace --dry-run` & `--scope lineage-only --dry-run` | **PASS** (`0` leaks) |
