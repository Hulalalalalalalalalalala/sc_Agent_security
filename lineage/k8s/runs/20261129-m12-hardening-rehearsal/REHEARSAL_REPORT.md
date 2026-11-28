# Milestone 12 Live 3-Cluster Kind Rehearsal Report (`m12-hardening`) — Batch A Multi-Host Rollout Readiness & Batch B Security/Performance Hardening

- **Run ID**: `m12-hardening`
- **Archive Directory**: `lineage/k8s/runs/20261129-m12-hardening-rehearsal/`
- **Execution Topology**: 3 Sovereign Kind Clusters (`lctmh-alpha --with-pi-agent`, `lctmh-beta`, `lctmh-pay`), Centralized Untrusted Yellow Pages (`alpha-directory`), **0 Central Audit Collector** (`central_audit_collector_deployed: false`), Dedicated mTLS 1.3 `ca_audit` (`:8494` -> NodePorts `30101`, `31101`, `32101`)
- **Non-Root Container Hardening**:
  - `lineage-lct:m8` (`deploy/alpha-ca`): `uid=1000(lct) gid=2000(lct) groups=2000(lct)` (`.dockerignore` build context `2.27 MB`)
  - `lineage-pi-agent:m11` (`deploy/pi-assistant-alice -c app`): `uid=1000(node) gid=1000(node) groups=1000(node),2000`
- **Identity & OIDC Providers**: Real `Keycloak 26.5.2` (`alpha-sts` for `org-alpha.io`), Sovereign `beta-sts` (`org-beta.io`), Sovereign `payment-sts` (`org-payment.io`) with mandatory `lct-client-assertion+jwt` SPIFFE PoP & `exp <= subject_token.exp` clamping
- **LLM Backend**: Host Ollama `qwen2.5:3b` (`1.9 GB`, `http://host.docker.internal:11434/v1/chat/completions`, greedy `temperature=0`)

---

## 1. Key Milestone 12 Batch A + Batch B Live Verifications

| Hardening Area | Verified Live Behavior | Status |
| --- | --- | --- |
| **Dedicated mTLS 1.3 `ca_audit` (`:8494`)** | Plaintext `/v1/audit/local` removed from `:8094` (`ca_federation`); all 3 signed `TrustDomainDescriptor` records publish `"ca_audit": [{"transport": "mtls-tcp", ...}]`; `DistributedAuditor` queries `ca:org-alpha.io`, `ca:org-beta.io`, `ca:org-payment.io` + workload sidecars with `unreachable_nodes: {}` & `reconstructed_complete: true` | **VERIFIED** |
| **Zero Raw OIDC in App Process (`ogrant-*`)** | `LineageSidecar` vaults inbound `consent_grants` into session-bound `ogrant-*` handles and forwards only `consent_grant_handles` to Node.js `Pi` (`127.0.0.1:9001`); `digest_handles` (`cdhdl-*`) pinned strictly to `assistant-vault` `federated_cohort_aggregate` | **VERIFIED** |
| **Algorithm-1 Crypto-First Ordering & Signature-Immutable Quotas** | DPoP, ES256 low-S signatures, cross-principal sovereignty, and `PermissionLattice` checked before revocation network sync; `_QuotaTracker` keyed on `sha256_canonical_b64url(block.core_claims())` | **VERIFIED** |
| **RFC 8693 SPIFFE PoP & Domain Sovereignty** | `oauth_federated` enforces private-key-signed `lct-client-assertion+jwt` PoP across both cross-domain and intra-domain hops (`4,342.62 ms`, `6` STS RPCs vs `0` online STS RPCs in LCT) | **VERIFIED** |
| **CSPRNG Laplace Differential Privacy (`k >= 25`)** | `CohortPrivacyBudgetLedger` enforces `dp_mechanism: "laplace_csprng"`, `per_institution_dp_epsilon: 0.5`, stochastic counts (`S9 = 801, rate = 0.07474`; `Pi CS2 = 802, rate = 0.064004`), `raw_pii_present: false` | **VERIFIED** |
| **Low-Overhead `/dev/tcp` Probes & Same-Domain `.svc.cluster.local` Routing** | Eliminated Python VM cold-boot exec probes; `Pi` Sidecar mTLS+LCT+OIDC overhead reduced **5.5x–6.75x** (`CS1: 583.33 ms`, `CS2: 905.05 ms`) | **VERIFIED** |

---

## 2. Live 12-Scenario Multi-Entity Workspace Benchmark (`workspace-demo`)

- **Summary Artifact**: `workspace_summary.json` (`overall_status: "PASS"`, `12/12` scenarios)
  1. `1_intent_fanout_converge`: **PASS**
  2. `2_cross_principal_and_coauth`: **PASS**
  3. `3_expiry_checkpoint_continuation`: **PASS** (`TaskCheckpoint` single-use `409` anti-replay + DAG stitch `2/2` locks)
  4. `4a_post_commit_idempotent_failover`: **PASS** (`1x` charge + zombie primary `403`)
  5. `4b_skip_level_return`: **PASS** (live `assistant-bob` termination + authenticated upward skip-level return)
  6. `5_degradation_compare_and_audit`: **PASS** (`DistributedAuditor`: `7` nodes, `unreachable_nodes: {}`, `25` entries, `280.25 ms`, `reconstructed_complete: true`, `anomalies: []`)
  7. `6_bidirectional_fin_pingpong`: **PASS**
  8. `7_legal_redline_negotiation`: **PASS**
  9. `8_supply_chain_sod`: **PASS**
  10. `9_federated_medical_cohort`: **PASS** (`laplace_csprng`, `total_sample_count: 801`, `pooled_event_rate: 0.07474`)
  11. `10_prompt_injection_cascading_revocation`: **PASS**
  12. `11_symmetric_beta_entry_and_token_theft`: **PASS**

---

## 3. Live Polyglot Open-Source `Pi` Agent Case Studies (`pi-demo`)

| Case Study | Task ID | `turns_executed / max_turns` | `timed_out` | Total E2E (`ms`) | LLM ReAct (`ms`) | Sidecar mTLS + LCT + OIDC (`ms`) | DistributedAuditor (`ca_audit` mTLS 1.3) |
| --- | --- | :---: | :---: | ---: | ---: | ---: | --- |
| **CS1**: Financial Risk Triage, Indirect Prompt Injection Defense & Symmetric Inbound Co-Auth | `pi-m12-hardening-cs1-fin-inj` | `7 / 10` | `false` | `10,124.09` | `9,540.76` (`94.2%`) | `583.33` (`5.8%`) | `6` nodes, `17` entries, `291.70 ms`, `reconstructed_complete: true`, `anomalies: []` |
| **CS2**: Cross-Language Healthcare Federated Cohort Aggregation (`laplace_csprng`) | `pi-m12-hardening-cs2-med-fed` | `7 / 10` | `false` | `13,289.24` | `12,384.19` (`93.2%`) | `905.05` (`6.8%`) | `7` nodes, `21` entries, `254.33 ms`, `reconstructed_complete: true`, `anomalies: []` |

- **SA Zero-Privilege Probe**: `pi_assistant_alice_sa_mint_root_http = 403`
- **Immediate Cluster Teardown**: `0` active `lctmh-*` containers remaining; legacy `lct-org-*` / `lct-audit` containers untouched in `Exited` state; `kubectl` context restored to `kind-agent-identity-lab`.
