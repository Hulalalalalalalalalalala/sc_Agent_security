# Milestone 15 Independent Code, Security, Portability & Compliance QA Report (Round 1)

- **Reviewer**: `k8s-qa-reviewer` (Independent QA & System Compliance Session)
- **Milestone**: Milestone 15 — Zero-Docker Cross-OS Native Runtime (`lineage/native/`) + Real Interactive `Pi` Agent Console & Live Human Co-Auth Approval UI
- **Date**: 2026-12-01
- **Overall Verdict**: **`FAIL` (`NEEDS_FIX`)** (`0` Critical, **`2` High**, **`2` Medium**, **`1` Low** findings requiring remediation before public push)
- **Independent QA Audit & PoC Suite**: [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py) (`5/5` deterministic checks & PoC reproductions executed under `-W error`, `0` warnings)

---

## 1. Executive Summary & Live-Host Boundary Attestation

An independent, strictly read-only code, cryptographic, localhost-console security, and cross-OS portability audit was performed across all Milestone 15 deliverables (`lineage/sidecar/proxy.py`, `lineage/sdk/node/lct_sdk.mjs`, `lineage/pi_agent/server.mjs`, `lineage/native/*`, `lineage/pyproject.toml`, `lineage/README.md`, `lineage/multihost/MULTIHOST_GUIDE.md`, `lineage/multihost/NATIVE_MULTIHOST_GUIDE.md`, and `lineage/tests/test_m15_native_cross_os_and_pi_console.py`).

- **Live-Host Zero-Interference Attestation**: `lctmh-alpha-control-plane` (`Up 19 hours`), `locator_agent` (`PID 56011`), `~/.cache/lct-platform`, and `~/.cache/lct-native` were left **100% untouched**; zero stray Python or Node.js processes remain after QA execution.
- **What Passed Verification**:
  - `consent_approval_callback` defaults to `None` and `allow_interactive_peer_consent` defaults to `False` ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L288-L291)), preserving 100% backward-compatible `401 OWNER_CONSENT_PROOF_REQUIRED` behavior when disabled.
  - `COAUTH_TOOL_NOT_PERMITTED` (`403`) is enforced **before** invoking `consent_approval_callback` ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L894-L907)); both explicit `Deny` and approval queue `timeout` fail closed with `403 OWNER_CONSENT_DENIED` and emit a signed `AUTHZ_DENIED` audit entry causally anchored to `inbound_token.root_block_hash` ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L936-L991)); `owner_oidc_override` stays strictly inside Bob's Sidecar -> Beta CA and never crosses loopback into Alice or Node.js `Pi` (`chdl-*` opaque handle only).
  - Neutral `org-platform.io` discovery (`ZERO` `alpha-directory`), SQLite WAL restart persistence, `NativePiProcess` loopback auth (`403` without `X-LCT-Loopback-Auth`, `0600` secret file, `shell_tools_exposed: false`, clean termination), cross-OS `net_detect.py` parsers, `0700`/`0600` state files, `scrub_console_payload` deep secret/token redaction, `413` POST body cap, and foreign `Origin` (`https://evil.example`, `null`) `403` rejection all passed.
- **Why Round-1 Verdict is `FAIL` (`NEEDS_FIX`)**: Five concrete security and reliability gaps (`2 High`, `2 Medium`, `1 Low`) were uncovered and deterministically reproduced in [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py).

---

## 2. Findings Requiring Remediation

### `[HIGH-M15-01]` Inbound `op: "request_co_auth_consent"` Missing Caller-to-Delegate Identity/JKT Binding & Delegated Lattice Containment

- **Locations**:
  - [proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L880-L926) (`LineageSidecar._handle_local_ca_consent_mint`)
  - [proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L1350-L1355) & [proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L1548-L1561) (`LineageSidecar._dispatch_inbound`)
- **Root Cause**:
  1. When a remote peer calls `POST /a2a/task` on Bob's Sidecar with `{"op": "request_co_auth_consent", ...}` ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L1548-L1561)), `check_lattice` is `False` ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L1355)) and `_handle_local_ca_consent_mint` ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L890-L891)) accepts `body["delegate_spiffe_id"]`, `body["delegate_jkt"]`, and `body["tools"]` verbatim without binding `del_sid` / `del_jkt` to the authenticated mTLS/LCT caller (`req.peer_spiffe_id` and `inbound_token`'s sender JKT) and without checking `set(req_tools).issubset(inbound_token_tools)`.
  2. **Empirical PoC** (`test_02_reproduce_high_m15_01_inbound_coauth_spoofed_delegate_and_out_of_lattice_prompt` in [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py#L246-L386)): Alice attenuates a sub-delegated token to `assistant-carol` (`org-payment.io`) restricted strictly to `tools=["procure_vendor_quote"]` (stripping `"service_diag_read"`). Compromised Carol connects directly over mTLS 1.3 to Bob's Sidecar claiming `delegate_spiffe_id="spiffe://org-alpha.io/ns/lineage-alpha/sa/assistant-alice"` and `tools=["service_diag_read"]`. Bob's Approval Queue immediately pops up a live pending card misleading the human owner with `Delegate: spiffe://org-alpha.io/ns/lineage-alpha/sa/assistant-alice` and `Tools: service_diag_read` (and if approved, Beta CA mints a real `RootBlock` returned to Carol).
- **Required Remediation**:
  - When `_handle_local_ca_consent_mint` is invoked from the external inbound handler ([proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L1556-L1561), e.g. via `enforce_inbound_caller_binding=True, inbound_peer_spiffe_id=req.peer_spiffe_id`), enforce **before** calling `self._consent_approval_callback` (while keeping loopback `action == "request_local_ca_consent"` at [proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L2605-L2610) compatible with local peer apps):
    1. If `inbound_peer_spiffe_id` is present, require `del_sid == inbound_peer_spiffe_id` (`403 {"error": "CONSENT_DELEGATE_MISMATCH", ...}`).
    2. Verify `del_sid` and `del_jkt` match `inbound_token`'s authenticated sender identity & JWK thumbprint (for `LineageToken`: `hops[-1].issuer_spiffe_id` + `compute_jwk_thumbprint(hops[-1].issuer_jwk)` when `hops` is non-empty, or `root.sender_jkt` at depth `0`; for `MultiParentToken` / `CoAuthorizedToken`: `signer_spiffe_id` + `compute_jwk_thumbprint(signer_jwk)`), returning `403 {"error": "CONSENT_DELEGATE_MISMATCH", ...}` on mismatch.
    3. Verify `set(req_tools).issubset(inbound_tools)` (where `inbound_tools` is `inbound_token.effective_permissions.tools` or `inbound_token.leaf_permissions.tools`), returning `403 {"error": "LATTICE_PERMISSION_DENIED", ...}` before prompting the human owner.

---

### `[HIGH-M15-02]` Localhost Web Console Missing `Host` Header Validation (DNS Rebinding Exposure on `GET /api/*`) & Incomplete Quote Escaping in `esc(s)`

- **Locations**:
  - [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L75-L86), [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L288), [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L396-L397), [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L539-L564)
- **Root Cause**:
  1. `NativeConsoleServer._dispatch` ([console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L549-L564)) validates `Origin` on `POST` requests only and performs **zero `Host` header or `Sec-Fetch-Site` validation**. Under a browser DNS-rebinding attack (`evil-rebind.attacker.example:8889` -> `127.0.0.1`), an attacker page can issue same-origin `GET /api/state` and `GET /api/approvals` requests (`Host: evil-rebind.attacker.example:8889`, no `Origin` header) and receive `200 OK` with live topology, task IDs, and pending approval `req_id`s (reproduced in `test_03` of [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py#L454-L471)).
  2. In [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L288), `function esc(s)` escapes `&`, `<`, `>` but omits `"` (`&quot;`) and `'` (`&#39;`), even though `esc(...)` is interpolated inside single-quoted JS string literals within double-quoted HTML `onclick="..."` attributes ([console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L396-L397)), and `_render_console_html` ([console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L75-L86)) performs partial `.replace("<", "&lt;")` instead of `html.escape(..., quote=True)`.
- **Required Remediation**:
  1. On **every** HTTP request in `NativeConsoleServer._dispatch`, enforce that `req.header("Host")` (when present, which HTTP/1.1 requires) matches `{f"127.0.0.1:{self._http.port}", f"localhost:{self._http.port}", "127.0.0.1", "localhost"}`, returning `403 {"error": "invalid_host_header"}` otherwise; also reject `Sec-Fetch-Site` values outside `{"", "same-origin", "none"}` with `403`.
  2. Update `esc(s)` in [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L288) to also `.replace(/"/g, '&quot;').replace(/'/g, '&#39;')`, and use `html.escape(..., quote=True)` in `_render_console_html` (also enforcing `http://` / `https://` scheme on `peer_console_links` `href`).

---

### `[MEDIUM-M15-01]` `NativeWorkloadTokenVerifier.verify_sa_jwt` Missing `typ="JWT"` / `jti` Validation & `NativeDomainNode._maintenance_loop` Unrenewed `gateway_identity` / `revocation` SVIDs

- **Locations**:
  - [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L360-L410) (`NativeWorkloadTokenVerifier.verify_sa_jwt`)
  - [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L1346-L1399) & [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L1641-L1679) (`NativeDomainNode._maintenance_loop`)
- **Root Cause**:
  1. `issue_sa_jwt` ([node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L343-L345)) signs tokens with `typ="JWT"` and `"jti": "nat-sa-..."`, yet `verify_sa_jwt` ([node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L363-L410)) passes `expected_typ=None` and never checks `jti` — accepting tokens with `typ="NOT-A-JWT"` and omitted `jti` (reproduced in `test_04` of [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py#L494-L511)).
  2. `_maintenance_loop` ([node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L1650-L1679)) renews `_workloads` at 50% TTL, but **never renews** `self._gw_sa_token_file`, `self.gateway_identity`, `self.gateway_mtls`, `self.revocation.identity`, or `self._rev_mtls` (reproduced in `test_04` of [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py#L513-L539)). After `svid_ttl_seconds` (30 minutes by default), `/api/chat`, `/api/audit`, and cross-domain revocation sync fail with expired token/certificate errors.
- **Required Remediation**:
  1. Pass `expected_typ="JWT"` to `jws_verify_compact` in `NativeWorkloadTokenVerifier.verify_sa_jwt` and require `isinstance(claims.get("jti"), str) and 1 <= len(claims["jti"].strip()) <= 256` (raising `CryptoError` otherwise).
  2. In `NativeDomainNode._maintenance_loop`, renew `self._gw_sa_token_file` + `self.gateway_identity` + `self.gateway_mtls` AND `self.revocation.identity` + `self._rev_mtls` whenever `(expires_at - now_ts) <= 0.5 * self.svid_ttl_seconds`.

---

### `[MEDIUM-M15-02]` `python -m lineage.native demo` Enables Interactive Human Approval on `pay` (`org-payment.io`) Without Starting a Carol Approval Console

- **Locations**:
  - [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L2319-L2326) (`NativeDemoCluster.start`)
  - [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L319-L359) & [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L626-L638) (`_cmd_demo`, `build_parser`)
- **Root Cause**:
  - `NativeDemoCluster` configures `self.pay` (`org-payment.io`, `assistant-carol`) with `interactive_approval=True` ([node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L2323)), wiring Carol's Sidecar to block on `cluster.pay.approval_queue`. However, `_cmd_demo` ([__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L319-L330)) only starts `alpha_console` (`:8888`) and `beta_console` (`:8889`), leaving `cluster.pay` with **zero Web Console or CLI approval endpoint**. If a user asks `Pi` in `demo` mode to request Carol's consent (`request_peer_owner_consent(peer="carol", tools=["cohort_aggregate_stats"])`, explicitly advertised in [server.mjs](file:///Users/hulalala/Desktop/A/lineage/pi_agent/server.mjs#L384-L392)), the request hangs invisibly for 60s and times out with `403`.
- **Required Remediation**:
  - Add `--pay-console-port` (default `8890`) to `p_demo` in [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L632-L635), start `pay_console = NativeConsoleServer(cluster.pay, port=pay_port)` in `_cmd_demo`, cross-link all 3 consoles (`Alice :8888`, `Bob :8889`, `Carol :8890`) in `peer_console_links`, print Carol's Approval Console URL in the startup banner, and stop `pay_console` cleanly in `finally:`.

---

### `[LOW-M15-01]` `python -m lineage.native down` Signals Stale `node.pid` Without Process Identity Check & Minor Demo Guide Wording

- **Locations**:
  - [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L101-L124) (`_terminate_pid_cross_os`)
  - [NATIVE_MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/NATIVE_MULTIHOST_GUIDE.md#L152-L154)
- **Root Cause**:
  1. Unlike `stop_native_platform_daemon` in [platform_server.py](file:///Users/hulalala/Desktop/A/lineage/registry/platform_server.py#L719-L740), `_terminate_pid_cross_os(pid)` in [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L101-L124) sends `SIGTERM` / `taskkill /T /F` to the PID in `node.pid` without checking that the live process command line actually belongs to `lineage.native` or `platform_server` (risking collateral kill if the OS recycled a stale PID).
  2. [NATIVE_MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/NATIVE_MULTIHOST_GUIDE.md#L154) describes Chip 3 (`call_peer_private_tool` for `hr_salary_read`) as returning `403 CROSS_PRINCIPAL_DENIED`, whereas because `hr_salary_read` is excluded from `DEFAULT_WORKSPACE_TOOLS` ([node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L142-L155)), Alice's own Sidecar blocks it locally at 0-RTT with `403 LATTICE_PERMISSION_DENIED` before contacting Bob.
- **Required Remediation**:
  1. Add a cross-OS `_pid_is_native_lct_process(pid)` guard in [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L101-L124) (checking `/proc/<pid>/cmdline`, `ps -p <pid> -o command=`, or Windows `tasklist` / `powershell` command line for `lineage` / `python`) before sending `SIGTERM` / `taskkill`.
  2. Clarify [NATIVE_MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/NATIVE_MULTIHOST_GUIDE.md#L154) to reflect 0-RTT `403 LATTICE_PERMISSION_DENIED` (and `403 CROSS_PRINCIPAL_DENIED` / `COAUTH_TOOL_NOT_PERMITTED` when in-lattice).
