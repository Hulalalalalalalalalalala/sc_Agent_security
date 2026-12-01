# Milestone 15 Round-2 Independent QA Re-Verification & Pre-Push Sign-Off

- **Reviewer**: `k8s-qa-reviewer` (Independent QA & System Compliance Session)
- **Milestone**: Milestone 15 — Zero-Docker Cross-OS Native Runtime (`lineage/native/`) + Real Interactive `Pi` Agent Console & Live Human Co-Auth Approval UI
- **Date**: 2026-12-01
- **Round-1 Audit Reference**: [MILESTONE15_QA_REPORT.md](file:///Users/hulalala/Desktop/A/lineage/reviews/MILESTONE15_QA_REPORT.md) (`5/5` findings remediated)
- **Overall Verdict**: **`PASS`** (`0` Critical, `0` High, `0` Medium, `0` Low open findings)
- **Independent Round-2 Sign-Off Suite**: [qa_milestone15_signoff.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_signoff.py) (`4/4` PASS under `-W error`, `0` warnings)

---

## 1. Executive Summary & Live-Host Boundary Attestation

An independent Round-2 code, cryptographic, localhost-console security, cross-OS portability, and full-regression audit was performed across all Milestone 15 Round-1 remediations and deliverables.

- **All `5/5` Round-1 Findings Verified Closed**: `[HIGH-M15-01]`, `[HIGH-M15-02]`, `[MEDIUM-M15-01]`, `[MEDIUM-M15-02]`, and `[LOW-M15-01]` were re-tested against adversarial inputs with zero bypasses or regressions.
- **Live-Host Zero-Interference Attestation**: `lctmh-alpha-control-plane` (`Up 20 hours`), `locator_agent` (`PID 56011`), `~/.cache/lct-platform`, and `~/.cache/lct-native` were left **100% untouched**; zero stray Python or Node.js processes remain after QA execution.
- **Read-Only Workspace & Historical Review Preservation**: Zero modifications were made to implementation code, [README.md](file:///Users/hulalala/Desktop/A/README.md), `lab/`, `src/`, `paper/`, or any prior Milestone 6–14 review files (nor to Round-1 [MILESTONE15_QA_REPORT.md](file:///Users/hulalala/Desktop/A/lineage/reviews/MILESTONE15_QA_REPORT.md) / [qa_milestone15_review.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_review.py)).

---

## 2. Independent Verification of All 5 Round-1 Remediations

### 2.1 `[HIGH-M15-01]` Inbound `op: "request_co_auth_consent"` Caller-to-Delegate Binding & Delegated Lattice Containment — `VERIFIED FIXED`
- **Inspected Code**: [proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L878-L1093) and [proxy.py](file:///Users/hulalala/Desktop/A/lineage/sidecar/proxy.py#L1742-L1750).
- **Verification**:
  - External inbound `/a2a/task` `op == "request_co_auth_consent"` passes `enforce_inbound_caller_binding=True`, `inbound_peer_spiffe_id=req.peer_spiffe_id`, and `inbound_peer_jkt=req.peer_jkt`.
  - Before invoking `self._consent_approval_callback`, `_handle_local_ca_consent_mint` strictly enforces:
    1. `del_sid == inbound_peer_spiffe_id` and `del_jkt == inbound_peer_jkt` (`403 CONSENT_DELEGATE_MISMATCH`),
    2. `del_sid` and `del_jkt` match `inbound_token`'s authenticated sender identity & JWK thumbprint across `LineageToken`, `CoAuthorizedToken`, and `MultiParentToken` (`403 CONSENT_DELEGATE_MISMATCH`),
    3. `set(req_tools).issubset(self._allowed_co_auth_tools)` (`403 COAUTH_TOOL_NOT_PERMITTED`), and
    4. `set(req_tools).issubset(inbound_tools)` (`403 LATTICE_PERMISSION_DENIED`).
  - Confirmed in `test_01` of [qa_milestone15_signoff.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_signoff.py#L298-L353) that all 4 adversarial vectors (spoofed `delegate_spiffe_id`, mismatched `delegate_jkt`, out-of-lattice `service_diag_read`, and owner-only `hr_salary_read`) return `403` with **`0` pending approval popups** created, while real Node.js `@mariozechner/pi-agent-core` completes live human co-authorization across **both Bob (`org-beta.io`) and Carol (`org-payment.io`)** (`200 ALLOW_CO_AUTHORIZED`) with `100%` `DistributedAuditor` causal graph reconstruction.

### 2.2 `[HIGH-M15-02]` Localhost Web Console DNS-Rebinding (`Host`), `Sec-Fetch-Site`, CSRF & XSS Hardening — `VERIFIED FIXED`
- **Inspected Code**: [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L67-L90), [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L292), [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L400-L407), and [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L546-L610).
- **Verification**:
  - `_is_allowed_host` rejects spoofed `Host` headers (`evil-rebind.attacker.example:<port>`, `.nip.io`, wrong port) across **all** `GET` and `POST` routes with `403 invalid_host_header`.
  - `_is_allowed_fetch_site` rejects `Sec-Fetch-Site: cross-site` and `same-site` on **all** routes with `403 cross_site_fetch_forbidden`, while allowing `same-origin` and `none`.
  - `_is_allowed_origin` rejects foreign, `null`, and wrong-port `Origin` headers on `POST` with `403 cross_origin_forbidden`; oversized bodies (`>512 KiB`) return `413 payload_too_large`.
  - `_render_console_html` strips non-`http(s)` schemes (`javascript:`, `data:`) and uses `html.escape(..., quote=True)`; embedded JS `esc(s)` escapes `&`, `<`, `>`, `"`, `'` and uses `data-req-id` + `addEventListener` (`0` inline `onclick="decideApproval(...)"` handlers).

### 2.3 `[MEDIUM-M15-01]` `NativeWorkloadTokenVerifier` (`typ="JWT"` + `jti`) & Control-Plane SVID Renewal — `VERIFIED FIXED`
- **Inspected Code**: [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L360-L414) and [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L1645-L1709).
- **Verification**:
  - `verify_sa_jwt` enforces `expected_typ="JWT"` and `isinstance(jti, str) and 1 <= len(jti.strip()) <= 256` (`CryptoError` on wrong `typ` or missing/blank/oversized/non-string `jti`).
  - `_renew_control_plane_identities`, invoked automatically inside `_maintenance_loop`, renews `gateway_identity`, `gateway_mtls` X.509 certificate, `_gw_sa_token_file`, `revocation.service_identity`, and `_rev_mtls` X.509 certificate at `<=50%` TTL (`test_03` in [qa_milestone15_signoff.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_signoff.py#L510-L598), including live post-renewal `run_interactive_chat` verification).

### 2.4 `[MEDIUM-M15-02]` 3-Console `demo` Mode (`Alice :8888`, `Bob :8889`, `Carol :8890`) — `VERIFIED FIXED`
- **Inspected Code**: [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L378-L430) and [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L697-L710).
- **Verification**:
  - `p_demo` exposes `--pay-console-port` (default `8890`); `_cmd_demo` starts `alpha_console`, `beta_console`, and `pay_console`, cross-links all 3 consoles in `peer_console_links`, prints all 3 URLs & `approve` commands, and stops `pay_console` cleanly in `finally:` (live-tested as a real subprocess in `test_04` of [qa_milestone15_signoff.py](file:///Users/hulalala/Desktop/A/lineage/reviews/qa_milestone15_signoff.py#L603-L675)).

### 2.5 `[LOW-M15-01]` Cross-OS `down` Process Identity Verification & Documentation — `VERIFIED FIXED`
- **Inspected Code**: [__main__.py](file:///Users/hulalala/Desktop/A/lineage/native/__main__.py#L101-L178) and [NATIVE_MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/NATIVE_MULTIHOST_GUIDE.md#L82-L97) & [NATIVE_MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/NATIVE_MULTIHOST_GUIDE.md#L156-L158).
- **Verification**:
  - `_pid_is_native_lct_process` verifies live command line (`/proc/<pid>/cmdline`, POSIX `ps`, Windows `Get-CimInstance Win32_Process` / `wmic`) before signaling; live-tested with an unrelated Python sleeper PID in `node.pid`, confirming `python -m lineage.native down` leaves the sleeper alive and cleans up `node.pid`.
  - [NATIVE_MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/NATIVE_MULTIHOST_GUIDE.md), [README.md](file:///Users/hulalala/Desktop/A/lineage/README.md), [MULTIHOST_GUIDE.md](file:///Users/hulalala/Desktop/A/lineage/multihost/MULTIHOST_GUIDE.md), and [pyproject.toml](file:///Users/hulalala/Desktop/A/lineage/pyproject.toml) are accurate and complete.

---

## 3. Automated Regression & Pre-Push Hygiene Matrix

| Suite / Check | Command | Result |
| :--- | :--- | :--- |
| Full Python Suite + Microbenchmarks | `python3 -W default -m lineage.tests.run_all` | **`125/125` PASS** (`0` warnings) |
| Milestone 15 Round-2 QA Sign-Off | `python3 -W error -m unittest -v lineage.reviews.qa_milestone15_signoff` | **`4/4` PASS** (`0` warnings) |
| Cumulative Frozen M9–M15 QA Sign-Offs | `python3 -W default -m unittest -v lineage.reviews.qa_milestone{9..15}_signoff` | **`44/44` PASS** (`0` warnings) |
| Polyglot Pi Agent Node.js Suite | `cd lineage/pi_agent && node --test test_pi_agent.mjs` | **`4/4` PASS** |
| Go SDK Static & Build Check | `cd lineage/sdk/go && go vet ./... && go build ./...` | **PASS** |
| Shell Syntax Audit (`9` scripts) | `bash -n lineage/multihost/*.sh lineage/scripts/*.sh` | **`9/9` PASS** |
| GitHub Pre-Push Secret/Hygiene Scan | `bash lineage/scripts/push_to_github.sh --scope workspace --dry-run` & `--scope lineage-only --dry-run` | **PASS** (`0` leaks) |

---

## 4. Hotfix Addendum — `ManagedHTTPService` `text/html` Console Response (`2026-12-01`)

- **Inspected Files**: [http_utils.py](file:///Users/hulalala/Desktop/A/lineage/common/http_utils.py#L501-L547) and [test_m15_native_cross_os_and_pi_console.py](file:///Users/hulalala/Desktop/A/lineage/tests/test_m15_native_cross_os_and_pi_console.py#L580-L591).
- **Verified Invariants (`VERDICT: PASS`)**:
  1. **Single `Content-Type` Header & Raw UTF-8 HTML**: `GET /` on `NativeConsoleServer` emits `headers.get_list("content-type") == ["text/html; charset=utf-8"]` (zero duplicate `Content-Type` headers, since `extra_headers` skips `"content-type"` at [http_utils.py](file:///Users/hulalala/Desktop/A/lineage/common/http_utils.py#L538-L543)) and raw UTF-8 `<!DOCTYPE html>...` (not JSON-quoted).
  2. **CR/LF Header-Injection Safety**: Codebase-wide audit confirms `override_ctype` (`extra_headers["Content-Type"]`) originates exclusively from the hardcoded server constant `_base_security_headers("text/html; charset=utf-8")` in [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L54-L63) & [console.py](file:///Users/hulalala/Desktop/A/lineage/native/console.py#L629) with zero external input and zero `\r`/`\n` characters (note as optional defense-in-depth hardening for future milestones: `ManagedHTTPService._send_json` could also strip/reject `\r`/`\n` before `BaseHTTPRequestHandler.send_header`).
  3. **JSON Endpoint Preservation**: All dict/list/API endpoints (`/healthz`, `/api/state`, `/api/approvals`, LCT Sidecar, CA, STS, Directory, Revocation) continue returning `["application/json; charset=utf-8"]` identically.

---

## 5. Hotfix Addendum — Windows Winsock `0.0.0.0 -> 127.0.0.1` Loopback & Internal Listener Isolation (`2026-12-01`)

- **Inspected Files**: [http_utils.py](file:///Users/hulalala/Desktop/A/lineage/common/http_utils.py#L110-L116), [http_utils.py](file:///Users/hulalala/Desktop/A/lineage/common/http_utils.py#L191-L259), [domain_ca.py](file:///Users/hulalala/Desktop/A/lineage/federation/domain_ca.py#L230-L280), [service.py](file:///Users/hulalala/Desktop/A/lineage/revocation/service.py#L120-L128), and [node_runtime.py](file:///Users/hulalala/Desktop/A/lineage/native/node_runtime.py#L1304-L1375).
- **Verified Invariants (`VERDICT: PASS`)**: `_connectable_host` maps `0.0.0.0`/`""` -> `127.0.0.1` and `::`/`[::]` -> `[::1]` while `validate_host_header` continues rejecting external DNS-rebinding hosts (`evil.example:<port>` -> `403`); `NativeDomainNode` binds internal `ca.http` and `revocation._http` strictly to `127.0.0.1` while exposing only external federation/audit listeners on `federation_host`, leaving zero `0.0.0.0` client URLs.
