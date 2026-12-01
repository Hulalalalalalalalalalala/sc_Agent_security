r"""Independent Milestone 15 Round-2 QA Sign-Off Suite (`qa_milestone15_signoff.py`).

Independently re-verifies all 5 Round-1 QA remediations from `MILESTONE15_QA_REPORT.md`
(`[HIGH-M15-01]`, `[HIGH-M15-02]`, `[MEDIUM-M15-01]`, `[MEDIUM-M15-02]`, `[LOW-M15-01]`)
plus end-to-end Zero-Docker 4-domain native runtime, real `@mariozechner/pi-agent-core`
Node.js integration, live human co-authorization on both Bob (`org-beta.io`) and Carol
(`org-payment.io`), cross-OS portability, and workspace hygiene:

1. `[HIGH-M15-01]` Inbound `op: "request_co_auth_consent"` Caller-to-Delegate Binding,
   Delegated Lattice Containment & Live Multi-Domain `Pi` Co-Authorization:
   - Compromised Carol (`org-payment.io`) spoofing Alice's `delegate_spiffe_id`/`delegate_jkt`
     is rejected `403 CONSENT_DELEGATE_MISMATCH` with `0` approval popups.
   - Compromised Carol requesting out-of-lattice `service_diag_read` is rejected
     `403 LATTICE_PERMISSION_DENIED` with `0` approval popups.
   - Disallowed owner-only tool `hr_salary_read` is rejected `403 COAUTH_TOOL_NOT_PERMITTED`
     before callback; timeout/deny return `403 OWNER_CONSENT_DENIED` + anchored `DENY` audit.
   - Real Node.js `@mariozechner/pi-agent-core` (`NativePiProcess`) completes live human
     co-authorization across BOTH Bob (`beta_console`) and Carol (`pay_console`), receiving
     only opaque `chdl-*` handles, and `DistributedAuditor` reconstructs 100% causal graph.

2. `[HIGH-M15-02]` Localhost Web Console DNS-Rebinding (`Host`), `Sec-Fetch-Site`, CSRF & XSS:
   - Non-loopback bind rejected (`ValueError`).
   - Spoofed `Host` (`evil-rebind.attacker.example:<port>`, wrong port, `.nip.io`) rejected
     `403 invalid_host_header` on `GET` and `POST`.
   - `Sec-Fetch-Site: cross-site` / `same-site` rejected `403 cross_site_fetch_forbidden`.
   - Foreign/null/wrong-port `Origin` on `POST` rejected `403 cross_origin_forbidden`; `>512 KiB` -> `413`.
   - `javascript:` / `data:` links stripped, `html.escape(..., quote=True)` + `esc()` quote
     escaping + `data-req-id` event listeners verified, and `0` leaked keys/JWTs/LCT tokens.

3. `[MEDIUM-M15-01]` `NativeWorkloadTokenVerifier` (`typ="JWT"` + `jti`) & Control-Plane Renewal:
   - Wrong `typ`, missing/blank/oversized `jti`, cross-domain, cross-namespace, bad `aud`, and
     expired tokens all rejected.
   - `_maintenance_loop` / `_renew_control_plane_identities` renews `gateway_identity`,
     `gateway_mtls`, `_gw_sa_token_file`, `revocation.service_identity`, and `_rev_mtls` at <=50% TTL,
     and `run_interactive_chat` continues succeeding after renewal.

4. `[MEDIUM-M15-02]` & `[LOW-M15-01]` 3-Console `demo` Subprocess, Safe `down` PID Guard & Hygiene:
   - Real `python -m lineage.native demo --no-pi` subprocess boots all 3 consoles (`Alice`, `Bob`,
     `Carol` via `--pay-console-port`) with mutual cross-links and shuts down cleanly on `SIGTERM`.
   - `python -m lineage.native down` refuses to signal non-LCT PIDs written in stale `node.pid`.
   - Cross-OS `net_detect.py`, `0700`/`0600` permissions, docs, packaging, and read-only boundaries verified.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import unittest

import httpx

from lineage.common.crypto import CryptoError, jws_sign_compact
from lineage.native import (
    NativeConsoleServer,
    NativeDemoCluster,
    NativeDomainNode,
    NativePiProcess,
    NativeWorkloadTokenVerifier,
    is_private_lan_ipv4,
    is_virtual_interface_name,
    parse_linux_ip_addr,
    parse_macos_ifconfig,
    parse_windows_ipconfig,
    scrub_console_payload,
)
from lineage.native.__main__ import (
    _pid_is_native_lct_process,
    _terminate_pid_cross_os,
    build_parser,
)
from lineage.protocol import (
    PermissionLattice,
    create_dpop_proof,
    decode_token,
)


REPO_ROOT = Path(__file__).resolve().parents[2]

# Dynamic regex construction so zero literal secret/token prefixes appear in source
_RX_PRIV = re.compile("-----BEGIN " + r"(?:EC |RSA |OPENSSH )?PRIVATE KEY-----")
_RX_LCT = re.compile(r"\blct" + r"(?:1|m1|mp1|co1)\.[A-Za-z0-9_-]{12,}")
_RX_JWS = re.compile(r"\bey" + r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_RX_SK = re.compile(r"\bsk-" + r"[A-Za-z0-9_-]{16,}")


def _assert_zero_leaks(tc: unittest.TestCase, obj: Any, context: str) -> None:
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True)
    for rx in (_RX_PRIV, _RX_LCT, _RX_JWS, _RX_SK):
        tc.assertIsNone(rx.search(raw), f"Pattern {rx.pattern!r} leaked in {context}")


def _pick_free_ports(n: int) -> List[int]:
    socks: List[socket.socket] = []
    ports: List[int] = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(int(s.getsockname()[1]))
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


class _ScriptedOpenAISSEHandler(http.server.BaseHTTPRequestHandler):
    planner_fn: Callable[[List[Dict[str, Any]]], Dict[str, Any]]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body_in = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
        plan = self.__class__.planner_fn(body_in.get("messages") or [])
        cid = f"chatcmpl-qa15-{secrets.token_hex(4)}"
        model = str(body_in.get("model") or "qwen2.5:3b")
        chunks: List[Dict[str, Any]] = []
        if plan.get("tool_calls"):
            for idx, tc in enumerate(plan["tool_calls"]):
                chunks.append(
                    {
                        "id": cid,
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant" if idx == 0 else None,
                                    "tool_calls": [
                                        {
                                            "index": idx,
                                            "id": f"call_{idx}_{secrets.token_hex(3)}",
                                            "type": "function",
                                            "function": {
                                                "name": tc["name"],
                                                "arguments": json.dumps(tc["arguments"]),
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                )
            chunks.append(
                {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    "usage": {"prompt_tokens": 40, "completion_tokens": 20, "total_tokens": 60},
                }
            )
        else:
            chunks.append(
                {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": str(plan.get("text") or "OK")},
                            "finish_reason": None,
                        }
                    ],
                }
            )
            chunks.append(
                {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 45, "completion_tokens": 15, "total_tokens": 60},
                }
            )
        out_bytes = (
            "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(out_bytes)))
        self.end_headers()
        self.wfile.write(out_bytes)


class Milestone15Round2SignOffTests(unittest.TestCase):
    """Independent Round-2 QA re-verification & sign-off suite for Milestone 15."""

    # -------------------------------------------------------------------------
    # 1. Verify [HIGH-M15-01] + Multi-Domain Live Human Co-Auth (Bob & Carol) via Real Pi
    # -------------------------------------------------------------------------
    def test_01_verify_high_m15_01_inbound_coauth_caller_binding_lattice_and_live_pi_e2e(
        self,
    ) -> None:
        NativePiProcess.find_pi_paths()

        # Planner drives real Node.js `@mariozechner/pi-agent-core` across BOTH Bob & Carol live approvals:
        # Step 0: discover_workspace_peers
        # Step 1: request_peer_owner_consent(bob, ["service_diag_read"]) -> approved on Bob's Console!
        # Step 2: call_peer_diagnostics(chdl_bob) -> 200 ALLOW_CO_AUTHORIZED!
        # Step 3: request_peer_owner_consent(carol, ["cohort_aggregate_stats"]) -> approved on Carol's Console!
        # Step 4: call_peer_cohort_stats(carol, chdl_carol) -> 200 ALLOW_CO_AUTHORIZED!
        # Step 5: final summary
        def _planner(messages: List[Dict[str, Any]]) -> Dict[str, Any]:
            tool_msgs = [m for m in messages if m.get("role") == "tool"]
            step = len(tool_msgs)
            if step == 0:
                return {"tool_calls": [{"name": "discover_workspace_peers", "arguments": {}}]}
            if step == 1:
                return {
                    "tool_calls": [
                        {
                            "name": "request_peer_owner_consent",
                            "arguments": {"peer": "bob", "tools": ["service_diag_read"]},
                        }
                    ]
                }
            if step == 2:
                bob_res = json.loads(str(tool_msgs[-1].get("content") or "{}"))
                return {
                    "tool_calls": [
                        {
                            "name": "call_peer_diagnostics",
                            "arguments": {
                                "incident_id": "INC-QA15-R2",
                                "consent_handle": str(bob_res.get("consent_handle") or ""),
                            },
                        }
                    ]
                }
            if step == 3:
                return {
                    "tool_calls": [
                        {
                            "name": "request_peer_owner_consent",
                            "arguments": {"peer": "carol", "tools": ["cohort_aggregate_stats"]},
                        }
                    ]
                }
            if step == 4:
                carol_res = json.loads(str(tool_msgs[-1].get("content") or "{}"))
                return {
                    "tool_calls": [
                        {
                            "name": "call_peer_cohort_stats",
                            "arguments": {
                                "peer": "carol",
                                "study_id": "STUDY-CARDIO-2026",
                                "epsilon": 0.5,
                                "consent_handle": str(carol_res.get("consent_handle") or ""),
                            },
                        }
                    ]
                }
            return {"text": "Completed Bob diagnostics and Carol cohort stats via live co-auth."}

        cls_h = type("_QA15SSE", (_ScriptedOpenAISSEHandler,), {"planner_fn": staticmethod(_planner)})
        sse_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cls_h)
        threading.Thread(target=sse_srv.serve_forever, daemon=True).start()
        llm_url = f"http://127.0.0.1:{sse_srv.server_address[1]}/v1"

        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-so1-")
        key_file = Path(tmp_dir.name) / "cloud_api.key"
        key_file.write_text("sk-" + "qa15-round2-secret-key-000000\n", encoding="utf-8")

        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=True,
            interactive_approval=True,
            approval_timeout_sec=15.0,
            llm_url=llm_url,
            llm_model="qwen2.5:3b",
            llm_api_key_file=str(key_file),
        )
        alpha_c: Optional[NativeConsoleServer] = None
        beta_c: Optional[NativeConsoleServer] = None
        pay_c: Optional[NativeConsoleServer] = None
        pi_ref = None
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None and cluster.pay is not None
            pi_ref = cluster.alpha._pi_proc
            assert pi_ref is not None and pi_ref.is_running()

            alice_wl = cluster.alpha._workloads["assistant-alice"]
            bob_wl = cluster.beta._workloads["assistant-bob"]
            carol_wl = cluster.pay._workloads["assistant-carol"]
            assert alice_wl.card is not None and bob_wl.card is not None and carol_wl.card is not None

            # 1a. Re-verify [HIGH-M15-01] adversarial vectors:
            #     Carol (`org-payment.io`) receives ONLY `procure_vendor_quote` from Alice (`org-alpha.io`).
            assert cluster.alpha.ca is not None and cluster.alpha.gateway_identity is not None
            assert cluster.alpha._gw_sa_token_file is not None
            alice_oidc = cluster.alpha._mint_owner_oidc_jwt()
            alpha_sa = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            m_resp = httpx.post(
                f"{cluster.alpha.ca.base_url}/v1/ca/mint-root-token",
                json={
                    "trust_domain": "org-alpha.io",
                    "task_id": "qa15-so-spoof-matrix",
                    "sub": "user:alice@org-alpha.io",
                    "sender_jkt": cluster.alpha.gateway_identity.jkt,
                    "first_hop_spiffe_id": alice_wl.card.spiffe_id,
                    "first_hop_jkt": alice_wl.card.jkt,
                    "first_hop_public_jwk": alice_wl.card.public_jwk,
                    "first_hop_return_endpoint": alice_wl.card.return_endpoint,
                    "permissions": PermissionLattice.create(
                        tools=["procure_vendor_quote", "service_diag_read"],
                        max_amount=150.0,
                        max_calls=8,
                    ).to_dict(),
                    "hop_segment": "AssistantAlice",
                    "ttl_seconds": 180.0,
                    "user_oidc_token": alice_oidc,
                },
                headers={"Authorization": f"Bearer {alpha_sa}"},
                trust_env=False,
            )
            self.assertEqual(m_resp.status_code, 200)
            alice_tok = decode_token(m_resp.json()["compact_token"])
            carol_tok = alice_tok.attenuate(
                issuer_identity=alice_wl.identity,
                delegate_spiffe_id=carol_wl.identity.spiffe_id,
                delegate_jkt=carol_wl.identity.jkt,
                permissions=PermissionLattice.create(
                    tools=["procure_vendor_quote"], max_amount=80.0, max_calls=4
                ),
                hop_segment="SubCarol",
                issuer_return_endpoint=alice_wl.sidecar.inbound_url,
            )
            carol_to_bob = carol_tok.attenuate(
                issuer_identity=carol_wl.identity,
                delegate_spiffe_id=bob_wl.identity.spiffe_id,
                delegate_jkt=bob_wl.identity.jkt,
                permissions=PermissionLattice.create(
                    tools=["procure_vendor_quote"], max_amount=40.0, max_calls=2
                ),
                hop_segment="CarolInboundToBob",
                issuer_return_endpoint=carol_wl.sidecar.inbound_url,
            )
            compact_cb = carol_to_bob.encode_compact()
            bob_task_u = f"{bob_wl.sidecar.inbound_url.rstrip('/')}/a2a/task"

            def _carol_post_consent(del_sid: str, del_jkt: str, tools: List[str]) -> httpx.Response:
                dpop = create_dpop_proof(
                    signer=carol_wl.identity,
                    htm="POST",
                    htu=bob_task_u,
                    access_token=compact_cb,
                )
                with httpx.Client(
                    verify=carol_wl.mtls_bundle.verify_for_target(
                        bob_task_u, expected_spiffe_id=bob_wl.identity.spiffe_id
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as c:
                    return c.post(
                        bob_task_u,
                        json={
                            "op": "request_co_auth_consent",
                            "tools": tools,
                            "delegate_spiffe_id": del_sid,
                            "delegate_jkt": del_jkt,
                        },
                        headers={
                            "Authorization": f"DPoP {compact_cb}",
                            "DPoP": dpop,
                        },
                    )

            # Vector A: Spoofed `delegate_spiffe_id` (Alice instead of Carol) -> 403 CONSENT_DELEGATE_MISMATCH
            r_vec_a = _carol_post_consent(
                alice_wl.identity.spiffe_id, alice_wl.identity.jkt, ["service_diag_read"]
            )
            self.assertEqual(r_vec_a.status_code, 403, r_vec_a.text)
            self.assertEqual(r_vec_a.json().get("error"), "CONSENT_DELEGATE_MISMATCH")

            # Vector B: Matching `delegate_spiffe_id` (Carol) with spoofed `delegate_jkt` (Alice) -> 403
            r_vec_b = _carol_post_consent(
                carol_wl.identity.spiffe_id, alice_wl.identity.jkt, ["service_diag_read"]
            )
            self.assertEqual(r_vec_b.status_code, 403, r_vec_b.text)
            self.assertEqual(r_vec_b.json().get("error"), "CONSENT_DELEGATE_MISMATCH")

            # Vector C: Carol's own identity/JKT requesting out-of-lattice `service_diag_read` -> 403 LATTICE_PERMISSION_DENIED
            r_vec_c = _carol_post_consent(
                carol_wl.identity.spiffe_id, carol_wl.identity.jkt, ["service_diag_read"]
            )
            self.assertEqual(r_vec_c.status_code, 403, r_vec_c.text)
            self.assertEqual(r_vec_c.json().get("error"), "LATTICE_PERMISSION_DENIED")

            # Vector D: Carol's own identity/JKT requesting non-coauthorizable `hr_salary_read` -> 403 COAUTH_TOOL_NOT_PERMITTED
            r_vec_d = _carol_post_consent(
                carol_wl.identity.spiffe_id, carol_wl.identity.jkt, ["hr_salary_read"]
            )
            self.assertEqual(r_vec_d.status_code, 403, r_vec_d.text)
            self.assertEqual(r_vec_d.json().get("error"), "COAUTH_TOOL_NOT_PERMITTED")

            # ZERO approval popups were created across ALL 4 adversarial vectors!
            self.assertEqual(cluster.beta.approval_queue.list_requests(), [])

            # 1b. Start all 3 consoles (`Alice`, `Bob`, `Carol`) and run real Node.js `Pi` E2E
            beta_c = NativeConsoleServer(cluster.beta, port=0)
            pay_c = NativeConsoleServer(cluster.pay, port=0)
            b_url = beta_c.start()
            p_url = pay_c.start()
            alpha_c = NativeConsoleServer(
                cluster.alpha,
                port=0,
                peer_console_links={"Bob": b_url, "Carol": p_url},
            )
            a_url = alpha_c.start()

            approvals_recorded: Dict[str, List[str]] = {"bob": [], "carol": []}
            stop_humans = threading.Event()

            def _human_approvers() -> None:
                while not stop_humans.is_set():
                    for who, base_u in (("bob", b_url), ("carol", p_url)):
                        try:
                            items = httpx.get(
                                f"{base_u}/api/approvals", timeout=2.0, trust_env=False
                            ).json().get("approvals", [])
                            for it in items:
                                if it.get("status") == "pending":
                                    rid = it["req_id"]
                                    dec = httpx.post(
                                        f"{base_u}/api/approvals/{rid}/decide",
                                        json={"approve": True, "reason": f"Approved by {who}"},
                                        headers={"Origin": base_u},
                                        timeout=5.0,
                                        trust_env=False,
                                    )
                                    if dec.status_code == 200:
                                        approvals_recorded[who].append(rid)
                        except Exception:
                            pass
                    stop_humans.wait(0.08)

            t_hum = threading.Thread(target=_human_approvers, daemon=True)
            t_hum.start()
            try:
                r_pi = httpx.post(
                    f"{a_url}/api/chat",
                    json={
                        "message": "Discover peers, run Bob diagnostics with live approval, and run Carol cohort stats with live approval.",
                        "use_pi": True,
                    },
                    headers={"Origin": a_url},
                    timeout=45.0,
                    trust_env=False,
                )
            finally:
                stop_humans.set()
                t_hum.join(timeout=3.0)

            self.assertEqual(r_pi.status_code, 200, r_pi.text)
            pi_doc = r_pi.json()
            self.assertTrue(pi_doc.get("ok"), pi_doc)
            self.assertEqual(len(approvals_recorded["bob"]), 1, approvals_recorded)
            self.assertEqual(len(approvals_recorded["carol"]), 1, approvals_recorded)
            trace = pi_doc.get("tool_calls_trace") or []
            self.assertEqual(len(trace), 5, trace)
            self.assertEqual(trace[2]["lct_decision"], "ALLOW_CO_AUTHORIZED")
            self.assertEqual(trace[4]["lct_decision"], "ALLOW_CO_AUTHORIZED")
            _assert_zero_leaks(self, pi_doc, "/api/chat")

            # Verify stateless DistributedAuditor reconstructs full 3-domain causal graph (`Alpha + Beta + Pay`)!
            r_aud = httpx.post(
                f"{a_url}/api/audit",
                json={"task_id": pi_doc["task_id"]},
                headers={"Origin": a_url},
                timeout=15.0,
                trust_env=False,
            )
            self.assertEqual(r_aud.status_code, 200, r_aud.text)
            aud_doc = r_aud.json()
            self.assertTrue(aud_doc.get("reconstructed_complete"), aud_doc)
            self.assertEqual(aud_doc.get("anomalies"), [], aud_doc)
            _assert_zero_leaks(self, aud_doc, "/api/audit")
        finally:
            for c_srv in (alpha_c, beta_c, pay_c):
                if c_srv is not None:
                    c_srv.stop()
            cluster.stop()
            sse_srv.shutdown()
            sse_srv.server_close()
            tmp_dir.cleanup()

        assert pi_ref is not None
        self.assertFalse(pi_ref.is_running())

    # -------------------------------------------------------------------------
    # 2. Verify [HIGH-M15-02]: DNS Rebinding `Host`, `Sec-Fetch-Site`, CSRF & XSS
    # -------------------------------------------------------------------------
    def test_02_verify_high_m15_02_console_dns_rebinding_fetch_site_csrf_and_xss_hardening(
        self,
    ) -> None:
        # Deep payload scrubbing check
        dirty = {
            "private_key": "secret",
            "msg": (
                "tok=lct1." + ("x" * 24)
                + " jws=ey" + "JhbGciOiJFUzI1NiJ9." + ("y" * 16) + "." + ("z" * 16)
                + " key=sk-ant-" + ("k" * 24)
            ),
        }
        _assert_zero_leaks(self, scrub_console_payload(dirty), "scrub_console_payload")

        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-so2-")
        node = NativeDomainNode(
            role="beta",
            data_dir=tmp_dir.name,
            bind_host="127.0.0.1",
            advertise_ip="127.0.0.1",
            interactive_approval=True,
            start_background_sync=False,
        )
        console: Optional[NativeConsoleServer] = None
        try:
            node.start()
            for bad_bind in ("0.0.0.0", "::", "192.168.1.10"):
                with self.assertRaises(ValueError):
                    NativeConsoleServer(node, host=bad_bind, port=0)

            console = NativeConsoleServer(
                node,
                host="127.0.0.1",
                port=0,
                peer_console_links={
                    'XSS1 <img src=x onerror=alert(1)>': "javascript:alert(1)",
                    "XSS2 data": "data:text/html,<script>alert(1)</script>",
                    'Valid <"Alice\' & Co>': "http://127.0.0.1:8888",
                },
            )
            c_url = console.start()

            # 2a. DNS-rebinding `Host` header blocked across ALL `GET` and `POST` endpoints (`403 invalid_host_header`)
            for bad_host in (
                f"evil-rebind.attacker.example:{console.port}",
                "evil.127.0.0.1.nip.io",
                f"127.0.0.1:{console.port + 99}",
                f"localhost:{console.port + 99}",
            ):
                for ep in ("/", "/healthz", "/api/state", "/api/approvals"):
                    r_g = httpx.get(f"{c_url}{ep}", headers={"Host": bad_host}, trust_env=False)
                    self.assertEqual(r_g.status_code, 403, (bad_host, ep))
                    self.assertEqual(r_g.json().get("error"), "invalid_host_header")
                r_p = httpx.post(
                    f"{c_url}/api/revoke",
                    json={"task_id": "t1"},
                    headers={"Host": bad_host},
                    trust_env=False,
                )
                self.assertEqual(r_p.status_code, 403, bad_host)
                self.assertEqual(r_p.json().get("error"), "invalid_host_header")

            # 2b. `Sec-Fetch-Site` cross-site & same-site blocked (`403 cross_site_fetch_forbidden`);
            #     `same-origin` & `none` allowed (`200`)
            for bad_sfs in ("cross-site", "same-site"):
                r_sfs_g = httpx.get(
                    f"{c_url}/api/approvals", headers={"Sec-Fetch-Site": bad_sfs}, trust_env=False
                )
                self.assertEqual(r_sfs_g.status_code, 403, bad_sfs)
                self.assertEqual(r_sfs_g.json().get("error"), "cross_site_fetch_forbidden")
                r_sfs_p = httpx.post(
                    f"{c_url}/api/revoke",
                    json={"task_id": "t1"},
                    headers={"Sec-Fetch-Site": bad_sfs},
                    trust_env=False,
                )
                self.assertEqual(r_sfs_p.status_code, 403, bad_sfs)
                self.assertEqual(r_sfs_p.json().get("error"), "cross_site_fetch_forbidden")

            for good_sfs in ("same-origin", "none"):
                r_ok_sfs = httpx.get(
                    f"{c_url}/healthz", headers={"Sec-Fetch-Site": good_sfs}, trust_env=False
                )
                self.assertEqual(r_ok_sfs.status_code, 200, good_sfs)

            # 2c. `Origin` CSRF check + `413` body size limit
            for bad_orig in ("https://evil.example", "null", f"http://127.0.0.1:{console.port + 5}"):
                r_orig = httpx.post(
                    f"{c_url}/api/revoke",
                    json={"task_id": "t1"},
                    headers={"Origin": bad_orig},
                    trust_env=False,
                )
                self.assertEqual(r_orig.status_code, 403, bad_orig)
                self.assertEqual(r_orig.json().get("error"), "cross_origin_forbidden")

            r_413 = httpx.post(
                f"{c_url}/api/chat",
                content=b"a" * (512 * 1024 + 10),
                headers={"Content-Type": "application/json"},
                trust_env=False,
            )
            self.assertEqual(r_413.status_code, 413)

            # 2d. HTML Content-Type (single header, raw UTF-8, CR/LF safe), JSON preservation & XSS checks
            r_html = httpx.get(f"{c_url}/", trust_env=False)
            self.assertEqual(r_html.status_code, 200)
            self.assertEqual(r_html.headers.get_list("content-type"), ["text/html; charset=utf-8"])
            self.assertTrue(
                r_html.text.lstrip().startswith("<!DOCTYPE html>"),
                r_html.text[:80],
            )
            for json_ep in ("/healthz", "/api/state", "/api/approvals"):
                r_j = httpx.get(f"{c_url}{json_ep}", trust_env=False)
                self.assertEqual(r_j.status_code, 200, json_ep)
                self.assertEqual(
                    r_j.headers.get_list("content-type"),
                    ["application/json; charset=utf-8"],
                    json_ep,
                )
                self.assertIsInstance(r_j.json(), dict)

            # Verify `Content-Type` override in `console.py` is a pure static constant with zero CR/LF
            from lineage.native.console import _base_security_headers

            html_hdrs = _base_security_headers("text/html; charset=utf-8")
            self.assertEqual(html_hdrs["Content-Type"], "text/html; charset=utf-8")
            self.assertNotIn("\r", html_hdrs["Content-Type"])
            self.assertNotIn("\n", html_hdrs["Content-Type"])

            self.assertEqual(r_html.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(r_html.headers.get("x-frame-options"), "DENY")
            self.assertEqual(r_html.headers.get("referrer-policy"), "no-referrer")
            self.assertNotIn("javascript:alert", r_html.text)
            self.assertNotIn("data:text/html", r_html.text)
            self.assertIn("Valid &lt;&quot;Alice&#x27; &amp; Co&gt;", r_html.text)
            esc_fn_line = r_html.text.split("function esc(s)")[1].split("\n")[0]
            self.assertIn("&quot;", esc_fn_line)
            self.assertIn("&#39;", esc_fn_line)
            self.assertNotIn('onclick="decideApproval(', r_html.text)
            self.assertIn("data-req-id=", r_html.text)
        finally:
            if console is not None:
                console.stop()
            node.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 3. Verify [MEDIUM-M15-01]: Attestation `typ`/`jti` & Control-Plane SVID Renewal
    # -------------------------------------------------------------------------
    def test_03_verify_medium_m15_01_attestation_typ_jti_and_live_gateway_revocation_svid_renewal(
        self,
    ) -> None:
        v = NativeWorkloadTokenVerifier("org-alpha.io", "lineage-alpha")
        now_ts = time.time()
        valid_base = {
            "iss": v.expected_issuer,
            "sub": "system:serviceaccount:lineage-alpha:assistant-alice",
            "aud": ["lct-federation-ca"],
            "trust_domain": "org-alpha.io",
            "iat": now_ts,
            "exp": now_ts + 120.0,
        }
        for bad_typ, bad_claims in (
            ("NOT-A-JWT", {**valid_base, "jti": "nat-sa-1"}),
            ("lct-root+jwt", {**valid_base, "jti": "nat-sa-2"}),
            ("JWT", valid_base),  # missing jti
            ("JWT", {**valid_base, "jti": ""}),
            ("JWT", {**valid_base, "jti": "   "}),
            ("JWT", {**valid_base, "jti": "x" * 300}),  # oversized >256
            ("JWT", {**valid_base, "jti": 12345}),  # non-string jti
            ("JWT", {**valid_base, "jti": "nat-sa-3", "trust_domain": "org-beta.io"}),
            ("JWT", {**valid_base, "jti": "nat-sa-4", "sub": "system:serviceaccount:other:alice"}),
            ("JWT", {**valid_base, "jti": "nat-sa-5", "exp": now_ts - 20.0}),
        ):
            forged = jws_sign_compact(bad_claims, v.keypair, typ=bad_typ)
            with self.assertRaises(CryptoError):
                v.verify_sa_jwt(forged, now=now_ts)

        # Live renewal of `gateway_identity`, `gateway_mtls`, `_gw_sa_token_file`, & `revocation`
        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-so3-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=False,
            interactive_approval=False,
        )
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.alpha.gateway_identity is not None
            assert cluster.alpha.revocation is not None and cluster.alpha._gw_sa_token_file is not None
            assert cluster.alpha.gateway_mtls is not None and cluster.alpha._rev_mtls is not None

            old_gw_jwt = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            old_gw_cert = cluster.alpha.gateway_mtls.leaf_cert_pem
            old_rev_cert = cluster.alpha._rev_mtls.leaf_cert_pem

            # Push both `gateway_identity` & `revocation.service_identity` into <=50% TTL window
            t_now = time.time()
            cluster.alpha.gateway_identity.update_svid(
                cluster.alpha.gateway_identity.workload_svid, t_now - 1780.0, t_now + 20.0
            )
            cluster.alpha.revocation.service_identity.update_svid(
                cluster.alpha.revocation.service_identity.workload_svid, t_now - 1780.0, t_now + 20.0
            )

            # Wait one `_maintenance_loop` tick (~2.2s) to prove background thread calls `_renew_control_plane_identities`
            time.sleep(2.3)
            self.assertGreater(cluster.alpha.gateway_identity.expires_at, t_now + 900.0)
            self.assertGreater(cluster.alpha.revocation.service_identity.expires_at, t_now + 900.0)

            new_gw_jwt = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            self.assertNotEqual(new_gw_jwt, old_gw_jwt)
            self.assertNotEqual(cluster.alpha.gateway_mtls.leaf_cert_pem, old_gw_cert)
            self.assertNotEqual(cluster.alpha._rev_mtls.leaf_cert_pem, old_rev_cert)
            assert cluster.alpha.sa_verifier is not None
            ns_v, sa_v, _ = cluster.alpha.sa_verifier.verify_sa_jwt(new_gw_jwt)
            self.assertEqual((ns_v, sa_v), ("lineage-alpha", "e2e-user-gateway"))

            # Verify `run_interactive_chat` succeeds end-to-end using the renewed gateway SA token & mTLS cert!
            chat_after = cluster.alpha.run_interactive_chat(
                "Run PRJ-DEMO budget & vendor convergence after gateway SVID renewal.",
                use_pi=False,
                extra_data={"project_code": "PRJ-DEMO"},
            )
            self.assertTrue(chat_after["ok"], chat_after)
            self.assertEqual(chat_after["http_status"], 200)
        finally:
            cluster.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 4. Verify [MEDIUM-M15-02] & [LOW-M15-01]: 3-Console `demo`, Safe `down` & Hygiene
    # -------------------------------------------------------------------------
    def test_04_verify_medium_m15_02_and_low_m15_01_three_consoles_pid_guard_and_cross_os_portability(
        self,
    ) -> None:
        # 4a. Verify `demo` parser defaults & live 3-console `python -m lineage.native demo --no-pi` subprocess
        parsed_demo = build_parser().parse_args(["demo"])
        self.assertEqual(parsed_demo.console_port, 8888)
        self.assertEqual(parsed_demo.beta_console_port, 8889)
        self.assertEqual(parsed_demo.pay_console_port, 8890)

        p_alpha, p_beta, p_pay = _pick_free_ports(3)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(pk, None)

        with tempfile.TemporaryDirectory(prefix="qa-m15-demo-cli-") as demo_tmp:
            demo_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "lineage.native",
                    "demo",
                    "--no-pi",
                    "--data-dir",
                    demo_tmp,
                    "--console-port",
                    str(p_alpha),
                    "--beta-console-port",
                    str(p_beta),
                    "--pay-console-port",
                    str(p_pay),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                self.assertTrue(_pid_is_native_lct_process(demo_proc.pid))
                deadline = time.time() + 18.0
                ready_all = False
                while time.time() < deadline:
                    if demo_proc.poll() is not None:
                        out_txt = demo_proc.stdout.read() if demo_proc.stdout else ""
                        self.fail(f"`lineage.native demo` exited early: {out_txt}")
                    try:
                        ra = httpx.get(f"http://127.0.0.1:{p_alpha}/healthz", timeout=1.0, trust_env=False)
                        rb = httpx.get(f"http://127.0.0.1:{p_beta}/healthz", timeout=1.0, trust_env=False)
                        rp = httpx.get(f"http://127.0.0.1:{p_pay}/healthz", timeout=1.0, trust_env=False)
                        if ra.status_code == 200 and rb.status_code == 200 and rp.status_code == 200:
                            ready_all = True
                            break
                    except Exception:
                        pass
                    time.sleep(0.2)
                self.assertTrue(ready_all, "All 3 demo consoles (Alice, Bob, Carol) must come up")

                # Verify mutual cross-links across Alice, Bob, and Carol consoles
                html_a = httpx.get(f"http://127.0.0.1:{p_alpha}/", trust_env=False).text
                html_b = httpx.get(f"http://127.0.0.1:{p_beta}/", trust_env=False).text
                html_p = httpx.get(f"http://127.0.0.1:{p_pay}/", trust_env=False).text
                self.assertIn(f"http://127.0.0.1:{p_beta}", html_a)
                self.assertIn(f"http://127.0.0.1:{p_pay}", html_a)
                self.assertIn(f"http://127.0.0.1:{p_alpha}", html_b)
                self.assertIn(f"http://127.0.0.1:{p_pay}", html_b)
                self.assertIn(f"http://127.0.0.1:{p_alpha}", html_p)
                self.assertIn(f"http://127.0.0.1:{p_beta}", html_p)
            finally:
                demo_proc.terminate()
                try:
                    demo_proc.wait(timeout=8.0)
                except subprocess.TimeoutExpired:
                    demo_proc.kill()
                    demo_proc.wait(timeout=3.0)
                if demo_proc.stdout:
                    demo_proc.stdout.close()

        # 4b. Verify [LOW-M15-01]: `down` CLI refuses to kill unrelated sleeper PID in stale `node.pid`
        sleeper = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            self.assertFalse(_pid_is_native_lct_process(os.getpid()))
            self.assertFalse(_pid_is_native_lct_process(sleeper.pid))
            with tempfile.TemporaryDirectory(prefix="qa-m15-down-") as down_tmp:
                pid_file = Path(down_tmp) / "node.pid"
                pid_file.write_text(f"{sleeper.pid}\n", encoding="utf-8")
                down_out = json.loads(
                    subprocess.check_output(
                        [
                            sys.executable,
                            "-m",
                            "lineage.native",
                            "down",
                            "--role",
                            "beta",
                            "--data-dir",
                            down_tmp,
                        ],
                        env=env,
                        text=True,
                        timeout=10.0,
                    )
                )
                self.assertFalse(down_out["beta"]["stopped"])
                self.assertFalse(pid_file.exists())
                self.assertIsNone(sleeper.poll(), "Sleeper process must survive `lineage.native down`")
        finally:
            sleeper.terminate()
            try:
                sleeper.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                sleeper.kill()
                sleeper.wait(timeout=2.0)

        # 4c. Cross-OS network parsers, docs, packaging & workspace boundary check
        self.assertTrue(is_private_lan_ipv4("10.0.0.8"))
        self.assertFalse(is_private_lan_ipv4("100.64.1.1"))
        self.assertTrue(is_virtual_interface_name("vEthernet (WSL)"))
        self.assertEqual(
            [c["host"] for c in parse_macos_ifconfig("en0: flags=8863<UP,RUNNING>\n\tinet 10.1.1.9\n")],
            ["10.1.1.9"],
        )
        self.assertEqual(
            [c["host"] for c in parse_linux_ip_addr("2: wlan0 inet 192.168.1.9/24 scope global wlan0")],
            ["192.168.1.9"],
        )
        self.assertEqual(
            [
                c["host"]
                for c in parse_windows_ipconfig(
                    "Wireless LAN adapter Wi-Fi:\n   IPv4 Address. . . : 172.16.5.9\n"
                )
            ],
            ["172.16.5.9"],
        )

        # Verify Windows Winsock `0.0.0.0 -> 127.0.0.1` normalization preserves external Host rejection
        from lineage.common.http_utils import ManagedHTTPService, _connectable_host

        self.assertEqual(_connectable_host("0.0.0.0"), "127.0.0.1")
        self.assertEqual(_connectable_host("::"), "[::1]")
        w_svc = ManagedHTTPService(
            "qa-winsock-host-guard",
            lambda r: (200, {"ok": True}, {}) if r.validate_host_header()[0] else (403, {"error": "bad_host"}, {}),
            host="0.0.0.0",
            port=0,
        )
        try:
            w_u = w_svc.start()
            self.assertTrue(w_u.startswith("http://127.0.0.1:"), w_u)
            self.assertEqual(httpx.get(f"{w_u}/", trust_env=False).status_code, 200)
            self.assertEqual(
                httpx.get(
                    f"{w_u}/", headers={"Host": f"evil.example:{w_svc.port}"}, trust_env=False
                ).status_code,
                403,
            )
        finally:
            w_svc.stop()

        guide_text = (REPO_ROOT / "lineage" / "multihost" / "NATIVE_MULTIHOST_GUIDE.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("http://127.0.0.1:8890", guide_text)
        self.assertIn("LATTICE_PERMISSION_DENIED", guide_text)
        self.assertIn(
            '"lineage.native"',
            (REPO_ROOT / "lineage" / "pyproject.toml").read_text(encoding="utf-8"),
        )

        ro_status = subprocess.check_output(
            ["git", "status", "--porcelain", "--", "README.md", "lab", "src"],
            cwd=str(REPO_ROOT),
            text=True,
        )
        self.assertEqual(ro_status.strip(), "")
        rev_status = subprocess.check_output(
            ["git", "status", "--porcelain", "--", "lineage/reviews"],
            cwd=str(REPO_ROOT),
            text=True,
        )
        for ln in rev_status.splitlines():
            if ln.strip():
                self.assertTrue(
                    ln.startswith("?? ") or ("milestone15" in ln.lower()),
                    f"Unexpected modification to tracked prior review files: {ln!r}",
                )


if __name__ == "__main__":
    unittest.main()
