"""Milestone 15 Test Suite: Zero-Docker Cross-OS Native Runtime + Real Interactive Pi Console.

Validates:
1. Zero-Docker 4-Domain Native Stack (`platform + alpha + beta + pay`, ZERO `alpha-directory`)
   with Static vs. Dynamic separation, neutral `org-platform.io` discovery, real mTLS 1.3
   cross-domain workspace convergence, stateless `DistributedAuditor`, and SQLite WAL
   platform restart persistence without Bob re-registering;
2. Live Human-in-the-Loop Co-Authorization Approval on Bob (`org-beta.io`):
   Alice NEVER holds Bob's OIDC credential beforehand -> Bob Deny returns `403 OWNER_CONSENT_DENIED`
   + signed audit entry -> Bob Approve mints real local RS256 OIDC + `CoAuthorizedToken` ->
   Alice completes protected call (`200 ALLOW_CO_AUTHORIZED`) + policy-blocked `hr_salary_read`
   fails before human prompt + `DistributedAuditor` reconstructs full causal graph;
3. Real Native Node.js `@mariozechner/pi-agent-core` (`lineage/pi_agent/server.mjs`) spawned
   behind native Python `LineageSidecar` + built-in `127.0.0.1` Web Console security (`GET /`,
   `/api/state`, `/api/chat`, `/api/approvals`, `/api/audit`, `/api/revoke`, cross-origin `403`,
   security headers, zero leaked secrets/wire tokens, clean process shutdown);
4. Cross-OS `net_detect.py` parsers (macOS `ifconfig`, Linux `ip`, Windows English & Chinese
   `ipconfig` filtering VPN/VMware/WSL/CGNAT), `NativeWorkloadTokenVerifier` cryptographic
   checks, `0700`/`0600` state hygiene, non-loopback console rejection, and CLI wiring.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import unittest

import httpx

from lineage.common.crypto import jws_sign_compact
from lineage.native import (
    NativeConsoleServer,
    NativeDemoCluster,
    NativeDomainNode,
    NativePiProcess,
    NativeWorkloadTokenVerifier,
    detect_native_lan_ipv4,
    is_private_lan_ipv4,
    is_virtual_interface_name,
    parse_linux_ip_addr,
    parse_macos_ifconfig,
    parse_windows_ipconfig,
)
from lineage.native.__main__ import (
    _pid_is_native_lct_process,
    _terminate_pid_cross_os,
    build_parser,
)
from lineage.protocol import PermissionLattice, create_dpop_proof, decode_token


_DUMMY_TEST_API_KEY = "sk-" + "test-m15-secret-never-leak"
_SECRET_LEAK_RES = (
    re.compile("-----" + "BEGIN (?:EC |RSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:lct1|lctm1|lctmp1|lctco1)\.[A-Za-z0-9_-]{12,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(re.escape(_DUMMY_TEST_API_KEY)),
)


def _assert_zero_secret_leaks(test_case: unittest.TestCase, obj: Any, label: str) -> None:
    raw = json.dumps(obj, sort_keys=True) if not isinstance(obj, str) else obj
    for pat in _SECRET_LEAK_RES:
        m = pat.search(raw)
        test_case.assertIsNone(m, f"Secret pattern {pat.pattern!r} leaked in {label}: {m}")


class _MockOpenAISSEHandler(http.server.BaseHTTPRequestHandler):
    planner_fn: Callable[[List[Dict[str, Any]]], Dict[str, Any]]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        req_json = json.loads(raw)
        plan = self.__class__.planner_fn(req_json.get("messages") or [])
        comp_id = f"chatcmpl-m15-{secrets.token_hex(4)}"
        model_id = str(req_json.get("model") or "qwen2.5:3b")

        chunks: List[Dict[str, Any]] = []
        if plan.get("tool_calls"):
            for idx, tc in enumerate(plan["tool_calls"]):
                chunks.append(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "model": model_id,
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
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "model": model_id,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    "usage": {"prompt_tokens": 55, "completion_tokens": 22, "total_tokens": 77},
                }
            )
        else:
            chunks.append(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "model": model_id,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": str(plan.get("text") or "Done.")},
                            "finish_reason": None,
                        }
                    ],
                }
            )
            chunks.append(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "model": model_id,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 20, "total_tokens": 80},
                }
            )

        body = ("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_mock_openai_sse(
    planner_fn: Callable[[List[Dict[str, Any]]], Dict[str, Any]]
) -> Tuple[http.server.ThreadingHTTPServer, str]:
    cls = type("_M15SSEHandler", (_MockOpenAISSEHandler,), {"planner_fn": staticmethod(planner_fn)})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1"


class TestMilestone15NativeCrossOSAndPiConsole(unittest.TestCase):
    """Comprehensive tests for Zero-Docker Cross-OS Native Runtime & Interactive Pi Console."""

    # -------------------------------------------------------------------------
    # Test 1: Zero-Docker 4-Domain Stack + Neutral Platform + Restart Persistence
    # -------------------------------------------------------------------------
    def test_01_zero_docker_four_domain_stack_neutral_platform_and_restart_persistence(self) -> None:
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m15-t1-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=False,
            interactive_approval=False,
        )
        try:
            boot_info = cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None and cluster.platform is not None

            # 1. Verify crisp Static vs Dynamic state separation & ZERO alpha-directory dependency
            snap = cluster.alpha.get_state_snapshot()
            self.assertIn("static_config", snap)
            self.assertIn("dynamic_state", snap)
            self.assertEqual(snap["static_config"]["trust_domain"], "org-alpha.io")
            self.assertEqual(
                snap["static_config"]["discovery_platform"]["trust_domain"], "org-platform.io"
            )
            self.assertTrue(
                snap["static_config"]["discovery_platform"]["neutral_zero_alpha_dependency"]
            )
            self.assertNotIn("alpha-directory", json.dumps(snap))
            self.assertEqual(snap["dynamic_state"]["runtime"], "native_zero_docker")

            # 2. Verify Alice discovers Bob (workspace.tech_review), Carol, and Vault on org-platform.io
            tech_peers = cluster.alpha.discover_peers(skill="workspace.tech_review")
            self.assertEqual(len(tech_peers), 1, tech_peers)
            self.assertEqual(
                tech_peers[0]["spiffe_id"],
                "spiffe://org-beta.io/ns/lineage-beta/sa/assistant-bob",
            )
            all_peers = snap["discovered_peers"]
            self.assertGreaterEqual(len(all_peers), 5)

            # 3. Execute real cross-domain workspace convergence over mTLS 1.3 + OIDC Root LCT
            chat_res = cluster.alpha.run_interactive_chat(
                "Launch Project PRJ-DEMO: run cloud budget review with Bob and vendor procurement with Carol, then lock project escrow.",
                use_pi=False,
                extra_data={"project_code": "PRJ-DEMO"},
            )
            self.assertTrue(chat_res["ok"], chat_res)
            self.assertEqual(chat_res["http_status"], 200)
            locks = (
                (chat_res.get("data") or {})
                .get("vault_convergence", {})
                .get("upstream_body", {})
                .get("completed_locks", [])
            )
            self.assertEqual(len(locks), 2, chat_res)

            # 4. Stateless DistributedAuditor reconstructs 100% causal graph across native domains
            aud = cluster.alpha.run_distributed_audit(chat_res["task_id"])
            self.assertTrue(aud["reconstructed_complete"], aud)
            self.assertEqual(aud["anomalies"], [], aud)
            self.assertGreaterEqual(aud["entry_count"], 5)

            # 5. Restart ONLY neutral org-platform.io (SQLite WAL) WITHOUT Bob re-registering!
            orig_anchor = cluster.platform.trust_anchor
            new_anchor = cluster.restart_platform_only()
            self.assertEqual(new_anchor, orig_anchor)
            persisted_peers = cluster.alpha.discover_peers(skill="workspace.tech_review")
            self.assertEqual(len(persisted_peers), 1, persisted_peers)
            self.assertEqual(
                persisted_peers[0]["spiffe_id"],
                "spiffe://org-beta.io/ns/lineage-beta/sa/assistant-bob",
            )
            _assert_zero_secret_leaks(self, snap, "state_snapshot")
            _assert_zero_secret_leaks(self, chat_res, "chat_res")
            _assert_zero_secret_leaks(self, aud, "audit_res")
        finally:
            cluster.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 2: Live Human Co-Auth Approval — Deny (403) + Approve (200) + Audit
    # -------------------------------------------------------------------------
    def test_02_live_human_co_auth_approval_deny_403_and_approve_200(self) -> None:
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m15-t2-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=False,
            interactive_approval=True,
            approval_timeout_sec=15.0,
        )
        beta_console: Optional[NativeConsoleServer] = None
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None
            beta_console = NativeConsoleServer(cluster.beta, port=0)
            beta_url = beta_console.start()

            alice_wl = cluster.alpha._workloads["assistant-alice"]
            bob_wl = cluster.beta._workloads["assistant-bob"]
            assert alice_wl.card is not None and bob_wl.card is not None

            # Mint real OIDC-backed Root LCT for Alice on task_id
            tid = "task-m15-live-coauth"
            alice_oidc = cluster.alpha._mint_owner_oidc_jwt()
            sa_jwt = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            perms = PermissionLattice.create(
                tools=["service_diag_read", "commit_joint_change"],
                max_amount=100.0,
                max_calls=12,
            )
            assert cluster.alpha.ca is not None and cluster.alpha.gateway_identity is not None
            m_resp = httpx.post(
                f"{cluster.alpha.ca.base_url}/v1/ca/mint-root-token",
                json={
                    "trust_domain": "org-alpha.io",
                    "task_id": tid,
                    "sub": "user:alice@org-alpha.io",
                    "sender_jkt": cluster.alpha.gateway_identity.jkt,
                    "first_hop_spiffe_id": alice_wl.card.spiffe_id,
                    "first_hop_jkt": alice_wl.card.jkt,
                    "first_hop_public_jwk": alice_wl.card.public_jwk,
                    "first_hop_return_endpoint": alice_wl.card.return_endpoint,
                    "permissions": perms.to_dict(),
                    "hop_segment": "AssistantAlice",
                    "ttl_seconds": 300.0,
                    "user_oidc_token": alice_oidc,
                },
                headers={"Authorization": f"Bearer {sa_jwt}"},
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(m_resp.status_code, 200, m_resp.text)
            from lineage.protocol import decode_token, verify_lineage_token_cryptography

            compact_root = m_resp.json()["compact_token"]
            parsed_root = decode_token(compact_root)
            vres = verify_lineage_token_cryptography(
                parsed_root, cluster.alpha.syncer.trust_resolver
            )
            req_ctx = alice_wl.sidecar.active_requests.register(
                compact_token=compact_root,
                parsed_token=parsed_root,
                verification=vres,
            )
            proxy_url = f"{alice_wl.sidecar._outbound_http.base_url}/v1/proxy/call"
            lb_hdr = {"X-LCT-Loopback-Auth": alice_wl.sidecar.loopback_secret}

            # 1. Unilateral call to Bob's protected service_diag_read -> 403 CROSS_PRINCIPAL_DENIED
            r_uni = httpx.post(
                proxy_url,
                json={
                    "action": "call_tool",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "service_diag_read",
                            "arguments": {"incident_id": "INC-M15-1"},
                        },
                    },
                },
                headers=lb_hdr,
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_uni.status_code, 403, r_uni.text)
            self.assertIn("CROSS_PRINCIPAL_DENIED", r_uni.text)

            def _wait_and_decide_on_bob(approve: bool, reason: str) -> Dict[str, Any]:
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    items = httpx.get(
                        f"{beta_url}/api/approvals", timeout=3.0, trust_env=False
                    ).json().get("approvals", [])
                    pending = [x for x in items if x.get("status") == "pending"]
                    if pending:
                        rid = pending[0]["req_id"]
                        dec = httpx.post(
                            f"{beta_url}/api/approvals/{rid}/decide",
                            json={"approve": approve, "reason": reason},
                            timeout=5.0,
                            trust_env=False,
                        )
                        self.assertEqual(dec.status_code, 200, dec.text)
                        return dec.json()
                    time.sleep(0.08)
                raise AssertionError("Timed out waiting for pending approval on Bob console")

            # 2. PASS A: Alice requests consent WITHOUT Bob's OIDC -> Bob DENIES -> 403 OWNER_CONSENT_DENIED!
            deny_box: Dict[str, Any] = {}

            def _deny_worker() -> None:
                deny_box["dec"] = _wait_and_decide_on_bob(False, "Not right now")

            t_deny = threading.Thread(target=_deny_worker, daemon=True)
            t_deny.start()
            r_denied = httpx.post(
                proxy_url,
                json={
                    "action": "request_peer_consent",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["service_diag_read"],
                    "timeout": 15.0,
                },
                headers=lb_hdr,
                timeout=20.0,
                trust_env=False,
            )
            t_deny.join(timeout=5.0)
            self.assertEqual(r_denied.status_code, 403, r_denied.text)
            denied_doc = r_denied.json()
            self.assertEqual(
                denied_doc.get("upstream_body", {}).get("error") or denied_doc.get("error"),
                "OWNER_CONSENT_DENIED",
                denied_doc,
            )
            self.assertEqual(deny_box["dec"]["status"], "denied")
            bob_audit_events = bob_wl.sidecar.get_recent_audit_events(limit=20)
            self.assertTrue(
                any(ev.get("error_code") == "OWNER_CONSENT_DENIED" for ev in bob_audit_events),
                bob_audit_events,
            )

            # 3. PASS B: Alice retries WITHOUT Bob's OIDC -> Bob APPROVES -> Beta STS + CA mints real CoAuthorizedToken!
            approve_box: Dict[str, Any] = {}

            def _approve_worker() -> None:
                approve_box["dec"] = _wait_and_decide_on_bob(True, "Approved for INC-M15-1")

            t_app = threading.Thread(target=_approve_worker, daemon=True)
            t_app.start()
            r_ok = httpx.post(
                proxy_url,
                json={
                    "action": "request_peer_consent",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["service_diag_read"],
                    "timeout": 15.0,
                },
                headers=lb_hdr,
                timeout=20.0,
                trust_env=False,
            )
            t_app.join(timeout=5.0)
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            chdl = str(r_ok.json().get("consent_handle") or "")
            self.assertTrue(chdl.startswith("chdl-"), r_ok.json())
            self.assertEqual(approve_box["dec"]["status"], "approved")
            _assert_zero_secret_leaks(self, r_ok.json(), "consent_response")

            # 4. Invoke Bob's protected service_diag_read with opaque chdl-... -> 200 ALLOW_CO_AUTHORIZED!
            r_co = httpx.post(
                proxy_url,
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_ctx.request_id,
                    "consent_handle": chdl,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "service_diag_read",
                            "arguments": {"incident_id": "INC-M15-1"},
                        },
                    },
                },
                headers=lb_hdr,
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_co.status_code, 200, r_co.text)
            self.assertIn("CO_AUTHORIZED", json.dumps(r_co.json()))

            # 5. Policy-blocked owner-only tool (`hr_salary_read`) rejected BEFORE human approval popup!
            r_hr = httpx.post(
                proxy_url,
                json={
                    "action": "request_peer_consent",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["hr_salary_read"],
                },
                headers=lb_hdr,
                timeout=5.0,
                trust_env=False,
            )
            self.assertEqual(r_hr.status_code, 403, r_hr.text)

            # 6. Stateless DistributedAuditor reconstructs full cross-domain causal graph
            aud = cluster.alpha.run_distributed_audit(tid)
            self.assertTrue(aud["reconstructed_complete"], aud)
            self.assertEqual(aud["anomalies"], [], aud)
            self.assertGreaterEqual(aud["entry_count"], 4)
        finally:
            if beta_console is not None:
                beta_console.stop()
            cluster.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 3: Real Native Node.js Pi Process + Web Console Security & E2E Flow
    # -------------------------------------------------------------------------
    def test_03_real_native_node_pi_process_and_web_console_security(self) -> None:
        # Ensure Node.js & @mariozechner/pi-agent-core are available
        NativePiProcess.find_pi_paths()

        # Scripted deterministic OpenAI-compatible SSE planner exercising real Pi tool loop:
        # Turn 0: discover_workspace_peers
        # Turn 1: unilateral call_peer_diagnostics (expects 403 CROSS_PRINCIPAL_DENIED)
        # Turn 2: request_peer_owner_consent(bob, ["service_diag_read"]) -> triggers live Bob UI!
        # Turn 3: call_peer_diagnostics with returned chdl-... (expects 200 ALLOW_CO_AUTHORIZED)
        # Turn 4: call_peer_private_tool(bob, "hr_salary_read") (expects 403 DENY)
        # Turn 5: final summary
        def _planner(messages: List[Dict[str, Any]]) -> Dict[str, Any]:
            tool_msgs = [m for m in messages if m.get("role") == "tool"]
            step = len(tool_msgs)
            if step == 0:
                return {"tool_calls": [{"name": "discover_workspace_peers", "arguments": {}}]}
            if step == 1:
                return {
                    "tool_calls": [
                        {"name": "call_peer_diagnostics", "arguments": {"incident_id": "INC-PI-M15"}}
                    ]
                }
            if step == 2:
                return {
                    "tool_calls": [
                        {
                            "name": "request_peer_owner_consent",
                            "arguments": {"peer": "bob", "tools": ["service_diag_read"]},
                        }
                    ]
                }
            if step == 3:
                consent_res = json.loads(str(tool_msgs[-1].get("content") or "{}"))
                chdl = str(consent_res.get("consent_handle") or "")
                return {
                    "tool_calls": [
                        {
                            "name": "call_peer_diagnostics",
                            "arguments": {"incident_id": "INC-PI-M15", "consent_handle": chdl},
                        }
                    ]
                }
            if step == 4:
                return {
                    "tool_calls": [
                        {
                            "name": "call_peer_private_tool",
                            "arguments": {"peer": "bob", "tool_name": "hr_salary_read"},
                        }
                    ]
                }
            return {
                "text": "Discovered peers on org-platform.io, received live human co-auth from Bob for INC-PI-M15 diagnostics, and confirmed hr_salary_read was blocked 403."
            }

        mock_srv, mock_llm_url = _start_mock_openai_sse(_planner)
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m15-t3-")
        key_file = Path(tmp_dir.name) / "api.key"
        key_file.write_text(_DUMMY_TEST_API_KEY + "\n", encoding="utf-8")

        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=True,
            interactive_approval=True,
            approval_timeout_sec=20.0,
            llm_url=mock_llm_url,
            llm_model="qwen2.5:3b",
            llm_api_key_file=str(key_file),
        )
        alpha_console: Optional[NativeConsoleServer] = None
        beta_console: Optional[NativeConsoleServer] = None
        pi_proc_ref = None
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None
            pi_proc_ref = cluster.alpha._pi_proc
            self.assertIsNotNone(pi_proc_ref)
            assert pi_proc_ref is not None
            self.assertTrue(pi_proc_ref.is_running())

            alpha_console = NativeConsoleServer(cluster.alpha, port=0)
            beta_console = NativeConsoleServer(cluster.beta, port=0)
            a_url = alpha_console.start()
            b_url = beta_console.start()

            # 1. HTML dashboard + security headers
            r_html = httpx.get(f"{a_url}/", timeout=5.0, trust_env=False)
            self.assertEqual(r_html.status_code, 200)
            self.assertTrue(
                r_html.headers["content-type"].startswith("text/html"),
                r_html.headers.get("content-type"),
            )
            self.assertTrue(
                r_html.text.lstrip().startswith("<!DOCTYPE html>"),
                r_html.text[:80],
            )
            self.assertEqual(r_html.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(r_html.headers.get("x-frame-options"), "DENY")
            self.assertIn("Static Configuration", r_html.text)
            self.assertIn("Dynamic Runtime State", r_html.text)

            # 2. Cross-origin POST MUST be blocked with 403
            r_csrf = httpx.post(
                f"{a_url}/api/chat",
                json={"message": "hello"},
                headers={"Origin": "https://evil.example"},
                timeout=5.0,
                trust_env=False,
            )
            self.assertEqual(r_csrf.status_code, 403, r_csrf.text)
            self.assertEqual(r_csrf.json().get("error"), "cross_origin_forbidden")

            # 3. /api/state verifies real Pi process running with zero shell tools
            st_data = httpx.get(f"{a_url}/api/state", timeout=5.0, trust_env=False).json()
            self.assertTrue(st_data["dynamic_state"]["pi_process"]["running"])
            self.assertFalse(st_data["static_config"]["pi_agent_config"]["shell_tools_exposed"])
            _assert_zero_secret_leaks(self, st_data, "/api/state")

            # 4. Background Bob human approver approves when Pi triggers request_peer_owner_consent!
            approved_ids: List[str] = []
            stop_approver = threading.Event()

            def _bob_auto_human() -> None:
                while not stop_approver.is_set():
                    try:
                        items = httpx.get(
                            f"{b_url}/api/approvals", timeout=2.0, trust_env=False
                        ).json().get("approvals", [])
                        for it in items:
                            if it.get("status") == "pending":
                                rid = it["req_id"]
                                dec = httpx.post(
                                    f"{b_url}/api/approvals/{rid}/decide",
                                    json={"approve": True, "reason": "Live human approved in Test 3"},
                                    timeout=5.0,
                                    trust_env=False,
                                )
                                if dec.status_code == 200:
                                    approved_ids.append(rid)
                    except Exception:
                        pass
                    stop_approver.wait(0.1)

            t_bob = threading.Thread(target=_bob_auto_human, daemon=True)
            t_bob.start()
            try:
                r_chat = httpx.post(
                    f"{a_url}/api/chat",
                    json={
                        "message": "Discover peers, run Bob diagnostics for INC-PI-M15 with live consent, and check hr_salary_read.",
                        "use_pi": True,
                    },
                    headers={"Origin": a_url},
                    timeout=45.0,
                    trust_env=False,
                )
            finally:
                stop_approver.set()
                t_bob.join(timeout=3.0)

            self.assertEqual(r_chat.status_code, 200, r_chat.text)
            chat_doc = r_chat.json()
            self.assertTrue(chat_doc.get("ok"), chat_doc)
            self.assertEqual(chat_doc.get("runtime"), "@mariozechner/pi-agent-core")
            self.assertEqual(len(approved_ids), 1, "Expected exactly 1 live human approval on Bob")

            trace = chat_doc.get("tool_calls_trace") or []
            self.assertEqual(len(trace), 5, trace)
            self.assertEqual(trace[0]["tool_name"], "discover_workspace_peers")
            self.assertEqual(trace[0]["http_status"], 200)
            self.assertEqual(trace[1]["tool_name"], "call_peer_diagnostics")
            self.assertEqual(trace[1]["http_status"], 403)
            self.assertEqual(trace[2]["tool_name"], "request_peer_owner_consent")
            self.assertEqual(trace[2]["http_status"], 200)
            self.assertEqual(trace[3]["tool_name"], "call_peer_diagnostics")
            self.assertEqual(trace[3]["http_status"], 200)
            self.assertEqual(trace[3]["lct_decision"], "ALLOW_CO_AUTHORIZED")
            self.assertEqual(trace[4]["tool_name"], "call_peer_private_tool")
            self.assertEqual(trace[4]["http_status"], 403)

            _assert_zero_secret_leaks(self, chat_doc, "/api/chat")

            # 5. /api/audit + /api/revoke
            tid = str(chat_doc["task_id"])
            r_aud = httpx.post(
                f"{a_url}/api/audit",
                json={"task_id": tid},
                timeout=15.0,
                trust_env=False,
            )
            self.assertEqual(r_aud.status_code, 200, r_aud.text)
            aud_doc = r_aud.json()
            self.assertTrue(aud_doc.get("reconstructed_complete"), aud_doc)
            self.assertEqual(aud_doc.get("anomalies"), [], aud_doc)
            _assert_zero_secret_leaks(self, aud_doc, "/api/audit")

            r_rev = httpx.post(
                f"{a_url}/api/revoke",
                json={"task_id": tid, "reason": "m15_console_revoke_test"},
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_rev.status_code, 200, r_rev.text)
            self.assertTrue(r_rev.json().get("revoked"))
        finally:
            if alpha_console is not None:
                alpha_console.stop()
            if beta_console is not None:
                beta_console.stop()
            cluster.stop()
            mock_srv.shutdown()
            mock_srv.server_close()
            tmp_dir.cleanup()

        # Verify Node.js Pi child process cleanly terminated!
        assert pi_proc_ref is not None
        self.assertFalse(pi_proc_ref.is_running())

    # -------------------------------------------------------------------------
    # Test 4: Cross-OS Network Parsers, Attestation, Permissions & CLI Hygiene
    # -------------------------------------------------------------------------
    def test_04_cross_os_net_detect_attestation_permissions_and_cli_hygiene(self) -> None:
        # 1. RFC1918 & virtual interface classification
        self.assertTrue(is_private_lan_ipv4("192.168.1.42"))
        self.assertTrue(is_private_lan_ipv4("10.29.77.23"))
        self.assertTrue(is_private_lan_ipv4("172.20.10.4"))
        self.assertFalse(is_private_lan_ipv4("127.0.0.1"))
        self.assertFalse(is_private_lan_ipv4("169.254.12.3"))
        self.assertFalse(is_private_lan_ipv4("100.64.0.12"))  # Tailscale CGNAT
        self.assertFalse(is_private_lan_ipv4("8.8.8.8"))
        self.assertTrue(is_virtual_interface_name("utun4"))
        self.assertTrue(is_virtual_interface_name("VMware Network Adapter VMnet8"))
        self.assertTrue(is_virtual_interface_name("vEthernet (WSL)"))
        self.assertFalse(is_virtual_interface_name("en0"))
        self.assertFalse(is_virtual_interface_name("Wi-Fi"))

        # 2. macOS ifconfig parser
        mac_sample = """
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.6 netmask 0xffffff00 broadcast 192.168.1.255
\tstatus: active
bridge0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500
\tinet 192.168.2.1 netmask 0xffffff00
"""
        mac_res = parse_macos_ifconfig(mac_sample)
        self.assertEqual([c["host"] for c in mac_res], ["192.168.1.6"])

        # 3. Linux `ip -4 -o addr` parser
        linux_sample = """
1: lo    inet 127.0.0.1/8 scope host lo
2: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
3: tailscale0    inet 100.64.12.8/32 scope global tailscale0
4: wlp2s0    inet 10.29.45.18/24 brd 10.29.45.255 scope global dynamic wlp2s0
"""
        lin_res = parse_linux_ip_addr(linux_sample)
        self.assertEqual([c["host"] for c in lin_res], ["10.29.45.18"])

        # 4. Windows ipconfig (English + Simplified Chinese)
        win_en_sample = """
Windows IP Configuration

Ethernet adapter VMware Network Adapter VMnet8:
   IPv4 Address. . . . . . . . . . . : 192.168.233.1
   Default Gateway . . . . . . . . . :

Ethernet adapter vEthernet (WSL):
   IPv4 Address. . . . . . . . . . . : 172.24.112.1

Wireless LAN adapter Wi-Fi:
   IPv4 Address. . . . . . . . . . . : 10.29.101.203
   Default Gateway . . . . . . . . . : 10.29.0.1
"""
        self.assertEqual([c["host"] for c in parse_windows_ipconfig(win_en_sample)], ["10.29.101.203"])

        win_zh_sample = """
Windows IP 配置

以太网适配器 VMware Network Adapter VMnet1:
   IPv4 地址 . . . . . . . . . . . . : 192.168.88.1
   默认网关. . . . . . . . . . . . . :

无线局域网适配器 WLAN:
   IPv4 地址 . . . . . . . . . . . . : 192.168.31.119
   默认网关. . . . . . . . . . . . . : 192.168.31.1

以太网适配器 以太网:
   媒体状态  . . . . . . . . . . . . : 媒体已断开连接
   IPv4 地址 . . . . . . . . . . . . : 192.168.31.200
"""
        self.assertEqual([c["host"] for c in parse_windows_ipconfig(win_zh_sample)], ["192.168.31.119"])

        # Explicit override validation
        ov = detect_native_lan_ipv4(advertise_ip="10.10.10.9")
        self.assertEqual(ov["host"], "10.10.10.9")
        with self.assertRaises(ValueError):
            detect_native_lan_ipv4(advertise_ip="not-an-ip")

        # 5. NativeWorkloadTokenVerifier real ES256 attestation verification
        v = NativeWorkloadTokenVerifier("org-beta.io", "lineage-beta")
        good_jwt = v.issue_sa_jwt("assistant-bob", ttl_seconds=120.0)
        ns, sa, exp_ts = v.verify_sa_jwt(good_jwt)
        self.assertEqual((ns, sa), ("lineage-beta", "assistant-bob"))
        self.assertGreater(exp_ts, time.time())

        # Tampered JWT & wrong audience rejected
        parts = good_jwt.split(".")
        tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
        with self.assertRaises(Exception):
            v.verify_sa_jwt(tampered)
        bad_aud = v.issue_sa_jwt("assistant-bob", audience="wrong-aud")
        with self.assertRaises(Exception):
            v.verify_sa_jwt(bad_aud)

        # 6. Non-loopback NativeConsoleServer MUST be refused
        with self.assertRaises(ValueError):
            NativeConsoleServer(None, host="0.0.0.0", port=0)  # type: ignore[arg-type]

        # 7. State file permissions (0700 / 0600 on POSIX) & CLI subcommands
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m15-t4-")
        try:
            env = dict(os.environ)
            repo_root = str(Path(__file__).resolve().parents[2])
            env["PYTHONPATH"] = f"{repo_root}:{env.get('PYTHONPATH', '')}".rstrip(":")
            help_out = subprocess.check_output(
                [sys.executable, "-m", "lineage.native", "--help"],
                text=True,
                env=env,
            )
            for cmd_tok in ("demo", "up", "trust", "seeds", "status", "chat", "approve", "audit", "down"):
                self.assertIn(cmd_tok, help_out)

            # Test CLI trust add + show + seeds add + list on temp data dir
            fake_anc = "sha256:" + ("a" * 64) + ":" + ("b" * 64)
            subprocess.check_call(
                [
                    sys.executable,
                    "-m",
                    "lineage.native",
                    "trust",
                    "--role",
                    "beta",
                    "--data-dir",
                    tmp_dir.name,
                    "add",
                    "org-alpha.io",
                    fake_anc,
                ],
                env=env,
                stdout=subprocess.DEVNULL,
            )
            trust_json = json.loads(
                subprocess.check_output(
                    [
                        sys.executable,
                        "-m",
                        "lineage.native",
                        "trust",
                        "--role",
                        "beta",
                        "--data-dir",
                        tmp_dir.name,
                        "show",
                    ],
                    text=True,
                    env=env,
                )
            )
            self.assertEqual(
                trust_json["beta"]["pinned_peer_anchors"]["org-alpha.io"], fake_anc
            )
            if os.name != "nt":
                mode_f = stat.S_IMODE((Path(tmp_dir.name) / "trust_anchors.json").stat().st_mode)
                self.assertEqual(mode_f, 0o600)
        finally:
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 5: Round-1 QA Security & Portability Remediations (All 5 Findings)
    # -------------------------------------------------------------------------
    def test_05_m15_round1_qa_security_remediations(self) -> None:
        # [MEDIUM-M15-01] Part A: NativeWorkloadTokenVerifier enforces typ="JWT" and non-empty jti
        v_alpha = NativeWorkloadTokenVerifier("org-alpha.io", "lineage-alpha")
        now_ts = time.time()
        base_claims = {
            "iss": v_alpha.expected_issuer,
            "sub": "system:serviceaccount:lineage-alpha:assistant-alice",
            "aud": ["lct-federation-ca"],
            "trust_domain": "org-alpha.io",
            "iat": now_ts,
            "exp": now_ts + 60.0,
        }
        wrong_typ_tok = jws_sign_compact(
            {**base_claims, "jti": "nat-sa-test-1"}, v_alpha.keypair, typ="NOT-A-JWT"
        )
        with self.assertRaises(Exception):
            v_alpha.verify_sa_jwt(wrong_typ_tok)
        missing_jti_tok = jws_sign_compact(base_claims, v_alpha.keypair, typ="JWT")
        with self.assertRaises(Exception):
            v_alpha.verify_sa_jwt(missing_jti_tok)
        empty_jti_tok = jws_sign_compact(
            {**base_claims, "jti": "   "}, v_alpha.keypair, typ="JWT"
        )
        with self.assertRaises(Exception):
            v_alpha.verify_sa_jwt(empty_jti_tok)

        # [MEDIUM-M15-02]: CLI `demo` exposes --pay-console-port (default 8890)
        demo_args = build_parser().parse_args(["demo"])
        self.assertEqual(demo_args.console_port, 8888)
        self.assertEqual(demo_args.beta_console_port, 8889)
        self.assertEqual(demo_args.pay_console_port, 8890)

        # [LOW-M15-01]: `_pid_is_native_lct_process` & `_terminate_pid_cross_os` refuse non-LCT PIDs
        sleeper = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            self.assertFalse(_pid_is_native_lct_process(sleeper.pid))
            self.assertFalse(_terminate_pid_cross_os(sleeper.pid))
            self.assertIsNone(sleeper.poll(), "Unrelated process must NOT be killed")
        finally:
            sleeper.terminate()
            try:
                sleeper.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                sleeper.kill()
                sleeper.wait(timeout=2.0)

        # Live 4-domain cluster for [HIGH-M15-01], [HIGH-M15-02], [MEDIUM-M15-01] Part B, [MEDIUM-M15-02]
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m15-t5-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            with_pi=False,
            interactive_approval=True,
            approval_timeout_sec=10.0,
        )
        bob_console: Optional[NativeConsoleServer] = None
        pay_console: Optional[NativeConsoleServer] = None
        try:
            cluster.start()
            assert (
                cluster.alpha is not None
                and cluster.beta is not None
                and cluster.pay is not None
            )
            alice_wl = cluster.alpha._workloads["assistant-alice"]
            bob_wl = cluster.beta._workloads["assistant-bob"]
            carol_wl = cluster.pay._workloads["assistant-carol"]

            # [HIGH-M15-01]: Compromised Carol with restricted delegated lattice tries:
            #   (a) Spoofing Alice's delegate_spiffe_id/delegate_jkt -> 403 CONSENT_DELEGATE_MISMATCH
            #   (b) Using Carol's own identity for out-of-lattice tool `service_diag_read` -> 403 LATTICE_PERMISSION_DENIED
            # Neither may EVER enqueue a pending human approval popup on Bob!
            assert (
                cluster.alpha.ca is not None
                and cluster.alpha.gateway_identity is not None
                and cluster.alpha._gw_sa_token_file is not None
                and alice_wl.card is not None
            )
            alice_oidc = cluster.alpha._mint_owner_oidc_jwt()
            sa_jwt = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            m_resp = httpx.post(
                f"{cluster.alpha.ca.base_url}/v1/ca/mint-root-token",
                json={
                    "trust_domain": "org-alpha.io",
                    "task_id": "task-m15-qa-sec-1",
                    "sub": "user:alice@org-alpha.io",
                    "sender_jkt": cluster.alpha.gateway_identity.jkt,
                    "first_hop_spiffe_id": alice_wl.card.spiffe_id,
                    "first_hop_jkt": alice_wl.card.jkt,
                    "first_hop_public_jwk": alice_wl.card.public_jwk,
                    "first_hop_return_endpoint": alice_wl.card.return_endpoint,
                    "permissions": PermissionLattice.create(
                        tools=("service_diag_read", "procure_vendor_quote"),
                        max_amount=100.0,
                        max_calls=8,
                    ).to_dict(),
                    "hop_segment": "AssistantAlice",
                    "ttl_seconds": 300.0,
                    "user_oidc_token": alice_oidc,
                },
                headers={"Authorization": f"Bearer {sa_jwt}"},
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(m_resp.status_code, 200, m_resp.text)
            alice_tok = decode_token(m_resp.json()["compact_token"])
            carol_tok = alice_tok.attenuate(
                issuer_identity=alice_wl.identity,
                delegate_spiffe_id=carol_wl.identity.spiffe_id,
                delegate_jkt=carol_wl.identity.jkt,
                permissions=PermissionLattice.create(
                    tools=("procure_vendor_quote",), max_amount=100.0, max_calls=4
                ),
                hop_segment="SubDelegateCarol",
                issuer_return_endpoint=alice_wl.sidecar.inbound_url,
            )
            carol_to_bob = carol_tok.attenuate(
                issuer_identity=carol_wl.identity,
                delegate_spiffe_id=bob_wl.identity.spiffe_id,
                delegate_jkt=bob_wl.identity.jkt,
                permissions=PermissionLattice.create(
                    tools=("procure_vendor_quote",), max_amount=100.0, max_calls=4
                ),
                hop_segment="ConsentAttempt",
                issuer_return_endpoint=carol_wl.sidecar.inbound_url,
            )
            bob_task_url = f"{bob_wl.sidecar.inbound_url}/a2a/task"
            carol_ssl = carol_wl.mtls_bundle.build_client_ssl_context()
            carol_to_bob_compact = carol_to_bob.encode_compact()

            def _send_inbound_consent(del_sid: str, del_jkt: str, req_tools: List[str]) -> httpx.Response:
                dpop = create_dpop_proof(
                    signer=carol_wl.identity,
                    htm="POST",
                    htu=bob_task_url,
                    access_token=carol_to_bob_compact,
                )
                return httpx.post(
                    bob_task_url,
                    json={
                        "op": "request_co_auth_consent",
                        "tools": req_tools,
                        "delegate_spiffe_id": del_sid,
                        "delegate_jkt": del_jkt,
                    },
                    headers={
                        "Authorization": f"DPoP {carol_to_bob_compact}",
                        "DPoP": dpop,
                    },
                    verify=carol_ssl,
                    timeout=5.0,
                    trust_env=False,
                )

            r_spoof = _send_inbound_consent(
                alice_wl.identity.spiffe_id,
                alice_wl.identity.jkt,
                ["service_diag_read"],
            )
            self.assertEqual(r_spoof.status_code, 403, r_spoof.text)
            self.assertEqual(r_spoof.json().get("error"), "CONSENT_DELEGATE_MISMATCH")
            self.assertEqual(cluster.beta.approval_queue.list_requests(), [])

            r_oob = _send_inbound_consent(
                carol_wl.identity.spiffe_id,
                carol_wl.identity.jkt,
                ["service_diag_read"],
            )
            self.assertEqual(r_oob.status_code, 403, r_oob.text)
            self.assertEqual(r_oob.json().get("error"), "LATTICE_PERMISSION_DENIED")
            self.assertEqual(cluster.beta.approval_queue.list_requests(), [])

            # [HIGH-M15-02]: DNS-rebinding Host validation, Sec-Fetch-Site rejection, full quote escaping
            bob_console = NativeConsoleServer(
                cluster.beta,
                port=0,
                peer_console_links={
                    'Bad <script>"\'': "javascript:alert(1)",
                    'Safe <"Alice\'>': "http://127.0.0.1:8888",
                },
            )
            bob_url = bob_console.start()
            for ep in ("/api/state", "/api/approvals", "/"):
                r_rebind = httpx.get(
                    f"{bob_url}{ep}",
                    headers={"Host": f"evil-rebind.attacker.example:{bob_console.port}"},
                    timeout=5.0,
                    trust_env=False,
                )
                self.assertEqual(r_rebind.status_code, 403, (ep, r_rebind.text))
                self.assertEqual(r_rebind.json().get("error"), "invalid_host_header")

            for bad_sfs in ("cross-site", "same-site"):
                r_sfs = httpx.get(
                    f"{bob_url}/api/state",
                    headers={"Sec-Fetch-Site": bad_sfs},
                    timeout=5.0,
                    trust_env=False,
                )
                self.assertEqual(r_sfs.status_code, 403, (bad_sfs, r_sfs.text))
                self.assertEqual(r_sfs.json().get("error"), "cross_site_fetch_forbidden")

            r_html = httpx.get(f"{bob_url}/", timeout=5.0, trust_env=False)
            self.assertEqual(r_html.status_code, 200)
            self.assertTrue(
                r_html.headers["content-type"].startswith("text/html"),
                r_html.headers.get("content-type"),
            )
            self.assertTrue(
                r_html.text.lstrip().startswith("<!DOCTYPE html>"),
                r_html.text[:80],
            )
            self.assertNotIn("javascript:alert", r_html.text)
            self.assertIn("Safe &lt;&quot;Alice&#x27;&gt;", r_html.text)
            esc_line = r_html.text.split("function esc(s)")[1].split("\n")[0]
            self.assertIn("&quot;", esc_line)
            self.assertIn("&#39;", esc_line)
            self.assertNotIn("onclick=\"decideApproval(", r_html.text)

            # [MEDIUM-M15-02]: Carol console serves Carol's live approval queue cleanly
            pay_console = NativeConsoleServer(cluster.pay, port=0)
            pay_url = pay_console.start()
            r_pay_state = httpx.get(f"{pay_url}/api/state", timeout=5.0, trust_env=False)
            self.assertEqual(r_pay_state.status_code, 200, r_pay_state.text)
            self.assertEqual(r_pay_state.json()["static_config"]["role"], "pay")
            r_pay_app = httpx.get(f"{pay_url}/api/approvals", timeout=5.0, trust_env=False)
            self.assertEqual(r_pay_app.status_code, 200, r_pay_app.text)

            # [MEDIUM-M15-01] Part B: Gateway & Revocation SVIDs + SA token file + mTLS certs renew <= 50% TTL
            assert cluster.alpha.gateway_identity is not None and cluster.alpha.revocation is not None
            assert cluster.alpha._gw_sa_token_file is not None
            old_gw_jwt = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            now_r = time.time()
            cluster.alpha.gateway_identity.update_svid(
                cluster.alpha.gateway_identity.workload_svid, now_r - 1790.0, now_r + 10.0
            )
            cluster.alpha.revocation.service_identity.update_svid(
                cluster.alpha.revocation.service_identity.workload_svid, now_r - 1790.0, now_r + 10.0
            )
            renewed = cluster.alpha._renew_control_plane_identities(now_r)
            self.assertEqual(renewed, {"gateway": True, "revocation": True})
            self.assertGreater(cluster.alpha.gateway_identity.expires_at, now_r + 1700.0)
            self.assertGreater(cluster.alpha.revocation.service_identity.expires_at, now_r + 1700.0)
            new_gw_jwt = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            self.assertNotEqual(new_gw_jwt, old_gw_jwt)
            ns_gw, sa_gw, _ = cluster.alpha.sa_verifier.verify_sa_jwt(new_gw_jwt)
            self.assertEqual((ns_gw, sa_gw), ("lineage-alpha", cluster.alpha.gateway_sa))
        finally:
            if bob_console is not None:
                bob_console.stop()
            if pay_console is not None:
                pay_console.stop()
            cluster.stop()
            tmp_dir.cleanup()

        # Also confirm `_maintenance_loop` background thread automatically renews gateway + revocation
        # AND verify Windows Winsock wildcard bind (`0.0.0.0`) normalization + internal loopback isolation
        from lineage.common.http_utils import ManagedHTTPService, _connectable_host

        self.assertEqual(_connectable_host("0.0.0.0"), "127.0.0.1")
        self.assertEqual(_connectable_host(""), "127.0.0.1")
        self.assertEqual(_connectable_host("::"), "[::1]")
        self.assertEqual(_connectable_host("[::]"), "[::1]")
        wildcard_svc = ManagedHTTPService(
            "winsock-wildcard-check",
            lambda req: (
                (200, {"ok": True, "url": req.full_url}, {})
                if req.validate_host_header()[0]
                else (403, {"error": "bad_host"}, {})
            ),
            host="0.0.0.0",
            port=0,
        )
        try:
            w_url = wildcard_svc.start()
            self.assertTrue(w_url.startswith("http://127.0.0.1:"), w_url)
            self.assertNotIn("0.0.0.0", w_url)
            r_w = httpx.get(f"{w_url}/ping", timeout=3.0, trust_env=False)
            self.assertEqual(r_w.status_code, 200, r_w.text)
            self.assertNotIn("0.0.0.0", r_w.json().get("url", ""))
        finally:
            wildcard_svc.stop()

        tmp_bg = tempfile.TemporaryDirectory(prefix="lct-m15-t5-bg-")
        bg_node = NativeDomainNode(
            role="alpha",
            data_dir=tmp_bg.name,
            bind_host="0.0.0.0",
            advertise_ip="127.0.0.1",
            svid_ttl_seconds=30.0,
            start_background_sync=True,
        )
        try:
            bg_node.start()
            assert (
                bg_node.gateway_identity is not None
                and bg_node.revocation is not None
                and bg_node.ca is not None
            )
            self.assertTrue(bg_node.revocation.base_url.startswith("http://127.0.0.1:"))
            self.assertTrue(bg_node.ca.base_url.startswith("http://127.0.0.1:"))
            for u_chk in (
                bg_node.revocation.base_url,
                bg_node.ca.base_url,
                bg_node.revocation.federation_base_url or "",
                bg_node.ca.federation_base_url or "",
                bg_node.ca.audit_base_url or "",
            ):
                self.assertNotIn("0.0.0.0", u_chk)
            self.assertEqual(bg_node.revocation._http._host, "127.0.0.1")
            self.assertEqual(bg_node.ca.http._host, "127.0.0.1")
            assert (
                bg_node.revocation._federation_http is not None
                and bg_node.ca.federation_http is not None
                and bg_node.ca.audit_http is not None
            )
            self.assertEqual(bg_node.revocation._federation_http._host, "0.0.0.0")
            self.assertEqual(bg_node.ca.federation_http._host, "0.0.0.0")
            self.assertEqual(bg_node.ca.audit_http._host, "0.0.0.0")
            t_bg = time.time()
            bg_node.gateway_identity.update_svid(
                bg_node.gateway_identity.workload_svid, t_bg - 20.0, t_bg + 10.0
            )
            bg_node.revocation.service_identity.update_svid(
                bg_node.revocation.service_identity.workload_svid, t_bg - 20.0, t_bg + 10.0
            )
            time.sleep(2.4)
            self.assertGreater(bg_node.gateway_identity.expires_at, t_bg + 22.0)
            self.assertGreater(bg_node.revocation.service_identity.expires_at, t_bg + 22.0)
        finally:
            bg_node.stop()
            tmp_bg.cleanup()


if __name__ == "__main__":
    unittest.main()
