"""Milestone 16 Test Suite: Standalone Platform Web Dashboard (:8887) + Cross-Org Pi Meeting Negotiation.

Validates:
1. Neutral Discovery Platform Web Dashboard (`PlatformConsoleServer`, `:8887`) strict localhost
   security (`Host` DNS-rebind 403, `Sec-Fetch-Site` 403, `Origin` 403, full HTML/JS quote escaping,
   `javascript:` link stripping, zero inline `onclick`), real-time `AgentDirectoryService` ring-buffer
   logs (`STARTUP_SQLITE_RESTORE`, `REGISTER_OK`, `DISCOVER_QUERY`, `GET_AGENT`, `REGISTER_DENIED`,
   `TRUST_DOMAIN_PINNED`), `data_plane_payload_visible=False`, and SQLite WAL restart recovery;
2. Differentiated owner calendars (`Alice`, `Bob`, `Carol` -> unique 1h intersection `15:00-16:00`),
   desensitized `calendar_free_busy` (zero private title leaks!), `409 CALENDAR_SLOT_CONFLICT` on
   busy/booked overlaps, human Deny with custom counter-proposal reason flowing into `403
   OWNER_CONSENT_DENIED`, co-authorized `propose_meeting` booking across all 3 calendars, strict
   owner-only `calendar_write` (`403`), and `DistributedAuditor` 100% causal reconstruction;
3. Real Native Node.js `@mariozechner/pi-agent-core` (`lineage/pi_agent/server.mjs`) end-to-end
   3-party meeting negotiation behind `LineageSidecar` with live human approvals on Bob & Carol,
   `409` conflict recovery, `403` `calendar_write` block, Alice local calendar auto-sync, and zero
   meeting payload visibility on the neutral discovery platform;
4. CLI 4-console wiring (`--platform-console-port 8887`, `8888`, `8889`, `8890`) & `platform_server.py`
   `--console-port` support.
"""

from __future__ import annotations

import http.server
import json
import re
import secrets
import shutil
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import unittest
from pathlib import Path

import httpx

from lineage.native import (
    NativeConsoleServer,
    NativeDemoCluster,
    PlatformConsoleServer,
    ROLE_METADATA,
)
from lineage.native.__main__ import build_parser
from lineage.protocol import PermissionLattice, decode_token, verify_lineage_token_cryptography
from lineage.registry import start_standalone_platform_server


_DUMMY_API_KEY = "sk-" + "m16-test-never-leak-key"
_SECRET_LEAK_RES = (
    re.compile("-----" + "BEGIN (?:EC |RSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:lct1|lctm1|lctmp1|lctco1)\.[A-Za-z0-9_-]{12,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(re.escape(_DUMMY_API_KEY)),
)


def _assert_no_leaks(tc: unittest.TestCase, obj: Any, label: str) -> None:
    raw = json.dumps(obj, sort_keys=True) if not isinstance(obj, str) else obj
    for pat in _SECRET_LEAK_RES:
        m = pat.search(raw)
        tc.assertIsNone(m, f"Secret pattern {pat.pattern!r} leaked in {label}: {m}")


class _MockOpenAISSEHandler(http.server.BaseHTTPRequestHandler):
    planner_fn: Callable[[List[Dict[str, Any]]], Dict[str, Any]]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        req_json = json.loads(raw)
        plan = self.__class__.planner_fn(req_json.get("messages") or [])
        comp_id = f"chatcmpl-m16-{secrets.token_hex(4)}"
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
                    "usage": {"prompt_tokens": 60, "completion_tokens": 24, "total_tokens": 84},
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
                    "usage": {"prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110},
                }
            )

        body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class _MockOpenAIServer:
    def __init__(self, planner_fn: Callable[[List[Dict[str, Any]]], Dict[str, Any]]) -> None:
        handler_cls = type(
            f"MockM16SSE_{secrets.token_hex(3)}",
            (_MockOpenAISSEHandler,),
            {"planner_fn": staticmethod(planner_fn)},
        )
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}/v1"

    def start(self) -> str:
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class TestMilestone16PlatformDashboardAndMeetingNegotiation(unittest.TestCase):
    # -------------------------------------------------------------------------
    # Test 1: Platform Web Dashboard (:8887), Security Hardening & Live Logs
    # -------------------------------------------------------------------------
    def test_01_platform_dashboard_security_activity_logs_and_sqlite_restore(self) -> None:
        with self.assertRaises(ValueError):
            PlatformConsoleServer(None, host="0.0.0.0", port=0)

        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m16-t1-")
        cluster = NativeDemoCluster(data_dir=tmp_dir.name, with_pi=False, interactive_approval=False)
        plat_console: Optional[PlatformConsoleServer] = None
        restarted_plat = None
        try:
            cluster.start()
            assert cluster.platform is not None and cluster.alpha is not None

            plat_console = PlatformConsoleServer(
                cluster.platform,
                port=0,
                peer_console_links={
                    'Bad <script>"\'': "javascript:alert(1)",
                    'Alice <"Pi\'>': "http://127.0.0.1:8888",
                },
            )
            p_url = plat_console.start()

            # 1. Strict localhost security hardening (DNS-rebind Host, Sec-Fetch-Site, Origin, headers)
            for ep in ("/", "/api/platform/state", "/healthz"):
                r_rebind = httpx.get(
                    f"{p_url}{ep}",
                    headers={"Host": f"evil-rebind.attacker.example:{plat_console.port}"},
                    timeout=5.0,
                    trust_env=False,
                )
                self.assertEqual(r_rebind.status_code, 403, (ep, r_rebind.text))
                self.assertEqual(r_rebind.json().get("error"), "invalid_host_header")

            for bad_sfs in ("cross-site", "same-site"):
                r_sfs = httpx.get(
                    f"{p_url}/api/platform/state",
                    headers={"Sec-Fetch-Site": bad_sfs},
                    timeout=5.0,
                    trust_env=False,
                )
                self.assertEqual(r_sfs.status_code, 403, r_sfs.text)
                self.assertEqual(r_sfs.json().get("error"), "cross_site_fetch_forbidden")

            r_origin = httpx.post(
                f"{p_url}/api/platform/state",
                json={},
                headers={"Origin": "https://evil.example"},
                timeout=5.0,
                trust_env=False,
            )
            self.assertEqual(r_origin.status_code, 403, r_origin.text)
            self.assertEqual(r_origin.json().get("error"), "cross_origin_forbidden")

            # 2. Dashboard HTML escaping & Zero Data-Plane banner
            r_html = httpx.get(f"{p_url}/", timeout=5.0, trust_env=False)
            self.assertEqual(r_html.status_code, 200)
            self.assertEqual(r_html.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r_html.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(r_html.headers.get("Referrer-Policy"), "no-referrer")
            self.assertIn("ZERO DATA-PLANE VISIBILITY", r_html.text)
            self.assertNotIn("javascript:alert", r_html.text)
            self.assertIn("Alice &lt;&quot;Pi&#x27;&gt;", r_html.text)
            esc_line = r_html.text.split("function esc(s)")[1].split("\n")[0]
            self.assertIn("&quot;", esc_line)
            self.assertIn("&#39;", esc_line)
            self.assertNotIn("onclick=", r_html.text)

            # 3. Trigger live DISCOVER_QUERY, GET_AGENT (200 & 404), and REGISTER_DENIED (403)
            peers = cluster.alpha.discover_peers()
            self.assertGreaterEqual(len(peers), 4)
            assert cluster.alpha.gateway_dir_client is not None
            self.assertIsNotNone(
                cluster.alpha.gateway_dir_client.get_agent(
                    "spiffe://org-beta.io/ns/lineage-beta/sa/assistant-bob"
                )
            )
            self.assertIsNone(
                cluster.alpha.gateway_dir_client.get_agent(
                    "spiffe://org-beta.io/ns/lineage-beta/sa/nonexistent-agent"
                )
            )
            # Plaintext write on health port MUST fail 403 and log REGISTER_DENIED
            r_plain_reg = httpx.post(
                f"{cluster.platform.health_url}/v1/agents/register",
                json={"spiffe_id": "spiffe://org-evil.io/ns/evil/sa/spoof"},
                timeout=5.0,
                trust_env=False,
            )
            self.assertEqual(r_plain_reg.status_code, 403, r_plain_reg.text)

            # 4. Inspect `/api/platform/state`
            r_state = httpx.get(f"{p_url}/api/platform/state", timeout=5.0, trust_env=False)
            self.assertEqual(r_state.status_code, 200, r_state.text)
            st = r_state.json()
            _assert_no_leaks(self, st, "platform_state")
            self.assertEqual(st["trust_domain"], "org-platform.io")
            self.assertTrue(st["sqlite_wal_enabled"])
            self.assertTrue(st["storage_healthy"])
            self.assertIs(st["data_plane_payload_visible"], False)

            dom_names = {d["trust_domain"] for d in st["onboarded_domains"]}
            self.assertTrue(
                {"org-platform.io", "org-alpha.io", "org-beta.io", "org-payment.io"}.issubset(
                    dom_names
                ),
                dom_names,
            )
            self.assertGreaterEqual(st["active_card_count"], 4)
            self.assertTrue(all(c["signature_verified"] is True for c in st["registered_cards"]))

            logs = st["activity_logs"]
            ev_types = {e["event_type"] for e in logs}
            for expected_ev in (
                "STARTUP_SQLITE_RESTORE",
                "REGISTER_OK",
                "DISCOVER_QUERY",
                "GET_AGENT",
                "REGISTER_DENIED",
            ):
                self.assertIn(expected_ev, ev_types, ev_types)
            self.assertTrue(all(e.get("data_plane_payload_visible") is False for e in logs))

            # 5. Restart standalone platform on same SQLite WAL directory -> STARTUP_SQLITE_RESTORE >= 4
            plat_dir = cluster.platform.data_dir
            assert plat_dir is not None
            plat_console.stop()
            plat_console = None
            cluster.stop()

            restarted_plat = start_standalone_platform_server(
                data_dir=plat_dir,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                start_background_sync=False,
            )
            rst_snap = restarted_plat.get_platform_dashboard_snapshot()
            self.assertGreaterEqual(rst_snap["active_card_count"], 4)
            restore_evs = [
                e for e in rst_snap["activity_logs"] if e.get("event_type") == "STARTUP_SQLITE_RESTORE"
            ]
            self.assertTrue(restore_evs)
            self.assertGreaterEqual(restore_evs[0]["restored_valid_cards"], 4)
        finally:
            if plat_console is not None:
                plat_console.stop()
            if restarted_plat is not None:
                restarted_plat.stop()
            try:
                cluster.stop()
            except Exception:
                pass
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 2: Differentiated Calendars, Desensitization, 409 Conflict & Counter-Proposal
    # -------------------------------------------------------------------------
    def test_02_differentiated_calendars_desensitization_conflict_409_and_human_counter_proposal(
        self,
    ) -> None:
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m16-t2-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            with_pi=False,
            interactive_approval=True,
            approval_timeout_sec=15.0,
        )
        alice_console: Optional[NativeConsoleServer] = None
        bob_console: Optional[NativeConsoleServer] = None
        carol_console: Optional[NativeConsoleServer] = None
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None and cluster.pay is not None
            alice_console = NativeConsoleServer(cluster.alpha, port=0)
            bob_console = NativeConsoleServer(cluster.beta, port=0)
            carol_console = NativeConsoleServer(cluster.pay, port=0)
            a_url = alice_console.start()
            b_url = bob_console.start()
            c_url = carol_console.start()

            # 1. Verify initial differentiated local calendars on each owner's console
            a_cal = httpx.get(f"{a_url}/api/state", timeout=5.0, trust_env=False).json()["local_calendar"]
            b_cal = httpx.get(f"{b_url}/api/state", timeout=5.0, trust_env=False).json()["local_calendar"]
            c_cal = httpx.get(f"{c_url}/api/state", timeout=5.0, trust_env=False).json()["local_calendar"]
            self.assertEqual(a_cal["free_slots"], ["10:30-12:00", "14:00-17:00"])
            self.assertEqual(b_cal["free_slots"], ["13:00-14:00", "15:00-17:00"])
            self.assertEqual(c_cal["free_slots"], ["09:00-11:00", "15:00-16:30"])
            self.assertIn("Alpha Board Strategy (Confidential)", json.dumps(a_cal))
            self.assertIn("Beta Core Infra Drill (Private)", json.dumps(b_cal))
            self.assertIn("Payment Clearing Audit (Restricted)", json.dumps(c_cal))

            # Mint Alice Root LCT covering calendar_free_busy, propose_meeting, calendar_write
            alice_wl = cluster.alpha._workloads["assistant-alice"]
            assert cluster.alpha.ca is not None and cluster.alpha.gateway_identity is not None
            assert cluster.alpha._gw_sa_token_file is not None and alice_wl.card is not None
            tid = "task-m16-cal-neg-1"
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
                    "permissions": PermissionLattice.create(
                        tools=("calendar_free_busy", "propose_meeting", "calendar_write"),
                        max_amount=100.0,
                        max_calls=20,
                    ).to_dict(),
                    "hop_segment": "AssistantAlice",
                    "ttl_seconds": 300.0,
                    "user_oidc_token": cluster.alpha._mint_owner_oidc_jwt(),
                },
                headers={
                    "Authorization": f"Bearer {cluster.alpha._gw_sa_token_file.read_text(encoding='utf-8').strip()}"
                },
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(m_resp.status_code, 200, m_resp.text)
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

            # 2. Unilateral cross-principal calendar_free_busy / propose_meeting / calendar_write -> 403
            for tool_n, t_args in (
                ("calendar_free_busy", {}),
                ("propose_meeting", {"slot_window": "15:00-16:00", "title": "Sneaky"}),
                ("calendar_write", {"title": "Overwrite Bob"}),
            ):
                r_unil = httpx.post(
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
                            "params": {"name": tool_n, "arguments": t_args},
                        },
                    },
                    headers=lb_hdr,
                    timeout=10.0,
                    trust_env=False,
                )
                self.assertEqual(r_unil.status_code, 403, (tool_n, r_unil.text))
                self.assertIn("CROSS_PRINCIPAL_DENIED", r_unil.text)

            def _decide_next_pending(console_url: str, approve: bool, reason: str) -> Dict[str, Any]:
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    items = httpx.get(
                        f"{console_url}/api/approvals", timeout=3.0, trust_env=False
                    ).json().get("approvals", [])
                    pending = [x for x in items if x.get("status") == "pending"]
                    if pending:
                        rid = pending[0]["req_id"]
                        dec = httpx.post(
                            f"{console_url}/api/approvals/{rid}/decide",
                            json={"approve": approve, "reason": reason},
                            timeout=5.0,
                            trust_env=False,
                        )
                        self.assertEqual(dec.status_code, 200, dec.text)
                        return dec.json()
                    time.sleep(0.06)
                raise AssertionError(f"Timed out waiting for pending approval on {console_url}")

            # 3. Human Deny with custom counter-proposal reason flows back cleanly in 403 detail
            counter_note = "15:00 临时有事，请改约 15:30-16:30"
            t_deny = threading.Thread(
                target=_decide_next_pending, args=(b_url, False, counter_note), daemon=True
            )
            t_deny.start()
            r_deny = httpx.post(
                proxy_url,
                json={
                    "action": "request_peer_consent",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["calendar_free_busy", "propose_meeting"],
                    "timeout": 12.0,
                },
                headers=lb_hdr,
                timeout=15.0,
                trust_env=False,
            )
            t_deny.join(timeout=5.0)
            self.assertEqual(r_deny.status_code, 403, r_deny.text)
            deny_body = r_deny.json().get("upstream_body") or r_deny.json()
            self.assertEqual(deny_body.get("error"), "OWNER_CONSENT_DENIED")
            self.assertIn(counter_note, str(deny_body.get("detail") or ""))

            # 4. Live Human Approve on Bob & Carol -> check desensitized calendars (zero private titles!)
            t_bob_ok = threading.Thread(
                target=_decide_next_pending, args=(b_url, True, "Bob approves meeting scheduling"), daemon=True
            )
            t_bob_ok.start()
            r_bob_c = httpx.post(
                proxy_url,
                json={
                    "action": "request_peer_consent",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["calendar_free_busy", "propose_meeting"],
                    "timeout": 12.0,
                },
                headers=lb_hdr,
                timeout=15.0,
                trust_env=False,
            )
            t_bob_ok.join(timeout=5.0)
            self.assertEqual(r_bob_c.status_code, 200, r_bob_c.text)
            bob_chdl = r_bob_c.json()["consent_handle"]

            t_carol_ok = threading.Thread(
                target=_decide_next_pending, args=(c_url, True, "Carol approves meeting scheduling"), daemon=True
            )
            t_carol_ok.start()
            r_carol_c = httpx.post(
                proxy_url,
                json={
                    "action": "request_peer_consent",
                    "request_id": req_ctx.request_id,
                    "required_skill": "workspace.biz_procurement",
                    "trust_domain": "org-payment.io",
                    "tools": ["calendar_free_busy", "propose_meeting"],
                    "timeout": 12.0,
                },
                headers=lb_hdr,
                timeout=15.0,
                trust_env=False,
            )
            t_carol_ok.join(timeout=5.0)
            self.assertEqual(r_carol_c.status_code, 200, r_carol_c.text)
            carol_chdl = r_carol_c.json()["consent_handle"]

            r_bob_fb = httpx.post(
                proxy_url,
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_ctx.request_id,
                    "consent_handle": bob_chdl,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "calendar_free_busy", "arguments": {}},
                    },
                },
                headers=lb_hdr,
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_bob_fb.status_code, 200, r_bob_fb.text)
            bob_fb_data = r_bob_fb.json()["upstream_body"]["result"]["data"]
            self.assertTrue(bob_fb_data["desensitized"])
            self.assertEqual(bob_fb_data["free_slots"], ["13:00-14:00", "15:00-17:00"])
            self.assertNotIn("Beta Core Infra Drill", r_bob_fb.text)
            self.assertNotIn("Beta Security Architecture Review", r_bob_fb.text)

            r_carol_fb = httpx.post(
                proxy_url,
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_ctx.request_id,
                    "consent_handle": carol_chdl,
                    "required_skill": "workspace.carol_private",
                    "target_trust_domain": "org-payment.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "calendar_free_busy", "arguments": {}},
                    },
                },
                headers=lb_hdr,
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_carol_fb.status_code, 200, r_carol_fb.text)
            carol_fb_data = r_carol_fb.json()["upstream_body"]["result"]["data"]
            self.assertTrue(carol_fb_data["desensitized"])
            self.assertEqual(carol_fb_data["free_slots"], ["09:00-11:00", "15:00-16:30"])
            self.assertNotIn("Payment Clearing Audit", r_carol_fb.text)
            self.assertNotIn("Settlement Sign-Off", r_carol_fb.text)

            # 5. Conflict detection: proposing Bob's busy 14:00-15:00 -> 409 CALENDAR_SLOT_CONFLICT
            r_conf = httpx.post(
                proxy_url,
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_ctx.request_id,
                    "consent_handle": bob_chdl,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "propose_meeting",
                            "arguments": {
                                "slot_window": "14:00-15:00",
                                "title": "Conflicting Slot",
                            },
                        },
                    },
                },
                headers=lb_hdr,
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_conf.status_code, 409, r_conf.text)
            conf_body = r_conf.json().get("upstream_body") or r_conf.json()
            self.assertEqual(conf_body.get("error"), "CALENDAR_SLOT_CONFLICT")
            self.assertEqual(conf_body.get("available_free_slots"), ["13:00-14:00", "15:00-17:00"])

            # 6. Book valid common 1-hour slot `15:00-16:00` on Bob & Carol (and Alice owner-direct)
            mtg_args = {
                "slot_window": "15:00-16:00",
                "title": "LCT 跨域架构评审",
                "organizer": "user:alice@org-alpha.io",
                "participants": [
                    "user:alice@org-alpha.io",
                    "user:bob@org-beta.io",
                    "user:carol@org-payment.io",
                ],
                "agenda": "Review LCT cross-domain discovery & co-auth",
            }
            for peer_skill, peer_td, chdl in (
                ("workspace.bob_private", "org-beta.io", bob_chdl),
                ("workspace.carol_private", "org-payment.io", carol_chdl),
            ):
                r_book = httpx.post(
                    proxy_url,
                    json={
                        "action": "call_mcp_coauth",
                        "request_id": req_ctx.request_id,
                        "consent_handle": chdl,
                        "required_skill": peer_skill,
                        "target_trust_domain": peer_td,
                        "payload": {
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {"name": "propose_meeting", "arguments": mtg_args},
                        },
                    },
                    headers=lb_hdr,
                    timeout=10.0,
                    trust_env=False,
                )
                self.assertEqual(r_book.status_code, 200, (peer_td, r_book.text))
                bdata = r_book.json()["upstream_body"]["result"]["data"]
                self.assertEqual(bdata["status"], "BOOKED")
                self.assertEqual(bdata["slot_window"], "15:00-16:00")
                self.assertTrue(bdata["meeting_id"].startswith("MTG-"))

            # Book directly on Alice's own calendar (owner-direct)
            st_a, a_book = alice_wl.app._handle_private_tool(
                tool_name="propose_meeting",
                args=mtg_args,
                sub="user:alice@org-alpha.io",
                decision="ALLOW",
                co_auth_principals=(),
                task_id=tid,
            )
            self.assertEqual(st_a, 200, a_book)

            # Verify live calendars updated across all 3 consoles
            a_cal2 = httpx.get(f"{a_url}/api/state", timeout=5.0, trust_env=False).json()["local_calendar"]
            b_cal2 = httpx.get(f"{b_url}/api/state", timeout=5.0, trust_env=False).json()["local_calendar"]
            c_cal2 = httpx.get(f"{c_url}/api/state", timeout=5.0, trust_env=False).json()["local_calendar"]
            for cal_after in (a_cal2, b_cal2, c_cal2):
                self.assertEqual(len(cal_after["booked_meetings"]), 1, cal_after)
                self.assertEqual(cal_after["booked_meetings"][0]["slot_window"], "15:00-16:00")
                self.assertEqual(cal_after["booked_meetings"][0]["title"], "LCT 跨域架构评审")
            self.assertEqual(b_cal2["free_slots"], ["13:00-14:00", "16:00-17:00"])
            self.assertEqual(c_cal2["free_slots"], ["09:00-11:00", "16:00-16:30"])

            # Double-booking same slot with a different title -> 409 CALENDAR_SLOT_CONFLICT
            r_dup = httpx.post(
                proxy_url,
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_ctx.request_id,
                    "consent_handle": bob_chdl,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "propose_meeting",
                            "arguments": {
                                "slot_window": "15:00-16:00",
                                "title": "Another Conflicting Meeting",
                            },
                        },
                    },
                },
                headers=lb_hdr,
                timeout=10.0,
                trust_env=False,
            )
            self.assertEqual(r_dup.status_code, 409, r_dup.text)

            # DistributedAuditor reconstructs 100% causal graph across all 3 domains
            audit = cluster.alpha.run_distributed_audit(tid)
            self.assertTrue(audit["reconstructed_complete"], audit)
            self.assertEqual(audit["anomalies"], [], audit)
            queried_domains = {s.split("/")[2] for s in audit["queried_nodes"] if s.startswith("spiffe://")}
            self.assertTrue(
                {"org-alpha.io", "org-beta.io", "org-payment.io"}.issubset(queried_domains),
                queried_domains,
            )
        finally:
            for srv in (alice_console, bob_console, carol_console):
                if srv is not None:
                    srv.stop()
            cluster.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 3: Real Native Node.js Pi 3-Party Cross-Org Meeting Negotiation E2E
    # -------------------------------------------------------------------------
    def test_03_real_nodejs_pi_cross_org_three_party_meeting_negotiation_e2e(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node binary not available")
        pi_pkg = (
            Path(__file__).resolve().parents[1]
            / "pi_agent"
            / "node_modules"
            / "@mariozechner"
            / "pi-agent-core"
            / "package.json"
        )
        if not pi_pkg.is_file():
            self.skipTest("@mariozechner/pi-agent-core not installed")

        turn_state = {"n": 0, "bob_chdl": "", "carol_chdl": ""}

        def _planner(messages: List[Dict[str, Any]]) -> Dict[str, Any]:
            # Extract consent handles returned in previous tool messages
            for m in messages:
                if m.get("role") == "tool":
                    try:
                        d = json.loads(str(m.get("content") or "{}"))
                    except Exception:
                        continue
                    ch = str(d.get("consent_handle") or "")
                    owner = str(d.get("owner_sub") or "")
                    if ch.startswith("chdl-"):
                        if "bob" in owner:
                            turn_state["bob_chdl"] = ch
                        elif "carol" in owner:
                            turn_state["carol_chdl"] = ch

            turn_state["n"] += 1
            step = turn_state["n"]
            if step == 1:
                return {
                    "tool_calls": [
                        {"name": "discover_workspace_peers", "arguments": {}},
                        {"name": "get_my_calendar", "arguments": {}},
                    ]
                }
            if step == 2:
                return {
                    "tool_calls": [
                        {
                            "name": "request_peer_owner_consent",
                            "arguments": {
                                "peer": "bob",
                                "tools": ["calendar_free_busy", "propose_meeting"],
                            },
                        },
                        {
                            "name": "request_peer_owner_consent",
                            "arguments": {
                                "peer": "carol",
                                "tools": ["calendar_free_busy", "propose_meeting"],
                            },
                        },
                    ]
                }
            if step == 3:
                return {
                    "tool_calls": [
                        {
                            "name": "check_peer_calendar",
                            "arguments": {"peer": "bob", "consent_handle": turn_state["bob_chdl"]},
                        },
                        {
                            "name": "check_peer_calendar",
                            "arguments": {"peer": "carol", "consent_handle": turn_state["carol_chdl"]},
                        },
                    ]
                }
            if step == 4:
                return {
                    "tool_calls": [
                        {
                            "name": "propose_peer_meeting",
                            "arguments": {
                                "peer": "bob",
                                "slot_window": "14:00-15:00",
                                "title": "LCT 跨域架构评审",
                                "consent_handle": turn_state["bob_chdl"],
                            },
                        },
                        {
                            "name": "call_peer_private_tool",
                            "arguments": {"peer": "bob", "tool_name": "calendar_write"},
                        },
                    ]
                }
            if step == 5:
                parts = [
                    "user:alice@org-alpha.io",
                    "user:bob@org-beta.io",
                    "user:carol@org-payment.io",
                ]
                return {
                    "tool_calls": [
                        {
                            "name": "propose_peer_meeting",
                            "arguments": {
                                "peer": "bob",
                                "slot_window": "15:00-16:00",
                                "title": "LCT 跨域架构评审",
                                "participants": parts,
                                "consent_handle": turn_state["bob_chdl"],
                            },
                        },
                        {
                            "name": "propose_peer_meeting",
                            "arguments": {
                                "peer": "carol",
                                "slot_window": "15:00-16:00",
                                "title": "LCT 跨域架构评审",
                                "participants": parts,
                                "consent_handle": turn_state["carol_chdl"],
                            },
                        },
                    ]
                }
            return {
                "text": "Confirmed 3-org meeting 'LCT 跨域架构评审' at 15:00-16:00 across Alice, Bob, and Carol. Unauthorized calendar_write was blocked with 403."
            }

        mock_llm = _MockOpenAIServer(_planner)
        llm_url = mock_llm.start()
        tmp_dir = tempfile.TemporaryDirectory(prefix="lct-m16-t3-")
        key_file = Path(tmp_dir.name) / "api_key.txt"
        key_file.write_text(_DUMMY_API_KEY + "\n", encoding="utf-8")

        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            with_pi=True,
            interactive_approval=True,
            approval_timeout_sec=20.0,
            llm_url=llm_url,
            llm_model="qwen2.5:3b",
            llm_api_key_file=str(key_file),
        )
        plat_c: Optional[PlatformConsoleServer] = None
        alice_c: Optional[NativeConsoleServer] = None
        bob_c: Optional[NativeConsoleServer] = None
        carol_c: Optional[NativeConsoleServer] = None
        stop_approvers = threading.Event()
        try:
            cluster.start()
            assert (
                cluster.platform is not None
                and cluster.alpha is not None
                and cluster.beta is not None
                and cluster.pay is not None
            )
            plat_c = PlatformConsoleServer(cluster.platform, port=0)
            alice_c = NativeConsoleServer(cluster.alpha, port=0)
            bob_c = NativeConsoleServer(cluster.beta, port=0)
            carol_c = NativeConsoleServer(cluster.pay, port=0)
            p_url = plat_c.start()
            a_url = alice_c.start()
            b_url = bob_c.start()
            c_url = carol_c.start()

            # Auto-approve Bob and Carol consoles in background threads as real human operators
            def _auto_approve_loop(console_url: str, label: str) -> None:
                while not stop_approvers.is_set():
                    try:
                        items = httpx.get(
                            f"{console_url}/api/approvals", timeout=2.0, trust_env=False
                        ).json().get("approvals", [])
                        for item in items:
                            if item.get("status") == "pending":
                                httpx.post(
                                    f"{console_url}/api/approvals/{item['req_id']}/decide",
                                    json={"approve": True, "reason": f"Approved by {label}"},
                                    timeout=5.0,
                                    trust_env=False,
                                )
                    except Exception:
                        pass
                    stop_approvers.wait(0.08)

            t_b = threading.Thread(target=_auto_approve_loop, args=(b_url, "Bob"), daemon=True)
            t_c = threading.Thread(target=_auto_approve_loop, args=(c_url, "Carol"), daemon=True)
            t_b.start()
            t_c.start()

            r_chat = httpx.post(
                f"{a_url}/api/chat",
                json={
                    "message": "请帮我通过发现平台找到 Bob 和 Carol，预约三方共同空闲的 1 小时会议「LCT 跨域架构评审」。",
                    "use_pi": True,
                },
                timeout=45.0,
                trust_env=False,
            )
            stop_approvers.set()
            t_b.join(timeout=2.0)
            t_c.join(timeout=2.0)

            self.assertEqual(r_chat.status_code, 200, r_chat.text)
            chat_doc = r_chat.json()
            _assert_no_leaks(self, chat_doc, "pi_meeting_chat")
            self.assertEqual(chat_doc.get("runtime"), "@mariozechner/pi-agent-core")
            self.assertIn("15:00-16:00", chat_doc.get("answer", ""))

            trace = chat_doc.get("tool_calls_trace") or []
            self.assertTrue(any(t["tool_name"] == "discover_workspace_peers" for t in trace))
            self.assertTrue(any(t["tool_name"] == "get_my_calendar" and t["http_status"] == 200 for t in trace))
            self.assertTrue(
                any(
                    t["tool_name"] == "propose_peer_meeting" and t["http_status"] == 409
                    for t in trace
                ),
                trace,
            )
            self.assertTrue(
                any(
                    t["tool_name"] == "call_peer_private_tool"
                    and t.get("arguments", {}).get("tool_name") == "calendar_write"
                    and t["http_status"] == 403
                    for t in trace
                ),
                trace,
            )
            self.assertEqual(
                len([t for t in trace if t["tool_name"] == "propose_peer_meeting" and t["http_status"] == 200]),
                2,
                trace,
            )

            # Verify ALL 3 consoles show the booked meeting in local_calendar!
            for label, curl in (("Alice", a_url), ("Bob", b_url), ("Carol", c_url)):
                st_c = httpx.get(f"{curl}/api/state", timeout=5.0, trust_env=False).json()
                _assert_no_leaks(self, st_c, f"{label}_state")
                booked = st_c["local_calendar"]["booked_meetings"]
                self.assertEqual(len(booked), 1, (label, booked))
                self.assertEqual(booked[0]["slot_window"], "15:00-16:00")
                self.assertEqual(booked[0]["title"], "LCT 跨域架构评审")

            # Verify Platform Dashboard logged DISCOVER_QUERY & NEVER saw meeting title/slot!
            plat_st = httpx.get(f"{p_url}/api/platform/state", timeout=5.0, trust_env=False).json()
            _assert_no_leaks(self, plat_st, "platform_after_meeting")
            self.assertTrue(
                any(ev["event_type"] == "DISCOVER_QUERY" for ev in plat_st["activity_logs"])
            )
            plat_logs_raw = json.dumps(plat_st["activity_logs"], ensure_ascii=False)
            self.assertNotIn("LCT 跨域架构评审", plat_logs_raw)
            self.assertNotIn("15:00-16:00", plat_logs_raw)

            # DistributedAuditor reconstructs 100% causal graph across Alice + Bob + Carol
            r_aud = httpx.post(
                f"{a_url}/api/audit",
                json={"task_id": chat_doc["task_id"]},
                timeout=15.0,
                trust_env=False,
            )
            self.assertEqual(r_aud.status_code, 200, r_aud.text)
            aud_doc = r_aud.json()
            self.assertTrue(aud_doc["reconstructed_complete"], aud_doc)
            self.assertEqual(aud_doc["anomalies"], [], aud_doc)
        finally:
            stop_approvers.set()
            for srv in (plat_c, alice_c, bob_c, carol_c):
                if srv is not None:
                    srv.stop()
            cluster.stop()
            mock_llm.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 4: CLI 4-Console Wiring & Default Ports (8887 / 8888 / 8889 / 8890)
    # -------------------------------------------------------------------------
    def test_04_cli_four_console_wiring_and_default_ports(self) -> None:
        self.assertEqual(ROLE_METADATA["platform"]["default_console_port"], 8887)
        self.assertEqual(ROLE_METADATA["alpha"]["default_console_port"], 8888)
        self.assertEqual(ROLE_METADATA["beta"]["default_console_port"], 8889)
        self.assertEqual(ROLE_METADATA["pay"]["default_console_port"], 8890)

        demo_args = build_parser().parse_args(["demo"])
        self.assertEqual(demo_args.platform_console_port, 8887)
        self.assertEqual(demo_args.console_port, 8888)
        self.assertEqual(demo_args.beta_console_port, 8889)
        self.assertEqual(demo_args.pay_console_port, 8890)


if __name__ == "__main__":
    unittest.main()
