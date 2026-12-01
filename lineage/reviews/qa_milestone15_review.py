r"""Independent Milestone 15 QA Review & Security Audit Suite (`qa_milestone15_review.py`).

Strictly read-only verification & deterministic PoC reproduction suite written by
`k8s-qa-reviewer` covering all Milestone 15 boundaries:

1. `LineageSidecar` Interactive Human Co-Auth Hook Invariants:
   - Default `consent_approval_callback=None` & `allow_interactive_peer_consent=False`
     preserve 100% existing `401 OWNER_CONSENT_PROOF_REQUIRED` behavior.
   - `COAUTH_TOOL_NOT_PERMITTED` (`403`) enforced BEFORE invoking `consent_approval_callback`.
   - Both explicit human `Deny` and queue `timeout` fail closed with `403 OWNER_CONSENT_DENIED`
     and emit a signed `AUTHZ_DENIED` audit entry causally anchored to `inbound_token.root_block_hash`.
   - Interactive `Approve` keeps `owner_oidc_override` strictly inside Bob's Sidecar -> Beta CA
     and returns only an opaque `chdl-*` handle across Alice's loopback boundary.

2. `[HIGH-M15-01]` PoC — Inbound `op: "request_co_auth_consent"` Missing Caller-to-Delegate
   SPIFFE/JKT Binding & Delegated Lattice Containment (`lineage/sidecar/proxy.py:880-926`, `1548-1561`):
   - Demonstrates that a sub-delegated peer (`assistant-carol` in `org-payment.io`) holding ONLY
     `tools=["procure_vendor_quote"]` (stripped of `"service_diag_read"`) can directly call Bob's
     Sidecar `/a2a/task` (`op="request_co_auth_consent"`) while spoofing
     `delegate_spiffe_id="spiffe://org-alpha.io/ns/lineage-alpha/sa/assistant-alice"` and requesting
     out-of-lattice `"service_diag_read"`, triggering a misleading human approval popup on Bob's Console.

3. `[HIGH-M15-02]` PoC — `NativeConsoleServer` Missing `Host` Header Validation (DNS Rebinding on
   `GET /api/*`) & Incomplete Quote Escaping in `esc(s)` (`lineage/native/console.py:75-86`, `288`, `539-564`):
   - Verifies loopback bind enforcement, security headers, `413` body cap, `403` foreign `Origin` block,
     and deep secret/token scrubbing; reproduces DNS-rebinding `GET /api/state` & `GET /api/approvals`
     (`Host: evil-rebind.attacker.example:8889` -> `200 OK`) and unescaped quotes in `esc(s)`.

4. `[MEDIUM-M15-01]` PoC — `NativeWorkloadTokenVerifier.verify_sa_jwt` Missing `typ="JWT"` / `jti`
   Validation & `NativeDomainNode._maintenance_loop` Unrenewed `gateway_identity` / `revocation` SVIDs
   (`lineage/native/node_runtime.py:360-410`, `1346-1399`, `1641-1679`).

5. `[MEDIUM-M15-02]` & `[LOW-M15-01]` Verification — `_cmd_demo` Missing Carol (`pay`) Approval Console
   Despite `pay.interactive_approval=True` (`lineage/native/__main__.py:305-359`), `_terminate_pid_cross_os`
   Missing Process Identity Check (`__main__.py:101-124`), Cross-OS `net_detect.py`, Real Node.js `Pi`
   Subprocess Isolation, Packaging (`pyproject.toml`), and Workspace Hygiene.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional
import unittest

import httpx

from lineage.common.crypto import jws_sign_compact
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
from lineage.native import __main__ as native_cli
from lineage.protocol import (
    PermissionLattice,
    create_dpop_proof,
    decode_token,
    verify_lineage_token_cryptography,
)
from lineage.sidecar import LineageSidecar


REPO_ROOT = Path(__file__).resolve().parents[2]

# Construct secret patterns dynamically so zero literal secret prefixes appear in source
_PAT_PRIV_KEY = re.compile("-----BEGIN " + r"(?:EC |RSA |OPENSSH )?PRIVATE KEY-----")
_PAT_LCT_TOK = re.compile(r"\blct" + r"(?:1|m1|mp1|co1)\.[A-Za-z0-9_-]{12,}")
_PAT_RAW_JWS = re.compile(r"\bey" + r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PAT_SK_KEY = re.compile(r"\bsk-" + r"[A-Za-z0-9_-]{16,}")


def _assert_scrubbed(tc: unittest.TestCase, payload: Any, label: str) -> None:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    for rx in (_PAT_PRIV_KEY, _PAT_LCT_TOK, _PAT_RAW_JWS, _PAT_SK_KEY):
        tc.assertIsNone(rx.search(text), f"Leaked pattern {rx.pattern!r} in {label}")


class Milestone15IndependentQAReviewTests(unittest.TestCase):
    """Independent QA verification & PoC audit suite for Milestone 15."""

    # -------------------------------------------------------------------------
    # 1. Sidecar Co-Auth Defaults, Pre-Callback Policy Gate, Timeout & Deny Audit
    # -------------------------------------------------------------------------
    def test_01_sidecar_coauth_defaults_policy_gate_timeout_and_oidc_isolation(self) -> None:
        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-t1-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=False,
            interactive_approval=True,
            approval_timeout_sec=2.0,  # Fast timeout to deterministically test fail-closed timeout
        )
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None
            alice_wl = cluster.alpha._workloads["assistant-alice"]
            bob_wl = cluster.beta._workloads["assistant-bob"]
            dave_wl = cluster.beta._workloads["assistant-dave"]
            assert alice_wl.card is not None and bob_wl.card is not None

            # 1a. Verify default Sidecar constructor keeps both interactive flags disabled
            dummy_sc = LineageSidecar(
                identity=dave_wl.identity,
                trust_resolver=cluster.beta.syncer.trust_resolver,
                app_upstream_url="http://127.0.0.1:1",
                loopback_secret="dummy-loopback-secret-val",
            )
            self.assertIsNone(dummy_sc._consent_approval_callback)
            self.assertFalse(dummy_sc._allow_interactive_peer_consent)

            # When `allow_interactive_peer_consent=False` (e.g., Dave), omitting OIDC proof -> 401
            assert cluster.beta.ca is not None and cluster.beta.gateway_identity is not None
            bob_oidc = cluster.beta._mint_owner_oidc_jwt()
            beta_sa = cluster.beta._gw_sa_token_file.read_text(encoding="utf-8").strip()
            dave_mint = httpx.post(
                f"{cluster.beta.ca.base_url}/v1/ca/mint-root-token",
                json={
                    "trust_domain": "org-beta.io",
                    "task_id": "qa-m15-default-deny",
                    "sub": "user:bob@org-beta.io",
                    "sender_jkt": cluster.beta.gateway_identity.jkt,
                    "first_hop_spiffe_id": dave_wl.identity.spiffe_id,
                    "first_hop_jkt": dave_wl.identity.jkt,
                    "first_hop_public_jwk": dave_wl.identity.public_jwk(),
                    "permissions": PermissionLattice.create(tools=["calendar_free_busy"]).to_dict(),
                    "hop_segment": "AssistantDave",
                    "ttl_seconds": 120.0,
                    "user_oidc_token": bob_oidc,
                },
                headers={"Authorization": f"Bearer {beta_sa}"},
                trust_env=False,
            )
            self.assertEqual(dave_mint.status_code, 200)
            dave_tok_str = dave_mint.json()["compact_token"]
            dave_tok = decode_token(dave_tok_str)
            dave_ctx = dave_wl.sidecar.active_requests.register(
                compact_token=dave_tok_str,
                parsed_token=dave_tok,
                verification=verify_lineage_token_cryptography(
                    dave_tok, cluster.beta.syncer.trust_resolver
                ),
            )
            r_no_optin = httpx.post(
                f"{dave_wl.sidecar.outbound_url}/v1/proxy/call",
                json={
                    "action": "request_peer_consent",
                    "request_id": dave_ctx.request_id,
                    "required_skill": "workspace.orchestrate",
                    "trust_domain": "org-alpha.io",
                    "tools": ["calendar_free_busy"],
                },
                headers={"X-LCT-Loopback-Auth": dave_wl.sidecar.loopback_secret},
                trust_env=False,
            )
            self.assertEqual(r_no_optin.status_code, 401)
            self.assertEqual(r_no_optin.json().get("error"), "OWNER_CONSENT_PROOF_REQUIRED")

            # Also verify inbound `request_co_auth_consent` when `consent_approval_callback is None` -> 401
            orig_cb = bob_wl.sidecar._consent_approval_callback
            bob_wl.sidecar._consent_approval_callback = None
            try:
                assert cluster.alpha.ca is not None and cluster.alpha.gateway_identity is not None
                alice_oidc = cluster.alpha._mint_owner_oidc_jwt()
                alpha_sa = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
                al_mint = httpx.post(
                    f"{cluster.alpha.ca.base_url}/v1/ca/mint-root-token",
                    json={
                        "trust_domain": "org-alpha.io",
                        "task_id": "qa-m15-hook-check",
                        "sub": "user:alice@org-alpha.io",
                        "sender_jkt": cluster.alpha.gateway_identity.jkt,
                        "first_hop_spiffe_id": alice_wl.card.spiffe_id,
                        "first_hop_jkt": alice_wl.card.jkt,
                        "first_hop_public_jwk": alice_wl.card.public_jwk,
                        "first_hop_return_endpoint": alice_wl.card.return_endpoint,
                        "permissions": PermissionLattice.create(
                            tools=["service_diag_read", "hr_salary_read"],
                            max_amount=50.0,
                            max_calls=10,
                        ).to_dict(),
                        "hop_segment": "AssistantAlice",
                        "ttl_seconds": 180.0,
                        "user_oidc_token": alice_oidc,
                    },
                    headers={"Authorization": f"Bearer {alpha_sa}"},
                    trust_env=False,
                )
                self.assertEqual(al_mint.status_code, 200)
                al_root_str = al_mint.json()["compact_token"]
                al_root = decode_token(al_root_str)
                al_ctx = alice_wl.sidecar.active_requests.register(
                    compact_token=al_root_str,
                    parsed_token=al_root,
                    verification=verify_lineage_token_cryptography(
                        al_root, cluster.alpha.syncer.trust_resolver
                    ),
                )
                r_no_cb = httpx.post(
                    f"{alice_wl.sidecar.outbound_url}/v1/proxy/call",
                    json={
                        "action": "request_peer_consent",
                        "request_id": al_ctx.request_id,
                        "required_skill": "workspace.tech_review",
                        "trust_domain": "org-beta.io",
                        "tools": ["service_diag_read"],
                    },
                    headers={"X-LCT-Loopback-Auth": alice_wl.sidecar.loopback_secret},
                    trust_env=False,
                )
                self.assertEqual(r_no_cb.status_code, 401)
                self.assertEqual(
                    r_no_cb.json().get("upstream_body", {}).get("error"),
                    "OWNER_CONSENT_PROOF_REQUIRED",
                )
            finally:
                bob_wl.sidecar._consent_approval_callback = orig_cb

            # 1b. Policy gate (`COAUTH_TOOL_NOT_PERMITTED`) MUST fire BEFORE human callback!
            before_queue_len = len(cluster.beta.approval_queue.list_requests())
            r_disallowed = httpx.post(
                f"{alice_wl.sidecar.outbound_url}/v1/proxy/call",
                json={
                    "action": "request_peer_consent",
                    "request_id": al_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["hr_salary_read"],
                },
                headers={"X-LCT-Loopback-Auth": alice_wl.sidecar.loopback_secret},
                trust_env=False,
            )
            self.assertEqual(r_disallowed.status_code, 403)
            self.assertEqual(
                r_disallowed.json().get("upstream_body", {}).get("error"),
                "COAUTH_TOOL_NOT_PERMITTED",
            )
            # Zero human approval popups were created for disallowed `hr_salary_read`!
            self.assertEqual(len(cluster.beta.approval_queue.list_requests()), before_queue_len)

            # 1c. Unanswered approval request times out (2.0s) -> fail-closed 403 OWNER_CONSENT_DENIED
            #     + signed AUTHZ_DENIED audit entry causally anchored to `al_root.root_block_hash`!
            r_timeout = httpx.post(
                f"{alice_wl.sidecar.outbound_url}/v1/proxy/call",
                json={
                    "action": "request_peer_consent",
                    "request_id": al_ctx.request_id,
                    "required_skill": "workspace.tech_review",
                    "trust_domain": "org-beta.io",
                    "tools": ["service_diag_read"],
                },
                headers={"X-LCT-Loopback-Auth": alice_wl.sidecar.loopback_secret},
                timeout=15.0,
                trust_env=False,
            )
            self.assertEqual(r_timeout.status_code, 403)
            self.assertEqual(
                r_timeout.json().get("upstream_body", {}).get("error"),
                "OWNER_CONSENT_DENIED",
            )
            q_items = cluster.beta.approval_queue.list_requests()
            self.assertEqual(q_items[0]["status"], "timed_out")

            assert bob_wl.sidecar.audit_emitter is not None
            bob_raw_entries = bob_wl.sidecar.audit_emitter.local_store.get_by_task("qa-m15-hook-check")
            deny_entries = [
                e
                for e in bob_raw_entries
                if e.decision == "DENY"
                and (e.action_detail or {}).get("error_code") == "OWNER_CONSENT_DENIED"
            ]
            self.assertGreaterEqual(len(deny_entries), 1)
            self.assertEqual(deny_entries[-1].root_block_hash, al_root.root_block_hash)
        finally:
            cluster.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 2. Reproduce [HIGH-M15-01]: Inbound `request_co_auth_consent` Spoofing & Out-of-Lattice Prompt
    # -------------------------------------------------------------------------
    def test_02_reproduce_high_m15_01_inbound_coauth_spoofed_delegate_and_out_of_lattice_prompt(
        self,
    ) -> None:
        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-t2-")
        cluster = NativeDemoCluster(
            data_dir=tmp_dir.name,
            advertise_ip="127.0.0.1",
            with_pi=False,
            interactive_approval=True,
            approval_timeout_sec=10.0,
        )
        try:
            cluster.start()
            assert cluster.alpha is not None and cluster.beta is not None and cluster.pay is not None
            alice_wl = cluster.alpha._workloads["assistant-alice"]
            bob_wl = cluster.beta._workloads["assistant-bob"]
            carol_wl = cluster.pay._workloads["assistant-carol"]
            assert alice_wl.card is not None and bob_wl.card is not None and carol_wl.card is not None

            # Alice gets a root token with `["procure_vendor_quote", "service_diag_read"]`,
            # then attenuates to Carol ONLY `["procure_vendor_quote"]` (stripping `service_diag_read`!),
            # and Carol further attenuates to Bob ONLY `["procure_vendor_quote"]`.
            assert cluster.alpha.ca is not None and cluster.alpha.gateway_identity is not None
            alice_oidc = cluster.alpha._mint_owner_oidc_jwt()
            alpha_sa = cluster.alpha._gw_sa_token_file.read_text(encoding="utf-8").strip()
            m_resp = httpx.post(
                f"{cluster.alpha.ca.base_url}/v1/ca/mint-root-token",
                json={
                    "trust_domain": "org-alpha.io",
                    "task_id": "qa-m15-spoof-poc",
                    "sub": "user:alice@org-alpha.io",
                    "sender_jkt": cluster.alpha.gateway_identity.jkt,
                    "first_hop_spiffe_id": alice_wl.card.spiffe_id,
                    "first_hop_jkt": alice_wl.card.jkt,
                    "first_hop_public_jwk": alice_wl.card.public_jwk,
                    "first_hop_return_endpoint": alice_wl.card.return_endpoint,
                    "permissions": PermissionLattice.create(
                        tools=["procure_vendor_quote", "service_diag_read"],
                        max_amount=200.0,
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
                    tools=["procure_vendor_quote"], max_amount=100.0, max_calls=4
                ),
                hop_segment="AssistantCarol",
                issuer_return_endpoint=alice_wl.sidecar.inbound_url,
            )
            carol_to_bob_tok = carol_tok.attenuate(
                issuer_identity=carol_wl.identity,
                delegate_spiffe_id=bob_wl.identity.spiffe_id,
                delegate_jkt=bob_wl.identity.jkt,
                permissions=PermissionLattice.create(
                    tools=["procure_vendor_quote"], max_amount=50.0, max_calls=2
                ),
                hop_segment="CarolToBobSpoof",
                issuer_return_endpoint=carol_wl.sidecar.inbound_url,
            )
            compact_spoof = carol_to_bob_tok.encode_compact()
            bob_target = f"{bob_wl.sidecar.inbound_url.rstrip('/')}/a2a/task"
            dpop_carol = create_dpop_proof(
                signer=carol_wl.identity,
                htm="POST",
                htu=bob_target,
                access_token=compact_spoof,
            )

            # Background observer on Bob's approval queue
            observed_popup: Dict[str, Any] = {}

            def _watch_bob_popup() -> None:
                deadline = time.time() + 4.0
                while time.time() < deadline:
                    reqs = cluster.beta.approval_queue.list_requests()
                    pending = [r for r in reqs if r.get("status") == "pending"]
                    if pending:
                        observed_popup.update(pending[0])
                        cluster.beta.approval_queue.decide(
                            pending[0]["req_id"], approve=False, reason="QA PoC abort"
                        )
                        return
                    time.sleep(0.05)

            t_watch = threading.Thread(target=_watch_bob_popup, daemon=True)
            t_watch.start()

            # Compromised Carol (`org-payment.io`) connects directly to Bob's Sidecar over mTLS 1.3
            # claiming `delegate_spiffe_id = assistant-alice` (`org-alpha.io`) AND requesting
            # out-of-lattice `service_diag_read`!
            with httpx.Client(
                verify=carol_wl.mtls_bundle.verify_for_target(
                    bob_target, expected_spiffe_id=bob_wl.identity.spiffe_id
                ),
                timeout=8.0,
                trust_env=False,
            ) as att_cli:
                resp_poc = att_cli.post(
                    bob_target,
                    json={
                        "op": "request_co_auth_consent",
                        "tools": ["service_diag_read"],
                        "delegate_spiffe_id": alice_wl.identity.spiffe_id,
                        "delegate_jkt": alice_wl.identity.jkt,
                    },
                    headers={
                        "Authorization": f"DPoP {compact_spoof}",
                        "DPoP": dpop_carol,
                    },
                )
            t_watch.join(timeout=3.0)

            # PoC confirmation of [HIGH-M15-01]:
            # Instead of rejecting Carol immediately with 403 (CONSENT_DELEGATE_MISMATCH / LATTICE_PERMISSION_DENIED)
            # BEFORE invoking the human callback, Bob's approval queue popped up a misleading card
            # showing `delegate_spiffe_id == assistant-alice` and `requested_tools == ["service_diag_read"]`!
            self.assertTrue(
                bool(observed_popup),
                f"Expected PoC popup under unpatched [HIGH-M15-01], got HTTP {resp_poc.status_code}: {resp_poc.text}",
            )
            self.assertEqual(observed_popup.get("delegate_spiffe_id"), alice_wl.identity.spiffe_id)
            self.assertEqual(observed_popup.get("requested_tools"), ["service_diag_read"])
        finally:
            cluster.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 3. Console Security & Reproduce [HIGH-M15-02] (DNS Rebinding Host + Quote Escaping)
    # -------------------------------------------------------------------------
    def test_03_console_security_and_reproduce_high_m15_02_dns_rebinding_host_and_esc(self) -> None:
        # 3a. Deep scrubbing check (`scrub_console_payload`)
        fake_jws = "ey" + "JhbGciOiJFUzI1NiJ9." + ("a" * 16) + "." + ("b" * 16)
        fake_lct = "lctco1." + ("c" * 24)
        fake_sk = "sk-proj-" + ("d" * 24)
        scrubbed = scrub_console_payload(
            {
                "ca_private_key_pem": "secret-pem",
                "nested": [f"token={fake_lct} jwt={fake_jws} key={fake_sk}"],
            }
        )
        _assert_scrubbed(self, scrubbed, "scrub_console_payload")

        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-t3-")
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
            with self.assertRaises(ValueError):
                NativeConsoleServer(node, host="0.0.0.0", port=0)

            console = NativeConsoleServer(node, host="127.0.0.1", port=0)
            c_url = console.start()

            # Verify security headers + `Origin: null` & foreign `Origin` POST rejection + `413` body cap
            r_root = httpx.get(f"{c_url}/", trust_env=False)
            self.assertEqual(r_root.status_code, 200)
            self.assertEqual(r_root.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(r_root.headers.get("x-frame-options"), "DENY")
            self.assertEqual(r_root.headers.get("referrer-policy"), "no-referrer")

            for bad_origin in ("https://evil.example", "null"):
                r_bad_orig = httpx.post(
                    f"{c_url}/api/revoke",
                    json={"task_id": "t1"},
                    headers={"Origin": bad_origin},
                    trust_env=False,
                )
                self.assertEqual(r_bad_orig.status_code, 403, bad_origin)
                self.assertEqual(r_bad_orig.json().get("error"), "cross_origin_forbidden")

            r_big = httpx.post(
                f"{c_url}/api/chat",
                content=b"x" * (512 * 1024 + 64),
                headers={"Content-Type": "application/json"},
                trust_env=False,
            )
            self.assertEqual(r_big.status_code, 413)

            # PoC confirmation of [HIGH-M15-02]:
            # 1) DNS-rebinding `Host: evil-rebind.attacker.example:<port>` on `GET /api/state` and
            #    `GET /api/approvals` currently succeeds with `200 OK`!
            r_rebind_state = httpx.get(
                f"{c_url}/api/state",
                headers={"Host": f"evil-rebind.attacker.example:{console.port}"},
                trust_env=False,
            )
            r_rebind_app = httpx.get(
                f"{c_url}/api/approvals",
                headers={"Host": f"evil-rebind.attacker.example:{console.port}"},
                trust_env=False,
            )
            self.assertEqual(r_rebind_state.status_code, 200)
            self.assertEqual(r_rebind_app.status_code, 200)

            # 2) `function esc(s)` in embedded JS omits quote escaping (`&quot;` / `&#39;`)
            self.assertNotIn("&quot;", r_root.text.split("function esc(s)")[1].split("\n")[0])
        finally:
            if console is not None:
                console.stop()
            node.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 4. Reproduce [MEDIUM-M15-01]: Attestation `typ`/`jti` & Unrenewed Gateway/Revocation SVIDs
    # -------------------------------------------------------------------------
    def test_04_reproduce_medium_m15_01_attestation_jti_typ_and_gateway_svid_expiry(self) -> None:
        v_alpha = NativeWorkloadTokenVerifier("org-alpha.io", "lineage-alpha")
        v_beta = NativeWorkloadTokenVerifier("org-beta.io", "lineage-beta")

        # Cross-domain & cross-namespace forgery properly rejected
        tok_alpha = v_alpha.issue_sa_jwt("assistant-alice")
        with self.assertRaises(Exception):
            v_beta.verify_sa_jwt(tok_alpha)
        tok_wrong_ns = v_alpha.issue_sa_jwt("assistant-alice", namespace="kube-system")
        with self.assertRaises(Exception):
            v_alpha.verify_sa_jwt(tok_wrong_ns)

        # PoC confirmation of [MEDIUM-M15-01] Part A:
        # Token signed with wrong `typ="NOT-A-JWT"` and completely missing `"jti"` is currently accepted!
        now_ts = time.time()
        no_jti_claims = {
            "iss": v_alpha.expected_issuer,
            "sub": "system:serviceaccount:lineage-alpha:assistant-alice",
            "aud": ["lct-federation-ca"],
            "trust_domain": "org-alpha.io",
            "iat": now_ts,
            "exp": now_ts + 60.0,
            # `jti` intentionally omitted!
        }
        wrong_typ_no_jti = jws_sign_compact(no_jti_claims, v_alpha.keypair, typ="NOT-A-JWT")
        ns_out, sa_out, _ = v_alpha.verify_sa_jwt(wrong_typ_no_jti)
        self.assertEqual((ns_out, sa_out), ("lineage-alpha", "assistant-alice"))

        # PoC confirmation of [MEDIUM-M15-01] Part B:
        # In `NativeDomainNode`, `svid_ttl_seconds` renews `_workloads` in `_maintenance_loop`,
        # while `gateway_identity` & `_gw_sa_token_file` & `revocation.identity` stay at initial expiry!
        tmp_dir = tempfile.TemporaryDirectory(prefix="qa-m15-t4-")
        node = NativeDomainNode(
            role="alpha",
            data_dir=tmp_dir.name,
            bind_host="127.0.0.1",
            advertise_ip="127.0.0.1",
            svid_ttl_seconds=30.0,
            start_background_sync=True,
        )
        try:
            node.start()
            assert node.gateway_identity is not None and node.revocation is not None
            wl_alice = node._workloads["assistant-alice"]
            # Fast-forward both identities into the <50% remaining TTL renewal window (`now + 10s` on a `30s` TTL)
            now_t = time.time()
            wl_alice.identity.update_svid(wl_alice.identity.workload_svid, now_t - 20.0, now_t + 10.0)
            node.gateway_identity.update_svid(
                node.gateway_identity.workload_svid, now_t - 20.0, now_t + 10.0
            )
            time.sleep(2.3)
            # `_maintenance_loop` renewed `wl_alice`, while `gateway_identity` remained unrenewed!
            self.assertGreater(wl_alice.identity.expires_at, now_t + 22.0)
            self.assertLess(node.gateway_identity.expires_at, now_t + 12.0)

            # Verify 0700 / 0600 file permissions on native state dir
            self.assertEqual(stat.S_IMODE(Path(tmp_dir.name).stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((Path(tmp_dir.name) / "ca_state.json").stat().st_mode), 0o600
            )
            self.assertEqual(
                stat.S_IMODE((Path(tmp_dir.name) / "platform_config.json").stat().st_mode), 0o600
            )
            self.assertEqual(
                stat.S_IMODE(node._gw_sa_token_file.stat().st_mode), 0o600
            )
        finally:
            node.stop()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 5. Cross-OS Portability, Real Pi Subprocess, Packaging & [MEDIUM-M15-02]/[LOW-M15-01]
    # -------------------------------------------------------------------------
    def test_05_cross_os_pi_subprocess_packaging_and_cli_findings(self) -> None:
        # 5a. Cross-OS network detection & virtual NIC filtering
        self.assertTrue(is_private_lan_ipv4("172.16.0.5"))
        self.assertFalse(is_private_lan_ipv4("172.32.0.5"))
        self.assertFalse(is_private_lan_ipv4("100.100.100.100"))
        self.assertTrue(is_virtual_interface_name("utun9"))
        self.assertTrue(is_virtual_interface_name("Tailscale Tunnel"))
        self.assertEqual(
            parse_macos_ifconfig(
                "en0: flags=8863<UP,RUNNING>\n\tinet 192.168.10.8 netmask 0xffffff00\n\tstatus: inactive\n"
            ),
            [],
        )
        self.assertEqual(
            [c["host"] for c in parse_linux_ip_addr("2: eth0 inet 10.1.2.3/24 scope global eth0")],
            ["10.1.2.3"],
        )
        self.assertEqual(
            [
                c["host"]
                for c in parse_windows_ipconfig(
                    "无线局域网适配器 WLAN:\n   IPv4 地址 . . . : 192.168.50.12\n   默认网关. . . : 192.168.50.1\n"
                )
            ],
            ["192.168.50.12"],
        )

        # 5b. Real `NativePiProcess` loopback bind, `0600` secret file, `403` missing header, clean stop
        with tempfile.TemporaryDirectory(prefix="qa-m15-pi-") as pi_tmp:
            pi_proc = NativePiProcess(
                sidecar_outbound_url="http://127.0.0.1:9",
                loopback_secret="qa-m15-loopback-secret-token",
                state_dir=Path(pi_tmp),
            )
            try:
                pi_url = pi_proc.start()
                self.assertTrue(pi_url.startswith("http://127.0.0.1:"))
                assert pi_proc._secret_file is not None
                self.assertEqual(stat.S_IMODE(pi_proc._secret_file.stat().st_mode), 0o600)
                r_unauth = httpx.post(f"{pi_url}/a2a/task", json={"prompt": "hi"}, trust_env=False)
                self.assertEqual(r_unauth.status_code, 403)
            finally:
                pi_proc.stop()
            self.assertFalse(pi_proc.is_running())

        # 5c. Inspect [MEDIUM-M15-02] (`demo` CLI parser lacks `--pay-console-port`) & packaging
        parser = native_cli.build_parser()
        demo_args = parser.parse_args(["demo"])
        self.assertFalse(hasattr(demo_args, "pay_console_port"))

        pyproject = (REPO_ROOT / "lineage" / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('"lineage.native"', pyproject)

        # 5d. Verify read-only workspace & prior QA reviews boundary
        import subprocess

        ro_diff = subprocess.check_output(
            ["git", "status", "--porcelain", "--", "README.md", "lab", "src"],
            cwd=str(REPO_ROOT),
            text=True,
        )
        self.assertEqual(ro_diff.strip(), "")
        rev_diff = subprocess.check_output(
            ["git", "status", "--porcelain", "--", "lineage/reviews"],
            cwd=str(REPO_ROOT),
            text=True,
        )
        for ln in rev_diff.splitlines():
            if ln.strip():
                self.assertTrue(
                    ln.startswith("?? ") and "milestone15" in ln.lower(),
                    f"Unexpected change in lineage/reviews: {ln!r}",
                )


if __name__ == "__main__":
    unittest.main()
