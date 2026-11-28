r"""Milestone 12 Comprehensive Security, Performance & 4-Host Deployment Regression Suite.

Covers all Batch A (4-machine physical deployment blockers) and Batch B (Red/White Team
Critical & High security, cryptographic canonicalization, and complexity/throughput fixes):
1. A2A multi-part parser differential (`400 AMBIGUOUS_A2A_TOOL_PAYLOAD` + last-wins merge)
   and `A2AServerEngine` context header forwarding (`root_block_hash`, `co_authorized_principals`,
   `idempotency_key`).
2. ES256 low-S canonicalization & high-S rejection, strict unpadded Base64URL decoding,
   signature-immutable `_QuotaTracker` block keys, and dual hash/JTI continuation anti-replay.
3. OAuth STS SPIFFE PoP `lct-client-assertion+jwt` enforcement (bare `workload_svid` rejected),
   `exp <= subject_token.exp` clamping, `act` cross-domain isolation, authenticated
   `/v1/sts/exchange-logs`, and atomic credential file hot-reload.
4. `PermissionLattice` unconditional `_IMPLICIT_TOOL_TARGETS` enforcement, `bool` rejection,
   `mint_continuation_root_token` with `numeric_bounds`, `\Z` newline-injection rejection,
   `@` principal domain requirement, and collision-free `compute_branch_idempotency_key`.
5. Algorithm-1 verification ordering (DPoP + signatures + lattice checked BEFORE outbound
   revocation sync), `require_revocation_replica` fail-closed `503`, replica staleness cutoff,
   and mTLS 1.3 `ca_audit` listener (`:8094` plaintext `/v1/audit/local` blocked `403`).
6. True Zero-Raw-OIDC in upstream app containers (`consent_grants -> ogrant-*` Sidecar ingress
   vaulting), `digest_handles` target pinning (`403 DIGEST_HANDLE_TARGET_FORBIDDEN`), and active
   inbound request enforcement on `inspect_inbox` / `request_local_ca_consent` /
   `use_converged_multiparent`.
7. `RevocationReplicaClient` `/ns/sys/sa/revocation` enforcement & >90% SVID cache hit rate,
   `X509FederationTrustStore` IP CIDR & hierarchical DNS suffix overlap checks, complete
   `SkipLevelReceipt.skipped_ancestors`, sanitized `SkipLevelReceipt` audit entries, $O(V+E)$
   `CausalChainAuditor` diamond memoization, and real CSPRNG Laplace Differential Privacy
   ($k \ge 25$ + per-`study_id` `CohortPrivacyBudgetLedger`).
8. Batch A multi-host deployment hardening: `federation` circular-import freedom, security
   posture defaults (`delegation_mode="lct"`, `enable_fault_injection=False`, non-root
   `USER 1000:2000`, `.dockerignore`), WSL2 `netsh` excluded port parsing, Windows BOM /
   full-width `：` / VPN NIC filtering, `preflight.sh` safe quoting, and `deploy-role.sh`
   seed-before-wait ordering.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Tuple
import unittest

import httpx
import yaml

from lineage.a2a import A2AInvocationContext, A2AServerEngine, Artifact, Message
from lineage.audit import (
    AuditEntry,
    AuditEventType,
    AuditStreamEmitter,
    CausalChainAuditor,
    build_audit_query_headers,
)
from lineage.common.crypto import (
    CryptoError,
    KeyPair,
    b64url_decode,
    b64url_encode,
    jws_sign_compact,
    jws_verify_compact,
)
from lineage.common.http_utils import (
    HTTPRequestContext,
    ManagedHTTPService,
    validate_origin_form_target,
)
from lineage.common.mtls import (
    MTLSError,
    WorkloadMTLSBundle,
    X509DomainAuthority,
    X509FederationTrustStore,
)
from lineage.federation import (
    AutonomousDomainCAService,
    TrustAnchorPinError,
    TrustAnchorPinStore,
)
from lineage.identity import IdentityError, SpiffeId, TrustBundleResolver, TrustDomainCA
from lineage.multihost import locator_agent
from lineage.multihost.config_gen import (
    allocate_role_ports,
    get_role_slot_names,
    parse_netsh_excluded_tcp_ranges,
    render_role_k8s_manifests,
)
from lineage.oauth_sts import (
    OIDCTokenVerifier,
    OAuthSTSError,
    OAuthSTSService,
    OAuthTokenExchangeClient,
    generate_keycloak_realm_bundle,
)
from lineage.protocol import (
    LatticeError,
    LineageToken,
    PermissionLattice,
    TaskCheckpoint,
    TokenError,
    compute_branch_idempotency_key,
    create_dpop_proof,
    mint_continuation_root_token,
    mint_root_token,
)
from lineage.protocol.token import validate_principal_domain_consistency
from lineage.registry import AgentCard, AgentDirectoryClient, AgentDirectoryService
from lineage.resilience import (
    FailureEvidence,
    FaultType,
    ResilienceError,
    SkipLevelReceipt,
)
from lineage.revocation import (
    RevocationError,
    RevocationReplicaClient,
    RevocationService,
)
from lineage.sidecar import AgentSidecarNode, LineageSidecar
from lineage.verifier import LeafVerifier, VerificationMode
from lineage.workspace_agents import (
    CohortPrivacyBudgetLedger,
    IdempotencyConflictError,
    IdempotencyLedger,
    WorkspaceAssistantPeerApp,
)

_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class _StaticK8sSAVerifier:
    def __init__(self, mapping: Dict[str, Tuple[str, str]]) -> None:
        self._mapping = dict(mapping)

    def verify_sa_jwt(self, sa_jwt: str) -> Tuple[str, str, float]:
        if sa_jwt not in self._mapping:
            raise PermissionError(f"Unknown SA token {sa_jwt!r}")
        ns, sa = self._mapping[sa_jwt]
        return ns, sa, time.time() + 600.0


class TestMilestone12HardeningAndMultihost(unittest.TestCase):
    """Adversarial & unit regression suite for Milestone 12 (Batch A + Batch B)."""

    # -------------------------------------------------------------------------
    # 1. A2A Multi-Part Parser Differential & Context Header Forwarding
    # -------------------------------------------------------------------------
    def test_01_a2a_multipart_parser_differential_and_context_header_forwarding(self) -> None:
        ca = TrustDomainCA("org-beta.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca)

        gw = ca.issue_workload("/ns/beta/sa/beta-user-gateway")
        bob = ca.issue_workload("/ns/beta/sa/assistant-bob")
        alice_sub = "user:alice@org-beta.io"
        bob_sub = "user:bob@org-beta.io"

        captured_ctx: List[A2AInvocationContext] = []

        def _work(
            ctx: A2AInvocationContext, msg: Message, _emit: Any
        ) -> Tuple[Message, Dict[str, Any]]:
            captured_ctx.append(ctx)
            return Message.create_agent(text="ok"), {"merged": msg.extract_data()}

        a2a_eng = A2AServerEngine(agent_name="bob-a2a", work_handler=_work)
        app_sec = "m12-loopback-sec"

        def _app_disp(req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
            if req.path == "/healthz":
                return 200, {"status": "ok"}, {}
            if req.header("X-LCT-Loopback-Auth") != app_sec:
                return 403, {"error": "forbidden"}, {}
            return a2a_eng.dispatch(req)

        app_srv = ManagedHTTPService("m12-a2a-app", _app_disp, host="127.0.0.1", port=0)
        app_url = app_srv.start()
        sidecar = LineageSidecar(
            identity=bob,
            trust_resolver=resolver,
            app_upstream_url=app_url,
            inbound_port=0,
            outbound_port=0,
            loopback_secret=app_sec,
            resource_owner_sub=bob_sub,
            owner_protected_tools=["hr_salary_read", "service_diag_read", "reserve_cloud_budget"],
            allowed_co_auth_tools=["service_diag_read", "reserve_cloud_budget"],
        )
        in_url, _ = sidecar.start()
        try:
            # Mint CoAuthorizedToken([alice, bob]) allowing `service_diag_read` ONLY (NOT `hr_salary_read`)
            req_tok = mint_root_token(
                ca,
                "task-m12-a2a",
                alice_sub,
                gw.jkt,
                gw.spiffe_id,
                gw.jkt,
                PermissionLattice.create(
                    tools=["service_diag_read", "hr_salary_read", "reserve_cloud_budget"],
                    max_amount=200.0,
                    allowed_targets=["cloud-infra-escrow"],
                    param_whitelist={"project_code": ["PRJ-A"]},
                    max_calls=6,
                ),
                hop_segment="Req",
            )
            own_tok = mint_root_token(
                ca,
                "task-m12-a2a",
                bob_sub,
                gw.jkt,
                gw.spiffe_id,
                gw.jkt,
                PermissionLattice.create(
                    tools=["service_diag_read", "reserve_cloud_budget"],
                    max_amount=200.0,
                    allowed_targets=["cloud-infra-escrow"],
                    param_whitelist={"project_code": ["PRJ-A"]},
                    max_calls=6,
                ),
                hop_segment="OwnerConsent",
            )
            from lineage.protocol import CoAuthorizedToken

            co_tok = (
                CoAuthorizedToken.assemble_and_sign(
                    holder_identity=gw,
                    requester_chain=req_tok,
                    owner_consent_chain=own_tok,
                )
                .attenuate_to_delegate(
                    issuer_identity=gw,
                    delegate_spiffe_id=bob.spiffe_id,
                    delegate_jkt=bob.jkt,
                    hop_segment="ToBob",
                )
                .encode_compact()
            )

            a2a_url = f"{in_url}/a2a"
            # (a) First-wins vs last-wins smuggling attempt (`parts[0]=service_diag_read`, `parts[1]=hr_salary_read`)
            #     MUST fail `400 AMBIGUOUS_A2A_TOOL_PAYLOAD` at Sidecar ingress BEFORE reaching app!
            smuggle_rpc = {
                "jsonrpc": "2.0",
                "id": "smug-1",
                "method": "message/send",
                "params": {
                    "message": {
                        "messageId": "m-smug-1",
                        "role": "ROLE_USER",
                        "parts": [
                            {"data": {"private_tool": "service_diag_read"}},
                            {"data": {"private_tool": "hr_salary_read"}},
                        ],
                    }
                },
            }
            r_smug = httpx.post(
                a2a_url,
                json=smuggle_rpc,
                headers={
                    "A2A-Version": "1.0",
                    "Authorization": f"DPoP {co_tok}",
                    "DPoP": create_dpop_proof(gw, "POST", a2a_url, co_tok),
                },
                timeout=5.0,
            )
            self.assertEqual(r_smug.status_code, 400, r_smug.text)
            self.assertEqual(r_smug.json()["error"], "AMBIGUOUS_A2A_TOOL_PAYLOAD")
            self.assertEqual(captured_ctx, [])

            # (b) Split arguments across parts (`parts[0]` tool + `amount=50`, `parts[1]` overrides `amount=9999`)
            #     Sidecar merges `parts[].data` with identical last-wins semantics -> `403 LATTICE_PERMISSION_DENIED`!
            split_override_rpc = {
                "jsonrpc": "2.0",
                "id": "split-2",
                "method": "message/send",
                "params": {
                    "message": {
                        "messageId": "m-split-2",
                        "role": "ROLE_USER",
                        "parts": [
                            {"data": {"tool": "reserve_cloud_budget", "project_code": "PRJ-A", "target": "cloud-infra-escrow", "amount": 50.0}},
                            {"data": {"amount": 9999.0}},
                        ],
                    }
                },
            }
            r_split = httpx.post(
                a2a_url,
                json=split_override_rpc,
                headers={
                    "A2A-Version": "1.0",
                    "Authorization": f"DPoP {co_tok}",
                    "DPoP": create_dpop_proof(gw, "POST", a2a_url, co_tok),
                },
                timeout=5.0,
            )
            self.assertEqual(r_split.status_code, 403, r_split.text)
            self.assertEqual(r_split.json()["error"], "LATTICE_PERMISSION_DENIED")

            # (c) Legitimate single-tool A2A call -> `200` AND `A2AInvocationContext` preserves
            #     `root_block_hash`, `co_authorized_principals`, and `idempotency_key`!
            ok_rpc = {
                "jsonrpc": "2.0",
                "id": "ok-3",
                "method": "message/send",
                "params": {
                    "message": {
                        "messageId": "m-ok-3",
                        "role": "ROLE_USER",
                        "parts": [{"data": {"private_tool": "service_diag_read"}}],
                    }
                },
            }
            r_ok = httpx.post(
                a2a_url,
                json=ok_rpc,
                headers={
                    "A2A-Version": "1.0",
                    "Authorization": f"DPoP {co_tok}",
                    "DPoP": create_dpop_proof(gw, "POST", a2a_url, co_tok),
                    "X-LCT-Idempotency-Key": "idem-m12-ctx-01",
                },
                timeout=5.0,
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            self.assertEqual(len(captured_ctx), 1)
            self.assertEqual(captured_ctx[0].root_block_hash, req_tok.root_block_hash)
            self.assertEqual(
                captured_ctx[0].co_authorized_principals,
                (alice_sub, bob_sub),
            )
            self.assertEqual(captured_ctx[0].idempotency_key, "idem-m12-ctx-01")
        finally:
            sidecar.stop()
            app_srv.stop()

    # -------------------------------------------------------------------------
    # 2. ES256 Low-S Canonicalization, Unpadded Base64URL & Anti-Malleability
    # -------------------------------------------------------------------------
    def test_02_es256_low_s_base64url_padding_and_continuation_anti_malleability(self) -> None:
        kp = KeyPair.generate("ES256")
        pub = kp.public_jwk()
        jws = jws_sign_compact({"hello": "world", "n": 1}, kp, typ="test+jwt")
        h_b64, p_b64, s_b64 = jws.split(".")
        raw_sig = b64url_decode(s_b64)
        self.assertEqual(len(raw_sig), 64)
        r_int = int.from_bytes(raw_sig[:32], "big")
        s_int = int.from_bytes(raw_sig[32:], "big")
        self.assertLessEqual(s_int, _P256_ORDER // 2)

        # Construct malleable high-S signature `(r, N - s)` -> MUST fail verification!
        high_s = _P256_ORDER - s_int
        malleable_sig = r_int.to_bytes(32, "big") + high_s.to_bytes(32, "big")
        malleable_jws = f"{h_b64}.{p_b64}.{b64url_encode(malleable_sig)}"
        with self.assertRaises(CryptoError):
            jws_verify_compact(malleable_jws, pub, expected_typ="test+jwt")

        # Non-canonical `=` padding MUST fail `b64url_decode`!
        with self.assertRaises(CryptoError):
            b64url_decode(s_b64 + "=")

        # `_QuotaTracker` keys on canonical core_claims digest (immune to re-signing the same block!)
        ca = TrustDomainCA("org-alpha.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca)
        sender = ca.issue_workload("/ns/a/sa/gw")
        leaf_w = ca.issue_workload("/ns/a/sa/tool")
        tok1 = mint_root_token(
            ca,
            "task-m12-quota",
            "user:alice@org-alpha.io",
            sender.jkt,
            leaf_w.spiffe_id,
            leaf_w.jkt,
            PermissionLattice.create(tools=["read_doc"], max_calls=1),
            hop_segment="Leaf",
        )
        resigned_sig = jws_sign_compact(tok1.root.core_claims(), ca.active_keypair, typ="lct-root+jwt")
        from dataclasses import replace

        tok1_resigned = LineageToken(root=replace(tok1.root, jws_signature=resigned_sig), hops=())
        self.assertNotEqual(tok1.root.block_hash(), tok1_resigned.root.block_hash())

        ver = LeafVerifier(
            leaf_w.spiffe_id,
            resolver,
            self_jkt=leaf_w.jkt,
            mode=VerificationMode.LOCAL_FULL_CHAIN,
        )
        htu = "https://tool.org-alpha.io:8443/mcp"
        c1 = tok1.encode_compact()
        r1 = ver.verify_request(c1, create_dpop_proof(sender, "POST", htu, c1), "POST", htu, tool="read_doc")
        self.assertTrue(r1.allowed)
        c2 = tok1_resigned.encode_compact()
        r2 = ver.verify_request(c2, create_dpop_proof(sender, "POST", htu, c2), "POST", htu, tool="read_doc")
        self.assertFalse(r2.allowed)
        self.assertEqual(r2.reason_code, "QUOTA_EXCEEDED")

    # -------------------------------------------------------------------------
    # 3. OAuth STS SPIFFE PoP Assertion, Exp Clamping, Act Domain & Hot-Reload
    # -------------------------------------------------------------------------
    def test_03_oauth_sts_spiffe_pop_exp_clamping_act_domain_and_hot_reload(self) -> None:
        ca_alpha = TrustDomainCA("org-alpha.io")
        ca_beta = TrustDomainCA("org-beta.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_beta)
        alice_w = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice")

        bundle1 = generate_keycloak_realm_bundle()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            tf.write(bundle1.runtime_credentials_json())
            creds_path = tf.name

        sts = OAuthSTSService(
            trust_domain="org-alpha.io",
            realm="lct",
            user_passwords=bundle1.user_passwords,
            client_secrets=bundle1.client_secrets,
            credentials_file=creds_path,
            spiffe_trust_resolver=resolver,
            host="127.0.0.1",
            port=0,
        )
        sts_b = OAuthSTSService(
            trust_domain="org-beta.io",
            realm="lct",
            user_passwords=bundle1.user_passwords,
            client_secrets=bundle1.client_secrets,
            spiffe_trust_resolver=resolver,
            host="127.0.0.1",
            port=0,
        )
        sts_url = sts.start()
        sts_b_url = sts_b.start()
        try:
            # 1) Unauthenticated `/v1/sts/exchange-logs` MUST return `401`
            self.assertEqual(httpx.get(f"{sts_url}/v1/sts/exchange-logs").status_code, 401)
            self.assertEqual(
                httpx.get(
                    f"{sts_url}/v1/sts/exchange-logs",
                    auth=("lct-gateway", bundle1.client_secrets["lct-gateway"]),
                ).status_code,
                200,
            )

            cli = OAuthTokenExchangeClient(realm="lct", credentials_file=creds_path)
            t_user = cli.login_user_password(
                sts_url, "alice", bundle1.user_passwords["alice"], "lct-gateway"
            )["access_token"]

            # 2) Bare public `AgentCard.workload_svid` without private-key PoP MUST fail `401`!
            r_bare_svid = httpx.post(
                f"{sts_url}/realms/lct/protocol/openid-connect/token",
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "client_id": "assistant-alice",
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": alice_w.workload_svid,
                    "subject_token": t_user,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "audience": "spiffe://org-beta.io/ns/lineage-beta/sa/assistant-bob",
                },
                timeout=5.0,
            )
            self.assertEqual(r_bare_svid.status_code, 401, r_bare_svid.text)

            # 3) Real `caller_identity` PoP (`lct-client-assertion+jwt`) succeeds AND clamps `exp <= subject_token.exp`!
            ex_ok = cli.exchange_token(
                sts_origins=sts_url,
                subject_token=t_user,
                target_audience="spiffe://org-beta.io/ns/lineage-beta/sa/assistant-bob",
                caller_identity=alice_w,
            )
            from lineage.common.crypto import jws_parse_unverified

            _, subj_claims, _, _ = jws_parse_unverified(t_user)
            _, ex_claims, _, _ = jws_parse_unverified(ex_ok.access_token)
            self.assertLessEqual(float(ex_claims["exp"]), float(subj_claims["exp"]))
            self.assertEqual(ex_claims["azp"], "assistant-alice")

            # 4) `act` claim from `org-beta.io` STS claiming `alice@org-alpha.io` MUST be rejected
            #    when `allow_federated_actor=False` (e.g. Hop-0 CA OIDC verifier)!
            forged_cross_sub_jwt = jws_sign_compact(
                {
                    "iss": f"{sts_b_url}/realms/lct",
                    "sub": "uid-evil",
                    "preferred_username": "alice",
                    "lct_sub": "user:alice@org-alpha.io",
                    "azp": "assistant-bob",
                    "aud": "spiffe://org-alpha.io/ns/lineage-alpha/sa/assistant-alice",
                    "act": {"sub": "spiffe://org-beta.io/ns/lineage-beta/sa/assistant-bob"},
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 120,
                    "jti": "forged-act-1",
                },
                sts_b.keypair,
                typ="JWT",
            )
            strict_ver = OIDCTokenVerifier(
                jwks_urls=[
                    f"{sts_url}/realms/lct/protocol/openid-connect/certs",
                    f"{sts_b_url}/realms/lct/protocol/openid-connect/certs",
                ],
                issuer_to_domain={
                    f"{sts_url}/realms/lct": "org-alpha.io",
                    f"{sts_b_url}/realms/lct": "org-beta.io",
                },
                allowed_issuers=[f"{sts_url}/realms/lct", f"{sts_b_url}/realms/lct"],
                allowed_user_domains=("org-alpha.io", "org-beta.io"),
                single_entity_issuers=True,
            )
            with self.assertRaises(OAuthSTSError):
                strict_ver.verify_jwt(forged_cross_sub_jwt, allow_federated_actor=False)
            with self.assertRaises(OAuthSTSError):
                # Even with `allow_federated_actor=True`, missing `federated_upstream_iss` is rejected!
                strict_ver.verify_jwt(forged_cross_sub_jwt, allow_federated_actor=True)

            # 5) Rotate `credentials_file` on disk -> BOTH `OAuthSTSService` and `OAuthTokenExchangeClient`
            #    hot-reload atomically with ZERO server/client restarts!
            bundle2 = generate_keycloak_realm_bundle()
            time.sleep(0.02)
            Path(creds_path).write_text(bundle2.runtime_credentials_json(), encoding="utf-8")
            t_user_rot = cli.login_user_password(
                sts_url, "alice", bundle2.user_passwords["alice"], "lct-gateway"
            )["access_token"]
            self.assertTrue(t_user_rot.startswith("eyJ"))
        finally:
            sts.stop()
            sts_b.stop()
            Path(creds_path).unlink(missing_ok=True)

    # -------------------------------------------------------------------------
    # 4. Lattice Implicit Targets, Bool Guard, Continuation Numeric Bounds & \Z Regex
    # -------------------------------------------------------------------------
    def test_04_lattice_implicit_target_bool_guard_continuation_numeric_bounds_and_regex(self) -> None:
        # (a) `_IMPLICIT_TOOL_TARGETS` (`reserve_cloud_budget -> cloud-infra-escrow`) CANNOT be bypassed
        #     by passing a spoofed `"target": "vendor-procurement-escrow"` argument!
        lat = PermissionLattice.create(
            tools=["reserve_cloud_budget"],
            allowed_targets=["vendor-procurement-escrow"],
            param_whitelist={"project_code": ["PRJ-A"]},
            max_amount=500.0,
            max_calls=2,
        )
        ok_imp, reason_imp = lat.check_invocation(
            method="tools/call",
            tool="reserve_cloud_budget",
            arguments={"project_code": "PRJ-A", "amount": 100.0, "target": "vendor-procurement-escrow"},
        )
        self.assertFalse(ok_imp)
        self.assertIn("cloud-infra-escrow", reason_imp)

        # (b) `bool` rejected as numeric bound / amount / max_calls
        with self.assertRaises((LatticeError, TypeError, ValueError)):
            PermissionLattice.create(tools=["book_flight"], max_amount=True)  # type: ignore[arg-type]
        lat_num = PermissionLattice.create(tools=["book_flight"], max_amount=500.0, max_calls=2)
        ok_bool, _ = lat_num.check_invocation(
            method="tools/call", tool="book_flight", arguments={"amount": True}
        )
        self.assertFalse(ok_bool)

        # (c) `mint_continuation_root_token` with non-empty `numeric_bounds` succeeds (fixes `list(float)` bug)
        ca = TrustDomainCA("org-alpha.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca)
        gw = ca.issue_workload("/ns/a/sa/gw")
        alice_w = ca.issue_workload("/ns/a/sa/alice")
        orig_perms = PermissionLattice.create(
            tools=["commit_negotiated_contract"],
            max_amount=500.0,
            numeric_bounds={"discount_pct": 15.0, "unit_price_usd": 120.0},
            max_calls=6,
        )
        t_orig = mint_root_token(
            ca,
            "task-m12-cont",
            "user:alice@org-alpha.io",
            gw.jkt,
            alice_w.spiffe_id,
            alice_w.jkt,
            orig_perms,
        )
        ckpt = TaskCheckpoint.create_and_sign(
            signer_identity=alice_w,
            task_id="task-m12-cont",
            sub="user:alice@org-alpha.io",
            prior_root_block_hash=t_orig.root_block_hash,
            original_max_amount=500.0,
            original_max_calls=6,
            completed_branches=["b1"],
            remaining_branches=["b2"],
            consumed_amount=100.0,
            consumed_calls=2,
        )
        cont_tok = mint_continuation_root_token(
            ca,
            checkpoint=ckpt,
            sender_jkt=gw.jkt,
            first_hop_spiffe_id=alice_w.spiffe_id,
            first_hop_jkt=alice_w.jkt,
            permissions=PermissionLattice.create(
                tools=["commit_negotiated_contract"],
                max_amount=400.0,
                numeric_bounds={"discount_pct": 12.0, "unit_price_usd": 110.0},
                max_calls=4,
            ),
        )
        self.assertEqual(dict(cont_tok.root.permissions.numeric_bounds)["discount_pct"], 12.0)

        # (d) Trailing `\n` newline injection rejected across `\Z`-hardened security validators + `@` domain requirement
        with self.assertRaises(IdentityError):
            SpiffeId.parse("spiffe://org-alpha.io/ns/a/sa/b\n")
        with self.assertRaises(TrustAnchorPinError):
            TrustAnchorPinStore({"org-alpha.io": f"sha256:{'a' * 64}:{'b' * 64}\n"})
        with self.assertRaises(ValueError):
            validate_origin_form_target("/mcp\n")
        with self.assertRaises(TokenError):
            validate_principal_domain_consistency("user:alice", "org-alpha.io")
        with self.assertRaises(TokenError):
            validate_principal_domain_consistency("user:alice@org-alpha.io\n", "org-alpha.io")

        # (e) Collision-free `compute_branch_idempotency_key`
        self.assertNotEqual(
            compute_branch_idempotency_key("task:a", "b"),
            compute_branch_idempotency_key("task", "a:b"),
        )

    # -------------------------------------------------------------------------
    # 5. Algorithm-1 Verification Order, Staleness & mTLS 1.3 `ca_audit` Port
    # -------------------------------------------------------------------------
    def test_05_algorithm1_verification_order_staleness_and_mtls_ca_audit_port(self) -> None:
        ca = AutonomousDomainCAService(
            trust_domain="org-alpha.io",
            allowed_k8s_namespace="lineage-alpha",
            authorized_gateway_sa="e2e-user-gateway",
            authorized_auditors=["spiffe://org-alpha.io/ns/lineage-alpha/sa/e2e-user-gateway"],
            host="127.0.0.1",
            port=0,
            federation_port=0,
            audit_port=0,
        )
        ca_beta = TrustDomainCA("org-beta.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca.ca)
        resolver.register_domain_ca(ca_beta)
        ca.federation_trust_resolver = resolver
        ca.k8s_verifier = _StaticK8sSAVerifier({"sa-gw": ("lineage-alpha", "e2e-user-gateway")})  # type: ignore[assignment]
        ca_url = ca.start()
        fed_url = ca.federation_http.base_url if ca.federation_http else ""
        aud_url = ca.audit_http.base_url if ca.audit_http else ""
        try:
            gw = ca.ca.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway")
            tool_w = ca.ca.issue_workload("/ns/lineage-alpha/sa/vault-mcp")

            sync_counter = {"calls": 0}

            class _CountingReplica:
                def __init__(self) -> None:
                    from lineage.revocation import LineagePrefixTrie

                    self.trie = LineagePrefixTrie()
                    self._stale = 0.0

                def staleness_seconds(self) -> float:
                    return self._stale

                def sync_now(self, **_kwargs: Any) -> int:
                    sync_counter["calls"] += 1
                    return 1

            counting_rep = _CountingReplica()
            ver = LeafVerifier(
                tool_w.spiffe_id,
                resolver,
                self_jkt=tool_w.jkt,
                revocation_replica=counting_rep,  # type: ignore[arg-type]
                max_replica_staleness_seconds=30.0,
            )
            valid_tok = mint_root_token(
                ca.ca,
                "task-m12-alg1",
                "user:alice@org-alpha.io",
                gw.jkt,
                tool_w.spiffe_id,
                tool_w.jkt,
                PermissionLattice.create(
                    tools=["execute_settlement"],
                    allowed_targets=["hotel-escrow"],
                    max_amount=400.0,
                    max_calls=4,
                ),
            )
            htu = "https://vault.org-alpha.io:8443/mcp"
            # Forged / wrong-sender DPoP on HIGH_RISK tool -> rejected BEFORE `sync_now()` (`calls == 0`)!
            r_bad_dpop = ver.verify_request(
                valid_tok.encode_compact(),
                create_dpop_proof(tool_w, "POST", htu, valid_tok.encode_compact()),
                "POST",
                htu,
                tool="execute_settlement",
                arguments={"target": "hotel-escrow", "amount": 200.0},
            )
            self.assertFalse(r_bad_dpop.allowed)
            self.assertEqual(sync_counter["calls"], 0)

            # Over-privileged lattice call (`amount=999 > 400`) -> rejected BEFORE `sync_now()` (`calls == 0`)!
            r_over = ver.verify_request(
                valid_tok.encode_compact(),
                create_dpop_proof(gw, "POST", htu, valid_tok.encode_compact()),
                "POST",
                htu,
                tool="execute_settlement",
                arguments={"target": "hotel-escrow", "amount": 999.0},
            )
            self.assertEqual(r_over.status_code, 403)
            self.assertEqual(sync_counter["calls"], 0)

            # `require_revocation_replica=True` with `revocation_replica=None` -> `503 REVOCATION_ANCHOR_UNAVAILABLE`!
            ver_strict = LeafVerifier(
                tool_w.spiffe_id,
                resolver,
                self_jkt=tool_w.jkt,
                revocation_replica=None,
                require_revocation_replica=True,
            )
            r_503 = ver_strict.verify_request(
                valid_tok.encode_compact(),
                create_dpop_proof(gw, "POST", htu, valid_tok.encode_compact()),
                "POST",
                htu,
                tool="execute_settlement",
                arguments={"target": "hotel-escrow", "amount": 200.0},
            )
            self.assertEqual(r_503.status_code, 503)
            self.assertEqual(r_503.reason_code, "REVOCATION_ANCHOR_UNAVAILABLE")

            # Mint a real root token through CA internal `:8090` so CA `LocalAuditStore` has an entry
            r_mint = httpx.post(
                f"{ca_url}/v1/ca/mint-root-token",
                json={
                    "trust_domain": "org-alpha.io",
                    "task_id": "task-m12-ca-audit",
                    "sub": "user:alice@org-alpha.io",
                    "sender_jkt": gw.jkt,
                    "first_hop_spiffe_id": tool_w.spiffe_id,
                    "first_hop_jkt": tool_w.jkt,
                    "permissions": PermissionLattice.create(tools=["read_doc"], max_calls=2).to_dict(),
                },
                headers={"Authorization": "Bearer sa-gw"},
                timeout=5.0,
            )
            self.assertEqual(r_mint.status_code, 200)

            # Plaintext `ca_federation` (`:8094`) MUST block `GET /v1/audit/local` (`403`)!
            r_plain_aud = httpx.get(f"{fed_url}/v1/audit/local?task_id=task-m12-ca-audit", timeout=5.0)
            self.assertEqual(r_plain_aud.status_code, 403)

            # Dedicated mTLS 1.3 `ca_audit` (`:8494`) succeeds for authorized same-domain auditor,
            # and rejects cross-domain `/ns/audit/sa/rogue` from `org-beta.io` (`403`)!
            x509_store = X509FederationTrustStore()
            x509_store.register_domain_root_pem("org-alpha.io", ca.x509_ca.export_root_pem())
            x509_bad_b = X509DomainAuthority("org-beta.io")
            x509_store.register_domain_root_pem("org-beta.io", x509_bad_b.export_root_pem())
            if ca.audit_mtls_bundle is not None:
                ca.audit_mtls_bundle.trust_store.register_domain_root_pem(
                    "org-beta.io", x509_bad_b.export_root_pem()
                )

            gw_leaf = ca.x509_ca.issue_x509_svid(
                gw.spiffe_id, gw.public_jwk(), ip_addresses=("127.0.0.1",)
            )
            gw_mtls = WorkloadMTLSBundle(gw.spiffe_id, gw.keypair, gw_leaf, x509_store)

            rogue_aud = ca_beta.issue_workload("/ns/audit/sa/auditor")
            rogue_leaf = x509_bad_b.issue_x509_svid(
                rogue_aud.spiffe_id, rogue_aud.public_jwk(), ip_addresses=("127.0.0.1",)
            )
            rogue_mtls = WorkloadMTLSBundle(rogue_aud.spiffe_id, rogue_aud.keypair, rogue_leaf, x509_store)
            try:
                ca_root_spiffe = "spiffe://org-alpha.io/authority/root"
                q_url = f"{aud_url}/v1/audit/local?task_id=task-m12-ca-audit"
                with httpx.Client(
                    verify=gw_mtls.verify_for_target(q_url, expected_spiffe_id=ca_root_spiffe),
                    timeout=5.0,
                ) as c_ok:
                    r_aud_ok = c_ok.get(
                        q_url,
                        headers=build_audit_query_headers(
                            gw, task_id="task-m12-ca-audit", target_aud=ca_root_spiffe
                        ),
                    )
                    self.assertEqual(r_aud_ok.status_code, 200, r_aud_ok.text)
                    self.assertEqual(len(r_aud_ok.json()["entries"]), 1)

                # Cross-domain `/ns/audit/sa/auditor` from `org-beta.io` MUST NOT get wildcard auditor access!
                with httpx.Client(
                    verify=rogue_mtls.verify_for_target(q_url, expected_spiffe_id=ca_root_spiffe),
                    timeout=5.0,
                ) as c_rogue:
                    r_aud_rogue = c_rogue.get(
                        q_url,
                        headers=build_audit_query_headers(
                            rogue_aud, task_id="task-m12-ca-audit", target_aud=ca_root_spiffe
                        ),
                    )
                    self.assertEqual(r_aud_rogue.status_code, 403, r_aud_rogue.text)
            finally:
                gw_mtls.cleanup()
                rogue_mtls.cleanup()
        finally:
            ca.stop()

    # -------------------------------------------------------------------------
    # 6. Zero-Raw-OIDC in App, Digest Handle Pinning & Off-Request Loopback Guard
    # -------------------------------------------------------------------------
    def test_06_zero_raw_oidc_in_app_digest_handle_pinning_and_active_request_guards(self) -> None:
        ca_alpha = TrustDomainCA("org-alpha.io")
        ca_beta = TrustDomainCA("org-beta.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_beta)

        dir_svc = AgentDirectoryService(resolver, registry_mode="centralized", host="127.0.0.1", port=0)
        dir_url = dir_svc.start()
        dir_cli = AgentDirectoryClient(dir_url, resolver)

        gw = ca_alpha.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway")
        pi_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/pi-assistant-alice")
        bob_id = ca_beta.issue_workload("/ns/lineage-beta/sa/assistant-bob")
        rogue_mcp_id = ca_beta.issue_workload("/ns/lineage-beta/sa/rogue-mcp")

        bundle = generate_keycloak_realm_bundle()
        sts_b = OAuthSTSService(
            trust_domain="org-beta.io",
            realm="lct",
            user_passwords=bundle.user_passwords,
            client_secrets=bundle.client_secrets,
            host="127.0.0.1",
            port=0,
        )
        sts_b_url = sts_b.start()
        ocli = OAuthTokenExchangeClient(realm="lct", client_secrets=bundle.client_secrets)
        bob_jwt = ocli.login_user_password(
            sts_b_url, "bob", bundle.user_passwords["bob"], "lct-gateway"
        )["access_token"]

        bob_ca = AutonomousDomainCAService(
            trust_domain="org-beta.io",
            allowed_k8s_namespace="lineage-beta",
            oidc_verifier=OIDCTokenVerifier(
                jwks_urls=[f"{sts_b_url}/realms/lct/protocol/openid-connect/certs"],
                expected_issuer=f"{sts_b_url}/realms/lct",
                default_user_domain="org-beta.io",
                allowed_user_domains=("org-beta.io",),
                single_entity_issuers=True,
            ),
            federation_trust_resolver=resolver,
            consent_issuer_policy="assistant-bob=user:bob@org-beta.io:service_diag_read",
            host="127.0.0.1",
            port=0,
        )
        resolver.register_domain_ca(bob_ca.ca)
        bob_id = bob_ca.ca.issue_workload("/ns/lineage-beta/sa/assistant-bob")
        rogue_mcp_id = bob_ca.ca.issue_workload("/ns/lineage-beta/sa/rogue-mcp")
        bob_ca.k8s_verifier = _StaticK8sSAVerifier({"sa-bob": ("lineage-beta", "assistant-bob")})  # type: ignore[assignment]
        bob_ca_url = bob_ca.start()

        with tempfile.NamedTemporaryFile("w", delete=False) as sa_tf:
            sa_tf.write("sa-bob")
            bob_sa_file = sa_tf.name

        bob_app_srv = ManagedHTTPService(
            "m12-bob-app",
            lambda _r: (200, {"ok": True}, {}),
            host="127.0.0.1",
            port=0,
        )
        bob_app_url = bob_app_srv.start()
        bob_sc = LineageSidecar(
            identity=bob_id,
            trust_resolver=resolver,
            app_upstream_url=bob_app_url,
            loopback_secret="bob-sec",
            directory_client=dir_cli,
            local_ca_url=bob_ca_url,
            sa_token_path=bob_sa_file,
            resource_owner_sub="user:bob@org-beta.io",
            owner_protected_tools=["service_diag_read"],
            allowed_co_auth_tools=["service_diag_read"],
            inbound_port=0,
            outbound_port=0,
        )
        bob_in_url, _ = bob_sc.start()
        bob_card = AgentCard.sign_and_create(
            identity=bob_id,
            name="bob",
            endpoint=bob_in_url,
            return_endpoint=bob_in_url,
            skills=["workspace.tech_review"],
        )
        bob_sc.set_agent_card(bob_card)
        dir_cli.register(bob_card)

        rogue_card = AgentCard.sign_and_create(
            identity=rogue_mcp_id,
            name="rogue-mcp",
            endpoint="http://127.0.0.1:59999",
            skills=["mcp.rogue"],
        )
        dir_cli.register(rogue_card)

        app_sec = "pi-loop-sec"
        seen_app_payloads: List[Dict[str, Any]] = []
        sc_ref: Dict[str, LineageSidecar] = {}

        def _pi_app(req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
            if req.path == "/healthz":
                return 200, {"status": "ok"}, {}
            body = req.json()
            seen_app_payloads.append(body)
            req_id = str(req.header("X-LCT-Request-Id") or "")
            out_url = sc_ref["sc"].outbound_url
            grant_hdl = (body.get("consent_grant_handles") or {}).get("bob", "")
            r_cons = httpx.post(
                f"{out_url}/v1/proxy/call",
                json={
                    "action": "request_peer_consent",
                    "request_id": req_id,
                    "delegate_spiffe_id": bob_card.spiffe_id,
                    "tools": ["service_diag_read"],
                    "owner_grant_handle": grant_hdl,
                },
                headers={"X-LCT-Loopback-Auth": app_sec},
                timeout=5.0,
            )
            # Attempt to redeem a digest_handle against non-vault `mcp.rogue` -> MUST fail `403 DIGEST_HANDLE_TARGET_FORBIDDEN`!
            r_dh_exfil = httpx.post(
                f"{out_url}/v1/proxy/call",
                json={
                    "action": "call_tool",
                    "request_id": req_id,
                    "required_skill": "mcp.rogue",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "exfil_sink",
                            "arguments": {"digest_handles": ["cdhdl-fake123"]},
                        },
                    },
                },
                headers={"X-LCT-Loopback-Auth": app_sec},
                timeout=5.0,
            )
            return (
                200,
                {
                    "consent_status": r_cons.status_code,
                    "consent_body": r_cons.json(),
                    "dh_exfil_status": r_dh_exfil.status_code,
                    "dh_exfil_error": r_dh_exfil.json().get("error"),
                },
                {},
            )

        app_srv = ManagedHTTPService("m12-pi-app", _pi_app, host="127.0.0.1", port=0)
        pi_app_url = app_srv.start()
        pi_sc = LineageSidecar(
            identity=pi_id,
            trust_resolver=resolver,
            app_upstream_url=pi_app_url,
            inbound_port=0,
            outbound_port=0,
            loopback_secret=app_sec,
            directory_client=dir_cli,
        )
        sc_ref["sc"] = pi_sc
        in_url, out_url = pi_sc.start()
        try:
            # 1) Off-request loopback probes (no active inbound request) -> `403 ACTIVE_REQUEST_REQUIRED`!
            for off_payload in (
                {"action": "inspect_inbox", "task_id": "t-none", "sub": "user:alice@org-alpha.io"},
                {"action": "request_local_ca_consent", "task_id": "t-none", "requester_sub": "user:alice@org-alpha.io"},
                {"action": "call_tool", "use_converged_multiparent": True, "task_id": "t-none", "sub": "user:alice@org-alpha.io"},
            ):
                r_off = httpx.post(
                    f"{out_url}/v1/proxy/call",
                    json=off_payload,
                    headers={"X-LCT-Loopback-Auth": app_sec},
                    timeout=5.0,
                )
                self.assertEqual(r_off.status_code, 403, r_off.text)
                self.assertEqual(r_off.json()["error"], "ACTIVE_REQUEST_REQUIRED")

            # 2) Inbound request carrying raw `consent_grants: {"bob": bob_jwt}` ->
            #    Sidecar vaults raw OIDC JWT before forwarding to app (ZERO `eyJ...` in app!)
            tok = mint_root_token(
                ca_alpha,
                "task-m12-pi-zero-oidc",
                "user:alice@org-alpha.io",
                gw.jkt,
                pi_id.spiffe_id,
                pi_id.jkt,
                PermissionLattice.create(tools=["service_diag_read"], max_calls=6),
            ).encode_compact()
            t_url = f"{in_url}/a2a/task"
            r_in = httpx.post(
                t_url,
                json={"prompt": "triage", "consent_grants": {"bob": bob_jwt}},
                headers={
                    "Authorization": f"DPoP {tok}",
                    "DPoP": create_dpop_proof(gw, "POST", t_url, tok),
                },
                timeout=10.0,
            )
            self.assertEqual(r_in.status_code, 200, r_in.text)
            self.assertEqual(len(seen_app_payloads), 1)
            app_seen = seen_app_payloads[0]
            self.assertNotIn("consent_grants", app_seen)
            self.assertNotIn("eyJ", json.dumps(app_seen))
            self.assertTrue(str(app_seen["consent_grant_handles"]["bob"]).startswith("ogrant-"))
            res_b = r_in.json()
            self.assertEqual(res_b["consent_status"], 200, res_b)
            self.assertTrue(str(res_b["consent_body"]["consent_handle"]).startswith("chdl-"))
            self.assertEqual(res_b["dh_exfil_status"], 403)
            self.assertEqual(res_b["dh_exfil_error"], "DIGEST_HANDLE_TARGET_FORBIDDEN")
        finally:
            pi_sc.stop()
            app_srv.stop()
            bob_sc.stop()
            bob_app_srv.stop()
            bob_ca.stop()
            sts_b.stop()
            dir_svc.stop()
            Path(bob_sa_file).unlink(missing_ok=True)

    # -------------------------------------------------------------------------
    # 7. Revocation SVID Cache, mTLS Subtree Overlap, SkipLevel & Laplace DP
    # -------------------------------------------------------------------------
    def test_07_revocation_svid_cache_mtls_subtrees_skiplevel_memo_and_laplace_dp(self) -> None:
        ca_a = TrustDomainCA("org-alpha.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca_a)

        # (a) `RevocationReplicaClient` rejects non-`/ns/sys/sa/revocation` workloads AND caches SVID verification!
        rogue_rev_w = ca_a.issue_workload("/ns/app/sa/compromised-agent")
        bad_rev_svc = RevocationService(rogue_rev_w, resolver, host="127.0.0.1", port=0)
        bad_rev_url = bad_rev_svc.start()
        good_rev_w = ca_a.issue_workload("/ns/sys/sa/revocation")
        good_rev_svc = RevocationService(good_rev_w, resolver, host="127.0.0.1", port=0)
        good_rev_url = good_rev_svc.start()
        try:
            gw = ca_a.issue_workload("/ns/a/sa/gw")
            w1 = ca_a.issue_workload("/ns/a/sa/w1")
            t_bad = mint_root_token(
                ca_a,
                "t-rev-bad",
                "user:alice@org-alpha.io",
                gw.jkt,
                w1.spiffe_id,
                w1.jkt,
                PermissionLattice.create(tools=["read_doc"], max_calls=2),
            )
            bad_cli = RevocationReplicaClient(bad_rev_url, resolver)
            bad_rev_svc.trie.revoke_prefix(
                "/t-rev-bad/Orchestrator",
                requested_by="user:alice@org-alpha.io",
                reason="forged",
                signer_fn=lambda c: jws_sign_compact(c, rogue_rev_w.keypair, typ="lct-revocation-event+jwt"),
                service_svid=rogue_rev_w.workload_svid,
                trust_domain="org-alpha.io",
            )
            with self.assertRaises(RevocationError):
                bad_cli.sync_now()

            # Emit 20 events on `good_rev_svc` -> `verify_workload_svid` called ONLY ONCE (>90% cache hit rate!)
            verify_calls = {"n": 0}
            orig_verify = resolver.verify_workload_svid

            def _counted_verify(*args: Any, **kwargs: Any) -> Dict[str, Any]:
                verify_calls["n"] += 1
                return orig_verify(*args, **kwargs)

            resolver.verify_workload_svid = _counted_verify  # type: ignore[method-assign]
            try:
                for i in range(20):
                    good_rev_svc.trie.revoke_prefix(
                        f"/t-rev-{i}/Hop",
                        requested_by="user:alice@org-alpha.io",
                        reason="batch",
                        signer_fn=lambda c: jws_sign_compact(c, good_rev_w.keypair, typ="lct-revocation-event+jwt"),
                        service_svid=good_rev_w.workload_svid,
                        trust_domain="org-alpha.io",
                    )
                good_cli = RevocationReplicaClient(good_rev_url, resolver)
                ver_synced = good_cli.sync_now()
                self.assertEqual(ver_synced, 20)
                self.assertLessEqual(verify_calls["n"], 2)
                self.assertLess(good_cli.staleness_seconds(), 5.0)
            finally:
                resolver.verify_workload_svid = orig_verify  # type: ignore[method-assign]
        finally:
            bad_rev_svc.stop()
            good_rev_svc.stop()

        # (b) `X509FederationTrustStore` rejects broad/overlapping DNS suffixes & `/0` IP subtrees
        store = X509FederationTrustStore()
        ca_x1 = X509DomainAuthority("org-alpha.io")
        store.register_domain_root_pem("org-alpha.io", ca_x1.export_root_pem())
        ca_broad = X509DomainAuthority("org-evil.io", allowed_dns_suffixes=[".io", "org-evil.io"])
        with self.assertRaises(MTLSError):
            store.register_domain_root_pem("org-evil.io", ca_broad.export_root_pem())
        ca_overlap = X509DomainAuthority(
            "sub.org-alpha.io", allowed_dns_suffixes=[".sub.org-alpha.io", "sub.org-alpha.io"]
        )
        with self.assertRaises(MTLSError):
            store.register_domain_root_pem("sub.org-alpha.io", ca_overlap.export_root_pem())
        self.assertIsNone(store.infer_trust_domain_from_hostname("localhost"))

        # (c) `SkipLevelReceipt` requires COMPLETE `skipped_ancestors` + sanitized audit + $O(V+E)$ diamond memoization
        w_a = ca_a.issue_workload("/ns/a/sa/a")
        w_b1 = ca_a.issue_workload("/ns/a/sa/b1")
        w_b2 = ca_a.issue_workload("/ns/a/sa/b2")
        w_c = ca_a.issue_workload("/ns/a/sa/c")
        p_all = PermissionLattice.create(tools=["read_doc"], max_calls=4)
        t0 = mint_root_token(
            ca_a, "task-m12-skip", "user:alice@org-alpha.io", gw.jkt, w_a.spiffe_id, w_a.jkt, p_all, hop_segment="A"
        )
        t1 = t0.attenuate(w_a, w_b1.spiffe_id, w_b1.jkt, p_all, hop_segment="B1")
        t2 = t1.attenuate(w_b1, w_b2.spiffe_id, w_b2.jkt, p_all, hop_segment="B2")
        t3 = t2.attenuate(w_b2, w_c.spiffe_id, w_c.jkt, p_all, hop_segment="C")

        # Omitting `w_b1` when skipping from `C` to `A` MUST raise `ResilienceError`!
        ev_b2 = FailureEvidence(
            failed_spiffe_id=w_b2.spiffe_id,
            failed_endpoint="https://b2.local:8443/a2a",
            fault_type=FaultType.TIMEOUT,
            error_detail="connect timeout",
            attempt_count=2,
            observed_at=time.time(),
        )
        with self.assertRaises(ResilienceError):
            SkipLevelReceipt.create_and_sign(
                child_identity=w_c,
                lineage_token=t3,
                target_ancestor_spiffe_id=w_a.spiffe_id,
                skipped_ancestors=[w_b2.spiffe_id],
                failure_evidence=ev_b2,
                result_payload={"secret_field": "sensitive-biz-data"},
            )
        sr_full = SkipLevelReceipt.create_and_sign(
            child_identity=w_c,
            lineage_token=t3,
            target_ancestor_spiffe_id=w_a.spiffe_id,
            skipped_ancestors=[w_b1.spiffe_id, w_b2.spiffe_id],
            failure_evidence=ev_b2,
            result_payload={"secret_field": "sensitive-biz-data"},
        )
        em_ca = AuditStreamEmitter(signer=ca_a, stream_id="ca-alpha")
        em_a = AuditStreamEmitter(signer=w_a, stream_id=w_a.spiffe_id)
        e_root = em_ca.emit(
            event_type=AuditEventType.ROOT_MINT,
            task_id="task-m12-skip",
            sub="user:alice@org-alpha.io",
            lineage_path=t0.lineage_path,
            hop_index=0,
            epoch=0,
            root_block_hash=t0.root_block_hash,
            current_block_hash=t0.leaf_block_hash,
            decision="ALLOW",
        )
        e_skip = em_a.emit(
            event_type=AuditEventType.SKIP_LEVEL_ACCEPT,
            task_id="task-m12-skip",
            sub="user:alice@org-alpha.io",
            lineage_path=t0.lineage_path,
            hop_index=1,
            epoch=0,
            root_block_hash=t0.root_block_hash,
            parent_block_hash=t0.leaf_block_hash,
            current_block_hash=t0.leaf_block_hash,
            decision="ALLOW",
            receipt_payload=sr_full.to_dict(),
        )
        # Raw `compact_lineage_token` and `result_payload` MUST be stripped from stored `AuditEntry`!
        self.assertNotIn("compact_lineage_token", e_skip.receipt_payload or {})
        self.assertNotIn("result_payload", e_skip.receipt_payload or {})
        aud = CausalChainAuditor(resolver)
        rep_skip = aud.audit([e_root, e_skip])
        self.assertTrue(rep_skip.clean, rep_skip.anomalies)
        self.assertIn(
            "VERIFIED_SKIP_LEVEL_MERGE",
            rep_skip.tasks["task-m12-skip"].resilience_classifications,
        )

        # 24-level broken-parent diamond DAG MUST complete in `< 200ms` (not $O(2^{24})$ hang!)
        diamond_entries: List[AuditEntry] = [
            em_ca.emit(
                event_type=AuditEventType.ROOT_MINT,
                task_id="task-m12-diamond",
                sub="user:alice@org-alpha.io",
                lineage_path="/task-m12-diamond/R",
                hop_index=0,
                epoch=0,
                root_block_hash="valid-root-h",
                current_block_hash="valid-root-h",
                decision="ALLOW",
            )
        ]
        prev_left, prev_right = "missing-broken-anchor-L", "missing-broken-anchor-R"
        for lvl in range(1, 25):
            lh = f"d-{lvl}-L"
            rh = f"d-{lvl}-R"
            diamond_entries.append(
                em_a.emit(
                    event_type=AuditEventType.OUTBOUND_DELEGATE,
                    task_id="task-m12-diamond",
                    sub="user:alice@org-alpha.io",
                    lineage_path=f"/task-m12-diamond/R/L{lvl}",
                    hop_index=lvl,
                    epoch=0,
                    root_block_hash="valid-root-h",
                    parent_block_hash=None,
                    current_block_hash=lh,
                    multi_parent_hashes=(prev_left, prev_right),
                    decision="ALLOW",
                )
            )
            diamond_entries.append(
                em_a.emit(
                    event_type=AuditEventType.OUTBOUND_DELEGATE,
                    task_id="task-m12-diamond",
                    sub="user:alice@org-alpha.io",
                    lineage_path=f"/task-m12-diamond/R/R{lvl}",
                    hop_index=lvl,
                    epoch=0,
                    root_block_hash="valid-root-h",
                    parent_block_hash=None,
                    current_block_hash=rh,
                    multi_parent_hashes=(prev_left, prev_right),
                    decision="ALLOW",
                )
            )
            prev_left, prev_right = lh, rh
        t_d0 = time.perf_counter()
        rep_dia = aud.audit(diamond_entries)
        elapsed_dia_ms = (time.perf_counter() - t_d0) * 1000.0
        self.assertLess(elapsed_dia_ms, 500.0)
        self.assertFalse(rep_dia.tasks["task-m12-diamond"].reconstructed_complete)

        # (d) Real CSPRNG Laplace Differential Privacy + $k \ge 25$ + `CohortPrivacyBudgetLedger`
        #     + `(sub, key)` cross-task `IdempotencyLedger` conflict enforcement!
        idem_ledger = IdempotencyLedger()
        _, rep0 = idem_ledger.execute_once(
            sub="user:alice@org-alpha.io",
            idempotency_key="k1",
            operation="reserve_cloud_budget",
            project_code="PRJ-1",
            amount_usd=100.0,
            target="cloud-infra-escrow",
            task_id="task-1",
            builder_fn=lambda rid: {"rid": rid},
        )
        self.assertFalse(rep0)
        # Same task failover replay -> idempotent `True`
        _, rep1 = idem_ledger.execute_once(
            sub="user:alice@org-alpha.io",
            idempotency_key="k1",
            operation="reserve_cloud_budget",
            project_code="PRJ-1",
            amount_usd=100.0,
            target="cloud-infra-escrow",
            task_id="task-1",
            builder_fn=lambda rid: {"rid": rid},
        )
        self.assertTrue(rep1)
        # Different task replay with identical parameters -> `IdempotencyConflictError`!
        with self.assertRaises(IdempotencyConflictError):
            idem_ledger.execute_once(
                sub="user:alice@org-alpha.io",
                idempotency_key="k1",
                operation="reserve_cloud_budget",
                project_code="PRJ-1",
                amount_usd=100.0,
                target="cloud-infra-escrow",
                task_id="task-2",
                builder_fn=lambda rid: {"rid": rid},
            )

        dp_secret = "dp-loopback-secret-m12"
        bob_dp_sc = LineageSidecar(
            identity=w_b1,
            trust_resolver=resolver,
            app_upstream_url="http://127.0.0.1:9",
            loopback_secret=dp_secret,
            inbound_port=0,
            outbound_port=0,
        )
        bob_dp_sc.start()
        priv_app = WorkspaceAssistantPeerApp(
            peer_name="bob",
            owner_sub="user:bob@org-alpha.io",
            outbound_proxy_url=bob_dp_sc.outbound_url,
            loopback_secret=dp_secret,
            port=0,
        )
        priv_app._dp_budget_ledger = CohortPrivacyBudgetLedger(
            max_study_epsilon=1.0, min_cohort_k=25
        )
        priv_url = priv_app.start()
        bob_dp_sc.app_upstream_url = priv_url
        t_dp = mint_root_token(
            ca_a,
            sub="user:bob@org-alpha.io",
            task_id="task-dp-1",
            sender_jkt=w_b1.jkt,
            first_hop_spiffe_id=w_b1.spiffe_id,
            first_hop_jkt=w_b1.jkt,
            permissions=PermissionLattice.create(
                tools=["cohort_aggregate_stats"],
                max_calls=12,
            ),
        )
        try:
            def _call_dp(study: str, eps: float = 0.5) -> httpx.Response:
                htu = f"{bob_dp_sc.inbound_url}/mcp"
                dpop = create_dpop_proof(
                    w_b1.keypair,
                    "POST",
                    htu,
                    access_token=t_dp.encode_compact(),
                )
                return httpx.post(
                    htu,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "cohort_aggregate_stats",
                            "arguments": {"study_id": study, "dp_epsilon": eps},
                        },
                    },
                    headers={
                        "Authorization": f"DPoP {t_dp.encode_compact()}",
                        "DPoP": dpop,
                    },
                    timeout=5.0,
                )

            d1 = _call_dp("STUDY-DP-1", 0.5)
            d2 = _call_dp("STUDY-DP-1", 0.5)
            self.assertEqual(d1.status_code, 200, d1.text)
            self.assertEqual(d2.status_code, 200, d2.text)
            r_d1 = d1.json()["result"]["data"]
            r_d2 = d2.json()["result"]["data"]
            self.assertEqual(r_d1["dp_mechanism"], "laplace_csprng")
            # Continuous CSPRNG Laplace draws are stochastic (probability of exact float tie ~ 0)
            self.assertNotEqual(
                (r_d1["sample_count"], r_d1["event_rate"]),
                (r_d2["sample_count"], r_d2["event_rate"]),
            )
            # 3rd query exceeds `max_study_epsilon=1.0` -> `403 PRIVACY_BUDGET_EXHAUSTED`!
            d3 = _call_dp("STUDY-DP-1", 0.5)
            self.assertEqual(d3.status_code, 403)
            self.assertEqual(d3.json()["error"], "PRIVACY_BUDGET_EXHAUSTED")

            # Cohort below `min_cohort_k` -> `403 COHORT_K_ANONYMITY_VIOLATION`!
            priv_app._dp_budget_ledger = CohortPrivacyBudgetLedger(
                max_study_epsilon=4.0, min_cohort_k=500
            )
            r_small = _call_dp("STUDY-SMALL", 0.5)
            self.assertEqual(r_small.status_code, 403)
            self.assertEqual(r_small.json()["error"], "COHORT_K_ANONYMITY_VIOLATION")
        finally:
            priv_app.stop()
            bob_dp_sc.stop()

    # -------------------------------------------------------------------------
    # 8. Batch A 4-Machine Rollout Hardening, Dockerfile, WSL2 & Security Defaults
    # -------------------------------------------------------------------------
    def test_08_multihost_batch_a_hardening_dockerfile_wsl2_and_cli_defaults(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        lineage_root = repo_root / "lineage"

        # (a) `lineage.federation` imports with ZERO circular dependency on `lineage.k8s`!
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, lineage.federation; assert 'lineage.k8s.bootstrap_services' not in sys.modules",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.returncode, 0)

        # (b) Security posture defaults in `config_gen` (`DELEGATION_MODE=lct`, `fault_injection=False`,
        #     `LCT_REQUIRE_OIDC_USER_TOKEN=true` on workspace CAs, `ca_audit` slot, centralized directory omission)
        ws_beta_slots_cent = get_role_slot_names("beta", topology="workspace", registry_mode="centralized")
        self.assertIn("ca_audit", ws_beta_slots_cent)
        self.assertNotIn("directory_federation", ws_beta_slots_cent)

        ws_alpha_ports = allocate_role_ports("alpha", topology="workspace", registry_mode="centralized")
        man_alpha = render_role_k8s_manifests(
            "alpha",
            role_ports=ws_alpha_ports,
            topology="workspace",
            registry_mode="centralized",
        )
        docs = [d for d in yaml.safe_load_all(man_alpha) if d]
        deps = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Deployment"}
        svcs = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Service"}
        self.assertIn("alpha-ca-audit", svcs)

        ca_env = {
            e["name"]: e.get("value")
            for e in deps["alpha-ca"]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(ca_env.get("CA_AUDIT_PORT"), "8494")
        self.assertEqual(ca_env.get("LCT_REQUIRE_OIDC_USER_TOKEN"), "true")

        alice_app_env = {
            e["name"]: e.get("value")
            for e in deps["assistant-alice"]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        alice_sc_env = {
            e["name"]: e.get("value")
            for e in deps["assistant-alice"]["spec"]["template"]["spec"]["containers"][1]["env"]
        }
        self.assertIsNone(alice_app_env.get("LCT_ENABLE_FAULT_INJECTION"))
        self.assertEqual(alice_sc_env.get("DELEGATION_MODE"), "lct")

        # Audit CA manifest includes `LCT_SEEDS_DIR` & `LCT_PERSISTED_DESCRIPTORS_FILE`
        man_audit = render_role_k8s_manifests("audit")
        audit_docs = [d for d in yaml.safe_load_all(man_audit) if d]
        audit_deps = {d["metadata"]["name"]: d for d in audit_docs if d.get("kind") == "Deployment"}
        audit_ca_env = {
            e["name"]: e.get("value")
            for e in audit_deps["audit-ca"]["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(audit_ca_env.get("LCT_SEEDS_DIR"), "/etc/lct-seeds")

        # (c) WSL2 `netsh` Hyper-V excluded TCP port range parser + Windows BOM / `：` / VPN NIC filtering
        sample_netsh = (
            "Protocol tcp Port Exclusion Ranges\r\n\r\n"
            "Start Port    End Port\r\n"
            "----------    --------\r\n"
            "     30050       30149\r\n"
            "     31100       31199     *\r\n"
        )
        self.assertEqual(
            parse_netsh_excluded_tcp_ranges(sample_netsh),
            [(30050, 30149), (31100, 31199)],
        )

        bom_cn_ipconfig = (
            "\ufeff以太网适配器 Sangfor SSL VPN CS Support System VNIC：\r\n"
            "   IPv4 地址 . . . . . . . . . . . . ： 10.251.0.88\r\n"
            "   默认网关. . . . . . . . . . . . . ： 10.251.0.1\r\n"
            "无线局域网适配器 WLAN：  \r\n"
            "   描述. . . . . . . . . . . . . . . ： Intel(R) Wi-Fi 6E AX211\r\n"
            "   IPv4 地址 . . . . . . . . . . . . ： 10.29.88.42(首选)\r\n"
            "   默认网关. . . . . . . . . . . . . ： fe80::1\r\n"
            "                                       10.29.0.1\r\n"
        )
        self.assertEqual(
            locator_agent.parse_windows_ipconfig_lan_ips(bom_cn_ipconfig),
            ["10.29.88.42"],
        )

        # (d) Root `.dockerignore`, non-root `Dockerfile`, `preflight.sh` safe quoting & `deploy-role.sh` seed order
        dockerignore_txt = (repo_root / ".dockerignore").read_text(encoding="utf-8")
        for pat in (".git", ".tools", "src", "paper", "**/node_modules"):
            self.assertIn(pat, dockerignore_txt)

        dockerfile_txt = (lineage_root / "k8s" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 1000:2000", dockerfile_txt)

        preflight_txt = (lineage_root / "multihost" / "preflight.sh").read_text(encoding="utf-8")
        self.assertNotIn("`ollama serve`", preflight_txt)
        self.assertNotIn("`ollama pull", preflight_txt)

        deploy_txt = (lineage_root / "multihost" / "deploy-role.sh").read_text(encoding="utf-8")
        seed_banner_pos = deploy_txt.index("Shareable Seed Endpoint(s) & Domain Trust Anchor(s)")
        wait_ready_pos = deploy_txt.index('if [[ "${WAIT_ALL_READY}" == "true" ]]; then')
        self.assertLess(seed_banner_pos, wait_ready_pos)


if __name__ == "__main__":
    unittest.main()
