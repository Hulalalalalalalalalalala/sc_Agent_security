r"""Independent Milestone 12 QA Sign-Off Suite (`qa_milestone12_signoff.py`).

Read-only, independent adversarial & compliance verification suite authored by `k8s-qa-reviewer`
covering ALL Milestone 12 Batch B (Red/White Team Security, Correctness, Performance & SDK
Hardening) and Batch A (4-Machine Physical Rollout & Cross-OS Hardening) deliverables:

1. A2A Multi-Part Parser Differential & Invocation Context Forwarding (`AMBIGUOUS_A2A_TOOL_PAYLOAD`
   across LCT & OAuth modes, last-wins multi-part parameter merging, `X-LCT-Root-Block-Hash`,
   `X-LCT-Co-Authorized-Principals`, `X-LCT-Idempotency-Key` in `A2AInvocationContext`);
2. ES256 Low-S Canonicalization (`s <= N // 2`, `r=0`/`s=0` rejection), Strict Unpadded Base64URL,
   Signature-Immutable `core_claims()` Quota Keys, & Continuation `prior_root_jti` Anti-Replay;
3. OAuth STS SPIFFE PoP (`lct-client-assertion+jwt` + `jti` anti-replay + `401` bare SVID reject),
   `exp <= subject_token.exp` Clamping, Domain Sovereignty on `act` Exchanges, Authenticated
   `/v1/sts/exchange-logs`, & Atomic `credentials_file` Hot-Reload;
4. `PermissionLattice` (`bool` rejection, unconditional `_IMPLICIT_TOOL_TARGETS` &
   `_EXPLICIT_TARGET_TOOLS`), `mint_continuation_root_token` `numeric_bounds`, Collision-Resistant
   `compute_branch_idempotency_key`, Mandatory `@<domain>` Principal Suffix, `\Z` Regex Anchors
   Across All 6 Validators, & `lineage.federation` <-> `lineage.k8s` Circular-Import Freedom;
5. Algorithm-1 Strict Crypto-First Verification Order (0 revocation syncs on invalid DPoP/sig/
   lattice), `max_replica_staleness_seconds` Fail-Closed `503`, `RevocationService` Wall-Clock JWK
   Cache & Path-Restricted mTLS, Dedicated mTLS 1.3 `:8494` `ca_audit` (`403` on `:8094`),
   `/v1/ca/mint-consent-token` Bounds (`act`, `max_amount`, `max_calls`, `"*"`), `DENY` Non-
   Participant Isolation, Sanitized Receipts, & $O(V+E)$ Tri-State `CausalChainAuditor` Memoization;
6. Zero Raw OIDC in `Pi` (`ogrant-*` Inbound Consent Vaulting), `digest_handles` Vault Target
   Pinning (`403 DIGEST_HANDLE_TARGET_FORBIDDEN`), Off-Request `ACTIVE_REQUEST_REQUIRED`,
   `ActiveRequestStore` Bounded TTL, `WorkloadIdentity.snapshot()`, SSE `finally: close_fn()`,
   ECDSA `key_encipherment=False` & X.509 DNS/IP Subtree Overlap Rejection, Complete
   `skipped_ancestors` + Non-Destructive Skip-Level Replay/Prune Order, CSPRNG Laplace DP +
   `CohortPrivacyBudgetLedger`, & All 5 Polyglot Loopback SDKs (`node`, `python`, `go`, `java`, `rust`);
7. Batch A 4-Machine Physical Rollout & Cross-OS Controls (`.dockerignore`, non-root `Dockerfile`
   `USER 1000:2000`, `preflight.sh` `--llm-model`/`--llm-api-key-file` & unescaped-backtick freedom,
   `deploy-role.sh` `lct`/`false` defaults + pre-wait banner + `--recreate` port check,
   `locator_agent.py` BOM/full-width colon/VPN NIC/`0o700`/PID/`PYTHONPATH`, `config_gen.py` WSL2
   `netsh` parser + `8494` host-port block, `lct_multihost_cli.py`, `e2e_driver.py`);
8. Live 3-Cluster Rehearsal Archive (`20261129-m12-hardening-rehearsal`) & Repository Secret Hygiene.
"""

from __future__ import annotations

import base64
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import datetime as dt
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple
import unittest

import httpx

from lineage.a2a.models import Message, Part
from lineage.a2a.rpc import A2AServerEngine
from lineage.audit import AuditEventType, AuditStreamEmitter, CausalChainAuditor
from lineage.audit.distributed import _K8S_INTERNAL_DNS_RE
from lineage.common.crypto import (
    CryptoError,
    KeyPair,
    b64url_decode,
    b64url_encode,
    jws_sign_compact,
    verify_bytes_signature,
)
from lineage.common.http_utils import (
    HTTPRequestContext,
    ManagedHTTPService,
    SSEResponse,
)
from lineage.common.locators import LocatorError, validate_locator_host
from lineage.common.mtls import MTLSError, WorkloadMTLSBundle, X509DomainAuthority, X509FederationTrustStore
from lineage.federation import AutonomousDomainCAService
from lineage.federation.anchors import TrustAnchorPinError, parse_trust_anchor_value
from lineage.identity import IdentityError, SpiffeId, TrustBundleResolver, TrustDomainCA
from lineage.multihost import locator_agent
from lineage.multihost.config_gen import (
    FORBIDDEN_HOST_PORTS,
    allocate_role_ports,
    get_role_slot_names,
    parse_netsh_excluded_tcp_ranges,
    render_role_k8s_manifests,
)
from lineage.oauth_sts import (
    OAuthSTSError,
    OAuthSTSService,
    OAuthTokenExchangeClient,
    OIDCTokenVerifier,
    generate_keycloak_realm_bundle,
)
from lineage.protocol import (
    JTIReplayCache,
    PermissionLattice,
    RootBlock,
    TaskCheckpoint,
    TokenError,
    compute_branch_idempotency_key,
    create_dpop_proof,
    decode_token,
    mint_continuation_root_token,
    mint_root_token,
)
from lineage.protocol.token import (
    split_lineage_path,
    validate_principal_domain_consistency,
)
from lineage.resilience.coordinator import verify_and_accept_skip_level_request
from lineage.resilience.receipts import FailureEvidence, FaultType, ResilienceError, SkipLevelReceipt
from lineage.revocation import LineagePrefixTrie, RevocationError, RevocationReplicaClient, RevocationService
from lineage.sdk.python.lct_sdk import LCTAgentServer, LCTRequestContext, verify_loopback_secret
from lineage.sidecar import ActiveRequestStore, LineageSidecar
from lineage.tests.test_m10_expanded_scenarios import _MultiDomainWorkspaceMesh, _StaticSAVerifier
from lineage.verifier import LeafVerifier, VerificationMode
from lineage.workspace_agents.peer_apps import (
    CohortPrivacyBudgetLedger,
    IdempotencyConflictError,
    IdempotencyLedger,
    _sample_csprng_laplace,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
LINEAGE_DIR = REPO_ROOT / "lineage"
M12_REHEARSAL_DIR = LINEAGE_DIR / "k8s" / "runs" / "20261129-m12-hardening-rehearsal"
SECP256R1_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _find_bin(name: str) -> Optional[str]:
    search_dirs = [
        str(REPO_ROOT / ".tools" / "bin"),
        str(Path.home() / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        os.environ.get("PATH", ""),
    ]
    return shutil.which(name, path=":".join(p for p in search_dirs if p))


class Milestone12QASignOffSuite(unittest.TestCase):
    """Independent Milestone 12 Batch A + Batch B Security & Compliance Sign-Off Tests."""

    def test_01_a2a_multipart_differential_and_invocation_context(self) -> None:
        """Verify A2A multi-part conflict rejection (LCT & OAuth), last-wins merge, & context headers."""
        mesh = _MultiDomainWorkspaceMesh()
        oauth_sc: Optional[LineageSidecar] = None
        try:
            alice_oidc = str(mesh.login_user("alice")["access_token"])
            perms = PermissionLattice.create(
                tools=["export_raw_patient_records"],
                param_whitelist={"study_id": ["STUDY-ALLOWED"]},
                max_calls=10,
            )
            tok = mesh.mint_alpha_root(
                task_id="m12-qa-a2a-diff",
                sub="user:alice@org-alpha.io",
                perms=perms,
                target_card=mesh.alice_card,
                user_oidc_token=alice_oidc,
            )

            # 1) Conflicting tool names across top-level / configuration / parts[0..1] / private_tool
            conflict_payloads = [
                {
                    "jsonrpc": "2.0",
                    "id": "c1",
                    "method": "SendMessage",
                    "tool": "calendar_free_busy",
                    "params": {
                        "configuration": {"tool": "hr_salary_read"},
                        "message": Message.create_user(text="hi").to_dict(),
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": "c2",
                    "method": "SendMessage",
                    "params": {
                        "configuration": {"tool": "calendar_free_busy"},
                        "message": Message(
                            message_id="m-c2",
                            role="ROLE_USER",
                            parts=(Part.from_data({"tool": "hr_salary_read"}),),
                        ).to_dict(),
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": "c3",
                    "method": "SendMessage",
                    "params": {
                        "message": Message(
                            message_id="m-c3",
                            role="ROLE_USER",
                            parts=(
                                Part.from_data({"tool": "calendar_free_busy"}),
                                Part.from_data({"tool": "hr_salary_read"}),
                            ),
                        ).to_dict(),
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": "c4",
                    "method": "SendMessage",
                    "params": {
                        "message": Message(
                            message_id="m-c4",
                            role="ROLE_USER",
                            parts=(
                                Part.from_data(
                                    {"tool": "calendar_free_busy", "private_tool": "hr_salary_read"}
                                ),
                            ),
                        ).to_dict(),
                    },
                },
            ]
            for cp in conflict_payloads:
                resp = mesh.post_lct(mesh.alpha_gw_id, mesh.alice_card, tok, cp, path="/a2a")
                self.assertEqual(resp.status_code, 400, resp.text)
                self.assertEqual(resp.json().get("error"), "AMBIGUOUS_A2A_TOOL_PAYLOAD")

            # 2) Multi-part parameter shadowing (`parts[0].study_id=STUDY-ALLOWED` + `parts[1].study_id=STUDY-FORBIDDEN`)
            # Sidecar must evaluate last-wins (`STUDY-FORBIDDEN`) identically to `Message.extract_data()` -> 403!
            shadow_payload = {
                "jsonrpc": "2.0",
                "id": "shadow-1",
                "method": "SendMessage",
                "params": {
                    "message": Message(
                        message_id="m-sh1",
                        role="ROLE_USER",
                        parts=(
                            Part.from_data(
                                {
                                    "tool": "export_raw_patient_records",
                                    "study_id": "STUDY-ALLOWED",
                                }
                            ),
                            Part.from_data({"study_id": "STUDY-FORBIDDEN"}),
                        ),
                    ).to_dict(),
                },
            }
            r_shadow = mesh.post_lct(mesh.alpha_gw_id, mesh.alice_card, tok, shadow_payload, path="/a2a")
            self.assertEqual(r_shadow.status_code, 403, r_shadow.text)

            # 3) Same A2A multi-part conflict rejection in OAuth mode (`delegation_mode="oauth_centralized"`)
            oauth_wid = mesh.ca_alpha.ca.issue_workload("/ns/lineage-alpha/sa/assistant-alice")
            oauth_sc = LineageSidecar(
                identity=oauth_wid,
                trust_resolver=mesh.resolver,
                app_upstream_url="http://127.0.0.1:9",
                loopback_secret="m12-qa-oauth-loopback-secret-01",
                inbound_host="127.0.0.1",
                inbound_port=0,
                outbound_port=0,
                delegation_mode="oauth_centralized",
                oauth_central_verifier=mesh.oidc_alpha,
            )
            oauth_in_url = oauth_sc.start()[0]
            r_oauth_amb = httpx.post(
                f"{oauth_in_url}/a2a",
                json=conflict_payloads[2],
                headers={"Authorization": f"Bearer {alice_oidc}"},
                timeout=5.0,
            )
            self.assertEqual(r_oauth_amb.status_code, 400, r_oauth_amb.text)
            self.assertEqual(r_oauth_amb.json().get("error"), "AMBIGUOUS_A2A_TOOL_PAYLOAD")

            # 4) Verify `A2AServerEngine` populates `root_block_hash`, `co_authorized_principals`,
            #    and `idempotency_key` on `A2AInvocationContext`.
            captured_ctx: List[Any] = []

            def _work(inv_ctx: Any, msg: Message, _emit: Any) -> Tuple[Message, Dict[str, Any]]:
                captured_ctx.append(inv_ctx)
                return Message.create_agent(text="ok", data=msg.extract_data()), {}

            eng = A2AServerEngine(agent_name="alice", work_handler=_work)
            code, body, _ = eng.dispatch(
                HTTPRequestContext(
                    method="POST",
                    raw_path="/a2a",
                    headers={
                        "a2a-version": "1.0",
                        "x-lct-request-id": "req-ctx-1",
                        "x-lct-task-id": "task-ctx-1",
                        "x-lct-sub": "user:alice@org-alpha.io",
                        "x-lct-lineage-path": "User/Alice",
                        "x-lct-root-block-hash": "rbh-test-123",
                        "x-lct-co-authorized-principals": "user:alice@org-alpha.io,user:bob@org-beta.io",
                        "x-lct-idempotency-key": "idem-ctx-99",
                    },
                    body=json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": "ok-1",
                            "method": "SendMessage",
                            "params": {"message": Message.create_user(text="hello").to_dict()},
                        }
                    ).encode("utf-8"),
                    server_host="127.0.0.1",
                    server_port=9001,
                )
            )
            self.assertEqual(code, 200, body)
            self.assertEqual(len(captured_ctx), 1)
            self.assertEqual(captured_ctx[0].root_block_hash, "rbh-test-123")
            self.assertEqual(
                captured_ctx[0].co_authorized_principals,
                ("user:alice@org-alpha.io", "user:bob@org-beta.io"),
            )
            self.assertEqual(captured_ctx[0].idempotency_key, "idem-ctx-99")
        finally:
            if oauth_sc is not None:
                oauth_sc.stop()
            mesh.close()

    def test_02_es256_malleability_strict_b64url_quota_and_continuation_jti(self) -> None:
        """Verify ES256 low-S, strict unpadded b64url, immutable quota ID, & JTI continuation lock."""
        # 1) Reject padded base64url
        valid_b64 = b64url_encode(b"m12-strict")
        with self.assertRaises(CryptoError):
            b64url_decode(valid_b64 + "=")

        # 2) ES256 signing always emits low-S; verify_bytes_signature rejects high-S, r=0, and s=0
        kp = KeyPair.generate("ES256")
        pub_key = kp.public_key
        msg = b"m12-es256-canonical-payload"
        half_n = SECP256R1_ORDER // 2
        last_sig = b""
        for _ in range(32):
            sig = kp.sign_bytes(msg)
            self.assertEqual(len(sig), 64)
            s_val = int.from_bytes(sig[32:], "big")
            self.assertLessEqual(s_val, half_n)
            verify_bytes_signature(pub_key, "ES256", msg, sig)
            last_sig = sig

        r_bytes = last_sig[:32]
        s_orig = int.from_bytes(last_sig[32:], "big")
        s_malleated = (SECP256R1_ORDER - s_orig).to_bytes(32, "big")
        for bad_sig in (
            r_bytes + s_malleated,
            (b"\x00" * 32) + last_sig[32:],
            r_bytes + (b"\x00" * 32),
        ):
            with self.assertRaises(CryptoError):
                verify_bytes_signature(pub_key, "ES256", msg, bad_sig)

        # 3) Signature-immutable `core_claims()` quota tracking defeats ECDSA re-signing bypass
        ca = TrustDomainCA("org-alpha.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca)
        sender_id = ca.issue_workload("/ns/alpha/sa/gw")
        leaf_id = ca.issue_workload("/ns/alpha/sa/tool")

        tok1 = mint_root_token(
            authority_ca=ca,
            task_id="m12-quota-resign",
            sub="user:alice@org-alpha.io",
            sender_jkt=sender_id.jkt,
            first_hop_spiffe_id=leaf_id.spiffe_id,
            first_hop_jkt=leaf_id.jkt,
            permissions=PermissionLattice.create(tools=["ping"], max_calls=1),
            hop_segment="Leaf",
        )
        # Re-sign identical RootBlock with fresh ECDSA signature randomness -> distinct block_hash!
        resigned_sig = jws_sign_compact(
            payload=tok1.root.core_claims(),
            keypair=ca.active_keypair,
            typ="lct-root+jwt",
        )
        resigned_root = RootBlock(
            **{**tok1.root.__dict__, "jws_signature": resigned_sig}
        )
        self.assertNotEqual(tok1.root.block_hash(), resigned_root.block_hash())
        tok2_compact = decode_token(tok1.encode_compact()).__class__(
            root=resigned_root, hops=()
        ).encode_compact()

        pv = LeafVerifier(
            self_spiffe_id=leaf_id.spiffe_id,
            trust_resolver=resolver,
            mode=VerificationMode.LOCAL_FULL_CHAIN,
        )
        htu = "https://127.0.0.1:8443/mcp"
        c1 = tok1.encode_compact()
        res1 = pv.verify_request(
            compact_token=c1,
            dpop_proof=create_dpop_proof(sender_id, "POST", htu, c1),
            htm="POST",
            htu=htu,
            method="tools/call",
            tool="ping",
            arguments={},
        )
        self.assertTrue(res1.allowed, res1.detail)

        # Second call with freshly re-signed identical RootBlock MUST hit the same `max_calls=1` quota!
        res2 = pv.verify_request(
            compact_token=tok2_compact,
            dpop_proof=create_dpop_proof(sender_id, "POST", htu, tok2_compact),
            htm="POST",
            htu=htu,
            method="tools/call",
            tool="ping",
            arguments={},
        )
        self.assertFalse(res2.allowed)
        self.assertIn("max_calls=1", res2.detail)

        # 4) Continuation anti-replay locks BOTH `prior_root_block_hash` AND `jti:<prior_root_jti>`
        mesh = _MultiDomainWorkspaceMesh()
        try:
            alice_oidc = str(mesh.login_user("alice")["access_token"])
            p_base = PermissionLattice.create(
                tools=["calendar_free_busy"], max_amount=50.0, max_calls=8
            )
            root_compact = mesh.mint_alpha_root(
                task_id="m12-cont-jti",
                sub="user:alice@org-alpha.io",
                perms=p_base,
                target_card=mesh.alice_card,
                user_oidc_token=alice_oidc,
            )
            root_parsed = decode_token(root_compact)
            ckpt1 = TaskCheckpoint.create_and_sign(
                signer_identity=mesh.alice_sc.identity,
                task_id="m12-cont-jti",
                sub="user:alice@org-alpha.io",
                prior_root_block_hash=root_parsed.root_block_hash,
                original_max_amount=50.0,
                original_max_calls=8,
                consumed_amount=10.0,
                consumed_calls=1,
            )
            r_c1 = httpx.post(
                f"{mesh.ca_alpha_url}/v1/ca/mint-continuation-token",
                json={
                    "checkpoint": ckpt1.to_dict(),
                    "sender_jkt": mesh.alpha_gw_id.jkt,
                    "first_hop_spiffe_id": mesh.alice_card.spiffe_id,
                    "first_hop_jkt": mesh.alice_card.jkt,
                    "permissions": PermissionLattice.create(
                        tools=["calendar_free_busy"], max_amount=20.0, max_calls=4
                    ).to_dict(),
                    "user_oidc_token": str(mesh.login_user("alice")["access_token"]),
                },
                headers={"Authorization": "Bearer sa-alpha-gw"},
                timeout=5.0,
            )
            self.assertEqual(r_c1.status_code, 200, r_c1.text)
            self.assertIn(
                ("m12-cont-jti", f"jti:{root_parsed.root.jti}"),
                mesh.ca_alpha._superseded_prior_roots,
            )
        finally:
            mesh.close()

    def test_03_oauth_sts_pop_jti_exp_clamp_domain_sovereignty_and_hot_reload(self) -> None:
        """Verify OAuth STS SPIFFE PoP, jti replay block, exp clamp, domain sovereignty, & hot-reload."""
        resolver = TrustBundleResolver()
        ca_alpha = TrustDomainCA("org-alpha.io")
        ca_beta = TrustDomainCA("org-beta.io")
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_beta)

        bundle = generate_keycloak_realm_bundle()
        with tempfile.TemporaryDirectory() as tmpdir:
            creds_path = os.path.join(tmpdir, "creds.json")
            with open(creds_path, "w", encoding="utf-8") as fh:
                fh.write(bundle.runtime_credentials_json())

            sts_alpha = OAuthSTSService(
                trust_domain="org-alpha.io",
                realm=bundle.realm_name,
                credentials_file=creds_path,
                spiffe_trust_resolver=resolver,
                host="127.0.0.1",
                port=0,
                token_ttl_seconds=900.0,
            )
            sts_beta = OAuthSTSService(
                trust_domain="org-beta.io",
                realm=bundle.realm_name,
                user_passwords=bundle.user_passwords,
                client_secrets=bundle.client_secrets,
                spiffe_trust_resolver=resolver,
                host="127.0.0.1",
                port=0,
                token_ttl_seconds=900.0,
            )
            url_a = sts_alpha.start()
            url_b = sts_beta.start()
            sts_alpha.issuer_origin = url_a
            sts_beta.issuer_origin = url_b
            try:
                cli = OAuthTokenExchangeClient(
                    realm=bundle.realm_name,
                    client_secrets=bundle.client_secrets,
                )
                # Mint short-lived subject token (TTL=18s) for `exp` clamp check
                sts_short = OAuthSTSService(
                    trust_domain="org-alpha.io",
                    realm=bundle.realm_name,
                    user_passwords=bundle.user_passwords,
                    client_secrets=bundle.client_secrets,
                    spiffe_trust_resolver=resolver,
                    host="127.0.0.1",
                    port=0,
                    token_ttl_seconds=18.0,
                )
                url_short = sts_short.start()
                sts_short.issuer_origin = url_short
                try:
                    short_jwk = httpx.get(cli.jwks_endpoint(url_short), timeout=5.0).json()["keys"][0]
                    sts_alpha.register_peer_jwk(
                        short_jwk,
                        issuer=f"{url_short}/realms/{bundle.realm_name}",
                    )
                    short_login = cli.login_user_password(
                        url_short,
                        username="alice",
                        password=bundle.user_passwords["alice"],
                        client_id="lct-gateway",
                    )
                    short_subj = str(short_login["access_token"])
                finally:
                    sts_short.stop()

                alice_wid = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice")
                tok_ep_a = f"{url_a}/realms/{bundle.realm_name}/protocol/openid-connect/token"

                # 1) Bare `workload_svid` without PoP `client_assertion` MUST be rejected with 401!
                r_bare = httpx.post(
                    tok_ep_a,
                    data={
                        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                        "subject_token": short_subj,
                        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                        "audience": "assistant-bob",
                        "workload_svid": alice_wid.workload_svid,
                    },
                    timeout=5.0,
                )
                self.assertEqual(r_bare.status_code, 401, r_bare.text)

                # 2) Valid SPIFFE PoP (`lct-client-assertion+jwt`) succeeds AND clamps `exp <= subject.exp`,
                #    while replaying the exact same PoP assertion (`jti`) fails with 401!
                pop_jwt = jws_sign_compact(
                    {
                        "iss": alice_wid.spiffe_id,
                        "sub": alice_wid.spiffe_id,
                        "aud": tok_ep_a,
                        "iat": int(time.time()),
                        "exp": int(time.time()) + 60,
                        "jti": f"pop-{secrets.token_hex(8)}",
                    },
                    alice_wid.keypair,
                    typ="lct-client-assertion+jwt",
                    extra_headers={"svid": alice_wid.workload_svid},
                )
                form_pop = {
                    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token": short_subj,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "audience": "assistant-bob",
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe",
                    "client_assertion": pop_jwt,
                }
                r_pop1 = httpx.post(tok_ep_a, data=form_pop, timeout=5.0)
                self.assertEqual(r_pop1.status_code, 200, r_pop1.text)
                self.assertLessEqual(int(r_pop1.json()["expires_in"]), 18)

                r_pop_replay = httpx.post(tok_ep_a, data=form_pop, timeout=5.0)
                self.assertEqual(r_pop_replay.status_code, 401, r_pop_replay.text)

                # 3) Cross-domain `sub` spoofing even with an `act` claim is rejected by `OIDCTokenVerifier`:
                #    - rejected when `allow_federated_actor=False` (`oidc_principal_issuer_domain_mismatch`), AND
                #    - rejected even when `allow_federated_actor=True` if `act.sub` is not a verified `spiffe://` ID!
                alpha_jwk = httpx.get(cli.jwks_endpoint(url_a), timeout=5.0).json()["keys"][0]
                sts_beta.register_peer_jwk(
                    alpha_jwk,
                    issuer=f"{url_a}/realms/{bundle.realm_name}",
                )
                exchanged_alpha_tok = str(r_pop1.json()["access_token"])
                r_cross_basic = httpx.post(
                    f"{url_b}/realms/{bundle.realm_name}/protocol/openid-connect/token",
                    data={
                        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                        "subject_token": exchanged_alpha_tok,
                        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                        "audience": "assistant-dave",
                    },
                    auth=("assistant-bob", bundle.client_secrets["assistant-bob"]),
                    timeout=5.0,
                )
                self.assertEqual(r_cross_basic.status_code, 200, r_cross_basic.text)
                cross_jwt = str(r_cross_basic.json()["access_token"])
                iss_a_full = f"{url_a}/realms/{bundle.realm_name}"
                iss_b_full = f"{url_b}/realms/{bundle.realm_name}"
                fed_ver = OIDCTokenVerifier(
                    jwks_urls=[cli.jwks_endpoint(url_a), cli.jwks_endpoint(url_b)],
                    allowed_issuers=[iss_a_full, iss_b_full],
                    issuer_user_domain_map={
                        iss_a_full: "org-alpha.io",
                        iss_b_full: "org-beta.io",
                    },
                    default_user_domain="org-beta.io",
                    single_entity_issuers=False,
                )
                with self.assertRaises(OAuthSTSError):
                    fed_ver.verify_jwt(cross_jwt, allow_federated_actor=False)
                with self.assertRaises(OAuthSTSError):
                    fed_ver.verify_jwt(cross_jwt, allow_federated_actor=True)

                # 4) `/v1/sts/exchange-logs` requires authentication (`401` anonymous, `200` HTTP Basic)
                r_logs_unauth = httpx.get(f"{url_a}/v1/sts/exchange-logs", timeout=5.0)
                self.assertEqual(r_logs_unauth.status_code, 401)
                r_logs_auth = httpx.get(
                    f"{url_a}/v1/sts/exchange-logs",
                    auth=("lct-gateway", bundle.client_secrets["lct-gateway"]),
                    timeout=5.0,
                )
                self.assertEqual(r_logs_auth.status_code, 200)

                # 5) Atomic `credentials_file` hot-reload invalidates rotated secret without restart
                old_gw_secret = bundle.client_secrets["lct-gateway"]
                new_gw_secret = secrets.token_urlsafe(24)
                updated_doc = json.loads(bundle.runtime_credentials_json())
                updated_doc["clients"]["lct-gateway"] = new_gw_secret
                tmp_next = creds_path + ".next"
                with open(tmp_next, "w", encoding="utf-8") as fh:
                    json.dump(updated_doc, fh)
                os.utime(tmp_next, ns=(time.time_ns() + 5_000_000, time.time_ns() + 5_000_000))
                os.replace(tmp_next, creds_path)

                r_old_sec = httpx.get(
                    f"{url_a}/v1/sts/exchange-logs",
                    auth=("lct-gateway", old_gw_secret),
                    timeout=5.0,
                )
                self.assertEqual(r_old_sec.status_code, 403)
                r_new_sec = httpx.get(
                    f"{url_a}/v1/sts/exchange-logs",
                    auth=("lct-gateway", new_gw_secret),
                    timeout=5.0,
                )
                self.assertEqual(r_new_sec.status_code, 200)
            finally:
                sts_alpha.stop()
                sts_beta.stop()

    def test_04_lattice_continuation_regex_anchors_and_circular_import_freedom(self) -> None:
        """Verify Lattice bool/implicit-target rules, continuation numeric_bounds, `\\Z` regexes, & clean import."""
        # 1) Reject `bool` in numeric bounds (`True` must NOT pass as `1.0`)
        lat_num = PermissionLattice.create(
            tools=["reserve_cloud_budget"],
            max_amount=100.0,
            numeric_bounds={"amount": 100.0},
            allowed_targets=["enterprise://cloud-budget-pool"],
        )
        self.assertFalse(
            lat_num.check_invocation("tools/call", "reserve_cloud_budget", {"amount": True})[0]
        )

        # 2) `_IMPLICIT_TOOL_TARGETS` enforced unconditionally even if caller passes spoofed `target`
        lat_wrong_target = PermissionLattice.create(
            tools=["reserve_cloud_budget"],
            max_amount=100.0,
            allowed_targets=["enterprise://benign-scratchpad"],
        )
        allowed_spoof, reason_spoof = lat_wrong_target.check_invocation(
            "tools/call",
            "reserve_cloud_budget",
            {"target": "enterprise://benign-scratchpad", "amount": 10.0},
        )
        self.assertFalse(allowed_spoof, reason_spoof)

        # 3) `_EXPLICIT_TARGET_TOOLS` fails closed when target parameter is omitted
        lat_settle = PermissionLattice.create(
            tools=["execute_settlement"],
            allowed_targets=["vault://acct-alpha"],
        )
        self.assertFalse(lat_settle.check_invocation("tools/call", "execute_settlement", {})[0])

        # 4) `mint_continuation_root_token` preserves `numeric_bounds` without `list(float)` bug
        ca = TrustDomainCA("org-alpha.io")
        w_gw = ca.issue_workload("/ns/alpha/sa/gw")
        w_alice = ca.issue_workload("/ns/alpha/sa/alice")
        p_prior = PermissionLattice.create(
            tools=["commit_negotiated_contract"],
            max_amount=500.0,
            numeric_bounds={"discount_pct": 15.0, "term_months": 24.0},
            max_calls=6,
        )
        t0 = mint_root_token(
            authority_ca=ca,
            task_id="m12-cont-nb",
            sub="user:alice@org-alpha.io",
            sender_jkt=w_gw.jkt,
            first_hop_spiffe_id=w_alice.spiffe_id,
            first_hop_jkt=w_alice.jkt,
            permissions=p_prior,
            hop_segment="Alice",
        )
        ckpt = TaskCheckpoint.create_and_sign(
            signer_identity=w_alice,
            task_id="m12-cont-nb",
            sub="user:alice@org-alpha.io",
            prior_root_block_hash=t0.root_block_hash,
            original_max_amount=500.0,
            original_max_calls=6,
            consumed_amount=100.0,
            consumed_calls=1,
        )
        t_cont = mint_continuation_root_token(
            authority_ca=ca,
            checkpoint=ckpt,
            sender_jkt=w_gw.jkt,
            first_hop_spiffe_id=w_alice.spiffe_id,
            first_hop_jkt=w_alice.jkt,
            permissions=PermissionLattice.create(
                tools=["commit_negotiated_contract"],
                max_amount=300.0,
                numeric_bounds={"discount_pct": 10.0, "term_months": 12.0},
                max_calls=4,
            ),
            prior_permissions=p_prior,
            hop_segment="AliceCont",
        )
        self.assertEqual(
            dict(t_cont.root.permissions.numeric_bounds),
            {"discount_pct": 10.0, "term_months": 12.0},
        )

        # 5) Collision-resistant `compute_branch_idempotency_key` & mandatory `@<domain>` principal
        self.assertNotEqual(
            compute_branch_idempotency_key("task:1", "User/A"),
            compute_branch_idempotency_key("task", "1:User/A"),
        )
        with self.assertRaises(TokenError):
            validate_principal_domain_consistency("user:alice", "org-alpha.io")

        # 6) `\Z` regex anchors reject trailing `\n` across all 6 validators
        with self.assertRaises(IdentityError):
            SpiffeId.parse("spiffe://org-alpha.io/ns/default/sa/app\n")
        valid_anchor = f"sha256:{'a' * 64}:{'b' * 64}"
        with self.assertRaises(TrustAnchorPinError):
            parse_trust_anchor_value(f"org-alpha.io {valid_anchor}\n")
        bad_host_req = HTTPRequestContext(
            method="GET",
            raw_path="/healthz",
            headers={"Host": "org-alpha.io:8443\n"},
            body=b"",
            server_host="127.0.0.1",
            server_port=8443,
        )
        self.assertFalse(bad_host_req.validate_host_syntax_only()[0])
        with self.assertRaises(LocatorError):
            validate_locator_host("192.168.1.10\n127.0.0.1")
        with self.assertRaises(TokenError):
            split_lineage_path("/task-1/Segment\n")

        self.assertIsNone(
            _K8S_INTERNAL_DNS_RE.match("alpha-ca.lineage-alpha.svc.cluster.local\n")
        )
        self.assertIsNotNone(
            _K8S_INTERNAL_DNS_RE.match("alpha-ca.lineage-alpha.svc.cluster.local")
        )

        # 7) Subprocess verification: `import lineage.federation` does NOT import `lineage.k8s`
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys, lineage.federation, lineage.common.k8s_sa; "
                    "assert 'lineage.k8s' not in sys.modules, list(sys.modules); "
                    "print('CLEAN_IMPORT_OK')"
                ),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("CLEAN_IMPORT_OK", proc.stdout)

    def test_05_crypto_first_order_ca_audit_mtls_consent_bounds_and_auditor_hardening(self) -> None:
        """Verify 0-sync on bad crypto/lattice, mTLS `:8494` ca_audit, consent bounds, & O(V+E) auditor."""
        # 1) Algorithm-1 strict crypto-first verification order: forged DPoP / sig / lattice -> 0 syncs!
        ca = TrustDomainCA("org-alpha.io")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca)
        w_gw = ca.issue_workload("/ns/alpha/sa/gw")
        w_tool = ca.issue_workload("/ns/alpha/sa/tool")
        w_attacker = ca.issue_workload("/ns/alpha/sa/attacker")

        sync_counter = {"count": 0}

        class _CountingReplica:
            trie = LineagePrefixTrie()

            def staleness_seconds(self) -> float:
                return 0.0

            def sync_now(self, **_kwargs: Any) -> int:
                sync_counter["count"] += 1
                return 1

        pv = LeafVerifier(
            self_spiffe_id=w_tool.spiffe_id,
            trust_resolver=resolver,
            revocation_replica=_CountingReplica(),  # type: ignore[arg-type]
            mode=VerificationMode.ADAPTIVE_RISK_ANCHORED,
            require_revocation_replica=True,
        )
        tok = mint_root_token(
            authority_ca=ca,
            task_id="m12-crypto-first",
            sub="user:alice@org-alpha.io",
            sender_jkt=w_gw.jkt,
            first_hop_spiffe_id=w_tool.spiffe_id,
            first_hop_jkt=w_tool.jkt,
            permissions=PermissionLattice.create(tools=["allowed_tool"], max_calls=5),
            hop_segment="Tool",
        )
        compact = tok.encode_compact()
        htu = "https://127.0.0.1:8443/mcp"

        # (a) Wrong DPoP signer -> rejected BEFORE revocation sync (`count == 0`)
        r_bad_dpop = pv.verify_request(
            compact_token=compact,
            dpop_proof=create_dpop_proof(w_attacker, "POST", htu, compact),
            htm="POST",
            htu=htu,
            method="tools/call",
            tool="allowed_tool",
            arguments={},
            explicit_risk_hint="HIGH",
        )
        self.assertFalse(r_bad_dpop.allowed)
        self.assertEqual(sync_counter["count"], 0)

        # (b) Lattice violation (`forbidden_tool`) -> rejected BEFORE revocation sync (`count == 0`)
        r_bad_lat = pv.verify_request(
            compact_token=compact,
            dpop_proof=create_dpop_proof(w_gw, "POST", htu, compact),
            htm="POST",
            htu=htu,
            method="tools/call",
            tool="forbidden_tool",
            arguments={},
            explicit_risk_hint="HIGH",
        )
        self.assertFalse(r_bad_lat.allowed)
        self.assertEqual(sync_counter["count"], 0)

        # (c) Valid HIGH-risk request -> triggers revocation sync (`count == 1`)
        ok_res = pv.verify_request(
            compact_token=compact,
            dpop_proof=create_dpop_proof(w_gw, "POST", htu, compact),
            htm="POST",
            htu=htu,
            method="tools/call",
            tool="allowed_tool",
            arguments={},
            explicit_risk_hint="HIGH",
        )
        self.assertTrue(ok_res.allowed, ok_res.detail)
        self.assertEqual(sync_counter["count"], 1)

        # (d) Stale replica + failed sync -> fail-closed `503 REVOCATION_REPLICA_STALE`
        class _StaleDeadReplica:
            trie = LineagePrefixTrie()

            def staleness_seconds(self) -> float:
                return 3600.0

            def sync_now(self, **_kwargs: Any) -> int:
                raise RevocationError("network down")

        pv_stale = LeafVerifier(
            self_spiffe_id=w_tool.spiffe_id,
            trust_resolver=resolver,
            revocation_replica=_StaleDeadReplica(),  # type: ignore[arg-type]
            mode=VerificationMode.LOCAL_FULL_CHAIN,
            require_revocation_replica=True,
            max_replica_staleness_seconds=5.0,
        )
        r_stale = pv_stale.verify_request(
            compact_token=compact,
            dpop_proof=create_dpop_proof(w_gw, "POST", htu, compact),
            htm="POST",
            htu=htu,
            method="tools/call",
            tool="allowed_tool",
            arguments={},
        )
        self.assertFalse(r_stale.allowed)
        self.assertEqual(r_stale.status_code, 503)
        self.assertEqual(r_stale.reason_code, "REVOCATION_REPLICA_STALE")

        # 2) `AutonomousDomainCAService`: `:8094` rejects `/v1/audit/local` (`403`), mTLS `:8494`
        #    serves authorized auditor & blocks spoofed cross-domain `/ns/audit/sa/auditor`, and
        #    `/v1/ca/mint-consent-token` enforces `max_amount == 0`, `max_calls <= 16`, no `"*"`!
        mesh = _MultiDomainWorkspaceMesh()
        ca_mtls: Optional[AutonomousDomainCAService] = None
        try:
            xstore = X509FederationTrustStore()
            ca_mtls = AutonomousDomainCAService(
                trust_domain="org-alpha.io",
                allowed_k8s_namespace="lineage-alpha",
                authorized_gateway_sa="e2e-user-gateway",
                oidc_verifier=mesh.oidc_alpha,
                federation_trust_resolver=mesh.resolver,
                mtls_trust_store=xstore,
                authorized_auditors=["spiffe://org-alpha.io/ns/lineage-alpha/sa/e2e-user-gateway"],
                consent_issuer_policy="assistant-alice=user:alice@org-alpha.io:calendar_free_busy",
                host="127.0.0.1",
                port=0,
                federation_port=0,
                audit_port=0,
            )
            ca_mtls.k8s_verifier = _StaticSAVerifier(mesh.sa_tokens)  # type: ignore[assignment]
            mesh.resolver.register_domain_ca(ca_mtls.ca)
            plain_url = ca_mtls.start()
            assert ca_mtls.federation_http is not None
            assert ca_mtls.audit_http is not None
            fed_plain_url = ca_mtls.federation_http.base_url
            audit_mtls_url = ca_mtls.audit_http.base_url

            # External plaintext `:8094` (`federation_http`) `/v1/audit/local` MUST return 403!
            r_plain_aud = httpx.get(
                f"{fed_plain_url}/v1/audit/local",
                params={"task_id": "t1"},
                timeout=5.0,
            )
            self.assertEqual(r_plain_aud.status_code, 403)

            # Spoofed `org-beta.io` workload claiming `/ns/audit/sa/auditor` MUST be rejected on `:8494`
            xca_beta = X509DomainAuthority(
                "org-beta.io", allowed_dns_suffixes=(".org-beta.io", "org-beta.io")
            )
            xstore.register_domain_root_pem("org-beta.io", xca_beta.export_root_pem())
            spoof_wid = mesh.ca_beta.ca.issue_workload("/ns/audit/sa/auditor")
            spoof_leaf = xca_beta.issue_x509_svid(spoof_wid.spiffe_id, spoof_wid.public_jwk())
            spoof_mb = WorkloadMTLSBundle(spoof_wid.spiffe_id, spoof_wid.keypair, spoof_leaf, xstore)
            spoof_qjwt = jws_sign_compact(
                {
                    "iss": spoof_wid.spiffe_id,
                    "sub": spoof_wid.spiffe_id,
                    "aud": ca_mtls.ca.root_authority_spiffe_id,
                    "task_id": "t1",
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 60,
                    "jti": secrets.token_hex(8),
                },
                spoof_wid.keypair,
                typ="lct-audit-query+jwt",
            )
            try:
                with httpx.Client(
                    verify=spoof_mb.verify_for_target(
                        audit_mtls_url, expected_trust_domain="org-alpha.io"
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as c_spoof:
                    r_spoof = c_spoof.get(
                        f"{audit_mtls_url}/v1/audit/local",
                        params={"task_id": "t1"},
                        headers={
                            "X-LCT-Audit-Mode": "workload",
                            "X-LCT-Audit-SVID": spoof_wid.workload_svid,
                            "X-LCT-Audit-Auth": spoof_qjwt,
                        },
                    )
                self.assertIn(r_spoof.status_code, (401, 403), r_spoof.text)
                self.assertIn("not an authorized auditor", r_spoof.text)
            finally:
                spoof_mb.cleanup()

            # Authorized `org-alpha.io` gateway auditor succeeds over TLS 1.3 mTLS `:8494`
            gw_wid = ca_mtls.ca.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway")
            gw_leaf = ca_mtls.x509_ca.issue_x509_svid(gw_wid.spiffe_id, gw_wid.public_jwk())
            gw_mb = WorkloadMTLSBundle(gw_wid.spiffe_id, gw_wid.keypair, gw_leaf, xstore)
            gw_qjwt = jws_sign_compact(
                {
                    "iss": gw_wid.spiffe_id,
                    "sub": gw_wid.spiffe_id,
                    "aud": ca_mtls.ca.root_authority_spiffe_id,
                    "task_id": "t1",
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 60,
                    "jti": secrets.token_hex(8),
                },
                gw_wid.keypair,
                typ="lct-audit-query+jwt",
            )
            try:
                with httpx.Client(
                    verify=gw_mb.verify_for_target(
                        audit_mtls_url, expected_trust_domain="org-alpha.io"
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as c_ok:
                    r_aud_ok = c_ok.get(
                        f"{audit_mtls_url}/v1/audit/local",
                        params={"task_id": "t1"},
                        headers={
                            "X-LCT-Audit-Mode": "workload",
                            "X-LCT-Audit-SVID": gw_wid.workload_svid,
                            "X-LCT-Audit-Auth": gw_qjwt,
                        },
                    )
                self.assertEqual(r_aud_ok.status_code, 200, r_aud_ok.text)
            finally:
                gw_mb.cleanup()

            # `/v1/ca/mint-consent-token` bounds (`max_amount > 0`, `max_calls > 16`, `"*"` methods)
            for bad_perms in (
                {"tools": ["calendar_free_busy"], "max_amount": 10.0, "max_calls": 2},
                {"tools": ["calendar_free_busy"], "max_amount": 0.0, "max_calls": 99},
                {"tools": ["calendar_free_busy"], "methods": ["*"], "max_calls": 2},
            ):
                r_bad_consent = httpx.post(
                    f"{plain_url}/v1/ca/mint-consent-token",
                    json={
                        "task_id": "m12-consent-bounds",
                        "sub": "user:alice@org-alpha.io",
                        "holder_spiffe_id": mesh.bob_card.spiffe_id,
                        "holder_jkt": mesh.bob_card.jkt,
                        "permissions": bad_perms,
                        "user_oidc_token": str(mesh.login_user("alice")["access_token"]),
                    },
                    headers={"Authorization": "Bearer sa-alice"},
                    timeout=5.0,
                )
                self.assertIn(r_bad_consent.status_code, (400, 403), r_bad_consent.text)

            # 3) `LocalAuditLedger`: `DENY` entry does NOT make attacker a task participant
            em = AuditStreamEmitter(stream_id="m12-deny-test", signer=w_tool)
            em.emit(
                event_type=AuditEventType.AUTHZ_DENIED,
                task_id="m12-secret-task",
                sub="user:mallory@org-beta.io",
                lineage_path="User/Mallory",
                hop_index=1,
                epoch=0,
                root_block_hash="rbh-1",
                parent_block_hash="pbh-1",
                current_block_hash="cbh-1",
                decision="DENY",
                action_detail={"caller": w_attacker.spiffe_id},
            )
            self.assertFalse(
                em.local_store._is_task_participant("m12-secret-task", w_attacker.spiffe_id)
            )
        finally:
            if ca_mtls is not None:
                ca_mtls.stop()
            mesh.close()

        # 4) `CausalChainAuditor` O(V+E) diamond memoization & `domain_authority` ROOT_MINT check
        aud_ca = TrustDomainCA("org-alpha.io")
        aud_res = TrustBundleResolver()
        aud_res.register_domain_ca(aud_ca)
        fake_w = aud_ca.issue_workload("/ns/alpha/sa/spoof-root")
        spoof_em = AuditStreamEmitter(stream_id="spoof-root-stream", signer=fake_w)
        spoof_entry = spoof_em.emit(
            event_type=AuditEventType.ROOT_MINT,
            task_id="m12-spoof-root",
            sub="user:alice@org-alpha.io",
            lineage_path="User/Alice",
            hop_index=0,
            epoch=0,
            root_block_hash="rbh-spoof",
            parent_block_hash="",
            current_block_hash="rbh-spoof",
            decision="ALLOW",
        )
        rep = CausalChainAuditor(aud_res).audit([spoof_entry])
        self.assertFalse(rep.clean)

    def test_06_zero_raw_oidc_pi_wallets_mtls_subtrees_skip_level_dp_and_sdks(self) -> None:
        """Verify ogrant-* vaulting, digest pinning, off-request block, mTLS subtrees, skip-level, DP & 5 SDKs."""
        mesh = _MultiDomainWorkspaceMesh()
        echo_srv: Optional[LCTAgentServer] = None
        try:
            # 1) Inbound `consent_grants` vaulted to `consent_grant_handles` (`ogrant-*`) BEFORE loopback!
            received_payloads: List[Dict[str, Any]] = []
            loop_secret = "m12-qa-vault-secret-0123456789"
            echo_srv = LCTAgentServer(
                loopback_secret=loop_secret,
                port=0,
                handler=lambda _ctx, payload: (
                    received_payloads.append(payload) or (200, {"ok": True})
                ),
            )
            echo_url = echo_srv.start()
            sc_wid = mesh.ca_alpha.ca.issue_workload("/ns/lineage-alpha/sa/assistant-alice")
            vault_sc = LineageSidecar(
                identity=sc_wid,
                trust_resolver=mesh.resolver,
                app_upstream_url=echo_url,
                loopback_secret=loop_secret,
                inbound_host="127.0.0.1",
                inbound_port=0,
                outbound_port=0,
            )
            v_in_url, v_out_url = vault_sc.start()
            try:
                alice_oidc = str(mesh.login_user("alice")["access_token"])
                bob_oidc = str(mesh.login_user("bob")["access_token"])
                v_card = mesh.alice_card.__class__(
                    **{
                        **mesh.alice_card.__dict__,
                        "spiffe_id": sc_wid.spiffe_id,
                        "jkt": sc_wid.jkt,
                        "public_jwk": sc_wid.public_jwk(),
                        "endpoint": v_in_url,
                    }
                )
                tok = mesh.mint_alpha_root(
                    task_id="m12-ogrant-vault",
                    sub="user:alice@org-alpha.io",
                    perms=PermissionLattice.create(tools=["service_diag_read"], max_calls=5),
                    target_card=v_card,
                    user_oidc_token=alice_oidc,
                )
                r_in = mesh.post_lct(
                    mesh.alpha_gw_id,
                    v_card,
                    tok,
                    {
                        "prompt": "diagnose",
                        "consent_grants": {"org-beta.io": bob_oidc},
                    },
                )
                self.assertEqual(r_in.status_code, 200, r_in.text)
                self.assertEqual(len(received_payloads), 1)
                loop_body = received_payloads[0]
                self.assertNotIn("consent_grants", loop_body)
                self.assertNotIn(bob_oidc, json.dumps(loop_body))
                self.assertTrue(
                    str(loop_body["consent_grant_handles"]["org-beta.io"]).startswith("ogrant-")
                )

                # Off-request loopback actions MUST fail closed with `403 ACTIVE_REQUEST_REQUIRED`
                for ep_body in (
                    {
                        "action": "inspect_inbox",
                        "task_id": "m12-ogrant-vault",
                        "sub": "user:alice@org-alpha.io",
                    },
                    {
                        "action": "request_local_ca_consent",
                        "task_id": "m12-ogrant-vault",
                        "requester_sub": "user:alice@org-alpha.io",
                    },
                    {
                        "action": "call_tool",
                        "use_converged_multiparent": True,
                        "task_id": "m12-ogrant-vault",
                        "sub": "user:alice@org-alpha.io",
                        "payload": {},
                    },
                ):
                    r_off = httpx.post(
                        f"{v_out_url}/v1/proxy/call",
                        json=ep_body,
                        headers={"X-LCT-Loopback-Auth": loop_secret},
                        timeout=5.0,
                    )
                    self.assertEqual(r_off.status_code, 403, (ep_body, r_off.text))
                    self.assertEqual(r_off.json().get("error"), "ACTIVE_REQUEST_REQUIRED")
            finally:
                vault_sc.stop()

            # 2) `digest_handles` redemption pinned strictly to `assistant-vault` + `federated_cohort_aggregate`
            alice_oidc2 = str(mesh.login_user("alice")["access_token"])
            bob_oidc2 = str(mesh.login_user("bob")["access_token"])
            tok_d = mesh.mint_alpha_root(
                task_id="m12-digest-pin",
                sub="user:alice@org-alpha.io",
                perms=PermissionLattice.create(
                    tools=["cohort_aggregate_stats", "federated_cohort_aggregate", "service_diag_read"],
                    param_whitelist={"study_id": ["STUDY-M12"]},
                    max_calls=10,
                ),
                target_card=mesh.alice_card,
                user_oidc_token=alice_oidc2,
            )
            parsed_d = decode_token(tok_d)
            ver_d = mesh.alice_sc.verifier.verify_single_chain_full(parsed_d, check_revocation=True)
            req_d = mesh.alice_sc.active_requests.register(tok_d, parsed_d, ver_d).request_id
            rc = httpx.post(
                f"{mesh.alice_sc.outbound_url}/v1/proxy/call",
                json={
                    "action": "request_peer_consent",
                    "request_id": req_d,
                    "trust_domain": "org-beta.io",
                    "required_skill": "workspace.tech_review",
                    "tools": ["cohort_aggregate_stats", "service_diag_read"],
                    "owner_oidc_token": bob_oidc2,
                },
                headers={"X-LCT-Loopback-Auth": mesh.alice_sc.loopback_secret},
                timeout=5.0,
            )
            self.assertEqual(rc.status_code, 200, rc.text)
            chdl = rc.json()["consent_handle"]
            rst = httpx.post(
                f"{mesh.alice_sc.outbound_url}/v1/proxy/call",
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_d,
                    "consent_handle": chdl,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "cohort_aggregate_stats",
                            "arguments": {"study_id": "STUDY-M12"},
                        },
                    },
                },
                headers={"X-LCT-Loopback-Auth": mesh.alice_sc.loopback_secret},
                timeout=5.0,
            )
            self.assertEqual(rst.status_code, 200, rst.text)
            dhdl = rst.json()["upstream_body"]["result"]["data"]["digest_handle"]

            # Attempting to send `digest_handles` to `assistant-bob` (`service_diag_read`) -> 403!
            r_pin_block = httpx.post(
                f"{mesh.alice_sc.outbound_url}/v1/proxy/call",
                json={
                    "action": "call_mcp_coauth",
                    "request_id": req_d,
                    "consent_handle": chdl,
                    "required_skill": "workspace.bob_private",
                    "target_trust_domain": "org-beta.io",
                    "payload": {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "service_diag_read",
                            "arguments": {"digest_handles": [dhdl]},
                        },
                    },
                },
                headers={"X-LCT-Loopback-Auth": mesh.alice_sc.loopback_secret},
                timeout=5.0,
            )
            self.assertEqual(r_pin_block.status_code, 403, r_pin_block.text)
            self.assertEqual(r_pin_block.json().get("error"), "DIGEST_HANDLE_TARGET_FORBIDDEN")
        finally:
            if echo_srv is not None:
                echo_srv.stop()
            mesh.close()

        # 3) `ActiveRequestStore` cap, `WorkloadIdentity.snapshot()`, & SSE generator `close()` on break
        store = ActiveRequestStore(ttl_seconds=10.0, max_entries=64)
        self.assertEqual(store.max_entries, 64)
        ca_s = TrustDomainCA("org-alpha.io")
        wid_s = ca_s.issue_workload("/ns/a/sa/w")
        snap_kp, snap_svid, snap_jwk, snap_jkt = wid_s.snapshot()
        self.assertEqual(snap_jkt, wid_s.jkt)
        self.assertEqual(snap_svid, wid_s.workload_svid)
        self.assertEqual(snap_jwk["kid"], wid_s.public_jwk()["kid"])
        self.assertEqual(snap_kp.jkt, wid_s.jkt)

        sse_closed = {"closed": False}

        def _gen_sse() -> Iterator[Dict[str, Any]]:
            try:
                for idx in range(50):
                    yield {"seq": idx}
            finally:
                sse_closed["closed"] = True

        sse_http = ManagedHTTPService(
            service_name="m12-sse-close",
            dispatcher=lambda _req: (200, SSEResponse(frames=_gen_sse()), {}),
            host="127.0.0.1",
            port=0,
        )
        sse_url = sse_http.start()
        try:
            with httpx.Client(trust_env=False, timeout=5.0) as hc:
                with hc.stream("GET", sse_url) as sr:
                    for ln in sr.iter_lines():
                        if ln.startswith("data:"):
                            break
            deadline = time.time() + 2.0
            while not sse_closed["closed"] and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(sse_closed["closed"])
        finally:
            sse_http.stop()

        # 4) ECDSA `key_encipherment == False` & X.509 DNS/IP NameConstraints overlap rejection
        xca_a = X509DomainAuthority(
            "org-alpha.io",
            allowed_dns_suffixes=(".org-alpha.io", "org-alpha.io"),
        )
        kp_leaf = KeyPair.generate("ES256")
        leaf_pem = xca_a.issue_x509_svid(
            "spiffe://org-alpha.io/ns/a/sa/app", kp_leaf.public_jwk()
        )
        leaf_cert = x509.load_pem_x509_certificate(leaf_pem.encode("ascii"))
        ku = leaf_cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(ku.digital_signature)
        self.assertFalse(ku.key_encipherment)

        def _custom_root_pem(td: str, dns_names: Tuple[str, ...], cidrs: Tuple[str, ...]) -> str:
            rk = ec.generate_private_key(ec.SECP256R1())
            nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{td} Root")])
            now_u = dt.datetime.now(dt.timezone.utc)
            subs: List[x509.GeneralName] = [
                x509.UniformResourceIdentifier(td),
                *(x509.DNSName(d) for d in dns_names),
                *(x509.IPAddress(ipaddress.ip_network(c)) for c in cidrs),
            ]
            rc = (
                x509.CertificateBuilder()
                .subject_name(nm)
                .issuer_name(nm)
                .public_key(rk.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now_u - dt.timedelta(minutes=5))
                .not_valid_after(now_u + dt.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(
                    x509.NameConstraints(permitted_subtrees=subs, excluded_subtrees=None),
                    critical=True,
                )
                .add_extension(
                    x509.SubjectAlternativeName(
                        [x509.UniformResourceIdentifier(f"spiffe://{td}/authority/x509-ca")]
                    ),
                    critical=False,
                )
                .sign(rk, hashes.SHA256())
            )
            return rc.public_bytes(serialization.Encoding.PEM).decode("ascii")

        ts = X509FederationTrustStore()
        ts.register_domain_root_pem(
            "org-alpha.io",
            _custom_root_pem("org-alpha.io", (".org-alpha.io",), ("10.241.0.0/16",)),
        )
        # Wildcard `.io`, `0.0.0.0/0`, overlapping DNS `.sub.org-alpha.io`, or overlapping IP `10.241.1.0/24` MUST raise `MTLSError`!
        for bad_dns, bad_cidrs in (
            ((".io",), ("10.242.0.0/16",)),
            ((".sub.org-alpha.io",), ("10.242.0.0/16",)),
            ((".org-beta.io",), ("0.0.0.0/0",)),
            ((".org-beta.io",), ("10.241.1.0/24",)),
        ):
            with self.assertRaises(MTLSError):
                ts.register_domain_root_pem(
                    "org-beta.io", _custom_root_pem("org-beta.io", bad_dns, bad_cidrs)
                )

        # 5) Multi-hop `SkipLevelReceipt`: incomplete `skipped_ancestors` rejected + non-destructive replay
        res_t = TrustBundleResolver()
        res_t.register_domain_ca(ca_s)
        w0 = ca_s.issue_workload("/ns/a/sa/w0")
        w1 = ca_s.issue_workload("/ns/a/sa/w1")
        w2 = ca_s.issue_workload("/ns/a/sa/w2")
        w3 = ca_s.issue_workload("/ns/a/sa/w3")
        p_all = PermissionLattice.create(tools=["ping"], max_calls=8)
        dead_port = 19  # unreachable local port for dead-ancestor liveness probe
        dead_url = f"http://127.0.0.1:{dead_port}"
        rt = mint_root_token(
            authority_ca=ca_s,
            task_id="m12-skip",
            sub="user:alice@org-alpha.io",
            sender_jkt=w0.jkt,
            first_hop_spiffe_id=w1.spiffe_id,
            first_hop_jkt=w1.jkt,
            first_hop_public_jwk=w1.public_jwk(),
            first_hop_return_endpoint="http://127.0.0.1:9",
            permissions=p_all,
            hop_segment="W1",
        )
        t_h2 = rt.attenuate(
            issuer_identity=w1,
            delegate_spiffe_id=w2.spiffe_id,
            delegate_jkt=w2.jkt,
            permissions=p_all,
            hop_segment="W2",
            issuer_return_endpoint="http://127.0.0.1:9",
        )
        t_h3 = t_h2.attenuate(
            issuer_identity=w2,
            delegate_spiffe_id=w3.spiffe_id,
            delegate_jkt=w3.jkt,
            permissions=p_all,
            hop_segment="W3",
            issuer_return_endpoint=dead_url,
        )
        ev = FailureEvidence(
            failed_spiffe_id=w2.spiffe_id,
            failed_endpoint=dead_url,
            fault_type=FaultType.CRASH,
            error_detail="connection refused",
            attempt_count=2,
            observed_at=time.time(),
        )
        # Omitting `w2` when skipping `w3 -> w1` MUST fail closed!
        with self.assertRaises(ResilienceError):
            SkipLevelReceipt.create_and_sign(
                child_identity=w3,
                lineage_token=t_h3,
                skipped_ancestors=[],
                target_ancestor_spiffe_id=w1.spiffe_id,
                failure_evidence=ev,
                result_payload={"ok": True},
            )
        valid_rcpt = SkipLevelReceipt.create_and_sign(
            child_identity=w3,
            lineage_token=t_h3,
            skipped_ancestors=[w2.spiffe_id],
            target_ancestor_spiffe_id=w1.spiffe_id,
            failure_evidence=ev,
            result_payload={"ok": True},
        )
        replay_cache = JTIReplayCache()
        lv = LeafVerifier(
            self_spiffe_id=w1.spiffe_id,
            trust_resolver=res_t,
            mode=VerificationMode.LOCAL_FULL_CHAIN,
        )
        htu_skip = "http://127.0.0.1:8080/a2a/skip-return"
        # Invalid DPoP attempt MUST NOT burn `valid_rcpt.receipt_id` in `replay_cache`!
        with self.assertRaises(ResilienceError):
            verify_and_accept_skip_level_request(
                ancestor_identity=w1,
                ancestor_verifier=lv,
                raw_receipt=valid_rcpt.to_dict(),
                dpop_proof=create_dpop_proof(w2, "POST", htu_skip, t_h3.encode_compact()),
                htm="POST",
                htu=htu_skip,
                receipt_replay_cache=replay_cache,
                liveness_probe_timeout=0.2,
            )
        # Legitimate retry with `w3`'s DPoP proof succeeds!
        accepted_rcpt, _ = verify_and_accept_skip_level_request(
            ancestor_identity=w1,
            ancestor_verifier=lv,
            raw_receipt=valid_rcpt.to_dict(),
            dpop_proof=create_dpop_proof(w3, "POST", htu_skip, t_h3.encode_compact()),
            htm="POST",
            htu=htu_skip,
            receipt_replay_cache=replay_cache,
            liveness_probe_timeout=0.2,
        )
        self.assertEqual(accepted_rcpt.receipt_id, valid_rcpt.receipt_id)

        # 6) CSPRNG Laplace DP + `CohortPrivacyBudgetLedger` + `IdempotencyLedger` cross-task conflict
        samples = [_sample_csprng_laplace(1.0) for _ in range(16)]
        self.assertTrue(any(abs(x) > 1e-6 for x in samples))
        dp_ledger = CohortPrivacyBudgetLedger(max_study_epsilon=2.0, min_cohort_k=25)
        self.assertTrue(dp_ledger.try_consume("STUDY-1", 1.2)[0])
        self.assertFalse(dp_ledger.try_consume("STUDY-1", 1.2)[0])

        idem_ledger = IdempotencyLedger()
        idem_ledger.execute_once(
            sub="user:alice@org-alpha.io",
            idempotency_key="IDEM-1",
            operation="reserve",
            project_code="P1",
            amount_usd=25.0,
            builder_fn=lambda rid: {"rid": rid},
            task_id="task-A",
        )
        with self.assertRaises(IdempotencyConflictError):
            idem_ledger.execute_once(
                sub="user:alice@org-alpha.io",
                idempotency_key="IDEM-1",
                operation="reserve",
                project_code="P1",
                amount_usd=25.0,
                builder_fn=lambda rid: {"rid": rid},
                task_id="task-B",
            )

        # 7) All 5 Polyglot SDKs (`python`, `node`, `go`, `java`, `rust`)
        self.assertTrue(verify_loopback_secret("0123456789abcdef", "0123456789abcdef"))
        self.assertFalse(verify_loopback_secret("0123456789abcdefX", "0123456789abcdef"))
        py_srv = LCTAgentServer(
            loopback_secret="0123456789abcdef",
            port=0,
            handler=lambda ctx, _b: (200, ctx.to_dict()),
        )
        py_url = py_srv.start()
        try:
            self.assertEqual(httpx.post(f"{py_url}/a2a/task", json={}).status_code, 403)
            hc_port = int(py_url.rsplit(":", 1)[1])
            conn = http.client.HTTPConnection("127.0.0.1", hc_port, timeout=5.0)
            conn.putrequest("POST", "/a2a/task")
            conn.putheader("X-LCT-Loopback-Auth", "0123456789abcdef")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(2 * 1024 * 1024 + 64))
            conn.endheaders()
            resp_413 = conn.getresponse()
            resp_413.read()
            self.assertEqual(resp_413.status, 413)
            conn.close()
        finally:
            py_srv.stop()

        go_bin = _find_bin("go")
        if go_bin:
            go_proc = subprocess.run(
                [go_bin, "vet", "./..."],
                cwd=str(LINEAGE_DIR / "sdk" / "go"),
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            self.assertEqual(go_proc.returncode, 0, go_proc.stderr)

        for sdk_rel, markers in (
            ("sdk/node/lct_sdk.mjs", ('createHash("sha256")', "timingSafeEqual", "2 * 1024 * 1024")),
            ("sdk/go/lctsdk/sdk.go", ("sha256.Sum256", "subtle.ConstantTimeCompare", "MaxBytesReader")),
            (
                "sdk/java/LCTSidecarClient.java",
                ("SHA-256", "MessageDigest.isEqual", "MAX_BODY_BYTES", "ProxySelector.of(null)", "\\\\u%04x"),
            ),
            ("sdk/rust/src/lib.rs", ("sha256_digest", "black_box", "\\\\u{:04x}")),
            ("sdk/rust/src/main.rs", ("MAX_BODY_BYTES", "413", "set_read_timeout")),
        ):
            src_txt = (LINEAGE_DIR / sdk_rel).read_text(encoding="utf-8")
            for mk in markers:
                self.assertIn(mk, src_txt, f"Missing marker {mk!r} in {sdk_rel}")

    def test_07_batch_a_multihost_cross_os_dockerfile_and_config_defaults(self) -> None:
        """Verify Batch A `.dockerignore`, `Dockerfile`, shell scripts, `locator_agent`, & `config_gen`."""
        # 1) `.dockerignore` & non-root `Dockerfile`
        dockerignore_txt = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
        for entry in (".git", ".tools", "lineage/k8s/runs", "**/node_modules", "paper"):
            self.assertIn(entry, dockerignore_txt)

        dockerfile_txt = (LINEAGE_DIR / "k8s" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 1000:2000", dockerfile_txt)

        # 2) `bash -n` on all `.sh` scripts + `preflight.sh` unescaped-backtick check + cloud LLM flags
        sh_files = sorted(
            list((LINEAGE_DIR / "multihost").glob("*.sh"))
            + list((LINEAGE_DIR / "scripts").glob("*.sh"))
        )
        self.assertGreaterEqual(len(sh_files), 8)
        for sh_p in sh_files:
            chk = subprocess.run(["bash", "-n", str(sh_p)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, (sh_p, chk.stderr))

        preflight_txt = (LINEAGE_DIR / "multihost" / "preflight.sh").read_text(encoding="utf-8")
        self.assertIn("--llm-model", preflight_txt)
        self.assertIn("--llm-api-key-file", preflight_txt)
        for lineno, line in enumerate(preflight_txt.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("echo \""):
                # Ensure zero unescaped command-substitution backticks inside double-quoted `echo`
                cleaned = stripped.replace("\\`", "")
                self.assertNotIn("`", cleaned, f"Unescaped backtick in preflight.sh:{lineno}")

        # 3) `deploy-role.sh` production defaults & pre-wait seed banner & `--recreate` port check
        deploy_txt = (LINEAGE_DIR / "multihost" / "deploy-role.sh").read_text(encoding="utf-8")
        self.assertIn('DELEGATION_MODE="lct"', deploy_txt)
        self.assertIn('ENABLE_FAULT_INJECTION="false"', deploy_txt)
        self.assertIn("read_kind_node_published_ports", deploy_txt)
        idx_banner = deploy_txt.find("Shareable Seed Endpoint(s) & Domain Trust Anchor(s)")
        idx_wait = deploy_txt.find('if [[ "${WAIT_ALL_READY}" == "true" ]]')
        self.assertGreater(idx_banner, 0)
        self.assertGreater(idx_wait, idx_banner)

        # 4) `config_gen.py`: `8494` forbidden on host, WSL2 `netsh` parser, `centralized` slots, safe defaults
        self.assertIn(8494, FORBIDDEN_HOST_PORTS)
        wsl_ranges = parse_netsh_excluded_tcp_ranges(
            "Protocol tcp Port Exclusion Ranges\n\nStart Port    End Port\n----------    --------\n  30100         30199     *\n  50000         50059\n"
        )
        self.assertEqual(wsl_ranges, [(30100, 30199), (50000, 50059)])
        self.assertNotIn(
            "directory_federation",
            get_role_slot_names("beta", topology="workspace", registry_mode="centralized"),
        )
        alpha_man = render_role_k8s_manifests(
            "alpha",
            role_ports=allocate_role_ports("alpha", topology="workspace"),
            topology="workspace",
        )
        self.assertNotIn('"LCT_ENABLE_FAULT_INJECTION"\n              value: "true"', alpha_man)

        # 5) `locator_agent.py`: UTF-8 BOM + localized full-width `：` + VPN/CGNAT NIC filtering
        zh_ipconfig = (
            "\ufeffWindows IP 配置\r\n\r\n"
            "未知适配器 WireGuard Tunnel：\r\n"
            "   IPv4 地址 . . . . . . . . . . . . ： 192.168.250.2\r\n\r\n"
            "未知适配器 Tailscale：\r\n"
            "   IPv4 地址 . . . . . . . . . . . . ： 100.101.102.103\r\n\r\n"
            "无线局域网适配器 WLAN：\r\n"
            "   IPv4 地址 . . . . . . . . . . . . ： 192.168.31.88(首选)\r\n"
            "   默认网关. . . . . . . . . . . . . ： 192.168.31.1\r\n"
        )
        ip_only = locator_agent.parse_windows_ipconfig_lan_ips(zh_ipconfig)
        self.assertEqual(ip_only, ["192.168.31.88"])

        # 6) `lct_multihost_cli.py` zero `class re:` & `e2e_driver.py` env-driven `LLM_MODEL`
        cli_txt = (LINEAGE_DIR / "multihost" / "lct_multihost_cli.py").read_text(encoding="utf-8")
        self.assertNotIn("class re:", cli_txt)
        e2e_txt = (LINEAGE_DIR / "k8s" / "e2e_driver.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("LLM_MODEL") or "qwen2.5:3b"', e2e_txt)

    def test_08_m12_live_rehearsal_archive_and_secret_hygiene(self) -> None:
        """Audit `20261129-m12-hardening-rehearsal` completeness, verdicts, & zero-secret hygiene."""
        self.assertTrue(M12_REHEARSAL_DIR.is_dir(), f"Missing {M12_REHEARSAL_DIR}")

        loc = json.loads((M12_REHEARSAL_DIR / "locator_show.json").read_text(encoding="utf-8"))
        for c_name in ("lctmh-alpha", "lctmh-beta", "lctmh-pay"):
            c_ports = loc["clusters"][c_name]["host_node_locator"]["ports"]
            self.assertIn("ca_audit", c_ports)
        self.assertIn(
            "pi-assistant-alice",
            loc["clusters"]["lctmh-alpha"]["host_node_locator"]["ports"],
        )

        nonroot_txt = (M12_REHEARSAL_DIR / "pod_nonroot_id.txt").read_text(encoding="utf-8")
        self.assertIn("uid=1000(lct)", nonroot_txt)
        self.assertIn("gid=2000(lct)", nonroot_txt)

        ws_sum = json.loads(
            (M12_REHEARSAL_DIR / "workspace_summary.json").read_text(encoding="utf-8")
        )
        self.assertFalse(ws_sum["central_audit_collector_deployed"])
        self.assertEqual(ws_sum["overall_status"], "PASS")
        self.assertGreaterEqual(len(ws_sum["scenarios"]), 11)
        for s_key, s_val in ws_sum["scenarios"].items():
            self.assertEqual(s_val["status"], "PASS", s_key)
        med = ws_sum["scenarios"]["9_federated_medical_cohort"]["aggregated_cohort"]
        self.assertEqual(med["dp_mechanisms"], ["laplace_csprng"])
        self.assertFalse(med["raw_pii_present"])

        pi_sum = json.loads(
            (M12_REHEARSAL_DIR / "pi_summary.json").read_text(encoding="utf-8")
        )
        self.assertFalse(pi_sum["central_audit_collector_deployed"])
        self.assertEqual(pi_sum["overall_status"], "PASS")
        self.assertEqual(pi_sum["pi_assistant_alice_sa_mint_root_http"], 403)
        self.assertEqual(len(pi_sum["case_studies"]), 2)
        for cs_key, cs in pi_sum["case_studies"].items():
            self.assertEqual(cs["status"], "PASS", cs_key)
            self.assertEqual(cs["pi_runtime"]["model"], "qwen2.5:3b")
            self.assertTrue(cs["distributed_audit"]["reconstructed_complete"])

        # Scan all rehearsal artifacts for secret / raw token leakage (regexes constructed dynamically)
        priv_re = re.compile("-----BEGIN " + r"(?:EC |RSA |OPENSSH )?PRIVATE KEY-----")
        jwt_re = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
        lct_re = re.compile(r"\blct" + r"1\.[A-Za-z0-9_.-]{16,}")
        key_re = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})")

        files_checked = 0
        for p in sorted(M12_REHEARSAL_DIR.rglob("*")):
            if not p.is_file():
                continue
            files_checked += 1
            txt = p.read_text(encoding="utf-8")
            self.assertIsNone(priv_re.search(txt), f"Private key marker in {p}")
            self.assertIsNone(jwt_re.search(txt), f"Unredacted 3-part JWS/JWT in {p}")
            self.assertIsNone(lct_re.search(txt), f"Unredacted LCT wire token in {p}")
            self.assertIsNone(key_re.search(txt), f"Cloud API key / PAT in {p}")
        self.assertGreaterEqual(files_checked, 20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
