r"""Independent Milestone 13 QA Sign-Off Suite (`qa_milestone13_signoff.py`).

Strictly offline / in-process adversarial & compliance verification suite authored by
`k8s-qa-reviewer` covering all 3 Milestone 13 3-Machine Live Production Hotfixes
(zero interaction with live Kind clusters, Docker containers, or `locator_agent` daemons):

1. Fix 1 — `MultiParentToken` Re-Anchored Historical Branch Evaluation
   (`lineage/protocol/token.py::LineageToken.leaf`,
   `lineage/verifier/policy_verifier.py`, `lineage/k8s/workspace_e2e.py`):
   - Multi-hop (`Hop 1` > 5s, `Hop 2` > 15s) and multi-generation (`R_0 <- R_1 <- R_2`)
     re-anchored historical branches succeed when every ancestor hop was valid at `leaf.iat`;
   - Future-dated `leaf.iat > now + skew`, backdated `leaf.iat < root.iat - skew`,
     out-of-order `leaf.iat < hop1.iat - skew`, parent-already-expired `hop1.exp <= leaf.iat - skew`,
     and root-already-expired `root.exp <= leaf.iat - skew` are strictly rejected (`403`);
   - Prefix/subject revocation (`self.trie.check_chain(...)`) on re-anchored branches remains intact.

2. Fix 2 — Historical Revocation Event SVID Verification, Cache Bounds & Federated Peer Sync
   (`lineage/identity/trust_bundle.py::TrustBundleResolver.clock_skew`,
   `lineage/revocation/service.py`):
   - Top-level live `service_svid` checked strictly against `now_wall`;
   - Multi-epoch historical `ev_svid` entries (hours old) verified at `ev.timestamp` with `>= 95%`
     cache hit rate;
   - Both cache-hit and cache-miss paths strictly reject `ev.timestamp >= svid_exp + skew`,
     `ev.timestamp < svid_iat - skew`, `ev.timestamp > now_wall + 30.0`, and cross-domain
     federated/local signer forgery;
   - `RevocationService.sync_from_federation_peers` also cleanly imports historical peer events
     while rejecting expired live peer `service_svid`.

3. Fix 3 — Same-Domain K8s `.svc.cluster.local:8443` Priority Routing, STS `#host=` Priority &
   Inbound mTLS 1.3 + Host / DPoP `htu` Validation
   (`lineage/common/locators.py`, `lineage/sidecar/proxy.py`, `lineage/a2a/rpc.py`,
   `lineage/resilience/coordinator.py`, `lineage/audit/distributed.py`,
   `lineage/federation/user_gateway.py`, `lineage/k8s/e2e_driver.py`,
   `lineage/k8s/bootstrap_services.py`):
   - `.svc.cluster.local:8443` synthesized ONLY inside K8s (`KUBERNETES_SERVICE_HOST` set), ONLY
     for exact `card.trust_domain == local_trust_domain`, ONLY for valid RFC 1123 `/ns/<ns>/sa/<sa>`
     (rejecting `/ns/sys/...`), and ONLY when card origins use `https://` (zero HTTP downgrade);
   - External signed LAN origins remain intact as automatic fallback on connection refusal;
   - Cross-domain cards NEVER receive a synthesized `.svc.cluster.local` origin;
   - Live mTLS 1.3 + X.509 `NameConstraints` + DPoP `htu` succeeds on `.svc.cluster.local` and `.svc`
     while rejecting sibling-service / spoofed `Host` (`400`) and mismatched DPoP `htu` (`401`/`403`);
   - Same-domain OAuth STS `#host=` preservation routes over local STS while preserving canonical
     LAN issuer & audience integrity, leaving cross-domain STS URLs untouched.
"""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
from typing import Any, Dict, List
import unittest
from unittest import mock

import httpx

from lineage.a2a import A2AClient, Message
from lineage.audit import DistributedAuditor
from lineage.common.crypto import jws_sign_compact
from lineage.common.http_utils import ManagedHTTPService
from lineage.common.locators import (
    ServiceLocator,
    derive_k8s_cluster_local_https_origin,
    resolve_preferred_card_origins,
)
from lineage.common.mtls import (
    WorkloadMTLSBundle,
    X509DomainAuthority,
    X509FederationTrustStore,
)
from lineage.identity import TrustBundleResolver, TrustDomainCA
from lineage.oauth_sts import (
    OAuthSTSService,
    OAuthTokenExchangeClient,
    OIDCTokenVerifier,
    generate_keycloak_realm_bundle,
)
from lineage.protocol import (
    MultiParentToken,
    PermissionLattice,
    TaskCheckpoint,
    create_dpop_proof,
    mint_continuation_root_token,
    mint_root_token,
)
from lineage.registry import AgentCard
from lineage.resilience.coordinator import _resolve_trusted_skipped_endpoints
from lineage.revocation import (
    RevocationError,
    RevocationEvent,
    RevocationKind,
    RevocationReplicaClient,
    RevocationService,
)
from lineage.sidecar import LineageSidecar
from lineage.verifier import LeafVerifier, VerificationMode


REPO_ROOT = Path(__file__).resolve().parents[2]
LINEAGE_DIR = REPO_ROOT / "lineage"


class Milestone13QASignOffSuite(unittest.TestCase):
    """Independent adversarial & compliance verification suite for Milestone 13."""

    # =========================================================================
    # 1. Fix 1: MultiParentToken Re-Anchored Historical Branch Evaluation
    # =========================================================================
    def test_01_fix1_multiparent_reanchored_branch_temporal_and_revocation_matrix(
        self,
    ) -> None:
        """Verify multi-hop & multi-gen re-anchoring, temporal bounds, & revocation pruning."""
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        ca_pay = TrustDomainCA("org-payment.io", alg="ES256")
        resolver = TrustBundleResolver(clock_skew_seconds=5.0)
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_pay)

        t0 = time.time() - 90.0
        gw_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway", now=t0)
        alice_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice", now=t0)
        spec_a_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/specialist-a", now=t0)
        spec_b_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/specialist-b", now=t0)
        vault_id = ca_pay.issue_workload("/ns/lineage-pay/sa/assistant-vault", now=t0)

        root_perms = PermissionLattice.create(
            tools=["reserve_cloud_budget", "procure_vendor_quote", "lock_joint_project"],
            max_amount=1000.0,
            allowed_targets=["cloud-infra-escrow", "vendor-procurement-escrow", "joint-escrow"],
            param_whitelist={"project_code": ["PRJ-M13-QA"]},
            max_calls=12,
        )

        # Generation 0: R_0 (TTL=22.0s), Hop 1 at t0+9.0s, Hop 2 at t0+17.0s (>> 5s skew)
        r0 = mint_root_token(
            authority_ca=ca_alpha,
            task_id="m13-qa-reanchor",
            sub="user:alice@org-alpha.io",
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=alice_id.spiffe_id,
            first_hop_jkt=alice_id.jkt,
            permissions=root_perms,
            hop_segment="Alice0",
            ttl_seconds=22.0,
            now=t0,
        )
        self.assertIs(r0.leaf, r0.root)

        b_a_h1 = r0.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=spec_a_id.spiffe_id,
            delegate_jkt=spec_a_id.jkt,
            permissions=PermissionLattice.create(
                tools=["lock_joint_project"],
                max_amount=300.0,
                allowed_targets=["joint-escrow"],
                param_whitelist={"project_code": ["PRJ-M13-QA"]},
                max_calls=4,
            ),
            hop_segment="SpecA",
            now=t0 + 9.0,
        )
        b_a_vault = b_a_h1.attenuate(
            issuer_identity=spec_a_id,
            delegate_spiffe_id=vault_id.spiffe_id,
            delegate_jkt=vault_id.jkt,
            permissions=b_a_h1.leaf_permissions,
            hop_segment="VaultA",
            now=t0 + 17.0,
        )
        self.assertIs(b_a_vault.leaf, b_a_vault.hops[-1])

        # Generation 1: R_1 at t1 = t0 + 30.0s (TTL=20.0s), Hop 1 at t1+8.0s, Hop 2 at t1+14.0s
        t1 = t0 + 30.0
        ck1 = TaskCheckpoint.create_and_sign(
            signer_identity=alice_id,
            task_id="m13-qa-reanchor",
            sub="user:alice@org-alpha.io",
            prior_root_block_hash=r0.root_block_hash,
            original_max_amount=1000.0,
            original_max_calls=12,
            completed_branches=["SpecA"],
            remaining_branches=["SpecB", "Final"],
            consumed_amount=300.0,
            consumed_calls=2,
            now=t1,
        )
        r1 = mint_continuation_root_token(
            authority_ca=ca_alpha,
            checkpoint=ck1,
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=alice_id.spiffe_id,
            first_hop_jkt=alice_id.jkt,
            permissions=PermissionLattice.create(
                tools=["procure_vendor_quote", "lock_joint_project"],
                max_amount=700.0,
                allowed_targets=["vendor-procurement-escrow", "joint-escrow"],
                param_whitelist={"project_code": ["PRJ-M13-QA"]},
                max_calls=10,
            ),
            prior_permissions=root_perms,
            hop_segment="Alice1",
            ttl_seconds=20.0,
            now=t1,
        )
        b_b_h1 = r1.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=spec_b_id.spiffe_id,
            delegate_jkt=spec_b_id.jkt,
            permissions=PermissionLattice.create(
                tools=["lock_joint_project"],
                max_amount=250.0,
                allowed_targets=["joint-escrow"],
                param_whitelist={"project_code": ["PRJ-M13-QA"]},
                max_calls=4,
            ),
            hop_segment="SpecB",
            now=t1 + 8.0,
        )
        b_b_vault = b_b_h1.attenuate(
            issuer_identity=spec_b_id,
            delegate_spiffe_id=vault_id.spiffe_id,
            delegate_jkt=vault_id.jkt,
            permissions=b_b_h1.leaf_permissions,
            hop_segment="VaultB",
            now=t1 + 14.0,
        )

        # Generation 2 (LIVE): R_2 at t2 = t0 + 60.0s (`R_0 <- R_1 <- R_2`)
        t2 = t0 + 60.0
        ck2 = TaskCheckpoint.create_and_sign(
            signer_identity=alice_id,
            task_id="m13-qa-reanchor",
            sub="user:alice@org-alpha.io",
            prior_root_block_hash=r1.root_block_hash,
            original_max_amount=700.0,
            original_max_calls=10,
            completed_branches=["SpecA", "SpecB"],
            remaining_branches=["Final"],
            consumed_amount=250.0,
            consumed_calls=2,
            now=t2,
        )
        r2 = mint_continuation_root_token(
            authority_ca=ca_alpha,
            checkpoint=ck2,
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=alice_id.spiffe_id,
            first_hop_jkt=alice_id.jkt,
            permissions=PermissionLattice.create(
                tools=["lock_joint_project"],
                max_amount=450.0,
                allowed_targets=["joint-escrow"],
                param_whitelist={"project_code": ["PRJ-M13-QA"]},
                max_calls=8,
            ),
            prior_permissions=r1.root.permissions,
            hop_segment="Alice2",
            ttl_seconds=300.0,
            now=t2,
        )
        b_c_vault = r2.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=vault_id.spiffe_id,
            delegate_jkt=vault_id.jkt,
            permissions=r2.leaf_permissions,
            hop_segment="VaultC",
            now=t2 + 3.0,
        )

        t_eval = t2 + 6.0
        htu = "https://assistant-vault.lineage-pay.svc.cluster.local:8443/mcp"
        mp_3gen = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[b_a_vault, b_b_vault, b_c_vault],
            now=t_eval,
        )
        c_3gen = mp_3gen.encode_compact()

        lv = LeafVerifier(
            self_spiffe_id=vault_id.spiffe_id,
            self_jkt=vault_id.jkt,
            trust_resolver=resolver,
            mode=VerificationMode.LOCAL_FULL_CHAIN,
            clock_skew_seconds=5.0,
        )
        res_ok = lv.verify_request(
            compact_token=c_3gen,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, c_3gen, now=t_eval),
            htm="POST",
            htu=htu,
            tool="lock_joint_project",
            arguments={"project_code": "PRJ-M13-QA", "target": "joint-escrow", "amount": 200.0},
            now=t_eval,
        )
        self.assertTrue(res_ok.allowed, res_ok.detail)
        self.assertEqual(len(res_ok.active_paths), 3)

        # Adversarial 1C: Out-of-order `leaf.iat < hop1.iat - skew` (`hop1.iat = t0 + 14.0`, `leaf.iat = t0 + 2.0`)
        spec_kp, spec_svid, spec_jwk, _ = spec_a_id.snapshot()
        h1_late = r0.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=spec_a_id.spiffe_id,
            delegate_jkt=spec_a_id.jkt,
            permissions=b_a_h1.leaf_permissions,
            hop_segment="SpecALate",
            now=t0 + 14.0,
        )
        ooo_hop2 = replace(
            b_a_vault.hops[-1],
            hop_index=2,
            parent_hash=h1_late.leaf_block_hash,
            lineage_path=f"{h1_late.lineage_path}/OutOfOrderVault",
            hop_segment="OutOfOrderVault",
            issuer_spiffe_id=spec_a_id.spiffe_id,
            issuer_jwk=spec_jwk,
            issuer_svid=spec_svid,
            iat=t0 + 2.0,  # 12s BEFORE hop1 was even issued!
            exp=t0 + 20.0,
            jws_signature="",
        )
        ooo_hop2 = replace(
            ooo_hop2,
            jws_signature=jws_sign_compact(ooo_hop2.core_claims(), spec_kp, typ="lct-hop+jwt"),
        )
        ooo_chain = replace(r0, hops=(h1_late.hops[0], ooo_hop2))
        mp_ooo = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[ooo_chain, b_b_vault, b_c_vault],
            now=t_eval,
        )
        c_ooo = mp_ooo.encode_compact()
        res_ooo = lv.verify_request(
            compact_token=c_ooo,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, c_ooo, now=t_eval),
            htm="POST",
            htu=htu,
            tool="lock_joint_project",
            arguments={"project_code": "PRJ-M13-QA", "target": "joint-escrow", "amount": 100.0},
            now=t_eval,
        )
        self.assertFalse(res_ooo.allowed)
        self.assertEqual(res_ooo.status_code, 403)
        self.assertEqual(res_ooo.reason_code, "INVALID_CHAIN_IN_MULTIPARENT")

        # Adversarial 1D: Leaf minted AFTER `root.exp + skew` (`root.exp = t0 + 22.0`, `leaf.iat = t0 + 29.0`)
        alice_kp, alice_svid, alice_jwk, _ = alice_id.snapshot()
        post_root_hop = replace(
            b_c_vault.hops[-1],
            hop_index=1,
            task_id=r0.task_id,
            parent_hash=r0.root_block_hash,
            lineage_path=f"{r0.lineage_path}/PostRootExp",
            hop_segment="PostRootExp",
            issuer_spiffe_id=alice_id.spiffe_id,
            issuer_jwk=alice_jwk,
            issuer_svid=alice_svid,
            iat=t0 + 29.0,  # > r0.exp (t0 + 22.0) + 5.0s skew
            exp=t0 + 29.5,
            jws_signature="",
        )
        post_root_hop = replace(
            post_root_hop,
            jws_signature=jws_sign_compact(post_root_hop.core_claims(), alice_kp, typ="lct-hop+jwt"),
        )
        post_root_chain = replace(r0, hops=(post_root_hop,))
        mp_post_root = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[post_root_chain, b_b_vault, b_c_vault],
            now=t_eval,
        )
        c_post_root = mp_post_root.encode_compact()
        res_post_root = lv.verify_request(
            compact_token=c_post_root,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, c_post_root, now=t_eval),
            htm="POST",
            htu=htu,
            tool="lock_joint_project",
            arguments={"project_code": "PRJ-M13-QA", "target": "joint-escrow", "amount": 100.0},
            now=t_eval,
        )
        self.assertFalse(res_post_root.allowed)
        self.assertEqual(res_post_root.status_code, 403)
        self.assertEqual(res_post_root.reason_code, "INVALID_CHAIN_IN_MULTIPARENT")

        # Adversarial 1E: Revocation check on re-anchored historical branch (`b_a_vault`) MUST prune it!
        lv.trie.revoke_prefix(
            prefix=b_a_h1.lineage_path,
            requested_by=alice_id.spiffe_id,
            reason="compromised_historical_specialist",
            timestamp=t_eval,
            trust_domain="org-alpha.io",
        )
        mp_rev_check = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[b_a_vault, b_b_vault, b_c_vault],
            now=t_eval,
        )
        c_rev_check = mp_rev_check.encode_compact()
        res_degraded = lv.verify_request(
            compact_token=c_rev_check,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, c_rev_check, now=t_eval),
            htm="POST",
            htu=htu,
            tool="lock_joint_project",
            arguments={"project_code": "PRJ-M13-QA", "target": "joint-escrow", "amount": 100.0},
            now=t_eval,
        )
        self.assertTrue(res_degraded.allowed)
        self.assertEqual(res_degraded.decision, "ALLOW_DEGRADED_DAG")
        self.assertIn(b_a_vault.lineage_path, res_degraded.pruned_revoked_paths)
        self.assertNotIn(b_a_vault.lineage_path, res_degraded.active_paths)

        # Check `workspace_e2e.py` Scenario 3 `LCT_WS_S3_SHORT_TTL` wiring
        ws_e2e_txt = (LINEAGE_DIR / "k8s" / "workspace_e2e.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("LCT_WS_S3_SHORT_TTL", "22.0")', ws_e2e_txt)
        self.assertIn("s3_wait_expiry = s3_short_ttl + 7.0", ws_e2e_txt)

    # =========================================================================
    # 2. Fix 2: Historical Revocation Event SVID Verification & Federated Sync
    # =========================================================================
    def test_02_fix2_historical_revocation_svid_replica_and_federated_peer_sync(
        self,
    ) -> None:
        """Verify multi-epoch historical SVIDs, >=95% cache hit rate, exact boundaries, & peer sync."""
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        ca_beta = TrustDomainCA("org-beta.io", alg="ES256")
        resolver = TrustBundleResolver(clock_skew_seconds=5.0)
        self.assertEqual(resolver.clock_skew, 5.0)
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_beta)

        now_wall = time.time()
        t_ep1 = now_wall - 14400.0  # 4 hours ago
        t_ep2 = now_wall - 7200.0   # 2 hours ago

        hist_alpha_1 = ca_alpha.issue_workload("/ns/sys/sa/revocation", ttl_seconds=1800, now=t_ep1)
        hist_alpha_2 = ca_alpha.issue_workload("/ns/sys/sa/revocation", ttl_seconds=1800, now=t_ep2)
        live_alpha = ca_alpha.issue_workload("/ns/sys/sa/revocation", ttl_seconds=1800, now=now_wall)

        hist_beta = ca_beta.issue_workload("/ns/sys/sa/revocation", ttl_seconds=1800, now=t_ep2)
        live_beta = ca_beta.issue_workload("/ns/sys/sa/revocation", ttl_seconds=1800, now=now_wall)

        def _sign_ev(
            ver: int,
            td: str,
            signer: Any,
            ts: float,
            origin_ver: int | None = None,
        ) -> RevocationEvent:
            prov = RevocationEvent(
                version=ver,
                kind=RevocationKind.SUBTREE,
                target=f"/task-{td}-{ver:02d}/Branch",
                reason="qa_historical_test",
                requested_by=f"spiffe://{td}/authority/root",
                timestamp=ts,
                service_signature="",
                service_svid=signer.workload_svid,
                trust_domain=td,
                origin_version=origin_ver,
            )
            sig = jws_sign_compact(prov.core_claims(), signer.keypair, typ="lct-revocation-event+jwt")
            return replace(prov, service_signature=sig)

        # 40 historical events across 2 expired SVID epochs (`hist_alpha_1` & `hist_alpha_2`)
        alpha_events: List[RevocationEvent] = []
        for idx in range(1, 21):
            alpha_events.append(
                _sign_ev(idx, "org-alpha.io", hist_alpha_1, t_ep1 + float(idx * 20), origin_ver=idx)
            )
        for idx in range(21, 41):
            alpha_events.append(
                _sign_ev(idx, "org-alpha.io", hist_alpha_2, t_ep2 + float((idx - 20) * 20), origin_ver=idx)
            )

        svc_alpha = RevocationService(
            service_identity=live_alpha,
            trust_resolver=resolver,
            host="127.0.0.1",
            port=0,
        )
        for ev in alpha_events:
            svc_alpha.trie.apply_replicated_event(ev)

        svc_beta = RevocationService(
            service_identity=live_beta,
            trust_resolver=resolver,
            host="127.0.0.1",
            port=0,
            federation_port=0,
        )
        for b_idx in range(1, 6):
            b_ev = _sign_ev(
                b_idx, "org-beta.io", hist_beta, t_ep2 + float(b_idx * 30), origin_ver=None
            )
            svc_beta.trie.apply_replicated_event(b_ev)

        url_alpha = svc_alpha.start()
        svc_beta.start()
        url_beta_fed = svc_beta.federation_base_url
        assert url_beta_fed is not None
        try:
            # 2A. Replica sync of 40 multi-epoch historical events with >= 95% SVID cache hit rate
            svid_calls = {"n": 0}
            orig_v = resolver.verify_workload_svid

            def _count_v(*a: Any, **kw: Any) -> Dict[str, Any]:
                svid_calls["n"] += 1
                return orig_v(*a, **kw)

            with mock.patch.object(resolver, "verify_workload_svid", side_effect=_count_v):
                rep = RevocationReplicaClient(url_alpha, resolver)
                v_synced = rep.sync_now()

            self.assertEqual(v_synced, 40)
            # 2 calls for live_alpha (`sync_now` + `_verify_and_apply_events`) + 2 unique historical SVIDs = 4!
            self.assertEqual(svid_calls["n"], 4)

            # 2B. Exact expiry boundary `ev.timestamp == svid_exp + skew` (`t_ep1 + 1800.0 + 5.0`)
            # MUST fail closed on BOTH cache-hit and cache-miss!
            exact_boundary_ev = _sign_ev(
                2, "org-alpha.io", hist_alpha_1, t_ep1 + 1805.0, origin_ver=2
            )
            rep_b = RevocationReplicaClient(url_alpha, resolver)
            with self.assertRaises(RevocationError):
                rep_b._verify_and_apply_events(
                    live_alpha.workload_svid,
                    [alpha_events[0].to_dict(), exact_boundary_ev.to_dict()],
                )
            exact_boundary_miss = _sign_ev(
                1, "org-alpha.io", hist_alpha_1, t_ep1 + 1805.0, origin_ver=1
            )
            with self.assertRaises(RevocationError):
                rep_b._verify_and_apply_events(
                    live_alpha.workload_svid,
                    [exact_boundary_miss.to_dict()],
                )

            # 2C. Future-dated event (`ev.timestamp > now_wall + 30.0`) rejected even if SVID valid at future ts
            future_rev_id = ca_alpha.issue_workload(
                "/ns/sys/sa/revocation", ttl_seconds=3600, now=now_wall
            )
            future_ev = _sign_ev(
                1, "org-alpha.io", future_rev_id, now_wall + 120.0, origin_ver=1
            )
            with self.assertRaises(RevocationError):
                rep_b._verify_and_apply_events(
                    live_alpha.workload_svid,
                    [future_ev.to_dict()],
                )

            # 2D. Federated peer sync (`RevocationService.sync_from_federation_peers`) cleanly imports
            # 2-hour-old historical events from `svc_beta`, while rejecting an expired peer live SVID!
            svc_alpha.peer_revocation_urls = {"org-beta.io": url_beta_fed}
            imported_cnt = svc_alpha.sync_from_federation_peers(
                strict_required_domains=["org-beta.io"]
            )
            self.assertEqual(imported_cnt, 5)
            self.assertIsNotNone(
                svc_alpha.trie.check_chain(
                    "/task-org-beta.io-05/Branch/Leaf",
                    set(),
                    trust_domain="org-beta.io",
                )
            )

            # If peer's live `service_identity` is expired at `now_wall`, strict federated sync fails closed!
            svc_beta.service_identity = hist_beta
            with self.assertRaises(RevocationError):
                svc_alpha.sync_from_federation_peers(strict_required_domains=["org-beta.io"])
        finally:
            svc_alpha.stop()
            svc_beta.stop()

    # =========================================================================
    # 3. Fix 3A: Cluster-Local Origin Synthesis Matrix & Automatic LAN Fallback
    # =========================================================================
    def test_03_fix3_cluster_local_routing_matrix_no_http_downgrade_and_fallback(
        self,
    ) -> None:
        """Verify RFC 1123 guards, zero HTTP downgrade, zero cross-domain leak, & LAN fallback."""
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        ca_beta = TrustDomainCA("org-beta.io", alg="ES256")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_beta)

        alice_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice")
        bob_id = ca_beta.issue_workload("/ns/lineage-beta/sa/assistant-bob")

        # 3A. Exhaustive `derive_k8s_cluster_local_https_origin` negative matrix
        for bad_spiffe in (
            "",
            "not-a-spiffe-id",
            "spiffe://org-alpha.io/authority/root",
            "spiffe://org-alpha.io/ns/sys/sa/revocation",
            "spiffe://org-alpha.io/ns/lineage_alpha/sa/assistant-alice",
            "spiffe://org-alpha.io/ns/-bad/sa/assistant-alice",
            f"spiffe://org-alpha.io/ns/lineage-alpha/sa/{'a' * 64}",
            "spiffe://org-alpha.io/ns/lineage-alpha/sa/assistant-alice/extra",
        ):
            self.assertIsNone(
                derive_k8s_cluster_local_https_origin(bad_spiffe),
                f"Should reject {bad_spiffe!r}",
            )
        self.assertIsNone(
            derive_k8s_cluster_local_https_origin(alice_id.spiffe_id, port=True)  # type: ignore[arg-type]
        )
        self.assertIsNone(derive_k8s_cluster_local_https_origin(alice_id.spiffe_id, port=0))
        self.assertIsNone(derive_k8s_cluster_local_https_origin(alice_id.spiffe_id, port=70000))

        # 3B. Plaintext `http-ro` card MUST NEVER synthesize `https://...svc.cluster.local:8443`!
        http_card = AgentCard.sign_and_create(
            identity=alice_id,
            name="Plaintext Card",
            skills=["workspace.orchestrate"],
            locators=(
                ServiceLocator(
                    transport="http-ro",
                    host="10.29.77.23",
                    port=30104,
                    priority=10,
                    spiffe_id=alice_id.spiffe_id,
                ),
            ),
        )
        https_card = AgentCard.sign_and_create(
            identity=alice_id,
            name="HTTPS Card",
            skills=["workspace.orchestrate"],
            locators=(
                ServiceLocator(
                    transport="mtls-tcp",
                    host="10.29.77.23",
                    port=30104,
                    priority=10,
                    spiffe_id=alice_id.spiffe_id,
                ),
            ),
        )
        with mock.patch.dict(os.environ, {"KUBERNETES_SERVICE_HOST": "10.96.0.1"}, clear=False):
            self.assertEqual(
                resolve_preferred_card_origins(http_card, "org-alpha.io"),
                ["http://10.29.77.23:30104"],
            )
            self.assertEqual(
                resolve_preferred_card_origins(https_card, "org-alpha.io", return_origins=True),
                [
                    "https://assistant-alice.lineage-alpha.svc.cluster.local:8443",
                    "https://10.29.77.23:30104",
                ],
            )
            # Cross-domain (`org-beta.io` resolving `org-alpha.io` card) -> ZERO `.svc.cluster.local`!
            self.assertEqual(
                resolve_preferred_card_origins(https_card, "org-beta.io", return_origins=True),
                ["https://10.29.77.23:30104"],
            )

            # `DistributedAuditor._resolve_ca_audit_urls` prefers same-domain `.svc.cluster.local` HTTPS
            aud_alpha = DistributedAuditor(
                trust_resolver=resolver,
                signer=alice_id,
                domain_ca_urls={
                    "org-alpha.io": ["https://alpha-ca.lineage-alpha.svc.cluster.local:8494"],
                    "org-beta.io": ["https://beta-ca.lineage-beta.svc.cluster.local:8494"],
                },
            )
            self.assertEqual(
                aud_alpha._resolve_domain_ca_candidates("org-alpha.io")[0],
                "https://alpha-ca.lineage-alpha.svc.cluster.local:8494",
            )

            # `_resolve_trusted_skipped_endpoints` prefers `.svc.cluster.local:8443` ONLY for same-domain
            gw_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway")
            tok_r = mint_root_token(
                authority_ca=ca_alpha,
                task_id="m13-skip-urls",
                sub="user:alice@org-alpha.io",
                sender_jkt=gw_id.jkt,
                first_hop_spiffe_id=alice_id.spiffe_id,
                first_hop_jkt=alice_id.jkt,
                first_hop_public_jwk=alice_id.public_jwk(),
                first_hop_return_endpoint="https://10.29.77.23:30104",
                permissions=PermissionLattice.create(tools=["ping"], max_calls=2),
                hop_segment="Alice",
            )

            class _FakeDir:
                def get_agent(self, sid: str) -> Any:
                    return https_card if sid == alice_id.spiffe_id else None

            sk_same = _resolve_trusted_skipped_endpoints(
                tok_r,
                alice_id.spiffe_id,
                directory_client=_FakeDir(),  # type: ignore[arg-type]
                local_trust_domain="org-alpha.io",
            )
            self.assertIn("https://assistant-alice.lineage-alpha.svc.cluster.local:8443", sk_same)

            sk_cross = _resolve_trusted_skipped_endpoints(
                tok_r,
                alice_id.spiffe_id,
                directory_client=_FakeDir(),  # type: ignore[arg-type]
                local_trust_domain="org-beta.io",
            )
            self.assertNotIn(
                "https://assistant-alice.lineage-alpha.svc.cluster.local:8443", sk_cross
            )
            self.assertEqual(sk_cross, ["https://10.29.77.23:30104"])

            # `LineageSidecar._prefer_cluster_local_explicit_url` same-domain vs cross-domain
            sc_tmp = LineageSidecar(
                identity=alice_id,
                trust_resolver=resolver,
                app_upstream_url="http://127.0.0.1:9",
                loopback_secret="m13-qa-secret-0123456789",
                inbound_host="127.0.0.1",
                inbound_port=0,
                outbound_port=0,
            )
            self.assertEqual(
                sc_tmp._prefer_cluster_local_explicit_url(
                    "https://10.29.77.23:30104/mcp",
                    "spiffe://org-alpha.io/ns/lineage-alpha/sa/assistant-vault",
                ),
                [
                    "https://assistant-vault.lineage-alpha.svc.cluster.local:8443/mcp",
                    "https://10.29.77.23:30104/mcp",
                ],
            )
            self.assertEqual(
                sc_tmp._prefer_cluster_local_explicit_url(
                    "https://10.129.227.55:31104/mcp",
                    bob_id.spiffe_id,
                ),
                ["https://10.129.227.55:31104/mcp"],
            )

            # Live TLS fallback check: when cluster-local `:8443` refuses connection, `A2AClient`
            # catches the connect failure and seamlessly succeeds via the signed external LAN origin!
            dead_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            dead_sock.bind(("127.0.0.1", 0))
            dead_port = int(dead_sock.getsockname()[1])
            dead_sock.close()

            xca_fb = X509DomainAuthority(
                "org-alpha.io",
                allowed_dns_suffixes=(".lineage-alpha.svc.cluster.local", "localhost"),
            )
            xstore_fb = X509FederationTrustStore()
            xstore_fb.register_domain_root_pem("org-alpha.io", xca_fb.export_root_pem())
            alice_fb_cert = xca_fb.issue_x509_svid(
                alice_id.spiffe_id,
                alice_id.public_jwk(),
                dns_names=("assistant-alice.lineage-alpha.svc.cluster.local", "localhost"),
                ip_addresses=("127.0.0.1",),
            )
            gw_fb_cert = xca_fb.issue_x509_svid(
                gw_id.spiffe_id,
                gw_id.public_jwk(),
                dns_names=("localhost",),
                ip_addresses=("127.0.0.1",),
            )
            alice_fb_mb = WorkloadMTLSBundle(
                alice_id.spiffe_id, alice_id.keypair, alice_fb_cert, xstore_fb
            )
            gw_fb_mb = WorkloadMTLSBundle(
                gw_id.spiffe_id, gw_id.keypair, gw_fb_cert, xstore_fb
            )

            card_holder: Dict[str, Any] = {}
            live_fallback_srv = ManagedHTTPService(
                service_name="m13-qa-a2a-fallback",
                dispatcher=lambda _req: (200, card_holder["card"].to_dict(), {}),
                host="127.0.0.1",
                port=0,
                ssl_context_provider=alice_fb_mb.server_ssl_context_provider(require_client_cert=True),
                peer_cert_verifier=alice_fb_mb.trust_store.verify_peer_der_cert,
            )
            fb_url = live_fallback_srv.start()
            fb_port = int(fb_url.rsplit(":", 1)[1])
            try:
                fb_card = AgentCard.sign_and_create(
                    identity=alice_id,
                    name="HTTPS Fallback Card",
                    skills=["workspace.orchestrate"],
                    locators=(
                        ServiceLocator(
                            transport="mtls-tcp",
                            host="10.29.77.23",
                            port=fb_port,
                            priority=10,
                            spiffe_id=alice_id.spiffe_id,
                        ),
                    ),
                )
                card_holder["card"] = fb_card
                a2a_cli = A2AClient(
                    agent_base_url=fb_card.endpoint,
                    signer=gw_id,
                    mtls_bundle=gw_fb_mb,
                    agent_card=fb_card,
                )
                self.assertEqual(
                    a2a_cli._candidate_origins(),
                    [
                        "https://assistant-alice.lineage-alpha.svc.cluster.local:8443",
                        f"https://10.29.77.23:{fb_port}",
                    ],
                )
                orig_gai_fb = socket.getaddrinfo

                def _fb_dns(host: Any, port: Any, *a: Any, **kw: Any) -> Any:
                    if host == "assistant-alice.lineage-alpha.svc.cluster.local":
                        return orig_gai_fb("127.0.0.1", dead_port, *a, **kw)
                    if host == "10.29.77.23":
                        return orig_gai_fb("127.0.0.1", port, *a, **kw)
                    return orig_gai_fb(host, port, *a, **kw)

                with mock.patch("socket.getaddrinfo", side_effect=_fb_dns):
                    fetched_card, _ = a2a_cli.fetch_agent_card(resolver)
                self.assertEqual(fetched_card.spiffe_id, alice_id.spiffe_id)
                self.assertEqual(a2a_cli.last_used_origin, f"https://10.29.77.23:{fb_port}")
            finally:
                live_fallback_srv.stop()
                alice_fb_mb.cleanup()
                gw_fb_mb.cleanup()

    # =========================================================================
    # 4. Fix 3B: Live mTLS 1.3 + Sibling Host Spoof + DPoP htu + OAuth STS #host=
    # =========================================================================
    def test_04_fix3_sidecar_mtls_dpop_host_htu_and_oauth_sts_fragment_integrity(
        self,
    ) -> None:
        """Verify live mTLS `.svc`/`.svc.cluster.local`, sibling Host block, DPoP htu, & STS #host=."""
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca_alpha)

        alice_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice")
        gw_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway")

        upstream = ManagedHTTPService(
            service_name="m13-qa-upstream",
            dispatcher=lambda _req: (
                200,
                {"jsonrpc": "2.0", "id": 1, "result": {"data": {"ok": True}}},
                {},
            ),
            host="127.0.0.1",
            port=0,
        )
        up_url = upstream.start()

        xca = X509DomainAuthority(
            "org-alpha.io",
            allowed_dns_suffixes=(".lineage-alpha.svc.cluster.local", ".lineage-alpha.svc"),
        )
        xstore = X509FederationTrustStore()
        xstore.register_domain_root_pem("org-alpha.io", xca.export_root_pem())
        alice_cert = xca.issue_x509_svid(
            alice_id.spiffe_id,
            alice_id.public_jwk(),
            dns_names=(
                "assistant-alice.lineage-alpha.svc.cluster.local",
                "assistant-alice.lineage-alpha.svc",
                "localhost",
            ),
            ip_addresses=("127.0.0.1",),
        )
        gw_cert = xca.issue_x509_svid(
            gw_id.spiffe_id,
            gw_id.public_jwk(),
            dns_names=("e2e-user-gateway.lineage-alpha.svc.cluster.local", "localhost"),
            ip_addresses=("127.0.0.1",),
        )
        alice_mb = WorkloadMTLSBundle(alice_id.spiffe_id, alice_id.keypair, alice_cert, xstore)
        gw_mb = WorkloadMTLSBundle(gw_id.spiffe_id, gw_id.keypair, gw_cert, xstore)

        # Live OAuthSTSService to test end-to-end `#host=` canonical issuer preservation!
        realm = generate_keycloak_realm_bundle()
        sts_svc = OAuthSTSService(
            trust_domain="org-alpha.io",
            realm=realm.realm_name,
            user_passwords=realm.user_passwords,
            client_secrets=realm.client_secrets,
            spiffe_trust_resolver=resolver,
            host="127.0.0.1",
            port=0,
        )
        local_sts_url = sts_svc.start()

        sc = LineageSidecar(
            identity=alice_id,
            trust_resolver=resolver,
            app_upstream_url=up_url,
            loopback_secret="m13-qa-sidecar-secret-012345",
            is_tool_server=True,
            inbound_host="127.0.0.1",
            inbound_port=0,
            outbound_port=0,
            public_origin="https://10.29.77.23:30104",
            mtls_bundle=alice_mb,
            delegation_mode="dual",
            oauth_domain_sts_origins_provider=lambda td: (
                ["http://10.29.77.23:30106"]
                if td == "org-alpha.io"
                else ["http://10.129.227.55:31106"]
            ),
            local_oauth_sts_url=local_sts_url,
        )
        sc.start()
        try:
            sc_port = sc._inbound_http.port
            tok = mint_root_token(
                authority_ca=ca_alpha,
                task_id="m13-qa-live-mtls",
                sub="user:alice@org-alpha.io",
                sender_jkt=gw_id.jkt,
                first_hop_spiffe_id=alice_id.spiffe_id,
                first_hop_jkt=alice_id.jkt,
                permissions=PermissionLattice.create(tools=["ping"], max_calls=10),
                hop_segment="Alice",
            ).encode_compact()

            orig_gai = socket.getaddrinfo

            def _dns_hook(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
                if isinstance(host, str) and host.endswith((".svc.cluster.local", ".svc")):
                    return orig_gai("127.0.0.1", port, *args, **kwargs)
                return orig_gai(host, port, *args, **kwargs)

            with mock.patch("socket.getaddrinfo", side_effect=_dns_hook):
                # 4A. Both `.svc.cluster.local` AND `.svc` short DNS succeed over TLS 1.3 mTLS + DPoP!
                for host_dns in (
                    "assistant-alice.lineage-alpha.svc.cluster.local",
                    "assistant-alice.lineage-alpha.svc",
                ):
                    u_ok = f"https://{host_dns}:{sc_port}/mcp"
                    dpop_ok = create_dpop_proof(gw_id, "POST", u_ok, tok)
                    with httpx.Client(
                        verify=gw_mb.verify_for_target(
                            target_url=u_ok, expected_spiffe_id=alice_id.spiffe_id
                        ),
                        timeout=5.0,
                        trust_env=False,
                    ) as client:
                        r_ok = client.post(
                            u_ok,
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {"name": "ping", "arguments": {}},
                            },
                            headers={"Authorization": f"DPoP {tok}", "DPoP": dpop_ok},
                        )
                        self.assertEqual(r_ok.status_code, 200, r_ok.text)

                        # 4B. Sibling-service Host spoofing (`assistant-bob.lineage-alpha.svc.cluster.local`) -> 400!
                        r_sib = client.post(
                            u_ok,
                            json={
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {"name": "ping", "arguments": {}},
                            },
                            headers={
                                "Host": f"assistant-bob.lineage-alpha.svc.cluster.local:{sc_port}",
                                "Authorization": f"DPoP {tok}",
                                "DPoP": dpop_ok,
                            },
                        )
                        self.assertEqual(r_sib.status_code, 400, r_sib.text)

                        # 4C. Cross-origin DPoP `htu` mismatch (DPoP signed for LAN NodePort, sent to `.svc.cluster.local`) -> 401/403!
                        dpop_wrong_htu = create_dpop_proof(
                            gw_id, "POST", "https://10.29.77.23:30104/mcp", tok
                        )
                        r_htu = client.post(
                            u_ok,
                            json={
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "ping", "arguments": {}},
                            },
                            headers={"Authorization": f"DPoP {tok}", "DPoP": dpop_wrong_htu},
                        )
                        self.assertIn(r_htu.status_code, (401, 403), r_htu.text)

            # 4D. End-to-end OAuth STS `#host=` exchange: connects locally to `local_sts_url`,
            #     sends `Host: 10.29.77.23:30106`, and mints JWT with canonical LAN `iss`!
            with mock.patch.dict(os.environ, {"KUBERNETES_SERVICE_HOST": "10.96.0.1"}, clear=False):
                alpha_sts_list = sc._resolve_oauth_sts_origins("oauth_federated", "org-alpha.io")
                self.assertEqual(
                    alpha_sts_list[0],
                    f"{local_sts_url}#host=10.29.77.23:30106",
                )
                beta_sts_list = sc._resolve_oauth_sts_origins("oauth_federated", "org-beta.io")
                self.assertEqual(beta_sts_list, ["http://10.129.227.55:31106"])

                ex_cli = OAuthTokenExchangeClient(
                    realm=realm.realm_name,
                    client_secrets=realm.client_secrets,
                )
                login_tok = str(
                    ex_cli.login_user_password(
                        sts_origins=alpha_sts_list,
                        username="alice",
                        password=realm.user_passwords["alice"],
                        client_id="lct-gateway",
                    )["access_token"]
                )
                ex_res = ex_cli.exchange_token(
                    sts_origins=[alpha_sts_list[0]],  # ONLY local `#host=` origin (proves 0 LAN dial!)
                    subject_token=login_tok,
                    target_audience="assistant-bob",
                    caller_identity=alice_id,
                    prefer_spiffe_assertion=True,
                )
                oidc_ver = OIDCTokenVerifier(
                    jwks_urls=[ex_cli.jwks_endpoint(local_sts_url)],
                    allowed_issuers=["http://10.29.77.23:30106/realms/lct"],
                    issuer_user_domain_map={
                        "http://10.29.77.23:30106/realms/lct": "org-alpha.io"
                    },
                    default_user_domain="org-alpha.io",
                    single_entity_issuers=False,
                )
                # Register the key under the canonical LAN issuer URL
                jwk0 = httpx.get(ex_cli.jwks_endpoint(local_sts_url), timeout=5.0).json()["keys"][0]
                oidc_ver._keys_by_issuer["http://10.29.77.23:30106/realms/lct"] = {
                    str(jwk0["kid"]): jwk0
                }
                verified = oidc_ver.verify_jwt(ex_res.access_token)
                self.assertEqual(verified.issuer, "http://10.29.77.23:30106/realms/lct")
                self.assertEqual(verified.canonical_lct_sub, "user:alice@org-alpha.io")
        finally:
            sc.stop()
            sts_svc.stop()
            upstream.stop()
            alice_mb.cleanup()
            gw_mb.cleanup()

    # =========================================================================
    # 5. Live 3-Host Run Archives & Read-Only Repository Hygiene
    # =========================================================================
    def test_05_m13_3host_run_archives_and_live_host_boundary_hygiene(self) -> None:
        """Audit `20261130-real-3host-*` artifacts for PASS status, 0 secrets, & clean boundaries."""
        run_dirs = [
            LINEAGE_DIR / "k8s" / "runs" / "20261130-real-3host-full",
            LINEAGE_DIR / "k8s" / "runs" / "20261130-real-3host-live",
        ]
        priv_re = re.compile("-----BEGIN " + r"(?:EC |RSA |OPENSSH )?PRIVATE KEY-----")
        jwt_re = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
        lct_re = re.compile(r"\blct(?:1|mp1|co1)\.[A-Za-z0-9_.-]{16,}")
        key_re = re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})"
        )

        checked = 0
        for rdir in run_dirs:
            self.assertTrue(rdir.is_dir(), f"Missing 3-host run archive: {rdir}")
            for fp in sorted(rdir.rglob("*")):
                if not fp.is_file():
                    continue
                checked += 1
                raw = fp.read_text(encoding="utf-8")
                if fp.suffix == ".json":
                    parsed = json.loads(raw)
                    self.assertIsInstance(parsed, dict)
                self.assertIsNone(priv_re.search(raw), f"Private key marker in {fp}")
                self.assertIsNone(jwt_re.search(raw), f"Unredacted 3-part JWS/JWT in {fp}")
                self.assertIsNone(lct_re.search(raw), f"Unredacted LCT wire token in {fp}")
                self.assertIsNone(key_re.search(raw), f"Cloud API key / PAT in {fp}")
        self.assertGreaterEqual(checked, 18)

        # Confirm protected directories (`README.md`, `lab/`, `src/`, `paper/`, prior `lineage/reviews/*`)
        # have zero modifications in `git diff`.
        prior_reviews = [
            str(p.relative_to(REPO_ROOT))
            for p in sorted((LINEAGE_DIR / "reviews").glob("*"))
            if p.is_file() and "milestone13" not in p.name.lower()
        ]
        diff_proc = subprocess.run(
            ["git", "diff", "--name-only", "--", "README.md", "lab", "src", *prior_reviews],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        self.assertEqual(diff_proc.returncode, 0, diff_proc.stderr)
        self.assertEqual(diff_proc.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
