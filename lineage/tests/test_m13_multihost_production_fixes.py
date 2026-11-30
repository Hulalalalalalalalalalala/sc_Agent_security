"""Milestone 13 Regression Suite: 3-Physical-Machine Production Hotfixes.

Verifies the 3 surgical production fixes discovered during live 3-machine physical
deployment (Mac `10.29.77.23` + Windows A `10.129.227.55` + Windows B `10.29.101.203`):

1. Fix 1 (`policy_verifier.py` + `token.py` + `workspace_e2e.py`):
   Re-anchored historical branch in `MultiParentToken` evaluates signature/SVID/parent
   temporal validity at `exp_ch.leaf.iat` (allowing multi-second CPU LLM hops `> 5s`
   after `exp_ch.root.iat`), while strictly rejecting future-dated leaves, backdated
   leaves preceding `root.iat - clock_skew`, and parent hops already expired at `leaf.iat`.
2. Fix 2 (`revocation/service.py` + `identity/trust_bundle.py`):
   `RevocationReplicaClient._verify_and_apply_events` verifies historical event SVIDs
   at `verify_at = ev.timestamp` with per-batch SVID verification caching (`>95%` cache
   hit rate), enforcing `[svid_iat - skew, svid_exp + skew)` on BOTH cache misses and
   cache hits while keeping top-level live `service_svid` verified against `now_wall`.
3. Fix 3 (`common/locators.py`, `sidecar/proxy.py`, `a2a/rpc.py`, `resilience/coordinator.py`,
   `audit/distributed.py`, `federation/user_gateway.py`, `k8s/e2e_driver.py`):
   Same-domain in-cluster `.svc.cluster.local:8443` priority routing (eliminating
   WSL2/Kind NodePort hairpin timeouts), cluster-local OAuth STS `#host=` priority,
   and `LineageSidecar` inbound `Host` / RFC 9449 DPoP `htu` acceptance for
   `https://<sa>.<ns>.svc.cluster.local:<port>` over mTLS 1.3 + X.509 `NameConstraints`.
"""

from __future__ import annotations

from dataclasses import replace
import os
import socket
import time
import unittest
from typing import Any, Dict, List
from unittest import mock

import httpx

from lineage.a2a import A2AClient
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
from lineage.protocol import (
    MultiParentToken,
    PermissionLattice,
    TaskCheckpoint,
    create_dpop_proof,
    mint_continuation_root_token,
    mint_root_token,
)
from lineage.registry import AgentCard
from lineage.revocation import (
    RevocationError,
    RevocationEvent,
    RevocationKind,
    RevocationReplicaClient,
    RevocationService,
)
from lineage.sidecar.proxy import LineageSidecar
from lineage.verifier import LeafVerifier, VerificationMode


class Milestone13MultihostProductionFixesTests(unittest.TestCase):
    # =========================================================================
    # Fix 1: Re-anchored historical branch timestamp in MultiParentToken
    # =========================================================================
    def test_01_reanchored_branch_leaf_iat_allows_multi_second_hops_and_rejects_forgery(
        self,
    ) -> None:
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        ca_pay = TrustDomainCA("org-payment.io", alg="ES256")
        resolver = TrustBundleResolver(clock_skew_seconds=5.0)
        resolver.register_domain_ca(ca_alpha)
        resolver.register_domain_ca(ca_pay)

        t0 = time.time() - 40.0
        gw_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/e2e-user-gateway", now=t0)
        alice_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice", now=t0)
        fin_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/specialist-finance", now=t0)
        vault_id = ca_pay.issue_workload("/ns/lineage-payment/sa/assistant-vault", now=t0)
        base_perms = PermissionLattice.create(
            tools=["reserve_cloud_budget", "commit_quarterly_settlement"],
            max_amount=1000.0,
            allowed_targets=["cloud-infra-escrow"],
            param_whitelist={"project_code": ["PRJ-M13"]},
            max_calls=8,
        )

        # Initial short-TTL RootBlock R_0 (TTL = 22.0s, matching Scenario 3 production config)
        r0_tok = mint_root_token(
            authority_ca=ca_alpha,
            task_id="task-m13-s3-reanchor",
            sub="user:alice@org-alpha.io",
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=alice_id.spiffe_id,
            first_hop_jkt=alice_id.jkt,
            permissions=base_perms,
            hop_segment="AssistantAlice",
            ttl_seconds=22.0,
            now=t0,
        )

        # Hop 1 at t0 + 8.0s (> 5.0s skew), Hop 2 to vault at t0 + 15.0s (>> 5.0s skew,
        # simulating real CPU qwen2.5:3b tool-calling latency on Windows laptop!)
        branch_a_hop1 = r0_tok.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=fin_id.spiffe_id,
            delegate_jkt=fin_id.jkt,
            permissions=PermissionLattice.create(
                tools=["commit_quarterly_settlement"],
                max_amount=400.0,
                allowed_targets=["cloud-infra-escrow"],
                param_whitelist={"project_code": ["PRJ-M13"]},
                max_calls=3,
            ),
            hop_segment="FinanceBranch",
            now=t0 + 8.0,
        )
        branch_a_vault = branch_a_hop1.attenuate(
            issuer_identity=fin_id,
            delegate_spiffe_id=vault_id.spiffe_id,
            delegate_jkt=vault_id.jkt,
            permissions=branch_a_hop1.leaf_permissions,
            hop_segment="VaultConvergeA",
            now=t0 + 15.0,
        )

        # At t_cont = t0 + 30.0s, R_0 has expired (t0 + 22.0s < t_cont).
        # Alice records signed TaskCheckpoint and mints continuation root R_1.
        t_cont = t0 + 30.0
        ckpt = TaskCheckpoint.create_and_sign(
            signer_identity=alice_id,
            task_id="task-m13-s3-reanchor",
            sub="user:alice@org-alpha.io",
            prior_root_block_hash=r0_tok.root_block_hash,
            original_max_amount=1000.0,
            original_max_calls=8,
            completed_branches=["FinanceBranch"],
            remaining_branches=["InfraBranch"],
            consumed_amount=400.0,
            consumed_calls=2,
            now=t_cont,
        )
        r1_tok = mint_continuation_root_token(
            authority_ca=ca_alpha,
            checkpoint=ckpt,
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=alice_id.spiffe_id,
            first_hop_jkt=alice_id.jkt,
            permissions=PermissionLattice.create(
                tools=["reserve_cloud_budget", "commit_quarterly_settlement"],
                max_amount=600.0,
                allowed_targets=["cloud-infra-escrow"],
                param_whitelist={"project_code": ["PRJ-M13"]},
                max_calls=6,
            ),
            prior_permissions=base_perms,
            hop_segment="AssistantAliceCont",
            ttl_seconds=300.0,
            now=t_cont,
        )
        branch_b_vault = r1_tok.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=vault_id.spiffe_id,
            delegate_jkt=vault_id.jkt,
            permissions=PermissionLattice.create(
                tools=["reserve_cloud_budget", "commit_quarterly_settlement"],
                max_amount=500.0,
                allowed_targets=["cloud-infra-escrow"],
                param_whitelist={"project_code": ["PRJ-M13"]},
                max_calls=4,
            ),
            hop_segment="VaultConvergeB",
            now=t_cont + 2.0,
        )

        t_eval = t_cont + 4.0
        mp_tok = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[branch_a_vault, branch_b_vault],
            now=t_eval,
        )
        compact_mp = mp_tok.encode_compact()
        htu = "https://assistant-vault.lineage-payment.svc.cluster.local:8443/mcp"
        dpop_ok = create_dpop_proof(vault_id, "POST", htu, compact_mp, now=t_eval)

        verifier = LeafVerifier(
            self_spiffe_id=vault_id.spiffe_id,
            self_jkt=vault_id.jkt,
            trust_resolver=resolver,
            mode=VerificationMode.LOCAL_FULL_CHAIN,
            clock_skew_seconds=5.0,
        )
        res_ok = verifier.verify_request(
            compact_token=compact_mp,
            dpop_proof=dpop_ok,
            htm="POST",
            htu=htu,
            tool="commit_quarterly_settlement",
            arguments={"project_code": "PRJ-M13", "amount": 350.0},
            now=t_eval,
        )
        self.assertTrue(res_ok.allowed, res_ok.detail)
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(len(res_ok.active_paths), 2)
        self.assertIn(branch_a_vault.lineage_path, res_ok.active_paths)

        # Adversarial 1A: Forged future-dated leaf on historical re-anchored branch (`leaf.iat > now + skew`)
        future_leaf_ts = t_eval + 25.0
        r0_long_for_forge = mint_root_token(
            authority_ca=ca_alpha,
            task_id="task-m13-s3-reanchor",
            sub="user:alice@org-alpha.io",
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=alice_id.spiffe_id,
            first_hop_jkt=alice_id.jkt,
            permissions=base_perms,
            hop_segment="AssistantAlice",
            ttl_seconds=15.0,
            now=t0,
        )
        # Re-sign a leaf hop whose iat is forged in the future while R_0 itself is expired at t_eval
        iss_kp, iss_svid, iss_jwk, _ = alice_id.snapshot()
        forged_future_hop = replace(
            branch_a_vault.hops[-1],
            hop_index=1,
            parent_hash=r0_long_for_forge.root_block_hash,
            lineage_path=f"{r0_long_for_forge.lineage_path}/ForgedFutureHop",
            hop_segment="ForgedFutureHop",
            issuer_spiffe_id=alice_id.spiffe_id,
            issuer_jwk=iss_jwk,
            issuer_svid=iss_svid,
            iat=future_leaf_ts,
            exp=future_leaf_ts + 60.0,
            jws_signature="",
        )
        forged_sig = jws_sign_compact(
            forged_future_hop.core_claims(), iss_kp, typ="lct-hop+jwt"
        )
        forged_future_hop = replace(forged_future_hop, jws_signature=forged_sig)
        forged_chain = replace(r0_long_for_forge, hops=(forged_future_hop,))
        ckpt_f = TaskCheckpoint.create_and_sign(
            signer_identity=alice_id,
            task_id="task-m13-s3-reanchor",
            sub="user:alice@org-alpha.io",
            prior_root_block_hash=r0_long_for_forge.root_block_hash,
            original_max_amount=1000.0,
            original_max_calls=8,
            consumed_amount=100.0,
            consumed_calls=1,
            now=t_cont,
        )
        r1_for_forge = mint_continuation_root_token(
            authority_ca=ca_alpha,
            checkpoint=ckpt_f,
            sender_jkt=gw_id.jkt,
            first_hop_spiffe_id=vault_id.spiffe_id,
            first_hop_jkt=vault_id.jkt,
            permissions=PermissionLattice.create(
                tools=["commit_quarterly_settlement"],
                max_amount=500.0,
                allowed_targets=["cloud-infra-escrow"],
                param_whitelist={"project_code": ["PRJ-M13"]},
                max_calls=4,
            ),
            prior_permissions=base_perms,
            hop_segment="VaultDirectCont",
            ttl_seconds=300.0,
            now=t_cont,
        )
        mp_future = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[forged_chain, r1_for_forge],
            now=t_eval,
        )
        comp_future = mp_future.encode_compact()
        res_future = verifier.verify_request(
            compact_token=comp_future,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, comp_future, now=t_eval),
            htm="POST",
            htu=htu,
            tool="commit_quarterly_settlement",
            arguments={"project_code": "PRJ-M13", "amount": 100.0},
            now=t_eval,
        )
        self.assertFalse(res_future.allowed)
        self.assertEqual(res_future.status_code, 403)
        self.assertEqual(res_future.reason_code, "INVALID_CHAIN_IN_MULTIPARENT")
        self.assertIn("future", res_future.detail.lower())

        # Adversarial 1B: Parent hop ALREADY expired before historical leaf was minted (`hop1.exp < leaf.iat - skew`)
        hop1_short = r0_long_for_forge.attenuate(
            issuer_identity=alice_id,
            delegate_spiffe_id=fin_id.spiffe_id,
            delegate_jkt=fin_id.jkt,
            permissions=branch_a_hop1.leaf_permissions,
            hop_segment="ShortHop1",
            ttl_seconds=4.0,  # expires at t0 + 6.0s
            now=t0 + 2.0,
        )
        fin_kp, fin_svid, fin_jwk, _ = fin_id.snapshot()
        late_hop2 = replace(
            branch_a_vault.hops[-1],
            hop_index=2,
            parent_hash=hop1_short.leaf_block_hash,
            lineage_path=f"{hop1_short.lineage_path}/LateHop2",
            hop_segment="LateHop2",
            issuer_spiffe_id=fin_id.spiffe_id,
            issuer_jwk=fin_jwk,
            issuer_svid=fin_svid,
            iat=t0 + 14.0,  # 8.0s AFTER hop1_short.exp (t0 + 6.0s), exceeding 5.0s skew!
            exp=t0 + 15.0,
            jws_signature="",
        )
        late_hop2 = replace(
            late_hop2,
            jws_signature=jws_sign_compact(late_hop2.core_claims(), fin_kp, typ="lct-hop+jwt"),
        )
        expired_parent_chain = replace(r0_long_for_forge, hops=(hop1_short.hops[0], late_hop2))
        mp_exp_parent = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[expired_parent_chain, r1_for_forge],
            now=t_eval,
        )
        comp_exp_parent = mp_exp_parent.encode_compact()
        res_exp_parent = verifier.verify_request(
            compact_token=comp_exp_parent,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, comp_exp_parent, now=t_eval),
            htm="POST",
            htu=htu,
            tool="commit_quarterly_settlement",
            arguments={"project_code": "PRJ-M13", "amount": 100.0},
            now=t_eval,
        )
        self.assertFalse(res_exp_parent.allowed)
        self.assertIn(res_exp_parent.status_code, (401, 403))

        # Adversarial 1C: Backdated leaf preceding `root.iat - clock_skew`
        backdated_hop = replace(
            forged_future_hop,
            iat=t0 - 12.0,
            exp=t0 + 12.0,
            jws_signature="",
        )
        backdated_hop = replace(
            backdated_hop,
            jws_signature=jws_sign_compact(backdated_hop.core_claims(), iss_kp, typ="lct-hop+jwt"),
        )
        backdated_chain = replace(r0_long_for_forge, hops=(backdated_hop,))
        mp_backdated = MultiParentToken.assemble_and_sign(
            holder_identity=vault_id,
            parent_chains=[backdated_chain, r1_for_forge],
            now=t_eval,
        )
        comp_backdated = mp_backdated.encode_compact()
        res_backdated = verifier.verify_request(
            compact_token=comp_backdated,
            dpop_proof=create_dpop_proof(vault_id, "POST", htu, comp_backdated, now=t_eval),
            htm="POST",
            htu=htu,
            tool="commit_quarterly_settlement",
            arguments={"project_code": "PRJ-M13", "amount": 100.0},
            now=t_eval,
        )
        self.assertFalse(res_backdated.allowed)
        self.assertEqual(res_backdated.status_code, 403)
        self.assertEqual(res_backdated.reason_code, "INVALID_CHAIN_IN_MULTIPARENT")

    # =========================================================================
    # Fix 2: Historical revocation SVID temporal check + >95% cache hit rate
    # =========================================================================
    def test_02_historical_revocation_svid_temporal_verification_and_cache_bounds(
        self,
    ) -> None:
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        resolver = TrustBundleResolver(clock_skew_seconds=5.0)
        resolver.register_domain_ca(ca_alpha)

        now_wall = time.time()
        t_hist = now_wall - 7200.0  # 2 hours ago

        # Historical revocation workload identity whose 30-min SVID expired 90 minutes ago!
        hist_rev_id = ca_alpha.issue_workload(
            "/ns/sys/sa/revocation", ttl_seconds=1800, now=t_hist
        )
        # Live rotated revocation workload identity valid right now (`now_wall`)
        live_rev_id = ca_alpha.issue_workload(
            "/ns/sys/sa/revocation", ttl_seconds=1800, now=now_wall
        )
        admin_id = ca_alpha.issue_workload(
            "/ns/lineage-alpha/sa/orchestrator-alpha", ttl_seconds=1800, now=now_wall
        )

        def _make_signed_rev_event(
            version: int,
            target: str,
            reason: str,
            signer_id: Any,
            ts: float,
        ) -> RevocationEvent:
            prov = RevocationEvent(
                version=version,
                kind=RevocationKind.SUBTREE,
                target=target,
                reason=reason,
                requested_by=admin_id.spiffe_id,
                timestamp=ts,
                service_signature="",
                service_svid=signer_id.workload_svid,
                trust_domain="org-alpha.io",
                origin_version=version,
            )
            sig = jws_sign_compact(
                payload=prov.core_claims(),
                keypair=signer_id.keypair,
                typ="lct-revocation-event+jwt",
            )
            return replace(prov, service_signature=sig)

        hist_events: List[RevocationEvent] = []
        for idx in range(1, 26):
            ev_ts = t_hist + 30.0 + float(idx * 10)  # strictly inside [t_hist, t_hist + 1800)
            ev = _make_signed_rev_event(
                version=idx,
                target=f"/task-hist-{idx:02d}/OrchestratorAlpha/BadBranch",
                reason="historical_failover_prune",
                signer_id=hist_rev_id,
                ts=ev_ts,
            )
            hist_events.append(ev)

        svc = RevocationService(
            service_identity=live_rev_id,
            trust_resolver=resolver,
            authorized_admins=[admin_id.spiffe_id],
            host="127.0.0.1",
            port=0,
        )
        for ev in hist_events:
            svc.trie.apply_replicated_event(ev)

        svc_url = svc.start()
        try:
            call_counter = {"count": 0}
            orig_verify = resolver.verify_workload_svid

            def _counting_verify(*args: Any, **kwargs: Any) -> Dict[str, Any]:
                call_counter["count"] += 1
                return orig_verify(*args, **kwargs)

            with mock.patch.object(
                resolver, "verify_workload_svid", side_effect=_counting_verify
            ):
                replica = RevocationReplicaClient(
                    revocation_url=svc_url,
                    trust_resolver=resolver,
                )
                synced_ver = replica.sync_now()

            self.assertEqual(synced_ver, 25)
            # 2 checks on live top-level `service_svid` (`sync_now` + `_verify_and_apply_events`)
            # + 1 check on cached `hist_rev_id.workload_svid` across 25 events (24/25 = 96% cache hits!)
            self.assertLessEqual(call_counter["count"], 3)
            self.assertIsNotNone(
                replica.trie.check_chain(
                    "/task-hist-25/OrchestratorAlpha/BadBranch/Leaf",
                    set(),
                    trust_domain="org-alpha.io",
                )
            )

            # Adversarial 2A: Forged post-expiry event (`ev.timestamp > svid_exp + skew`)
            # Tested BOTH after a valid event sharing the same `hist_rev_id` SVID (cache-HIT path)
            # AND standalone (cache-MISS path)!
            forged_post_exp = _make_signed_rev_event(
                version=2,
                target="/task-forged-post-exp/Branch",
                reason="forged_after_svid_expiry",
                signer_id=hist_rev_id,
                ts=t_hist + 2400.0,  # 600s AFTER hist_rev_id SVID expired!
            )
            replica_adv = RevocationReplicaClient(
                revocation_url=svc_url,
                trust_resolver=resolver,
            )
            # Cache-HIT path: event 1 populates `svid_cache`, event 2 reuses the exact same `svid_tok`
            with self.assertRaises(RevocationError):
                replica_adv._verify_and_apply_events(
                    live_rev_id.workload_svid,
                    [hist_events[0].to_dict(), forged_post_exp.to_dict()],
                )
            # Cache-MISS path
            forged_post_exp_v1 = _make_signed_rev_event(
                version=1,
                target="/task-forged-post-exp/Branch",
                reason="forged_after_svid_expiry_miss",
                signer_id=hist_rev_id,
                ts=t_hist + 2400.0,
            )
            with self.assertRaises(RevocationError):
                replica_adv._verify_and_apply_events(
                    live_rev_id.workload_svid,
                    [forged_post_exp_v1.to_dict()],
                )

            # Adversarial 2B: Backdated event (`ev.timestamp < svid_iat - skew`) on cache-HIT & cache-MISS
            replica_adv2 = RevocationReplicaClient(
                revocation_url=svc_url,
                trust_resolver=resolver,
            )
            forged_backdated = _make_signed_rev_event(
                version=2,
                target="/task-forged-backdated/Branch",
                reason="forged_before_svid_iat",
                signer_id=hist_rev_id,
                ts=t_hist - 120.0,
            )
            with self.assertRaises(RevocationError):
                replica_adv2._verify_and_apply_events(
                    live_rev_id.workload_svid,
                    [hist_events[0].to_dict(), forged_backdated.to_dict()],
                )

            # Adversarial 2C: Top-level `service_svid` expired at `now_wall` MUST be rejected
            replica_adv3 = RevocationReplicaClient(
                revocation_url=svc_url,
                trust_resolver=resolver,
            )
            with self.assertRaises(RevocationError):
                replica_adv3._verify_and_apply_events(
                    hist_rev_id.workload_svid,  # expired 90m ago at now_wall!
                    [hist_events[0].to_dict()],
                )

            # Adversarial 2D: Cross-domain revocation event forgery (both federated & local forms)
            ca_beta_adv = TrustDomainCA("org-beta.io", alg="ES256")
            resolver.register_domain_ca(ca_beta_adv)
            beta_rev_id = ca_beta_adv.issue_workload(
                "/ns/sys/sa/revocation", ttl_seconds=1800, now=now_wall
            )
            forged_cross_fed = _make_signed_rev_event(
                version=1,
                target="/task-cross-fed/Branch",
                reason="cross_domain_fed_forgery",
                signer_id=beta_rev_id,  # org-beta.io SVID claiming org-alpha.io trust_domain!
                ts=now_wall,
            )
            with self.assertRaises(RevocationError):
                replica_adv3._verify_and_apply_events(
                    live_rev_id.workload_svid,
                    [forged_cross_fed.to_dict()],
                )
            forged_cross_local_prov = RevocationEvent(
                version=1,
                kind=RevocationKind.SUBTREE,
                target="/task-cross-local/Branch",
                reason="cross_domain_local_forgery",
                requested_by=admin_id.spiffe_id,
                timestamp=now_wall,
                service_signature="",
                service_svid=beta_rev_id.workload_svid,
                trust_domain="org-beta.io",
                origin_version=None,  # pretending to be local on org-alpha.io service!
            )
            forged_cross_local = replace(
                forged_cross_local_prov,
                service_signature=jws_sign_compact(
                    forged_cross_local_prov.core_claims(),
                    beta_rev_id.keypair,
                    typ="lct-revocation-event+jwt",
                ),
            )
            with self.assertRaises(RevocationError):
                replica_adv3._verify_and_apply_events(
                    live_rev_id.workload_svid,
                    [forged_cross_local.to_dict()],
                )
        finally:
            svc.stop()

    # =========================================================================
    # Fix 3: Same-domain K8s `.svc.cluster.local:8443` routing, STS priority & mTLS+DPoP ingress
    # =========================================================================
    def test_03_same_domain_cluster_local_routing_sts_priority_and_mtls_dpop_ingress(
        self,
    ) -> None:
        ca_pay = TrustDomainCA("org-payment.io", alg="ES256")
        ca_alpha = TrustDomainCA("org-alpha.io", alg="ES256")
        resolver = TrustBundleResolver()
        resolver.register_domain_ca(ca_pay)
        resolver.register_domain_ca(ca_alpha)

        vault_id = ca_pay.issue_workload("/ns/lineage-pay/sa/assistant-vault")
        caller_pay_id = ca_pay.issue_workload("/ns/lineage-pay/sa/settlement-converger")
        caller_alpha_id = ca_alpha.issue_workload("/ns/lineage-alpha/sa/assistant-alice")

        vault_card = AgentCard.sign_and_create(
            identity=vault_id,
            name="Assistant Vault MCP",
            skills=["mcp.workspace-vault"],
            supported_tools=["query_operation_status"],
            streaming_supported=False,
            version=1,
            locators=(
                ServiceLocator(
                    transport="mtls-tcp",
                    host="10.29.101.203",
                    port=32105,
                    priority=10,
                    spiffe_id=vault_id.spiffe_id,
                ),
            ),
        )

        # 3A. `resolve_preferred_card_origins` matrix
        with mock.patch.dict(os.environ, {"KUBERNETES_SERVICE_HOST": "10.96.0.1"}, clear=False):
            # Same-domain inside K8s -> cluster-local `.svc.cluster.local:8443` prepended FIRST!
            same_td_origins = resolve_preferred_card_origins(vault_card, "org-payment.io")
            self.assertEqual(
                same_td_origins,
                [
                    "https://assistant-vault.lineage-pay.svc.cluster.local:8443",
                    "https://10.29.101.203:32105",
                ],
            )
            # Cross-domain inside K8s -> NEVER synthesizes `.svc.cluster.local`!
            cross_td_origins = resolve_preferred_card_origins(vault_card, "org-alpha.io")
            self.assertEqual(cross_td_origins, ["https://10.29.101.203:32105"])

        # Outside K8s (`KUBERNETES_SERVICE_HOST` unset) -> external LAN locator only
        env_no_k8s = {k: v for k, v in os.environ.items() if k != "KUBERNETES_SERVICE_HOST"}
        with mock.patch.dict(os.environ, env_no_k8s, clear=True):
            host_mode_origins = resolve_preferred_card_origins(vault_card, "org-payment.io")
            self.assertEqual(host_mode_origins, ["https://10.29.101.203:32105"])

        # Non-standard / virtual / malformed SPIFFE paths safely return None
        self.assertIsNone(
            derive_k8s_cluster_local_https_origin("spiffe://org-payment.io/ns/sys/sa/revocation")
        )
        self.assertIsNone(
            derive_k8s_cluster_local_https_origin("spiffe://org-payment.io/authority/root")
        )
        self.assertIsNone(
            derive_k8s_cluster_local_https_origin("spiffe://org-payment.io/ns/a/b/sa/c")
        )
        self.assertIsNone(
            derive_k8s_cluster_local_https_origin(
                "spiffe://org-payment.io/ns/lineage-pay/sa/assistant-vault",
                expected_trust_domain="org-alpha.io",
            )
        )

        # 3B. Same-domain OAuth STS cluster-local `#host=` priority vs cross-domain STS preservation
        dummy_app = ManagedHTTPService(
            service_name="m13-vault-upstream",
            dispatcher=lambda req: (
                200,
                {"jsonrpc": "2.0", "id": 1, "result": {"data": {"ok": True}}},
                {},
            ),
            host="127.0.0.1",
            port=0,
        )
        app_url = dummy_app.start()

        x509_pay = X509DomainAuthority(
            "org-payment.io",
            allowed_dns_suffixes=(".lineage-pay.svc.cluster.local", ".lineage-pay.svc"),
        )
        trust_store = X509FederationTrustStore()
        trust_store.register_domain_root_pem(
            "org-payment.io",
            x509_pay.export_root_pem(),
        )
        vault_cert_pem = x509_pay.issue_x509_svid(
            vault_id.spiffe_id,
            vault_id.public_jwk(),
            dns_names=(
                "assistant-vault.lineage-pay.svc.cluster.local",
                "assistant-vault.lineage-pay.svc",
                "localhost",
            ),
            ip_addresses=("127.0.0.1",),
        )
        caller_cert_pem = x509_pay.issue_x509_svid(
            caller_pay_id.spiffe_id,
            caller_pay_id.public_jwk(),
            dns_names=(
                "settlement-converger.lineage-pay.svc.cluster.local",
                "settlement-converger.lineage-pay.svc",
                "localhost",
            ),
            ip_addresses=("127.0.0.1",),
        )
        vault_mtls = WorkloadMTLSBundle(
            spiffe_id=vault_id.spiffe_id,
            keypair=vault_id.keypair,
            leaf_cert_pem=vault_cert_pem,
            trust_store=trust_store,
        )
        caller_mtls = WorkloadMTLSBundle(
            spiffe_id=caller_pay_id.spiffe_id,
            keypair=caller_pay_id.keypair,
            leaf_cert_pem=caller_cert_pem,
            trust_store=trust_store,
        )

        sts_map = {
            "org-payment.io": ["http://10.29.101.203:32106"],
            "org-beta.io": ["http://10.129.227.55:32106"],
        }
        sidecar = LineageSidecar(
            identity=vault_id,
            trust_resolver=resolver,
            app_upstream_url=app_url,
            loopback_secret="m13-loopback-secret",
            is_tool_server=True,
            inbound_host="127.0.0.1",
            inbound_port=0,
            outbound_port=0,
            public_origin="https://10.29.101.203:32105",
            mtls_bundle=vault_mtls,
            delegation_mode="dual",
            oauth_domain_sts_origins_provider=lambda td: list(sts_map.get(td, [])),
            local_oauth_sts_url="http://payment-sts.lineage-pay.svc.cluster.local:8095",
        )
        sidecar.start()
        try:
            # Simulate live locator-agent update overwriting public_origin with LAN IP:NodePort
            sidecar.set_public_origins("https://10.29.101.203:32105", [])

            with mock.patch.dict(
                os.environ, {"KUBERNETES_SERVICE_HOST": "10.96.0.1"}, clear=False
            ):
                pay_sts_origins = sidecar._resolve_oauth_sts_origins(
                    "oauth_federated", "org-payment.io"
                )
                self.assertEqual(
                    pay_sts_origins,
                    [
                        "http://payment-sts.lineage-pay.svc.cluster.local:8095#host=10.29.101.203:32106",
                        "http://10.29.101.203:32106",
                    ],
                )
                beta_sts_origins = sidecar._resolve_oauth_sts_origins(
                    "oauth_federated", "org-beta.io"
                )
                self.assertEqual(beta_sts_origins, ["http://10.129.227.55:32106"])

            # 3C. Live mTLS 1.3 + X.509 NameConstraints + RFC 9449 DPoP `.svc.cluster.local:<port>` request!
            sc_port = sidecar._inbound_http.port
            k8s_url = f"https://assistant-vault.lineage-pay.svc.cluster.local:{sc_port}/mcp"
            tok = mint_root_token(
                authority_ca=ca_pay,
                task_id="task-m13-k8s-local-mtls",
                sub="user:carol@org-payment.io",
                sender_jkt=caller_pay_id.jkt,
                first_hop_spiffe_id=vault_id.spiffe_id,
                first_hop_jkt=vault_id.jkt,
                permissions=PermissionLattice.create(
                    tools=["query_operation_status"], max_calls=4
                ),
            ).encode_compact()
            dpop = create_dpop_proof(caller_pay_id, "POST", k8s_url, tok)

            orig_getaddrinfo = socket.getaddrinfo

            def _mock_k8s_dns(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
                if isinstance(host, str) and host.endswith(".svc.cluster.local"):
                    return orig_getaddrinfo("127.0.0.1", port, *args, **kwargs)
                return orig_getaddrinfo(host, port, *args, **kwargs)

            with mock.patch("socket.getaddrinfo", side_effect=_mock_k8s_dns):
                with httpx.Client(
                    verify=caller_mtls.verify_for_target(
                        target_url=k8s_url,
                        expected_spiffe_id=vault_id.spiffe_id,
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as client:
                    resp = client.post(
                        k8s_url,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "query_operation_status", "arguments": {}},
                        },
                        headers={
                            "Authorization": f"DPoP {tok}",
                            "DPoP": dpop,
                        },
                    )
                    self.assertEqual(resp.status_code, 200, resp.text)
                    self.assertEqual(resp.json()["result"]["data"]["ok"], True)

                    # Adversarial 3D: Unverified / spoofed Host header is STILL rejected 400!
                    resp_spoof = client.post(
                        k8s_url,
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        headers={
                            "Host": f"evil.attacker.example:{sc_port}",
                            "Authorization": f"DPoP {tok}",
                            "DPoP": dpop,
                        },
                    )
                    self.assertEqual(resp_spoof.status_code, 400)
        finally:
            sidecar.stop()
            dummy_app.stop()

        # 3E. Verify `A2AClient` prefers `.svc.cluster.local:8443` for same-domain cards inside K8s
        # and NEVER synthesizes `.svc.cluster.local` for cross-domain peers!
        alice_https_card = AgentCard.sign_and_create(
            identity=caller_alpha_id,
            name="Alice Peer HTTPS",
            skills=["workspace.orchestrate"],
            locators=(
                ServiceLocator(
                    transport="mtls-tcp",
                    host="10.29.77.23",
                    port=30101,
                    priority=10,
                    spiffe_id=caller_alpha_id.spiffe_id,
                ),
            ),
        )
        with mock.patch.dict(
            os.environ, {"KUBERNETES_SERVICE_HOST": "10.96.0.1"}, clear=False
        ):
            cli_same = A2AClient(
                agent_base_url=alice_https_card.endpoint,
                signer=caller_alpha_id,
                agent_card=alice_https_card,
            )
            self.assertEqual(
                cli_same._candidate_origins(),
                [
                    "https://assistant-alice.lineage-alpha.svc.cluster.local:8443",
                    "https://10.29.77.23:30101",
                ],
            )
            cli_cross = A2AClient(
                agent_base_url=alice_https_card.endpoint,
                signer=caller_pay_id,
                agent_card=alice_https_card,
            )
            self.assertEqual(
                cli_cross._candidate_origins(),
                ["https://10.29.77.23:30101"],
            )


if __name__ == "__main__":
    unittest.main()
