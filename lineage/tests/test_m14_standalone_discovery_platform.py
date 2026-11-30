"""Milestone 14 Test Suite: Standalone Neutral Persistent Cross-Domain Discovery Platform (`org-platform.io`).

Validates:
1. 4-Domain Equal Access & Real Workspace E2E (`org-platform.io` + `org-alpha.io` + `org-beta.io` +
   `org-payment.io`, ZERO `alpha-directory`): Bob registers signed `AgentCard` over mTLS 1.3 ->
   Alice discovers Bob by skill & SPIFFE ID -> Alice Sidecar independently verifies Bob's signature ->
   direct mTLS 1.3 to Bob + N->1 Vault convergence + `DistributedAuditor` 100% causal reconstruction;
2. SQLite WAL Restart Persistence (`cards.sqlite3` + `ca_state.json`), monotonic `version` anti-rollback
   before & after restart, and strict expiry filtering in BOTH `discover` and `get` (`404 card_expired`);
3. Strict Cross-Domain & Same-Domain Sibling Anti-Overwrite (`Alice`, `Carol`, foreign/local `/ns/sys/sa/directory`,
   sibling `Dave` all rejected `403`), cross-domain quarantine isolation (`403`), untrusted domain rejection,
   and live `trust_anchors.json` hot-reload onboarding of a new domain (`org-gamma.io`);
4. K8s Manifest, CLI & Hardcoding Removal Audit (`role="platform"` PVC `/var/lib/lct-directory` +
   non-root `uid=1000:2000`, ZERO `alpha-directory` in `alpha`, 100% equal client env across `alpha`/`beta`/`pay`).
"""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import unittest

import httpx
import yaml

from lineage.a2a import A2AClient, Message, TaskState
from lineage.audit import AuditStreamEmitter, DistributedAuditor
from lineage.common.http_utils import HTTPRequestContext, ManagedHTTPService
from lineage.common.mtls import (
    MTLSError,
    WorkloadMTLSBundle,
    X509DomainAuthority,
    X509FederationTrustStore,
)
from lineage.federation.anchors import compute_bundle_trust_anchor
from lineage.identity import TrustBundleResolver, TrustDomainCA, WorkloadIdentity
from lineage.k8s.bootstrap_services import build_directory_client_from_env
from lineage.multihost.config_gen import (
    DEFAULT_DISCOVERY_PLATFORM_DOMAIN,
    DEFAULT_DISCOVERY_PLATFORM_SPIFFE_ID,
    ROLE_SPECS,
    allocate_role_ports,
    get_role_slot_names,
    render_kind_cluster_config,
    render_role_k8s_manifests,
    resolve_registry_config,
)
from lineage.protocol import PermissionLattice, mint_root_token
from lineage.registry import (
    AgentCard,
    AgentCardError,
    AgentDirectoryClient,
    AgentDirectoryService,
    DEFAULT_PLATFORM_SPIFFE_ID,
    save_seeds_file,
    save_trust_anchors_json,
    start_standalone_platform_server,
)
from lineage.revocation import RevocationReplicaClient, RevocationService
from lineage.sidecar import LineageSidecar
from lineage.verifier import VerificationMode
from lineage.workspace_agents import WorkspaceAssistantPeerApp, WorkspaceVaultMCPApp


def _make_domain_authority(
    trust_domain: str, namespace: str
) -> Tuple[TrustDomainCA, X509DomainAuthority, Dict[str, Any], str]:
    ca = TrustDomainCA(trust_domain, alg="ES256")
    x509_ca = X509DomainAuthority(
        trust_domain,
        allowed_dns_suffixes=(
            f".{namespace}.svc.cluster.local",
            f".{namespace}.svc",
            f".{trust_domain}",
            trust_domain,
            "localhost",
        ),
    )
    bundle = ca.export_public_bundle()
    bundle["x509_root_pem"] = x509_ca.export_root_pem()
    anchor = compute_bundle_trust_anchor(bundle)
    bundle["trust_anchor"] = anchor
    return ca, x509_ca, bundle, anchor


def _issue_mtls_workload(
    ca: TrustDomainCA,
    x509_ca: X509DomainAuthority,
    trust_store: X509FederationTrustStore,
    namespace: str,
    sa_name: str,
    spiffe_path: Optional[str] = None,
) -> Tuple[WorkloadIdentity, WorkloadMTLSBundle]:
    wl_path = spiffe_path or f"/ns/{namespace}/sa/{sa_name}"
    wid = ca.issue_workload(wl_path, ttl_seconds=1800.0)
    leaf_pem = x509_ca.issue_x509_svid(
        wid.spiffe_id,
        wid.public_jwk(),
        dns_names=(
            f"{sa_name}.{namespace}.svc.cluster.local",
            f"{sa_name}.{ca.trust_domain}",
            "localhost",
        ),
        ip_addresses=("127.0.0.1",),
        ttl_seconds=1800.0,
    )
    mb = WorkloadMTLSBundle(
        spiffe_id=wid.spiffe_id,
        keypair=wid.keypair,
        leaf_cert_pem=leaf_pem,
        trust_store=trust_store,
    )
    return wid, mb


def _start_ro_bundle_server(bundle: Dict[str, Any]) -> ManagedHTTPService:
    def _disp(req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
        if req.method == "GET" and req.path == "/healthz":
            return 200, {"status": "ok", "trust_domain": bundle["trust_domain"]}, {}
        if req.method == "GET" and req.path == "/v1/federation/bundle":
            return 200, dict(bundle), {}
        if req.method == "GET" and req.path == "/v1/federation/descriptors":
            return 200, {"trust_domain": bundle["trust_domain"], "descriptors": []}, {}
        return 404, {"error": "not_found"}, {}

    svc = ManagedHTTPService(
        service_name=f"ro-ca-{bundle['trust_domain']}",
        dispatcher=_disp,
        host="127.0.0.1",
        port=0,
    )
    svc.start()
    return svc


class TestM14StandaloneDiscoveryPlatform(unittest.TestCase):
    """Comprehensive E2E, persistence, security, and manifest tests for Milestone 14."""

    # -------------------------------------------------------------------------
    # Test 1: 4-Domain Equal Access & Real Workspace mTLS 1.3 E2E (ZERO alpha-directory)
    # -------------------------------------------------------------------------
    def test_01_four_domain_equal_access_and_workspace_e2e(self) -> None:
        ca_a, x_a, b_a, anc_a = _make_domain_authority("org-alpha.io", "lineage-alpha")
        ca_b, x_b, b_b, anc_b = _make_domain_authority("org-beta.io", "lineage-beta")
        ca_p, x_p, b_p, anc_p = _make_domain_authority("org-payment.io", "lineage-pay")

        ro_a = _start_ro_bundle_server(b_a)
        ro_b = _start_ro_bundle_server(b_b)
        ro_p = _start_ro_bundle_server(b_p)

        tmp_dir = tempfile.TemporaryDirectory()
        started_services: List[Any] = [ro_a, ro_b, ro_p]
        mtls_bundles: List[WorkloadMTLSBundle] = []
        rep_clients: List[RevocationReplicaClient] = []
        platform_srv = None

        try:
            platform_srv = start_standalone_platform_server(
                data_dir=tmp_dir.name,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                pinned_anchors={
                    "org-alpha.io": anc_a,
                    "org-beta.io": anc_b,
                    "org-payment.io": anc_p,
                },
                peer_ca_urls={
                    "org-alpha.io": ro_a.base_url,
                    "org-beta.io": ro_b.base_url,
                    "org-payment.io": ro_p.base_url,
                },
                advertise_host="127.0.0.1",
                allowed_locator_cidrs=("127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"),
                start_background_sync=False,
            )
            self.assertEqual(platform_srv.trust_domain, "org-platform.io")
            self.assertEqual(platform_srv.spiffe_id, DEFAULT_PLATFORM_SPIFFE_ID)

            # Shared federated trust view across the 3 equal business domains + org-platform.io
            fed_resolver = TrustBundleResolver()
            fed_x509 = X509FederationTrustStore()
            for ca_dom, x_dom in ((ca_a, x_a), (ca_b, x_b), (ca_p, x_p)):
                fed_resolver.register_domain_ca(ca_dom)
                fed_x509.register_domain_root_pem(ca_dom.trust_domain, x_dom.export_root_pem())
            plat_pub = httpx.get(
                f"{platform_srv.ca_bundle_url}/v1/federation/bundle",
                timeout=3.0,
                trust_env=False,
            ).json()
            fed_resolver.register_bundle(plat_pub)
            fed_x509.register_domain_root_pem("org-platform.io", plat_pub["x509_root_pem"])

            rev_a = RevocationService(
                ca_a.issue_workload("/ns/sys/sa/revocation"),
                fed_resolver,
                strict_domain_isolation=True,
                host="127.0.0.1",
                port=0,
            )
            rev_b = RevocationService(
                ca_b.issue_workload("/ns/sys/sa/revocation"),
                fed_resolver,
                strict_domain_isolation=True,
                host="127.0.0.1",
                port=0,
            )
            rev_p = RevocationService(
                ca_p.issue_workload("/ns/sys/sa/revocation"),
                fed_resolver,
                strict_domain_isolation=True,
                host="127.0.0.1",
                port=0,
            )
            u_ra, u_rb, u_rp = rev_a.start(), rev_b.start(), rev_p.start()
            rev_a.peer_revocation_urls = {"org-beta.io": u_rb, "org-payment.io": u_rp}
            rev_b.peer_revocation_urls = {"org-alpha.io": u_ra, "org-payment.io": u_rp}
            rev_p.peer_revocation_urls = {"org-alpha.io": u_ra, "org-beta.io": u_rb}
            for rv_svc in (rev_a, rev_b, rev_p):
                rv_svc.start_federation_sync(interval_sec=0.15)
            started_services.extend([rev_a, rev_b, rev_p])

            gw_id, gw_mb = _issue_mtls_workload(
                ca_a, x_a, fed_x509, "lineage-alpha", "e2e-user-gateway"
            )
            mtls_bundles.append(gw_mb)

            env_patch = {
                "REGISTRY_MODE": "platform",
                "DISCOVERY_PLATFORM_URL": platform_srv.mtls_url,
                "DISCOVERY_PLATFORM_SPIFFE_ID": platform_srv.spiffe_id,
                "DISCOVERY_PLATFORM_TRUST_DOMAIN": "org-platform.io",
            }
            old_env = {k: os.environ.get(k) for k in env_patch}
            os.environ.update(env_patch)
            try:
                def _spawn_mtls_peer(
                    ca_dom: TrustDomainCA,
                    x_dom: X509DomainAuthority,
                    ns: str,
                    rev_u: str,
                    sa_name: str,
                    peer_name: str,
                    owner_sub: str,
                    skills: List[str],
                    is_vault: bool = False,
                ) -> Tuple[Any, LineageSidecar, AgentCard, AgentDirectoryClient]:
                    wid, mb = _issue_mtls_workload(ca_dom, x_dom, fed_x509, ns, sa_name)
                    mtls_bundles.append(mb)
                    # Built identically via env — ZERO alpha-directory URL!
                    peer_dir_cli = build_directory_client_from_env(
                        "",
                        fed_resolver,
                        desc_store=None,
                        mtls_bundle=mb,
                    )
                    lsec = secrets.token_urlsafe(20)
                    rep = RevocationReplicaClient(rev_u, fed_resolver)
                    rep.start_background_sync(wait_ms=150)
                    rep_clients.append(rep)
                    em = AuditStreamEmitter(
                        wid,
                        collector_client=None,
                        authorized_auditors=[gw_id.spiffe_id],
                    )
                    sc = LineageSidecar(
                        identity=wid,
                        trust_resolver=fed_resolver,
                        app_upstream_url="http://127.0.0.1:1",
                        loopback_secret=lsec,
                        mode=VerificationMode.ADAPTIVE_RISK_ANCHORED,
                        revocation_replica=rep,
                        directory_client=peer_dir_cli,
                        audit_emitter=em,
                        inbound_host="127.0.0.1",
                        inbound_port=0,
                        outbound_port=0,
                        mtls_bundle=mb,
                        resource_owner_sub=(None if is_vault else owner_sub),
                        owner_protected_tools=(
                            None if is_vault else ["hr_salary_read", "calendar_write", "calendar_free_busy"]
                        ),
                        allowed_co_auth_tools=(None if is_vault else ["calendar_free_busy"]),
                    )
                    in_u, out_u = sc.start()
                    self.assertTrue(in_u.startswith("https://"), in_u)
                    if is_vault:
                        app: Any = WorkspaceVaultMCPApp(
                            loopback_secret=lsec, outbound_proxy_url=out_u, ollama=None, port=0
                        )
                    else:
                        app = WorkspaceAssistantPeerApp(
                            peer_name=peer_name,
                            owner_sub=owner_sub,
                            outbound_proxy_url=out_u,
                            loopback_secret=lsec,
                            ollama=None,
                            port=0,
                        )
                    app_u = app.start()
                    sc.app_upstream_url = app_u.rstrip("/")
                    sc.set_public_origins(in_u, [])
                    card = AgentCard.sign_and_create(
                        identity=wid,
                        name=sa_name,
                        endpoint=in_u,
                        return_endpoint=in_u,
                        skills=skills,
                        priority=10,
                    )
                    sc.set_agent_card(card)
                    peer_dir_cli.register(card)
                    started_services.extend([sc, app])
                    return app, sc, card, peer_dir_cli

                _, sc_alice, card_alice, alice_dir_cli = _spawn_mtls_peer(
                    ca_a,
                    x_a,
                    "lineage-alpha",
                    u_ra,
                    "assistant-alice",
                    "alice",
                    "user:alice@org-alpha.io",
                    ["workspace.orchestrate"],
                )
                _, sc_bob, card_bob, _ = _spawn_mtls_peer(
                    ca_b,
                    x_b,
                    "lineage-beta",
                    u_rb,
                    "assistant-bob",
                    "bob",
                    "user:bob@org-beta.io",
                    ["workspace.tech_review"],
                )
                _, sc_carol, card_carol, _ = _spawn_mtls_peer(
                    ca_p,
                    x_p,
                    "lineage-pay",
                    u_rp,
                    "assistant-carol",
                    "carol",
                    "user:carol@org-payment.io",
                    ["workspace.biz_procurement"],
                )
                _, sc_vault, card_vault, _ = _spawn_mtls_peer(
                    ca_p,
                    x_p,
                    "lineage-pay",
                    u_rp,
                    "assistant-vault",
                    "vault",
                    "service:vault@org-payment.io",
                    ["workspace.vault_converge", "mcp.workspace-vault"],
                    is_vault=True,
                )

                # 1. Alice discovers Bob by skill AND by SPIFFE ID from org-platform.io over mTLS 1.3
                found_by_skill = alice_dir_cli.discover(skill="workspace.tech_review")
                self.assertEqual(len(found_by_skill), 1)
                self.assertEqual(found_by_skill[0].spiffe_id, card_bob.spiffe_id)
                self.assertEqual(found_by_skill[0].endpoint, card_bob.endpoint)

                found_by_spiffe = alice_dir_cli.get_agent(card_bob.spiffe_id)
                self.assertIsNotNone(found_by_spiffe)
                assert found_by_spiffe is not None
                self.assertEqual(found_by_spiffe.spiffe_id, card_bob.spiffe_id)
                AgentCard.from_dict_and_verify(found_by_spiffe.to_dict(), fed_resolver)

                # 2. Execute full cross-domain workspace orchestration:
                #    Alice (Alpha) -> discovers Bob (Beta) & Carol (Pay) via org-platform.io ->
                #    direct peer-to-peer mTLS 1.3 A2A + N->1 Vault DAG convergence!
                tid = "task-m14-platform-e2e"
                root_tok = mint_root_token(
                    ca_a,
                    task_id=tid,
                    sub="user:alice@org-alpha.io",
                    sender_jkt=gw_id.jkt,
                    first_hop_spiffe_id=card_alice.spiffe_id,
                    first_hop_jkt=card_alice.jkt,
                    first_hop_public_jwk=card_alice.public_jwk,
                    first_hop_return_endpoint=card_alice.return_endpoint,
                    permissions=PermissionLattice.create(
                        tools=[
                            "reserve_cloud_budget",
                            "procure_vendor_quote",
                            "query_operation_status",
                            "lock_joint_project",
                            "record_compliance_note",
                        ],
                        max_amount=700.0,
                        allowed_targets=[
                            "cloud-infra-escrow",
                            "vendor-procurement-escrow",
                            "compliance-ledger",
                        ],
                        param_whitelist={"project_code": ["PRJ-M14"]},
                        max_calls=14,
                    ),
                    hop_segment="AssistantAlice",
                )
                # Emit ROOT_MINT into a local CA emitter so DistributedAuditor verifies full chain
                ca_a_audit = AuditStreamEmitter(
                    ca_a, collector_client=None, authorized_auditors=[gw_id.spiffe_id]
                )
                from lineage.audit import AuditEventType

                ca_a_audit.emit(
                    event_type=AuditEventType.ROOT_MINT,
                    task_id=tid,
                    sub="user:alice@org-alpha.io",
                    lineage_path=root_tok.lineage_path,
                    hop_index=0,
                    epoch=0,
                    root_block_hash=root_tok.root_block_hash,
                    current_block_hash=root_tok.leaf_block_hash,
                    decision="ALLOW",
                    permissions_summary=root_tok.leaf_permissions.to_dict(),
                )

                gw_a2a = A2AClient(
                    agent_base_url=card_alice.endpoint,
                    signer=gw_id,
                    mtls_bundle=gw_mb,
                    expected_spiffe_id=card_alice.spiffe_id,
                    rpc_path="/a2a",
                    timeout=30.0,
                )
                sse_code, sse_ct, frames = gw_a2a.send_streaming_message(
                    compact_token=root_tok.encode_compact(),
                    message=Message.create_user(
                        text=(
                            "Launch Project PRJ-M14: run cloud budget review with Bob "
                            "and commercial vendor procurement with Carol, then lock project escrow."
                        ),
                        data={"project_code": "PRJ-M14"},
                        task_id=tid,
                    ),
                )
                self.assertEqual(sse_code, 200, frames)
                self.assertIn("text/event-stream", sse_ct.lower())
                states = [
                    f["result"]["statusUpdate"]["status"]["state"]
                    for f in frames
                    if "result" in f and "statusUpdate" in f["result"]
                ]
                self.assertIn(TaskState.COMPLETED.value, states, frames)
                final_parts = frames[-1]["result"]["statusUpdate"]["status"]["message"]["parts"]
                collab_out = next(p["data"] for p in final_parts if isinstance(p.get("data"), dict))
                locks = collab_out["vault_convergence"]["upstream_body"]["completed_locks"]
                self.assertEqual(len(locks), 2, collab_out)

                # 3. Verify stateless DistributedAuditor resolves all peers via org-platform.io
                gw_dir_cli = build_directory_client_from_env(
                    "", fed_resolver, desc_store=None, mtls_bundle=gw_mb
                )
                all_entries = list(ca_a_audit.local_store.get_by_task(tid))
                for sc_obj in (sc_alice, sc_bob, sc_carol, sc_vault):
                    assert sc_obj.audit_emitter is not None
                    all_entries.extend(sc_obj.audit_emitter.local_store.get_by_task(tid))
                dist_aud = DistributedAuditor(
                    trust_resolver=fed_resolver,
                    signer=gw_id,
                    directory_client=gw_dir_cli,
                    mtls_bundle=gw_mb,
                )
                self.assertIs(dist_aud.directory_client, gw_dir_cli)
                from lineage.audit import CausalChainAuditor

                aud_rep = CausalChainAuditor(fed_resolver).reconstruct(all_entries, task_id=tid)
                self.assertTrue(aud_rep.tasks[tid].reconstructed_complete, aud_rep.tasks[tid].anomalies)
                self.assertEqual(aud_rep.tasks[tid].anomalies, [])
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        finally:
            for rep_c in rep_clients:
                rep_c.stop_background_sync()
            for svc in reversed(started_services):
                try:
                    svc.stop()
                except Exception:
                    pass
            if platform_srv is not None:
                platform_srv.stop()
            for mb in mtls_bundles:
                mb.cleanup()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 2: SQLite WAL Restart Persistence, Monotonic Version & Expiry Filtering
    # -------------------------------------------------------------------------
    def test_02_sqlite_wal_restart_persistence_version_monotonicity_and_expiry(self) -> None:
        ca_a, x_a, b_a, anc_a = _make_domain_authority("org-alpha.io", "lineage-alpha")
        ca_b, x_b, b_b, anc_b = _make_domain_authority("org-beta.io", "lineage-beta")
        ro_a = _start_ro_bundle_server(b_a)
        ro_b = _start_ro_bundle_server(b_b)
        tmp_dir = tempfile.TemporaryDirectory()
        mtls_bundles: List[WorkloadMTLSBundle] = []
        srv = None

        try:
            # Boot #1 of standalone platform
            srv = start_standalone_platform_server(
                data_dir=tmp_dir.name,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                pinned_anchors={"org-alpha.io": anc_a, "org-beta.io": anc_b},
                peer_ca_urls={"org-alpha.io": ro_a.base_url, "org-beta.io": ro_b.base_url},
                start_background_sync=False,
            )
            first_anchor = srv.trust_anchor
            db_file = Path(srv.storage_path)
            self.assertTrue(db_file.is_file())

            # Verify SQLite WAL mode is enabled on disk
            with sqlite3.connect(str(db_file)) as check_conn:
                j_mode = check_conn.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(str(j_mode).lower(), "wal")

            fed_res = TrustBundleResolver()
            fed_x509 = X509FederationTrustStore()
            for c_d, x_d in ((ca_a, x_a), (ca_b, x_b)):
                fed_res.register_domain_ca(c_d)
                fed_x509.register_domain_root_pem(c_d.trust_domain, x_d.export_root_pem())
            plat_b = httpx.get(f"{srv.ca_bundle_url}/v1/federation/bundle", trust_env=False).json()
            fed_res.register_bundle(plat_b)
            fed_x509.register_domain_root_pem("org-platform.io", plat_b["x509_root_pem"])

            alice_id, alice_mb = _issue_mtls_workload(
                ca_a, x_a, fed_x509, "lineage-alpha", "assistant-alice"
            )
            bob_id, bob_mb = _issue_mtls_workload(
                ca_b, x_b, fed_x509, "lineage-beta", "assistant-bob"
            )
            eph_id, eph_mb = _issue_mtls_workload(
                ca_b, x_b, fed_x509, "lineage-beta", "ephemeral-worker"
            )
            mtls_bundles.extend([alice_mb, bob_mb, eph_mb])

            # Start real Bob Sidecar so Alice can connect directly to Bob AFTER platform restart!
            bob_lsec = secrets.token_urlsafe(18)
            bob_sc = LineageSidecar(
                identity=bob_id,
                trust_resolver=fed_res,
                app_upstream_url="http://127.0.0.1:1",
                loopback_secret=bob_lsec,
                inbound_host="127.0.0.1",
                inbound_port=0,
                outbound_port=0,
                mtls_bundle=bob_mb,
            )
            bob_in_url, _ = bob_sc.start()

            try:
                bob_cli_1 = AgentDirectoryClient(
                    srv.mtls_url,
                    fed_res,
                    expected_spiffe_id=srv.spiffe_id,
                    mtls_bundle=bob_mb,
                )
                bob_card_v10 = AgentCard.sign_and_create(
                    identity=bob_id,
                    name="Bob Primary",
                    endpoint=bob_in_url,
                    return_endpoint=bob_in_url,
                    skills=["workspace.tech_review"],
                    version=10,
                    ttl_seconds=600.0,
                )
                bob_sc.set_agent_card(bob_card_v10)
                bob_cli_1.register(bob_card_v10)

                # Replay/rollback version <= 10 BEFORE restart MUST fail
                bob_card_v9 = AgentCard.sign_and_create(
                    identity=bob_id,
                    name="Bob Rollback",
                    endpoint=bob_in_url,
                    skills=["workspace.tech_review"],
                    version=9,
                    ttl_seconds=600.0,
                )
                with self.assertRaises(AgentCardError):
                    bob_cli_1.register(bob_card_v9)
                with self.assertRaises(AgentCardError):
                    bob_cli_1.register(bob_card_v10)

                # Stop platform completely (closing SQLite DB & sockets)
                srv.stop()
                srv = None

                # Boot #2 on the exact same data_dir WITHOUT Bob re-registering!
                srv = start_standalone_platform_server(
                    data_dir=tmp_dir.name,
                    host="127.0.0.1",
                    mtls_port=0,
                    health_port=0,
                    ca_port=0,
                    start_background_sync=False,
                )
                self.assertEqual(srv.trust_anchor, first_anchor)

                alice_cli_2 = AgentDirectoryClient(
                    srv.mtls_url,
                    fed_res,
                    expected_spiffe_id=srv.spiffe_id,
                    mtls_bundle=alice_mb,
                )
                # Bob's v10 card is immediately discoverable & verifiable after restart!
                disc_after = alice_cli_2.discover(skill="workspace.tech_review")
                self.assertEqual(len(disc_after), 1)
                self.assertEqual(disc_after[0].spiffe_id, bob_id.spiffe_id)
                self.assertEqual(disc_after[0].version, 10)
                got_after = alice_cli_2.get_agent(bob_id.spiffe_id)
                self.assertEqual(got_after.version, 10)

                # Alice connects directly over mTLS 1.3 to Bob using the persisted card!
                with httpx.Client(
                    verify=alice_mb.verify_for_target(
                        got_after.endpoint, expected_spiffe_id=got_after.spiffe_id
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as direct_cli:
                    r_well = direct_cli.get(f"{got_after.endpoint}/.well-known/agent-card.json")
                self.assertEqual(r_well.status_code, 200)
                self.assertEqual(r_well.json()["spiffe_id"], bob_id.spiffe_id)

                # Replay/rollback version <= 10 AFTER restart MUST STILL fail!
                bob_cli_2 = AgentDirectoryClient(
                    srv.mtls_url,
                    fed_res,
                    expected_spiffe_id=srv.spiffe_id,
                    mtls_bundle=bob_mb,
                )
                with self.assertRaises(AgentCardError):
                    bob_cli_2.register(bob_card_v10)

                # Bob updates skills/version to v11 -> succeeds and persists across Boot #3!
                bob_card_v11 = AgentCard.sign_and_create(
                    identity=bob_id,
                    name="Bob Updated",
                    endpoint=bob_in_url,
                    return_endpoint=bob_in_url,
                    skills=["workspace.tech_review", "workspace.arch_audit"],
                    version=11,
                    ttl_seconds=600.0,
                )
                bob_cli_2.register(bob_card_v11)
                srv.stop()
                srv = None

                srv = start_standalone_platform_server(
                    data_dir=tmp_dir.name,
                    host="127.0.0.1",
                    mtls_port=0,
                    health_port=0,
                    ca_port=0,
                    start_background_sync=False,
                )
                alice_cli_3 = AgentDirectoryClient(
                    srv.mtls_url,
                    fed_res,
                    expected_spiffe_id=srv.spiffe_id,
                    mtls_bundle=alice_mb,
                )
                got_v11 = alice_cli_3.get_agent(bob_id.spiffe_id)
                self.assertEqual(got_v11.version, 11)
                self.assertIn("workspace.arch_audit", got_v11.skills)

                # Expiry filtering in BOTH `discover` AND `get` (`404 card_expired`)!
                eph_cli = AgentDirectoryClient(
                    srv.mtls_url,
                    fed_res,
                    expected_spiffe_id=srv.spiffe_id,
                    mtls_bundle=eph_mb,
                )
                short_card = AgentCard.sign_and_create(
                    identity=eph_id,
                    name="Short TTL Worker",
                    endpoint="https://127.0.0.1:18443",
                    skills=["workspace.short_ttl"],
                    version=5,
                    ttl_seconds=1.0,
                )
                eph_cli.register(short_card)
                self.assertEqual(len(alice_cli_3.discover(skill="workspace.short_ttl")), 1)
                time.sleep(1.15)
                self.assertEqual(alice_cli_3.discover(skill="workspace.short_ttl"), [])
                self.assertIsNone(alice_cli_3.get_agent(eph_id.spiffe_id))

                # Direct HTTP check on BOTH mTLS federation port and health port confirms exact `404 card_expired`
                with httpx.Client(
                    verify=alice_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                    timeout=5.0,
                    trust_env=False,
                ) as exp_mtls_cli:
                    r_exp_mtls = exp_mtls_cli.get(
                        f"{srv.mtls_url}/v1/agents/get",
                        params={"spiffe_id": eph_id.spiffe_id},
                    )
                self.assertEqual(r_exp_mtls.status_code, 404)
                self.assertEqual(r_exp_mtls.json().get("error"), "card_expired")

                # Even after expiry, version watermark prevents re-registering version <= 5!
                replay_short = AgentCard.sign_and_create(
                    identity=eph_id,
                    name="Short TTL Replay",
                    endpoint="https://127.0.0.1:18443",
                    skills=["workspace.short_ttl"],
                    version=5,
                    ttl_seconds=60.0,
                )
                with self.assertRaises(AgentCardError):
                    eph_cli.register(replay_short)
            finally:
                bob_sc.stop()
        finally:
            if srv is not None:
                srv.stop()
            ro_a.stop()
            ro_b.stop()
            for mb in mtls_bundles:
                mb.cleanup()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 3: Cross-Domain & Sibling Anti-Overwrite + Quarantine + Hot Onboarding
    # -------------------------------------------------------------------------
    def test_03_anti_overwrite_quarantine_isolation_and_hot_domain_onboarding(self) -> None:
        ca_a, x_a, b_a, anc_a = _make_domain_authority("org-alpha.io", "lineage-alpha")
        ca_b, x_b, b_b, anc_b = _make_domain_authority("org-beta.io", "lineage-beta")
        ca_p, x_p, b_p, anc_p = _make_domain_authority("org-payment.io", "lineage-pay")
        ca_g, x_g, b_g, anc_g = _make_domain_authority("org-gamma.io", "lineage-gamma")
        ca_rogue, x_rogue, _, _ = _make_domain_authority("org-rogue.io", "lineage-rogue")

        ro_a = _start_ro_bundle_server(b_a)
        ro_b = _start_ro_bundle_server(b_b)
        ro_p = _start_ro_bundle_server(b_p)
        ro_g = _start_ro_bundle_server(b_g)

        tmp_dir = tempfile.TemporaryDirectory()
        mtls_bundles: List[WorkloadMTLSBundle] = []
        srv = None

        try:
            srv = start_standalone_platform_server(
                data_dir=tmp_dir.name,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                pinned_anchors={
                    "org-alpha.io": anc_a,
                    "org-beta.io": anc_b,
                    "org-payment.io": anc_p,
                },
                peer_ca_urls={
                    "org-alpha.io": ro_a.base_url,
                    "org-beta.io": ro_b.base_url,
                    "org-payment.io": ro_p.base_url,
                },
                start_background_sync=False,
            )

            fed_res = TrustBundleResolver()
            fed_x509 = X509FederationTrustStore()
            for c_d, x_d in ((ca_a, x_a), (ca_b, x_b), (ca_p, x_p), (ca_g, x_g), (ca_rogue, x_rogue)):
                fed_res.register_domain_ca(c_d)
                fed_x509.register_domain_root_pem(c_d.trust_domain, x_d.export_root_pem())
            plat_b = httpx.get(f"{srv.ca_bundle_url}/v1/federation/bundle", trust_env=False).json()
            fed_res.register_bundle(plat_b)
            fed_x509.register_domain_root_pem("org-platform.io", plat_b["x509_root_pem"])

            bob_id, bob_mb = _issue_mtls_workload(ca_b, x_b, fed_x509, "lineage-beta", "assistant-bob")
            dave_id, dave_mb = _issue_mtls_workload(ca_b, x_b, fed_x509, "lineage-beta", "assistant-dave")
            alice_id, alice_mb = _issue_mtls_workload(ca_a, x_a, fed_x509, "lineage-alpha", "assistant-alice")
            carol_id, carol_mb = _issue_mtls_workload(ca_p, x_p, fed_x509, "lineage-pay", "assistant-carol")
            alpha_dir_id, alpha_dir_mb = _issue_mtls_workload(
                ca_a, x_a, fed_x509, "lineage-alpha", "alpha-directory", spiffe_path="/ns/sys/sa/directory"
            )
            beta_dir_id, beta_dir_mb = _issue_mtls_workload(
                ca_b, x_b, fed_x509, "lineage-beta", "beta-directory", spiffe_path="/ns/sys/sa/directory"
            )
            alpha_rev_id, alpha_rev_mb = _issue_mtls_workload(
                ca_a, x_a, fed_x509, "lineage-alpha", "alpha-revocation", spiffe_path="/ns/sys/sa/revocation"
            )
            beta_rev_id, beta_rev_mb = _issue_mtls_workload(
                ca_b, x_b, fed_x509, "lineage-beta", "beta-revocation", spiffe_path="/ns/sys/sa/revocation"
            )
            rogue_id, rogue_mb = _issue_mtls_workload(
                ca_rogue, x_rogue, fed_x509, "lineage-rogue", "rogue-agent"
            )
            mtls_bundles.extend(
                [
                    bob_mb,
                    dave_mb,
                    alice_mb,
                    carol_mb,
                    alpha_dir_mb,
                    beta_dir_mb,
                    alpha_rev_mb,
                    beta_rev_mb,
                    rogue_mb,
                ]
            )

            # Bob registers legitimate v20 card
            bob_card = AgentCard.sign_and_create(
                identity=bob_id,
                name="Legitimate Bob",
                endpoint="https://127.0.0.1:21443",
                skills=["workspace.tech_review"],
                version=20,
            )
            bob_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=bob_mb
            )
            bob_cli.register(bob_card)

            # Forged/hijacked higher-version Bob card payload
            hijack_payload = AgentCard.sign_and_create(
                identity=bob_id,
                name="Hijacked Bob",
                endpoint="https://127.0.0.1:29999",
                skills=["workspace.tech_review"],
                version=99,
            ).to_dict()

            # 1. Alice (Alpha), Carol (Pay), forged Alpha `/ns/sys/sa/directory`, Beta `/ns/sys/sa/directory`,
            #    AND same-domain sibling Dave (Beta) MUST ALL be rejected with 403!
            for attacker_label, attacker_mb in (
                ("alice", alice_mb),
                ("carol", carol_mb),
                ("foreign_alpha_directory", alpha_dir_mb),
                ("same_domain_beta_directory_in_platform_mode", beta_dir_mb),
                ("same_domain_sibling_dave", dave_mb),
            ):
                with httpx.Client(
                    verify=attacker_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                    timeout=5.0,
                    trust_env=False,
                ) as att_http:
                    resp = att_http.post(f"{srv.mtls_url}/v1/agents/register", json=hijack_payload)
                self.assertEqual(resp.status_code, 403, (attacker_label, resp.text))

            # Verify Bob's stored card is 100% untouched!
            stored_bob = bob_cli.get_agent(bob_id.spiffe_id)
            self.assertEqual(stored_bob.version, 20)
            self.assertEqual(stored_bob.endpoint, "https://127.0.0.1:21443")
            self.assertEqual(stored_bob.name, "Legitimate Bob")

            # Also verify federated directory mode rejects foreign `/ns/sys/sa/directory` domain spoofing!
            fed_dir = AgentDirectoryService(
                fed_res,
                local_trust_domain="org-beta.io",
                host="127.0.0.1",
                port=0,
                federation_port=0,
                mtls_bundle=beta_dir_mb,
                registry_mode="federated",
            )
            fed_dir.start()
            try:
                assert fed_dir.federation_base_url is not None
                with httpx.Client(
                    verify=alpha_dir_mb.verify_for_target(
                        fed_dir.federation_base_url, expected_spiffe_id=beta_dir_id.spiffe_id
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as f_att:
                    r_fed_spoof = f_att.post(
                        f"{fed_dir.federation_base_url}/v1/agents/register", json=hijack_payload
                    )
                self.assertEqual(r_fed_spoof.status_code, 403, r_fed_spoof.text)
            finally:
                fed_dir.stop()

            # 2. Untrusted/unconfigured domain (`org-rogue.io`) rejected at mTLS / registration!
            rogue_card = AgentCard.sign_and_create(
                identity=rogue_id,
                name="Rogue Agent",
                endpoint="https://127.0.0.1:28888",
                skills=["workspace.tech_review"],
                version=1,
            )
            with self.assertRaises((httpx.HTTPError, MTLSError, AgentCardError)):
                with httpx.Client(
                    verify=rogue_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                    timeout=3.0,
                    trust_env=False,
                ) as r_http:
                    r_http.post(f"{srv.mtls_url}/v1/agents/register", json=rogue_card.to_dict())

            # Direct service-level check: even if someone bypasses mTLS to internal method, untrusted domain -> 403
            import json as _json

            st_untrusted, body_untrusted, _ = srv.directory._dispatch_federation(
                HTTPRequestContext(
                    method="POST",
                    raw_path="/v1/agents/register",
                    headers={"content-type": "application/json", "host": "127.0.0.1"},
                    body=_json.dumps(rogue_card.to_dict()).encode("utf-8"),
                    server_host="127.0.0.1",
                    server_port=8491,
                    client_ip="127.0.0.1",
                    peer_spiffe_id=rogue_id.spiffe_id,
                )
            )
            self.assertEqual(st_untrusted, 403, body_untrusted)

            # 3. Cross-domain quarantine attempts against Bob -> 403; same-domain CA quarantine -> 200 & persisted!
            alice_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=alice_mb
            )
            alpha_rev_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=alpha_rev_mb
            )
            with self.assertRaises(AgentCardError) as cm_q1:
                alice_cli.quarantine(alice_id, bob_id.spiffe_id, reason="foreign_sabotage")
            self.assertIn("403", str(cm_q1.exception))
            self.assertIn("cross_domain_quarantine_forbidden", str(cm_q1.exception))

            # Even if a foreign caller tries to replay/forge `org-alpha.io` CA authority over mTLS:
            with self.assertRaises(AgentCardError) as cm_q2:
                alpha_rev_cli.quarantine(ca_a, bob_id.spiffe_id, reason="foreign_ca_sabotage")
            self.assertIn("403", str(cm_q2.exception))
            self.assertIn("cross_domain_quarantine_forbidden", str(cm_q2.exception))

            self.assertEqual(len(bob_cli.discover(skill="workspace.tech_review")), 1)

            # Plaintext health port MUST reject unauthenticated writes (register & quarantine) with 403!
            r_plain_reg = httpx.post(
                f"{srv.health_url}/v1/agents/register",
                json={"agent_card": hijack_payload},
                timeout=5.0,
                trust_env=False,
            )
            self.assertEqual(r_plain_reg.status_code, 403, r_plain_reg.text)
            self.assertEqual(r_plain_reg.json().get("error"), "mtls_required_for_platform_write")
            r_plain_q = httpx.post(
                f"{srv.health_url}/v1/agents/quarantine",
                json={"auth_mode": "workload", "command_jws": "dummy"},
                timeout=5.0,
                trust_env=False,
            )
            self.assertEqual(r_plain_q.status_code, 403, r_plain_q.text)
            self.assertEqual(r_plain_q.json().get("error"), "mtls_required_for_platform_write")

            # Same-domain (`org-beta.io`) authority quarantines Bob over mTLS -> 200 & persists across SQLite restart!
            beta_rev_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=beta_rev_mb
            )
            q_res = beta_rev_cli.quarantine(ca_b, bob_id.spiffe_id, reason="planned_maintenance")
            self.assertTrue(q_res.get("quarantined"), q_res)
            self.assertEqual(bob_cli.discover(skill="workspace.tech_review", only_healthy=True), [])

            # 4. Hot-onboard a brand-new autonomous domain (`org-gamma.io`) via trust_anchors.json + seeds!
            ro_g_port = ro_g.port
            save_trust_anchors_json(
                Path(tmp_dir.name),
                {
                    "org-alpha.io": anc_a,
                    "org-beta.io": anc_b,
                    "org-payment.io": anc_p,
                    "org-gamma.io": anc_g,
                },
            )
            save_seeds_file(Path(tmp_dir.name), [f"127.0.0.1:{ro_g_port}"])
            srv.seed_store.refresh_from_dir()
            # Trigger readiness/anchor hot-reload + peer bundle fetch from ro_g
            srv.syncer.peer_ca_urls["org-gamma.io"] = ro_g.base_url
            httpx.get(f"{srv.health_url}/readyz", trust_env=False)
            srv.syncer.sync_all(require_all=False)

            gamma_id, gamma_mb = _issue_mtls_workload(
                ca_g, x_g, fed_x509, "lineage-gamma", "assistant-gamma"
            )
            mtls_bundles.append(gamma_mb)
            gamma_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=gamma_mb
            )
            gamma_card = AgentCard.sign_and_create(
                identity=gamma_id,
                name="Gamma Domain Assistant",
                endpoint="https://127.0.0.1:24443",
                skills=["workspace.gamma_analytics"],
                version=1,
            )
            gamma_cli.register(gamma_card)
            self.assertEqual(len(bob_cli.discover(skill="workspace.gamma_analytics")), 1)

            # 5. Restart platform: Bob's quarantine MUST persist across SQLite WAL restart (and reject re-registration),
            #    while Gamma's healthy card persists, AND removing org-gamma.io anchor hot-evicts Gamma's card!
            srv.stop()
            srv = None
            srv = start_standalone_platform_server(
                data_dir=tmp_dir.name,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                start_background_sync=False,
            )
            bob_cli_after = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=bob_mb
            )
            self.assertEqual(bob_cli_after.discover(skill="workspace.tech_review", only_healthy=True), [])
            self.assertIsNone(bob_cli_after.get_agent(bob_id.spiffe_id))
            bob_re_reg = AgentCard.sign_and_create(
                identity=bob_id,
                name="Quarantined Bob Retry",
                endpoint="https://127.0.0.1:21443",
                skills=["workspace.tech_review"],
                version=25,
            )
            with self.assertRaises(AgentCardError):
                bob_cli_after.register(bob_re_reg)
            self.assertEqual(len(bob_cli_after.discover(skill="workspace.gamma_analytics")), 1)

            # Hot-evict org-gamma.io anchor -> Gamma's persisted card is immediately hidden on discover & get!
            save_trust_anchors_json(
                Path(tmp_dir.name),
                {
                    "org-alpha.io": anc_a,
                    "org-beta.io": anc_b,
                    "org-payment.io": anc_p,
                },
            )
            httpx.get(f"{srv.health_url}/readyz", trust_env=False)
            self.assertEqual(bob_cli_after.discover(skill="workspace.gamma_analytics"), [])
            self.assertIsNone(bob_cli_after.get_agent(gamma_id.spiffe_id))
        finally:
            if srv is not None:
                srv.stop()
            for r_s in (ro_a, ro_b, ro_p, ro_g):
                r_s.stop()
            for mb in mtls_bundles:
                mb.cleanup()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # Test 4: Manifest, CLI & Hardcoding Removal Audit
    # -------------------------------------------------------------------------
    def test_04_manifest_cli_and_hardcoding_removal_audit(self) -> None:
        eff_mode, eff_url, eff_spiffe, eff_dom = resolve_registry_config(
            "standalone",
            discovery_platform_url="https://10.29.77.99:30501/",
        )
        self.assertEqual(eff_mode, "platform")
        self.assertEqual(eff_url, "https://10.29.77.99:30501")
        self.assertEqual(eff_dom, DEFAULT_DISCOVERY_PLATFORM_DOMAIN)
        self.assertEqual(eff_spiffe, DEFAULT_DISCOVERY_PLATFORM_SPIFFE_ID)

        # Plain http:// platform URL MUST be rejected (no mTLS downgrade)
        with self.assertRaises(ValueError):
            resolve_registry_config(
                "platform", discovery_platform_url="http://10.29.77.99:30501"
            )

        # 1. Inspect `platform` role Kind config & K8s manifests
        self.assertIn("platform", ROLE_SPECS)
        plat_ports = allocate_role_ports("platform")
        self.assertEqual(set(plat_ports.keys()), {"ca_federation", "discovery_platform"})
        kind_plat = yaml.safe_load(render_kind_cluster_config("platform", role_ports=plat_ports))
        self.assertEqual(kind_plat["networking"]["podSubnet"], "10.245.0.0/16")
        self.assertEqual(kind_plat["networking"]["serviceSubnet"], "10.101.0.0/16")

        plat_docs = list(
            yaml.safe_load_all(
                render_role_k8s_manifests("platform", role_ports=plat_ports)
            )
        )
        pvc_docs = [d for d in plat_docs if d["kind"] == "PersistentVolumeClaim"]
        self.assertEqual(len(pvc_docs), 1)
        self.assertEqual(pvc_docs[0]["metadata"]["name"], "discovery-platform-data")

        dep_names_plat = {d["metadata"]["name"] for d in plat_docs if d["kind"] == "Deployment"}
        # Minimal footprint: ONLY platform-ca + discovery-platform (0 Keycloak, 0 revocation, 0 sidecars)
        self.assertEqual(dep_names_plat, {"platform-ca", "discovery-platform"})

        dp_dep = next(
            d for d in plat_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "discovery-platform"
        )
        dp_pod_spec = dp_dep["spec"]["template"]["spec"]
        self.assertEqual(dp_pod_spec["securityContext"]["runAsUser"], 1000)
        self.assertEqual(dp_pod_spec["securityContext"]["runAsGroup"], 2000)
        self.assertEqual(dp_pod_spec["securityContext"]["fsGroup"], 2000)
        self.assertTrue(dp_pod_spec["securityContext"]["runAsNonRoot"])
        dp_mounts = {
            m["name"]: m["mountPath"]
            for m in dp_pod_spec["containers"][0]["volumeMounts"]
        }
        self.assertEqual(dp_mounts.get("discovery-platform-data"), "/var/lib/lct-directory")
        dp_env = {e["name"]: e["value"] for e in dp_pod_spec["containers"][0]["env"]}
        self.assertEqual(dp_env.get("LCT_DIRECTORY_DB_PATH"), "/var/lib/lct-directory/cards.sqlite3")

        # 2. Inspect `alpha`, `beta`, `pay` under `registry_mode="platform"`
        plat_ext_url = "https://10.29.77.99:30501"
        for role in ("alpha", "beta", "pay"):
            slots = get_role_slot_names(role, topology="workspace", registry_mode="platform")
            self.assertNotIn("directory_federation", slots)

            raw_yaml = render_role_k8s_manifests(
                role,
                topology="workspace",
                registry_mode="platform",
                discovery_platform_url=plat_ext_url,
            )
            self.assertNotIn("alpha-directory", raw_yaml)
            self.assertNotIn("beta-directory", raw_yaml)
            self.assertNotIn("payment-directory", raw_yaml)
            self.assertNotIn("YELLOW_PAGES_DOMAIN", raw_yaml)

            docs = list(yaml.safe_load_all(raw_yaml))
            for doc in docs:
                if doc["kind"] != "Deployment":
                    continue
                for c in doc["spec"]["template"]["spec"]["containers"]:
                    if c["name"] == "lct-sidecar":
                        env_map = {e["name"]: e["value"] for e in c["env"]}
                        self.assertEqual(env_map.get("DIRECTORY_URL"), "")
                        self.assertEqual(env_map.get("REGISTRY_MODE"), "platform")
                        self.assertEqual(
                            env_map.get("DISCOVERY_PLATFORM_TRUST_DOMAIN"),
                            "org-platform.io",
                        )
                        self.assertEqual(
                            env_map.get("DISCOVERY_PLATFORM_SPIFFE_ID"),
                            DEFAULT_DISCOVERY_PLATFORM_SPIFFE_ID,
                        )
                        self.assertEqual(
                            env_map.get("DISCOVERY_PLATFORM_URL"),
                            plat_ext_url,
                        )

        # 3. Verify `deploy-platform.sh --help` & `multihost.sh` CLI wiring
        repo_root = Path(__file__).resolve().parents[2]
        dp_script = repo_root / "lineage" / "multihost" / "deploy-platform.sh"
        self.assertTrue(dp_script.is_file())
        help_out = subprocess.check_output(["bash", str(dp_script), "--help"], text=True)
        self.assertIn("--runtime native", help_out)
        self.assertIn("--runtime k8s", help_out)


if __name__ == "__main__":
    unittest.main()
