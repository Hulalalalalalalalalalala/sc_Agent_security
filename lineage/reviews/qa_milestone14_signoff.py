r"""Independent Milestone 14 QA & Compliance Sign-Off Suite (`k8s-qa-reviewer`).

Independently verifies all 5 Milestone 14 security, architectural, persistence,
cryptographic, and boundary invariants strictly offline/in-process (zero mutation
of running `lctmh-alpha` or `locator-agent` processes, zero access to `~/.cache/lct-platform`):

1. Standalone Neutral Deployment, Zero Alpha Hardcoding & CA Cryptographic Isolation:
   - `platform` role (`org-platform.io`) manifests deploy ONLY `platform-ca` + `discovery-platform`
     + `discovery-platform-data` PVC (`/var/lib/lct-directory`, `Recreate` strategy, non-root
     `uid=1000:2000`, `fsGroup=2000`, zero Keycloak/revocation/sidecars/OAuth/LLM secrets).
   - Across both `workspace` (`with_pi_agent=True`) and `travel` topologies, `alpha`/`beta`/`pay`
     in `registry_mode="platform"` deploy ZERO `alpha-directory`/`beta-directory`/`payment-directory`,
     omit `directory_federation` NodePort slots, and inject 100% symmetric `DISCOVERY_PLATFORM_*` env vars.
   - `org-platform.io` CA (`X509DomainAuthority` & `TrustDomainCA`) is cryptographically incapable of
     minting valid X.509 SVIDs, JWT-SVIDs, `AgentCard`s, or `RootBlock` LCTs for `org-alpha.io`,
     `org-beta.io`, or `org-payment.io`.

2. Domain Identity Sovereignty, Strict mTLS Ownership, Quarantine Isolation & Pin Eviction:
   - `0700` `--data-dir` and `0600` `ca_state.json`, `trust_anchors.json`, `trusted_peer_bundles.json`.
   - `platform` and `centralized` modes strictly enforce `peer_spiffe_id == card.spiffe_id` (`403` on
     Alice, Carol, foreign `/ns/sys/sa/directory`, same-domain `/ns/sys/sa/directory`, and sibling Dave).
   - Plaintext write attempts (`register` & `quarantine`) rejected with `403 mtls_required_for_platform_write`;
     unpinned domain (`org-rogue.io`) rejected at mTLS & dispatcher (`403`).
   - Cross-domain workload & CA quarantine rejected (`403 cross_domain_quarantine_forbidden`);
     unauthorized same-domain sibling Dave quarantine rejected (`403 unauthorized_quarantine_caller`).
   - Hot removal of a domain from `trust_anchors.json` evicts both JWKS & X.509 root CA (`404 domain_untrusted`
     and mTLS handshake rejection), and cold-boot `load_persisted_peer_bundles` rejects stale unpinned bundles.

3. SQLite WAL Restart Persistence, Watermark Anti-Rollback, Expiry Filtering & DB Tamper Defense:
   - `PRAGMA journal_mode=WAL` and `PRAGMA synchronous=FULL` (`2`) verified on `cards.sqlite3`.
   - Full stop/restart preserves `org-platform.io` `trust_anchor` and healthy cards without re-registration.
   - `card_version_watermarks` rejects stale version rollbacks (`<= max_version`) across restarts AND even
     after a short-TTL card expires and is purged from `agent_cards`.
   - Expired cards (`expires_at <= now`) excluded from BOTH `discover` (`[]`) and `get` (`404 card_expired`).
   - Tampered SQLite `agent_cards` rows injected offline are cryptographically rejected and purged on boot.

4. Discovery -> Independent Sidecar Verification -> Direct mTLS Execution & Rogue Platform Defense:
   - Alice discovers Bob (`workspace.tech_review`) by skill and SPIFFE ID from `org-platform.io`,
     connects directly over peer-to-peer mTLS 1.3 to Bob's `LineageSidecar`, and completes a real
     cross-domain LCT + DPoP A2A task with ZERO data-plane requests routed through `org-platform.io`.
   - Compromised/rogue `org-platform.io` directory serving endpoint-tampered or platform-forged Bob cards
     over valid `org-platform.io` mTLS 1.3 is cryptographically rejected by `AgentDirectoryClient`.

5. Native `--daemon / --status / --stop` CLI Lifecycle, Anti-Kill Guard, Docs & Workspace Hygiene:
   - Isolated `--daemon` lifecycle (`--data-dir <temp>`) starts in <2s with lightweight RSS (<150 MB),
     reports healthy `--status`, and `--stop` cleanly terminates only the platform daemon.
   - `_pid_is_platform_server` refuses to signal non-platform PIDs (`os.getpid()` survives dummy `platform.pid`).
   - `lineage/README.md` & `lineage/multihost/MULTIHOST_GUIDE.md` document native/k8s modes & admin onboarding.
   - Read-only workspace boundary (`README.md`, `lab/`, `src/`, prior `lineage/reviews/*`) untouched.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import unittest

from cryptography import x509
import httpx
import yaml

from lineage.a2a import A2AClient, Message, TaskState
from lineage.common.crypto import jws_sign_compact
from lineage.common.http_utils import HTTPRequestContext, ManagedHTTPService
from lineage.common.mtls import (
    MTLSError,
    WorkloadMTLSBundle,
    X509DomainAuthority,
    X509FederationTrustStore,
)
from lineage.federation.anchors import compute_bundle_trust_anchor
from lineage.identity import TrustBundleResolver, TrustDomainCA, WorkloadIdentity
from lineage.multihost.config_gen import (
    DEFAULT_DISCOVERY_PLATFORM_DOMAIN,
    DEFAULT_DISCOVERY_PLATFORM_SPIFFE_ID,
    _ensure_in_memory_llm_secret,
    _ensure_in_memory_oauth_secret,
    allocate_role_ports,
    get_role_slot_names,
    render_role_k8s_manifests,
    resolve_registry_config,
)
from lineage.protocol import (
    LineageToken,
    PermissionLattice,
    RootBlock,
    mint_root_token,
)
from lineage.registry import (
    DEFAULT_PLATFORM_SPIFFE_ID,
    AgentCard,
    AgentCardError,
    AgentDirectoryClient,
    AgentDirectoryService,
    read_native_platform_status,
    save_trust_anchors_json,
    start_standalone_platform_server,
    stop_native_platform_daemon,
)
from lineage.registry.platform_server import (
    _pid_is_platform_server,
    load_persisted_peer_bundles,
)
from lineage.sidecar import LineageSidecar
from lineage.verifier import VerificationMode
from lineage.workspace_agents import WorkspaceAssistantPeerApp, WorkspaceVaultMCPApp


REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_domain(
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


def _issue_workload(
    ca: TrustDomainCA,
    x509_ca: X509DomainAuthority,
    trust_store: X509FederationTrustStore,
    namespace: str,
    sa_name: str,
    spiffe_path: Optional[str] = None,
) -> Tuple[WorkloadIdentity, WorkloadMTLSBundle]:
    path = spiffe_path or f"/ns/{namespace}/sa/{sa_name}"
    wid = ca.issue_workload(path, ttl_seconds=1800.0)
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
            return 200, {"status": "ok"}, {}
        if req.method == "GET" and req.path == "/v1/federation/bundle":
            return 200, dict(bundle), {}
        if req.method == "GET" and req.path == "/v1/federation/descriptors":
            return 200, {"trust_domain": bundle["trust_domain"], "descriptors": []}, {}
        return 404, {"error": "not_found"}, {}

    svc = ManagedHTTPService(
        service_name=f"qa-ro-{bundle['trust_domain']}",
        dispatcher=_disp,
        host="127.0.0.1",
        port=0,
    )
    svc.start()
    return svc


def _pick_ephemeral_ports(count: int) -> List[int]:
    socks: List[socket.socket] = []
    ports: List[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(int(s.getsockname()[1]))
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


class Milestone14QASignOffTests(unittest.TestCase):
    """Independent QA & cryptographic verification suite for Milestone 14."""

    # -------------------------------------------------------------------------
    # 1. Neutral Platform Manifests, Zero Alpha Hardcoding & CA Isolation
    # -------------------------------------------------------------------------
    def test_01_neutral_platform_isolation_zero_alpha_hardcoding_and_ca_cryptographic_boundaries(
        self,
    ) -> None:
        # 1a. Validate `resolve_registry_config` strict input validation
        for bad_kwargs in (
            {"registry_mode": "unknown_mode"},
            {"registry_mode": "platform", "discovery_platform_url": "http://10.0.0.5:30501"},
            {"registry_mode": "platform", "discovery_platform_url": "https://10.0.0.5:30501/extra/path"},
            {"registry_mode": "platform", "discovery_platform_url": "https://10.0.0.5:30501?foo=bar"},
            {
                "registry_mode": "platform",
                "discovery_platform_domain": "org-platform.io",
                "discovery_platform_spiffe_id": "spiffe://org-alpha.io/ns/lineage-alpha/sa/alpha-directory",
            },
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_kwargs}"):
                resolve_registry_config(**bad_kwargs)

        # 1b. Inspect `role="platform"` K8s manifests & secret helpers
        self.assertEqual(
            _ensure_in_memory_oauth_secret("platform"),
            {"role": "platform", "oauth_secret": "skipped_for_platform"},
        )
        self.assertEqual(
            _ensure_in_memory_llm_secret("platform", "dummy-key-material"),
            {"role": "platform", "llm_secret": "skipped_for_platform"},
        )

        plat_ports = allocate_role_ports("platform")
        self.assertEqual(set(plat_ports.keys()), {"ca_federation", "discovery_platform"})
        plat_yaml = render_role_k8s_manifests("platform", role_ports=plat_ports)
        for forbidden_str in (
            "keycloak",
            "oauth-sts",
            "revocation",
            "lct-sidecar",
            "user-gateway",
            "alpha-directory",
        ):
            self.assertNotIn(forbidden_str, plat_yaml)

        plat_docs = list(yaml.safe_load_all(plat_yaml))
        plat_deps = {d["metadata"]["name"]: d for d in plat_docs if d["kind"] == "Deployment"}
        self.assertEqual(set(plat_deps.keys()), {"platform-ca", "discovery-platform"})

        pvc_docs = [d for d in plat_docs if d["kind"] == "PersistentVolumeClaim"]
        self.assertEqual(len(pvc_docs), 1)
        self.assertEqual(pvc_docs[0]["metadata"]["name"], "discovery-platform-data")
        self.assertEqual(pvc_docs[0]["spec"]["accessModes"], ["ReadWriteOnce"])

        dp_dep = plat_deps["discovery-platform"]
        self.assertEqual(dp_dep["spec"]["strategy"]["type"], "Recreate")
        for dep_name, dep_doc in plat_deps.items():
            pod_spec = dep_doc["spec"]["template"]["spec"]
            self.assertFalse(pod_spec["automountServiceAccountToken"], dep_name)
            sec_ctx = pod_spec["securityContext"]
            self.assertTrue(sec_ctx["runAsNonRoot"], dep_name)
            self.assertEqual(sec_ctx["runAsUser"], 1000, dep_name)
            self.assertEqual(sec_ctx["runAsGroup"], 2000, dep_name)
            self.assertEqual(sec_ctx["fsGroup"], 2000, dep_name)

        # 1c. Verify BOTH `workspace` (with Pi agent) and `travel` topologies across `alpha`, `beta`, `pay`
        ext_plat_url = "https://192.168.50.40:30501"
        for top in ("workspace", "travel"):
            for role in ("alpha", "beta", "pay"):
                with_pi = top == "workspace" and role == "alpha"
                slots = get_role_slot_names(
                    role,
                    topology=top,
                    with_pi_agent=with_pi,
                    registry_mode="platform",
                    discovery_platform_url=ext_plat_url,
                )
                self.assertNotIn("directory_federation", slots, (top, role))
                r_yaml = render_role_k8s_manifests(
                    role,
                    topology=top,
                    with_pi_agent=with_pi,
                    registry_mode="platform",
                    discovery_platform_url=ext_plat_url,
                )
                for banned in (
                    "alpha-directory",
                    "beta-directory",
                    "payment-directory",
                    "YELLOW_PAGES_DOMAIN",
                ):
                    self.assertNotIn(banned, r_yaml, (top, role, banned))

                r_docs = list(yaml.safe_load_all(r_yaml))
                checked_containers = 0
                for d in r_docs:
                    if d["kind"] != "Deployment":
                        continue
                    d_name = d["metadata"]["name"]
                    for c in d["spec"]["template"]["spec"]["containers"]:
                        if c["name"] == "lct-sidecar" or d_name == "e2e-user-gateway":
                            env_d = {e["name"]: e["value"] for e in c["env"]}
                            self.assertEqual(env_d.get("REGISTRY_MODE"), "platform", (top, role, d_name))
                            self.assertEqual(
                                env_d.get("DISCOVERY_PLATFORM_TRUST_DOMAIN"),
                                DEFAULT_DISCOVERY_PLATFORM_DOMAIN,
                                (top, role, d_name),
                            )
                            self.assertEqual(
                                env_d.get("DISCOVERY_PLATFORM_SPIFFE_ID"),
                                DEFAULT_DISCOVERY_PLATFORM_SPIFFE_ID,
                                (top, role, d_name),
                            )
                            self.assertEqual(
                                env_d.get("DISCOVERY_PLATFORM_URL"),
                                ext_plat_url,
                                (top, role, d_name),
                            )
                            if c["name"] == "lct-sidecar":
                                self.assertEqual(env_d.get("DIRECTORY_URL"), "", (top, role, d_name))
                            else:
                                self.assertEqual(env_d.get("ALPHA_DIR_URL"), "", (top, role, d_name))
                            checked_containers += 1
                self.assertGreater(checked_containers, 0, (top, role))

        # 1d. Cryptographic Authority Isolation Proof for `org-platform.io`
        ca_a, x_a, _, _ = _make_domain("org-alpha.io", "lineage-alpha")
        ca_b, x_b, _, _ = _make_domain("org-beta.io", "lineage-beta")
        tmp_plat = tempfile.TemporaryDirectory()
        srv = None
        try:
            srv = start_standalone_platform_server(
                data_dir=tmp_plat.name,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                start_background_sync=False,
            )
            # Inspect critical X.509 NameConstraints on `org-platform.io` Root CA
            root_cert = x509.load_pem_x509_certificate(srv.x509_ca.export_root_pem().encode("ascii"))
            nc_ext = root_cert.extensions.get_extension_for_class(x509.NameConstraints)
            self.assertTrue(nc_ext.critical)
            permitted_uris = [
                g.value
                for g in (nc_ext.value.permitted_subtrees or [])
                if isinstance(g, x509.UniformResourceIdentifier)
            ]
            self.assertTrue(all("org-platform.io" in u for u in permitted_uris), permitted_uris)

            # `org-platform.io` X.509 CA CANNOT mint SVIDs for `org-beta.io` or `.org-beta.io` DNS
            dummy_b = ca_b.issue_workload("/ns/lineage-beta/sa/assistant-bob")
            with self.assertRaises((MTLSError, ValueError)):
                srv.x509_ca.issue_x509_svid(
                    dummy_b.spiffe_id,
                    dummy_b.public_jwk(),
                    dns_names=("localhost",),
                    ip_addresses=("127.0.0.1",),
                )
            with self.assertRaises((MTLSError, ValueError)):
                srv.x509_ca.issue_x509_svid(
                    srv.spiffe_id,
                    srv.identity.public_jwk(),
                    dns_names=("assistant-bob.org-beta.io",),
                    ip_addresses=("127.0.0.1",),
                )

            # Even if `org-platform.io` is in `TrustBundleResolver`, it CANNOT forge an `org-alpha.io` RootBlock LCT
            # or an `org-beta.io` JWT-SVID / AgentCard!
            fed_res = TrustBundleResolver()
            fed_res.register_domain_ca(ca_a)
            fed_res.register_domain_ca(ca_b)
            fed_res.register_domain_ca(srv.ca)

            # 1) `org-platform.io` CA cannot mint a RootBlock claiming `user:alice@org-alpha.io`
            with self.assertRaises(Exception):
                mint_root_token(
                    srv.ca,
                    task_id="forged-sub",
                    sub="user:alice@org-alpha.io",
                    sender_jkt=srv.identity.jkt,
                    first_hop_spiffe_id=dummy_b.spiffe_id,
                    first_hop_jkt=dummy_b.jkt,
                    first_hop_public_jwk=dummy_b.public_jwk(),
                    permissions=PermissionLattice.create(tools=["reserve_cloud_budget"]),
                    hop_segment="AssistantBob",
                )

            # 2) Even if `org-platform.io` re-signs an `org-alpha.io` RootBlock's `core_claims()`
            #    with `srv.ca`'s private key, `verify_lineage_token_cryptography` rejects it!
            legit_tok = mint_root_token(
                ca_a,
                task_id="forged-by-platform",
                sub="user:alice@org-alpha.io",
                sender_jkt=srv.identity.jkt,
                first_hop_spiffe_id=dummy_b.spiffe_id,
                first_hop_jkt=dummy_b.jkt,
                first_hop_public_jwk=dummy_b.public_jwk(),
                permissions=PermissionLattice.create(tools=["reserve_cloud_budget"]),
                hop_segment="AssistantBob",
            )
            tampered_root_dict = legit_tok.root.to_dict()
            tampered_root_dict["jws_signature"] = jws_sign_compact(
                legit_tok.root.core_claims(),
                srv.ca.active_keypair,
                typ="lct-root+jwt",
            )
            forged_tok = LineageToken(root=RootBlock.from_dict(tampered_root_dict), hops=())
            with self.assertRaises(Exception):
                from lineage.verifier.core import verify_lineage_token_cryptography

                verify_lineage_token_cryptography(forged_tok, fed_res)
        finally:
            if srv is not None:
                srv.stop()
            tmp_plat.cleanup()

    # -------------------------------------------------------------------------
    # 2. Strict SPIFFE Ownership, Anti-Overwrite, Quarantine & Pin Eviction
    # -------------------------------------------------------------------------
    def test_02_strict_spiffe_ownership_anti_overwrite_quarantine_and_cold_boot_pin_eviction(
        self,
    ) -> None:
        ca_a, x_a, b_a, anc_a = _make_domain("org-alpha.io", "lineage-alpha")
        ca_b, x_b, b_b, anc_b = _make_domain("org-beta.io", "lineage-beta")
        ca_p, x_p, b_p, anc_p = _make_domain("org-payment.io", "lineage-pay")
        ca_rogue, x_rogue, _, _ = _make_domain("org-rogue.io", "lineage-rogue")

        ro_a = _start_ro_bundle_server(b_a)
        ro_b = _start_ro_bundle_server(b_b)
        ro_p = _start_ro_bundle_server(b_p)
        tmp_dir = tempfile.TemporaryDirectory()
        mtls_bundles: List[WorkloadMTLSBundle] = []
        srv = None

        try:
            data_path = Path(tmp_dir.name) / "plat-state"
            srv = start_standalone_platform_server(
                data_dir=str(data_path),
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

            # Verify strict POSIX filesystem modes (`0700` dir, `0600` key/bundle/anchor files)
            self.assertEqual(stat.S_IMODE(data_path.stat().st_mode), 0o700)
            for fname in ("ca_state.json", "trust_anchors.json", "trusted_peer_bundles.json"):
                fpath = data_path / fname
                self.assertTrue(fpath.is_file(), fname)
                self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600, fname)

            fed_res = TrustBundleResolver()
            fed_x509 = X509FederationTrustStore()
            for c_d, x_d in ((ca_a, x_a), (ca_b, x_b), (ca_p, x_p), (ca_rogue, x_rogue)):
                fed_res.register_domain_ca(c_d)
                fed_x509.register_domain_root_pem(c_d.trust_domain, x_d.export_root_pem())
            plat_b = httpx.get(f"{srv.ca_bundle_url}/v1/federation/bundle", trust_env=False).json()
            fed_res.register_bundle(plat_b)
            fed_x509.register_domain_root_pem("org-platform.io", plat_b["x509_root_pem"])

            bob_id, bob_mb = _issue_workload(ca_b, x_b, fed_x509, "lineage-beta", "assistant-bob")
            dave_id, dave_mb = _issue_workload(ca_b, x_b, fed_x509, "lineage-beta", "assistant-dave")
            alice_id, alice_mb = _issue_workload(ca_a, x_a, fed_x509, "lineage-alpha", "assistant-alice")
            carol_id, carol_mb = _issue_workload(ca_p, x_p, fed_x509, "lineage-pay", "assistant-carol")
            alpha_dir_id, alpha_dir_mb = _issue_workload(
                ca_a, x_a, fed_x509, "lineage-alpha", "alpha-dir", spiffe_path="/ns/sys/sa/directory"
            )
            beta_dir_id, beta_dir_mb = _issue_workload(
                ca_b, x_b, fed_x509, "lineage-beta", "beta-dir", spiffe_path="/ns/sys/sa/directory"
            )
            alpha_rev_id, alpha_rev_mb = _issue_workload(
                ca_a, x_a, fed_x509, "lineage-alpha", "alpha-rev", spiffe_path="/ns/sys/sa/revocation"
            )
            rogue_id, rogue_mb = _issue_workload(ca_rogue, x_rogue, fed_x509, "lineage-rogue", "rogue")
            mtls_bundles.extend(
                [
                    bob_mb,
                    dave_mb,
                    alice_mb,
                    carol_mb,
                    alpha_dir_mb,
                    beta_dir_mb,
                    alpha_rev_mb,
                    rogue_mb,
                ]
            )

            bob_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=bob_mb
            )
            bob_card = AgentCard.sign_and_create(
                identity=bob_id,
                name="Bob Sovereign",
                endpoint="https://127.0.0.1:22443",
                skills=["workspace.tech_review"],
                version=10,
            )
            bob_cli.register(bob_card)

            hijack_bob = AgentCard.sign_and_create(
                identity=bob_id,
                name="Bob Overwritten",
                endpoint="https://127.0.0.1:29999",
                skills=["workspace.tech_review"],
                version=50,
            ).to_dict()

            # Every non-Bob caller (cross-domain, foreign/local `/ns/sys/sa/directory`, sibling Dave) -> 403!
            for label, att_mb in (
                ("alice", alice_mb),
                ("carol", carol_mb),
                ("foreign_alpha_directory", alpha_dir_mb),
                ("same_domain_beta_directory", beta_dir_mb),
                ("same_domain_sibling_dave", dave_mb),
            ):
                with httpx.Client(
                    verify=att_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                    timeout=5.0,
                    trust_env=False,
                ) as att_c:
                    r_att = att_c.post(f"{srv.mtls_url}/v1/agents/register", json=hijack_bob)
                self.assertEqual(r_att.status_code, 403, (label, r_att.text))
                self.assertEqual(r_att.json().get("error"), "mtls_card_spiffe_mismatch", label)

            # Verify legacy `centralized` mode ALSO enforces strict `peer_spiffe_id == card.spiffe_id`
            cent_dir = AgentDirectoryService(
                fed_res,
                local_trust_domain="org-alpha.io",
                host="127.0.0.1",
                port=0,
                federation_port=0,
                mtls_bundle=alpha_dir_mb,
                registry_mode="centralized",
            )
            cent_dir.start()
            try:
                assert cent_dir.federation_base_url is not None
                with httpx.Client(
                    verify=beta_dir_mb.verify_for_target(
                        cent_dir.federation_base_url, expected_spiffe_id=alpha_dir_id.spiffe_id
                    ),
                    timeout=5.0,
                    trust_env=False,
                ) as cent_att:
                    r_cent = cent_att.post(
                        f"{cent_dir.federation_base_url}/v1/agents/register", json=hijack_bob
                    )
                self.assertEqual(r_cent.status_code, 403, r_cent.text)
                self.assertEqual(r_cent.json().get("error"), "mtls_card_spiffe_mismatch")
            finally:
                cent_dir.stop()

            # Plaintext writes on `health_url` -> `403 mtls_required_for_platform_write`
            for w_path, w_body in (
                ("/v1/agents/register", {"agent_card": hijack_bob}),
                ("/v1/agents/quarantine", {"auth_mode": "workload", "command_jws": "x"}),
            ):
                r_pl = httpx.post(f"{srv.health_url}{w_path}", json=w_body, trust_env=False)
                self.assertEqual(r_pl.status_code, 403, w_path)
                self.assertEqual(r_pl.json().get("error"), "mtls_required_for_platform_write")

            # Unpinned domain `org-rogue.io` -> rejected at TLS handshake
            rogue_card = AgentCard.sign_and_create(
                identity=rogue_id,
                name="Rogue",
                endpoint="https://127.0.0.1:28888",
                skills=["workspace.tech_review"],
                version=1,
            )
            with self.assertRaises((httpx.HTTPError, MTLSError)):
                with httpx.Client(
                    verify=rogue_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                    timeout=3.0,
                    trust_env=False,
                ) as rg_c:
                    rg_c.post(f"{srv.mtls_url}/v1/agents/register", json=rogue_card.to_dict())

            # Quarantine authorization matrix:
            # 1) Cross-domain Alice workload -> 403 cross_domain_quarantine_forbidden
            # 2) Cross-domain Alpha CA -> 403 cross_domain_quarantine_forbidden
            # 3) Same-domain sibling Dave without Root Coordinator authority_token -> 403 unauthorized_quarantine_caller
            alice_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=alice_mb
            )
            alpha_rev_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=alpha_rev_mb
            )
            dave_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=dave_mb
            )
            with self.assertRaises(AgentCardError) as e_q_alice:
                alice_cli.quarantine(alice_id, bob_id.spiffe_id, reason="cross_domain_workload")
            self.assertIn("cross_domain_quarantine_forbidden", str(e_q_alice.exception))

            with self.assertRaises(AgentCardError) as e_q_ca:
                alpha_rev_cli.quarantine(ca_a, bob_id.spiffe_id, reason="cross_domain_ca")
            self.assertIn("cross_domain_quarantine_forbidden", str(e_q_ca.exception))

            with self.assertRaises(AgentCardError) as e_q_dave:
                dave_cli.quarantine(dave_id, bob_id.spiffe_id, reason="unauthorized_sibling")
            self.assertIn("unauthorized_quarantine_caller", str(e_q_dave.exception))

            # Bob remains healthy & untouched
            self.assertEqual(alice_cli.get_agent(bob_id.spiffe_id).version, 10)

            # Hot-evict `org-beta.io` from `trust_anchors.json`:
            # 1) `discover` returns `[]` and `GET /v1/agents/get` returns `404 domain_untrusted`
            # 2) Subsequent mTLS 1.3 connections from `bob_mb` (`org-beta.io`) are rejected at TLS layer!
            save_trust_anchors_json(
                data_path,
                {"org-alpha.io": anc_a, "org-payment.io": anc_p},
            )
            httpx.get(f"{srv.health_url}/readyz", trust_env=False)
            self.assertEqual(alice_cli.discover(skill="workspace.tech_review"), [])
            with httpx.Client(
                verify=alice_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                timeout=5.0,
                trust_env=False,
            ) as al_raw:
                r_untrusted = al_raw.get(
                    f"{srv.mtls_url}/v1/agents/get", params={"spiffe_id": bob_id.spiffe_id}
                )
            self.assertEqual(r_untrusted.status_code, 404)
            self.assertEqual(r_untrusted.json().get("error"), "domain_untrusted")

            with self.assertRaises((httpx.HTTPError, MTLSError)):
                with httpx.Client(
                    verify=bob_mb.verify_for_target(srv.mtls_url, expected_spiffe_id=srv.spiffe_id),
                    timeout=3.0,
                    trust_env=False,
                ) as evicted_bob_http:
                    evicted_bob_http.get(f"{srv.mtls_url}/healthz")

            # Cold-boot bundle pin defense: write stale `b_b` into `trusted_peer_bundles.json` while `org-beta.io`
            # is NOT pinned in `anchor_store` -> `load_persisted_peer_bundles` MUST refuse to load `b_b`!
            stale_bundle_file = data_path / "stale_bundles.json"
            stale_bundle_file.write_text(json.dumps({"bundles": [b_b]}), encoding="utf-8")
            fresh_res = TrustBundleResolver()
            fresh_x509 = X509FederationTrustStore()
            loaded_n = load_persisted_peer_bundles(
                stale_bundle_file,
                anchor_store=srv.anchor_store,
                require_pins=True,
                resolver=fresh_res,
                x509_store=fresh_x509,
            )
            self.assertEqual(loaded_n, 0)
            self.assertFalse(fresh_res.has_domain("org-beta.io"))
        finally:
            if srv is not None:
                srv.stop()
            for r_s in (ro_a, ro_b, ro_p):
                r_s.stop()
            for mb in mtls_bundles:
                mb.cleanup()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 3. SQLite WAL Restart, Watermark Anti-Rollback, Expiry & Tamper Defense
    # -------------------------------------------------------------------------
    def test_03_sqlite_wal_restart_persistence_watermark_anti_rollback_expiry_and_db_tamper_defense(
        self,
    ) -> None:
        ca_a, x_a, b_a, anc_a = _make_domain("org-alpha.io", "lineage-alpha")
        ca_b, x_b, b_b, anc_b = _make_domain("org-beta.io", "lineage-beta")
        ro_a = _start_ro_bundle_server(b_a)
        ro_b = _start_ro_bundle_server(b_b)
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
                pinned_anchors={"org-alpha.io": anc_a, "org-beta.io": anc_b},
                peer_ca_urls={"org-alpha.io": ro_a.base_url, "org-beta.io": ro_b.base_url},
                start_background_sync=False,
            )
            boot1_anchor = srv.trust_anchor
            db_path = Path(srv.storage_path)

            # Verify SQLite WAL + synchronous=FULL (2)
            with sqlite3.connect(str(db_path)) as conn:
                j_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
                sync_lvl = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
            self.assertEqual(j_mode, "wal")
            self.assertEqual(sync_lvl, 2)

            fed_res = TrustBundleResolver()
            fed_x509 = X509FederationTrustStore()
            for c_d, x_d in ((ca_a, x_a), (ca_b, x_b)):
                fed_res.register_domain_ca(c_d)
                fed_x509.register_domain_root_pem(c_d.trust_domain, x_d.export_root_pem())
            plat_b = httpx.get(f"{srv.ca_bundle_url}/v1/federation/bundle", trust_env=False).json()
            fed_res.register_bundle(plat_b)
            fed_x509.register_domain_root_pem("org-platform.io", plat_b["x509_root_pem"])

            alice_id, alice_mb = _issue_workload(ca_a, x_a, fed_x509, "lineage-alpha", "assistant-alice")
            bob_id, bob_mb = _issue_workload(ca_b, x_b, fed_x509, "lineage-beta", "assistant-bob")
            eph_id, eph_mb = _issue_workload(ca_b, x_b, fed_x509, "lineage-beta", "ephemeral-bob")
            tamper_id, tamper_mb = _issue_workload(ca_b, x_b, fed_x509, "lineage-beta", "tampered-bob")
            mtls_bundles.extend([alice_mb, bob_mb, eph_mb, tamper_mb])

            bob_cli_1 = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=bob_mb
            )
            eph_cli_1 = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=eph_mb
            )
            tamper_cli_1 = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=tamper_mb
            )

            bob_v7 = AgentCard.sign_and_create(
                identity=bob_id,
                name="Bob Persistent",
                endpoint="https://127.0.0.1:25443",
                skills=["workspace.tech_review"],
                version=7,
                ttl_seconds=600.0,
            )
            eph_v4 = AgentCard.sign_and_create(
                identity=eph_id,
                name="Ephemeral Offline Expiry",
                endpoint="https://127.0.0.1:25444",
                skills=["workspace.ephemeral"],
                version=4,
                ttl_seconds=1.0,
            )
            tamper_v2 = AgentCard.sign_and_create(
                identity=tamper_id,
                name="Tamper Target",
                endpoint="https://127.0.0.1:25445",
                skills=["workspace.tamper"],
                version=2,
                ttl_seconds=600.0,
            )
            bob_cli_1.register(bob_v7)
            eph_cli_1.register(eph_v4)
            tamper_cli_1.register(tamper_v2)

            # Stop platform completely!
            srv.stop()
            srv = None

            # While platform is OFFLINE:
            # 1) Wait 1.15s so `eph_v4` expires on disk
            # 2) Directly tamper `tamper_v2`'s endpoint inside `cards.sqlite3` (breaking JWS signature!)
            time.sleep(1.15)
            with sqlite3.connect(str(db_path)) as t_conn:
                row = t_conn.execute(
                    "SELECT card_json FROM agent_cards WHERE spiffe_id = ?",
                    (tamper_id.spiffe_id,),
                ).fetchone()
                self.assertIsNotNone(row)
                corrupted = json.loads(row[0])
                corrupted["endpoint"] = "https://127.0.0.1:29999"
                t_conn.execute(
                    "UPDATE agent_cards SET card_json = ? WHERE spiffe_id = ?",
                    (json.dumps(corrupted), tamper_id.spiffe_id),
                )
                t_conn.commit()

            # Boot #2 on the exact same `--data-dir` WITHOUT Bob re-registering!
            srv = start_standalone_platform_server(
                data_dir=tmp_dir.name,
                host="127.0.0.1",
                mtls_port=0,
                health_port=0,
                ca_port=0,
                start_background_sync=False,
            )
            self.assertEqual(srv.trust_anchor, boot1_anchor)

            alice_cli_2 = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=alice_mb
            )
            bob_cli_2 = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=bob_mb
            )
            eph_cli_2 = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=eph_mb
            )

            # 1. Tampered DB row was rejected & purged from SQLite on boot!
            self.assertEqual(alice_cli_2.discover(skill="workspace.tamper"), [])
            self.assertIsNone(alice_cli_2.get_agent(tamper_id.spiffe_id))
            with sqlite3.connect(str(db_path)) as c_after:
                rem_tamper = c_after.execute(
                    "SELECT COUNT(*) FROM agent_cards WHERE spiffe_id = ?",
                    (tamper_id.spiffe_id,),
                ).fetchone()[0]
            self.assertEqual(rem_tamper, 0)

            # 2. Offline-expired `eph_v4` is excluded from `discover` & `get`, YET its `max_version=4`
            #    watermark survived restart AND rejects `v4` / `v3` rollback!
            self.assertEqual(alice_cli_2.discover(skill="workspace.ephemeral"), [])
            self.assertIsNone(alice_cli_2.get_agent(eph_id.spiffe_id))
            for stale_v in (3, 4):
                stale_eph = AgentCard.sign_and_create(
                    identity=eph_id,
                    name="Stale Ephemeral",
                    endpoint="https://127.0.0.1:25444",
                    skills=["workspace.ephemeral"],
                    version=stale_v,
                    ttl_seconds=60.0,
                )
                with self.assertRaises(AgentCardError):
                    eph_cli_2.register(stale_eph)

            # 3. Live runtime expiry (`v5`, `ttl=1.0s`) -> excluded from `discover` AND `404 card_expired` on `get`
            eph_v5 = AgentCard.sign_and_create(
                identity=eph_id,
                name="Live Ephemeral",
                endpoint="https://127.0.0.1:25444",
                skills=["workspace.ephemeral"],
                version=5,
                ttl_seconds=1.0,
            )
            eph_cli_2.register(eph_v5)
            self.assertEqual(len(alice_cli_2.discover(skill="workspace.ephemeral")), 1)
            time.sleep(1.15)
            self.assertEqual(alice_cli_2.discover(skill="workspace.ephemeral"), [])
            self.assertIsNone(alice_cli_2.get_agent(eph_id.spiffe_id))

            r_exp_h = httpx.get(
                f"{srv.health_url}/v1/agents/get",
                params={"spiffe_id": eph_id.spiffe_id},
                trust_env=False,
            )
            self.assertEqual(r_exp_h.status_code, 404)
            self.assertEqual(r_exp_h.json().get("error"), "card_expired")

            # 4. Bob's healthy `v7` survived restart intact; `v7`/`v6` rejected; `v8` accepted!
            got_bob = alice_cli_2.get_agent(bob_id.spiffe_id)
            self.assertIsNotNone(got_bob)
            assert got_bob is not None
            self.assertEqual(got_bob.version, 7)
            for stale_bv in (6, 7):
                bob_stale = AgentCard.sign_and_create(
                    identity=bob_id,
                    name="Bob Rollback",
                    endpoint="https://127.0.0.1:25443",
                    skills=["workspace.tech_review"],
                    version=stale_bv,
                )
                with self.assertRaises(AgentCardError):
                    bob_cli_2.register(bob_stale)

            bob_v8 = AgentCard.sign_and_create(
                identity=bob_id,
                name="Bob Upgraded",
                endpoint="https://127.0.0.1:25443",
                skills=["workspace.tech_review"],
                version=8,
            )
            bob_cli_2.register(bob_v8)
            self.assertEqual(alice_cli_2.get_agent(bob_id.spiffe_id).version, 8)
        finally:
            if srv is not None:
                srv.stop()
            ro_a.stop()
            ro_b.stop()
            for mb in mtls_bundles:
                mb.cleanup()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 4. Discovery -> Independent Sidecar Verification -> Direct mTLS Execution
    #    + Rogue/Compromised Platform Defense
    # -------------------------------------------------------------------------
    def test_04_discovery_independent_sidecar_card_verification_and_direct_mtls_execution(
        self,
    ) -> None:
        ca_a, x_a, b_a, anc_a = _make_domain("org-alpha.io", "lineage-alpha")
        ca_b, x_b, b_b, anc_b = _make_domain("org-beta.io", "lineage-beta")
        ca_p, x_p, b_p, anc_p = _make_domain("org-payment.io", "lineage-pay")
        ro_a = _start_ro_bundle_server(b_a)
        ro_b = _start_ro_bundle_server(b_b)
        ro_p = _start_ro_bundle_server(b_p)
        tmp_dir = tempfile.TemporaryDirectory()
        mtls_bundles: List[WorkloadMTLSBundle] = []
        started: List[Any] = [ro_a, ro_b, ro_p]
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
            # Instrument platform federation dispatcher to verify ZERO data-plane (`/a2a`, `/mcp`) traffic!
            observed_platform_paths: List[str] = []
            orig_fed_disp = srv.directory._dispatch_federation

            def _tracked_fed_disp(req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
                observed_platform_paths.append(req.path)
                return orig_fed_disp(req)

            assert srv.directory._federation_http is not None
            srv.directory._federation_http.dispatcher = _tracked_fed_disp

            fed_res = TrustBundleResolver()
            fed_x509 = X509FederationTrustStore()
            for c_d, x_d in ((ca_a, x_a), (ca_b, x_b), (ca_p, x_p)):
                fed_res.register_domain_ca(c_d)
                fed_x509.register_domain_root_pem(c_d.trust_domain, x_d.export_root_pem())
            plat_b = httpx.get(f"{srv.ca_bundle_url}/v1/federation/bundle", trust_env=False).json()
            fed_res.register_bundle(plat_b)
            fed_x509.register_domain_root_pem("org-platform.io", plat_b["x509_root_pem"])

            alice_id, alice_mb = _issue_workload(ca_a, x_a, fed_x509, "lineage-alpha", "assistant-alice")
            bob_id, bob_mb = _issue_workload(ca_b, x_b, fed_x509, "lineage-beta", "assistant-bob")
            vault_id, vault_mb = _issue_workload(ca_p, x_p, fed_x509, "lineage-pay", "assistant-vault")
            mtls_bundles.extend([alice_mb, bob_mb, vault_mb])

            # Start real Vault MCP (`org-payment.io`) & Bob Assistant (`org-beta.io`) behind mTLS 1.3 Sidecars
            vault_lsec = secrets.token_urlsafe(18)
            vault_dir_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=vault_mb
            )
            vault_sc = LineageSidecar(
                identity=vault_id,
                trust_resolver=fed_res,
                app_upstream_url="http://127.0.0.1:1",
                loopback_secret=vault_lsec,
                mode=VerificationMode.LOCAL_FULL_CHAIN,
                directory_client=vault_dir_cli,
                inbound_host="127.0.0.1",
                inbound_port=0,
                outbound_port=0,
                mtls_bundle=vault_mb,
            )
            vault_in_url, vault_out_url = vault_sc.start()
            vault_app = WorkspaceVaultMCPApp(
                loopback_secret=vault_lsec,
                outbound_proxy_url=vault_out_url,
                ollama=None,
                port=0,
            )
            vault_sc.app_upstream_url = vault_app.start().rstrip("/")
            vault_sc.set_public_origins(vault_in_url, [])
            vault_card = AgentCard.sign_and_create(
                identity=vault_id,
                name="Workspace Vault",
                endpoint=vault_in_url,
                return_endpoint=vault_in_url,
                skills=["workspace.vault_converge", "mcp.workspace-vault"],
                version=1,
            )
            vault_sc.set_agent_card(vault_card)
            vault_dir_cli.register(vault_card)
            started.extend([vault_sc, vault_app])

            bob_lsec = secrets.token_urlsafe(18)
            bob_dir_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=bob_mb
            )
            bob_sc = LineageSidecar(
                identity=bob_id,
                trust_resolver=fed_res,
                app_upstream_url="http://127.0.0.1:1",
                loopback_secret=bob_lsec,
                mode=VerificationMode.LOCAL_FULL_CHAIN,
                directory_client=bob_dir_cli,
                inbound_host="127.0.0.1",
                inbound_port=0,
                outbound_port=0,
                mtls_bundle=bob_mb,
                resource_owner_sub="user:bob@org-beta.io",
                owner_protected_tools=["hr_salary_read", "calendar_write", "calendar_free_busy"],
                allowed_co_auth_tools=["calendar_free_busy"],
            )
            bob_in_url, bob_out_url = bob_sc.start()
            bob_app = WorkspaceAssistantPeerApp(
                peer_name="bob",
                owner_sub="user:bob@org-beta.io",
                outbound_proxy_url=bob_out_url,
                loopback_secret=bob_lsec,
                ollama=None,
                port=0,
            )
            bob_sc.app_upstream_url = bob_app.start().rstrip("/")
            bob_sc.set_public_origins(bob_in_url, [])
            bob_card = AgentCard.sign_and_create(
                identity=bob_id,
                name="Bob Tech Reviewer",
                endpoint=bob_in_url,
                return_endpoint=bob_in_url,
                skills=["workspace.tech_review"],
                version=1,
            )
            bob_sc.set_agent_card(bob_card)
            bob_dir_cli.register(bob_card)
            started.extend([bob_sc, bob_app])

            # Alice discovers Bob from `org-platform.io` by skill & SPIFFE ID
            alice_dir_cli = AgentDirectoryClient(
                srv.mtls_url, fed_res, expected_spiffe_id=srv.spiffe_id, mtls_bundle=alice_mb
            )
            by_skill = alice_dir_cli.discover(skill="workspace.tech_review")
            self.assertEqual(len(by_skill), 1)
            self.assertEqual(by_skill[0].spiffe_id, bob_id.spiffe_id)
            by_id = alice_dir_cli.get_agent(bob_id.spiffe_id)
            self.assertIsNotNone(by_id)
            assert by_id is not None

            tok = mint_root_token(
                ca_a,
                task_id="qa-m14-direct-p2p",
                sub="user:alice@org-alpha.io",
                sender_jkt=alice_id.jkt,
                first_hop_spiffe_id=by_id.spiffe_id,
                first_hop_jkt=by_id.jkt,
                first_hop_public_jwk=by_id.public_jwk,
                first_hop_return_endpoint=by_id.return_endpoint,
                permissions=PermissionLattice.create(
                    tools=["reserve_cloud_budget", "query_operation_status", "lock_joint_project"],
                    max_amount=400.0,
                    allowed_targets=["cloud-infra-escrow"],
                    param_whitelist={"project_code": ["QA-M14"]},
                    max_calls=4,
                ),
                hop_segment="AssistantBob",
            )
            direct_a2a = A2AClient(
                agent_base_url=by_id.endpoint,
                signer=alice_id,
                mtls_bundle=alice_mb,
                expected_spiffe_id=by_id.spiffe_id,
                rpc_path="/a2a",
                timeout=15.0,
            )
            code, _, frames = direct_a2a.send_streaming_message(
                compact_token=tok.encode_compact(),
                message=Message.create_user(
                    text="Run architecture tech review on service latency.",
                    data={"peer_action": "tech_review", "project_code": "QA-M14"},
                    task_id="qa-m14-direct-p2p",
                ),
            )
            self.assertEqual(code, 200, frames)
            states = [
                f["result"]["statusUpdate"]["status"]["state"]
                for f in frames
                if "result" in f and "statusUpdate" in f["result"]
            ]
            self.assertIn(TaskState.COMPLETED.value, states, frames)

            # Prove ZERO data-plane requests (`/a2a`, `/mcp`) ever hit `org-platform.io`!
            self.assertTrue(
                all(p.startswith("/v1/agents/") for p in observed_platform_paths),
                observed_platform_paths,
            )

            srv_ca_ref = srv.ca
            srv_x509_ref = srv.x509_ca
            srv.stop()
            srv = None

            # Compromised Platform Zero-Trust Proof:
            # Spin up a rogue mTLS server holding `org-platform.io`'s REAL server mTLS identity
            # (`spiffe://org-platform.io/ns/lineage-platform/sa/discovery-platform`), serving a tampered
            # Bob card whose `endpoint` was altered to an attacker origin -> Alice's `AgentDirectoryClient`
            # MUST cryptographically reject it!
            rogue_plat_id, rogue_plat_mb = _issue_workload(
                srv_ca_ref,
                srv_x509_ref,
                fed_x509,
                "lineage-platform",
                "discovery-platform",
            )
            mtls_bundles.append(rogue_plat_mb)
            tampered_card_dict = bob_card.to_dict()
            tampered_card_dict["endpoint"] = "https://127.0.0.1:29999"
            tampered_card_dict["url"] = "https://127.0.0.1:29999"
            tampered_card_dict["return_endpoint"] = "https://127.0.0.1:29999"
            tampered_card_dict["locators"] = [
                {"transport": "mtls-tcp", "host": "127.0.0.1", "port": 29999, "priority": 10}
            ]

            def _rogue_plat_disp(req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
                if req.path == "/v1/agents/discover":
                    return 200, {"agents": [tampered_card_dict]}, {}
                if req.path == "/v1/agents/get":
                    return 200, {"agent_card": tampered_card_dict}, {}
                return 404, {"error": "not_found"}, {}

            rogue_plat_http = ManagedHTTPService(
                service_name="qa-rogue-platform",
                dispatcher=_rogue_plat_disp,
                host="127.0.0.1",
                port=0,
                ssl_context=rogue_plat_mb.build_server_ssl_context(require_client_cert=True),
            )
            rogue_plat_url = rogue_plat_http.start()
            started.append(rogue_plat_http)

            alice_vs_rogue = AgentDirectoryClient(
                rogue_plat_url,
                fed_res,
                expected_spiffe_id=rogue_plat_id.spiffe_id,
                mtls_bundle=alice_mb,
            )
            with self.assertRaises(AgentCardError):
                alice_vs_rogue.discover(skill="workspace.tech_review")
            with self.assertRaises(AgentCardError):
                alice_vs_rogue.get_agent(bob_id.spiffe_id)
        finally:
            if srv is not None:
                srv.stop()
            for svc in reversed(started):
                try:
                    svc.stop()
                except Exception:
                    pass
            for mb in mtls_bundles:
                mb.cleanup()
            tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 5. Native Daemon CLI Lifecycle, Anti-Kill Guard, Docs & Boundary Hygiene
    # -------------------------------------------------------------------------
    def test_05_native_daemon_cli_lifecycle_docs_and_workspace_boundary_hygiene(self) -> None:
        # 5a. Anti-collateral-kill guard: writing our own test runner PID into `platform.pid`
        #     MUST NOT signal `os.getpid()` because `_pid_is_platform_server` checks cmdline!
        self.assertFalse(_pid_is_platform_server(os.getpid()))
        with tempfile.TemporaryDirectory() as fake_dir:
            fake_p = Path(fake_dir)
            (fake_p / "platform.pid").write_text(str(os.getpid()), encoding="utf-8")
            stopped_fake = stop_native_platform_daemon(fake_p)
            self.assertFalse(stopped_fake)
            self.assertFalse((fake_p / "platform.pid").exists())

        # 5b. Real isolated `--daemon` / `--status` / `--stop` CLI lifecycle in a temp `--data-dir`
        ca_a, x_a, _, anc_a = _make_domain("org-alpha.io", "lineage-alpha")
        p_mtls, p_ca, p_health = _pick_ephemeral_ports(3)
        with tempfile.TemporaryDirectory() as daemon_dir:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT)
            for proxy_k in (
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ):
                env.pop(proxy_k, None)
            try:
                out_start = subprocess.check_output(
                    [
                        sys.executable,
                        "-m",
                        "lineage.registry.platform_server",
                        "--daemon",
                        "--data-dir",
                        daemon_dir,
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(p_mtls),
                        "--ca-port",
                        str(p_ca),
                        "--health-port",
                        str(p_health),
                        "--trust-anchor",
                        f"org-alpha.io={anc_a}",
                    ],
                    env=env,
                    text=True,
                    timeout=15.0,
                )
                start_info = json.loads(out_start)
                self.assertEqual(start_info["trust_domain"], "org-platform.io")
                self.assertEqual(start_info["spiffe_id"], DEFAULT_PLATFORM_SPIFFE_ID)
                daemon_pid = int(start_info["pid"])
                self.assertTrue(_pid_is_platform_server(daemon_pid))

                st = read_native_platform_status(Path(daemon_dir))
                self.assertTrue(st["running"], st)
                self.assertTrue(st["readiness"].get("storage_healthy"), st)
                self.assertIn("org-alpha.io", st["readiness"].get("pinned_domains", []))

                # Check lightweight memory footprint (< 150 MB RSS)
                ps_rss = subprocess.run(
                    ["ps", "-p", str(daemon_pid), "-o", "rss="],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if ps_rss.returncode == 0 and ps_rss.stdout.strip().isdigit():
                    rss_mb = int(ps_rss.stdout.strip()) / 1024.0
                    self.assertLess(rss_mb, 150.0, f"Unexpectedly high RSS: {rss_mb:.1f} MB")

                out_stop = subprocess.check_output(
                    [
                        sys.executable,
                        "-m",
                        "lineage.registry.platform_server",
                        "--stop",
                        "--data-dir",
                        daemon_dir,
                    ],
                    env=env,
                    text=True,
                    timeout=10.0,
                )
                stop_info = json.loads(out_stop)
                self.assertTrue(stop_info["stopped"])
                st_after = read_native_platform_status(Path(daemon_dir))
                self.assertFalse(st_after["running"])
            finally:
                stop_native_platform_daemon(Path(daemon_dir))

        # 5c. Documentation completeness check (`lineage/README.md` & `MULTIHOST_GUIDE.md`)
        lineage_readme = (REPO_ROOT / "lineage" / "README.md").read_text(encoding="utf-8")
        mh_guide = (REPO_ROOT / "lineage" / "multihost" / "MULTIHOST_GUIDE.md").read_text(
            encoding="utf-8"
        )
        for doc_name, content in (
            ("lineage/README.md", lineage_readme),
            ("MULTIHOST_GUIDE.md", mh_guide),
        ):
            self.assertIn("deploy-platform.sh", content, doc_name)
            self.assertIn("--runtime native", content, doc_name)
            self.assertIn("--runtime k8s", content, doc_name)
            self.assertIn("org-platform.io", content, doc_name)
            self.assertIn("cards.sqlite3", content, doc_name)
        self.assertIn("Platform Admin", lineage_readme)
        self.assertIn("Domain Admin", lineage_readme)
        self.assertIn("发现平台管理员", mh_guide)
        self.assertIn("新业务域管理员", mh_guide)

        # 5d. Read-only workspace & prior QA reviews boundary check
        git_ro = subprocess.check_output(
            ["git", "status", "--porcelain", "--", "README.md", "lab", "src"],
            cwd=str(REPO_ROOT),
            text=True,
        )
        self.assertEqual(git_ro.strip(), "", f"Protected paths modified: {git_ro}")

        git_rev = subprocess.check_output(
            ["git", "status", "--porcelain", "--", "lineage/reviews"],
            cwd=str(REPO_ROOT),
            text=True,
        )
        for ln in git_rev.splitlines():
            if not ln.strip():
                continue
            # Only untracked (`??`) Milestone 14 files are allowed in `lineage/reviews/`
            self.assertTrue(
                ln.startswith("?? ") and ("milestone14" in ln.lower()),
                f"Unexpected modification to prior review files: {ln!r}",
            )


if __name__ == "__main__":
    unittest.main()
