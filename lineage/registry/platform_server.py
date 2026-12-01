"""Standalone Neutral Lightweight Cross-Domain Agent Discovery Platform (`org-platform.io`).

Runs as a single ultra-lightweight Python process (~45 MB RAM, <1s startup, zero Kind cluster
required) or inside the optional minimal `lctmh-platform` Kubernetes cluster:
- Auto-generates and persists its own `org-platform.io` X.509 + ES256 CA in `ca_state.json`
  (`0600`) inside `--data-dir` (`0700`, default `~/.cache/lct-platform`), preserving its exact
  `org-platform.io` trust anchor across restarts (`NameConstraints(critical=True)` strictly
  confined to `org-platform.io` + `.lineage-platform.svc.cluster.local`, ZERO authority over
  Alpha/Beta/Pay!).
- Serves its read-only federation bundle & signed `SignedDomainDescriptor` (`ca_bundle`,
  `discovery_platform`, `yellow_pages`) on `:30500` and the mTLS 1.3 Discovery Platform API
  (`/v1/agents/register`, `/v1/agents/discover`, `/v1/agents/get`, `/v1/agents/quarantine`)
  on `:30501` (`spiffe://org-platform.io/ns/lineage-platform/sa/discovery-platform`).
- Persists verified `AgentCard`s, version watermarks, and workload quarantines in SQLite WAL
  (`cards.sqlite3`, `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`) and hot-reloads peer
  trust anchors (`trust_anchors.json`) and bootstrap seeds (`seeds/seeds.txt`) without restart.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import httpx

from lineage.common.crypto import KeyPair, redact_sensitive
from lineage.common.http_utils import HTTPRequestContext, ManagedHTTPService
from lineage.common.mtls import WorkloadMTLSBundle, X509DomainAuthority
from lineage.federation.anchors import (
    TrustAnchorPinStore,
    compute_bundle_trust_anchor,
    format_domain_trust_anchor_line,
    parse_trust_anchor_value,
)
from lineage.federation.locators import (
    DomainDescriptorStore,
    SeedEndpointStore,
    ServiceLocator,
    SignedDomainDescriptor,
    ingest_descriptor_http_request,
    normalize_seed_endpoint,
)
from lineage.federation.sync import FederationBundleSyncer
from lineage.identity.spiffe import SpiffeId, TrustDomainCA, WorkloadIdentity
from lineage.registry.directory import AgentDirectoryService


DEFAULT_PLATFORM_TRUST_DOMAIN = "org-platform.io"
DEFAULT_PLATFORM_NAMESPACE = "lineage-platform"
DEFAULT_PLATFORM_SA = "discovery-platform"
DEFAULT_PLATFORM_SPIFFE_ID = (
    f"spiffe://{DEFAULT_PLATFORM_TRUST_DOMAIN}/ns/{DEFAULT_PLATFORM_NAMESPACE}/sa/{DEFAULT_PLATFORM_SA}"
)


def default_platform_data_dir() -> Path:
    env_dir = os.environ.get("LCT_PLATFORM_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".cache" / "lct-platform"


def _ensure_secure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    _ensure_secure_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(str(tmp), str(path))


def load_trust_anchors_json(data_dir: Path) -> Dict[str, str]:
    f = data_dir / "trust_anchors.json"
    if not f.is_file():
        return {}
    raw = json.loads(f.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        return {}
    pins: Dict[str, str] = {}
    for k, v in raw.items():
        norm_td = str(k).strip().lower()
        SpiffeId.parse(f"spiffe://{norm_td}/authority/ca")
        _, anc = parse_trust_anchor_value(str(v))
        pins[norm_td] = anc
    return pins


def save_trust_anchors_json(data_dir: Path, pins: Mapping[str, str]) -> Path:
    clean: Dict[str, str] = {}
    for k, v in sorted(pins.items()):
        norm_td = str(k).strip().lower()
        SpiffeId.parse(f"spiffe://{norm_td}/authority/ca")
        _, anc = parse_trust_anchor_value(str(v))
        clean[norm_td] = anc
    out = data_dir / "trust_anchors.json"
    _atomic_write_json(out, clean, mode=0o600)
    return out


def load_seeds_file(data_dir: Path) -> List[str]:
    f = data_dir / "seeds" / "seeds.txt"
    if not f.is_file():
        return []
    out: List[str] = []
    for ln in f.read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if s and not s.startswith("#"):
            ns = normalize_seed_endpoint(s)
            if ns not in out:
                out.append(ns)
    return out


def save_seeds_file(data_dir: Path, seeds: Sequence[str]) -> Path:
    seeds_dir = _ensure_secure_dir(data_dir / "seeds")
    dedup: List[str] = []
    for s in seeds:
        if str(s).strip():
            ns = normalize_seed_endpoint(str(s))
            if ns not in dedup:
                dedup.append(ns)
    out = seeds_dir / "seeds.txt"
    tmp = seeds_dir / f".seeds.txt.tmp.{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        if dedup:
            fh.write("\n".join(dedup) + "\n")
    os.replace(str(tmp), str(out))
    return out


def persist_verified_peer_bundles(
    path: Path,
    resolver: Any,
    x509_store: Any,
    exclude_domain: str = "",
) -> None:
    pems = x509_store.export_domain_pems()
    bundles_out: List[Dict[str, Any]] = []
    for b in resolver.export_federation_bundles():
        td = str(b.get("trust_domain") or "").strip().lower()
        if not td or td == exclude_domain or td not in pems:
            continue
        item = dict(b)
        item["x509_root_pem"] = pems[td]
        item["trust_anchor"] = compute_bundle_trust_anchor(item)
        bundles_out.append(item)
    _atomic_write_json(path, {"bundles": bundles_out}, mode=0o600)


def load_persisted_peer_bundles(
    path: Path,
    anchor_store: Optional[TrustAnchorPinStore],
    require_pins: bool,
    resolver: Any,
    x509_store: Any,
    exclude_domain: str = "",
    syncer: Optional[Any] = None,
) -> int:
    if not path.is_file():
        return 0
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    items = (raw.get("bundles") if isinstance(raw, Mapping) else None) or []
    loaded = 0
    for b in items:
        if not isinstance(b, Mapping):
            continue
        td = str(b.get("trust_domain") or "").strip().lower()
        if not td or td == exclude_domain:
            continue
        try:
            verified_anc = compute_bundle_trust_anchor(b)
            if anchor_store is not None:
                verified_anc = anchor_store.verify_bundle(td, b, require_pin=require_pins)
            elif require_pins:
                continue
            if syncer is not None and hasattr(syncer, "register_verified_peer_bundle"):
                syncer.register_verified_peer_bundle(td, b, verified_anc)
            else:
                resolver.register_bundle(b)
                x509_store.register_domain_root_pem(td, str(b["x509_root_pem"]))
            loaded += 1
        except Exception:
            continue
    return loaded


@dataclass
class StandaloneDiscoveryPlatform:
    """Running handle for a standalone neutral `org-platform.io` Discovery Platform."""

    trust_domain: str
    spiffe_id: str
    trust_anchor: str
    mtls_url: str
    health_url: str
    ca_bundle_url: str
    storage_path: str
    data_dir: Optional[str]
    ca: TrustDomainCA
    x509_ca: X509DomainAuthority
    identity: WorkloadIdentity
    mtls_bundle: WorkloadMTLSBundle
    anchor_store: TrustAnchorPinStore
    seed_store: SeedEndpointStore
    descriptor_store: DomainDescriptorStore
    syncer: FederationBundleSyncer
    directory: AgentDirectoryService
    ca_http: ManagedHTTPService
    _stop_hook: Optional[Callable[[], None]] = None

    @property
    def formatted_trust_anchor(self) -> str:
        return format_domain_trust_anchor_line(self.trust_domain, self.trust_anchor)

    def publish_locators(
        self,
        advertise_host: str,
        mtls_port: Optional[int] = None,
        ca_port: Optional[int] = None,
        allowed_cidrs: Optional[Iterable[str] | str] = None,
    ) -> SignedDomainDescriptor:
        eff_mtls_port = int(
            mtls_port if mtls_port is not None else (urlsplit(self.mtls_url).port or 8491)
        )
        eff_ca_port = int(
            ca_port if ca_port is not None else (urlsplit(self.ca_bundle_url).port or 30500)
        )
        plat_loc = ServiceLocator(
            transport="mtls-tcp",
            host=advertise_host,
            port=eff_mtls_port,
            priority=10,
            spiffe_id=self.spiffe_id,
        )
        ca_loc = ServiceLocator(
            transport="http-ro",
            host=advertise_host,
            port=eff_ca_port,
            priority=10,
        )
        desc = SignedDomainDescriptor.sign_with_domain_ca(
            self.ca,
            x509_root_pem=self.x509_ca.export_root_pem(),
            locators={
                "ca_bundle": (ca_loc,),
                "discovery_platform": (plat_loc,),
                "yellow_pages": (plat_loc,),
            },
            version=int(time.time() * 1000),
            allowed_cidrs=allowed_cidrs,
        )
        self.descriptor_store.set_own_descriptor(desc)
        return desc

    def get_activity_logs(self, limit: int = 120) -> List[Dict[str, Any]]:
        """Return newest-first sanitized platform activity logs (zero data-plane payload visibility)."""
        return self.directory.get_activity_logs(limit=limit)

    def get_platform_dashboard_snapshot(self, log_limit: int = 120) -> Dict[str, Any]:
        """Return redacted dashboard state for the built-in localhost Platform Web Console."""
        pins = self.anchor_store.all_pins()
        trusted_set = set(self.syncer.trust_resolver.trusted_domains())
        x509_pems = self.syncer.x509_trust_store.export_domain_pems()
        all_domains = sorted(
            {self.trust_domain, *pins.keys(), *trusted_set, *x509_pems.keys()}
        )
        onboarded_domains: List[Dict[str, Any]] = []
        for td in all_domains:
            anc = self.trust_anchor if td == self.trust_domain else pins.get(td, "")
            onboarded_domains.append(
                {
                    "trust_domain": td,
                    "trust_anchor": anc,
                    "pinned": (td == self.trust_domain) or (td in pins),
                    "bundle_loaded": td in trusted_set,
                    "x509_loaded": td in x509_pems,
                    "is_self": td == self.trust_domain,
                }
            )
        active_cards = self.directory.list_active_cards()
        return redact_sensitive(
            {
                "trust_domain": self.trust_domain,
                "spiffe_id": self.spiffe_id,
                "trust_anchor": self.trust_anchor,
                "formatted_trust_anchor": self.formatted_trust_anchor,
                "mtls_url": self.mtls_url,
                "ca_bundle_url": self.ca_bundle_url,
                "health_url": self.health_url,
                "storage_path": self.storage_path,
                "sqlite_wal_enabled": bool(self.directory._sqlite_wal_enabled),
                "storage_healthy": bool(self.directory.is_storage_healthy()),
                "data_plane_payload_visible": False,
                "onboarded_domains": onboarded_domains,
                "registered_cards": active_cards,
                "active_card_count": len(active_cards),
                "quarantined_spiffe_ids": self.directory.get_quarantined_spiffe_ids(),
                "activity_logs": self.directory.get_activity_logs(limit=log_limit),
            }
        )

    def stop(self) -> None:
        if self._stop_hook is not None:
            self._stop_hook()
        self.syncer.stop_background_refresh()
        self.directory.stop()
        self.ca_http.stop()
        self.mtls_bundle.cleanup()


def _load_or_create_platform_ca(
    trust_domain: str,
    namespace: str,
    state_dir: Optional[Path],
) -> Tuple[TrustDomainCA, X509DomainAuthority]:
    ca_priv_pem: Optional[str] = None
    x509_priv_pem: Optional[str] = None
    x509_cert_pem: Optional[str] = None

    if state_dir is not None:
        _ensure_secure_dir(state_dir)
        ca_state_f = state_dir / "ca_state.json"
        ca_key_f = state_dir / "platform_ca_es256.pem"
        x509_key_f = state_dir / "platform_x509_key.pem"
        x509_crt_f = state_dir / "platform_x509_root.pem"
        if ca_state_f.is_file():
            doc = json.loads(ca_state_f.read_text(encoding="utf-8"))
            if isinstance(doc, Mapping) and doc.get("trust_domain") == trust_domain:
                ca_priv_pem = str(doc["ca_private_key_pem"])
                x509_priv_pem = str(doc["x509_private_key_pem"])
                x509_cert_pem = str(doc["x509_root_cert_pem"])
        elif ca_key_f.is_file() and x509_key_f.is_file() and x509_crt_f.is_file():
            ca_priv_pem = ca_key_f.read_text(encoding="utf-8")
            x509_priv_pem = x509_key_f.read_text(encoding="utf-8")
            x509_cert_pem = x509_crt_f.read_text(encoding="utf-8")

    init_kp = KeyPair.from_private_pem(ca_priv_pem) if ca_priv_pem else None
    ca = TrustDomainCA(trust_domain, alg="ES256", initial_keypair=init_kp)
    x509_ca = X509DomainAuthority(
        trust_domain,
        allowed_dns_suffixes=(
            f".{namespace}.svc.cluster.local",
            f".{namespace}.svc",
            f".{trust_domain}",
            trust_domain,
            "localhost",
        ),
        private_key_pem=x509_priv_pem,
        root_cert_pem=x509_cert_pem,
    )

    if state_dir is not None and ca_priv_pem is None:
        pub_b = ca.export_public_bundle()
        pub_b["x509_root_pem"] = x509_ca.export_root_pem()
        own_anc = compute_bundle_trust_anchor(pub_b)
        _atomic_write_json(
            state_dir / "ca_state.json",
            {
                "trust_domain": trust_domain,
                "trust_anchor": own_anc,
                "ca_private_key_pem": ca.active_keypair.export_private_pem(),
                "x509_private_key_pem": x509_ca.export_private_key_pem(),
                "x509_root_cert_pem": x509_ca.export_root_pem(),
            },
            mode=0o600,
        )

    return ca, x509_ca


def start_standalone_platform_server(
    *,
    storage_path: Optional[str] = None,
    data_dir: Optional[str] = None,
    host: str = "127.0.0.1",
    mtls_port: int = 0,
    health_port: int = 0,
    ca_port: int = 0,
    trust_domain: str = DEFAULT_PLATFORM_TRUST_DOMAIN,
    namespace: str = DEFAULT_PLATFORM_NAMESPACE,
    service_account: str = DEFAULT_PLATFORM_SA,
    state_dir: Optional[str] = None,
    pinned_anchors: Optional[Mapping[str, str]] = None,
    anchors_dir: Optional[str] = None,
    require_pinned_anchors: bool = True,
    seeds: Sequence[str] = (),
    peer_ca_urls: Optional[Mapping[str, str]] = None,
    advertise_host: Optional[str] = None,
    allowed_locator_cidrs: Optional[Iterable[str] | str] = None,
    start_background_sync: bool = True,
    svid_ttl_seconds: float = 3600.0,
) -> StandaloneDiscoveryPlatform:
    """Start a single-process neutral `org-platform.io` SQLite-backed Discovery Platform."""
    norm_td = trust_domain.strip().lower()
    raw_dir = data_dir or state_dir
    if raw_dir:
        eff_state_dir: Optional[Path] = _ensure_secure_dir(Path(raw_dir).expanduser())
    elif storage_path:
        eff_state_dir = _ensure_secure_dir(Path(storage_path).expanduser().parent)
    else:
        eff_state_dir = _ensure_secure_dir(default_platform_data_dir())

    eff_storage_path = (
        str(Path(storage_path).expanduser())
        if storage_path
        else str(eff_state_dir / "cards.sqlite3")
    )
    ca, x509_ca = _load_or_create_platform_ca(norm_td, namespace, eff_state_dir)

    pub_bundle = ca.export_public_bundle()
    pub_bundle["x509_root_pem"] = x509_ca.export_root_pem()
    own_anchor = compute_bundle_trust_anchor(pub_bundle)
    pub_bundle["trust_anchor"] = own_anchor

    merged_pins: Dict[str, str] = {}
    if eff_state_dir is not None:
        merged_pins.update(load_trust_anchors_json(eff_state_dir))
    if pinned_anchors:
        for k, v in pinned_anchors.items():
            _, clean_anc = parse_trust_anchor_value(str(v))
            merged_pins[str(k).strip().lower()] = clean_anc
        if eff_state_dir is not None and not (eff_state_dir / "trust_anchors.json").is_file():
            save_trust_anchors_json(eff_state_dir, merged_pins)

    eff_anchors_dir = anchors_dir
    if not eff_anchors_dir and eff_state_dir is not None:
        cand_anc_dir = eff_state_dir / "trust_anchors"
        if cand_anc_dir.is_dir():
            eff_anchors_dir = str(cand_anc_dir)

    eff_seeds_dir = str(_ensure_secure_dir(eff_state_dir / "seeds")) if eff_state_dir else None
    if eff_state_dir is not None and seeds and not (eff_state_dir / "seeds" / "seeds.txt").is_file():
        save_seeds_file(eff_state_dir, seeds)

    anchor_store = TrustAnchorPinStore(
        pins_dir=eff_anchors_dir,
        initial_pins=merged_pins,
    )
    seed_store = SeedEndpointStore(
        initial_seeds=[normalize_seed_endpoint(s) for s in seeds if str(s).strip()],
        seeds_dir=eff_seeds_dir,
    )
    desc_store = DomainDescriptorStore(
        anchor_store=anchor_store,
        require_pinned_anchors=require_pinned_anchors,
        local_trust_domain=norm_td,
        local_trust_anchor=own_anchor,
        allowed_cidrs=allowed_locator_cidrs,
    )
    persisted_desc_path = (
        str(eff_state_dir / "learned_descriptors.json")
        if eff_state_dir is not None
        else str(Path(eff_storage_path).parent / "learned_descriptors.json")
    )
    persisted_bundles_path = (
        eff_state_dir / "trusted_peer_bundles.json"
        if eff_state_dir is not None
        else Path(eff_storage_path).parent / "trusted_peer_bundles.json"
    )
    syncer = FederationBundleSyncer(
        peer_ca_urls=dict(peer_ca_urls or {}),
        anchor_store=anchor_store,
        require_pinned_anchors=require_pinned_anchors,
        local_trust_domain=norm_td,
        seed_store=seed_store,
        descriptor_store=desc_store,
        persisted_descriptors_file=persisted_desc_path,
    )
    syncer.trust_resolver.register_domain_ca(ca)
    syncer.x509_trust_store.register_domain_root_pem(norm_td, x509_ca.export_root_pem())
    load_persisted_peer_bundles(
        persisted_bundles_path,
        anchor_store=anchor_store,
        require_pins=require_pinned_anchors,
        resolver=syncer.trust_resolver,
        x509_store=syncer.x509_trust_store,
        exclude_domain=norm_td,
        syncer=syncer,
    )
    syncer.sync_all(require_all=False)
    persist_verified_peer_bundles(
        persisted_bundles_path,
        syncer.trust_resolver,
        syncer.x509_trust_store,
        exclude_domain=norm_td,
    )

    wl_path = f"/ns/{namespace}/sa/{service_account}"
    dns_sans = (
        f"{service_account}.{namespace}.svc.cluster.local",
        f"{service_account}.{namespace}.svc",
        f"{service_account}.{norm_td}",
        "localhost",
    )
    identity = ca.issue_workload(wl_path, ttl_seconds=float(svid_ttl_seconds))
    leaf_pem = x509_ca.issue_x509_svid(
        identity.spiffe_id,
        identity.public_jwk(),
        dns_names=dns_sans,
        ip_addresses=("127.0.0.1",),
        ttl_seconds=float(svid_ttl_seconds),
    )
    mtls_bundle = WorkloadMTLSBundle(
        spiffe_id=identity.spiffe_id,
        keypair=identity.keypair,
        leaf_cert_pem=leaf_pem,
        trust_store=syncer.x509_trust_store,
    )

    last_json_pins: Dict[str, str] = (
        load_trust_anchors_json(eff_state_dir)
        if (eff_state_dir is not None and (eff_state_dir / "trust_anchors.json").is_file())
        else {}
    )
    json_pins_lock = threading.Lock()

    def _reload_json_anchors_if_changed() -> bool:
        if eff_state_dir is None:
            return False
        jf = eff_state_dir / "trust_anchors.json"
        if not jf.is_file():
            return False
        try:
            cur = load_trust_anchors_json(eff_state_dir)
        except Exception:
            return False
        changed = False
        with json_pins_lock:
            if cur == last_json_pins:
                return False
            removed = set(last_json_pins.keys()) - set(cur.keys())
            pinned_updates: List[Tuple[str, str]] = []
            for td_rem in removed:
                anchor_store.remove_pin(td_rem)
                changed = True
            for td_k, anc_v in cur.items():
                if last_json_pins.get(td_k) != anc_v:
                    anchor_store.set_pin(td_k, anc_v)
                    pinned_updates.append((td_k, anc_v))
                    changed = True
            last_json_pins.clear()
            last_json_pins.update(cur)
        if changed:
            if dir_ref:
                for td_rem in sorted(removed):
                    dir_ref[0].record_activity(
                        "TRUST_DOMAIN_EVICTED",
                        trust_domain=td_rem,
                        http_status=200,
                    )
                for td_k, anc_v in pinned_updates:
                    dir_ref[0].record_activity(
                        "TRUST_DOMAIN_PINNED",
                        trust_domain=td_k,
                        trust_anchor=anc_v,
                        http_status=200,
                    )
            syncer.reconcile_anchor_evictions()
            syncer.sync_all(require_all=False)
            persist_verified_peer_bundles(
                persisted_bundles_path,
                syncer.trust_resolver,
                syncer.x509_trust_store,
                exclude_domain=norm_td,
            )
        return changed

    def _ca_ro_dispatch(req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
        if req.method == "GET" and req.path == "/healthz":
            return (
                200,
                {
                    "status": "ok",
                    "trust_domain": norm_td,
                    "mode": "federation_readonly",
                    "trust_anchor": own_anchor,
                },
                {},
            )
        if req.method == "GET" and req.path == "/v1/federation/bundle":
            return 200, dict(pub_bundle), {}
        if req.method == "GET" and req.path == "/v1/federation/descriptors":
            return 200, desc_store.export_gossip_payload(), {}
        if req.method == "POST" and req.path == "/v1/federation/descriptors":
            _reload_json_anchors_if_changed()
            return ingest_descriptor_http_request(
                req,
                desc_store,
                on_descriptor_learned=syncer.apply_verified_descriptor,
            )
        return 404, {"error": "route_not_found"}, {}

    ca_http = ManagedHTTPService(
        service_name=f"platform-ca-ro-{norm_td}",
        dispatcher=_ca_ro_dispatch,
        host=host,
        port=ca_port,
    )
    ca_url = ca_http.start()

    dir_ref: List[AgentDirectoryService] = []

    def _platform_readiness() -> Tuple[bool, Dict[str, Any]]:
        _reload_json_anchors_if_changed()
        syncer.reconcile_anchor_evictions()
        db_ok = dir_ref[0].is_storage_healthy() if dir_ref else True
        cards_n = dir_ref[0].card_count() if dir_ref else 0
        return (
            db_ok,
            {
                "mode": "discovery_platform",
                "trust_domain": norm_td,
                "spiffe_id": identity.spiffe_id,
                "trust_anchor": own_anchor,
                "storage_healthy": db_ok,
                "storage_path": eff_storage_path,
                "active_cards": cards_n,
                "pinned_domains": sorted(anchor_store.all_pins().keys()),
                "trusted_domains": syncer.trust_resolver.trusted_domains(),
            },
        )

    eff_health_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    directory = AgentDirectoryService(
        trust_resolver=syncer.trust_resolver,
        local_trust_domain=norm_td,
        host=host,
        health_host=eff_health_host,
        port=health_port,
        federation_port=mtls_port,
        mtls_bundle=mtls_bundle,
        readiness_check=_platform_readiness,
        descriptor_store=desc_store,
        allowed_locator_cidrs=allowed_locator_cidrs,
        on_descriptor_learned=syncer.apply_verified_descriptor,
        registry_mode="platform",
        storage_path=eff_storage_path,
    )
    dir_ref.append(directory)
    for td_init, anc_init in sorted(anchor_store.all_pins().items()):
        directory.record_activity(
            "TRUST_DOMAIN_PINNED",
            trust_domain=td_init,
            trust_anchor=anc_init,
            http_status=200,
        )
    health_url = directory.start()
    assert directory.federation_base_url is not None

    bg_stop = threading.Event()
    bg_thread: Optional[threading.Thread] = None
    if start_background_sync:
        syncer.start_background_refresh(interval_sec=2.0)

        def _maint_loop() -> None:
            cur_exp = identity.expires_at
            cur_iat = identity.issued_at
            while not bg_stop.wait(1.5):
                try:
                    _reload_json_anchors_if_changed()
                    seed_store.refresh_from_dir()
                    if (cur_exp - time.time()) <= 0.5 * max(1.0, cur_exp - cur_iat):
                        sp_id, new_svid, n_iat, n_exp = ca.sign_svid_for_public_jwk(
                            workload_path=wl_path,
                            public_jwk=identity.public_jwk(),
                            ttl_seconds=float(svid_ttl_seconds),
                        )
                        new_leaf = x509_ca.issue_x509_svid(
                            sp_id,
                            identity.public_jwk(),
                            dns_names=dns_sans,
                            ip_addresses=("127.0.0.1",),
                            ttl_seconds=float(svid_ttl_seconds),
                        )
                        identity.update_svid(new_svid, n_iat, n_exp)
                        mtls_bundle.update_svid(leaf_cert_pem=new_leaf)
                        cur_iat, cur_exp = n_iat, n_exp
                except Exception:
                    pass

        bg_thread = threading.Thread(
            target=_maint_loop, name="platform-maint", daemon=True
        )
        bg_thread.start()

    def _stop_bg() -> None:
        bg_stop.set()
        if bg_thread is not None:
            bg_thread.join(timeout=2.0)
        try:
            persist_verified_peer_bundles(
                persisted_bundles_path,
                syncer.trust_resolver,
                syncer.x509_trust_store,
                exclude_domain=norm_td,
            )
        except Exception:
            pass

    handle = StandaloneDiscoveryPlatform(
        trust_domain=norm_td,
        spiffe_id=identity.spiffe_id,
        trust_anchor=own_anchor,
        mtls_url=directory.federation_base_url,
        health_url=health_url,
        ca_bundle_url=ca_url,
        storage_path=eff_storage_path,
        data_dir=(str(eff_state_dir) if eff_state_dir is not None else None),
        ca=ca,
        x509_ca=x509_ca,
        identity=identity,
        mtls_bundle=mtls_bundle,
        anchor_store=anchor_store,
        seed_store=seed_store,
        descriptor_store=desc_store,
        syncer=syncer,
        directory=directory,
        ca_http=ca_http,
        _stop_hook=_stop_bg,
    )
    if advertise_host:
        is_loopback_adv = False
        try:
            is_loopback_adv = ipaddress.ip_address(advertise_host.strip()).is_loopback
        except ValueError:
            is_loopback_adv = advertise_host.strip().lower() == "localhost"
        if not is_loopback_adv:
            handle.publish_locators(
                advertise_host=advertise_host.strip(),
                mtls_port=int(urlsplit(handle.mtls_url).port or 8491),
                ca_port=int(urlsplit(handle.ca_bundle_url).port or 30500),
                allowed_cidrs=allowed_locator_cidrs,
            )
    return handle


def _parse_anchor_args(
    anchor_lines: Sequence[str], anchors_file: str
) -> Dict[str, str]:
    pins: Dict[str, str] = {}
    items: List[str] = list(anchor_lines)
    if anchors_file:
        p = Path(anchors_file).expanduser()
        for ln in p.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                items.append(s)
    for raw in items:
        s = raw.strip()
        if not s:
            continue
        if "=" in s and " " not in s:
            k, v = s.split("=", 1)
            _, anc = parse_trust_anchor_value(v.strip())
            pins[k.strip().lower()] = anc
        else:
            td, anc = parse_trust_anchor_value(s)
            if not td:
                raise ValueError(f"Expected '<trust_domain> sha256:...' in {raw!r}")
            pins[td] = anc
    return pins


def _pid_is_platform_server(pid: int) -> bool:
    if pid <= 1:
        return False
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.is_file():
        try:
            raw = proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            return "platform_server" in raw
        except OSError:
            pass
    try:
        ps = subprocess.run(
            ["ps", "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if ps.returncode == 0 and ps.stdout:
            return "platform_server" in ps.stdout
    except Exception:
        pass
    return False


def stop_native_platform_daemon(data_dir: Path) -> bool:
    pid_file = data_dir / "platform.pid"
    stopped = False
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            if _pid_is_platform_server(pid):
                os.kill(pid, signal.SIGTERM)
                for _ in range(30):
                    try:
                        os.kill(pid, 0)
                        time.sleep(0.1)
                    except ProcessLookupError:
                        break
                stopped = True
        except Exception:
            pass
        pid_file.unlink(missing_ok=True)
    return stopped


def read_native_platform_status(data_dir: Path) -> Dict[str, Any]:
    info_file = data_dir / "platform_info.json"
    pid_file = data_dir / "platform.pid"
    pid = 0
    running = False
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            if _pid_is_platform_server(pid):
                os.kill(pid, 0)
                running = True
        except Exception:
            running = False
    info: Dict[str, Any] = {}
    if info_file.is_file():
        try:
            info = dict(json.loads(info_file.read_text(encoding="utf-8")))
        except Exception:
            info = {}
    ready_diag: Dict[str, Any] = {}
    if running and info.get("health_url"):
        try:
            r = httpx.get(
                f"{str(info['health_url']).rstrip('/')}/readyz",
                timeout=2.0,
                trust_env=False,
            )
            if r.headers.get("content-type", "").startswith("application/json"):
                ready_diag = dict(r.json())
        except Exception:
            pass
    return {
        "runtime": "native",
        "running": running,
        "pid": (pid if running else None),
        "data_dir": str(data_dir),
        **info,
        "readiness": ready_diag,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone Neutral Lightweight Cross-Domain LCT Agent Discovery Platform (org-platform.io)"
    )
    parser.add_argument(
        "--data-dir",
        default="",
        help="State directory for persistent SQLite WAL, CA keys & trust anchors (default: ~/.cache/lct-platform)",
    )
    parser.add_argument(
        "--db-path",
        default="",
        help="Explicit SQLite WAL file path (default: <data-dir>/cards.sqlite3)",
    )
    parser.add_argument(
        "--state-dir",
        default="",
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument(
        "--port",
        type=int,
        default=30501,
        help="External mTLS 1.3 discovery platform TCP port (default: 30501)",
    )
    parser.add_argument(
        "--health-port",
        type=int,
        default=8091,
        help="Local health/readiness HTTP port on 127.0.0.1/host (default: 8091; 0 for auto)",
    )
    parser.add_argument(
        "--ca-port",
        type=int,
        default=30500,
        help="Read-only org-platform.io CA bundle & descriptor port (default: 30500)",
    )
    parser.add_argument(
        "--console-port",
        type=int,
        default=-1,
        help="Optional localhost-only Platform Web Dashboard port (e.g. 8887; -1 disables)",
    )
    parser.add_argument(
        "--trust-domain",
        default=DEFAULT_PLATFORM_TRUST_DOMAIN,
        help="Platform trust domain (default: org-platform.io)",
    )
    parser.add_argument(
        "--advertise-host",
        default="",
        help="Optional RFC1918 LAN IPv4 advertised in org-platform.io SignedDomainDescriptor",
    )
    parser.add_argument(
        "--trust-anchor",
        action="append",
        default=[],
        help="Repeatable peer domain trust anchor ('<domain> sha256:...' or '<domain>=sha256:...')",
    )
    parser.add_argument(
        "--trust-anchors-file",
        default="",
        help="Batch file containing '<domain> sha256:...' lines for authorized tenant domains",
    )
    parser.add_argument(
        "--trust-anchors-dir",
        default="",
        help="Optional hot-reloaded directory of pinned domain anchors",
    )
    parser.add_argument(
        "--seed",
        action="append",
        default=[],
        help="Repeatable untrusted bootstrap seed '<ip:port>' for peer domain CA bundle discovery",
    )
    parser.add_argument(
        "--no-require-pins",
        action="store_true",
        help="Allow unpinned peer bundles (local development only)",
    )
    parser.add_argument(
        "--daemon",
        action="store_true",
        help="Start single lightweight background Python process (<1s, ~45MB RAM) and exit",
    )
    parser.add_argument(
        "--stop",
        action="store_true",
        help="Stop background native platform process cleanly",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Print JSON status of the native discovery platform",
    )
    parser.add_argument(
        "--add-trust-anchor",
        nargs=2,
        metavar=("DOMAIN", "ANCHOR"),
        help="Hot-pin/update a tenant trust anchor in <data-dir>/trust_anchors.json",
    )
    parser.add_argument(
        "--remove-trust-anchor",
        metavar="DOMAIN",
        default="",
        help="Remove a tenant trust anchor from <data-dir>/trust_anchors.json",
    )
    parser.add_argument(
        "--show-trust-anchors",
        action="store_true",
        help="Show all pinned tenant trust anchors in <data-dir>/trust_anchors.json",
    )
    parser.add_argument(
        "--add-seed",
        metavar="IP_PORT",
        default="",
        help="Append a peer CA bootstrap seed to <data-dir>/seeds/seeds.txt",
    )
    parser.add_argument(
        "--remove-seed",
        metavar="IP_PORT",
        default="",
        help="Remove a peer CA bootstrap seed from <data-dir>/seeds/seeds.txt",
    )
    parser.add_argument(
        "--list-seeds",
        action="store_true",
        help="List peer CA bootstrap seeds in <data-dir>/seeds/seeds.txt",
    )
    args = parser.parse_args(argv)

    raw_data_dir = args.data_dir.strip() or args.state_dir.strip()
    if raw_data_dir:
        eff_data_dir = _ensure_secure_dir(Path(raw_data_dir).expanduser())
    elif args.db_path.strip():
        eff_data_dir = _ensure_secure_dir(Path(args.db_path.strip()).expanduser().parent)
    else:
        eff_data_dir = _ensure_secure_dir(default_platform_data_dir())

    eff_db_path = (
        str(Path(args.db_path.strip()).expanduser())
        if args.db_path.strip()
        else str(eff_data_dir / "cards.sqlite3")
    )

    # Admin hot-reload operations on --data-dir
    if args.add_trust_anchor:
        dom_raw, anc_raw = args.add_trust_anchor
        norm_td = dom_raw.strip().lower()
        SpiffeId.parse(f"spiffe://{norm_td}/authority/ca")
        _, clean_anc = parse_trust_anchor_value(anc_raw)
        cur_pins = load_trust_anchors_json(eff_data_dir)
        cur_pins[norm_td] = clean_anc
        save_trust_anchors_json(eff_data_dir, cur_pins)
        print(
            json.dumps(
                {
                    "status": "pinned",
                    "trust_domain": norm_td,
                    "trust_anchor": clean_anc,
                    "data_dir": str(eff_data_dir),
                },
                indent=2,
            )
        )
        return 0

    if args.remove_trust_anchor.strip():
        norm_td = args.remove_trust_anchor.strip().lower()
        cur_pins = load_trust_anchors_json(eff_data_dir)
        removed = cur_pins.pop(norm_td, None) is not None
        save_trust_anchors_json(eff_data_dir, cur_pins)
        print(
            json.dumps(
                {"removed": removed, "trust_domain": norm_td, "data_dir": str(eff_data_dir)},
                indent=2,
            )
        )
        return 0

    if args.show_trust_anchors:
        cur_pins = load_trust_anchors_json(eff_data_dir)
        for td_k, anc_v in sorted(cur_pins.items()):
            print(format_domain_trust_anchor_line(td_k, anc_v))
        return 0

    if args.add_seed.strip():
        ns = normalize_seed_endpoint(args.add_seed.strip())
        cur_s = load_seeds_file(eff_data_dir)
        if ns not in cur_s:
            cur_s.append(ns)
        save_seeds_file(eff_data_dir, cur_s)
        print(json.dumps({"added_seed": ns, "seeds": cur_s, "data_dir": str(eff_data_dir)}, indent=2))
        return 0

    if args.remove_seed.strip():
        ns = normalize_seed_endpoint(args.remove_seed.strip())
        cur_s = [x for x in load_seeds_file(eff_data_dir) if x != ns]
        save_seeds_file(eff_data_dir, cur_s)
        print(json.dumps({"removed_seed": ns, "seeds": cur_s, "data_dir": str(eff_data_dir)}, indent=2))
        return 0

    if args.list_seeds:
        print(json.dumps({"seeds": load_seeds_file(eff_data_dir), "data_dir": str(eff_data_dir)}, indent=2))
        return 0

    if args.stop:
        was_running = stop_native_platform_daemon(eff_data_dir)
        print(json.dumps({"stopped": was_running, "data_dir": str(eff_data_dir)}, indent=2))
        return 0

    if args.status:
        st = read_native_platform_status(eff_data_dir)
        print(json.dumps(st, indent=2))
        return 0 if st.get("running") else 1

    if args.daemon:
        stop_native_platform_daemon(eff_data_dir)
        child_cmd = [
            sys.executable,
            "-m",
            "lineage.registry.platform_server",
            "--data-dir",
            str(eff_data_dir),
            "--db-path",
            eff_db_path,
            "--host",
            args.host,
            "--port",
            str(args.port),
            "--health-port",
            str(args.health_port),
            "--ca-port",
            str(args.ca_port),
            "--trust-domain",
            args.trust_domain,
        ]
        if args.advertise_host.strip():
            child_cmd.extend(["--advertise-host", args.advertise_host.strip()])
        for ta in args.trust_anchor:
            child_cmd.extend(["--trust-anchor", ta])
        if args.trust_anchors_file.strip():
            child_cmd.extend(["--trust-anchors-file", args.trust_anchors_file.strip()])
        if args.trust_anchors_dir.strip():
            child_cmd.extend(["--trust-anchors-dir", args.trust_anchors_dir.strip()])
        for sd in args.seed:
            child_cmd.extend(["--seed", sd])
        if args.no_require_pins:
            child_cmd.append("--no-require-pins")
        if int(args.console_port) >= 0:
            child_cmd.extend(["--console-port", str(int(args.console_port))])

        repo_root = str(Path(__file__).resolve().parents[2])
        child_env = dict(os.environ)
        cur_pp = child_env.get("PYTHONPATH", "").strip()
        child_env["PYTHONPATH"] = f"{repo_root}:{cur_pp}" if cur_pp else repo_root

        info_f = eff_data_dir / "platform_info.json"
        info_f.unlink(missing_ok=True)
        log_path = eff_data_dir / "platform.log"
        with open(log_path, "a", encoding="utf-8") as log_fh:
            proc = subprocess.Popen(
                child_cmd,
                stdout=log_fh,
                stderr=log_fh,
                stdin=subprocess.DEVNULL,
                env=child_env,
                start_new_session=True,
            )
        (eff_data_dir / "platform.pid").write_text(f"{proc.pid}\n", encoding="utf-8")

        deadline = time.time() + 12.0
        while time.time() < deadline:
            if proc.poll() is not None:
                tail = ""
                if log_path.is_file():
                    tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-25:])
                print(
                    f"ERROR: Native discovery platform exited early (code={proc.returncode}):\n{tail}",
                    file=sys.stderr,
                )
                return 1
            st = read_native_platform_status(eff_data_dir)
            if st.get("running") and st.get("readiness", {}).get("storage_healthy") is True:
                print(json.dumps(st, indent=2))
                return 0
            time.sleep(0.1)
        print("ERROR: Timed out waiting for native discovery platform readiness", file=sys.stderr)
        return 1

    # Foreground server execution
    cli_pins = _parse_anchor_args(args.trust_anchor, args.trust_anchors_file.strip())
    if cli_pins:
        merged_disk = load_trust_anchors_json(eff_data_dir)
        merged_disk.update(cli_pins)
        save_trust_anchors_json(eff_data_dir, merged_disk)
    if args.seed:
        merged_seeds = load_seeds_file(eff_data_dir)
        for s in args.seed:
            ns = normalize_seed_endpoint(s)
            if ns not in merged_seeds:
                merged_seeds.append(ns)
        save_seeds_file(eff_data_dir, merged_seeds)

    stop_ev = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())

    eff_health_port = args.health_port
    if eff_health_port == 8091:
        import socket as _sock

        try:
            with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as ts:
                ts.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
                ts.bind(("127.0.0.1", 8091))
        except OSError:
            eff_health_port = 0

    srv = start_standalone_platform_server(
        storage_path=eff_db_path,
        data_dir=str(eff_data_dir),
        host=args.host,
        mtls_port=args.port,
        health_port=eff_health_port,
        ca_port=args.ca_port,
        trust_domain=args.trust_domain,
        pinned_anchors=cli_pins,
        anchors_dir=(args.trust_anchors_dir.strip() or None),
        require_pinned_anchors=(not args.no_require_pins),
        seeds=args.seed,
        advertise_host=(args.advertise_host.strip() or None),
    )
    console_srv: Optional[Any] = None
    console_url: Optional[str] = None
    if int(args.console_port) >= 0:
        from lineage.native.console import PlatformConsoleServer

        console_srv = PlatformConsoleServer(srv, port=int(args.console_port))
        console_url = console_srv.start()

    adv = args.advertise_host.strip() or ("127.0.0.1" if args.host == "0.0.0.0" else args.host)
    eff_mtls_p = int(urlsplit(srv.mtls_url).port or args.port)
    eff_ca_p = int(urlsplit(srv.ca_bundle_url).port or args.ca_port)
    local_health = f"http://127.0.0.1:{urlsplit(srv.health_url).port}"
    info_payload = {
        "trust_domain": srv.trust_domain,
        "spiffe_id": srv.spiffe_id,
        "trust_anchor": srv.trust_anchor,
        "formatted_trust_anchor": srv.formatted_trust_anchor,
        "discovery_platform_url": f"https://{adv}:{eff_mtls_p}",
        "ca_seed_endpoint": f"{adv}:{eff_ca_p}",
        "ca_bundle_url": f"http://{adv}:{eff_ca_p}",
        "health_url": local_health,
        "console_url": console_url,
        "storage_path": srv.storage_path,
    }
    _atomic_write_json(eff_data_dir / "platform_info.json", info_payload, mode=0o600)
    (eff_data_dir / "platform.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")

    print("============================================================================", flush=True)
    print(" LCT Standalone Neutral Cross-Domain Discovery Platform Ready (Native)", flush=True)
    print("============================================================================", flush=True)
    print(f"  Platform Domain    : {srv.trust_domain}", flush=True)
    print(f"  Platform SPIFFE ID : {srv.spiffe_id}", flush=True)
    print(f"  Platform mTLS URL  : {info_payload['discovery_platform_url']}", flush=True)
    print(f"  CA Seed Endpoint   : {info_payload['ca_seed_endpoint']}", flush=True)
    if console_url:
        print(f"  Platform Dashboard : {console_url} (127.0.0.1 only)", flush=True)
    print(f"  SQLite WAL Storage : {srv.storage_path}", flush=True)
    print(f"  Data Directory     : {eff_data_dir}", flush=True)
    print(f"  Trust Anchor Line  : {srv.formatted_trust_anchor}", flush=True)
    print("============================================================================", flush=True)
    try:
        stop_ev.wait()
    finally:
        if console_srv is not None:
            console_srv.stop()
        srv.stop()
        (eff_data_dir / "platform.pid").unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
