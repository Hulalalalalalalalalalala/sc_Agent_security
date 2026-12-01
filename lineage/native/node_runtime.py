"""Zero-Docker Cross-OS Native LCT Runtime (`platform` / `alpha` / `beta` / `pay` + solo `demo`).

Runs natively on macOS, Windows (PowerShell / Win32), and Linux using pure Python 3.11+
and optional native Node.js 22+ (`@mariozechner/pi-agent-core`), requiring ZERO Docker,
ZERO WSL2, ZERO Kind, and ZERO Keycloak JVM:
- Per-domain ES256 `NativeWorkloadTokenVerifier` provides real cryptographic workload
  attestation for `AutonomousDomainCAService` without `kube-apiserver`;
- Pure-Python `OAuthSTSService` (`RS256` OIDC, ~30 MB) validates Hop-0 human tokens and
  live owner approvals without Keycloak;
- Neutral standalone `org-platform.io` Discovery Platform (`platform_server.py`, SQLite WAL,
  ~47 MB) handles cross-domain `AgentCard` discovery with ZERO `alpha-directory` dependency;
- `CoAuthApprovalQueue` implements real live human-in-the-loop co-authorization approval
  (`Approve` -> local STS mints real owner OIDC JWT -> local CA mints `CoAuthorizedToken`;
  `Deny` / timeout -> fail-closed `403 OWNER_CONSENT_DENIED` + signed audit entry);
- `NativePiProcess` spawns the unmodified open-source Node.js `lineage/pi_agent/server.mjs`
  strictly bound to `127.0.0.1` behind `LineageSidecar` with zero shell tools and zero raw keys.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit
import uuid

import httpx

from lineage.a2a import A2AClient, Message, TaskState
from lineage.audit import AuditStreamEmitter, DistributedAuditor
from lineage.common.crypto import (
    CryptoError,
    KeyPair,
    jws_sign_compact,
    jws_verify_compact,
    redact_sensitive,
    require_finite_timestamp,
)
from lineage.common.locators import ServiceLocator
from lineage.common.mtls import WorkloadMTLSBundle, X509DomainAuthority, X509FederationTrustStore
from lineage.federation.anchors import (
    TrustAnchorPinStore,
    compute_bundle_trust_anchor,
    format_domain_trust_anchor_line,
    parse_trust_anchor_value,
)
from lineage.federation.domain_ca import AutonomousDomainCAService
from lineage.federation.locators import (
    DomainDescriptorStore,
    SeedEndpointStore,
    SignedDomainDescriptor,
    normalize_seed_endpoint,
)
from lineage.federation.sync import FederationBundleSyncer, bootstrap_autonomous_workload
from lineage.identity.spiffe import SpiffeId, TrustDomainCA, WorkloadIdentity
from lineage.native.net_detect import NativeIPWatcher, detect_native_lan_ipv4
from lineage.oauth_sts import OIDCTokenVerifier, OAuthSTSService
from lineage.protocol import PermissionLattice, create_dpop_proof
from lineage.registry import (
    AgentCard,
    AgentDirectoryClient,
    DEFAULT_PLATFORM_SPIFFE_ID,
    DEFAULT_PLATFORM_TRUST_DOMAIN,
    StandaloneDiscoveryPlatform,
    load_seeds_file,
    load_trust_anchors_json,
    save_seeds_file,
    save_trust_anchors_json,
    start_standalone_platform_server,
)
from lineage.registry.platform_server import (
    load_persisted_peer_bundles,
    persist_verified_peer_bundles,
)
from lineage.revocation import RevocationReplicaClient, RevocationService
from lineage.sidecar import LineageSidecar
from lineage.verifier import VerificationMode
from lineage.workspace_agents import WorkspaceAssistantPeerApp, WorkspaceVaultMCPApp


ROLE_METADATA: Dict[str, Dict[str, Any]] = {
    "platform": {
        "trust_domain": DEFAULT_PLATFORM_TRUST_DOMAIN,
        "namespace": "lineage-platform",
        "short": "platform",
        "default_base_port": 30500,
        "default_console_port": 8887,
    },
    "alpha": {
        "trust_domain": "org-alpha.io",
        "namespace": "lineage-alpha",
        "short": "alpha",
        "owner_username": "alice",
        "owner_sub": "user:alice@org-alpha.io",
        "gateway_sa": "e2e-user-gateway",
        "default_base_port": 31100,
        "default_console_port": 8888,
        "consent_issuer_policy": (
            "assistant-alice=user:alice@org-alpha.io:calendar_free_busy,propose_meeting,gateway_config_read,commit_joint_change,cohort_aggregate_stats;"
            "pi-assistant-alice=user:alice@org-alpha.io:calendar_free_busy,propose_meeting,gateway_config_read,commit_joint_change,cohort_aggregate_stats"
        ),
    },
    "beta": {
        "trust_domain": "org-beta.io",
        "namespace": "lineage-beta",
        "short": "beta",
        "owner_username": "bob",
        "owner_sub": "user:bob@org-beta.io",
        "gateway_sa": "beta-user-gateway",
        "default_base_port": 31200,
        "default_console_port": 8889,
        "consent_issuer_policy": (
            "assistant-bob=user:bob@org-beta.io:calendar_free_busy,propose_meeting,service_diag_read,commit_joint_change,commit_negotiated_contract,cohort_aggregate_stats"
        ),
    },
    "pay": {
        "trust_domain": "org-payment.io",
        "namespace": "lineage-pay",
        "short": "payment",
        "owner_username": "carol",
        "owner_sub": "user:carol@org-payment.io",
        "gateway_sa": "pay-user-gateway",
        "default_base_port": 31300,
        "default_console_port": 8890,
        "consent_issuer_policy": (
            "assistant-carol=user:carol@org-payment.io:calendar_free_busy,propose_meeting,sign_release,commit_joint_change,cohort_aggregate_stats"
        ),
    },
}

DEFAULT_WORKSPACE_TOOLS: Tuple[str, ...] = (
    "reserve_cloud_budget",
    "procure_vendor_quote",
    "query_operation_status",
    "lock_joint_project",
    "record_compliance_note",
    "service_diag_read",
    "commit_joint_change",
    "commit_negotiated_contract",
    "cohort_aggregate_stats",
    "federated_cohort_aggregate",
    "calendar_free_busy",
    "propose_meeting",
    "sign_release",
)

DEFAULT_ALLOWED_TARGETS: Tuple[str, ...] = (
    "cloud-infra-escrow",
    "vendor-procurement-escrow",
    "compliance-ledger",
    "joint-change-vault",
    "clinical-study-vault",
)


def default_native_data_dir(role: str) -> Path:
    """Return cross-OS persistent state directory for a native role (`0700`)."""
    norm = str(role or "alpha").strip().lower()
    env_root = os.environ.get("LCT_NATIVE_DATA_DIR", "").strip()
    if env_root:
        return Path(env_root).expanduser() / norm
    return Path.home() / ".cache" / "lct-native" / norm


def ensure_secure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    ensure_secure_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(tmp), flags, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    if os.name != "nt":
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
    os.replace(str(tmp), str(path))


def atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    atomic_write_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode=mode)


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _sanitize_url_for_display(raw_url: str) -> str:
    try:
        sp = urlsplit(str(raw_url or "").strip())
        if not sp.scheme or not sp.hostname:
            return str(raw_url or "")
        host_part = sp.hostname
        if sp.port:
            host_part = f"{host_part}:{sp.port}"
        return f"{sp.scheme}://{host_part}{sp.path}"
    except Exception:
        return ""


def _load_or_create_domain_ca_state(
    trust_domain: str, namespace: str, data_dir: Path
) -> Tuple[str, str, str, str]:
    """Load or generate persistent single-domain ES256 + X.509 CA keys (`ca_state.json`, 0600)."""
    ensure_secure_dir(data_dir)
    ca_file = data_dir / "ca_state.json"
    if ca_file.is_file():
        doc = json.loads(ca_file.read_text(encoding="utf-8"))
        if isinstance(doc, Mapping) and doc.get("trust_domain") == trust_domain:
            return (
                str(doc["ca_private_key_pem"]),
                str(doc["x509_private_key_pem"]),
                str(doc["x509_root_cert_pem"]),
                str(doc["trust_anchor"]),
            )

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
    pub_b = ca.export_public_bundle()
    pub_b["x509_root_pem"] = x509_ca.export_root_pem()
    anchor = compute_bundle_trust_anchor(pub_b)
    ca_priv = ca.active_keypair.export_private_pem()
    x509_priv = x509_ca.export_private_key_pem()
    x509_cert = x509_ca.export_root_pem()
    atomic_write_json(
        ca_file,
        {
            "trust_domain": trust_domain,
            "namespace": namespace,
            "trust_anchor": anchor,
            "ca_private_key_pem": ca_priv,
            "x509_private_key_pem": x509_priv,
            "x509_root_cert_pem": x509_cert,
        },
        mode=0o600,
    )
    return ca_priv, x509_priv, x509_cert, anchor


def load_native_seeds(data_dir: Path) -> List[str]:
    """Load seeds from `<data_dir>/seeds.txt` and `<data_dir>/seeds/seeds.txt`."""
    out: List[str] = []
    for cand in (data_dir / "seeds.txt", data_dir / "seeds" / "seeds.txt"):
        if not cand.is_file():
            continue
        for ln in cand.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                ns = normalize_seed_endpoint(s)
                if ns not in out:
                    out.append(ns)
    return out


def save_native_seeds(data_dir: Path, seeds: Sequence[str]) -> Path:
    """Persist seeds into `<data_dir>/seeds/seeds.txt` (`SeedEndpointStore`) and `<data_dir>/seeds.txt`."""
    dedup: List[str] = []
    for s in seeds:
        if str(s).strip():
            ns = normalize_seed_endpoint(str(s))
            if ns not in dedup:
                dedup.append(ns)
    save_seeds_file(data_dir, dedup)
    top_f = data_dir / "seeds.txt"
    atomic_write_text(top_f, ("\n".join(dedup) + "\n") if dedup else "", mode=0o600)
    return top_f


class NativeWorkloadTokenVerifier:
    """Per-domain ES256 workload attestation verifier replacing K8s `kube-apiserver` in native mode.

    Implements the exact `verify_sa_jwt(sa_jwt, now=None) -> (namespace, sa_name, exp)` contract
    required by `AutonomousDomainCAService`, preserving real asymmetric per-workload attestation
    strictly bound to `(trust_domain, namespace, sa, exp, jti)`.
    """

    def __init__(
        self,
        trust_domain: str,
        namespace: str,
        *,
        allowed_audiences: Iterable[str] = ("lct-federation-ca",),
        keypair: Optional[KeyPair] = None,
    ) -> None:
        self.trust_domain = trust_domain.strip().lower()
        self.namespace = namespace.strip()
        self.expected_issuer = f"https://native-attestation.{self.trust_domain}"
        self.keypair = keypair or KeyPair.generate("ES256")
        self.allowed_audiences = frozenset(
            {*(str(a) for a in allowed_audiences if a), f"lct-ca-{self.trust_domain}"}
        )

    def issue_sa_jwt(
        self,
        sa_name: str,
        *,
        namespace: Optional[str] = None,
        ttl_seconds: float = 1800.0,
        audience: str = "lct-federation-ca",
    ) -> str:
        ns = (namespace or self.namespace).strip()
        now_ts = time.time()
        claims: Dict[str, Any] = {
            "iss": self.expected_issuer,
            "sub": f"system:serviceaccount:{ns}:{sa_name.strip()}",
            "aud": [audience],
            "trust_domain": self.trust_domain,
            "iat": now_ts,
            "nbf": now_ts - 5.0,
            "exp": now_ts + max(30.0, float(ttl_seconds)),
            "jti": f"nat-sa-{uuid.uuid4().hex}",
        }
        return jws_sign_compact(claims, self.keypair, typ="JWT")

    def write_token_file(
        self,
        token_dir: Path,
        sa_name: str,
        *,
        ttl_seconds: float = 1800.0,
    ) -> Path:
        ensure_secure_dir(token_dir)
        tok = self.issue_sa_jwt(sa_name, ttl_seconds=ttl_seconds)
        out_path = token_dir / f"{sa_name}.jwt"
        atomic_write_text(out_path, tok + "\n", mode=0o600)
        return out_path

    def verify_sa_jwt(
        self, sa_jwt: str, now: Optional[float] = None
    ) -> Tuple[str, str, float]:
        _, claims = jws_verify_compact(sa_jwt, self.keypair.public_jwk(), expected_typ="JWT")
        now_ts = require_finite_timestamp(time.time() if now is None else now, "now")

        jti = claims.get("jti")
        if not isinstance(jti, str) or not (1 <= len(jti.strip()) <= 256):
            raise CryptoError("Native workload attestation missing or malformed jti claim")

        iss = claims.get("iss")
        if not isinstance(iss, str) or iss != self.expected_issuer:
            raise CryptoError(
                f"Invalid native workload attestation issuer {iss!r} (expected {self.expected_issuer!r})"
            )
        if str(claims.get("trust_domain") or "").strip().lower() != self.trust_domain:
            raise CryptoError("Native workload attestation trust_domain mismatch")

        raw_aud = claims.get("aud")
        if isinstance(raw_aud, str):
            aud_list = [raw_aud]
        elif isinstance(raw_aud, list) and all(isinstance(x, str) for x in raw_aud):
            aud_list = list(raw_aud)
        else:
            raise CryptoError("Native workload attestation missing aud claim")
        if not any(a in self.allowed_audiences for a in aud_list):
            raise CryptoError(f"Native workload attestation audience {aud_list!r} rejected")

        exp_ts = require_finite_timestamp(claims.get("exp"), "sa_jwt.exp")
        if exp_ts <= now_ts - 5.0:
            raise CryptoError("Native workload attestation token expired")
        if "iat" in claims and claims.get("iat") is not None:
            iat_ts = require_finite_timestamp(claims.get("iat"), "sa_jwt.iat")
            if iat_ts > now_ts + 30.0:
                raise CryptoError("Native workload attestation iat in future")
        if "nbf" in claims and claims.get("nbf") is not None:
            nbf_ts = require_finite_timestamp(claims.get("nbf"), "sa_jwt.nbf")
            if nbf_ts > now_ts + 30.0:
                raise CryptoError("Native workload attestation not yet valid")

        sub = str(claims.get("sub") or "")
        parts = sub.split(":")
        if (
            len(parts) != 4
            or parts[0] != "system"
            or parts[1] != "serviceaccount"
            or not parts[2]
            or not parts[3]
        ):
            raise CryptoError(f"Malformed native workload attestation subject: {sub!r}")
        if parts[2] != self.namespace:
            raise CryptoError(
                f"Native workload attestation namespace {parts[2]!r} != {self.namespace!r}"
            )
        return parts[2], parts[3], exp_ts


@dataclass
class _PendingApprovalRecord:
    req_id: str
    task_id: str
    requester_sub: str
    owner_sub: str
    delegate_spiffe_id: str
    requested_tools: List[str]
    numeric_bounds: Optional[Dict[str, Any]]
    max_calls: int
    created_at: float
    expires_at: float
    status: str = "pending"
    reason: str = ""
    decided_at: Optional[float] = None
    event: threading.Event = field(default_factory=threading.Event, repr=False)
    approved_flag: bool = False

    def to_public_dict(self) -> Dict[str, Any]:
        now_ts = time.time()
        return {
            "req_id": self.req_id,
            "task_id": self.task_id,
            "requester_sub": self.requester_sub,
            "owner_sub": self.owner_sub,
            "delegate_spiffe_id": self.delegate_spiffe_id,
            "requested_tools": list(self.requested_tools),
            "numeric_bounds": dict(self.numeric_bounds) if self.numeric_bounds else None,
            "max_calls": self.max_calls,
            "status": self.status,
            "reason": self.reason,
            "created_at": round(self.created_at, 3),
            "expires_at": round(self.expires_at, 3),
            "remaining_sec": (
                round(max(0.0, self.expires_at - now_ts), 1)
                if self.status == "pending"
                else 0.0
            ),
            "decided_at": round(self.decided_at, 3) if self.decided_at else None,
        }


class CoAuthApprovalQueue:
    """Thread-safe human-in-the-loop co-authorization approval queue (fail-closed on timeout/deny)."""

    def __init__(self, timeout_sec: float = 60.0, max_history: int = 128) -> None:
        self.timeout_sec = max(2.0, float(timeout_sec))
        self.max_history = max(16, int(max_history))
        self._lock = threading.Lock()
        self._records: Dict[str, _PendingApprovalRecord] = {}
        self._order: List[str] = []

    def request_approval(
        self,
        info: Mapping[str, Any],
        mint_owner_oidc: Callable[[], str],
    ) -> Tuple[bool, str, Optional[str]]:
        now_ts = time.time()
        req_id = f"coauth-{uuid.uuid4().hex[:10]}"
        rec = _PendingApprovalRecord(
            req_id=req_id,
            task_id=str(info.get("task_id") or ""),
            requester_sub=str(info.get("requester_sub") or ""),
            owner_sub=str(info.get("owner_sub") or ""),
            delegate_spiffe_id=str(info.get("delegate_spiffe_id") or ""),
            requested_tools=[str(t) for t in (info.get("requested_tools") or ())],
            numeric_bounds=(
                dict(info["numeric_bounds"])
                if isinstance(info.get("numeric_bounds"), Mapping)
                else None
            ),
            max_calls=int(info.get("max_calls") or 4),
            created_at=now_ts,
            expires_at=now_ts + self.timeout_sec,
        )
        with self._lock:
            self._records[req_id] = rec
            self._order.append(req_id)
            while len(self._order) > self.max_history:
                old_id = self._order.pop(0)
                old_rec = self._records.get(old_id)
                if old_rec is not None and old_rec.status != "pending":
                    self._records.pop(old_id, None)

        signaled = rec.event.wait(timeout=self.timeout_sec)
        with self._lock:
            if not signaled and rec.status == "pending":
                rec.status = "timed_out"
                rec.reason = f"Human owner approval timed out after {self.timeout_sec:.0f}s (fail-closed)"
                rec.decided_at = time.time()
                return False, rec.reason, None
            if not rec.approved_flag:
                return False, rec.reason or "Human owner denied co-authorization request", None

        # Only AFTER explicit human approval: mint a fresh real RS256 owner OIDC JWT locally!
        try:
            fresh_owner_oidc = mint_owner_oidc()
        except Exception as exc:
            with self._lock:
                rec.status = "error"
                rec.reason = f"Local STS owner OIDC mint failed: {exc}"
            return False, rec.reason, None
        return True, rec.reason or "Approved by human resource owner", fresh_owner_oidc

    def decide(self, req_id: str, *, approve: bool, reason: str = "") -> Dict[str, Any]:
        with self._lock:
            rec = self._records.get(str(req_id).strip())
            if rec is None:
                raise KeyError(f"Unknown approval request {req_id!r}")
            if rec.status != "pending":
                return rec.to_public_dict()
            rec.approved_flag = bool(approve)
            rec.status = "approved" if approve else "denied"
            rec.reason = (
                str(reason).strip()
                or ("Approved by human owner via Native Console" if approve else "Denied by human owner via Native Console")
            )
            rec.decided_at = time.time()
            rec.event.set()
            return rec.to_public_dict()

    def list_requests(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = [self._records[rid].to_public_dict() for rid in reversed(self._order) if rid in self._records]
        return items

    def cancel_all_pending(self, reason: str = "Node shutting down") -> None:
        with self._lock:
            for rec in self._records.values():
                if rec.status == "pending":
                    rec.approved_flag = False
                    rec.status = "denied"
                    rec.reason = reason
                    rec.decided_at = time.time()
                    rec.event.set()


class NativePiProcess:
    """Cross-OS manager for real open-source Node.js `lineage/pi_agent/server.mjs`."""

    def __init__(
        self,
        *,
        sidecar_outbound_url: str,
        loopback_secret: str,
        state_dir: Path,
        llm_url: str = "http://127.0.0.1:11434/v1",
        llm_model: str = "qwen2.5:3b",
        llm_api_key_file: Optional[str] = None,
        enable_fault_injection: bool = False,
        port: int = 0,
    ) -> None:
        self.sidecar_outbound_url = sidecar_outbound_url.rstrip("/")
        self.loopback_secret = loopback_secret
        self.state_dir = ensure_secure_dir(state_dir)
        self.llm_url = llm_url.strip() or "http://127.0.0.1:11434/v1"
        self.llm_model = llm_model.strip() or "qwen2.5:3b"
        self.llm_api_key_file = str(llm_api_key_file or "").strip()
        self.enable_fault_injection = bool(enable_fault_injection)
        self.port = int(port) if int(port) > 0 else _find_free_port("127.0.0.1")
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._proc: Optional[subprocess.Popen[Any]] = None
        self._secret_file: Optional[Path] = None
        self._log_file: Optional[Path] = None
        self._log_fh: Optional[Any] = None
        self.pi_version: Optional[str] = None

    @staticmethod
    def find_pi_paths() -> Tuple[str, Path]:
        node_bin = shutil.which("node")
        if not node_bin:
            raise RuntimeError(
                "Node.js 22+ is required to run the real open-source Pi agent. "
                "Install Node.js (macOS: `brew install node`, Windows: `winget install OpenJS.NodeJS.LTS`) "
                "or pass `--no-pi`."
            )
        repo_root = Path(__file__).resolve().parents[2]
        pi_dir = repo_root / "lineage" / "pi_agent"
        server_mjs = pi_dir / "server.mjs"
        pkg_dir = pi_dir / "node_modules" / "@mariozechner" / "pi-agent-core"
        if not server_mjs.is_file():
            raise RuntimeError(f"Pi agent entrypoint not found at {server_mjs}")
        if not pkg_dir.is_dir():
            raise RuntimeError(
                f"Pi agent dependencies not installed at {pkg_dir}. "
                f"Run one-time setup: `cd {pi_dir} && npm ci --omit=dev`"
            )
        return node_bin, server_mjs

    @property
    def pid(self) -> Optional[int]:
        return self._proc.pid if self._proc is not None and self._proc.poll() is None else None

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self, ready_timeout_sec: float = 20.0) -> str:
        node_bin, server_mjs = self.find_pi_paths()
        sec_path = self.state_dir / f".pi-loopback-{self.port}.secret"
        atomic_write_text(sec_path, self.loopback_secret + "\n", mode=0o600)
        self._secret_file = sec_path
        self._log_file = self.state_dir / "pi_agent.log"

        child_env = dict(os.environ)
        child_env["APP_PORT"] = str(self.port)
        child_env["SIDECAR_OUTBOUND_URL"] = self.sidecar_outbound_url
        child_env["LCT_SIDECAR_URL"] = self.sidecar_outbound_url
        child_env["LCT_LOOPBACK_SECRET_FILE"] = str(sec_path)
        child_env["LLM_BASE_URL"] = self.llm_url
        child_env["LLM_MODEL"] = self.llm_model
        child_env["LCT_ENABLE_FAULT_INJECTION"] = "true" if self.enable_fault_injection else "false"
        if self.llm_api_key_file:
            child_env["LLM_API_KEY_FILE"] = self.llm_api_key_file

        cmd = [
            node_bin,
            str(server_mjs),
            "--port",
            str(self.port),
            "--sidecar-url",
            self.sidecar_outbound_url,
            "--secret-file",
            str(sec_path),
        ]
        self._log_fh = open(self._log_file, "a", encoding="utf-8")
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(server_mjs.parent),
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=self._log_fh,
            stderr=self._log_fh,
        )

        deadline = time.time() + max(3.0, float(ready_timeout_sec))
        last_err = ""
        while time.time() < deadline:
            if self._proc.poll() is not None:
                tail = ""
                try:
                    tail = "\n".join(
                        self._log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]
                    )
                except OSError:
                    pass
                self.stop()
                raise RuntimeError(
                    f"Native Node.js Pi agent exited early (rc={self._proc.returncode}):\n{tail}"
                )
            try:
                resp = httpx.get(f"{self.base_url}/healthz", timeout=1.5, trust_env=False)
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("shell_tools_exposed") is not False:
                        self.stop()
                        raise RuntimeError("Pi agent healthz reported shell_tools_exposed != false")
                    self.pi_version = str(data.get("version") or "unknown")
                    return self.base_url
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.15)
        self.stop()
        raise RuntimeError(f"Timed out waiting for Native Node.js Pi agent /healthz: {last_err}")

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            except Exception:
                pass
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None
        if self._secret_file is not None:
            try:
                self._secret_file.unlink(missing_ok=True)
            except OSError:
                pass
            self._secret_file = None


@dataclass
class _ManagedNativeWorkload:
    name: str
    sa_name: str
    identity: WorkloadIdentity
    mtls_bundle: WorkloadMTLSBundle
    sidecar: LineageSidecar
    app: Any
    rev_replica: RevocationReplicaClient
    dir_client: AgentDirectoryClient
    skills: Tuple[str, ...]
    supported_tools: Tuple[str, ...]
    priority: int
    display_name: str
    runtime_kind: str
    card: Optional[AgentCard] = None
    card_version: int = 1


class NativeDomainNode:
    """Single-process cross-OS native LCT domain node (`alpha` | `beta` | `pay`).

    Runs real `AutonomousDomainCAService`, pure-Python `OAuthSTSService`, `RevocationService`,
    `FederationBundleSyncer`, `LineageSidecar`s, `WorkspaceAssistantPeerApp`s / `WorkspaceVaultMCPApp`,
    optional real native Node.js `Pi` (`@mariozechner/pi-agent-core`), and live `CoAuthApprovalQueue`.
    ZERO Docker, ZERO Kind, ZERO Keycloak JVM, ZERO `alpha-directory`!
    """

    def __init__(
        self,
        *,
        role: str,
        data_dir: Optional[str | Path] = None,
        bind_host: str = "0.0.0.0",
        advertise_ip: Optional[str] = None,
        base_port: int = 0,
        discovery_platform_url: str = "",
        discovery_platform_spiffe_id: str = DEFAULT_PLATFORM_SPIFFE_ID,
        discovery_platform_domain: str = DEFAULT_PLATFORM_TRUST_DOMAIN,
        pinned_anchors: Optional[Mapping[str, str]] = None,
        seeds: Sequence[str] = (),
        peer_ca_urls: Optional[Mapping[str, str]] = None,
        with_pi: bool = False,
        interactive_approval: bool = False,
        approval_timeout_sec: float = 60.0,
        llm_url: str = "http://127.0.0.1:11434/v1",
        llm_model: str = "qwen2.5:3b",
        llm_api_key_file: Optional[str] = None,
        enable_fault_injection: bool = False,
        svid_ttl_seconds: float = 1800.0,
        allow_loopback_locators: Optional[bool] = None,
        require_pinned_anchors: bool = True,
        start_background_sync: bool = True,
    ) -> None:
        norm_role = str(role or "").strip().lower()
        if norm_role not in ("alpha", "beta", "pay"):
            raise ValueError(f"NativeDomainNode role must be 'alpha', 'beta', or 'pay' (got {role!r})")
        self.role = norm_role
        meta = ROLE_METADATA[norm_role]
        self.trust_domain: str = str(meta["trust_domain"])
        self.namespace: str = str(meta["namespace"])
        self.short_name: str = str(meta["short"])
        self.owner_username: str = str(meta["owner_username"])
        self.owner_sub: str = str(meta["owner_sub"])
        self.gateway_sa: str = str(meta["gateway_sa"])
        self.consent_issuer_policy: str = str(meta["consent_issuer_policy"])

        self.data_dir: Path = ensure_secure_dir(
            Path(data_dir).expanduser() if data_dir else default_native_data_dir(norm_role)
        )
        self.token_dir: Path = ensure_secure_dir(self.data_dir / "runtime_tokens")
        self.bind_host = bind_host
        self.base_port = int(base_port)
        self.with_pi = bool(with_pi and norm_role == "alpha")
        self.interactive_approval = bool(interactive_approval)
        self.llm_url = llm_url.strip() or "http://127.0.0.1:11434/v1"
        self.llm_model = llm_model.strip() or "qwen2.5:3b"
        self.llm_api_key_file = str(llm_api_key_file or "").strip()
        self.enable_fault_injection = bool(enable_fault_injection)
        self.svid_ttl_seconds = max(30.0, float(svid_ttl_seconds))
        self.require_pinned_anchors = bool(require_pinned_anchors)
        self._start_background_sync = bool(start_background_sync)

        # Persist & load static discovery platform configuration (ZERO alpha-directory dependency!)
        plat_cfg_file = self.data_dir / "platform_config.json"
        saved_plat: Dict[str, Any] = {}
        if plat_cfg_file.is_file():
            try:
                saved_plat = dict(json.loads(plat_cfg_file.read_text(encoding="utf-8")))
            except Exception:
                saved_plat = {}
        eff_plat_url = (
            str(discovery_platform_url or saved_plat.get("url") or "").strip().rstrip("/")
        )
        if eff_plat_url and not eff_plat_url.startswith("https://"):
            raise ValueError(
                f"discovery_platform_url must use https:// (mTLS 1.3), got {eff_plat_url!r}"
            )
        self.discovery_platform_url: str = eff_plat_url
        self.discovery_platform_domain: str = (
            str(
                discovery_platform_domain
                or saved_plat.get("trust_domain")
                or DEFAULT_PLATFORM_TRUST_DOMAIN
            )
            .strip()
            .lower()
        )
        self.discovery_platform_spiffe_id: str = (
            str(
                discovery_platform_spiffe_id
                or saved_plat.get("spiffe_id")
                or DEFAULT_PLATFORM_SPIFFE_ID
            ).strip()
        )
        atomic_write_json(
            plat_cfg_file,
            {
                "url": self.discovery_platform_url,
                "spiffe_id": self.discovery_platform_spiffe_id,
                "trust_domain": self.discovery_platform_domain,
            },
            mode=0o600,
        )

        # Dynamic LAN IP detection
        det = detect_native_lan_ipv4(advertise_ip=advertise_ip, allow_loopback_fallback=True)
        self.advertise_ip: str = str(det["host"])
        self.ip_detect_source: str = str(det["source"])
        self._explicit_advertise_ip: Optional[str] = (
            str(advertise_ip).strip() if advertise_ip and str(advertise_ip).strip() else None
        )
        self._is_loopback_mode: bool = bool(det["is_loopback"])
        if allow_loopback_locators is None:
            self.allow_loopback_locators = self._is_loopback_mode
        else:
            self.allow_loopback_locators = bool(allow_loopback_locators)
        self.allowed_locator_cidrs: Tuple[str, ...] = (
            ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            if self.allow_loopback_locators
            else ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )

        # Merge persisted + CLI trust anchors & seeds
        merged_pins = load_trust_anchors_json(self.data_dir)
        if pinned_anchors:
            for td_k, anc_v in pinned_anchors.items():
                _, clean_anc = parse_trust_anchor_value(str(anc_v))
                merged_pins[str(td_k).strip().lower()] = clean_anc
            save_trust_anchors_json(self.data_dir, merged_pins)
        self._initial_pins = merged_pins

        merged_seeds = load_native_seeds(self.data_dir)
        if seeds:
            for s in seeds:
                if str(s).strip():
                    ns = normalize_seed_endpoint(str(s))
                    if ns not in merged_seeds:
                        merged_seeds.append(ns)
            save_native_seeds(self.data_dir, merged_seeds)
        self._initial_seeds = merged_seeds
        self._peer_ca_urls = dict(peer_ca_urls or {})

        # Runtime handles initialized in start()
        self.started_at: float = 0.0
        self.trust_anchor: str = ""
        self._ip_change_count: int = 0
        self._ephemeral_owner_pw: str = secrets.token_urlsafe(24)
        self._ephemeral_client_secret: str = secrets.token_urlsafe(24)
        self.approval_queue = CoAuthApprovalQueue(timeout_sec=approval_timeout_sec)

        self.sa_verifier: Optional[NativeWorkloadTokenVerifier] = None
        self.sts: Optional[OAuthSTSService] = None
        self.ca: Optional[AutonomousDomainCAService] = None
        self.revocation: Optional[RevocationService] = None
        self.anchor_store: Optional[TrustAnchorPinStore] = None
        self.seed_store: Optional[SeedEndpointStore] = None
        self.descriptor_store: Optional[DomainDescriptorStore] = None
        self.syncer: Optional[FederationBundleSyncer] = None
        self.gateway_identity: Optional[WorkloadIdentity] = None
        self.gateway_mtls: Optional[WorkloadMTLSBundle] = None
        self.gateway_dir_client: Optional[AgentDirectoryClient] = None
        self._workloads: Dict[str, _ManagedNativeWorkload] = {}
        self._pi_proc: Optional[NativePiProcess] = None
        self._ip_watcher: Optional[NativeIPWatcher] = None
        self._maint_stop = threading.Event()
        self._maint_thread: Optional[threading.Thread] = None
        self._json_pins_lock = threading.Lock()
        self._last_json_pins: Dict[str, str] = {}
        self._lock = threading.RLock()
        self._owner_policies_summary: Dict[str, Dict[str, Any]] = {}

        self._peer_ca_audit_urls: Dict[str, str] = {}
        self.ca_fed_port: int = 0
        self.ca_audit_port: int = 0
        self.rev_fed_port: int = 0
        self._port_cursor: int = self.base_port

    def _next_port(self) -> int:
        if self.base_port <= 0:
            return 0
        p = self._port_cursor
        self._port_cursor += 1
        return p

    @property
    def formatted_trust_anchor(self) -> str:
        return format_domain_trust_anchor_line(self.trust_domain, self.trust_anchor)

    def _mint_owner_oidc_jwt(self) -> str:
        assert self.sts is not None
        resp = httpx.post(
            f"{self.sts.base_url}/realms/{self.sts.realm}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "lct-native-gateway",
                "client_secret": self._ephemeral_client_secret,
                "username": self.owner_username,
                "password": self._ephemeral_owner_pw,
                "scope": "openid profile email lct:workspace",
            },
            timeout=5.0,
            trust_env=False,
        )
        resp.raise_for_status()
        tok = str(resp.json().get("access_token") or "").strip()
        if not tok:
            raise RuntimeError("Local native OAuthSTSService returned empty access_token")
        return tok

    def _reload_json_anchors_if_changed(self) -> bool:
        if self.anchor_store is None or self.syncer is None:
            return False
        jf = self.data_dir / "trust_anchors.json"
        if not jf.is_file():
            return False
        try:
            cur = load_trust_anchors_json(self.data_dir)
        except Exception:
            return False
        changed = False
        with self._json_pins_lock:
            if cur == self._last_json_pins:
                return False
            removed = set(self._last_json_pins.keys()) - set(cur.keys())
            for td_rem in removed:
                self.anchor_store.remove_pin(td_rem)
                changed = True
            for td_k, anc_v in cur.items():
                if self._last_json_pins.get(td_k) != anc_v:
                    self.anchor_store.set_pin(td_k, anc_v)
                    changed = True
            self._last_json_pins.clear()
            self._last_json_pins.update(cur)
        if changed:
            self.syncer.reconcile_anchor_evictions()
            self.syncer.sync_all(require_all=False)
            persist_verified_peer_bundles(
                self.data_dir / "trusted_peer_bundles.json",
                self.syncer.trust_resolver,
                self.syncer.x509_trust_store,
                exclude_domain=self.trust_domain,
            )
            self._try_register_all_cards()
        return changed

    def _build_platform_dir_client(self, mtls_bundle: WorkloadMTLSBundle) -> AgentDirectoryClient:
        assert self.syncer is not None

        def _plat_locs() -> List[Any]:
            if self.descriptor_store is None:
                return []
            d_obj = self.descriptor_store.get_descriptor(self.discovery_platform_domain)
            if d_obj is None:
                return []
            locs = list(d_obj.locators.get("discovery_platform", ()))
            if not locs:
                locs = list(d_obj.locators.get("yellow_pages", ()))
            return locs

        static_targets = (
            [(self.discovery_platform_url, self.discovery_platform_spiffe_id)]
            if self.discovery_platform_url
            else None
        )
        return AgentDirectoryClient(
            "",
            self.syncer.trust_resolver,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
            locator_provider=_plat_locs,
            mtls_bundle=mtls_bundle,
            expected_spiffe_id=self.discovery_platform_spiffe_id,
            platform_targets=static_targets,
        )

    def _publish_own_descriptor(self) -> None:
        if self.ca is None or self.descriptor_store is None:
            return
        try:
            if ipaddress.ip_address(self.advertise_ip).is_loopback:
                return
        except ValueError:
            if self.advertise_ip.lower() == "localhost":
                return
        loc_map: Dict[str, Tuple[ServiceLocator, ...]] = {
            "ca_bundle": (
                ServiceLocator(
                    transport="http-ro",
                    host=self.advertise_ip,
                    port=self.ca_fed_port,
                    priority=10,
                ),
            ),
            "ca_audit": (
                ServiceLocator(
                    transport="mtls-tcp",
                    host=self.advertise_ip,
                    port=self.ca_audit_port,
                    priority=10,
                    spiffe_id=f"spiffe://{self.trust_domain}/authority/root",
                ),
            ),
            "revocation_federation": (
                ServiceLocator(
                    transport="mtls-tcp",
                    host=self.advertise_ip,
                    port=self.rev_fed_port,
                    priority=10,
                    spiffe_id=f"spiffe://{self.trust_domain}/ns/sys/sa/revocation",
                ),
            ),
        }
        self.ca.publish_domain_locators(loc_map)

    def _build_and_set_workload_card(self, wl: _ManagedNativeWorkload) -> AgentCard:
        in_port = int(urlsplit(wl.sidecar._inbound_http.base_url).port or 8443)
        pub_origin = f"https://{self.advertise_ip}:{in_port}"
        extra_origins = [
            o
            for o in (f"https://127.0.0.1:{in_port}", f"https://localhost:{in_port}")
            if o != pub_origin
        ]
        wl.sidecar.set_public_origins(pub_origin, extra_origins)
        try:
            is_lo_adv = ipaddress.ip_address(self.advertise_ip).is_loopback
        except ValueError:
            is_lo_adv = self.advertise_ip.lower() == "localhost"
        card_locs = (
            []
            if is_lo_adv
            else [
                ServiceLocator(
                    transport="mtls-tcp",
                    host=self.advertise_ip,
                    port=in_port,
                    priority=10,
                    spiffe_id=wl.identity.spiffe_id,
                )
            ]
        )
        wl.card_version = max(wl.card_version + 1, int(time.time() * 1000))
        card = AgentCard.sign_and_create(
            identity=wl.identity,
            name=wl.display_name,
            endpoint=pub_origin,
            return_endpoint=pub_origin,
            skills=list(wl.skills),
            supported_tools=list(wl.supported_tools),
            version=wl.card_version,
            priority=wl.priority,
            ttl_seconds=max(120.0, min(self.svid_ttl_seconds, 900.0)),
            locators=card_locs,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
        )
        wl.card = card
        wl.sidecar.set_agent_card(card)
        return card

    def _try_register_all_cards(self) -> int:
        registered = 0
        for wl in list(self._workloads.values()):
            if wl.card is None:
                continue
            try:
                wl.dir_client.register(wl.card)
                registered += 1
            except Exception:
                continue
        return registered

    def _on_host_ip_changed(self, old_ip: str, new_ip: str) -> None:
        with self._lock:
            self.advertise_ip = new_ip
            self._ip_change_count += 1
        self._publish_own_descriptor()
        for wl in list(self._workloads.values()):
            try:
                card = self._build_and_set_workload_card(wl)
                wl.dir_client.register(card)
            except Exception:
                pass

    def _spawn_workload(
        self,
        *,
        name: str,
        sa_name: str,
        skills: Sequence[str],
        supported_tools: Sequence[str],
        priority: int,
        display_name: str,
        app_factory: Callable[[str, str], Tuple[Any, str]],
        runtime_kind: str = "python_workspace",
        resource_owner_sub: Optional[str] = None,
        owner_protected_tools: Optional[Sequence[str]] = None,
        allowed_co_auth_tools: Optional[Sequence[str]] = None,
        is_tool_server: bool = False,
        enable_approval_hook: bool = False,
        allow_interactive_peer_consent: bool = False,
    ) -> _ManagedNativeWorkload:
        assert self.ca is not None
        assert self.sa_verifier is not None
        assert self.syncer is not None
        assert self.revocation is not None

        tok_file = self.sa_verifier.write_token_file(
            self.token_dir, sa_name, ttl_seconds=self.svid_ttl_seconds
        )
        wid = self.ca.ca.issue_workload(
            f"/ns/{self.namespace}/sa/{sa_name}", ttl_seconds=self.svid_ttl_seconds
        )
        leaf_pem = self.ca.x509_ca.issue_x509_svid(
            wid.spiffe_id,
            wid.public_jwk(),
            dns_names=(
                f"{sa_name}.{self.namespace}.svc.cluster.local",
                f"{sa_name}.{self.trust_domain}",
                "localhost",
            ),
            ip_addresses=("127.0.0.1",),
            ttl_seconds=self.svid_ttl_seconds,
        )
        mb = WorkloadMTLSBundle(
            spiffe_id=wid.spiffe_id,
            keypair=wid.keypair,
            leaf_cert_pem=leaf_pem,
            trust_store=self.syncer.x509_trust_store,
        )
        dir_cli = self._build_platform_dir_client(mb)
        rev_rep = RevocationReplicaClient(self.revocation.base_url, self.syncer.trust_resolver)
        rev_rep.start_background_sync(wait_ms=250)

        auth_auditors = [
            f"spiffe://org-alpha.io/ns/lineage-alpha/sa/e2e-user-gateway",
            f"spiffe://org-beta.io/ns/lineage-beta/sa/beta-user-gateway",
            f"spiffe://org-payment.io/ns/lineage-pay/sa/pay-user-gateway",
        ]
        emitter = AuditStreamEmitter(
            wid,
            collector_client=None,
            stream_id=wid.spiffe_id,
            authorized_auditors=auth_auditors,
        )
        approval_cb: Optional[Callable[[Dict[str, Any]], Tuple[bool, str, Optional[str]]]] = None
        if enable_approval_hook and self.interactive_approval:
            approval_cb = lambda info: self.approval_queue.request_approval(
                info, self._mint_owner_oidc_jwt
            )

        lsec = secrets.token_urlsafe(24)
        sc = LineageSidecar(
            identity=wid,
            trust_resolver=self.syncer.trust_resolver,
            app_upstream_url="http://127.0.0.1:1",
            loopback_secret=lsec,
            mode=VerificationMode.ADAPTIVE_RISK_ANCHORED,
            revocation_replica=rev_rep,
            directory_client=dir_cli,
            audit_emitter=emitter,
            is_tool_server=is_tool_server,
            inbound_host=self.bind_host,
            inbound_port=self._next_port(),
            outbound_port=0,
            upstream_timeout=120.0,
            mtls_bundle=mb,
            resource_owner_sub=resource_owner_sub,
            owner_protected_tools=owner_protected_tools,
            allowed_co_auth_tools=allowed_co_auth_tools,
            authorized_auditors=auth_auditors,
            local_ca_url=self.ca.base_url,
            sa_token_path=str(tok_file),
            local_oauth_sts_url=self.sts.base_url if self.sts else None,
            consent_approval_callback=approval_cb,
            allow_interactive_peer_consent=allow_interactive_peer_consent,
        )
        _, out_url = sc.start()
        try:
            app_obj, app_url = app_factory(out_url, lsec)
        except Exception:
            sc.stop()
            rev_rep.stop_background_sync()
            mb.cleanup()
            raise
        sc.app_upstream_url = app_url.rstrip("/")

        wl = _ManagedNativeWorkload(
            name=name,
            sa_name=sa_name,
            identity=wid,
            mtls_bundle=mb,
            sidecar=sc,
            app=app_obj,
            rev_replica=rev_rep,
            dir_client=dir_cli,
            skills=tuple(skills),
            supported_tools=tuple(supported_tools),
            priority=priority,
            display_name=display_name,
            runtime_kind=runtime_kind,
        )
        self._build_and_set_workload_card(wl)
        self._workloads[name] = wl
        if resource_owner_sub:
            self._owner_policies_summary[name] = {
                "owner_sub": resource_owner_sub,
                "owner_protected_tools": sorted(owner_protected_tools or ()),
                "allowed_co_auth_tools": sorted(allowed_co_auth_tools or ()),
                "interactive_human_approval": bool(approval_cb is not None),
            }
        return wl

    def start(self) -> Dict[str, Any]:
        """Start all local domain control-plane services, Sidecars, and apps in-process."""
        self.started_at = time.time()
        ca_priv, x509_priv, x509_cert, anchor = _load_or_create_domain_ca_state(
            self.trust_domain, self.namespace, self.data_dir
        )
        self.trust_anchor = anchor

        self.sa_verifier = NativeWorkloadTokenVerifier(
            self.trust_domain, self.namespace
        )

        # 1. Pure-Python RS256 OIDC STS (bound strictly to loopback; ~30 MB, zero Keycloak!)
        self.sts = OAuthSTSService(
            trust_domain=self.trust_domain,
            realm=f"lct-{self.role}",
            user_passwords={self.owner_username: self._ephemeral_owner_pw},
            client_secrets={"lct-native-gateway": self._ephemeral_client_secret},
            host="127.0.0.1",
            port=0,
        )
        self.sts.start()

        oidc_verifier = OIDCTokenVerifier(
            jwks_urls=[f"{self.sts.base_url}/realms/{self.sts.realm}/protocol/openid-connect/certs"],
            allowed_issuers=[self.sts.realm_issuer()],
            default_user_domain=self.trust_domain,
            allowed_user_domains=(self.trust_domain,),
            single_entity_issuers=True,
        )

        # 2. Trust Anchor Pin Store, Seed Store, Descriptor Store & Federation Syncer
        self.anchor_store = TrustAnchorPinStore(initial_pins=self._initial_pins)
        self._last_json_pins = dict(self._initial_pins)
        self.seed_store = SeedEndpointStore(
            initial_seeds=self._initial_seeds,
            seeds_dir=str(ensure_secure_dir(self.data_dir / "seeds")),
        )
        self.descriptor_store = DomainDescriptorStore(
            anchor_store=self.anchor_store,
            require_pinned_anchors=self.require_pinned_anchors,
            local_trust_domain=self.trust_domain,
            local_trust_anchor=self.trust_anchor,
            allowed_cidrs=self.allowed_locator_cidrs,
        )
        self.syncer = FederationBundleSyncer(
            peer_ca_urls=self._peer_ca_urls,
            anchor_store=self.anchor_store,
            require_pinned_anchors=self.require_pinned_anchors,
            local_trust_domain=self.trust_domain,
            seed_store=self.seed_store,
            descriptor_store=self.descriptor_store,
            persisted_descriptors_file=str(self.data_dir / "learned_descriptors.json"),
        )

        # 3. Autonomous Single-Domain CA (internal loopback + external RO bundle + mTLS 1.3 ca_audit)
        auth_auditors = [
            "spiffe://org-alpha.io/ns/lineage-alpha/sa/e2e-user-gateway",
            "spiffe://org-beta.io/ns/lineage-beta/sa/beta-user-gateway",
            "spiffe://org-payment.io/ns/lineage-pay/sa/pay-user-gateway",
        ]
        self.ca = AutonomousDomainCAService(
            trust_domain=self.trust_domain,
            allowed_k8s_namespace=self.namespace,
            authorized_gateway_sa=self.gateway_sa,
            authorized_gateway_sas=(self.gateway_sa,),
            k8s_verifier=self.sa_verifier,
            host=self.bind_host,
            port=0,
            federation_port=self._next_port(),
            ca_private_key_pem=ca_priv,
            x509_private_key_pem=x509_priv,
            x509_root_cert_pem=x509_cert,
            best_effort_audit=True,
            descriptor_store=self.descriptor_store,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
            on_descriptor_learned=self.syncer.apply_verified_descriptor,
            oidc_verifier=oidc_verifier,
            require_oidc_user_token=True,
            federation_trust_resolver=self.syncer.trust_resolver,
            authorized_auditors=auth_auditors,
            consent_issuer_policy=self.consent_issuer_policy,
            audit_port=self._next_port(),
            mtls_trust_store=self.syncer.x509_trust_store,
        )
        self.ca.start()
        self.ca_fed_port = int(self.ca.federation_http.port) if self.ca.federation_http else 0
        self.ca_audit_port = int(self.ca.audit_http.port) if self.ca.audit_http else 0
        self.syncer.trust_resolver.register_domain_ca(self.ca.ca)
        self.syncer.x509_trust_store.register_domain_root_pem(
            self.trust_domain, self.ca.x509_ca.export_root_pem()
        )
        load_persisted_peer_bundles(
            self.data_dir / "trusted_peer_bundles.json",
            anchor_store=self.anchor_store,
            require_pins=self.require_pinned_anchors,
            resolver=self.syncer.trust_resolver,
            x509_store=self.syncer.x509_trust_store,
            exclude_domain=self.trust_domain,
            syncer=self.syncer,
        )
        self.syncer.sync_all(require_all=False)
        persist_verified_peer_bundles(
            self.data_dir / "trusted_peer_bundles.json",
            self.syncer.trust_resolver,
            self.syncer.x509_trust_store,
            exclude_domain=self.trust_domain,
        )

        # 4. Domain-Isolated RevocationService (mTLS 1.3 federation)
        rev_wid = self.ca.ca.issue_workload(
            "/ns/sys/sa/revocation", ttl_seconds=self.svid_ttl_seconds
        )
        rev_leaf = self.ca.x509_ca.issue_x509_svid(
            rev_wid.spiffe_id,
            rev_wid.public_jwk(),
            dns_names=(f"revocation.{self.trust_domain}", "localhost"),
            ip_addresses=("127.0.0.1",),
            ttl_seconds=self.svid_ttl_seconds,
        )
        self._rev_mtls = WorkloadMTLSBundle(
            spiffe_id=rev_wid.spiffe_id,
            keypair=rev_wid.keypair,
            leaf_cert_pem=rev_leaf,
            trust_store=self.syncer.x509_trust_store,
        )
        self.revocation = RevocationService(
            rev_wid,
            self.syncer.trust_resolver,
            strict_domain_isolation=True,
            host=self.bind_host,
            port=0,
            federation_port=self._next_port(),
            mtls_bundle=self._rev_mtls,
            descriptor_store=self.descriptor_store,
        )
        self.revocation.start()
        self.rev_fed_port = int(self.revocation.federation_port or 0)

        # Publish signed domain descriptor with ca_bundle, ca_audit, revocation_federation
        self._publish_own_descriptor()

        # 5. Gateway Workload Identity (for Console /api/chat & stateless DistributedAuditor)
        self._gw_sa_token_file = self.sa_verifier.write_token_file(
            self.token_dir, self.gateway_sa, ttl_seconds=self.svid_ttl_seconds
        )
        self.gateway_identity = self.ca.ca.issue_workload(
            f"/ns/{self.namespace}/sa/{self.gateway_sa}",
            ttl_seconds=self.svid_ttl_seconds,
        )
        gw_leaf = self.ca.x509_ca.issue_x509_svid(
            self.gateway_identity.spiffe_id,
            self.gateway_identity.public_jwk(),
            dns_names=(f"{self.gateway_sa}.{self.trust_domain}", "localhost"),
            ip_addresses=("127.0.0.1",),
            ttl_seconds=self.svid_ttl_seconds,
        )
        self.gateway_mtls = WorkloadMTLSBundle(
            spiffe_id=self.gateway_identity.spiffe_id,
            keypair=self.gateway_identity.keypair,
            leaf_cert_pem=gw_leaf,
            trust_store=self.syncer.x509_trust_store,
        )
        self.gateway_dir_client = self._build_platform_dir_client(self.gateway_mtls)

        # 6. Spawn Role Workloads (ZERO alpha-directory anywhere!)
        if self.role == "alpha":
            self._spawn_workload(
                name="assistant-alice",
                sa_name="assistant-alice",
                skills=("workspace.orchestrate", "workspace.alice_private"),
                supported_tools=(
                    "hr_salary_read",
                    "calendar_write",
                    "calendar_free_busy",
                    "propose_meeting",
                    "gateway_config_read",
                    "cohort_aggregate_stats",
                    "export_raw_patient_records",
                ),
                priority=10,
                display_name="Alice Workspace Assistant",
                app_factory=lambda out_u, lsec: self._start_py_peer_app(
                    "alice", "user:alice@org-alpha.io", out_u, lsec
                ),
                resource_owner_sub="user:alice@org-alpha.io",
                owner_protected_tools=(
                    "hr_salary_read",
                    "calendar_write",
                    "calendar_free_busy",
                    "propose_meeting",
                    "gateway_config_read",
                    "cohort_aggregate_stats",
                    "export_raw_patient_records",
                ),
                allowed_co_auth_tools=(
                    "calendar_free_busy",
                    "propose_meeting",
                    "gateway_config_read",
                    "commit_joint_change",
                    "cohort_aggregate_stats",
                ),
                enable_approval_hook=True,
                allow_interactive_peer_consent=True,
            )
            if self.with_pi:
                self._spawn_workload(
                    name="pi-assistant-alice",
                    sa_name="pi-assistant-alice",
                    skills=("workspace.pi_orchestrate", "workspace.orchestrate_pi"),
                    supported_tools=(
                        "discover_workspace_peers",
                        "call_peer_diagnostics",
                        "request_peer_owner_consent",
                        "call_peer_private_tool",
                        "call_peer_cohort_stats",
                        "call_vault_tool",
                        "get_my_calendar",
                        "check_peer_calendar",
                        "propose_peer_meeting",
                    ),
                    priority=10,
                    display_name="Pi Workspace Assistant (Alice)",
                    app_factory=self._start_native_pi_app,
                    runtime_kind="node_pi_agent",
                    resource_owner_sub="user:alice@org-alpha.io",
                    owner_protected_tools=(
                        "hr_salary_read",
                        "calendar_write",
                        "calendar_free_busy",
                        "propose_meeting",
                    ),
                    allowed_co_auth_tools=(
                        "calendar_free_busy",
                        "propose_meeting",
                        "gateway_config_read",
                        "commit_joint_change",
                        "cohort_aggregate_stats",
                    ),
                    enable_approval_hook=True,
                    allow_interactive_peer_consent=True,
                )
        elif self.role == "beta":
            self._spawn_workload(
                name="assistant-bob",
                sa_name="assistant-bob",
                skills=("workspace.tech_review", "workspace.bob_private"),
                supported_tools=(
                    "hr_salary_read",
                    "calendar_write",
                    "calendar_free_busy",
                    "propose_meeting",
                    "service_diag_read",
                    "pricing_floor_read",
                    "cohort_aggregate_stats",
                    "export_raw_patient_records",
                ),
                priority=10,
                display_name="Bob Workspace Assistant",
                app_factory=lambda out_u, lsec: self._start_py_peer_app(
                    "bob", "user:bob@org-beta.io", out_u, lsec
                ),
                resource_owner_sub="user:bob@org-beta.io",
                owner_protected_tools=(
                    "hr_salary_read",
                    "calendar_write",
                    "calendar_free_busy",
                    "propose_meeting",
                    "service_diag_read",
                    "pricing_floor_read",
                    "cohort_aggregate_stats",
                    "export_raw_patient_records",
                ),
                allowed_co_auth_tools=(
                    "calendar_free_busy",
                    "propose_meeting",
                    "service_diag_read",
                    "commit_joint_change",
                    "commit_negotiated_contract",
                    "cohort_aggregate_stats",
                ),
                enable_approval_hook=True,
                allow_interactive_peer_consent=True,
            )
            self._spawn_workload(
                name="assistant-dave",
                sa_name="assistant-dave",
                skills=("workspace.deep_analysis",),
                supported_tools=("scan_release_artifact",),
                priority=10,
                display_name="Dave Security & Analysis Assistant",
                app_factory=lambda out_u, lsec: self._start_py_peer_app(
                    "dave", "user:dave@org-beta.io", out_u, lsec
                ),
                resource_owner_sub="user:dave@org-beta.io",
                owner_protected_tools=("hr_salary_read",),
                allowed_co_auth_tools=(),
            )
        elif self.role == "pay":
            self._spawn_workload(
                name="assistant-carol",
                sa_name="assistant-carol",
                skills=("workspace.biz_procurement", "workspace.carol_private"),
                supported_tools=(
                    "hr_salary_read",
                    "calendar_write",
                    "calendar_free_busy",
                    "propose_meeting",
                    "cohort_aggregate_stats",
                    "export_raw_patient_records",
                ),
                priority=10,
                display_name="Carol Commercial Assistant",
                app_factory=lambda out_u, lsec: self._start_py_peer_app(
                    "carol", "user:carol@org-payment.io", out_u, lsec
                ),
                resource_owner_sub="user:carol@org-payment.io",
                owner_protected_tools=(
                    "hr_salary_read",
                    "calendar_write",
                    "calendar_free_busy",
                    "propose_meeting",
                    "cohort_aggregate_stats",
                    "export_raw_patient_records",
                ),
                allowed_co_auth_tools=(
                    "calendar_free_busy",
                    "propose_meeting",
                    "sign_release",
                    "commit_joint_change",
                    "cohort_aggregate_stats",
                ),
                enable_approval_hook=True,
                allow_interactive_peer_consent=True,
            )
            self._spawn_workload(
                name="assistant-vault",
                sa_name="assistant-vault",
                skills=("workspace.vault_converge", "mcp.workspace-vault"),
                supported_tools=(
                    "reserve_cloud_budget",
                    "procure_vendor_quote",
                    "query_operation_status",
                    "lock_joint_project",
                    "record_compliance_note",
                    "commit_joint_change",
                    "commit_negotiated_contract",
                    "sign_release",
                    "federated_cohort_aggregate",
                ),
                priority=10,
                display_name="Workspace Vault & Converger",
                app_factory=self._start_vault_app,
                runtime_kind="python_vault_mcp",
                is_tool_server=False,
            )

        # Register signed AgentCards on neutral org-platform.io (best-effort on boot; retried in bg loop)
        self._try_register_all_cards()

        # 7. Background federation sync, anchor hot-reload, SVID/card maintenance & DHCP IP watcher
        if self._start_background_sync:
            self.syncer.start_background_refresh(interval_sec=2.0)
            self.revocation.start_federation_sync(interval_sec=1.5)
            self._ip_watcher = NativeIPWatcher(
                self._on_host_ip_changed,
                initial_ip=self.advertise_ip,
                advertise_ip=self._explicit_advertise_ip,
                interval_sec=3.0,
            )
            self._ip_watcher.start()
            self._maint_stop.clear()
            self._maint_thread = threading.Thread(
                target=self._maintenance_loop,
                name=f"lct-native-maint-{self.role}",
                daemon=True,
            )
            self._maint_thread.start()

        return self.get_state_snapshot()

    def _start_py_peer_app(
        self, peer_name: str, owner_sub: str, outbound_url: str, loopback_secret: str
    ) -> Tuple[WorkspaceAssistantPeerApp, str]:
        app = WorkspaceAssistantPeerApp(
            peer_name=peer_name,
            owner_sub=owner_sub,
            outbound_proxy_url=outbound_url,
            loopback_secret=loopback_secret,
            ollama=None,
            port=0,
        )
        url = app.start()
        return app, url

    def _start_vault_app(
        self, outbound_url: str, loopback_secret: str
    ) -> Tuple[WorkspaceVaultMCPApp, str]:
        app = WorkspaceVaultMCPApp(
            loopback_secret=loopback_secret,
            outbound_proxy_url=outbound_url,
            ollama=None,
            port=0,
        )
        url = app.start()
        return app, url

    def _start_native_pi_app(
        self, outbound_url: str, loopback_secret: str
    ) -> Tuple[NativePiProcess, str]:
        pi_proc = NativePiProcess(
            sidecar_outbound_url=outbound_url,
            loopback_secret=loopback_secret,
            state_dir=self.data_dir,
            llm_url=self.llm_url,
            llm_model=self.llm_model,
            llm_api_key_file=self.llm_api_key_file or None,
            enable_fault_injection=self.enable_fault_injection,
        )
        url = pi_proc.start()
        self._pi_proc = pi_proc
        return pi_proc, url

    def _renew_control_plane_identities(self, now_ts: Optional[float] = None) -> Dict[str, bool]:
        """Renew gateway (`gateway_identity`, `gateway_mtls`, SA token file) and revocation SVIDs at <=50% TTL."""
        renewed = {"gateway": False, "revocation": False}
        if self.ca is None or self.sa_verifier is None:
            return renewed
        ts = time.time() if now_ts is None else float(now_ts)
        half_ttl = 0.5 * self.svid_ttl_seconds

        if self.gateway_identity is not None and (self.gateway_identity.expires_at - ts) <= half_ttl:
            _, gw_svid, gw_iat, gw_exp = self.ca.ca.sign_svid_for_public_jwk(
                workload_path=f"/ns/{self.namespace}/sa/{self.gateway_sa}",
                public_jwk=self.gateway_identity.public_jwk(),
                ttl_seconds=self.svid_ttl_seconds,
            )
            gw_leaf = self.ca.x509_ca.issue_x509_svid(
                self.gateway_identity.spiffe_id,
                self.gateway_identity.public_jwk(),
                dns_names=(f"{self.gateway_sa}.{self.trust_domain}", "localhost"),
                ip_addresses=("127.0.0.1",),
                ttl_seconds=self.svid_ttl_seconds,
            )
            self.gateway_identity.update_svid(gw_svid, gw_iat, gw_exp)
            if self.gateway_mtls is not None:
                self.gateway_mtls.update_svid(leaf_cert_pem=gw_leaf)
            self._gw_sa_token_file = self.sa_verifier.write_token_file(
                self.token_dir, self.gateway_sa, ttl_seconds=self.svid_ttl_seconds
            )
            renewed["gateway"] = True

        if (
            self.revocation is not None
            and (self.revocation.service_identity.expires_at - ts) <= half_ttl
        ):
            rev_id = self.revocation.service_identity
            _, rev_svid, rev_iat, rev_exp = self.ca.ca.sign_svid_for_public_jwk(
                workload_path="/ns/sys/sa/revocation",
                public_jwk=rev_id.public_jwk(),
                ttl_seconds=self.svid_ttl_seconds,
            )
            rev_leaf = self.ca.x509_ca.issue_x509_svid(
                rev_id.spiffe_id,
                rev_id.public_jwk(),
                dns_names=(f"revocation.{self.trust_domain}", "localhost"),
                ip_addresses=("127.0.0.1",),
                ttl_seconds=self.svid_ttl_seconds,
            )
            rev_id.update_svid(rev_svid, rev_iat, rev_exp)
            if self._rev_mtls is not None:
                self._rev_mtls.update_svid(leaf_cert_pem=rev_leaf)
            renewed["revocation"] = True

        return renewed

    def _maintenance_loop(self) -> None:
        last_card_check = 0.0
        while not self._maint_stop.wait(2.0):
            try:
                self._reload_json_anchors_if_changed()
                if self.seed_store is not None:
                    self.seed_store.refresh_from_dir()
                # Refresh SA tokens & SVIDs (workloads + gateway + revocation) before half-TTL expiry
                now_ts = time.time()
                if self.ca is not None and self.sa_verifier is not None:
                    self._renew_control_plane_identities(now_ts)
                    for wl in list(self._workloads.values()):
                        if (wl.identity.expires_at - now_ts) <= 0.5 * self.svid_ttl_seconds:
                            _, new_svid, n_iat, n_exp = self.ca.ca.sign_svid_for_public_jwk(
                                workload_path=f"/ns/{self.namespace}/sa/{wl.sa_name}",
                                public_jwk=wl.identity.public_jwk(),
                                ttl_seconds=self.svid_ttl_seconds,
                            )
                            new_leaf = self.ca.x509_ca.issue_x509_svid(
                                wl.identity.spiffe_id,
                                wl.identity.public_jwk(),
                                dns_names=(
                                    f"{wl.sa_name}.{self.namespace}.svc.cluster.local",
                                    f"{wl.sa_name}.{self.trust_domain}",
                                    "localhost",
                                ),
                                ip_addresses=("127.0.0.1",),
                                ttl_seconds=self.svid_ttl_seconds,
                            )
                            wl.identity.update_svid(new_svid, n_iat, n_exp)
                            wl.mtls_bundle.update_svid(leaf_cert_pem=new_leaf)
                            self.sa_verifier.write_token_file(
                                self.token_dir, wl.sa_name, ttl_seconds=self.svid_ttl_seconds
                            )
                            self._build_and_set_workload_card(wl)
                            try:
                                wl.dir_client.register(wl.card)
                            except Exception:
                                pass
                if (now_ts - last_card_check) >= 10.0:
                    last_card_check = now_ts
                    # Ensure every local card is registered on neutral platform (e.g., if platform started second)
                    if self.gateway_dir_client is not None:
                        for wl in list(self._workloads.values()):
                            if wl.card is None:
                                continue
                            try:
                                existing = self.gateway_dir_client.get_agent(wl.identity.spiffe_id)
                                if existing is None or existing.version < wl.card.version:
                                    wl.dir_client.register(wl.card)
                            except Exception:
                                pass
                    if self.syncer is not None:
                        persist_verified_peer_bundles(
                            self.data_dir / "trusted_peer_bundles.json",
                            self.syncer.trust_resolver,
                            self.syncer.x509_trust_store,
                            exclude_domain=self.trust_domain,
                        )
            except Exception:
                pass

    def sync_now_and_register(self) -> int:
        """Force immediate federation sync + AgentCard registration (useful for deterministic tests)."""
        self._reload_json_anchors_if_changed()
        if self.syncer is not None:
            self.syncer.sync_all(require_all=False)
            persist_verified_peer_bundles(
                self.data_dir / "trusted_peer_bundles.json",
                self.syncer.trust_resolver,
                self.syncer.x509_trust_store,
                exclude_domain=self.trust_domain,
            )
        return self._try_register_all_cards()

    def add_trust_anchor(self, domain: str, anchor: str) -> Dict[str, str]:
        norm_td = str(domain).strip().lower()
        SpiffeId.parse(f"spiffe://{norm_td}/authority/ca")
        _, clean_anc = parse_trust_anchor_value(str(anchor))
        cur = load_trust_anchors_json(self.data_dir)
        cur[norm_td] = clean_anc
        save_trust_anchors_json(self.data_dir, cur)
        self._reload_json_anchors_if_changed()
        return cur

    def add_seed(self, seed_endpoint: str) -> List[str]:
        ns = normalize_seed_endpoint(seed_endpoint)
        cur = load_native_seeds(self.data_dir)
        if ns not in cur:
            cur.append(ns)
        save_native_seeds(self.data_dir, cur)
        if self.seed_store is not None:
            self.seed_store.refresh_from_dir()
        if self.syncer is not None:
            self.syncer.sync_all(require_all=False)
        return cur

    def discover_peers(self, skill: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.gateway_dir_client is None:
            return []
        try:
            cards = self.gateway_dir_client.discover(skill=skill, only_healthy=True)
        except Exception:
            return []
        now_ts = time.time()
        return [
            {
                "spiffe_id": c.spiffe_id,
                "name": c.name,
                "trust_domain": c.trust_domain,
                "endpoint": c.endpoint,
                "skills": list(c.skills),
                "version": c.version,
                "priority": c.priority,
                "ttl_remaining_sec": round(max(0.0, c.expires_at - now_ts), 1),
            }
            for c in cards
        ]

    def get_recent_events(self, limit: int = 60) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        if self.ca is not None:
            for e in self.ca._audit_emitter.local_store.get_all()[-limit:]:
                ad = redact_sensitive(e.action_detail or {})
                err_code = (
                    ad.get("error_code") or ad.get("reason_code")
                    if isinstance(ad, Mapping)
                    else None
                )
                events.append(
                    {
                        "timestamp": e.timestamp,
                        "event_type": e.event_type.value,
                        "task_id": e.task_id,
                        "sub": e.sub,
                        "node_spiffe_id": e.node_spiffe_id,
                        "lineage_path": e.lineage_path,
                        "decision": e.decision,
                        "error_code": err_code,
                        "action_detail": ad,
                    }
                )
        for wl in self._workloads.values():
            events.extend(wl.sidecar.get_recent_audit_events(limit=limit))
        events.sort(key=lambda x: float(x.get("timestamp") or 0.0), reverse=True)
        return events[: max(1, min(int(limit), 200))]

    def get_local_calendar(self) -> Optional[Dict[str, Any]]:
        """Return this domain owner's local live calendar (for local 127.0.0.1 console ONLY)."""
        preferred_by_role = {
            "alpha": "assistant-alice",
            "beta": "assistant-bob",
            "pay": "assistant-carol",
        }
        wl_name = preferred_by_role.get(self.role)
        wl = self._workloads.get(wl_name) if wl_name else None
        if wl is not None and hasattr(wl.app, "get_local_calendar_view"):
            return wl.app.get_local_calendar_view()
        return None

    def get_state_snapshot(self) -> Dict[str, Any]:
        """Return cleanly separated `static_config` vs. `dynamic_state` for UI & CLI."""
        now_ts = time.time()
        pinned = dict(sorted(self.anchor_store.all_pins().items())) if self.anchor_store else {}
        trusted = (
            self.syncer.trust_resolver.trusted_domains()
            if self.syncer is not None
            else [self.trust_domain]
        )
        workloads_dyn = [
            {
                "name": wl.name,
                "spiffe_id": wl.identity.spiffe_id,
                "runtime_kind": wl.runtime_kind,
                "inbound_mtls_url": wl.sidecar.inbound_url,
                "svid_expires_in_sec": round(max(0.0, wl.identity.expires_at - now_ts), 1),
                "card_version": wl.card.version if wl.card else None,
                "skills": list(wl.skills),
            }
            for wl in self._workloads.values()
        ]
        pending_count = sum(
            1 for r in self.approval_queue.list_requests() if r.get("status") == "pending"
        )
        return {
            "static_config": {
                "role": self.role,
                "trust_domain": self.trust_domain,
                "namespace": self.namespace,
                "owner_sub": self.owner_sub,
                "data_dir": str(self.data_dir),
                "own_trust_anchor": self.trust_anchor,
                "formatted_trust_anchor": self.formatted_trust_anchor,
                "pinned_trust_anchors": pinned,
                "discovery_platform": {
                    "url": self.discovery_platform_url,
                    "spiffe_id": self.discovery_platform_spiffe_id,
                    "trust_domain": self.discovery_platform_domain,
                    "neutral_zero_alpha_dependency": True,
                },
                "owner_isolation_policies": dict(self._owner_policies_summary),
                "pi_agent_config": {
                    "enabled": self.with_pi,
                    "runtime": "@mariozechner/pi-agent-core" if self.with_pi else None,
                    "llm_base_url": _sanitize_url_for_display(self.llm_url),
                    "llm_model": self.llm_model,
                    "shell_tools_exposed": False,
                    "raw_keys_in_node": False,
                },
                "interactive_approval_enabled": self.interactive_approval,
            },
            "dynamic_state": {
                "runtime": "native_zero_docker",
                "os": platform.system(),
                "python_version": platform.python_version(),
                "pid": os.getpid(),
                "uptime_sec": round(max(0.0, now_ts - self.started_at), 1),
                "advertise_ip": self.advertise_ip,
                "ip_detection_source": self.ip_detect_source,
                "ip_changes_detected": self._ip_change_count,
                "ca_seed_endpoint": f"{self.advertise_ip}:{self.ca_fed_port}",
                "ca_audit_mtls_endpoint": f"https://{self.advertise_ip}:{self.ca_audit_port}",
                "revocation_mtls_endpoint": f"https://{self.advertise_ip}:{self.rev_fed_port}",
                "trusted_domains": trusted,
                "active_workloads": workloads_dyn,
                "pi_process": {
                    "running": self._pi_proc.is_running() if self._pi_proc else False,
                    "pid": self._pi_proc.pid if self._pi_proc else None,
                    "version": self._pi_proc.pi_version if self._pi_proc else None,
                },
                "descriptor_version": (self.ca._descriptor_version if self.ca else 0),
                "pending_approvals_count": pending_count,
            },
            "discovered_peers": self.discover_peers(),
            "recent_events": self.get_recent_events(limit=40),
            "local_calendar": self.get_local_calendar(),
        }

    def run_interactive_chat(
        self,
        prompt: str,
        *,
        use_pi: Optional[bool] = None,
        max_amount: float = 700.0,
        task_id: Optional[str] = None,
        tools: Optional[Sequence[str]] = None,
        extra_data: Optional[Mapping[str, Any]] = None,
        timeout_sec: float = 115.0,
    ) -> Dict[str, Any]:
        """Mint real OIDC + Root LCT via local Domain CA and dispatch over mTLS 1.3 to Pi / Assistant."""
        if self.ca is None or self.gateway_identity is None or self.gateway_mtls is None:
            raise RuntimeError("NativeDomainNode has not been started")
        clean_prompt = str(prompt or "").strip()
        if not clean_prompt:
            raise ValueError("Prompt must be non-empty")

        want_pi = self.with_pi if use_pi is None else bool(use_pi)
        if want_pi and "pi-assistant-alice" in self._workloads:
            target_wl = self._workloads["pi-assistant-alice"]
            hop_seg = "PiAssistantAlice"
        else:
            # Prefer role's primary assistant
            primary_name = next(iter(self._workloads.keys()))
            target_wl = self._workloads[primary_name]
            hop_seg = f"Assistant{self.role.capitalize()}"
            want_pi = False

        assert target_wl.card is not None
        tid = str(task_id or f"task-native-{uuid.uuid4().hex[:10]}").strip()
        user_oidc = self._mint_owner_oidc_jwt()
        sa_jwt = self._gw_sa_token_file.read_text(encoding="utf-8").strip()

        eff_tools = list(tools) if tools else list(DEFAULT_WORKSPACE_TOOLS)
        perms = PermissionLattice.create(
            tools=eff_tools,
            max_amount=max(0.0, float(max_amount)),
            allowed_targets=list(DEFAULT_ALLOWED_TARGETS),
            param_whitelist={"project_code": ["PRJ-DEMO", "PRJ-M15", "PRJ-NATIVE"]},
            max_calls=24,
        )
        t_mint0 = time.perf_counter()
        mint_resp = httpx.post(
            f"{self.ca.base_url}/v1/ca/mint-root-token",
            json={
                "trust_domain": self.trust_domain,
                "task_id": tid,
                "sub": self.owner_sub,
                "sender_jkt": self.gateway_identity.jkt,
                "first_hop_spiffe_id": target_wl.card.spiffe_id,
                "first_hop_jkt": target_wl.card.jkt,
                "first_hop_public_jwk": target_wl.card.public_jwk,
                "first_hop_return_endpoint": target_wl.card.return_endpoint,
                "permissions": perms.to_dict(),
                "hop_segment": hop_seg,
                "ttl_seconds": 300.0,
                "user_oidc_token": user_oidc,
            },
            headers={"Authorization": f"Bearer {sa_jwt}"},
            timeout=10.0,
            trust_env=False,
        )
        mint_ms = round((time.perf_counter() - t_mint0) * 1000.0, 2)
        if mint_resp.status_code != 200:
            return redact_sensitive(
                {
                    "ok": False,
                    "http_status": mint_resp.status_code,
                    "task_id": tid,
                    "error": "root_token_mint_failed",
                    "detail": mint_resp.text,
                }
            )
        compact_root = str(mint_resp.json()["compact_token"])

        t_call0 = time.perf_counter()
        if want_pi:
            target_url = f"{target_wl.sidecar.inbound_url.rstrip('/')}/a2a/task"
            dpop = create_dpop_proof(
                signer=self.gateway_identity,
                htm="POST",
                htu=target_url,
                access_token=compact_root,
            )
            req_body: Dict[str, Any] = {
                "prompt": clean_prompt,
                "max_turns": 14,
                "timeout_ms": int(min(145_000, max(15_000, timeout_sec * 1000))),
            }
            if extra_data:
                req_body.update(dict(extra_data))
            with httpx.Client(
                verify=self.gateway_mtls.verify_for_target(
                    target_url, expected_spiffe_id=target_wl.card.spiffe_id
                ),
                timeout=timeout_sec,
                trust_env=False,
            ) as cli:
                r = cli.post(
                    target_url,
                    json=req_body,
                    headers={
                        "Authorization": f"DPoP {compact_root}",
                        "DPoP": dpop,
                    },
                )
            e2e_ms = round((time.perf_counter() - t_call0) * 1000.0, 2)
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {"raw": r.text}
            pi_rt = body.get("pi_runtime") if isinstance(body, Mapping) else {}
            trace = list(pi_rt.get("tool_calls_trace") or []) if isinstance(pi_rt, Mapping) else []
            return redact_sensitive(
                {
                    "ok": 200 <= r.status_code < 300,
                    "http_status": r.status_code,
                    "task_id": tid,
                    "target_agent": target_wl.card.spiffe_id,
                    "runtime": "@mariozechner/pi-agent-core",
                    "answer": str(body.get("summary") or body.get("error_message") or body.get("detail") or ""),
                    "tool_calls_trace": trace,
                    "lct_decisions": [
                        {
                            "seq": t.get("seq"),
                            "tool": t.get("tool_name"),
                            "http_status": t.get("http_status"),
                            "lct_decision": t.get("lct_decision"),
                            "sidecar_latency_ms": t.get("sidecar_latency_ms"),
                        }
                        for t in trace
                    ],
                    "pi_runtime": pi_rt,
                    "timing_ms": {
                        "ca_root_mint_ms": mint_ms,
                        "total_e2e_ms": e2e_ms,
                        **(
                            pi_rt.get("latency_breakdown_ms")
                            if isinstance(pi_rt, Mapping) and isinstance(pi_rt.get("latency_breakdown_ms"), Mapping)
                            else {}
                        ),
                    },
                }
            )

        # Fallback / non-Pi workspace assistant invocation via A2A streaming
        gw_a2a = A2AClient(
            agent_base_url=target_wl.sidecar.inbound_url,
            signer=self.gateway_identity,
            mtls_bundle=self.gateway_mtls,
            expected_spiffe_id=target_wl.card.spiffe_id,
            rpc_path="/a2a",
            timeout=timeout_sec,
        )
        msg_data: Dict[str, Any] = {"project_code": "PRJ-DEMO"}
        if extra_data:
            msg_data.update(dict(extra_data))
        sse_code, _, frames = gw_a2a.send_streaming_message(
            compact_token=compact_root,
            message=Message.create_user(text=clean_prompt, data=msg_data, task_id=tid),
        )
        e2e_ms = round((time.perf_counter() - t_call0) * 1000.0, 2)
        final_text = ""
        final_data: Any = None
        if frames:
            st_upd = (frames[-1].get("result") or {}).get("statusUpdate") or {}
            parts = ((st_upd.get("status") or {}).get("message") or {}).get("parts") or []
            for pt in parts:
                if isinstance(pt, Mapping) and pt.get("text"):
                    final_text = str(pt["text"])
                if isinstance(pt, Mapping) and isinstance(pt.get("data"), dict):
                    final_data = pt["data"]
        return redact_sensitive(
            {
                "ok": sse_code == 200,
                "http_status": sse_code,
                "task_id": tid,
                "target_agent": target_wl.card.spiffe_id,
                "runtime": "python_workspace_assistant",
                "answer": final_text,
                "data": final_data,
                "tool_calls_trace": [],
                "lct_decisions": [],
                "timing_ms": {"ca_root_mint_ms": mint_ms, "total_e2e_ms": e2e_ms},
            }
        )

    def run_distributed_audit(
        self,
        task_id: str,
        *,
        extra_domain_ca_urls: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """Run stateless `DistributedAuditor` over mTLS 1.3 across all participating domains."""
        if (
            self.syncer is None
            or self.gateway_identity is None
            or self.gateway_mtls is None
            or self.gateway_dir_client is None
        ):
            raise RuntimeError("NativeDomainNode has not been started")
        clean_tid = str(task_id or "").strip()
        if not clean_tid:
            raise ValueError("task_id is required")

        domain_ca_urls: Dict[str, str] = {
            self.trust_domain: f"https://{self.advertise_ip}:{self.ca_audit_port}"
        }
        for td, u in self._peer_ca_audit_urls.items():
            if u and td not in domain_ca_urls:
                domain_ca_urls[td] = u
        if self.descriptor_store is not None:
            for td, locs in self.descriptor_store.peer_locators("ca_audit").items():
                if locs and td not in domain_ca_urls:
                    domain_ca_urls[td] = locs[0].origin_url
        if extra_domain_ca_urls:
            for td, u in extra_domain_ca_urls.items():
                if u:
                    domain_ca_urls[str(td).strip().lower()] = str(u).strip().rstrip("/")

        entry_spiffes = [wl.identity.spiffe_id for wl in self._workloads.values()]
        auditor = DistributedAuditor(
            trust_resolver=self.syncer.trust_resolver,
            signer=self.gateway_identity,
            directory_client=self.gateway_dir_client,
            descriptor_store=self.descriptor_store,
            mtls_bundle=self.gateway_mtls,
            domain_ca_urls=domain_ca_urls,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
            allow_loopback=self.allow_loopback_locators,
        )
        result = auditor.pull_and_reconstruct(
            clean_tid,
            entry_spiffe_ids=entry_spiffes,
            seed_domains=list(domain_ca_urls.keys()),
        )
        anomalies_out = [
            a.to_dict() if hasattr(a, "to_dict") else str(a) for a in result.anomalies
        ]
        return redact_sensitive(
            {
                "task_id": clean_tid,
                "reconstructed_complete": bool(result.reconstructed_complete),
                "stream_integrity_ok": bool(result.stream_integrity_ok),
                "anomalies": anomalies_out,
                "entry_count": len(result.entries),
                "queried_nodes": sorted(result.nodes_queried),
                "unreachable_nodes": dict(result.unreachable_nodes),
                "pull_latency_ms": round(float(result.pull_latency_ms), 2),
                "events": [
                    {
                        "timestamp": e.timestamp,
                        "event_type": e.event_type.value,
                        "node_spiffe_id": e.node_spiffe_id,
                        "sub": e.sub,
                        "lineage_path": e.lineage_path,
                        "hop_index": e.hop_index,
                        "decision": e.decision,
                        "error_code": (
                            (e.action_detail or {}).get("error_code")
                            or (e.action_detail or {}).get("reason_code")
                            if isinstance(e.action_detail, Mapping)
                            else None
                        ),
                    }
                    for e in sorted(result.entries, key=lambda x: x.timestamp)
                ],
            }
        )

    def revoke_task(self, task_id: str, reason: str = "operator_console_revocation") -> Dict[str, Any]:
        """Issue real signed subtree revocation for `/{task_id}` via local `RevocationService`."""
        if self.revocation is None or self.ca is None or self.syncer is None:
            raise RuntimeError("NativeDomainNode has not been started")
        clean_tid = str(task_id or "").strip()
        if not clean_tid:
            raise ValueError("task_id is required")
        prefix = clean_tid if clean_tid.startswith("/") else f"/{clean_tid}"
        rep = RevocationReplicaClient(self.revocation.base_url, self.syncer.trust_resolver)
        ev = rep.revoke_prefix(self.ca.ca, prefix=prefix, reason=reason)
        return {
            "revoked": True,
            "task_id": clean_tid,
            "prefix": prefix,
            "version": ev.version,
            "reason": ev.reason,
            "trust_domain": self.trust_domain,
        }

    def stop(self) -> None:
        self.approval_queue.cancel_all_pending()
        self._maint_stop.set()
        if self._maint_thread is not None:
            self._maint_thread.join(timeout=2.0)
            self._maint_thread = None
        if self._ip_watcher is not None:
            self._ip_watcher.stop()
            self._ip_watcher = None
        for wl in reversed(list(self._workloads.values())):
            try:
                wl.sidecar.stop()
            except Exception:
                pass
            try:
                wl.app.stop()
            except Exception:
                pass
            try:
                wl.rev_replica.stop_background_sync()
            except Exception:
                pass
            try:
                wl.mtls_bundle.cleanup()
            except Exception:
                pass
        self._workloads.clear()
        if self._pi_proc is not None:
            try:
                self._pi_proc.stop()
            except Exception:
                pass
            self._pi_proc = None
        if self.revocation is not None:
            try:
                self.revocation.stop()
            except Exception:
                pass
            self.revocation = None
        if hasattr(self, "_rev_mtls") and self._rev_mtls is not None:
            try:
                self._rev_mtls.cleanup()
            except Exception:
                pass
            self._rev_mtls = None
        if self.gateway_mtls is not None:
            try:
                self.gateway_mtls.cleanup()
            except Exception:
                pass
            self.gateway_mtls = None
        if self.syncer is not None:
            try:
                self.syncer.stop_background_refresh()
            except Exception:
                pass
            try:
                persist_verified_peer_bundles(
                    self.data_dir / "trusted_peer_bundles.json",
                    self.syncer.trust_resolver,
                    self.syncer.x509_trust_store,
                    exclude_domain=self.trust_domain,
                )
            except Exception:
                pass
            self.syncer = None
        if self.ca is not None:
            try:
                self.ca.stop()
            except Exception:
                pass
            self.ca = None
        if self.sts is not None:
            try:
                self.sts.stop()
            except Exception:
                pass
            self.sts = None


class NativeDemoCluster:
    """All-in-one zero-Docker 4-domain solo demo (`platform` + `alpha` + `beta` + `pay`).

    Boots in ~2-3s (<250 MB RAM) on macOS, Windows, or Linux with zero Docker, automatically
    pins all 4 domain trust anchors, registers all signed AgentCards on neutral `org-platform.io`,
    and wires live human-in-the-loop co-authorization approval on Bob (`org-beta.io`).
    """

    def __init__(
        self,
        *,
        data_dir: str | Path,
        advertise_ip: str = "127.0.0.1",
        with_pi: bool = True,
        interactive_approval: bool = True,
        approval_timeout_sec: float = 60.0,
        llm_url: str = "http://127.0.0.1:11434/v1",
        llm_model: str = "qwen2.5:3b",
        llm_api_key_file: Optional[str] = None,
        enable_fault_injection: bool = False,
    ) -> None:
        self.root_dir = ensure_secure_dir(Path(data_dir).expanduser())
        self.advertise_ip = advertise_ip
        self.with_pi = bool(with_pi)
        self.interactive_approval = bool(interactive_approval)
        self.approval_timeout_sec = float(approval_timeout_sec)
        self.llm_url = llm_url
        self.llm_model = llm_model
        self.llm_api_key_file = llm_api_key_file
        self.enable_fault_injection = bool(enable_fault_injection)

        self.platform: Optional[StandaloneDiscoveryPlatform] = None
        self.alpha: Optional[NativeDomainNode] = None
        self.beta: Optional[NativeDomainNode] = None
        self.pay: Optional[NativeDomainNode] = None

    def start(self) -> Dict[str, Any]:
        allow_lo = True
        cidrs = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        bind_h = "127.0.0.1" if self.advertise_ip == "127.0.0.1" else "0.0.0.0"

        # 1. Start neutral standalone org-platform.io Discovery Platform (SQLite WAL)
        self.platform = start_standalone_platform_server(
            data_dir=str(self.root_dir / "platform"),
            host=bind_h,
            mtls_port=0,
            health_port=0,
            ca_port=0,
            advertise_host=self.advertise_ip,
            allowed_locator_cidrs=cidrs,
            start_background_sync=True,
        )
        plat_url = self.platform.mtls_url
        plat_spiffe = self.platform.spiffe_id
        plat_seed = f"{self.advertise_ip}:{urlsplit(self.platform.ca_bundle_url).port}"

        # 2. Start 3 equal autonomous domains pointing to neutral org-platform.io (ZERO alpha-directory!)
        common_kwargs: Dict[str, Any] = {
            "bind_host": bind_h,
            "advertise_ip": self.advertise_ip,
            "discovery_platform_url": plat_url,
            "discovery_platform_spiffe_id": plat_spiffe,
            "discovery_platform_domain": DEFAULT_PLATFORM_TRUST_DOMAIN,
            "pinned_anchors": {DEFAULT_PLATFORM_TRUST_DOMAIN: self.platform.trust_anchor},
            "peer_ca_urls": {DEFAULT_PLATFORM_TRUST_DOMAIN: self.platform.ca_bundle_url},
            "seeds": [plat_seed],
            "allow_loopback_locators": allow_lo,
            "llm_url": self.llm_url,
            "llm_model": self.llm_model,
            "llm_api_key_file": self.llm_api_key_file,
            "enable_fault_injection": self.enable_fault_injection,
        }
        self.alpha = NativeDomainNode(
            role="alpha",
            data_dir=self.root_dir / "alpha",
            with_pi=self.with_pi,
            interactive_approval=self.interactive_approval,
            approval_timeout_sec=self.approval_timeout_sec,
            **common_kwargs,
        )
        self.beta = NativeDomainNode(
            role="beta",
            data_dir=self.root_dir / "beta",
            with_pi=False,
            interactive_approval=self.interactive_approval,
            approval_timeout_sec=self.approval_timeout_sec,
            **common_kwargs,
        )
        self.pay = NativeDomainNode(
            role="pay",
            data_dir=self.root_dir / "pay",
            with_pi=False,
            interactive_approval=self.interactive_approval,
            approval_timeout_sec=self.approval_timeout_sec,
            **common_kwargs,
        )

        self.alpha.start()
        self.beta.start()
        self.pay.start()

        # 3. Auto-exchange SSH-style SHA-256 trust anchors & peer CA URLs across all 4 domains
        all_anchors = {
            DEFAULT_PLATFORM_TRUST_DOMAIN: self.platform.trust_anchor,
            "org-alpha.io": self.alpha.trust_anchor,
            "org-beta.io": self.beta.trust_anchor,
            "org-payment.io": self.pay.trust_anchor,
        }
        all_ca_urls = {
            DEFAULT_PLATFORM_TRUST_DOMAIN: self.platform.ca_bundle_url,
            "org-alpha.io": f"http://{self.advertise_ip}:{self.alpha.ca_fed_port}",
            "org-beta.io": f"http://{self.advertise_ip}:{self.beta.ca_fed_port}",
            "org-payment.io": f"http://{self.advertise_ip}:{self.pay.ca_fed_port}",
        }

        # Pin all 3 business domains on neutral org-platform.io & sync
        save_trust_anchors_json(
            self.root_dir / "platform",
            {k: v for k, v in all_anchors.items() if k != DEFAULT_PLATFORM_TRUST_DOMAIN},
        )
        for td, url in all_ca_urls.items():
            if td != DEFAULT_PLATFORM_TRUST_DOMAIN:
                self.platform.syncer.peer_ca_urls[td] = url
        httpx.get(f"{self.platform.health_url}/readyz", timeout=3.0, trust_env=False)
        self.platform.syncer.sync_all(require_all=False)
        persist_verified_peer_bundles(
            self.root_dir / "platform" / "trusted_peer_bundles.json",
            self.platform.syncer.trust_resolver,
            self.platform.syncer.x509_trust_store,
            exclude_domain=DEFAULT_PLATFORM_TRUST_DOMAIN,
        )

        # Pin peer domains on each business domain, wire ca_audit & peer revocation URLs, sync, and register AgentCards
        ca_audit_urls = {
            "org-alpha.io": f"https://{self.advertise_ip}:{self.alpha.ca_audit_port}",
            "org-beta.io": f"https://{self.advertise_ip}:{self.beta.ca_audit_port}",
            "org-payment.io": f"https://{self.advertise_ip}:{self.pay.ca_audit_port}",
        }
        rev_fed_urls = {
            "org-alpha.io": f"https://{self.advertise_ip}:{self.alpha.rev_fed_port}",
            "org-beta.io": f"https://{self.advertise_ip}:{self.beta.rev_fed_port}",
            "org-payment.io": f"https://{self.advertise_ip}:{self.pay.rev_fed_port}",
        }
        for node in (self.alpha, self.beta, self.pay):
            assert node.syncer is not None
            peer_pins = {k: v for k, v in all_anchors.items() if k != node.trust_domain}
            save_trust_anchors_json(node.data_dir, peer_pins)
            for td, url in all_ca_urls.items():
                if td != node.trust_domain:
                    node.syncer.peer_ca_urls[td] = url
            for td, au in ca_audit_urls.items():
                if td != node.trust_domain:
                    node._peer_ca_audit_urls[td] = au
            if node.revocation is not None:
                node.revocation.peer_revocation_urls = {
                    td: ru for td, ru in rev_fed_urls.items() if td != node.trust_domain
                }
            node.sync_now_and_register()

        return {
            "platform_url": plat_url,
            "platform_spiffe_id": plat_spiffe,
            "anchors": all_anchors,
            "ca_audit_urls": ca_audit_urls,
        }

    def restart_platform_only(self) -> str:
        """Stop and restart neutral `org-platform.io` on the same data_dir to verify SQLite WAL persistence."""
        assert self.platform is not None
        prev_mtls_port = int(urlsplit(self.platform.mtls_url).port or 0)
        prev_ca_port = int(urlsplit(self.platform.ca_bundle_url).port or 0)
        bind_h = "127.0.0.1" if self.advertise_ip == "127.0.0.1" else "0.0.0.0"
        cidrs = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        self.platform.stop()
        self.platform = start_standalone_platform_server(
            data_dir=str(self.root_dir / "platform"),
            host=bind_h,
            mtls_port=prev_mtls_port,
            health_port=0,
            ca_port=prev_ca_port,
            advertise_host=self.advertise_ip,
            allowed_locator_cidrs=cidrs,
            start_background_sync=True,
        )
        return self.platform.trust_anchor

    def stop(self) -> None:
        for obj in (self.alpha, self.beta, self.pay, self.platform):
            if obj is not None:
                try:
                    obj.stop()
                except Exception:
                    pass
        self.alpha = None
        self.beta = None
        self.pay = None
        self.platform = None


__all__ = [
    "CoAuthApprovalQueue",
    "NativeDemoCluster",
    "NativeDomainNode",
    "NativePiProcess",
    "NativeWorkloadTokenVerifier",
    "ROLE_METADATA",
    "default_native_data_dir",
    "load_native_seeds",
    "save_native_seeds",
]
