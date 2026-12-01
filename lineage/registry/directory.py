"""Real HTTP Agent Directory Service & Client with Anti-Poisoning & Fallback Discovery."""

from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import sqlite3
import ssl
import threading
import time
import uuid
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import httpx

from lineage.common.crypto import (
    CryptoError,
    jws_sign_compact,
    jws_verify_compact,
    redact_sensitive,
    require_finite_timestamp,
    sha256_b64url,
)
from lineage.common.http_utils import HTTPRequestContext, ManagedHTTPService
from lineage.common.mtls import WorkloadMTLSBundle
from lineage.identity.spiffe import (
    IdentityError,
    SpiffeId,
    TrustDomainCA,
    WorkloadIdentity,
)
from lineage.identity.trust_bundle import TrustBundleResolver
from lineage.protocol.dpop import JTIReplayCache
from lineage.protocol.token import (
    LineageToken,
    TokenError,
    decode_token,
    is_lineage_segment_prefix,
    lineage_token_delegator_paths,
    verify_lineage_token_cryptography,
)
from lineage.registry.agent_card import AgentCard, AgentCardError, AgentStatus


class AgentDirectoryService:
    """HTTP-backed Dynamic Agent Directory supporting cross-domain signed AgentCards."""

    def __init__(
        self,
        trust_resolver: TrustBundleResolver,
        authorized_admins: Iterable[str] = (),
        revocation_trie: Optional[Any] = None,
        revocation_replica: Optional[Any] = None,
        host: str = "127.0.0.1",
        port: int = 0,
        local_trust_domain: Optional[str] = None,
        peer_directory_urls: Optional[Mapping[str, str]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        peer_cert_verifier: Optional[Callable[[bytes], Tuple[str, str]]] = None,
        client_ssl_context: Optional[ssl.SSLContext] = None,
        federation_port: Optional[int] = None,
        federation_ssl_context: Optional[ssl.SSLContext] = None,
        federation_peer_cert_verifier: Optional[Callable[[bytes], Tuple[str, str]]] = None,
        mtls_bundle: Optional[WorkloadMTLSBundle] = None,
        readiness_check: Optional[Callable[[], Tuple[bool, Dict[str, Any]]]] = None,
        descriptor_store: Optional[Any] = None,
        allowed_locator_cidrs: Optional[Iterable[str] | str] = None,
        on_descriptor_learned: Optional[Callable[[Any], None]] = None,
        registry_mode: str = "federated",
        storage_path: Optional[str] = None,
        health_host: Optional[str] = None,
    ) -> None:
        clean_rmode = str(registry_mode or "federated").strip().lower()
        if clean_rmode == "standalone":
            clean_rmode = "platform"
        if clean_rmode not in ("federated", "centralized", "platform"):
            raise ValueError(
                f"Invalid registry_mode {registry_mode!r}; expected 'federated', 'centralized', or 'platform'"
            )
        self.registry_mode = clean_rmode
        self._is_shared_registry = clean_rmode in ("centralized", "platform")
        self.trust_resolver = trust_resolver
        self.revocation_trie = revocation_trie
        self.revocation_replica = revocation_replica
        self.local_trust_domain = local_trust_domain
        self.peer_directory_urls: Dict[str, str] = {
            str(td): str(u).rstrip("/")
            for td, u in (peer_directory_urls or {}).items()
            if str(td) and str(td) != local_trust_domain
        }
        self._client_ssl_context = client_ssl_context
        self._mtls_bundle = mtls_bundle
        self._readiness_check = readiness_check
        self.descriptor_store = descriptor_store
        self.allowed_locator_cidrs = allowed_locator_cidrs
        self.on_descriptor_learned = on_descriptor_learned
        self._lock = threading.RLock()
        self._cards: Dict[str, AgentCard] = {}
        self._max_versions: Dict[str, int] = {}
        self._quarantined_spiffe_ids: Set[str] = set()
        self._activity_log: Deque[Dict[str, Any]] = deque(maxlen=500)
        self._sqlite_wal_enabled: bool = False
        self.storage_path: Optional[str] = (
            str(storage_path).strip() if storage_path and str(storage_path).strip() else None
        )
        self._db_conn: Optional[sqlite3.Connection] = None
        if self.storage_path is not None:
            self._init_storage(self.storage_path)
            self._load_from_storage()
        self._authorized_admins: Set[str] = {
            SpiffeId.parse(a).uri for a in authorized_admins
        }
        self._cmd_replay_cache = JTIReplayCache(ttl_seconds=300.0)
        self._fed_stop = threading.Event()
        self._fed_thread: Optional[threading.Thread] = None
        self._http = ManagedHTTPService(
            service_name="agent-directory",
            dispatcher=self._dispatch,
            host=(health_host if health_host is not None else host),
            port=port,
            ssl_context=ssl_context,
            peer_cert_verifier=peer_cert_verifier,
        )
        eff_fed_ssl = federation_ssl_context
        eff_fed_provider: Optional[Callable[[], ssl.SSLContext]] = None
        eff_fed_verifier = federation_peer_cert_verifier
        if eff_fed_ssl is None and mtls_bundle is not None and federation_port is not None:
            eff_fed_provider = mtls_bundle.server_ssl_context_provider(
                require_client_cert=True
            )
        if eff_fed_verifier is None and mtls_bundle is not None and federation_port is not None:
            eff_fed_verifier = mtls_bundle.trust_store.verify_peer_der_cert
        self._fed_require_mtls = (eff_fed_ssl is not None) or (eff_fed_provider is not None)
        self._federation_http: Optional[ManagedHTTPService] = (
            ManagedHTTPService(
                service_name="agent-directory-federation",
                dispatcher=self._dispatch_federation,
                host=host,
                port=int(federation_port),
                ssl_context=eff_fed_ssl,
                ssl_context_provider=eff_fed_provider,
                peer_cert_verifier=eff_fed_verifier,
            )
            if federation_port is not None
            else None
        )

    def start(self) -> str:
        if self._federation_http is not None:
            self._federation_http.start()
        url = self._http.start()
        if self.peer_directory_urls or self.descriptor_store is not None:
            self.start_federation_sync()
        return url

    def stop(self) -> None:
        self.stop_federation_sync()
        if self._federation_http is not None:
            self._federation_http.stop()
        self._http.stop()
        with self._lock:
            if self._db_conn is not None:
                try:
                    self._db_conn.close()
                except Exception:
                    pass
                self._db_conn = None

    def _init_storage(self, raw_path: str) -> None:
        db_file = Path(raw_path).expanduser()
        parent = db_file.parent
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        is_new = not db_file.exists()
        conn = sqlite3.connect(str(db_file), check_same_thread=False, timeout=15.0)
        if is_new:
            try:
                os.chmod(db_file, 0o660)
            except OSError:
                pass
        wal_row = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
        self._sqlite_wal_enabled = bool(wal_row and str(wal_row[0]).strip().lower() == "wal")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS agent_cards (
                spiffe_id TEXT PRIMARY KEY,
                trust_domain TEXT NOT NULL,
                version INTEGER NOT NULL,
                expires_at REAL NOT NULL,
                card_json TEXT NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantined_workloads (
                spiffe_id TEXT PRIMARY KEY,
                quarantined_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS card_version_watermarks (
                spiffe_id TEXT PRIMARY KEY,
                max_version INTEGER NOT NULL
            )
            """
        )
        conn.commit()
        self._db_conn = conn

    def _load_from_storage(self) -> None:
        with self._lock:
            if self._db_conn is None:
                return
            now_ts = time.time()
            for (sid, mver) in self._db_conn.execute(
                "SELECT spiffe_id, max_version FROM card_version_watermarks"
            ).fetchall():
                try:
                    SpiffeId.parse(str(sid))
                    self._max_versions[str(sid)] = max(
                        self._max_versions.get(str(sid), 0), int(mver)
                    )
                except Exception:
                    continue

            for (sid, ver) in self._db_conn.execute(
                "SELECT spiffe_id, version FROM agent_cards"
            ).fetchall():
                try:
                    SpiffeId.parse(str(sid))
                    self._max_versions[str(sid)] = max(
                        self._max_versions.get(str(sid), 0), int(ver)
                    )
                except Exception:
                    continue

            del_cur = self._db_conn.execute(
                "DELETE FROM agent_cards WHERE expires_at <= ?", (now_ts,)
            )
            expired_purged = max(0, int(del_cur.rowcount or 0))
            for (q_sid,) in self._db_conn.execute(
                "SELECT spiffe_id FROM quarantined_workloads"
            ).fetchall():
                try:
                    norm_q = SpiffeId.parse(str(q_sid)).uri
                    self._quarantined_spiffe_ids.add(norm_q)
                except Exception:
                    continue

            corrupted_ids: List[str] = []
            rows = self._db_conn.execute(
                "SELECT spiffe_id, card_json FROM agent_cards WHERE expires_at > ?",
                (now_ts,),
            ).fetchall()
            for row_sid, card_json_str in rows:
                try:
                    raw_card = json.loads(card_json_str)
                    card = AgentCard.from_persisted_dict(
                        raw_card,
                        trust_resolver=self.trust_resolver,
                        now=now_ts,
                        allowed_locator_cidrs=self.allowed_locator_cidrs,
                    )
                    if card.spiffe_id != str(row_sid):
                        corrupted_ids.append(str(row_sid))
                        continue
                    self._cards[card.spiffe_id] = card
                    self._max_versions[card.spiffe_id] = max(
                        self._max_versions.get(card.spiffe_id, 0), card.version
                    )
                except Exception:
                    corrupted_ids.append(str(row_sid))
            if corrupted_ids:
                self._db_conn.executemany(
                    "DELETE FROM agent_cards WHERE spiffe_id = ?",
                    [(cid,) for cid in corrupted_ids],
                )
            self._db_conn.commit()
            restored_n = len(self._cards)
            corrupted_n = len(corrupted_ids)
        self.record_activity(
            "STARTUP_SQLITE_RESTORE",
            restored_valid_cards=restored_n,
            expired_purged=expired_purged,
            corrupted_purged=corrupted_n,
            storage_path=self.storage_path,
            sqlite_wal_enabled=self._sqlite_wal_enabled,
            http_status=200,
        )

    def _persist_card_locked(self, card: AgentCard) -> None:
        if self._db_conn is None:
            return
        now_ts = time.time()
        card_json_str = json.dumps(card.to_dict(), sort_keys=True, separators=(",", ":"))
        self._db_conn.execute(
            """
            INSERT INTO agent_cards (spiffe_id, trust_domain, version, expires_at, card_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(spiffe_id) DO UPDATE SET
                trust_domain = excluded.trust_domain,
                version = excluded.version,
                expires_at = excluded.expires_at,
                card_json = excluded.card_json,
                updated_at = excluded.updated_at
            WHERE excluded.version >= agent_cards.version
            """,
            (
                card.spiffe_id,
                card.trust_domain,
                int(card.version),
                float(card.expires_at),
                card_json_str,
                now_ts,
            ),
        )
        self._db_conn.execute(
            """
            INSERT INTO card_version_watermarks (spiffe_id, max_version)
            VALUES (?, ?)
            ON CONFLICT(spiffe_id) DO UPDATE SET
                max_version = CASE
                    WHEN excluded.max_version > card_version_watermarks.max_version
                    THEN excluded.max_version
                    ELSE card_version_watermarks.max_version
                END
            """,
            (card.spiffe_id, int(card.version)),
        )
        self._db_conn.commit()

    def _persist_quarantine_locked(self, spiffe_id: str, now_ts: float) -> None:
        if self._db_conn is None:
            return
        self._db_conn.execute(
            """
            INSERT OR REPLACE INTO quarantined_workloads (spiffe_id, quarantined_at)
            VALUES (?, ?)
            """,
            (spiffe_id, float(now_ts)),
        )
        self._db_conn.commit()

    def _delete_expired_card_locked(self, spiffe_id: str, now_ts: float) -> None:
        if self._db_conn is None:
            return
        self._db_conn.execute(
            "DELETE FROM agent_cards WHERE spiffe_id = ? AND expires_at <= ?",
            (spiffe_id, float(now_ts)),
        )
        self._db_conn.commit()

    def is_storage_healthy(self) -> bool:
        with self._lock:
            if self.storage_path is None:
                return True
            if self._db_conn is None:
                return False
            try:
                self._db_conn.execute("SELECT 1").fetchone()
                return True
            except Exception:
                return False

    def card_count(self) -> int:
        now_ts = time.time()
        with self._lock:
            return sum(1 for c in self._cards.values() if c.expires_at > now_ts)

    def record_activity(self, event_type: str, **fields: Any) -> Dict[str, Any]:
        """Record a sanitized control-plane discovery/registration event (zero data-plane visibility)."""
        entry: Dict[str, Any] = {
            "id": f"plat-ev-{uuid.uuid4().hex[:10]}",
            "timestamp": round(time.time(), 3),
            "event_type": str(event_type),
            "data_plane_payload_visible": False,
        }
        for k, v in fields.items():
            if v is not None:
                entry[k] = redact_sensitive(v)
        with self._lock:
            self._activity_log.append(entry)
        return entry

    def get_activity_logs(self, limit: int = 120) -> List[Dict[str, Any]]:
        """Return newest-first sanitized platform activity log entries."""
        lim = max(1, min(int(limit), 500))
        with self._lock:
            items = list(self._activity_log)
        items.reverse()
        return [dict(x) for x in items[:lim]]

    def list_active_cards(self) -> List[Dict[str, Any]]:
        """Return active, non-expired, verified AgentCard summaries for platform dashboard."""
        now_ts = time.time()
        cards = self.discover_cards(only_healthy=False, now=now_ts)
        with self._lock:
            qset = set(self._quarantined_spiffe_ids)
        out: List[Dict[str, Any]] = []
        for c in cards:
            is_q = c.spiffe_id in qset or c.status == AgentStatus.QUARANTINED
            out.append(
                {
                    "spiffe_id": c.spiffe_id,
                    "name": c.name,
                    "trust_domain": c.trust_domain,
                    "skills": list(c.skills),
                    "primary_endpoint": c.endpoint,
                    "endpoint": c.endpoint,
                    "version": c.version,
                    "priority": c.priority,
                    "ttl_remaining_sec": round(max(0.0, c.expires_at - now_ts), 1),
                    "status": "QUARANTINED" if is_q else c.status.value,
                    "signature_verified": True,
                }
            )
        return out

    def get_quarantined_spiffe_ids(self) -> List[str]:
        with self._lock:
            return sorted(self._quarantined_spiffe_ids)

    def _http_verify_kwarg(
        self,
        peer_url: Optional[str] = None,
        expected_domain: Optional[str] = None,
        expected_spiffe_id: Optional[str] = None,
    ) -> Any:
        if self._mtls_bundle is not None:
            return self._mtls_bundle.verify_for_target(
                target_url=peer_url,
                expected_trust_domain=expected_domain,
                expected_spiffe_id=expected_spiffe_id,
            )
        return self._client_ssl_context if self._client_ssl_context is not None else True

    def _resolve_peer_directory_targets(
        self,
    ) -> Dict[str, List[Tuple[str, Optional[str]]]]:
        targets: Dict[str, List[Tuple[str, Optional[str]]]] = {}
        if self.descriptor_store is not None:
            for peer_td, locs in self.descriptor_store.peer_locators(
                "directory_federation", exclude_domain=self.local_trust_domain
            ).items():
                targets[peer_td] = [(loc.origin_url, loc.spiffe_id) for loc in locs]
        for peer_td, peer_url in list(self.peer_directory_urls.items()):
            lst = targets.setdefault(peer_td, [])
            if all(u != peer_url for u, _ in lst):
                lst.append((peer_url, None))
        return targets

    @property
    def base_url(self) -> str:
        return self._http.base_url

    @property
    def federation_base_url(self) -> Optional[str]:
        return (
            self._federation_http.base_url if self._federation_http is not None else None
        )

    @property
    def port(self) -> int:
        return self._http.port

    @property
    def federation_port(self) -> Optional[int]:
        return self._federation_http.port if self._federation_http is not None else None

    def _resolve_trie(self) -> Optional[Any]:
        if self.revocation_replica is not None:
            try:
                self.revocation_replica.sync_now()
            except Exception:
                pass
            return getattr(self.revocation_replica, "trie", self.revocation_trie)
        return self.revocation_trie

    def _is_workload_quarantined(self, spiffe_id: str) -> bool:
        with self._lock:
            if spiffe_id in self._quarantined_spiffe_ids:
                return True
        trie = self._resolve_trie()
        if trie is not None and trie.check_workloads([spiffe_id]) is not None:
            return True
        return False

    def register_card_direct(self, raw_card: Dict[str, Any]) -> AgentCard:
        """Validate and store a signed AgentCard (enforcing local_trust_domain when configured)."""
        if isinstance(raw_card, Mapping):
            raw_td = str(raw_card.get("trust_domain") or "").strip().lower()
            if raw_td and not self.trust_resolver.has_domain(raw_td):
                raise AgentCardError(
                    f"Direct registration rejected: untrusted or unconfigured domain {raw_td!r}"
                )
        card = AgentCard.from_dict_and_verify(
            raw_card,
            self.trust_resolver,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
        )
        if not self.trust_resolver.has_domain(card.trust_domain):
            raise AgentCardError(
                f"Direct registration rejected: untrusted or unconfigured domain {card.trust_domain!r}"
            )
        if (
            not self._is_shared_registry
            and self.local_trust_domain is not None
            and card.trust_domain != self.local_trust_domain
        ):
            raise AgentCardError(
                f"Direct registration rejected: card domain {card.trust_domain!r} != "
                f"autonomous directory domain {self.local_trust_domain!r}"
            )
        if self._is_workload_quarantined(card.spiffe_id):
            raise AgentCardError(
                f"Workload {card.spiffe_id!r} is quarantined and cannot re-register"
            )
        with self._lock:
            if card.spiffe_id in self._quarantined_spiffe_ids:
                raise AgentCardError(
                    f"Workload {card.spiffe_id!r} is quarantined and cannot re-register"
                )
            existing = self._cards.get(card.spiffe_id)
            highwater = max(
                existing.version if existing is not None else 0,
                self._max_versions.get(card.spiffe_id, 0),
            )
            if highwater > 0 and card.version <= highwater:
                raise AgentCardError(
                    f"AgentCard version rollback rejected for {card.spiffe_id!r}: "
                    f"v{card.version} <= existing v{highwater}"
                )
            self._cards[card.spiffe_id] = card
            self._max_versions[card.spiffe_id] = max(highwater, int(card.version))
            self._persist_card_locked(card)
        return card

    def ingest_federated_card(
        self, raw_card: Mapping[str, Any], expected_peer_domain: str
    ) -> AgentCard:
        """Cryptographically verify and import a foreign-domain AgentCard from a federated peer.

        Strictly blocks cross-domain card spoofing (`beta-directory` serving an `org-alpha.io` card).
        """
        if self.local_trust_domain and expected_peer_domain == self.local_trust_domain:
            raise AgentCardError("Cannot ingest own domain via federated peer channel")
        card = AgentCard.from_dict_and_verify(
            raw_card,
            self.trust_resolver,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
        )
        if card.trust_domain != expected_peer_domain:
            raise AgentCardError(
                f"Federated directory spoofing blocked: peer {expected_peer_domain!r} "
                f"advertised card claiming trust_domain={card.trust_domain!r} ({card.spiffe_id!r})"
            )
        if self._is_workload_quarantined(card.spiffe_id):
            raise AgentCardError(f"Federated workload {card.spiffe_id!r} is quarantined")
        with self._lock:
            existing = self._cards.get(card.spiffe_id)
            highwater = max(
                existing.version if existing is not None else 0,
                self._max_versions.get(card.spiffe_id, 0),
            )
            if existing is not None and card.version == existing.version:
                return existing
            if highwater > 0 and card.version <= highwater:
                raise AgentCardError(
                    f"Federated AgentCard version rollback rejected for {card.spiffe_id!r}"
                )
            self._cards[card.spiffe_id] = card
            self._max_versions[card.spiffe_id] = max(highwater, int(card.version))
            self._persist_card_locked(card)
        return card

    def _ingest_gossip_descriptors(self, raw_list: Any) -> int:
        if (
            self.descriptor_store is None
            or not isinstance(raw_list, list)
            or len(raw_list) > 32
        ):
            return 0
        learned = 0
        for raw_d in raw_list:
            if not isinstance(raw_d, Mapping):
                continue
            try:
                updated, desc = self.descriptor_store.ingest_raw_descriptor(raw_d)
                if self.on_descriptor_learned is not None:
                    self.on_descriptor_learned(desc)
                if updated:
                    learned += 1
            except Exception:
                continue
        return learned

    def sync_from_federation_peers(self) -> int:
        """Pull verified public AgentCards + gossiped domain descriptors from peer directories."""
        imported = 0
        # Snapshot up to 2 passes if gossip reveals a new peer domain during pass 1
        visited_domains: Set[str] = set()
        for _ in range(2):
            target_map = self._resolve_peer_directory_targets()
            pending = [td for td in target_map if td not in visited_domains]
            if not pending:
                break
            for peer_td in pending:
                visited_domains.add(peer_td)
                for peer_url, exp_spiffe in target_map[peer_td]:
                    try:
                        with httpx.Client(
                            verify=self._http_verify_kwarg(
                                peer_url=peer_url,
                                expected_domain=peer_td,
                                expected_spiffe_id=exp_spiffe,
                            ),
                            timeout=2.0,
                            trust_env=False,
                        ) as client:
                            resp = client.get(f"{peer_url}/v1/federation/cards")
                            resp.raise_for_status()
                            data = resp.json()
                    except Exception:
                        continue
                    if not isinstance(data, Mapping) or data.get("trust_domain") != peer_td:
                        continue
                    if "descriptors" in data:
                        self._ingest_gossip_descriptors(data.get("descriptors"))
                    for raw_c in data.get("cards") or []:
                        try:
                            self.ingest_federated_card(raw_c, expected_peer_domain=peer_td)
                            imported += 1
                        except Exception:
                            continue
                    break
        return imported

    def start_federation_sync(self, interval_sec: float = 0.8) -> None:
        if self._fed_thread is not None and self._fed_thread.is_alive():
            return
        self._fed_stop.clear()

        def _loop() -> None:
            while not self._fed_stop.is_set():
                try:
                    self.sync_from_federation_peers()
                except Exception:
                    pass
                self._fed_stop.wait(interval_sec)

        self._fed_thread = threading.Thread(
            target=_loop,
            name=f"dir-fed-{self.local_trust_domain or 'shared'}",
            daemon=True,
        )
        self._fed_thread.start()

    def stop_federation_sync(self) -> None:
        self._fed_stop.set()
        if self._fed_thread is not None:
            self._fed_thread.join(timeout=2.0)
            self._fed_thread = None

    def _notify_federation_peers(self) -> None:
        """Zero-trust wakeup signal prompting peer directories to pull `/v1/federation/cards`."""
        target_map = self._resolve_peer_directory_targets()
        if not target_map:
            return
        for peer_td, candidates in target_map.items():
            for peer_url, exp_spiffe in candidates:
                try:
                    with httpx.Client(
                        verify=self._http_verify_kwarg(
                            peer_url=peer_url,
                            expected_domain=peer_td,
                            expected_spiffe_id=exp_spiffe,
                        ),
                        timeout=0.6,
                        trust_env=False,
                    ) as client:
                        client.post(f"{peer_url}/v1/federation/notify", json={})
                    break
                except Exception:
                    continue

    def quarantine_workload(self, spiffe_id: str) -> bool:
        """Mark a workload as QUARANTINED so discovery immediately excludes it."""
        now_ts = time.time()
        with self._lock:
            self._quarantined_spiffe_ids.add(spiffe_id)
            self._persist_quarantine_locked(spiffe_id, now_ts)
            return spiffe_id in self._cards

    def discover_cards(
        self,
        skill: Optional[str] = None,
        trust_domain: Optional[str] = None,
        exclude_spiffe_ids: Iterable[str] = (),
        only_healthy: bool = True,
        now: Optional[float] = None,
    ) -> List[AgentCard]:
        ts = time.time() if now is None else float(now)
        excluded = set(exclude_spiffe_ids)
        results: List[AgentCard] = []
        with self._lock:
            for spiffe_id, card in self._cards.items():
                if spiffe_id in excluded:
                    continue
                if card.expires_at <= ts:
                    continue
                if (
                    self.registry_mode == "platform"
                    and not self.trust_resolver.has_domain(card.trust_domain)
                ):
                    continue
                is_quarantined = (
                    spiffe_id in self._quarantined_spiffe_ids
                    or card.status == AgentStatus.QUARANTINED
                )
                if only_healthy:
                    if is_quarantined or card.status != AgentStatus.ACTIVE:
                        continue
                if trust_domain and card.trust_domain != trust_domain:
                    continue
                if skill and skill not in card.skills:
                    continue
                results.append(card)

        # Sort by priority ascending (lower number = higher priority), then version desc, then spiffe_id
        results.sort(key=lambda c: (c.priority, -c.version, c.spiffe_id))
        return results

    def _dispatch_federation(
        self, req: HTTPRequestContext
    ) -> Tuple[int, Any, Dict[str, str]]:
        """External mTLS 1.3 cross-cluster directory port (`:8491`).

        Strictly allows ONLY `/healthz`, `GET /v1/federation/cards`, and
        `POST /v1/federation/notify` for authenticated federated X.509 peers;
        rejects external `/v1/agents/register` & `/v1/agents/quarantine` with `403`.
        """
        if req.method == "GET" and req.path == "/healthz":
            return (
                200,
                {
                    "status": "ok",
                    "service": "agent-directory-federation",
                    "trust_domain": self.local_trust_domain,
                },
                {},
            )
        if self._fed_require_mtls:
            if not req.peer_spiffe_id:
                return 403, {"error": "unauthenticated_federation_peer"}, {}
            try:
                SpiffeId.parse(req.peer_spiffe_id)
            except IdentityError:
                return 403, {"error": "invalid_federation_peer_spiffe"}, {}

        if req.method == "GET" and req.path in (
            "/v1/federation/cards",
            "/v1/federation/descriptors",
        ):
            return self._dispatch(req)
        if req.method == "POST" and req.path in (
            "/v1/federation/notify",
            "/v1/federation/descriptors",
        ):
            return self._dispatch(req)
        if self._is_shared_registry:
            if req.method == "GET" and req.path in ("/v1/agents/discover", "/v1/agents/get"):
                return self._dispatch(req)
            if req.method == "POST" and req.path in ("/v1/agents/register", "/v1/agents/quarantine"):
                if req.path == "/v1/agents/register":
                    body = req.json()
                    card_payload = body.get("agent_card", body)
                    raw_sid = (
                        str(card_payload.get("spiffe_id") or "")
                        if isinstance(card_payload, Mapping)
                        else ""
                    )
                    if req.peer_spiffe_id and req.peer_spiffe_id != raw_sid:
                        self.record_activity(
                            "REGISTER_DENIED",
                            spiffe_id=raw_sid,
                            peer_spiffe_id=req.peer_spiffe_id,
                            reason="mtls_card_spiffe_mismatch",
                            http_status=403,
                        )
                        return (
                            403,
                            {
                                "error": "mtls_card_spiffe_mismatch",
                                "detail": (
                                    f"mTLS peer {req.peer_spiffe_id!r} cannot register or overwrite "
                                    f"card owned by {raw_sid!r}"
                                ),
                            },
                            {},
                        )
                return self._dispatch(req)
        return (
            403,
            {
                "error": "federation_port_restricted",
                "detail": f"Route {req.method} {req.path} is forbidden on external federation directory port",
            },
            {},
        )

    def _dispatch(
        self, req: HTTPRequestContext
    ) -> Tuple[int, Any, Dict[str, str]]:
        if req.method == "GET" and req.path == "/healthz":
            return (
                200,
                {
                    "status": "ok",
                    "service": "agent-directory",
                    "registry_mode": self.registry_mode,
                    "yellow_pages_untrusted": True,
                },
                {},
            )

        if req.method == "GET" and req.path == "/readyz":
            if self._readiness_check is not None:
                ok, detail = self._readiness_check()
                if not ok:
                    return 503, {"status": "not_ready", "service": "agent-directory", **detail}, {}
                return 200, {"status": "ready", "service": "agent-directory", **detail}, {}
            return 200, {"status": "ready", "service": "agent-directory"}, {}

        if req.method == "GET" and req.path == "/.well-known/jwks.json":
            return (
                200,
                {"bundles": self.trust_resolver.export_federation_bundles()},
                {},
            )

        if (
            self.registry_mode == "platform"
            and self._federation_http is not None
            and not req.peer_spiffe_id
            and req.method == "POST"
            and req.path
            in (
                "/v1/agents/register",
                "/v1/agents/quarantine",
                "/v1/federation/notify",
                "/v1/federation/descriptors",
            )
        ):
            if req.path == "/v1/agents/register":
                self.record_activity(
                    "REGISTER_DENIED",
                    peer_spiffe_id="",
                    reason="mtls_required_for_platform_write",
                    http_status=403,
                )
            elif req.path == "/v1/agents/quarantine":
                self.record_activity(
                    "QUARANTINE_DENIED",
                    peer_spiffe_id="",
                    reason="mtls_required_for_platform_write",
                    http_status=403,
                )
            return (
                403,
                {
                    "error": "mtls_required_for_platform_write",
                    "detail": (
                        f"Standalone discovery platform requires mTLS 1.3 client authentication for {req.method} {req.path}"
                    ),
                },
                {},
            )

        if req.method == "POST" and req.path == "/v1/agents/register":
            body = req.json()
            card_payload = body.get("agent_card", body) if isinstance(body, Mapping) else None
            if not isinstance(card_payload, Mapping):
                self.record_activity(
                    "REGISTER_DENIED",
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    reason="invalid_agent_card_payload",
                    http_status=403,
                )
                return 403, {"error": "invalid_agent_card_payload"}, {}
            raw_sid = str(card_payload.get("spiffe_id") or "").strip()
            raw_ctd = str(card_payload.get("trust_domain") or "").strip().lower()
            if req.peer_spiffe_id:
                try:
                    peer_sp = SpiffeId.parse(req.peer_spiffe_id)
                except IdentityError:
                    self.record_activity(
                        "REGISTER_DENIED",
                        spiffe_id=raw_sid,
                        peer_spiffe_id=req.peer_spiffe_id,
                        reason="invalid_peer_spiffe_id",
                        http_status=403,
                    )
                    return 403, {"error": "invalid_peer_spiffe_id"}, {}
                if self._is_shared_registry:
                    if peer_sp.uri != raw_sid:
                        self.record_activity(
                            "REGISTER_DENIED",
                            spiffe_id=raw_sid,
                            peer_spiffe_id=peer_sp.uri,
                            reason="mtls_card_spiffe_mismatch",
                            http_status=403,
                        )
                        return (
                            403,
                            {
                                "error": "mtls_card_spiffe_mismatch",
                                "detail": (
                                    f"mTLS peer {peer_sp.uri!r} cannot register or overwrite "
                                    f"card owned by {raw_sid!r}"
                                ),
                            },
                            {},
                        )
                else:
                    if peer_sp.path == "/ns/sys/sa/directory":
                        if raw_ctd and peer_sp.trust_domain != raw_ctd:
                            self.record_activity(
                                "REGISTER_DENIED",
                                spiffe_id=raw_sid,
                                peer_spiffe_id=peer_sp.uri,
                                reason="cross_domain_directory_overwrite_forbidden",
                                http_status=403,
                            )
                            return (
                                403,
                                {
                                    "error": "cross_domain_directory_overwrite_forbidden",
                                    "detail": (
                                        f"Directory peer {peer_sp.uri!r} cannot register cards "
                                        f"for foreign trust_domain {raw_ctd!r}"
                                    ),
                                },
                                {},
                            )
                    elif peer_sp.uri != raw_sid:
                        self.record_activity(
                            "REGISTER_DENIED",
                            spiffe_id=raw_sid,
                            peer_spiffe_id=peer_sp.uri,
                            reason="mtls_card_spiffe_mismatch",
                            http_status=403,
                        )
                        return (
                            403,
                            {
                                "error": "mtls_card_spiffe_mismatch",
                                "detail": f"mTLS peer {peer_sp.uri!r} cannot register card for {raw_sid!r}",
                            },
                            {},
                        )
            try:
                card = self.register_card_direct(card_payload)
            except AgentCardError as exc:
                self.record_activity(
                    "REGISTER_DENIED",
                    spiffe_id=raw_sid,
                    trust_domain=raw_ctd,
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    reason=str(exc),
                    http_status=403,
                )
                return 403, {"error": "agent_card_rejected", "detail": str(exc)}, {}
            self.record_activity(
                "REGISTER_OK",
                spiffe_id=card.spiffe_id,
                trust_domain=card.trust_domain,
                version=card.version,
                skills=list(card.skills),
                primary_endpoint=card.endpoint,
                peer_spiffe_id=req.peer_spiffe_id or "",
                http_status=200,
            )
            self._notify_federation_peers()
            return (
                200,
                {
                    "registered": True,
                    "spiffe_id": card.spiffe_id,
                    "version": card.version,
                    "jkt": card.jkt,
                },
                {},
            )

        if req.method == "POST" and req.path == "/v1/federation/notify":
            imported = self.sync_from_federation_peers()
            return 200, {"synced": True, "imported": imported}, {}

        if req.method == "POST" and req.path == "/v1/agents/quarantine":
            def _run_quarantine() -> Tuple[int, Any, Dict[str, str]]:
                body = req.json()
                try:
                    auth_mode = str(body.get("auth_mode", "workload"))
                    command_jws = str(body.get("command_jws", ""))
                    if not command_jws:
                        return 403, {"error": "missing_command_jws"}, {}

                    if auth_mode == "domain_authority":
                        caller_td = str(body.get("trust_domain", ""))
                        _, cmd = self.trust_resolver.verify_domain_jws(
                            command_jws,
                            expected_trust_domain=caller_td,
                            expected_typ="lct-quarantine+jwt",
                        )
                        reporter_uri = f"spiffe://{caller_td}/authority/root"
                    else:
                        reporter_svid = str(body.get("reporter_svid", ""))
                        svid_claims = self.trust_resolver.verify_workload_svid(reporter_svid)
                        reporter_jwk = svid_claims["cnf"]["jwk"]
                        reporter_jkt = str(svid_claims["cnf"]["jkt"])
                        _, cmd = jws_verify_compact(
                            command_jws, reporter_jwk, expected_typ="lct-quarantine+jwt"
                        )
                        reporter_uri = str(svid_claims["sub"])

                    target_spiffe = SpiffeId.parse(str(cmd["target_spiffe_id"]))
                    if req.peer_spiffe_id:
                        peer_q_sp = SpiffeId.parse(req.peer_spiffe_id)
                        if peer_q_sp.trust_domain != target_spiffe.trust_domain:
                            return (
                                403,
                                {
                                    "error": "cross_domain_quarantine_forbidden",
                                    "detail": (
                                        f"mTLS peer {peer_q_sp.uri!r} cannot quarantine "
                                        f"foreign-domain target {target_spiffe.uri!r}"
                                    ),
                                },
                                {},
                            )
                        if (
                            auth_mode != "domain_authority"
                            and peer_q_sp.path != "/ns/sys/sa/directory"
                            and peer_q_sp.uri != reporter_uri
                        ):
                            return (
                                403,
                                {
                                    "error": "mtls_quarantine_reporter_mismatch",
                                    "detail": (
                                        f"mTLS peer {peer_q_sp.uri!r} mismatches signed reporter {reporter_uri!r}"
                                    ),
                                },
                                {},
                            )
                    now_ts = time.time()
                    iat_val = require_finite_timestamp(cmd.get("iat"), "iat")
                    if abs(now_ts - iat_val) > 30.0:
                        return 403, {"error": "stale_quarantine_command"}, {}

                    cmd_jti = str(cmd.get("jti") or sha256_b64url(command_jws.encode("ascii")))
                    if not self._cmd_replay_cache.check_and_record(cmd_jti, now=now_ts):
                        return 403, {"error": "replayed_quarantine_command"}, {}

                    # Enforce strict trust-domain boundary & Hop-0 Root Coordinator / CA jurisdiction (`[HIGH-R2-01]`)
                    if auth_mode == "domain_authority":
                        if caller_td != target_spiffe.trust_domain:
                            return (
                                403,
                                {
                                    "error": "cross_domain_quarantine_forbidden",
                                    "detail": f"CA {caller_td!r} cannot quarantine {target_spiffe.uri!r}",
                                },
                                {},
                            )
                    else:
                        reporter_spiffe = SpiffeId.parse(reporter_uri)
                        if reporter_spiffe.trust_domain != target_spiffe.trust_domain:
                            return (
                                403,
                                {
                                    "error": "cross_domain_quarantine_forbidden",
                                    "detail": (
                                        f"Workload {reporter_spiffe.uri!r} cannot globally quarantine "
                                        f"foreign-domain workload {target_spiffe.uri!r}"
                                    ),
                                },
                                {},
                            )
                        # Quarantined callers are stripped of quarantine authority (`[MEDIUM-R3-01]`)
                        if self._is_workload_quarantined(reporter_spiffe.uri):
                            return (
                                403,
                                {
                                    "error": "quarantined_caller_forbidden",
                                    "detail": f"Quarantined caller {reporter_spiffe.uri!r} cannot quarantine peers",
                                },
                                {},
                            )
                        if reporter_spiffe.uri not in self._authorized_admins:
                            if target_spiffe.path.startswith("/ns/sys/"):
                                return (
                                    403,
                                    {
                                        "error": "unauthorized_quarantine_caller",
                                        "detail": "System infrastructure workload may only be quarantined by TrustDomainCA or authorized_admins",
                                    },
                                    {},
                                )
                            if reporter_spiffe.path.startswith(
                                ("/ns/sandbox/", "/ns/untrusted/", "/ns/evil/")
                            ):
                                return (
                                    403,
                                    {
                                        "error": "unauthorized_quarantine_caller",
                                        "detail": "Sandbox/untrusted workload forbidden from global quarantine",
                                    },
                                    {},
                                )
                            auth_tok_str = cmd.get("authority_token") or body.get("authority_token")
                            if not auth_tok_str or not isinstance(auth_tok_str, str):
                                return (
                                    403,
                                    {
                                        "error": "unauthorized_quarantine_caller",
                                        "detail": "Same-domain non-admin workload must present unexpired 1-hop authority_token",
                                    },
                                    {},
                                )
                            parsed_auth = decode_token(auth_tok_str)
                            if not isinstance(parsed_auth, LineageToken):
                                return 403, {"error": "invalid_authority_token_kind"}, {}
                            verify_lineage_token_cryptography(
                                parsed_auth, self.trust_resolver, now=now_ts
                            )
                            if (
                                parsed_auth.root.issuer_trust_domain != target_spiffe.trust_domain
                                or parsed_auth.root.delegate_spiffe_id != reporter_spiffe.uri
                                or parsed_auth.root.cnf_jkt != reporter_jkt
                                or parsed_auth.root.max_depth < 1
                                or reporter_spiffe.uri == target_spiffe.uri
                                or len(parsed_auth.hops) != 1
                                or parsed_auth.hops[0].issuer_spiffe_id != reporter_spiffe.uri
                                or parsed_auth.hops[0].delegate_spiffe_id != target_spiffe.uri
                            ):
                                return (
                                    403,
                                    {
                                        "error": "unauthorized_quarantine_caller",
                                        "detail": (
                                            f"{reporter_spiffe.uri!r} must present a valid 1-hop Root Coordinator "
                                            f"authority_token directly delegating to {target_spiffe.uri!r}"
                                        ),
                                    },
                                    {},
                                )
                            trie = self._resolve_trie()
                            hop0_coord = f"/{parsed_auth.root.task_id}/{parsed_auth.root.hop_segment}"
                            if (
                                trie is not None
                                and trie.check_lineage_path(
                                    hop0_coord,
                                    trust_domain=parsed_auth.root.issuer_trust_domain,
                                )
                                is not None
                            ):
                                return (
                                    403,
                                    {
                                        "error": "revoked_authority_token",
                                        "detail": f"Hop-0 lineage {hop0_coord!r} has already been revoked",
                                    },
                                    {},
                                )
                except (IdentityError, CryptoError, TokenError, KeyError, ValueError) as exc:
                    return 403, {"error": "invalid_quarantine_auth", "detail": str(exc)}, {}

                existed = self.quarantine_workload(target_spiffe.uri)
                return (
                    200,
                    {
                        "quarantined": True,
                        "target_spiffe_id": target_spiffe.uri,
                        "reporter": reporter_uri,
                        "card_existed": existed,
                    },
                    {},
                )

            st_q, body_q, hdr_q = _run_quarantine()
            if st_q != 200:
                self.record_activity(
                    "QUARANTINE_DENIED",
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    reason=(
                        str(body_q.get("error") or body_q.get("detail") or "quarantine_denied")
                        if isinstance(body_q, Mapping)
                        else "quarantine_denied"
                    ),
                    http_status=st_q,
                )
            else:
                self.record_activity(
                    "QUARANTINE_OK",
                    target_spiffe_id=(
                        str(body_q.get("target_spiffe_id") or "")
                        if isinstance(body_q, Mapping)
                        else ""
                    ),
                    reporter=(
                        str(body_q.get("reporter") or "")
                        if isinstance(body_q, Mapping)
                        else ""
                    ),
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    http_status=200,
                )
            return st_q, body_q, hdr_q

        if req.method == "GET" and req.path == "/v1/federation/descriptors":
            if self.descriptor_store is None:
                return 200, {"trust_domain": self.local_trust_domain, "descriptors": []}, {}
            return 200, self.descriptor_store.export_gossip_payload(), {}

        if req.method == "POST" and req.path == "/v1/federation/descriptors":
            if len(req.body) > 1_048_576:
                return 413, {"error": "descriptor_payload_too_large", "max_bytes": 1_048_576}, {}
            body = req.json()
            raw_list = body.get("descriptors") if isinstance(body, Mapping) else None
            if not isinstance(raw_list, list):
                return 400, {"error": "invalid_descriptors_list"}, {}
            if len(raw_list) > 32:
                return 400, {"error": "too_many_descriptors", "max_descriptors": 32}, {}
            learned = self._ingest_gossip_descriptors(raw_list)
            return 200, {"accepted": True, "learned": learned}, {}

        if req.method == "GET" and req.path == "/v1/federation/cards":
            local_cards = self.discover_cards(
                trust_domain=self.local_trust_domain,
                only_healthy=True,
            )
            payload: Dict[str, Any] = {
                "trust_domain": self.local_trust_domain,
                "cards": [c.to_dict() for c in local_cards],
            }
            if self.descriptor_store is not None:
                payload["descriptors"] = self.descriptor_store.export_gossip_payload()[
                    "descriptors"
                ]
            return 200, payload, {}

        if req.method == "GET" and req.path == "/v1/agents/get":
            spiffe_id = str(req.query.get("spiffe_id", ""))
            now_get = time.time()
            with self._lock:
                card = self._cards.get(spiffe_id)
                quarantined = spiffe_id in self._quarantined_spiffe_ids
                had_watermark = spiffe_id in self._max_versions
            if (card is None or card.expires_at <= now_get) and self._resolve_peer_directory_targets():
                self.sync_from_federation_peers()
                now_get = time.time()
                with self._lock:
                    card = self._cards.get(spiffe_id)
                    quarantined = spiffe_id in self._quarantined_spiffe_ids
                    had_watermark = spiffe_id in self._max_versions
            if card is None:
                reason_nf = "card_expired" if had_watermark else "not_found"
                self.record_activity(
                    "GET_AGENT",
                    spiffe_id=spiffe_id,
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    http_status=404,
                    reason=reason_nf,
                )
                return 404, {"error": reason_nf, "spiffe_id": spiffe_id}, {}
            if card.expires_at <= now_get:
                with self._lock:
                    cur_c = self._cards.get(spiffe_id)
                    if cur_c is not None and cur_c.expires_at <= now_get:
                        self._cards.pop(spiffe_id, None)
                        self._delete_expired_card_locked(spiffe_id, now_get)
                self.record_activity(
                    "GET_AGENT",
                    spiffe_id=spiffe_id,
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    http_status=404,
                    reason="card_expired",
                )
                return 404, {"error": "card_expired", "spiffe_id": spiffe_id}, {}
            if (
                self.registry_mode == "platform"
                and not self.trust_resolver.has_domain(card.trust_domain)
            ):
                self.record_activity(
                    "GET_AGENT",
                    spiffe_id=spiffe_id,
                    peer_spiffe_id=req.peer_spiffe_id or "",
                    http_status=404,
                    reason="domain_untrusted",
                )
                return 404, {"error": "domain_untrusted", "spiffe_id": spiffe_id}, {}
            if self._is_workload_quarantined(spiffe_id):
                quarantined = True
            self.record_activity(
                "GET_AGENT",
                spiffe_id=spiffe_id,
                trust_domain=card.trust_domain,
                peer_spiffe_id=req.peer_spiffe_id or "",
                http_status=200,
                reason="ok",
            )
            return (
                200,
                {
                    "agent_card": card.to_dict(),
                    "quarantined": quarantined or card.status == AgentStatus.QUARANTINED,
                },
                {},
            )

        if req.method == "GET" and req.path == "/v1/agents/discover":
            skill = req.query.get("skill")
            if isinstance(skill, list):
                skill = skill[0]
            trust_domain = req.query.get("trust_domain")
            if isinstance(trust_domain, list):
                trust_domain = trust_domain[0]
            exclude_param = req.query.get("exclude", "")
            if isinstance(exclude_param, list):
                excluded = [item for sub in exclude_param for item in sub.split(",") if item]
            elif exclude_param:
                excluded = [x.strip() for x in str(exclude_param).split(",") if x.strip()]
            else:
                excluded = []

            only_healthy_str = str(req.query.get("only_healthy", "true")).lower()
            only_healthy = only_healthy_str in ("true", "1", "yes")

            cards = self.discover_cards(
                skill=str(skill) if skill else None,
                trust_domain=str(trust_domain) if trust_domain else None,
                exclude_spiffe_ids=excluded,
                only_healthy=only_healthy,
            )
            if not cards and self._resolve_peer_directory_targets():
                self.sync_from_federation_peers()
                cards = self.discover_cards(
                    skill=str(skill) if skill else None,
                    trust_domain=str(trust_domain) if trust_domain else None,
                    exclude_spiffe_ids=excluded,
                    only_healthy=only_healthy,
                )
            self.record_activity(
                "DISCOVER_QUERY",
                skill=str(skill) if skill else "",
                trust_domain=str(trust_domain) if trust_domain else "",
                matched_count=len(cards),
                matched_spiffe_ids=[c.spiffe_id for c in cards],
                peer_spiffe_id=req.peer_spiffe_id or "",
                http_status=200,
            )
            return 200, {"agents": [c.to_dict() for c in cards]}, {}

        return 404, {"error": "route_not_found", "path": req.path}, {}


class AgentDirectoryClient:
    """HTTP client for AgentDirectoryService / Public Yellow Pages that locally re-verifies every AgentCard."""

    def __init__(
        self,
        directory_url: str = "",
        trust_resolver: Optional[TrustBundleResolver] = None,
        timeout: float = 3.0,
        ssl_context: Optional[ssl.SSLContext] = None,
        allowed_locator_cidrs: Optional[Iterable[str] | str] = None,
        locator_provider: Optional[Callable[[], Iterable[Any]]] = None,
        mtls_bundle: Optional[WorkloadMTLSBundle] = None,
        expected_spiffe_id: Optional[str] = None,
        platform_targets: Optional[Iterable[Tuple[str, Optional[str]]]] = None,
    ) -> None:
        if trust_resolver is None:
            raise TypeError("AgentDirectoryClient requires trust_resolver")
        self.directory_url = (directory_url or "").strip().rstrip("/")
        self.trust_resolver = trust_resolver
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.allowed_locator_cidrs = allowed_locator_cidrs
        self.locator_provider = locator_provider
        self.mtls_bundle = mtls_bundle
        self.expected_spiffe_id: Optional[str] = (
            str(expected_spiffe_id).strip() if expected_spiffe_id and str(expected_spiffe_id).strip() else None
        )
        norm_pt: List[Tuple[str, Optional[str]]] = []
        for u_raw, sid_raw in platform_targets or ():
            u_clean = str(u_raw or "").strip().rstrip("/")
            if u_clean:
                norm_pt.append(
                    (
                        u_clean,
                        str(sid_raw).strip() if sid_raw and str(sid_raw).strip() else self.expected_spiffe_id,
                    )
                )
        self.platform_targets: Tuple[Tuple[str, Optional[str]], ...] = tuple(norm_pt)

    def _candidate_targets(self) -> List[Tuple[str, Optional[str]]]:
        targets: List[Tuple[str, Optional[str]]] = []
        for p_url, p_sid in self.platform_targets:
            if p_url and all(x != p_url for x, _ in targets):
                targets.append((p_url, p_sid))
        if (
            self.directory_url
            and self.directory_url.startswith("https://")
            and self.expected_spiffe_id
            and all(x != self.directory_url for x, _ in targets)
        ):
            targets.append((self.directory_url, self.expected_spiffe_id))
        if self.locator_provider is not None:
            for item in self.locator_provider() or ():
                if isinstance(item, str):
                    u = item.strip().rstrip("/")
                    if u and all(x != u for x, _ in targets):
                        targets.append((u, self.expected_spiffe_id if u.startswith("https://") else None))
                elif isinstance(item, tuple) and len(item) == 2:
                    u = str(item[0] or "").strip().rstrip("/")
                    sid_t = str(item[1]).strip() if item[1] else None
                    if u and all(x != u for x, _ in targets):
                        targets.append((u, sid_t))
                else:
                    orig = str(getattr(item, "origin_url", "")).strip().rstrip("/")
                    sid = getattr(item, "spiffe_id", None)
                    if orig and all(x != orig for x, _ in targets):
                        targets.append((orig, str(sid) if sid else self.expected_spiffe_id))
        if self.directory_url and all(x != self.directory_url for x, _ in targets):
            targets.append(
                (
                    self.directory_url,
                    self.expected_spiffe_id if self.directory_url.startswith("https://") else None,
                )
            )
        if not targets:
            raise AgentCardError("No Yellow Pages / AgentDirectory URL or locator available")
        return targets

    def _verify_kwarg(self, target_url: str, expected_spiffe_id: Optional[str] = None) -> Any:
        if target_url.startswith("https://") and self.mtls_bundle is not None:
            exp_td: Optional[str] = None
            if expected_spiffe_id:
                try:
                    exp_td = SpiffeId.parse(expected_spiffe_id).trust_domain
                except IdentityError:
                    exp_td = None
            return self.mtls_bundle.verify_for_target(
                target_url=target_url,
                expected_trust_domain=exp_td,
                expected_spiffe_id=expected_spiffe_id,
            )
        return self.ssl_context if self.ssl_context is not None else True

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Mapping[str, str]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
    ) -> httpx.Response:
        last_exc: Optional[Exception] = None
        targets = self._candidate_targets()
        for attempt in range(3):
            for base_url, exp_spiffe in targets:
                full_url = f"{base_url}{path}"
                try:
                    with httpx.Client(
                        verify=self._verify_kwarg(full_url, exp_spiffe),
                        timeout=self.timeout,
                        trust_env=False,
                    ) as client:
                        if method == "GET":
                            return client.get(full_url, params=params)
                        return client.post(full_url, json=json_body)
                except Exception as exc:
                    last_exc = exc
            if (
                attempt < 2
                and isinstance(last_exc, httpx.ConnectError)
                and "ALERT" not in str(last_exc).upper()
                and "VERIFY_FAILED" not in str(last_exc).upper()
            ):
                time.sleep(0.25 * (attempt + 1))
                continue
            break
        assert last_exc is not None
        raise last_exc

    def register(self, card: AgentCard) -> Dict[str, Any]:
        resp = self._request(
            "POST",
            "/v1/agents/register",
            json_body={"agent_card": card.to_dict()},
        )
        if resp.status_code != 200:
            raise AgentCardError(
                f"Directory rejected registration ({resp.status_code}): {resp.text}"
            )
        return resp.json()

    def quarantine(
        self,
        reporter_identity: WorkloadIdentity | TrustDomainCA,
        target_spiffe_id: str,
        reason: str,
        authority_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        cmd_payload: Dict[str, Any] = {
            "jti": f"qcmd-{uuid.uuid4().hex}",
            "target_spiffe_id": target_spiffe_id,
            "reason": reason,
            "iat": time.time(),
        }
        if authority_token:
            cmd_payload["authority_token"] = authority_token

        if isinstance(reporter_identity, TrustDomainCA):
            cmd_jws = jws_sign_compact(
                payload=cmd_payload,
                keypair=reporter_identity.active_keypair,
                typ="lct-quarantine+jwt",
            )
            req_json: Dict[str, Any] = {
                "auth_mode": "domain_authority",
                "trust_domain": reporter_identity.trust_domain,
                "command_jws": cmd_jws,
            }
        else:
            cmd_jws = jws_sign_compact(
                payload=cmd_payload,
                keypair=reporter_identity.keypair,
                typ="lct-quarantine+jwt",
            )
            req_json = {
                "auth_mode": "workload",
                "reporter_svid": reporter_identity.workload_svid,
                "command_jws": cmd_jws,
            }

        resp = self._request(
            "POST",
            "/v1/agents/quarantine",
            json_body=req_json,
        )
        if resp.status_code != 200:
            raise AgentCardError(
                f"Directory rejected quarantine ({resp.status_code}): {resp.text}"
            )
        return resp.json()

    def get_agent(self, spiffe_id: str) -> Optional[AgentCard]:
        resp = self._request(
            "GET",
            "/v1/agents/get",
            params={"spiffe_id": spiffe_id},
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        if data.get("quarantined"):
            return None
        return AgentCard.from_dict_and_verify(
            data["agent_card"],
            self.trust_resolver,
            allowed_locator_cidrs=self.allowed_locator_cidrs,
        )

    def discover(
        self,
        skill: Optional[str] = None,
        trust_domain: Optional[str] = None,
        exclude_spiffe_ids: Iterable[str] = (),
        only_healthy: bool = True,
    ) -> List[AgentCard]:
        params: Dict[str, str] = {
            "only_healthy": "true" if only_healthy else "false",
        }
        if skill:
            params["skill"] = skill
        if trust_domain:
            params["trust_domain"] = trust_domain
        excluded_list = [e for e in exclude_spiffe_ids if e]
        if excluded_list:
            params["exclude"] = ",".join(excluded_list)

        resp = self._request(
            "GET",
            "/v1/agents/discover",
            params=params,
        )
        resp.raise_for_status()
        raw_agents = resp.json().get("agents", [])
        verified: List[AgentCard] = []
        excluded_set = set(excluded_list)
        for raw_card in raw_agents:
            # Defense-in-depth: client locally verifies signature & SVID against TrustBundle!
            card = AgentCard.from_dict_and_verify(
                raw_card,
                self.trust_resolver,
                allowed_locator_cidrs=self.allowed_locator_cidrs,
            )
            if card.spiffe_id in excluded_set:
                continue
            if skill and skill not in card.skills:
                continue
            if only_healthy and card.status != AgentStatus.ACTIVE:
                continue
            verified.append(card)
        return verified

    def get_descriptors(self) -> List[Dict[str, Any]]:
        resp = self._request("GET", "/v1/federation/descriptors")
        resp.raise_for_status()
        data = resp.json()
        return list(data.get("descriptors") or [])
