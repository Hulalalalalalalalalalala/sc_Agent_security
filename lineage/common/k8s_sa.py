"""Leaf Kubernetes ServiceAccount JWT Verification & CA Proof-of-Possession Helpers.

Placed in `lineage.common` (zero dependency on `lineage.k8s` or `lineage.federation`) so
`lineage.federation` can be imported as a pure trust-plane package without pulling in K8s
bootstrap orchestration or creating `federation <-> k8s` circular imports.
"""

from __future__ import annotations

import os
import ssl
import threading
import time
import uuid
from typing import Any, Dict, FrozenSet, Iterable, Optional, Tuple

import httpx

from lineage.common.crypto import (
    CryptoError,
    KeyPair,
    jws_parse_unverified,
    jws_sign_compact,
    jws_verify_compact,
    require_finite_timestamp,
    sha256_b64url,
)

PROJECTED_SA_TOKEN_PATH = "/var/run/lct-sa/token"
PROJECTED_CA_CERT_PATH = "/var/run/lct-sa/ca.crt"
PROJECTED_K8S_API_TOKEN_PATH = "/var/run/lct-sa/k8s-api-token"
LEGACY_K8S_SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
LEGACY_K8S_CA_CERT_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

K8S_SA_TOKEN_PATH = PROJECTED_SA_TOKEN_PATH
K8S_CA_CERT_PATH = PROJECTED_CA_CERT_PATH
LOOPBACK_SECRET_FILE = "/var/run/lct-loopback/secret"


def resolve_sa_token_path(preferred: str = K8S_SA_TOKEN_PATH) -> str:
    if os.path.exists(preferred):
        return preferred
    if os.path.exists(LEGACY_K8S_SA_TOKEN_PATH):
        return LEGACY_K8S_SA_TOKEN_PATH
    return preferred


def _resolve_ca_cert_path(preferred: str = K8S_CA_CERT_PATH) -> str:
    if os.path.exists(preferred):
        return preferred
    if os.path.exists(LEGACY_K8S_CA_CERT_PATH):
        return LEGACY_K8S_CA_CERT_PATH
    return preferred


def create_ca_pop_jws(keypair: KeyPair, sa_jwt: str) -> str:
    """Create a short-lived Proof-of-Possession JWS binding `public_jwk` to `sa_jwt`."""
    return jws_sign_compact(
        payload={
            "jti": f"capop-{uuid.uuid4().hex}",
            "iat": time.time(),
            "jkt": keypair.jkt,
            "sa_jwt_sha256": sha256_b64url(sa_jwt.encode("ascii")),
        },
        keypair=keypair,
        typ="lct-ca-pop+jwt",
    )


def _extract_bearer(hdr: Optional[str]) -> str:
    if not hdr or not isinstance(hdr, str):
        raise ValueError("Missing Authorization Bearer header")
    parts = hdr.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise ValueError("Malformed Authorization Bearer header")
    return parts[1].strip()


class K8sServiceAccountVerifier:
    """Verifies Kubernetes projected ServiceAccount JWTs via real K8s OIDC RS256 JWKS."""

    def __init__(
        self,
        jwks_url: str = "https://kubernetes.default.svc/openid/v1/jwks",
        ca_cert_path: str = K8S_CA_CERT_PATH,
        self_sa_token_path: str = PROJECTED_K8S_API_TOKEN_PATH,
        expected_issuer: str = "https://kubernetes.default.svc.cluster.local",
        allowed_audiences: Iterable[str] = ("lct-federation-ca",),
    ) -> None:
        self.jwks_url = jwks_url
        self.ca_cert_path = ca_cert_path
        self.self_sa_token_path = self_sa_token_path
        self.expected_issuer = expected_issuer
        self.allowed_audiences: FrozenSet[str] = frozenset(
            str(a) for a in allowed_audiences if a
        )
        self._lock = threading.Lock()
        self._keys_by_kid: Dict[str, Dict[str, Any]] = {}
        self._last_refresh = 0.0

    def _refresh_jwks(self) -> None:
        tok_path = resolve_sa_token_path(self.self_sa_token_path)
        ca_path = _resolve_ca_cert_path(self.ca_cert_path)
        with open(tok_path, "r", encoding="utf-8") as fh:
            bearer = fh.read().strip()
        ssl_ctx = ssl.create_default_context(cafile=ca_path)
        with httpx.Client(
            verify=ssl_ctx,
            timeout=5.0,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            resp = client.get(
                self.jwks_url,
                headers={"Authorization": f"Bearer {bearer}"},
            )
        resp.raise_for_status()
        keys = resp.json().get("keys") or []
        mapping: Dict[str, Dict[str, Any]] = {}
        for k in keys:
            if isinstance(k, dict) and k.get("kid"):
                mapping[str(k["kid"])] = k
        if not mapping:
            raise CryptoError("Kubernetes OIDC JWKS returned zero signing keys")
        with self._lock:
            self._keys_by_kid = mapping
            self._last_refresh = time.time()

    def verify_sa_jwt(
        self, sa_jwt: str, now: Optional[float] = None
    ) -> Tuple[str, str, float]:
        """Cryptographically verify K8s SA JWT (`iss`, `aud`, `exp`, `iat`, `nbf`, `sub`)."""
        hdr, _, _, _ = jws_parse_unverified(sa_jwt)
        kid = str(hdr.get("kid") or "")
        with self._lock:
            jwk = self._keys_by_kid.get(kid)
            stale = (time.time() - self._last_refresh) > 300.0
        if jwk is None or stale:
            self._refresh_jwks()
            with self._lock:
                jwk = self._keys_by_kid.get(kid)
        if jwk is None:
            raise CryptoError(f"Unknown Kubernetes signing kid: {kid!r}")

        _, claims = jws_verify_compact(sa_jwt, jwk, expected_typ=None)
        now_ts = require_finite_timestamp(
            time.time() if now is None else now, "now"
        )

        # 1. Strict OIDC Issuer validation (`[HIGH-M2-02]`)
        iss = claims.get("iss")
        if not isinstance(iss, str) or iss != self.expected_issuer:
            raise CryptoError(
                f"Invalid Kubernetes SA JWT issuer {iss!r} (expected {self.expected_issuer!r})"
            )

        # 2. Strict Projected Token Audience validation (`lct-federation-ca`)
        raw_aud = claims.get("aud")
        if isinstance(raw_aud, str):
            aud_list = [raw_aud]
        elif isinstance(raw_aud, list) and all(isinstance(x, str) for x in raw_aud):
            aud_list = list(raw_aud)
        else:
            raise CryptoError("Kubernetes SA JWT missing or malformed aud claim")
        if not any(a in self.allowed_audiences for a in aud_list):
            raise CryptoError(
                f"Kubernetes SA JWT audience {aud_list!r} not in allowed {sorted(self.allowed_audiences)!r}"
            )

        # 3. Mandatory finite `exp` + optional finite `iat` / `nbf` validation
        if "exp" not in claims or claims.get("exp") is None:
            raise CryptoError("Kubernetes SA JWT missing mandatory exp claim")
        exp_ts = require_finite_timestamp(claims.get("exp"), "sa_jwt.exp")
        if exp_ts <= now_ts - 5.0:
            raise CryptoError("Kubernetes ServiceAccount token has expired")

        if "iat" in claims and claims.get("iat") is not None:
            iat_ts = require_finite_timestamp(claims.get("iat"), "sa_jwt.iat")
            if iat_ts > now_ts + 30.0:
                raise CryptoError("Kubernetes SA JWT iat is in the future")

        if "nbf" in claims and claims.get("nbf") is not None:
            nbf_ts = require_finite_timestamp(claims.get("nbf"), "sa_jwt.nbf")
            if nbf_ts > now_ts + 30.0:
                raise CryptoError("Kubernetes SA JWT is not yet valid (nbf in future)")

        sub = str(claims.get("sub") or "")
        # Standard Kubernetes SA subject: `system:serviceaccount:<namespace>:<sa_name>`
        parts = sub.split(":")
        if (
            len(parts) != 4
            or parts[0] != "system"
            or parts[1] != "serviceaccount"
            or not parts[2]
            or not parts[3]
        ):
            raise CryptoError(f"Invalid Kubernetes ServiceAccount subject: {sub!r}")
        return parts[2], parts[3], exp_ts
