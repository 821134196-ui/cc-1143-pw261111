"""Ephemeral test tokens: claims, signing, and signature verification.

Format: ``v1.<b64url(claims-json)>.<b64url(HMAC-SHA256)>``.

The signature covers the exact payload string, so any edit to ``gen``,
``cluster`` or ``gid`` invalidates the credential.  Verification is deliberately
crypto-only: expiry/activation/rollback decisions belong to the policy module,
which the validator applies with an explicit simulation clock.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import asdict, dataclass

VERSION = "v1"
ALG = "HS256"
REQUIRED_FIELDS = (
    "iss",
    "sub",
    "aud",
    "gid",
    "cluster",
    "gen",
    "instance",
    "iat",
    "exp",
    "jti",
    "kid",
)


class TokenError(ValueError):
    """Raised when a token is structurally invalid or its signature fails."""


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def gid_for(svc: str, cluster: str, gen: int) -> str:
    """Generation identity: deterministic binding of service, domain and generation."""
    material = f"{svc}|{cluster}|{gen}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


@dataclass(frozen=True)
class Claims:
    iss: str
    sub: str
    aud: str
    gid: str
    cluster: str
    gen: int
    instance: str
    iat: int
    exp: int
    jti: str
    kid: str

    @classmethod
    def from_dict(cls, data: dict) -> "Claims":
        missing = [name for name in REQUIRED_FIELDS if name not in data]
        if missing:
            raise TokenError(f"missing claims: {','.join(missing)}")
        if not isinstance(data["gen"], int) or isinstance(data["gen"], bool):
            raise TokenError("gen must be an integer")
        for field in ("iat", "exp"):
            if not isinstance(data[field], int) or isinstance(data[field], bool):
                raise TokenError(f"{field} must be an integer")
        for field in ("iss", "sub", "aud", "gid", "cluster", "instance", "jti", "kid"):
            if not isinstance(data[field], str) or not data[field]:
                raise TokenError(f"{field} must be a non-empty string")
        return cls(**{name: data[name] for name in REQUIRED_FIELDS})

    def to_dict(self) -> dict:
        return asdict(self)


class Signer:
    """Holds the single ephemeral test signing key for one simulation run."""

    def __init__(self, kid: str | None = None) -> None:
        # Test-only key material: generated in memory, never written to disk.
        self._key = secrets.token_bytes(32)
        self.kid = kid or "test-key-" + secrets.token_hex(4)

    def key_material(self) -> dict:
        """JWKS-like export used by the validator's key fetch (local test only)."""
        return {"kid": self.kid, "alg": ALG, "k": _b64u(self._key)}

    def issue(
        self,
        *,
        svc: str,
        cluster: str,
        gen: int,
        instance: str,
        iat: int,
        exp: int,
        iss: str = "local-test-issuer",
    ) -> tuple[str, Claims]:
        if exp <= iat:
            raise ValueError("exp must be after iat")
        claims = Claims(
            iss=iss,
            sub=svc,
            aud=svc,
            gid=gid_for(svc, cluster, gen),
            cluster=cluster,
            gen=gen,
            instance=instance,
            iat=int(iat),
            exp=int(exp),
            jti=secrets.token_hex(8),
            kid=self.kid,
        )
        payload = _b64u(
            json.dumps(claims.to_dict(), separators=(",", ":"), sort_keys=True).encode()
        )
        signature = hmac.new(
            self._key, f"{VERSION}.{payload}".encode(), hashlib.sha256
        ).digest()
        return f"{VERSION}.{payload}.{_b64u(signature)}", claims


def verify(token: str, keys: dict[str, bytes]) -> tuple[Claims | None, str | None]:
    """Verify structure and signature.  Returns ``(claims, None)`` or ``(None, reason)``."""
    if not isinstance(token, str):
        return None, "malformed"
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != VERSION:
        return None, "malformed"
    payload_text = parts[1]
    try:
        data = json.loads(_unb64u(payload_text))
    except (ValueError, json.JSONDecodeError):
        return None, "malformed_payload"
    if not isinstance(data, dict):
        return None, "malformed_payload"
    kid = data.get("kid")
    if not isinstance(kid, str) or kid not in keys:
        return None, "unknown_key"
    try:
        expected = hmac.new(
            keys[kid], f"{VERSION}.{payload_text}".encode(), hashlib.sha256
        ).digest()
        provided = _unb64u(parts[2])
    except (ValueError, json.JSONDecodeError):
        return None, "malformed_signature"
    if not hmac.compare_digest(expected, provided):
        return None, "bad_signature"
    try:
        return Claims.from_dict(data), None
    except TokenError as exc:
        return None, f"invalid_claims: {exc}"
