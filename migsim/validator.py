"""Request validation interface used by the entry point and by tests.

``Validator.validate`` is the whole gate: signature first, then the identity is
checked to belong to the *current generation* of the addressed service, then the
acceptance window decides whether that generation may serve at ``now``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import tokens
from .policy import AcceptState, MigrationPolicy


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    gen: int | None = None
    gid: str | None = None
    dual_active: bool = False
    active_gens: tuple[int, ...] = ()

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "gen": self.gen,
            "gid": self.gid,
            "dual_active": self.dual_active,
            "active_gens": list(self.active_gens),
        }


class Validator:
    """Per-service request validator backed by the local test issuer's keyring."""

    def __init__(
        self,
        signer_export: dict,
        policy: MigrationPolicy,
        *,
        state: AcceptState | None = None,
        extra_keys: dict[str, bytes] | None = None,
    ) -> None:
        if signer_export.get("alg") != tokens.ALG:
            raise ValueError("unsupported key algorithm")
        key = _decode_key(signer_export["k"])
        self._keys: dict[str, bytes] = {signer_export["kid"]: key}
        if extra_keys:
            self._keys.update(extra_keys)
        self.policy = policy
        # The signer keyring can be swapped to model a key roll; issuer outage is
        # modelled by unreachable minting, not by removing the key here.
        self.state = state or AcceptState(policy)

    # -- schedule management -------------------------------------------------
    def register_old_credential(self, old_exp: int, hard_end: int | None = None) -> None:
        """Register old-generation acceptance; ``hard_end`` revokes it at cutover."""
        self.state.add(self.policy.old_window(old_exp, hard_end))

    def register_minted(self, minted_at: int, minted_exp: int) -> None:
        self.state.add(self.policy.new_window(minted_at, minted_exp))

    def revoke_key(self, kid: str) -> None:
        """Model losing trust in a key (key roll); tokens signed by it stop verifying."""
        self._keys.pop(kid, None)

    # -- request validation --------------------------------------------------
    def validate(
        self,
        token: str,
        *,
        now: int,
        service: str | None = None,
    ) -> Decision:
        claims, err = tokens.verify(token, self._keys)
        if claims is None:
            return Decision(False, err or "invalid")
        if service is not None and claims.aud != service:
            return Decision(False, "wrong_audience", claims.gen, claims.gid)
        if claims.sub != self.policy.svc or claims.aud != self.policy.svc:
            return Decision(False, "wrong_service", claims.gen, claims.gid)
        # Runtime identity is bound to the deployment generation it was minted for:
        # gen, cluster and gid must describe one coherent generation identity.
        expected_gid = tokens.gid_for(claims.sub, claims.cluster, claims.gen)
        if claims.gid != expected_gid:
            return Decision(False, "generation_binding_mismatch", claims.gen, claims.gid)
        if claims.gen not in (self.policy.old_gen, self.policy.new_gen):
            return Decision(False, "unknown_generation", claims.gen, claims.gid)
        if not (claims.iat <= now < claims.exp):
            reason = "not_yet_valid" if now < claims.iat else "expired"
            return Decision(False, reason, claims.gen, claims.gid)
        active = self.state.active(now)
        if not any(w.gen == claims.gen for w in active):
            in_past = any(w.gen == claims.gen and now >= w.end for w in self.state.windows)
            reason = "generation_window_closed" if in_past else "generation_not_accepted"
            return Decision(False, reason, claims.gen, claims.gid)
        return Decision(
            True,
            "ok",
            claims.gen,
            claims.gid,
            dual_active=self.state.dual_active_allowed(now),
            active_gens=tuple(self.state.active_gens(now)),
        )

    # -- introspection -------------------------------------------------------
    def describe(self, now: int) -> dict:
        active = [w.gen for w in self.state.active(now)]
        return {
            "service": self.policy.svc,
            "cluster": self.policy.cluster,
            "old_gen": self.policy.old_gen,
            "new_gen": self.policy.new_gen,
            "now": now,
            "active_gens": active,
            "dual_active": self.state.dual_active_allowed(now),
            "windows": [
                {"gen": w.gen, "start": w.start, "end": w.end, "source": w.source}
                for w in self.state.windows
            ],
        }


def _decode_key(b64: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
