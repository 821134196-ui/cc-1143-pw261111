"""Local test issuer with an explicit reachability schedule.

The issuer mints credentials scoped to exactly one generation identity.  It can
be modelled as unreachable over one or more intervals, which is how the
"signing service down" case enters the simulation: with the issuer down, the new
generation cannot obtain an identity and therefore cannot serve.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .tokens import Claims, Signer


class IssuerUnreachable(RuntimeError):
    pass


@dataclass
class LocalIssuer:
    """Test-only issuer; key material lives in memory for one run."""

    signer: Signer = field(default_factory=Signer)
    outage: list[tuple[int, int]] = field(default_factory=list)  # [start, end)
    mint_count: int = field(default=0, init=False)

    def reachable(self, now: int) -> bool:
        return not any(start <= now < end for start, end in self.outage)

    def mint(
        self,
        *,
        svc: str,
        cluster: str,
        gen: int,
        instance: str,
        now: int,
        ttl: int,
    ) -> tuple[str, Claims]:
        if not self.reachable(now):
            raise IssuerUnreachable("local test issuer is down")
        token, claims = self.signer.issue(
            svc=svc, cluster=cluster, gen=gen, instance=instance, iat=now, exp=now + ttl
        )
        self.mint_count += 1
        return token, claims

    def export(self) -> dict:
        return self.signer.key_material()

    def first_reachable_after(self, now: int) -> int | None:
        """Earliest reachable instant >= now, or ``None`` if never."""
        while any(start <= now < end for start, end in self.outage):
            blocking = next(end for start, end in self.outage if start <= now < end)
            now = blocking
        return now

    def down_at(self, now: int) -> bool:
        return not self.reachable(now)
