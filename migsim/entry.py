"""Entry point: stable service-name routing across migration backends.

Two traffic classes are distinguished, because they fail differently:

  * ``existing`` — sessions pinned to the old generation's instances.  They can
    only be served while an old-generation backend is up and its identity is
    still accepted.  This is "old instances keep handling existing traffic".
  * ``new`` — fresh sessions.  They can be served by any backend whose identity
    is accepted right now; the new generation takes them as soon as it is ready.

Every request carries the service name, never the cluster or generation, so
routing by generation is an entry-point decision made from identity readiness.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .tokens import Claims


@dataclass
class Backend:
    cluster: str
    gen: int
    instance: str
    token: str | None = None
    claims: Claims | None = None

    def identity_ready(self, now: int) -> bool:
        if self.token is None or self.claims is None:
            return False
        return self.claims.iat <= now < self.claims.exp


@dataclass
class EntryPoint:
    service: str
    old_backends: list[Backend] = field(default_factory=list)
    new_backends: list[Backend] = field(default_factory=list)
    served: Counter = field(default_factory=Counter)
    rejected: Counter = field(default_factory=Counter)
    rejected_requests: int = field(default=0, init=False)
    served_requests: int = field(default=0, init=False)

    def _pick(self, backends: list[Backend], now: int) -> Backend | None:
        ready = [b for b in backends if b.identity_ready(now)]
        return ready[0] if ready else None

    def route_backend(self, traffic_class: str, *, now: int) -> Backend | None:
        """Select the backend that should answer, before identity validation."""
        if traffic_class == "existing":
            # Existing sessions do not silently migrate to the new generation.
            return self._pick(self.old_backends, now)
        if traffic_class == "new":
            return self._pick(self.new_backends, now) or self._pick(
                self.old_backends, now
            )
        raise ValueError(f"unknown traffic class: {traffic_class}")

    def route(self, traffic_class: str, *, now: int) -> int | None:
        """Return the generation that served the request, or ``None`` (503)."""
        backend = self.route_backend(traffic_class, now=now)
        if backend is None:
            self.rejected_requests += 1
            self.rejected[traffic_class] += 1
            return None
        self.served_requests += 1
        self.served[traffic_class] += 1
        return backend.gen

    def reset(self) -> None:
        self.served.clear()
        self.rejected.clear()
        self.served_requests = 0
        self.rejected_requests = 0
