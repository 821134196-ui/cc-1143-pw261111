"""Acceptance policy: which generations may authenticate, and when dual-active is legal.

The entry point addresses a backend by a stable service name.  The validator
holds the *current deployment generation* per (service, cluster) and the
acceptance window for each generation:

  * old generation N: accepted from migration start until the earlier of the old
    credential's expiry and the rollback hard-cutoff,
  * new generation N+1: accepted from the moment a generation-scoped credential
    was successfully minted until that credential expires.

Because the new window only exists once the issuer minted its credential, an
outage of the issuer makes the new generation unauthenticatable, and therefore
dual-active collapses to old-only.  These windows are what ``dual_active`` tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class GenerationWindow:
    gen: int
    start: int  # inclusive
    end: int  # exclusive
    source: str  # "old-credential", "minted"

    def covers(self, now: int) -> bool:
        return self.start <= now < self.end

    def overlap(self, other: "GenerationWindow") -> tuple[int, int] | None:
        lo = max(self.start, other.start)
        hi = min(self.end, other.end)
        return (lo, hi) if lo < hi else None


@dataclass
class MigrationPolicy:
    svc: str
    cluster: str
    old_gen: int
    new_gen: int
    migration_start: int
    rollback_end: int
    max_concurrent_generations: int = 2

    def __post_init__(self) -> None:
        if self.new_gen <= self.old_gen:
            raise ValueError("new generation must be greater than old generation")
        if self.rollback_end <= self.migration_start:
            raise ValueError("rollback_end must be after migration_start")
        if self.max_concurrent_generations < 1:
            raise ValueError("max_concurrent_generations must be >= 1")

    def old_window(self, old_exp: int, hard_end: int | None = None) -> GenerationWindow | None:
        """Old-generation acceptance: migration start to min(expiry, rollback, hard_end)."""
        end = min(old_exp, self.rollback_end)
        if hard_end is not None:
            end = min(end, hard_end)
        if end <= self.migration_start:
            return None
        return GenerationWindow(self.old_gen, self.migration_start, end, "old-credential")

    def new_window(self, minted_at: int, minted_exp: int) -> GenerationWindow | None:
        if minted_exp <= minted_at:
            return None
        return GenerationWindow(
            self.new_gen, max(minted_at, self.migration_start), minted_exp, "minted"
        )


@dataclass
class AcceptState:
    """The live acceptance schedule for one stable service in one cluster."""

    policy: MigrationPolicy
    windows: list[GenerationWindow] = field(default_factory=list)

    def add(self, window: GenerationWindow | None) -> None:
        if window is not None:
            self.windows = [w for w in self.windows if w.gen != window.gen]
            self.windows.append(window)

    def active(self, now: int) -> list[GenerationWindow]:
        return [w for w in self.windows if w.covers(now)]

    def active_gens(self, now: int) -> list[int]:
        return sorted(w.gen for w in self.active(now))

    def dual_active_allowed(self, now: int) -> bool:
        active = self.active(now)
        if len(active) < 2 or len(active) > self.policy.max_concurrent_generations:
            return False
        gens = {w.gen for w in active}
        return {self.policy.old_gen, self.policy.new_gen} <= gens

    def dual_active_interval(self) -> tuple[int, int] | None:
        old = next((w for w in self.windows if w.gen == self.policy.old_gen), None)
        new = next((w for w in self.windows if w.gen == self.policy.new_gen), None)
        if old is None or new is None:
            return None
        return old.overlap(new)

    def accepted_seconds(self, gen: int | None = None) -> int:
        return sum(
            max(0, w.end - w.start) for w in self.windows if gen is None or w.gen == gen
        )
