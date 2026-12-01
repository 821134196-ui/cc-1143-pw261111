"""Scenario harness: run a migration clock and compare strategies.

Strategies:

  * ``cutover`` — old-generation acceptance is hard-revoked at the switch, then
                  new identities are minted.  No overlap: minimal old-identity
                  exposure, but any issuer delay becomes a total outage.
  * ``overlap`` — old generation kept live while the new one is minted and
                  admitted (dual-active), retired at the rollback cutoff.

Metrics, sampled once per second:

  * ``existing_available_s``   — an old backend is up AND its identity validates.
  * ``fresh_available_s``      — some backend whose identity validates is routable.
  * ``dual_active_allowed_s``  — the validator's schedule permits both generations
                                 to authenticate at once (window overlap).
  * ``old_identity_exposure_s``— the old credential still validates (regardless of
                                 whether our own old backend is running): the range
                                 in which a leaked/stolen old identity is usable.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .entry import Backend, EntryPoint
from .issuer import IssuerUnreachable, LocalIssuer
from .policy import AcceptState, MigrationPolicy
from .validator import Validator


@dataclass
class ScenarioResult:
    name: str
    strategy: str
    total_seconds: int
    existing_ok_seconds: int = 0
    fresh_ok_seconds: int = 0
    dual_active_seconds: int = 0
    old_identity_exposure_seconds: int = 0
    first_fresh_ok: int | None = None
    first_existing_fail: int | None = None
    new_ready_at: int | None = None
    decisions: list[dict] = field(default_factory=list)

    def metrics(self) -> dict:
        return {
            "scenario": self.name,
            "strategy": self.strategy,
            "total_s": self.total_seconds,
            "existing_available_s": self.existing_ok_seconds,
            "fresh_available_s": self.fresh_ok_seconds,
            "dual_active_s": self.dual_active_seconds,
            "old_identity_exposure_s": self.old_identity_exposure_seconds,
            "new_ready_at": self.new_ready_at,
            "first_fresh_ok_at": self.first_fresh_ok,
            "first_existing_fail_at": self.first_existing_fail,
        }


def _mint_new(issuer, policy, now, ttl) -> Backend | None:
    try:
        token, claims = issuer.mint(
            svc=policy.svc,
            cluster=policy.cluster,
            gen=policy.new_gen,
            instance=f"{policy.cluster}-gen{policy.new_gen}-a",
            now=now,
            ttl=ttl,
        )
    except IssuerUnreachable:
        return None
    return Backend(policy.cluster, policy.new_gen, claims.instance, token, claims)


def run_scenario(
    *,
    name: str,
    strategy: str,
    policy: MigrationPolicy,
    old_exp: int,
    new_ttl: int,
    issuer_outage: list[tuple[int, int]],
    total_seconds: int,
    old_instance_count: int = 2,
    cutover_gap: int = 0,
    new_mint_not_before: int | None = None,
) -> ScenarioResult:
    now0 = policy.migration_start
    result = ScenarioResult(name=name, strategy=strategy, total_seconds=total_seconds)

    issuer = LocalIssuer(outage=list(issuer_outage))
    validator = Validator(issuer.export(), policy, state=AcceptState(policy))

    old_backends: list[Backend] = []
    for idx in range(old_instance_count):
        token, claims = issuer.mint(
            svc=policy.svc,
            cluster=f"{policy.cluster}-legacy",
            gen=policy.old_gen,
            instance=f"{policy.cluster}-legacy-gen{policy.old_gen}-{idx}",
            now=max(0, now0 - 3600),
            ttl=old_exp,
        )
        old_backends.append(
            Backend(f"{policy.cluster}-legacy", policy.old_gen, claims.instance, token, claims)
        )
    old_token = old_backends[0].token

    if strategy == "cutover":
        retire_at: int | None = now0 + cutover_gap
        mint_not_before = max(retire_at, new_mint_not_before or 0)
    elif strategy == "overlap":
        retire_at = None
        mint_not_before = max(now0, new_mint_not_before or 0)
    else:
        raise ValueError(f"unknown strategy: {strategy}")

    # Old acceptance is revoked exactly at the cutover switch; in overlap it lasts
    # until min(credential expiry, rollback cutoff).
    validator.register_old_credential(
        old_backends[0].claims.exp,
        hard_end=retire_at if strategy == "cutover" else None,
    )

    entry = EntryPoint(policy.svc, old_backends=list(old_backends))
    new_backend: Backend | None = None

    for now in range(now0, now0 + total_seconds):
        if retire_at is not None and now >= retire_at:
            entry.old_backends = []

        # Mint the new identity, then renew it once its TTL lapses.  Renewal is how
        # a live new-generation instance keeps a generation-scoped identity valid.
        need_mint = new_backend is None and now >= mint_not_before
        need_renew = new_backend is not None and now >= new_backend.claims.exp
        if need_mint or need_renew:
            renewed = _mint_new(issuer, policy, now, new_ttl)
            if renewed is not None:
                new_backend = renewed
                entry.new_backends = [new_backend]
                validator.register_minted(renewed.claims.iat, renewed.claims.exp)
                if result.new_ready_at is None:
                    result.new_ready_at = renewed.claims.iat

        old_dec = validator.validate(old_token, now=now)
        new_dec = (
            validator.validate(new_backend.token, now=now) if new_backend else None
        )

        # Ask the entry point which backend answers each class, then validate the
        # identity it would actually send into the request.
        existing_backend = entry.route_backend("existing", now=now)
        existing_ok = bool(
            existing_backend is not None
            and validator.validate(existing_backend.token, now=now).allowed
        )
        fresh_backend = entry.route_backend("new", now=now)
        fresh_ok = bool(
            fresh_backend is not None
            and validator.validate(fresh_backend.token, now=now).allowed
        )

        if existing_ok:
            result.existing_ok_seconds += 1
        elif result.first_existing_fail is None:
            result.first_existing_fail = now
        if fresh_ok:
            result.fresh_ok_seconds += 1
            if result.first_fresh_ok is None:
                result.first_fresh_ok = now

        if validator.state.dual_active_allowed(now):
            result.dual_active_seconds += 1
        # Exposure: the old credential validates at all — independent of backend liveness.
        if old_dec.allowed:
            result.old_identity_exposure_seconds += 1

        result.decisions.append(
            {
                "t": now,
                "old": old_dec.as_dict(),
                "new": new_dec.as_dict() if new_dec else None,
                "existing_ok": existing_ok,
                "fresh_ok": fresh_ok,
            }
        )

    return result


def compare(results: list[ScenarioResult]) -> list[dict]:
    return [r.metrics() for r in results]
