"""Run the migration scenarios and compare strategies from the terminal.

    python3 -m migsim.cli                 # full comparison table
    python3 -m migsim.cli --json          # machine-readable
    python3 -m migsim.cli --timeline overlap-outage

Every credential is minted in memory by the local test issuer; nothing is written
to disk or reused across runs.
"""

from __future__ import annotations

import argparse
import json

from .policy import MigrationPolicy
from .scenarios import compare, run_scenario

T0 = 10_000
SVC = "orders"

SCENARIOS = [
    # (name, kwargs on top of the shared policy/scenario defaults)
    dict(
        name="overlap-issuer-ok",
        strategy="overlap",
        issuer_outage=[],
    ),
    dict(
        name="overlap-outage-600s",
        strategy="overlap",
        issuer_outage=[(T0, T0 + 600)],
    ),
    dict(
        name="cutover-issuer-ok",
        strategy="cutover",
        cutover_gap=0,
        issuer_outage=[],
    ),
    dict(
        name="cutover-outage-600s",
        strategy="cutover",
        cutover_gap=0,
        issuer_outage=[(T0, T0 + 600)],
    ),
    dict(
        name="overlap-windows-converge",
        strategy="overlap",
        issuer_outage=[],
        new_mint_not_before=T0 + 1800,
        total_seconds=2400,
    ),
]


def _policy() -> MigrationPolicy:
    return MigrationPolicy(
        svc=SVC,
        cluster="cls-a",
        old_gen=3,
        new_gen=4,
        migration_start=T0,
        rollback_end=T0 + 1800,
    )


def _run_all() -> list[dict]:
    defaults = dict(
        policy=_policy(),
        old_exp=5400,  # old credential minted 3600s before T0 -> expires at T0+1800
        new_ttl=600,
        total_seconds=1800,
    )
    results = []
    for spec in SCENARIOS:
        spec = dict(spec)
        name = spec.pop("name")
        strategy = spec.pop("strategy")
        kwargs = dict(defaults)
        kwargs.update(spec)
        res = run_scenario(name=name, strategy=strategy, **kwargs)
        results.append(res)
    return results


def _print_table(rows: list[dict]) -> None:
    cols = [
        ("scenario", "scenario", 26),
        ("strategy", "strategy", 10),
        ("existing_available_s", "existing_s", 11),
        ("fresh_available_s", "fresh_s", 8),
        ("dual_active_s", "dual_s", 7),
        ("old_identity_exposure_s", "old_exposure_s", 10),
        ("new_ready_at", "new_ready", 10),
        ("first_fresh_ok_at", "fresh_ok_at", 11),
    ]
    header = "  ".join(f"{title:<{width}}" for _, title, width in cols)
    print(header)
    print("-" * len(header))
    for row in rows:
        cells = []
        for key, _, width in cols:
            val = row.get(key)
            cells.append(f"{'' if val is None else val:<{width}}")
        print("  ".join(cells))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON metrics")
    parser.add_argument(
        "--timeline",
        metavar="SCENARIO",
        help="print per-second decisions for one scenario (e.g. overlap-outage-600s)",
    )
    args = parser.parse_args(argv)

    results = _run_all()
    if args.json:
        print(json.dumps(compare(results), indent=2))
        return 0
    if args.timeline:
        match = [r for r in results if r.name == args.timeline]
        if not match:
            parser.error(f"unknown scenario: {args.timeline}")
        res = match[0]
        print(f"# {res.name} ({res.strategy})")
        print("t\told verdict\told gen\told ok\tnew verdict\tnew gen\tnew ok\texisting\tfresh\tdual")
        for d in res.decisions:
            o, n = d["old"], d["new"]
            new_reason = n["reason"] if n else "-"
            new_gen = n["gen"] if n else "-"
            new_ok = n["allowed"] if n else "-"
            dual = bool(o and n and o["allowed"] and n["allowed"])
            print(
                f'{d["t"]}\t{o["reason"]}\t{o["gen"]}\t{o["allowed"]}\t'
                f"{new_reason}\t{new_gen}\t{new_ok}\t"
                f'{d["existing_ok"]}\t{d["fresh_ok"]}\t{dual}'
            )
        return 0

    _print_table(compare(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
