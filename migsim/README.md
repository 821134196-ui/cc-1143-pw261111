# Workload-identity migration simulation (local, test-only)

A local model of migrating a service between deployment generations across
cluster domains, and a harness to compare *what dual-active actually buys you*.

All credentials are HMAC-signed with an ephemeral, in-memory test key. Nothing
touches disk or a real issuer, and no credential outlives the process.

## The model

**Stable service name at the entry point.** Clients ask for `orders`; they never
see a cluster or a generation. The entry point decides which backend answers.

**Generation-bound runtime identity.** Each backend instance holds a token whose
signed claims bind it to one identity:

| claim | meaning |
|-------|---------|
| `sub` / `aud` | the stable service name |
| `cluster` | the cluster domain the instance runs in |
| `gen` | the deployment generation |
| `gid` | `H(service, cluster, gen)` — the generation identity |
| `iat` / `exp` | the credential's own validity |

The validator checks, in order: signature → audience/service → **generation
binding** (the `gid` must recompute from `sub`, `cluster`, `gen`) → `iat/exp` →
**acceptance window**. A new instance can only serve once it holds a credential
that is valid *for this generation*, so a stale or replayed credential cannot
take orders.

**Acceptance windows decide dual-active.** The validator holds, per
(service, cluster), the windows in which generation N and N+1 may authenticate:

- old: `[migration_start, min(old_exp, rollback_end))`
- new: `[minted_at, minted_exp)` — this window **only exists once the issuer
  minted** a new-generation credential.

`dual_active` is true only when both windows cover *now*. Because the new window
depends on a successful mint, an issuer outage forces dual-active to collapse to
old-only, and an old-only tail whose length is set by credential expiry and the
rollback cutoff.

## Running it

```bash
python3 -m unittest discover -s tests -v   # 19 behavioural tests
python3 -m migsim.cli                      # comparison table
python3 -m migsim.cli --json               # machine-readable
python3 -m migsim.cli --timeline overlap-outage-600s
```

Timeline columns: time, old-identity verdict/gen/allowed, new-identity verdict/gen/allowed,
whether existing traffic was served, whether fresh traffic was served, whether both
identities validated (dual-active).

## What the scenarios show

Defaults: migration starts at `t=10000`, rollback window 1800 s, old credential
minted 3600 s early (so it expires exactly at the rollback cutoff), new credentials
renewed every 600 s, 1800 s run.

| scenario | existing available | fresh available | dual-active | old-identity exposure |
|---|---|---|---|---|
| overlap, issuer up | 1800 | 1800 | **1800** | **1800** |
| overlap, issuer down 600 s | 1800 | 1800 | 1200 | **1800** |
| cutover, issuer up | 0 | 1800 | 0 | **0** |
| cutover, issuer down 600 s | 0 | 1200 | 0 | **0** |
| overlap, windows converge | 1800 | 2400 | 0 | 1800 |

Reading it:

- **Overlap authorizes dual-active exactly while both identities validate.** When
  the issuer is reachable it is the whole rollback window; when the issuer is
  down for the first 600 s, dual-active only starts at recovery (1200 s here) —
  but existing traffic never drops.
- **Cutover eliminates dual-active and old identity exposure (0 s)**, at the price
  of existing-traffic availability (0 s after the switch) and, if the issuer is
  down at switch time, a fresh-traffic outage equal to the outage length.
- **When the windows converge** (new identity minted only at the rollback cutoff,
  which equals old expiry), overlap permits zero dual-active while still
  sustaining old traffic until the boundary — the overlap window is a real
  constraint, not a guaranteed one.

The trade-off is the point: overlap buys continuous availability by *holding an
old identity open* for a measurable window (its exposure); cutover buys a
zero-exposure, zero-overlap switch by *accepting an outage* whenever the issuer
is not available at switch time.

## Files

- `migsim/tokens.py` — claims, HMAC signing/verification, `gid` binding.
- `migsim/issuer.py` — local test issuer with an explicit outage schedule.
- `migsim/policy.py` — acceptance windows, overlap/dual-active arithmetic.
- `migsim/validator.py` — the request-validation interface.
- `migsim/entry.py` — stable-name routing; existing vs fresh traffic classes.
- `migsim/scenarios.py` — per-second clock, availability/exposure metrics.
- `migsim/cli.py` — comparison table, JSON, timeline.

## Caveats

This is a model, not a hardened implementation. The HMAC key is ephemeral test
material; there is no persistence, no real cluster, no network. The point is to
make the migration's authorization semantics observable and falsifiable against
the local issuer and validator.
