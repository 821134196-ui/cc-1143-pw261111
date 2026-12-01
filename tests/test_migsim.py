"""Behavioural tests for the migration identity model, using unittest only."""

from __future__ import annotations

import json
import unittest

from migsim import tokens
from migsim.entry import Backend, EntryPoint
from migsim.issuer import IssuerUnreachable, LocalIssuer
from migsim.policy import AcceptState, MigrationPolicy
from migsim.scenarios import run_scenario
from migsim.validator import Validator

T0 = 10_000
SVC = "orders"


def policy(**over) -> MigrationPolicy:
    base = dict(
        svc=SVC,
        cluster="cls-a",
        old_gen=3,
        new_gen=4,
        migration_start=T0,
        rollback_end=T0 + 1800,
    )
    base.update(over)
    return MigrationPolicy(**base)


class TokenTests(unittest.TestCase):
    def test_roundtrip_and_bound_identity(self):
        signer = tokens.Signer("kid-test")
        tok, claims = signer.issue(
            svc=SVC, cluster="cls-a", gen=4, instance="i", iat=T0, exp=T0 + 600
        )
        got, err = tokens.verify(tok, {"kid-test": signer._key})
        self.assertIsNone(err)
        self.assertEqual(got, claims)
        self.assertEqual(claims.gid, tokens.gid_for(SVC, "cls-a", 4))

    def test_tampered_identity_breaks_signature(self):
        signer = tokens.Signer("kid-test")
        tok, claims = signer.issue(
            svc=SVC, cluster="cls-a", gen=3, instance="i", iat=T0, exp=T0 + 600
        )
        # Re-serialize the claims with gen flipped to 4 but keep the old signature.
        data = claims.to_dict()
        data["gen"] = 4
        data["gid"] = tokens.gid_for(SVC, "cls-a", 4)
        forged_payload = tokens._b64u(
            json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
        )
        forged = f"{tok.split('.')[0]}.{forged_payload}.{tok.split('.')[2]}"
        got, err = tokens.verify(forged, {"kid-test": signer._key})
        self.assertIsNone(got)
        self.assertEqual(err, "bad_signature")

    def test_unknown_key_rejected(self):
        signer = tokens.Signer("kid-test")
        tok, _ = signer.issue(
            svc=SVC, cluster="cls-a", gen=3, instance="i", iat=T0, exp=T0 + 600
        )
        got, err = tokens.verify(tok, {"other": signer._key})
        self.assertIsNone(got)
        self.assertEqual(err, "unknown_key")


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.p = policy()
        self.issuer = LocalIssuer()
        self.v = Validator(self.issuer.export(), self.p, state=AcceptState(self.p))
        self.old_tok, old_claims = self.issuer.mint(
            svc=SVC, cluster="cls-a-legacy", gen=3, instance="old",
            now=T0 - 3600, ttl=5400,
        )
        self.old_claims = old_claims
        self.v.register_old_credential(old_claims.exp)

    def _new(self, at, ttl=600):
        tok, claims = self.issuer.mint(
            svc=SVC, cluster="cls-a", gen=4, instance="new", now=at, ttl=ttl
        )
        self.v.register_minted(claims.iat, claims.exp)
        return tok, claims

    def test_old_accepted_within_window_rejected_after_cutoff(self):
        self.assertTrue(self.v.validate(self.old_tok, now=T0 + 100).allowed)
        # Old credential expires at (T0-3600)+5400 = T0+1800, same as rollback_end;
        # at the boundary it is rejected as expired rather than window-closed.
        d = self.v.validate(self.old_tok, now=T0 + 1800)
        self.assertFalse(d.allowed)
        self.assertIn(d.reason, ("expired", "generation_window_closed"))

    def test_old_rejected_before_migration_start(self):
        d = self.v.validate(self.old_tok, now=T0 - 10)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "generation_not_accepted")

    def test_new_identity_rejected_until_registered(self):
        tok, claims = self.issuer.mint(
            svc=SVC, cluster="cls-a", gen=4, instance="new", now=T0 + 100, ttl=600
        )
        d = self.v.validate(tok, now=T0 + 100)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "generation_not_accepted")
        self.v.register_minted(claims.iat, claims.exp)
        self.assertTrue(self.v.validate(tok, now=T0 + 100).allowed)

    def test_dual_active_only_while_both_windows_overlap(self):
        new_tok, new_claims = self._new(T0 + 100, ttl=600)
        d = self.v.validate(new_tok, now=T0 + 200)
        self.assertTrue(d.dual_active)
        self.assertEqual(d.active_gens, (3, 4))
        # After new identity expires (and old still inside rollback window),
        # only old remains accepted.
        d2 = self.v.validate(self.old_tok, now=T0 + 900)
        self.assertTrue(d2.allowed)
        self.assertFalse(d2.dual_active)
        self.assertEqual(d2.active_gens, (3,))

    def test_wrong_service_rejected(self):
        tok, _ = self.issuer.mint(
            svc="other", cluster="cls-a", gen=4, instance="n", now=T0, ttl=600
        )
        d = self.v.validate(tok, now=T0)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "wrong_service")
class IssuerTests(unittest.TestCase):
    def test_outage_blocks_minting(self):
        iss = LocalIssuer(outage=[(T0, T0 + 600)])
        self.assertFalse(iss.reachable(T0 + 10))
        with self.assertRaises(IssuerUnreachable):
            iss.mint(svc=SVC, cluster="c", gen=4, instance="i", now=T0 + 10, ttl=600)
        self.assertEqual(iss.first_reachable_after(T0 + 10), T0 + 600)
        self.assertTrue(iss.reachable(T0 + 600))

    def test_outage_midflight_is_not_retroactive(self):
        iss = LocalIssuer(outage=[(T0 + 600, T0 + 900)])
        tok, claims = iss.mint(
            svc=SVC, cluster="c", gen=4, instance="i", now=T0, ttl=600
        )
        self.assertTrue(claims.exp >= T0 + 600)
        self.assertFalse(iss.reachable(T0 + 700))
        # A credential minted before the outage remains valid until its own expiry.
        v = Validator(iss.export(), policy(), state=AcceptState(policy()))
        v.register_minted(claims.iat, claims.exp)
        self.assertTrue(v.validate(tok, now=T0 + 500).allowed)


class ScenarioTests(unittest.TestCase):
    def _run(self, strategy, **kw):
        p = policy()
        defaults = dict(
            name=f"{strategy}",
            strategy=strategy,
            policy=p,
            old_exp=5400,
            new_ttl=600,
            issuer_outage=[],
            total_seconds=3600,
        )
        defaults.update(kw)
        return run_scenario(**defaults)

    def test_overlap_keeps_existing_and_fresh_available(self):
        r = self._run("overlap")
        self.assertEqual(r.existing_ok_seconds, 1800)  # bounded by rollback_end
        self.assertGreater(r.fresh_ok_seconds, 0)
        self.assertEqual(r.new_ready_at, T0)

    def test_cutover_retires_old_at_switch(self):
        r = self._run("cutover", cutover_gap=300)
        # Old serves only up to the switch; after it, only the new generation does.
        self.assertEqual(r.existing_ok_seconds, 300)
        # With a reachable issuer the new identity mints at the switch instant, so
        # fresh traffic (which old served before the switch) is continuous.
        self.assertEqual(r.first_fresh_ok, T0)
        self.assertEqual(r.new_ready_at, T0 + 300)

    def test_cutover_under_issuer_outage_causes_fresh_outage(self):
        # Old is retired at T0, the issuer is down until T0+600: both traffic
        # classes fail until the new identity can be minted.
        r = self._run("cutover", cutover_gap=0, issuer_outage=[(T0, T0 + 600)])
        self.assertEqual(r.existing_ok_seconds, 0)
        self.assertEqual(r.first_fresh_ok, T0 + 600)
        self.assertEqual(r.new_ready_at, T0 + 600)
        # Renewal keeps fresh traffic available for the rest of the run.
        self.assertEqual(r.fresh_ok_seconds, 3600 - 600)

    def test_overlap_under_issuer_outage_keeps_existing_traffic(self):
        # Same outage, but old backends keep running: existing traffic survives,
        # fresh traffic still waits for the issuer.
        r = self._run("overlap", issuer_outage=[(T0, T0 + 600)])
        self.assertEqual(r.existing_ok_seconds, 1800)
        self.assertEqual(r.first_fresh_ok, T0)  # old gen serves fresh in the meantime
        self.assertEqual(r.new_ready_at, T0 + 600)

    def test_issuer_outage_blocks_overlap_until_recovered(self):
        r = self._run("overlap", issuer_outage=[(T0, T0 + 600)])
        self.assertEqual(r.new_ready_at, T0 + 600)
        self.assertGreater(r.existing_ok_seconds, 0)  # old keeps serving
        # Dual-active can only start once the new identity exists.
        self.assertLessEqual(r.dual_active_seconds, 1800 - 600)

    def test_converging_windows_yield_zero_overlap(self):
        # Mint only at the rollback cutoff, which coincides with old expiry.
        r = self._run(
            "overlap", new_mint_not_before=T0 + 1800, total_seconds=2400
        )
        self.assertEqual(r.dual_active_seconds, 0)
        self.assertEqual(r.new_ready_at, T0 + 1800)
        self.assertEqual(r.first_existing_fail, T0 + 1800)

    def test_old_identity_exposure_scope_differs(self):
        overlap = self._run("overlap")
        cutover = self._run("cutover", cutover_gap=0)
        self.assertEqual(overlap.old_identity_exposure_seconds, 1800)
        self.assertEqual(cutover.old_identity_exposure_seconds, 0)


class EntryPointTests(unittest.TestCase):
    def test_existing_traffic_never_moves_to_new_gen(self):
        p = policy()
        iss = LocalIssuer()
        old_tok, oc = iss.mint(svc=SVC, cluster="c-legacy", gen=3, instance="o",
                               now=T0 - 100, ttl=400)
        entry = EntryPoint(SVC, old_backends=[
            Backend("c-legacy", 3, "o", old_tok, oc)])
        self.assertEqual(entry.route("existing", now=T0), 3)
        self.assertIsNone(entry.route("existing", now=T0 + 400))

    def test_stable_name_routes_fresh_to_new_when_ready(self):
        p = policy()
        iss = LocalIssuer()
        old_tok, oc = iss.mint(svc=SVC, cluster="c-legacy", gen=3, instance="o",
                               now=T0, ttl=600)
        new_tok, nc = iss.mint(svc=SVC, cluster="c", gen=4, instance="n",
                               now=T0, ttl=600)
        entry = EntryPoint(
            SVC,
            old_backends=[Backend("c-legacy", 3, "o", old_tok, oc)],
            new_backends=[Backend("c", 4, "n", new_tok, nc)],
        )
        self.assertEqual(entry.route("new", now=T0), 4)


if __name__ == "__main__":
    unittest.main()
