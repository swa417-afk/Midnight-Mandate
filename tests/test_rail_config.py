"""Ticket I03 acceptance tests: configured, injectable rail adapter.

Covers the acceptance criteria from Appendix A row I03:
  * default construction keeps working (simulator profile, explicit label);
  * an adapter can be injected and is used;
  * unknown rail names fail closed with RailProfileError;
  * the fake test double cannot be injected against a non-simulated profile;
  * a non-conforming injected adapter fails closed;
  * state() reports the active rail profile.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from midnight_mandate import rail_config
from midnight_mandate.adapter import FakeLedgerAdapter
from midnight_mandate.app import MandateApp
from midnight_mandate.rail_config import RailProfile, RailProfileError


class RailConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_default_profile_is_simulator(self):
        app = MandateApp(self.dir)
        desc = app.rail_profile.describe()
        self.assertEqual(desc["rail_id"], "simulator")
        self.assertTrue(desc["simulated"])
        self.assertIn("simulation only", desc["note"])
        self.assertIsInstance(app.adapter, FakeLedgerAdapter)
        self.assertEqual(app.state()["rail_profile"]["rail_id"], "simulator")

    def test_explicit_simulator_profile_equivalent(self):
        app = MandateApp(self.dir, rail=RailProfile("simulator"))
        self.assertEqual(app.rail_profile.rail_id, "simulator")

    def test_unknown_rail_fails_closed(self):
        with self.assertRaises(RailProfileError):
            MandateApp(self.dir, rail_id="midnight-testnet")

    def test_unknown_rail_profile_object_fails_closed(self):
        with self.assertRaises(RailProfileError):
            RailProfile("cardano-preprod")

    def test_fake_adapter_rejected_for_nonsimulated_rail(self):
        # Forge a profile object the way a future real-rail profile would look;
        # build_adapter must refuse the test double.
        profile = RailProfile("simulator")
        profile.simulated = False
        profile.rail_id = "midnight-testnet"
        fake = FakeLedgerAdapter(os.path.join(self.dir, "x.sqlite3"))
        with self.assertRaises(RailProfileError):
            rail_config.build_adapter(profile, self.dir, adapter=fake)

    def test_nonconforming_injected_adapter_fails_closed(self):
        class HalfAdapter:
            adapter_id = "half"
            adapter_version = "0"
            def submit(self, key, request): ...
        with self.assertRaises(RailProfileError) as ctx:
            MandateApp(self.dir, adapter=HalfAdapter())
        self.assertIn("fence", str(ctx.exception))

    def test_injected_simulator_adapter_is_used(self):
        path = os.path.join(self.dir, "injected.sqlite3")
        fake = FakeLedgerAdapter(path)
        app = MandateApp(self.dir, adapter=fake)
        self.assertIs(app.adapter, fake)
        m = app.create_mandate(owner="alice", agent="a1")
        self.assertEqual(app.state()["chain_height"], 0)

    def test_conformance_check_lists_missing_members(self):
        class Empty:
            pass
        missing = rail_config.RailAdapterProtocol.check_conformance(Empty())
        self.assertIn("submit", missing)
        self.assertIn("fence", missing)


if __name__ == "__main__":
    unittest.main()
