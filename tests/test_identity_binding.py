"""Ticket I04 acceptance tests: operation/attempt/request identity binding.

Covers the acceptance criteria from Appendix A row I04:
  * persisted request binding includes rail/network identity, authority
    context (mandate, commitment), parties, amount and asset;
  * the binding is covered by the request digest and is immutable: it never
    changes across dispatch, observation, reconciliation and settlement;
  * a tampered binding under the same key is rejected;
  * operation/attempt identifiers stay namespaced and stable.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from midnight_mandate import execution
from midnight_mandate.adapter import AdapterConflict
from midnight_mandate.app import MandateApp

ASSET = "SIMUSD"


class IdentityBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = MandateApp(self.tmp.name)
        m = self.app.create_mandate(owner="owner-i04", agent="agent-i04", max_tx=20, cap_owner=100,
                                    cap_policy=100, cap_delegation=100, fund_owner=100)
        s = self.app.propose_service(d_id=m["d_id"], provider="vendor-i04", price=20)
        self.op = self.app.authorize(d_id=m["d_id"], commitment_id=s["commitment_id"])["op_id"]
        self.d_id = m["d_id"]
        self.cid = s["commitment_id"]

    def tearDown(self):
        self.app.close()
        self.tmp.cleanup()

    def _stored_request(self):
        row = execution._load_attempt(self.app.conn, self.app.latest_attempt(self.op))
        return row, json.loads(row["request_json"])

    def test_binding_includes_rail_and_authority_context(self):
        self.app.execute(op_id=self.op)
        _, req = self._stored_request()
        self.assertEqual(req["rail"]["rail_id"], "simulator")
        self.assertEqual(req["rail"]["environment"], "local-sim")
        self.assertEqual(req["authority"]["d_id"], self.d_id)
        self.assertEqual(req["authority"]["commitment_id"], self.cid)
        self.assertEqual(req["from"], "owner-i04")
        self.assertEqual(req["to"], "vendor-i04")
        self.assertEqual(req["amount"], 20)
        self.assertEqual(req["asset"], ASSET)

    def test_binding_is_immutable_across_lifecycle(self):
        self.app.execute(op_id=self.op)
        before = self._stored_request()[1]
        self.app.reconcile(op_id=self.op)
        self.app.mine(blocks=2)  # reach ADAPTER_FINAL (FINALITY_DEPTH=2)...
        self.app.reconcile(op_id=self.op)  # ...then re-observe so the stored status upgrades
        aid = self.app.latest_attempt(self.op)
        self.app.settle(op_id=self.op)
        after = self._stored_request()[1]
        self.assertEqual(before, after, "request binding mutated after settlement")
        self.assertEqual(execution.attempt_status(self.app.conn, aid), "OBSERVED_FINAL")

    def test_tampered_binding_rejected(self):
        self.app.execute(op_id=self.op)
        _, req = self._stored_request()
        key = self.app.adapter.transfers()[0]["key"] if self.app.adapter.transfers() else \
            f"idem:{self.op}:1"
        with self.assertRaises(AdapterConflict):
            self.app.adapter.submit(key, {**req, "amount": req["amount"] + 1})
        with self.assertRaises(AdapterConflict):
            self.app.adapter.submit(key, {**req, "authority": {**req["authority"], "d_id": "other"}})

    def test_identifiers_namespaced(self):
        self.app.execute(op_id=self.op)
        row, _ = self._stored_request()
        self.assertTrue(row["attempt_id"].startswith(self.op + "#"))
        self.assertEqual(row["idempotency_key"], f"idem:{self.op}:1")
        self.assertTrue(row["idempotency_key"].startswith("idem:"))


if __name__ == "__main__":
    unittest.main()
