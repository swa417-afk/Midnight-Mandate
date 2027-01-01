"""Regression tests for two violations found by external review of the app (2026-11-30).

MM-APP-F01  gross authorization cap: cancel must not make budget reusable (A never refunds).
MM-APP-F02  receipt bypass: no code path may raise C without a qualified final receipt,
            including calling engine.settle_intent directly.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from midnight_mandate import engine, reconcile
from midnight_mandate.engine import Rejected
from tests.test_execution import Base, ASSET


class TestF01GrossAuthorizationCap(Base):
    def setUp(self):
        super().setUp()
        self.app.close()
        # fresh app with a 100/100/100 budget and a 100-unit service price
        import shutil, tempfile
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir = tempfile.mkdtemp(prefix="mm-f01-")
        from midnight_mandate.app import MandateApp
        self.app = MandateApp(self.dir)
        self.d_id = self.app.create_mandate(owner="o", agent="a", cap_owner=100, cap_policy=100,
                                            cap_delegation=100, max_tx=100, fund_owner=500)["d_id"]

    def test_cancel_does_not_refund_authorization(self):
        op1 = self.new_op(price=100)
        self.app.cancel(op_id=op1)
        self.assertEqual(self.acd(), (100, 0, 0, 0, 0))          # A stays consumed, R released
        c = self.app.propose_service(d_id=self.d_id, provider="v", price=100)
        with self.assertRaises(Rejected) as cx:
            self.app.authorize(d_id=self.d_id, commitment_id=c["commitment_id"])
        self.assertEqual(cx.exception.code, "OVER_AUTHORIZATION")
        self.assertEqual(self.acd(), (100, 0, 0, 0, 0))          # unchanged by the refused attempt
        for st, sid in (("owner", "o"), ("delegation", self.d_id)):
            s = engine.accounting_snapshot(self.app.conn, st, sid, ASSET, 0)
            self.assertLessEqual(s["A"], s["cap"])
        self.assertTrue(reconcile.full_report(self.app.conn, self.app.adapter)["ok"])

    def test_verifier_flags_gross_authorization_over_cap(self):
        op1 = self.new_op(price=100)
        self.app.cancel(op_id=op1)
        # Force the violation directly (bypassing the engine) and confirm verification notices.
        self.app.conn.execute("UPDATE accounting SET a_val = 200 WHERE scope_type='owner'")
        self.app.conn.execute("UPDATE reservations SET amount = 200 WHERE op_id=?", (op1,))
        rep = reconcile.rebuild_accounting(self.app.conn)
        self.assertFalse(rep["ok"])
        self.assertTrue(any("authorization" in p.lower() for p in rep["problems"]), rep["problems"])


class TestF02NoSettlementWithoutReceipt(Base):
    def _settle_direct(self, op, locator="tx:fake:1"):
        return engine.settle_intent(self.app.conn, now=self.app.clock.now(), op_id=op, asset=ASSET,
                                    locator=locator, payer_account="o:book", provider_account="v:book",
                                    command={"cmd": "settle", "op_id": op, "locator": locator})

    def test_direct_settle_without_any_execution_is_refused(self):
        op = self.new_op()
        with self.assertRaises(Rejected):
            self._settle_direct(op)
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM financial_postings").fetchone()[0], 0)

    def test_direct_settle_with_provisional_or_unknown_attempt_is_refused(self):
        op = self.new_op()
        self.app.execute(op_id=op)                                   # provisional receipt
        rc = json.loads(self.app.conn.execute("SELECT receipt_json FROM executions").fetchone()[0])
        from midnight_mandate.execution import locator_key
        with self.assertRaises(Rejected):
            self._settle_direct(op, locator_key(rc["locator"]))
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))

    def test_direct_settle_with_mismatched_locator_is_refused(self):
        op = self.new_op()
        self.app.execute(op_id=op)
        self.finalize(op)                                            # a genuine final receipt exists
        with self.assertRaises(Rejected) as cx:
            self._settle_direct(op, "tx:some-other-locator:0")
        self.assertEqual(cx.exception.code, "LOCATOR_MISMATCH")
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))

    def test_direct_settle_with_genuine_receipt_still_works(self):
        op = self.new_op()
        self.app.execute(op_id=op)
        self.finalize(op)
        from midnight_mandate.execution import locator_key
        rc = json.loads(self.app.conn.execute("SELECT receipt_json FROM executions").fetchone()[0])
        self._settle_direct(op, locator_key(rc["locator"]))
        self.assertEqual(self.acd(), (20, 20, 0, 0, 0))
        self.assertTrue(reconcile.full_report(self.app.conn, self.app.adapter)["ok"])


if __name__ == "__main__":
    unittest.main()
