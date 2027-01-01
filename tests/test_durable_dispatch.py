"""Ticket I05 acceptance tests: durable dispatch intent and recovery.

Acceptance criteria (Appendix A row I05): the attempt and dispatch marker are
committed before adapter submission, and an ambiguous attempt is recovered
without a blind resend.

The ordering itself is pre-existing (execution.dispatch_execution commits the
DISPATCHING marker via run_command before touching the adapter) and is covered
by the simulated-crash tests in test_execution.py. What was missing is the
restart dimension: a brand-new coordinator object over the same store must
recover the ambiguous attempt without resending. These tests supply that.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from midnight_mandate import execution
from midnight_mandate.app import MandateApp

ASSET = "SIMUSD"


class DurableDispatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def _setup_op(self):
        app = MandateApp(self.tmp.name)
        m = app.create_mandate(owner="owner-i05", agent="agent-i05", max_tx=20, fund_owner=100)
        s = app.propose_service(d_id=m["d_id"], provider="vendor-i05", price=20)
        op = app.authorize(d_id=m["d_id"], commitment_id=s["commitment_id"])["op_id"]
        return app, op

    def test_marker_persisted_before_adapter_call(self):
        app, op = self._setup_op()
        # Inject a timeout: the marker must already be durable when the call fails.
        app.inject_fault(name="timeout_before")
        app.execute(op_id=op)
        row = execution._load_attempt(app.conn, app.latest_attempt(op))
        self.assertEqual(row["status"], "UNKNOWN")          # marker led to an ambiguous attempt
        self.assertEqual(len(app.adapter.transfers()), 0)   # and nothing was sent
        app.close()

    def test_fresh_app_recovers_unknown_without_resend(self):
        app, op = self._setup_op()
        app.inject_fault(name="drop_response")
        app.execute(op_id=op)                               # effect happened, response lost
        transfers_before = len(app.adapter.transfers())
        self.assertEqual(transfers_before, 1)
        app.close()                                         # coordinator "dies"

        # Fresh coordinator object over the same stores (restart simulation).
        app2 = MandateApp(self.tmp.name)
        status = app2.reconcile(op_id=op)["status"]
        self.assertEqual(status, "OBSERVED_PROVISIONAL")    # recovered, not resent
        self.assertEqual(len(app2.adapter.transfers()), transfers_before, "blind resend on recovery")
        # Recovery must not have manufactured a settlement: exposure is intact.
        self.assertEqual(len(app2.state()["postings"]), 0)
        app2.close()

    def test_fresh_app_fences_and_retries_after_authoritative_no_effect(self):
        app, op = self._setup_op()
        app.inject_fault(name="timeout_before")
        app.execute(op_id=op)                               # UNKNOWN, nothing sent
        app.close()

        app2 = MandateApp(self.tmp.name)
        self.assertEqual(app2.resolve_no_effect(op_id=op)["status"], "FAILED_NO_EFFECT")
        r = app2.execute(op_id=op)                          # fenced old key -> new attempt allowed
        self.assertEqual(r["status"], "OBSERVED_PROVISIONAL")
        self.assertEqual(len(app2.adapter.transfers()), 1)  # exactly one effect across restarts
        app2.close()


if __name__ == "__main__":
    unittest.main()
