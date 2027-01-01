"""Ticket I06 acceptance tests: classify and persist rail observations.

Covers the acceptance criteria from Appendix A row I06:
  * the four outcome states (UNKNOWN, provisional, qualified final, verified
    no-effect) are classified correctly from adapter records, centrally;
  * unrecognized kinds / finality statuses classify to UNKNOWN (fail closed);
  * every observation is persisted append-only with time, rationale, adapter
    identity and receipt digest, across all three recording paths (dispatch,
    reconcile, resolve-no-effect);
  * the persisted digest matches the stored receipt.
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from midnight_mandate import execution, observations
from midnight_mandate.app import MandateApp

ASSET = "SIMUSD"


class ClassifyTests(unittest.TestCase):
    def test_none_is_unknown(self):
        self.assertEqual(observations.classify(None),
                         ("UNKNOWN", "no knowledge; absence is not proof of no effect"))

    def test_transfer_finality(self):
        base = {"kind": "TRANSFER"}
        self.assertEqual(observations.classify({**base, "finality_status": "ADAPTER_FINAL"})[0],
                         "OBSERVED_FINAL")
        self.assertEqual(observations.classify({**base, "finality_status": "PROVISIONAL"})[0],
                         "OBSERVED_PROVISIONAL")

    def test_fenced_is_no_effect(self):
        self.assertEqual(observations.classify({"kind": "FENCED"})[0], "FAILED_NO_EFFECT")

    def test_orphaned_is_unknown(self):
        self.assertEqual(observations.classify({"kind": "ORPHANED"})[0], "UNKNOWN")

    def test_unrecognized_fails_closed_to_unknown(self):
        self.assertEqual(observations.classify({"kind": "MYSTERY"})[0], "UNKNOWN")
        self.assertEqual(observations.classify({"kind": "TRANSFER", "finality_status": "WEIRD"})[0],
                         "UNKNOWN")
        self.assertEqual(observations.classify({})[0], "UNKNOWN")
        self.assertEqual(observations.classify("not-a-dict")[0], "UNKNOWN")


class ObservationPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = MandateApp(self.tmp.name)
        m = self.app.create_mandate(owner="owner-i06", agent="agent-i06", max_tx=20, fund_owner=100)
        s = self.app.propose_service(d_id=m["d_id"], provider="vendor-i06", price=20)
        self.op = self.app.authorize(d_id=m["d_id"], commitment_id=s["commitment_id"])["op_id"]

    def tearDown(self):
        self.app.close()
        self.tmp.cleanup()

    def _obs_rows(self):
        return self.app.conn.execute(
            "SELECT attempt_id, op_id, observed_at, outcome, rationale, source_adapter_id, "
            "source_adapter_version, receipt_digest FROM observations ORDER BY id").fetchall()

    def test_unknown_observation_persisted_with_context(self):
        self.app.inject_fault(name="timeout_before")
        self.app.execute(op_id=self.op)
        rows = self._obs_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][3], "UNKNOWN")
        self.assertIn("not proof of no effect", rows[0][4])
        self.assertIsNone(rows[0][7])  # no receipt digest for UNKNOWN

    def test_provisional_then_final_then_settle_all_recorded(self):
        self.app.execute(op_id=self.op)                     # provisional on submit
        self.app.mine(blocks=2)
        self.app.reconcile(op_id=self.op)                   # upgrade to final
        self.app.settle(op_id=self.op)
        rows = self._obs_rows()
        self.assertEqual([r[3] for r in rows], ["OBSERVED_PROVISIONAL", "OBSERVED_FINAL"])
        for r in rows:
            self.assertEqual(r[5], "fake-ledger")           # source adapter identity
            self.assertEqual(r[6], "0.1")
            self.assertTrue(r[4])                           # rationale present
        # Persisted receipt digest matches the stored receipt exactly.
        aid = self.app.latest_attempt(self.op)
        stored = json.loads(execution._load_attempt(self.app.conn, aid)["receipt_json"])
        self.assertEqual(rows[-1][7], observations.receipt_digest(stored))

    def test_no_effect_observation_recorded(self):
        self.app.inject_fault(name="timeout_before")
        self.app.execute(op_id=self.op)
        self.app.resolve_no_effect(op_id=self.op)
        rows = self._obs_rows()
        self.assertEqual([r[3] for r in rows], ["UNKNOWN", "FAILED_NO_EFFECT"])
        self.assertIn("fence", rows[-1][4])

    def test_observations_are_append_only(self):
        self.app.inject_fault(name="drop_response")
        self.app.execute(op_id=self.op)
        n1 = len(self._obs_rows())
        self.app.reconcile(op_id=self.op)                   # UNKNOWN -> provisional: real change
        self.assertEqual(len(self._obs_rows()), n1 + 1)
        self.app.reconcile(op_id=self.op)                   # unchanged provisional: no new row
        self.app.reconcile(op_id=self.op)                   # repeat: still no new row
        self.assertEqual(len(self._obs_rows()), n1 + 1, "unchanged re-observation appended a row")
        self.app.mine(blocks=2)
        self.app.reconcile(op_id=self.op)                   # provisional -> final: one more row
        self.assertEqual(len(self._obs_rows()), n1 + 2)

    def test_observations_table_exists_in_fresh_store(self):
        # Schema migration check: an initialized store has the table, empty.
        conn = sqlite3.connect(os.path.join(self.tmp.name, "mandate.sqlite3"))
        try:
            n = conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            self.assertEqual(n, 0)  # setup did lifecycle ops but no executions yet
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
