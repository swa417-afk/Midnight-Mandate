"""Execution / adapter / reconcile tests for the Midnight Mandate reference app.

Each case notes the MM-VS id it exercises. These are tests of a SIMULATED rail
(fake persistent ledger); they do not qualify any Ledger 9 gate and do not
make the 46-case matrix complete (see README for the honest coverage list).
"""
import json
import shutil
import sys
import tempfile
import threading
import unittest
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from midnight_mandate import engine, execution, reconcile
from midnight_mandate.adapter import AdapterConflict, AdapterRejected
from midnight_mandate.app import MandateApp
from midnight_mandate.engine import Rejected
from midnight_mandate.execution import SimulatedCrash

ASSET = "SIMUSD"


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="mm-test-")
        self.app = MandateApp(self.dir)
        self.addCleanup(self._cleanup)
        m = self.app.create_mandate(owner="o", agent="a", fund_owner=100)
        self.d_id = m["d_id"]

    def _cleanup(self):
        self.app.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def new_op(self, price=20):
        c = self.app.propose_service(d_id=self.d_id, provider="v", price=price)
        return self.app.authorize(d_id=self.d_id, commitment_id=c["commitment_id"])["op_id"]

    def snap(self, scope="owner", sid="o"):
        return engine.accounting_snapshot(self.app.conn, scope, sid, ASSET, 0)

    def acd(self, **kw):
        s = self.snap()
        return tuple(s[k] for k in "ACRDO")

    def finalize(self, op_id):
        self.app.mine(blocks=2)
        return self.app.reconcile(op_id=op_id)

    def transfers(self):
        return [t for t in self.app.adapter.transfers() if t["state"] == "INCLUDED"]

    def assertClean(self):
        rep = reconcile.full_report(self.app.conn, self.app.adapter)
        self.assertTrue(rep["ok"], rep)


class TestLifecycle(Base):
    def test_golden_path_end_to_end(self):
        """MM-VS-01 (app level): authorize -> execute -> observe -> final -> settle."""
        op = self.new_op()
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))
        r = self.app.execute(op_id=op)
        self.assertEqual(r["status"], "OBSERVED_PROVISIONAL")
        with self.assertRaises(Rejected) as cx:  # provisional never settles
            self.app.settle(op_id=op)
        self.assertEqual(cx.exception.code, "NOT_FINAL")
        self.assertEqual(self.finalize(op)["status"], "OBSERVED_FINAL")
        self.app.settle(op_id=op)
        self.assertEqual(self.acd(), (20, 20, 0, 0, 0))
        self.assertEqual(self.app.adapter.balances(), {"o:SIMUSD": 80, "v:SIMUSD": 20})
        self.assertEqual(len(self.transfers()), 1)
        types = [e["type"] for e in self.app.state()["journal"]]
        for t in ("POLICY_REGISTERED", "MANDATE_ISSUED", "INTENT_AUTHORIZED", "EXECUTION_PREPARED",
                  "EXECUTION_DISPATCHED", "EXECUTION_OBSERVED", "SETTLEMENT_ACCEPTED"):
            self.assertIn(t, types)
        self.assertLess(types.index("EXECUTION_DISPATCHED"), types.index("EXECUTION_OBSERVED"))
        self.assertClean()

    def test_replayed_settle_adds_nothing(self):
        """MM-VS-41 (subset): duplicate settle after terminal state is a no-op."""
        op = self.new_op()
        self.app.execute(op_id=op)
        self.finalize(op)
        self.app.settle(op_id=op)
        before = self.app.conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
        self.app.settle(op_id=op)
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0], before)
        self.assertEqual(self.acd(), (20, 20, 0, 0, 0))
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM financial_postings").fetchone()[0], 1)


class TestUnknownOutcomes(Base):
    def test_dropped_response_reconciles_to_exactly_one_transfer(self):
        """MM-VS-21: adapter applies the transfer, response is lost."""
        op = self.new_op()
        self.app.inject_fault(name="drop_response")
        self.assertEqual(self.app.execute(op_id=op)["status"], "UNKNOWN")
        self.assertEqual(len(self.transfers()), 1)           # effect exists
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))     # exposure retained
        with self.assertRaises(Rejected) as cx:               # cannot cancel a possible effect
            self.app.cancel(op_id=op)
        self.assertEqual(cx.exception.code, "POSSIBLE_EFFECT")
        with self.assertRaises(Rejected) as cx:               # no blind second dispatch
            self.app.execute(op_id=op)
        self.assertEqual(cx.exception.code, "ATTEMPT_ACTIVE")
        self.assertEqual(self.app.reconcile(op_id=op)["status"], "OBSERVED_PROVISIONAL")
        self.finalize(op)
        self.app.settle(op_id=op)
        self.assertEqual(len(self.transfers()), 1)
        self.assertEqual(self.acd(), (20, 20, 0, 0, 0))
        self.assertClean()

    def test_timeout_before_send_then_fenced_retry(self):
        """MM-VS-22/23: no observation stays UNKNOWN; fence proves no effect; retry => one transfer."""
        op = self.new_op()
        self.app.inject_fault(name="timeout_before")
        self.assertEqual(self.app.execute(op_id=op)["status"], "UNKNOWN")
        self.assertEqual(len(self.transfers()), 0)
        self.assertFalse(self.app.reconcile(op_id=op)["changed"])       # no knowledge != no effect
        with self.assertRaises(Rejected):
            self.app.cancel(op_id=op)
        with self.assertRaises(Rejected):
            self.app.execute(op_id=op)
        self.assertEqual(self.app.resolve_no_effect(op_id=op)["status"], "FAILED_NO_EFFECT")
        old_key = "idem:%s:1" % op
        stored = json.loads(execution._load_attempt(self.app.conn, self.app.latest_attempt(op))["request_json"])
        with self.assertRaises(AdapterRejected):                          # stale attempt can never run
            self.app.adapter.submit(old_key, stored)                      # exact bound request, fenced
        with self.assertRaises(AdapterConflict):                          # tampered binding never runs
            self.app.adapter.submit(old_key, {**stored, "amount": stored["amount"] + 1})
        self.app.execute(op_id=op)                                        # attempt 2, new key
        self.finalize(op)
        self.app.settle(op_id=op)
        self.assertEqual(len(self.transfers()), 1)
        self.assertEqual(self.acd(), (20, 20, 0, 0, 0))                   # A not doubled
        self.assertClean()

    def test_crash_after_dispatch_marker_is_not_resent(self):
        """MM-VS-20: marker committed, process dies before the call."""
        op = self.new_op()
        with self.assertRaises(SimulatedCrash):
            self.app.execute(op_id=op, crash="after_marker")
        aid = self.app.latest_attempt(op)
        self.assertEqual(execution.attempt_status(self.app.conn, aid), "DISPATCHING")
        r = execution.dispatch_execution(self.app.conn, self.app.adapter, now=self.app.clock.now(), attempt_id=aid)
        self.assertFalse(r["sent"])                                       # restart never blindly resends
        self.assertEqual(len(self.transfers()), 0)
        self.assertEqual(self.app.reconcile(op_id=op)["status"], "UNKNOWN")
        self.assertEqual(self.app.resolve_no_effect(op_id=op)["status"], "FAILED_NO_EFFECT")
        self.app.execute(op_id=op)
        self.assertEqual(len(self.transfers()), 1)

    def test_crash_after_adapter_applied_recovers_by_reconcile(self):
        """Coordinator dies after the adapter applied the transfer, before recording it."""
        op = self.new_op()
        with self.assertRaises(SimulatedCrash):
            self.app.execute(op_id=op, crash="after_adapter")
        self.assertEqual(len(self.transfers()), 1)
        self.assertEqual(execution.attempt_status(self.app.conn, self.app.latest_attempt(op)), "DISPATCHING")
        self.assertEqual(self.app.reconcile(op_id=op)["status"], "OBSERVED_PROVISIONAL")
        self.finalize(op)
        self.app.settle(op_id=op)
        self.assertEqual(len(self.transfers()), 1)
        self.assertClean()

    def test_insufficient_funds_is_definite_no_effect(self):
        op = self.new_op(price=20)
        self.app.adapter.fund("o", ASSET, 0)
        # drain the owner so the adapter must refuse
        c = self.app.adapter._conn()
        c.execute("UPDATE accounts SET balance=5 WHERE name='o'")
        c.close()
        self.assertEqual(self.app.execute(op_id=op)["status"], "FAILED_NO_EFFECT")
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))     # exposure still held until resolved
        self.app.cancel(op_id=op)                             # provably void => cancel allowed
        self.assertEqual(self.acd(), (20, 0, 0, 0, 0))        # A stays consumed
        self.assertClean()

    def test_expiry_with_unknown_attempt_then_late_settlement(self):
        """MM-VS-13 + 21: deadline passes while outcome unknown -> Disputed; evidence later settles."""
        op = self.new_op()
        self.app.inject_fault(name="drop_response")
        self.app.execute(op_id=op)
        self.app.advance_clock(seconds=30)                   # past payment deadline (25)
        self.app.expire(op_id=op)
        self.assertEqual(self.acd(), (20, 0, 0, 20, 20))
        self.app.mine(blocks=2)
        self.assertEqual(self.app.reconcile(op_id=op)["status"], "OBSERVED_FINAL")
        self.app.settle(op_id=op)
        self.assertEqual(self.acd(), (20, 20, 0, 0, 0))
        self.assertClean()


class TestAdapterContract(Base):
    def test_same_key_dedup_and_conflict(self):
        """MM-VS-24."""
        from midnight_mandate.adapter import FakeLedgerAdapter
        a = FakeLedgerAdapter(os.path.join(self.dir,"unqualified-test.sqlite3"))
        a.fund("o",ASSET,100)
        req = {"op_id": "x", "from": "o", "to": "v", "amount": 10, "asset": ASSET}
        r1 = a.submit("k1", req)
        r2 = a.submit("k1", req)
        self.assertEqual(r1["locator"], r2["locator"])
        self.assertEqual(len([t for t in a.transfers() if t["key"] == "k1"]), 1)
        with self.assertRaises(AdapterConflict):
            a.submit("k1", dict(req, amount=11))
        self.assertEqual(a.balances()["o:SIMUSD"], 90)

    def test_provisional_reorg_blocks_settlement_and_retains_exposure(self):
        """MM-VS-28."""
        op = self.new_op()
        self.app.execute(op_id=op)
        self.assertTrue(self.app.adapter.reorg("idem:%s:1" % op))
        self.assertEqual(self.app.adapter.balances().get("o:SIMUSD"), 100)   # effect reverted on rail
        self.assertEqual(self.app.reconcile(op_id=op)["status"], "UNKNOWN")
        with self.assertRaises(Rejected):
            self.app.settle(op_id=op)
        with self.assertRaises(Rejected):
            self.app.cancel(op_id=op)                         # orphaned != void: still held
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM financial_postings").fetchone()[0], 0)


class TestReceiptValidation(Base):
    def _final(self):
        op = self.new_op()
        self.app.execute(op_id=op)
        self.finalize(op)
        return op, self.app.latest_attempt(op)

    def _patch_receipt(self, aid, **changes):
        c = self.app.conn
        rc = json.loads(c.execute("SELECT receipt_json FROM executions WHERE attempt_id=?", (aid,)).fetchone()[0])
        rc.update(changes)
        c.execute("UPDATE executions SET receipt_json=? WHERE attempt_id=?", (json.dumps(rc), aid))

    def test_bad_receipts_rejected_without_mutation(self):
        """MM-VS-25/27: underpayment, wrong asset, wrong recipient, foreign operation, not-final."""
        op, aid = self._final()
        for patch, code in ((dict(principal=18), "PRINCIPAL_MISMATCH"),
                            (dict(asset="OTHER"), "ASSET_MISMATCH"),
                            (dict(to="mallory"), "RECIPIENT_MISMATCH"),
                            (dict(op_ref="op-999"), "BINDING_MISMATCH"),
                            (dict(finality_status="PROVISIONAL"), "NOT_FINAL")):
            good = self.app.conn.execute("SELECT receipt_json FROM executions WHERE attempt_id=?", (aid,)).fetchone()[0]
            self._patch_receipt(aid, **patch)
            before = (self.acd(), self.app.conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0])
            with self.assertRaises(Rejected) as cx:
                self.app.settle(op_id=op)
            self.assertEqual(cx.exception.code, code)
            self.assertEqual(before, (self.acd(), self.app.conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]))
            self.app.conn.execute("UPDATE executions SET receipt_json=? WHERE attempt_id=?", (good, aid))
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))     # C never moved

    def test_locator_cannot_settle_two_operations(self):
        """MM-VS-26: same native locator reused for another operation."""
        op1, aid1 = self._final()
        self.app.settle(op_id=op1)
        op2 = self.new_op()
        self.app.execute(op_id=op2)
        aid2 = self.app.latest_attempt(op2)
        rc = json.loads(self.app.conn.execute("SELECT receipt_json FROM executions WHERE attempt_id=?",
                                              (aid1,)).fetchone()[0])
        rc["op_ref"] = op2
        self.app.conn.execute("UPDATE executions SET status='OBSERVED_FINAL', receipt_json=? WHERE attempt_id=?",
                              (json.dumps(rc), aid2))
        with self.assertRaises(Rejected) as cx:
            self.app.settle(op_id=op2)
        self.assertEqual(cx.exception.code, "LOCATOR_REUSED")
        self.assertEqual(self.acd(), (40, 20, 20, 0, 20))    # op2 still only reserved


class TestAuthority(Base):
    def test_revoked_before_dispatch_refuses_dispatch_keeps_exposure(self):
        """MM-VS-14."""
        op = self.new_op()
        self.app.revoke(d_id=self.d_id)
        with self.assertRaises(Rejected) as cx:
            self.app.execute(op_id=op)
        self.assertEqual(cx.exception.code, "REVOKED")
        self.assertEqual(len(self.transfers()), 0)
        self.assertEqual(self.acd(), (20, 0, 20, 0, 20))
        self.app.cancel(op_id=op)                             # never dispatched -> cancellable
        self.assertEqual(self.acd(), (20, 0, 0, 0, 0))

    def test_prepared_not_dispatched_can_be_cancelled(self):
        """MM-VS-32 (with an outbox item): cancel voids the prepared attempt."""
        op = self.new_op()
        execution.prepare_execution(self.app.conn, now=self.app.clock.now(), op_id=op,
                                    command={"cmd": "prepare", "op_id": op, "n": 1})
        self.app.cancel(op_id=op)
        self.assertEqual(execution.attempt_status(self.app.conn, self.app.latest_attempt(op)), "CANCELLED")
        self.assertEqual(self.acd(), (20, 0, 0, 0, 0))
        self.assertEqual(len(self.transfers()), 0)

    def test_budget_cannot_be_exceeded_across_operations(self):
        self.new_op(price=60)
        c = self.app.propose_service(d_id=self.d_id, provider="v", price=50)
        with self.assertRaises(Rejected) as cx:
            self.app.authorize(d_id=self.d_id, commitment_id=c["commitment_id"])
        self.assertEqual(cx.exception.code, "OVER_BUDGET")
        self.assertEqual(self.acd(), (60, 0, 60, 0, 60))

    def test_concurrent_execute_sends_once(self):
        op = self.new_op()
        out, barrier = [], threading.Barrier(2)

        def worker():
            app = MandateApp(self.dir)
            try:
                barrier.wait()
                out.append(app.execute(op_id=op)["status"])
            except Rejected as e:
                out.append(e.code)
            finally:
                app.close()
        ts = [threading.Thread(target=worker) for _ in range(2)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(self.transfers()), 1, out)
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM executions").fetchone()[0], 1)
        self.assertClean()


class TestIntegrity(Base):
    def _run_one(self):
        op = self.new_op()
        self.app.execute(op_id=op)
        self.finalize(op)
        self.app.settle(op_id=op)

    def test_journal_payload_tamper_detected(self):
        """MM-VS-38 (payload edit)."""
        self._run_one()
        self.assertTrue(reconcile.verify_journal(self.app.conn)["ok"])
        self.app.conn.execute("UPDATE journal SET payload_json = replace(payload_json,'20','2000') "
                              "WHERE event_type='INTENT_AUTHORIZED'")
        rep = reconcile.verify_journal(self.app.conn)
        self.assertFalse(rep["ok"])
        self.assertTrue(any("digest mismatch" in p for p in rep["problems"]))

    def test_counter_tamper_detected_by_independent_rebuild(self):
        """MM-VS-39."""
        self._run_one()
        self.assertTrue(reconcile.rebuild_accounting(self.app.conn)["ok"])
        self.app.conn.execute("UPDATE accounting SET c_val = c_val + 5 WHERE scope_type='owner'")
        rep = reconcile.rebuild_accounting(self.app.conn)
        self.assertFalse(rep["ok"])

    def test_truncation_needs_an_external_head(self):
        """MM-VS-38 (truncation): the chain stays self-consistent, so only a head
        preserved outside the database exposes it."""
        self._run_one()
        head = reconcile.verify_journal(self.app.conn)["head"]
        last = self.app.conn.execute("SELECT MAX(seq) FROM journal").fetchone()[0]
        self.app.conn.execute("DELETE FROM journal WHERE seq=?", (last,))
        rep = reconcile.verify_journal(self.app.conn)
        self.assertTrue(rep["ok"])
        self.assertNotEqual(rep["head"], head)

    def test_duplicate_adapter_effect_detected(self):
        op = self.new_op()
        self.app.execute(op_id=op)
        # Deliberate violation of the trusted-rail boundary, for detection testing only.
        self.app.adapter._submit_unqualified_fixture("rogue-key", {"op_id": op, "from": "o", "to": "v", "amount": 20, "asset": ASSET})
        rep = reconcile.check_effects(self.app.conn, self.app.adapter)
        self.assertFalse(rep["ok"])


if __name__ == "__main__":
    unittest.main()
