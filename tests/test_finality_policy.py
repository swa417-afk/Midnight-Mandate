"""I09 local simulator regressions; not external rail qualification."""
import json
import tempfile
import unittest
from unittest.mock import patch

from midnight_mandate import evidence, execution
from midnight_mandate.adapter import FakeLedgerAdapter
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected
from midnight_mandate.observations import receipt_digest


class FinalityPolicyTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.app = MandateApp(root.name)
        self.addCleanup(self.app.close)
        d = self.app.create_mandate(owner='owner', agent='agent')['d_id']
        c = self.app.propose_service(d_id=d, provider='vendor', price=20)['commitment_id']
        self.op = self.app.authorize(d_id=d, commitment_id=c)['op_id']
        self.app.execute(op_id=self.op)
        self.aid = self.app.latest_attempt(self.op)

    def receipt(self):
        return json.loads(execution._load_attempt(self.app.conn, self.aid)['receipt_json'])

    def finalize(self):
        self.app.mine(blocks=2)
        self.app.reconcile(op_id=self.op)

    def assert_unsettled(self, code):
        before = self.app.state()['scopes']
        with self.assertRaises(Rejected) as ctx:
            self.app.settle(op_id=self.op)
        self.assertEqual(ctx.exception.code, code)
        self.assertEqual(self.app.state()['scopes'], before)
        self.assertEqual(self.app.state()['postings'], [])

    def test_provisional_then_final_with_auditable_policy_decision(self):
        self.assert_unsettled('NOT_FINAL')
        self.finalize()
        expected = receipt_digest(self.receipt())
        self.app.settle(op_id=self.op)
        raw, = self.app.conn.execute("SELECT payload_json FROM journal WHERE event_type='SETTLEMENT_ACCEPTED'").fetchone()
        record = json.loads(raw)
        decision = record['evidence_decision']
        policy = evidence.bound_policy(self.app.conn)
        for key in ('rail_id', 'environment', 'chain_instance', 'policy_id', 'finality_rule_id', 'minimum_depth'):
            self.assertEqual(decision[key], policy[key])
        self.assertEqual(decision['attempt_id'], self.aid)
        self.assertEqual(decision['receipt_sha256'], expected)
        self.assertGreaterEqual(decision['observed_depth'], decision['minimum_depth'])
        self.assertEqual(record['op_id'], self.op)

    def test_wrong_network_cannot_settle(self):
        self.finalize()
        record = self.receipt()
        record['locator']['chain_instance'] = 'other-network'
        self.app.conn.execute('UPDATE executions SET receipt_json=? WHERE attempt_id=?',
                              (json.dumps(record), self.aid))
        self.assert_unsettled('CHAIN_MISMATCH')

    def test_current_receipt_must_meet_pinned_depth(self):
        self.finalize()
        block = self.receipt()['block_height']
        with patch.object(FakeLedgerAdapter, 'height', return_value=block + 1):
            self.assert_unsettled('FINALITY_DEPTH_MISMATCH')

    def test_stale_provisional_record_not_corroborated_after_finality(self):
        stale = self.receipt()
        self.app.mine(blocks=2)
        with self.assertRaises(Rejected) as ctx:
            evidence.verify_observation(self.app.conn, self.aid, 'OBSERVED_PROVISIONAL', stale)
        self.assertEqual(ctx.exception.code, 'STALE_OR_UNCORROBORATED_EVIDENCE')
        self.assert_unsettled('NOT_FINAL')

    def test_existing_policy_cannot_be_rebound_to_different_environment(self):
        before = evidence.bound_policy(self.app.conn)
        from midnight_mandate.rail_config import RailProfile
        with self.assertRaises(Rejected) as ctx:
            evidence.bind(self.app.conn, self.app.adapter, RailProfile(environment='other-local'))
        self.assertEqual(ctx.exception.code, 'EVIDENCE_POLICY_CHANGED')
        self.assertEqual(evidence.bound_policy(self.app.conn), before)

    def test_pre_i09_store_pins_policy_on_same_profile(self):
        before = evidence.bound_policy(self.app.conn)
        self.app.conn.execute("DELETE FROM meta WHERE key='evidence_policy'")
        with self.assertRaises(Rejected) as ctx:
            evidence.bound_policy(self.app.conn)
        self.assertEqual(ctx.exception.code, 'NO_EVIDENCE_POLICY')
        evidence.bind(self.app.conn, self.app.adapter, self.app.rail_profile)
        self.assertEqual(evidence.bound_policy(self.app.conn), before)
        self.finalize()
        self.app.settle(op_id=self.op)
