"""I08 ordering checks for the local simulator, not an external rail."""
import tempfile
import unittest
from unittest.mock import patch

from midnight_mandate import engine, execution
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected


class RevocationBoundary(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = root.name
        self.app = MandateApp(self.path)
        self.addCleanup(self.app.close)
        self.peer = MandateApp(self.path)
        self.addCleanup(self.peer.close)
        self.mandate = self.app.create_mandate(owner='owner', agent='agent')['d_id']
        deal = self.app.propose_service(d_id=self.mandate, provider='vendor', price=20)
        self.op = self.app.authorize(d_id=self.mandate, commitment_id=deal['commitment_id'])['op_id']

    def prepare(self):
        return execution.prepare_execution(self.app.conn, now=self.app.clock.now(),
            op_id=self.op, command={'cmd':'prepare-i08'})['attempt_id']

    def dispatch(self, aid):
        return execution.dispatch_execution(self.app.conn, self.app.adapter,
                                             now=self.app.clock.now(), attempt_id=aid)

    def test_revocation_before_marker_leaves_prepared_attempt_unsent(self):
        aid = self.prepare()
        self.peer.revoke(d_id=self.mandate)
        with patch.object(self.app.adapter, 'submit') as submit:
            with self.assertRaises(Rejected) as ctx:
                self.dispatch(aid)
            self.assertEqual(ctx.exception.code, 'REVOKED')
            submit.assert_not_called()
        self.assertEqual(execution.attempt_status(self.app.conn, aid), 'PREPARED')

    def test_revocation_after_marker_before_handoff_holds_without_call(self):
        aid = self.prepare()
        run = engine.run_command

        def revoke_after_commit(conn, now, command, event_type, body):
            result = run(conn, now, command, event_type, body)
            if event_type == 'EXECUTION_DISPATCHED':
                self.peer.revoke(d_id=self.mandate)
            return result

        with patch.object(engine, 'run_command', side_effect=revoke_after_commit), \
             patch.object(self.app.adapter, 'submit') as submit:
            result = self.dispatch(aid)
            self.assertEqual((result['sent'], result['reason'], result['status']),
                             (False, 'REVOKED', 'DISPATCHING'))
            submit.assert_not_called()
        with self.assertRaises(Rejected) as ctx:
            self.app.cancel(op_id=self.op)
        self.assertEqual(ctx.exception.code, 'POSSIBLE_EFFECT')
        self.assertEqual(self.app.reconcile(op_id=self.op)['status'], 'UNKNOWN')
        self.assertEqual(self.app.resolve_no_effect(op_id=self.op)['status'], 'FAILED_NO_EFFECT')
        self.assertEqual(self.app.adapter.transfers(), [])

    def test_effect_before_revocation_still_reconciles_and_settles(self):
        self.app.inject_fault(name='drop_response')
        self.assertEqual(self.app.execute(op_id=self.op)['status'], 'UNKNOWN')
        self.peer.revoke(d_id=self.mandate)
        with self.assertRaises(Rejected) as ctx:
            self.app.execute(op_id=self.op)
        self.assertEqual(ctx.exception.code, 'REVOKED')
        self.assertEqual(self.app.reconcile(op_id=self.op)['status'], 'OBSERVED_PROVISIONAL')
        self.app.mine(blocks=2)
        self.assertEqual(self.app.reconcile(op_id=self.op)['status'], 'OBSERVED_FINAL')
        self.app.settle(op_id=self.op)
        state = self.app.state()
        self.assertEqual(len(self.app.adapter.transfers()), 1)
        self.assertEqual(len(state['postings']), 1)
        for row in state['scopes']:
            self.assertEqual((row['A'], row['C'], row['O']), (20, 20, 0))
