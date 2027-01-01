"""I07: hold unresolved local-simulator exposure by default."""
from concurrent.futures import ThreadPoolExecutor
import tempfile
import threading
import unittest
from unittest.mock import patch

from midnight_mandate import execution, store
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected


class HoldTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = root.name
        self.app = MandateApp(self.path)
        self.addCleanup(lambda: self.app.close())
        mandate = self.app.create_mandate(owner='owner', agent='agent')
        deal = self.app.propose_service(d_id=mandate['d_id'], provider='vendor', price=20)
        self.op = self.app.authorize(d_id=mandate['d_id'], commitment_id=deal['commitment_id'])['op_id']

    def assert_hold(self, reserved, disputed):
        aid = self.app.latest_attempt(self.op)
        now = self.app.clock.now()
        with patch.object(self.app.adapter, 'submit') as send:
            self.assertFalse(execution.dispatch_execution(self.app.conn, self.app.adapter,
                             now=now, attempt_id=aid)['sent'])
            with self.assertRaises(Rejected) as ctx:
                self.app.execute(op_id=self.op)
            self.assertIn(ctx.exception.code, ('ATTEMPT_ACTIVE', 'BAD_STATE'))
            send.assert_not_called()
        with self.assertRaises(Rejected) as ctx:
            self.app.cancel(op_id=self.op)
        self.assertEqual(ctx.exception.code, 'POSSIBLE_EFFECT')
        self.assertEqual(self.app.conn.execute('SELECT COUNT(*) FROM executions').fetchone()[0], 1)
        for r in self.app.state()['scopes']:
            self.assertEqual((r['A'], r['C'], r['R'], r['D'], r['O']), (20, 0, reserved, disputed, 20))

    def test_timeout_empty_lookup_and_outage_across_reopen(self):
        self.app.inject_fault(name='timeout_before')
        self.assertEqual(self.app.execute(op_id=self.op)['status'], 'UNKNOWN')
        self.app.close()
        self.app = MandateApp(self.path)
        self.assertEqual(self.app.reconcile(op_id=self.op)['status'], 'UNKNOWN')
        with patch.object(self.app.adapter, 'query', side_effect=ConnectionError):
            self.assertEqual(self.app.reconcile(op_id=self.op)['status'], 'UNKNOWN')
        with patch.object(self.app.adapter, 'fence', return_value=None):
            self.assertEqual(self.app.resolve_no_effect(op_id=self.op)['status'], 'UNKNOWN')
        self.assert_hold(20, 0)
        self.app.advance_clock(seconds=30)
        self.app.expire(op_id=self.op)
        self.assert_hold(0, 20)
        self.assertEqual(self.app.adapter.transfers(), [])

    def test_submit_outage_holds_without_automatic_fence(self):
        with patch.object(self.app.adapter, 'submit', side_effect=ConnectionError), \
             patch.object(self.app.adapter, 'fence') as fence:
            self.assertEqual(self.app.execute(op_id=self.op)['status'], 'UNKNOWN')
            fence.assert_not_called()
        self.assert_hold(20, 0)

    def test_lookup_outage_preserves_provisional_receipt(self):
        self.assertEqual(self.app.execute(op_id=self.op)['status'], 'OBSERVED_PROVISIONAL')
        aid = self.app.latest_attempt(self.op)
        before = execution._load_attempt(self.app.conn, aid)
        with patch.object(self.app.adapter, 'query', side_effect=TimeoutError):
            self.assertFalse(self.app.reconcile(op_id=self.op)['changed'])
        self.assertEqual(execution._load_attempt(self.app.conn, aid), before)
        self.assert_hold(20, 0)

    def test_concurrent_marker_replay_does_not_call_adapter_twice(self):
        now = self.app.clock.now()
        aid = execution.prepare_execution(self.app.conn, now=now, op_id=self.op,
                                          command={'cmd': 'test-prepare'})['attempt_id']
        db = self.app.conn.execute('PRAGMA database_list').fetchone()[2]
        first_load, real_load = threading.Barrier(2), execution._load_attempt
        local = threading.local()

        def load(conn, attempt):
            row = real_load(conn, attempt)
            if not getattr(local, 'seen', False):
                local.seen = True
                first_load.wait(timeout=5)
            return row

        def dispatch():
            conn = store.connect(db)
            try:
                return execution.dispatch_execution(conn, self.app.adapter, now=now, attempt_id=aid)
            finally:
                conn.close()

        with patch.object(execution, '_load_attempt', side_effect=load), \
             patch.object(self.app.adapter, 'submit', wraps=self.app.adapter.submit) as send, \
             ThreadPoolExecutor(2) as pool:
            one, two = pool.submit(dispatch), pool.submit(dispatch)
            self.assertEqual(sorted([one.result(10)['sent'], two.result(10)['sent']]), [False, True])
            self.assertEqual(send.call_count, 1)
        self.assertEqual(len(self.app.adapter.transfers()), 1)
