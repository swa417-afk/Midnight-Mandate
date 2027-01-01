"""Test-only, local SQLite/fake-ledger cached-command boundary regressions."""
import inspect
import json
import queue
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from midnight_mandate import engine, execution, recovery
from midnight_mandate.adapter import FakeLedgerAdapter
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected


class CachedCommandRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = MandateApp(self.tmp.name)
        self.addCleanup(self.app.close)
        self.now = self.app.clock.now()

    def new_op(self, label):
        d = self.app.create_mandate(owner=label, agent='agent')['d_id']
        c = self.app.propose_service(d_id=d, provider='vendor', price=20)['commitment_id']
        return self.app.authorize(d_id=d, commitment_id=c)['op_id']

    def prepare(self, op):
        return execution.prepare_execution(self.app.conn, now=self.now, op_id=op,
                   command={'cmd': 'cache-race-prepare', 'op': op})['attempt_id']

    def snapshot(self):
        tables = ('executions', 'reservations', 'accounting', 'financial_postings',
                  'recovery_freezes', 'journal', 'commands')
        return tuple(self.app.conn.execute('SELECT * FROM ' + t + ' ORDER BY rowid').fetchall()
                     for t in tables), self.app.adapter.transfers()

    def assert_rejected(self, code, fn):
        with self.assertRaises(Rejected) as caught:
            fn()
        self.assertEqual(caught.exception.code, code)

    def test_stale_reader_inner_cache_hit_and_freeze_orderings(self):
        # Each iteration uses distinct operations and two worker-owned SQLite connections.
        for ordering in ('freeze_before_effect', 'effect_before_freeze'):
            with self.subTest(ordering=ordering):
                op = self.new_op(ordering)
                aid = self.prepare(op)
                loaded, release_loser = threading.Event(), threading.Event()
                handoff, release_winner = threading.Event(), threading.Event()
                ready_loser, ready_winner = threading.Event(), threading.Event()
                results = queue.Queue()
                submit_threads, lines = [], []
                real_load = execution._load_attempt
                real_submit = FakeLedgerAdapter.submit
                src, start = inspect.getsourcelines(execution.dispatch_execution)
                branch_line = start + next(i for i, line in enumerate(src)
                    if '"status": attempt_status(conn, attempt_id), "sent": False}' in line)
                cache_src, cache_start = inspect.getsourcelines(engine.run_command)
                cache_line = cache_start + next(i for i, line in enumerate(cache_src)
                    if 'return json.loads(row[0])' in line)

                def load(conn, attempt_id):
                    result = real_load(conn, attempt_id)
                    if threading.current_thread().name == 'loser' and not loaded.is_set():
                        self.assertEqual(result['status'], 'PREPARED')
                        loaded.set()
                        if not release_loser.wait(10):
                            raise TimeoutError('loser release')
                    return result

                def submit(adapter, key, request):
                    submit_threads.append(threading.current_thread().name)
                    if ordering == 'effect_before_freeze':
                        result = real_submit(adapter, key, request)
                    handoff.set()
                    if not release_winner.wait(10):
                        raise TimeoutError('winner release')
                    if ordering == 'freeze_before_effect':
                        return real_submit(adapter, key, request)
                    return result

                def trace(frame, event, arg):
                    if event == 'line' and frame.f_code in (execution.dispatch_execution.__code__, engine.run_command.__code__):
                        lines.append((frame.f_code.co_name, frame.f_lineno))
                    return trace

                def worker(name, ready):
                    app = None
                    try:
                        app = MandateApp(self.tmp.name)
                        ready.set()
                        if name == 'loser':
                            sys.settrace(trace)
                        result = execution.dispatch_execution(app.conn, app.adapter, now=self.now, attempt_id=aid)
                        results.put((name, result, None))
                    except BaseException as exc:
                        results.put((name, None, repr(exc)))
                    finally:
                        sys.settrace(None)
                        if app is not None:
                            app.close()

                loser = threading.Thread(target=worker, args=('loser', ready_loser), name='loser')
                winner = threading.Thread(target=worker, args=('winner', ready_winner), name='winner')
                try:
                    with patch.object(execution, '_load_attempt', side_effect=load), patch.object(FakeLedgerAdapter, 'submit', autospec=True, side_effect=submit):
                        loser.start()
                        self.assertTrue(ready_loser.wait(10))
                        self.assertTrue(loaded.wait(10))
                        winner.start()
                        self.assertTrue(ready_winner.wait(10))
                        self.assertTrue(handoff.wait(10))
                        self.assertEqual(len(self.app.adapter.transfers()), int(ordering == 'effect_before_freeze'))
                        self.assertTrue(recovery._freeze(self.app.conn, self.now, op)['ok'])
                        before_loser = self.snapshot()
                        release_loser.set()
                        name, replay, error = results.get(timeout=10)
                        self.assertEqual((name, error), ('loser', None))
                        self.assertEqual((replay['sent'], replay['status']), (False, 'DISPATCHING'))
                        self.assertIn(('run_command', cache_line), lines)
                        self.assertIn(('dispatch_execution', branch_line), lines)
                        self.assertEqual(self.snapshot(), before_loser)
                        self.assertEqual(submit_threads, ['winner'])
                        release_winner.set()
                        name, outcome, error = results.get(timeout=10)
                        self.assertEqual((name, error), ('winner', None))
                        if ordering == 'freeze_before_effect':
                            self.assertEqual((outcome['sent'], outcome['reason']), (False, 'RECOVERY_FROZEN'))
                        else:
                            self.assertTrue(outcome['sent'])
                finally:
                    release_loser.set(); release_winner.set()
                    if loser.ident is not None: loser.join(15)
                    if winner.ident is not None: winner.join(15)
                self.assertFalse(loser.is_alive()); self.assertFalse(winner.is_alive())
                self.assertEqual(len(self.app.adapter.transfers()), int(ordering == 'effect_before_freeze'))
                self.assertEqual(self.app._attempts(op), 1)
                self.assertEqual(self.app.conn.execute('SELECT r_val+d_val FROM accounting WHERE scope_id IN (?, (SELECT d_id FROM reservations WHERE op_id=?), (SELECT policy_commit FROM mandates WHERE d_id=(SELECT d_id FROM reservations WHERE op_id=?)))', (ordering, op, op)).fetchall(), [(20,), (20,), (20,)])
                for command, event in (({'cmd':'dispatch', 'attempt_id':aid}, 'EXECUTION_DISPATCHED'), ({'cmd':'recovery_freeze','op_id':op}, 'RECOVERY_FREEZE')):
                    digest = engine._command_digest(command)
                    self.assertEqual(self.app.conn.execute('SELECT count(*) FROM commands WHERE command_digest=?', (digest,)).fetchone()[0], 1)
                    self.assertEqual(self.app.conn.execute('SELECT count(*) FROM journal WHERE command_digest=? AND event_type=?', (digest, event)).fetchone()[0], 1)
                self.assertTrue(self.app.state()['verification']['ok'])

    def terminal_action(self, kind, op, aid, command):
        if kind == 'settle':
            return execution.settle_from_attempt(self.app.conn, now=self.now, attempt_id=aid, command=command)
        return engine.cancel_intent(self.app.conn, now=self.now, op_id=op, asset='SIMUSD', command=command)

    def eligible(self, kind, label):
        op = self.new_op(label)
        if kind == 'settle':
            self.app.execute(op_id=op)
            self.app.mine(blocks=2)
            self.assertEqual(self.app.reconcile(op_id=op)['status'], 'OBSERVED_FINAL')
            aid = self.app.latest_attempt(op)
        else:
            aid = self.prepare(op)
        return op, aid

    def test_terminal_exact_replay_and_fresh_frozen_independent_fixtures(self):
        for kind in ('settle', 'cancel'):
            with self.subTest(kind=kind):
                op, aid = self.eligible(kind, 'terminal-' + kind)
                command = {'cmd': 'terminal-' + kind, 'op': op}
                digest = engine._command_digest(command)
                transfers_before = len(self.app.adapter.transfers())
                with patch.object(FakeLedgerAdapter, 'submit', autospec=True) as submit, patch.object(FakeLedgerAdapter, 'fence', autospec=True) as fence:
                    result = self.terminal_action(kind, op, aid, command)
                    self.assertTrue(result['ok'])
                    after = self.snapshot()
                    self.assertEqual(self.terminal_action(kind, op, aid, command), result)
                    self.assertEqual(self.snapshot(), after)
                    self.assert_rejected('NO_OUTSTANDING_EXPOSURE', lambda: recovery._freeze(self.app.conn, self.now, op))
                    self.assertEqual(self.snapshot(), after)
                    submit.assert_not_called(); fence.assert_not_called()
                self.assertEqual(len(self.app.adapter.transfers()), transfers_before)
                self.assertEqual(self.app._attempts(op), 1)
                self.assertEqual(self.app.conn.execute('SELECT status FROM reservations WHERE op_id=?', (op,)).fetchone()[0], 'ResolvedSettled' if kind == 'settle' else 'ResolvedCancelled')
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings WHERE op_id=?', (op,)).fetchone()[0], int(kind == 'settle'))
                cached = self.app.conn.execute('SELECT result_json FROM commands WHERE command_digest=?', (digest,)).fetchall()
                self.assertEqual(len(cached), 1)
                self.assertEqual(json.loads(cached[0][0]), result)
                event = 'SETTLEMENT_ACCEPTED' if kind == 'settle' else 'CANCELLATION_ACCEPTED'
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM journal WHERE command_digest=? AND event_digest=? AND event_type=?', (digest, result['event_digest'], event)).fetchone()[0], 1)
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes WHERE op_id=?', (op,)).fetchone()[0], 0)
                refs = self.app.conn.execute('SELECT owner_ns, policy_commit, d_id FROM mandates WHERE d_id=(SELECT d_id FROM reservations WHERE op_id=?)', (op,)).fetchone()
                accounting = self.app.conn.execute('SELECT c_val,r_val,d_val FROM accounting WHERE scope_id IN (?,?,?)', refs).fetchall()
                self.assertEqual(accounting, [(20 if kind == 'settle' else 0, 0, 0)] * 3)

                frozen, frozen_aid = self.eligible(kind, 'frozen-' + kind)
                # Independently eligible unfrozen control proves this is not merely BAD_STATE.
                control, control_aid = self.eligible(kind, 'control-' + kind)
                fresh = {'cmd': 'fresh-' + kind, 'op': frozen}
                self.assertTrue(recovery._freeze(self.app.conn, self.now, frozen)['ok'])
                before = self.snapshot()
                with patch.object(FakeLedgerAdapter, 'submit', autospec=True) as submit, patch.object(FakeLedgerAdapter, 'fence', autospec=True) as fence:
                    self.assert_rejected('RECOVERY_FROZEN', lambda: self.terminal_action(kind, frozen, frozen_aid, fresh))
                    submit.assert_not_called(); fence.assert_not_called()
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.app._attempts(frozen), 1)
                self.assertEqual(execution.attempt_status(self.app.conn, frozen_aid), 'OBSERVED_FINAL' if kind == 'settle' else 'PREPARED')
                self.assertEqual(self.app.conn.execute('SELECT status FROM reservations WHERE op_id=?', (frozen,)).fetchone()[0], 'AuthorizedReserved')
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings WHERE op_id=?', (frozen,)).fetchone()[0], 0)
                refs = self.app.conn.execute('SELECT owner_ns, policy_commit, d_id FROM mandates WHERE d_id=(SELECT d_id FROM reservations WHERE op_id=?)', (frozen,)).fetchone()
                self.assertEqual(self.app.conn.execute('SELECT c_val,r_val,d_val FROM accounting WHERE scope_id IN (?,?,?)', refs).fetchall(), [(0, 20, 0)] * 3)
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM commands WHERE command_digest=?', (engine._command_digest(fresh),)).fetchone()[0], 0)
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM journal WHERE command_digest=?', (engine._command_digest(fresh),)).fetchone()[0], 0)
                self.assertTrue(self.terminal_action(kind, control, control_aid, {'cmd':'control-'+kind, 'op':control})['ok'])
                self.assertEqual(self.app.conn.execute('SELECT status FROM reservations WHERE op_id=?', (control,)).fetchone()[0], 'ResolvedSettled' if kind == 'settle' else 'ResolvedCancelled')
                self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings WHERE op_id=?', (control,)).fetchone()[0], int(kind == 'settle'))
                refs = self.app.conn.execute('SELECT owner_ns, policy_commit, d_id FROM mandates WHERE d_id=(SELECT d_id FROM reservations WHERE op_id=?)', (control,)).fetchone()
                self.assertEqual(self.app.conn.execute('SELECT c_val,r_val,d_val FROM accounting WHERE scope_id IN (?,?,?)', refs).fetchall(), [(20 if kind == 'settle' else 0, 0, 0)] * 3)
                self.assertTrue(self.app.state()['verification']['ok'])
