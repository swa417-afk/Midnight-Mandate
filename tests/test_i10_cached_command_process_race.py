"""Spawned-process regression for the stale PREPARED dispatch reader.

Only test hooks are patched, in each child process. Both orderings use the real
local simulator, coordinator transactions, command cache, and independent stores.
"""
import inspect
import json
import multiprocessing as mp
import os
import queue
import sys
import tempfile
import traceback
import unittest
from unittest.mock import patch

from midnight_mandate import engine, execution, recovery
from midnight_mandate.adapter import FakeLedgerAdapter
from midnight_mandate.app import MandateApp

TIMEOUT = 20


def _line(function, text):
    source, start = inspect.getsourcelines(function)
    matches = [start + i for i, line in enumerate(source) if text in line]
    if len(matches) != 1:
        raise AssertionError((function.__name__, text, matches))
    return matches[0]


def _dispatch_worker(path, now, aid, role, ordering, ready, point, release, out):
    """Each spawn opens a fresh coordinator connection and simulator client."""
    app = None
    calls = []
    trace_events = []
    try:
        app = MandateApp(path)
        real_load = execution._load_attempt
        real_submit = FakeLedgerAdapter.submit
        first_load = True
        cache_line = _line(engine.run_command, 'return json.loads(row[0])')
        outer_line = _line(execution.dispatch_execution, '"status": a["status"], "sent": False}')
        inner_line = _line(execution.dispatch_execution,
                           '"status": attempt_status(conn, attempt_id), "sent": False}')

        def load(conn, attempt_id):
            nonlocal first_load
            result = real_load(conn, attempt_id)
            if role == 'loser' and first_load:
                first_load = False
                if result['status'] != 'PREPARED' or conn.in_transaction:
                    raise AssertionError(('stale-read boundary', result['status'], conn.in_transaction))
                point.set()
                if not release.wait(TIMEOUT):
                    raise TimeoutError('release stale PREPARED reader')
            return result

        def submit(adapter, key, request):
            calls.append((role, os.getpid()))
            if role == 'loser':
                raise AssertionError('stale reader must not invoke submit')
            # Freeze-first pauses immediately before the real handoff; effect-first
            # pauses after the real submit has committed and released its lock.
            result = real_submit(adapter, key, request) if ordering == 'effect_first' else None
            point.set()
            if not release.wait(TIMEOUT):
                raise TimeoutError('release simulator handoff')
            return real_submit(adapter, key, request) if ordering == 'freeze_first' else result

        def trace(frame, event, arg):
            if event == 'line' and frame.f_code is engine.run_command.__code__ and frame.f_lineno == cache_line:
                trace_events.append(('cache_return', frame.f_locals['command'],
                                     json.loads(frame.f_locals['row'][0])))
            elif event == 'line' and frame.f_code is execution.dispatch_execution.__code__:
                if frame.f_lineno == outer_line:
                    trace_events.append(('outer_shortcut',))
                elif frame.f_lineno == inner_line:
                    trace_events.append(('inner_unclaimed_return', frame.f_locals['claimed']))
            return trace

        with patch.object(execution, '_load_attempt', side_effect=load), \
             patch.object(FakeLedgerAdapter, 'submit', autospec=True, side_effect=submit):
            ready.set()
            if role == 'loser':
                sys.settrace(trace)
            try:
                result = execution.dispatch_execution(app.conn, app.adapter, now=now, attempt_id=aid)
            finally:
                sys.settrace(None)
        out.put(('ok', os.getpid(), result, calls, trace_events))
    except BaseException:
        out.put(('error', os.getpid(), traceback.format_exc(), calls, trace_events))
    finally:
        if app is not None:
            app.close()


class CachedCommandProcessRace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='i10-cache-process-')
        self.addCleanup(self.tmp.cleanup)
        self.app = MandateApp(self.tmp.name)
        self.addCleanup(self.app.close)
        self.ctx = mp.get_context('spawn')
        self.children = []
        self.addCleanup(self.cleanup_children)
        self.now = self.app.clock.now()
        did = self.app.create_mandate(owner='payer', agent='agent')['d_id']
        cid = self.app.propose_service(d_id=did, provider='vendor', price=20)['commitment_id']
        self.op = self.app.authorize(d_id=did, commitment_id=cid)['op_id']
        self.aid = execution.prepare_execution(self.app.conn, now=self.now, op_id=self.op,
                     command={'cmd': 'process-cache-prepare', 'op': self.op})['attempt_id']

    def cleanup_children(self):
        for proc, _, _, release, _ in self.children:
            release.set()
        for proc, _, _, _, out in self.children:
            if proc.is_alive():
                proc.terminate()
            proc.join(TIMEOUT)
            out.close()
            out.join_thread()

    def actor(self, role, ordering):
        ready, point, release = (self.ctx.Event() for _ in range(3))
        out = self.ctx.Queue()
        proc = self.ctx.Process(target=_dispatch_worker, args=(self.tmp.name, self.now,
                    self.aid, role, ordering, ready, point, release, out))
        actor = (proc, ready, point, release, out)
        self.children.append(actor)
        proc.start()
        self.assertTrue(ready.wait(TIMEOUT), f'{role} did not initialize')
        return actor

    def finish(self, actor):
        try:
            result = actor[4].get(timeout=TIMEOUT)
        except queue.Empty:
            self.fail(f'worker {actor[0].pid} did not report')
        actor[0].join(TIMEOUT)
        self.assertFalse(actor[0].is_alive(), 'worker did not exit')
        self.assertEqual(actor[0].exitcode, 0)
        self.assertEqual(result[0], 'ok', result)
        return result

    def snapshot(self):
        # Include simulator balances/fences, not only transfer count: a stale
        # reader must leave every listed durable surface unchanged.
        coordinator = ('executions', 'reservations', 'accounting', 'financial_postings',
                       'recovery_freezes', 'journal', 'commands')
        simulator = ('accounts', 'transfers', 'fences', 'fence_bindings', 'chain', 'fault')
        def rows(conn, tables):
            return tuple((table, conn.execute('SELECT * FROM ' + table + ' ORDER BY rowid').fetchall())
                         for table in tables)
        rail = self.app.adapter._conn()
        try:
            return rows(self.app.conn, coordinator), rows(rail, simulator)
        finally:
            rail.close()

    def assert_invariants(self, transfer_count):
        self.assertEqual(len(self.app.adapter.transfers()), transfer_count)
        self.assertEqual(self.app._attempts(self.op), 1)
        self.assertEqual(self.app.conn.execute('SELECT status FROM reservations WHERE op_id=?',
                                              (self.op,)).fetchone(), ('AuthorizedReserved',))
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings WHERE op_id=?',
                                              (self.op,)).fetchone()[0], 0)
        refs = self.app.conn.execute('SELECT owner_ns, policy_commit, d_id FROM mandates WHERE d_id='
                   '(SELECT d_id FROM reservations WHERE op_id=?)', (self.op,)).fetchone()
        values = self.app.conn.execute('SELECT c_val,r_val,d_val FROM accounting WHERE scope_id IN (?,?,?)', refs).fetchall()
        self.assertEqual(values, [(0, 20, 0)] * 3)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes WHERE op_id=?',
                                              (self.op,)).fetchone()[0], 1)
        for command, event in (({'cmd': 'dispatch', 'attempt_id': self.aid}, 'EXECUTION_DISPATCHED'),
                               ({'cmd': 'recovery_freeze', 'op_id': self.op}, 'RECOVERY_FREEZE')):
            digest = engine._command_digest(command)
            self.assertEqual(self.app.conn.execute('SELECT count(*) FROM commands WHERE command_digest=?',
                                                   (digest,)).fetchone()[0], 1)
            self.assertEqual(self.app.conn.execute('SELECT count(*) FROM journal WHERE command_digest=? AND event_type=?',
                                                   (digest, event)).fetchone()[0], 1)
        self.assertTrue(self.app.state()['verification']['ok'])

    def run_ordering(self, ordering):
        loser = self.actor('loser', ordering)
        self.assertTrue(loser[2].wait(TIMEOUT), 'loser did not read PREPARED')
        winner = self.actor('winner', ordering)
        self.assertTrue(winner[2].wait(TIMEOUT), 'winner did not reach handoff')
        self.assertNotEqual(loser[0].pid, winner[0].pid)
        self.assertNotIn(os.getpid(), (loser[0].pid, winner[0].pid))
        expected = int(ordering == 'effect_first')
        self.assertEqual(len(self.app.adapter.transfers()), expected)
        self.assertEqual(execution.attempt_status(self.app.conn, self.aid), 'DISPATCHING')
        self.assertTrue(recovery._freeze(self.app.conn, self.now, self.op)['ok'])
        before = self.snapshot()
        loser[3].set()
        _, _, replay, loser_calls, trace = self.finish(loser)
        self.assertEqual((replay['sent'], replay['status']), (False, 'DISPATCHING'))
        self.assertEqual(loser_calls, [])
        digest = engine._command_digest({'cmd': 'dispatch', 'attempt_id': self.aid})
        cached = json.loads(self.app.conn.execute('SELECT result_json FROM commands WHERE command_digest=?',
                                                 (digest,)).fetchone()[0])
        self.assertIn(('cache_return', {'cmd': 'dispatch', 'attempt_id': self.aid}, cached), trace)
        self.assertIn(('inner_unclaimed_return', False), trace)
        self.assertNotIn(('outer_shortcut',), trace)
        self.assertEqual(self.snapshot(), before)
        self.assert_invariants(expected)
        winner[3].set()
        _, _, outcome, winner_calls, _ = self.finish(winner)
        self.assertEqual(winner_calls, [('winner', winner[0].pid)])
        if ordering == 'freeze_first':
            self.assertEqual((outcome['sent'], outcome['reason']), (False, 'RECOVERY_FROZEN'))
        else:
            self.assertTrue(outcome['sent'])  # Already handed off; freeze cannot undo it.
            self.assertEqual(outcome['status'], 'OBSERVED_PROVISIONAL')
        self.assert_invariants(expected)

    def test_freeze_first_stale_reader_inner_cache_hit(self):
        self.run_ordering('freeze_first')

    def test_effect_first_stale_reader_inner_cache_hit(self):
        self.run_ordering('effect_first')


if __name__ == '__main__':
    unittest.main(verbosity=2)
