"""SQLite process serialization tests against the read-only staged I10 source.
Hooks pause the real production code at transaction/handoff boundaries, without
changing its SQL. Every actor opens its own MandateApp/SQLite connections.
"""
import json
import multiprocessing as mp
import os
import queue
import tempfile
import unittest

from midnight_mandate.app import MandateApp
from midnight_mandate import execution, engine, recovery
from midnight_mandate.adapter import FakeLedgerAdapter

TIMEOUT = 8


def worker(path, op, action, hook, ready, go, point, release, out):
    app = None
    try:
        app = MandateApp(path)
        now = app.clock.now()
        if hook == 'tx_enter':
            real = engine._tx
            def wrapped(conn):
                point.set()  # immediately before BEGIN IMMEDIATE
                return real(conn)
            engine._tx = wrapped
        elif hook in ('freeze_before_commit', 'settle_before_commit'):
            real = engine._append_journal
            event = 'RECOVERY_FREEZE' if hook.startswith('freeze') else 'SETTLEMENT_ACCEPTED'
            def wrapped(conn, now, typ, *args):
                result = real(conn, now, typ, *args)
                if typ == event:
                    assert conn.in_transaction
                    point.set()
                    if not release.wait(TIMEOUT):
                        raise TimeoutError('release at journal boundary')
                return result
            engine._append_journal = wrapped
        elif hook == 'submit_enter':
            real = FakeLedgerAdapter.submit
            def wrapped(self, *args):
                point.set()  # immediately before fake rail attempts coordinator write lock
                return real(self, *args)
            FakeLedgerAdapter.submit = wrapped
        elif hook == 'effect_under_lock':
            real = FakeLedgerAdapter._submit_unqualified_fixture
            def wrapped(self, *args):
                result = real(self, *args)  # simulator transfer committed, coordinator lock still held
                point.set()
                if not release.wait(TIMEOUT):
                    raise TimeoutError('release at effect boundary')
                return result
            FakeLedgerAdapter._submit_unqualified_fixture = wrapped
        elif hook == 'effect_handed_off':
            real = FakeLedgerAdapter.submit
            def wrapped(self, *args):
                result = real(self, *args)  # coordinator lock released, transfer already committed
                point.set()
                if not release.wait(TIMEOUT):
                    raise TimeoutError('release after handoff')
                return result
            FakeLedgerAdapter.submit = wrapped
        ready.set()
        if not go.wait(TIMEOUT):
            raise TimeoutError('start signal')
        try:
            if action == 'freeze':
                result = recovery._freeze(app.conn, now, op)
            elif action == 'recover':
                result = app.recover(escalation_owner='synthetic-owner')
            elif action == 'dispatch':
                result = execution.dispatch_execution(app.conn, app.adapter, now=now,
                                                       attempt_id=app.latest_attempt(op))
            elif action == 'settle':
                result = app.settle(op_id=op)
            elif action == 'submit':
                row = execution._load_attempt(app.conn, app.latest_attempt(op))
                result = app.adapter.submit(row['idempotency_key'], json.loads(row['request_json']))
            else:
                raise AssertionError(action)
            out.put(('ok', result, os.getpid()))
        except Exception as e:
            out.put(('error', type(e).__name__, str(e), os.getpid()))
    except BaseException as e:
        out.put(('worker_error', type(e).__name__, str(e), os.getpid()))
    finally:
        if app is not None:
            app.close()


class ProcessRaces(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='store-', dir=os.path.dirname(__file__))
        self.addCleanup(self.tmp.cleanup)
        self.ctx = mp.get_context('spawn')
        self.actors = []
        self.addCleanup(self.clean_actors)
        a = MandateApp(self.tmp.name)
        d = a.create_mandate(owner='payer', agent='agent')['d_id']
        deal = a.propose_service(d_id=d, provider='vendor', price=20)
        self.op = a.authorize(d_id=d, commitment_id=deal['commitment_id'])['op_id']
        a.close()

    def clean_actors(self):
        for p, _, _, _, release, _ in self.actors:
            release.set()
            if p.is_alive(): p.terminate()
            p.join(2)

    def setup_attempt(self, final=False):
        a = MandateApp(self.tmp.name)
        if final:
            result = a.execute(op_id=self.op)
            self.assertEqual(result['status'], 'OBSERVED_PROVISIONAL')
            a.mine(blocks=2)
            self.assertEqual(a.reconcile(op_id=self.op)['status'], 'OBSERVED_FINAL')
        else:
            execution.prepare_execution(a.conn, now=a.clock.now(), op_id=self.op,
                                        command={'cmd': 'process-test-prepare'})
        a.close()

    def actor(self, action, hook='none'):
        ready, go, point, release = [self.ctx.Event() for _ in range(4)]
        out = self.ctx.Queue()
        p = self.ctx.Process(target=worker, args=(self.tmp.name, self.op, action, hook,
                                                   ready, go, point, release, out))
        self.actors.append((p, ready, go, point, release, out))
        p.start()
        self.assertTrue(ready.wait(TIMEOUT), 'actor did not open its own connection')
        return self.actors[-1]

    def start(self, a): a[2].set()
    def waitpoint(self, a): self.assertTrue(a[3].wait(TIMEOUT), 'actor did not reach boundary')
    def finish(self, a):
        try: result = a[5].get(timeout=TIMEOUT)
        except queue.Empty: self.fail('actor timed out')
        a[0].join(TIMEOUT)
        self.assertFalse(a[0].is_alive())
        self.assertEqual(a[0].exitcode, 0)
        self.assertNotEqual(result[0], 'worker_error', result)
        return result

    def held(self, transfers, attempt_status=None):
        # A fresh parent connection inspects both coordinator and simulator.
        a = MandateApp(self.tmp.name)
        s = a.state()
        self.assertEqual(len(s['adapter']['transfers']), transfers)
        self.assertEqual(s['postings'], [])
        self.assertEqual(s['reservations'][0]['status'], 'AuthorizedReserved')
        for scope in s['scopes']:
            self.assertEqual((scope['A'], scope['C'], scope['R'] + scope['D']), (20, 0, 20))
        if attempt_status:
            self.assertEqual(s['executions'][0]['status'], attempt_status)
        a.close()

    def assert_waiting(self, actor):
        self.waitpoint(actor)
        # Secondary bounded check, not the ordering mechanism: the point event is
        # immediately before a blocking BEGIN while the first actor owns the lock.
        with self.assertRaises(queue.Empty): actor[5].get(timeout=0.25)

    def test_freeze_wins_dispatch_before_marker_and_survives_process_restart(self):
        self.setup_attempt()
        f = self.actor('freeze', 'freeze_before_commit')
        d = self.actor('dispatch', 'tx_enter')
        self.start(f); self.waitpoint(f); self.start(d); self.assert_waiting(d)
        f[4].set(); self.assertEqual(self.finish(f)[0], 'ok')
        dr = self.finish(d)
        self.assertEqual(dr[0:2], ('error', 'Rejected'), dr)
        self.assertIn('RECOVERY_FROZEN', dr[2])
        self.held(0, 'PREPARED')
        # Another independently spawned process, after both actors have exited.
        r = self.actor('dispatch'); self.start(r); rr = self.finish(r)
        self.assertEqual(rr[0:2], ('error', 'Rejected')); self.assertIn('RECOVERY_FROZEN', rr[2])
        self.held(0, 'PREPARED')

    def test_effect_wins_while_freeze_waits_on_shared_lock(self):
        self.setup_attempt()
        d = self.actor('dispatch', 'effect_under_lock')
        f = self.actor('freeze', 'tx_enter')
        self.start(d); self.waitpoint(d); self.start(f); self.assert_waiting(f)
        d[4].set(); dr = self.finish(d); fr = self.finish(f)
        self.assertEqual(dr[0], 'ok', dr); self.assertTrue(dr[1]['sent'])
        self.assertEqual(fr[0], 'ok', fr)
        self.held(1)
        again = self.actor('dispatch'); self.start(again); ar = self.finish(again)
        self.assertEqual(ar[0], 'ok'); self.assertFalse(ar[1]['sent'])
        self.held(1)

    def test_freeze_between_marker_and_effect_blocks_handoff(self):
        self.setup_attempt()
        # Crash hook commits marker, without submitting; next process resumes at
        # fake-rail submit, using the real persisted request and key.
        a = MandateApp(self.tmp.name)
        with self.assertRaises(execution.SimulatedCrash):
            execution.dispatch_execution(a.conn, a.adapter, now=a.clock.now(),
                                         attempt_id=a.latest_attempt(self.op), crash='after_marker')
        a.close()
        f = self.actor('recover'); self.start(f); fr = self.finish(f)
        self.assertEqual(fr[0], 'ok', fr)
        # A new actor uses direct paired fake-rail submit in a separate process.
        # See standalone rail_submit worker below.
        r = self.spawn_rail_submit(); result = self.finish(r)
        self.assertEqual(result[0:2], ('error', 'AdapterRejected'), result)
        self.held(0, 'DISPATCHING')

    def spawn_rail_submit(self):
        ready, go, point, release = [self.ctx.Event() for _ in range(4)]
        out = self.ctx.Queue()
        p = self.ctx.Process(target=rail_submit, args=(self.tmp.name, self.op, ready, go, out))
        actor = (p, ready, go, point, release, out); self.actors.append(actor); p.start()
        self.assertTrue(ready.wait(TIMEOUT)); go.set(); return actor

    def test_freeze_wins_against_inflight_fake_rail_submit(self):
        self.setup_attempt()
        a = MandateApp(self.tmp.name)
        with self.assertRaises(execution.SimulatedCrash):
            execution.dispatch_execution(a.conn, a.adapter, now=a.clock.now(),
                                         attempt_id=a.latest_attempt(self.op), crash='after_marker')
        a.close()
        f = self.actor('freeze', 'freeze_before_commit')
        d = self.actor('submit', 'submit_enter')
        self.start(f); self.waitpoint(f); self.start(d); self.assert_waiting(d)
        f[4].set(); self.assertEqual(self.finish(f)[0], 'ok')
        result = self.finish(d)
        self.assertEqual(result[0:2], ('error', 'AdapterRejected'), result)
        self.held(0, 'DISPATCHING')
        # Recovery may inspect the outstanding marker but cannot infer no effect.
        r = self.actor('recover'); self.start(r); rr = self.finish(r)
        self.assertEqual(rr[0], 'ok', rr)
        self.assertEqual(rr[1]['findings'][0]['finding'], 'UNRESOLVED')
        self.held(0)

    def test_handed_off_effect_cannot_be_claimed_stopped_by_freeze(self):
        self.setup_attempt()
        d = self.actor('dispatch', 'effect_handed_off')
        f = self.actor('recover')
        self.start(d); self.waitpoint(d)
        self.start(f); fr = self.finish(f)
        self.assertEqual(fr[0], 'ok', fr)
        self.assertEqual(fr[1]['findings'][0]['status'], 'OBSERVED_PROVISIONAL')
        self.held(1, 'OBSERVED_PROVISIONAL')
        d[4].set(); dr = self.finish(d)
        self.assertEqual(dr[0], 'ok', dr); self.assertTrue(dr[1]['sent'], dr)
        self.held(1)

    def test_freeze_wins_settlement_and_held_exposure_survives_restart(self):
        self.setup_attempt(final=True)
        f = self.actor('freeze', 'freeze_before_commit')
        s = self.actor('settle', 'tx_enter')
        self.start(f); self.waitpoint(f); self.start(s); self.assert_waiting(s)
        f[4].set(); self.assertEqual(self.finish(f)[0], 'ok')
        sr = self.finish(s); self.assertEqual(sr[0:2], ('error', 'Rejected'), sr)
        self.assertIn('RECOVERY_FROZEN', sr[2]); self.held(1, 'OBSERVED_FINAL')
        r = self.actor('settle'); self.start(r); rr = self.finish(r)
        self.assertEqual(rr[0:2], ('error', 'Rejected')); self.assertIn('RECOVERY_FROZEN', rr[2])
        self.held(1, 'OBSERVED_FINAL')

    def test_settlement_wins_then_freeze_cannot_retroactively_freeze(self):
        self.setup_attempt(final=True)
        s = self.actor('settle', 'settle_before_commit')
        f = self.actor('freeze', 'tx_enter')
        self.start(s); self.waitpoint(s); self.start(f); self.assert_waiting(f)
        s[4].set(); sr = self.finish(s); fr = self.finish(f)
        self.assertEqual(sr[0], 'ok', sr)
        self.assertEqual(fr[0:2], ('error', 'Rejected'), fr)
        self.assertIn('NO_OUTSTANDING_EXPOSURE', fr[2])
        a = MandateApp(self.tmp.name); state = a.state()
        self.assertEqual(len(state['postings']), 1)
        self.assertEqual(state['reservations'][0]['status'], 'ResolvedSettled')
        self.assertEqual(a.conn.execute('SELECT count(*) FROM recovery_freezes').fetchone()[0], 0)
        for scope in state['scopes']:
            self.assertEqual((scope['A'], scope['C'], scope['R'] + scope['D']), (20, 20, 0))
        a.close()

    def test_unfrozen_control_dispatch_and_settlement_work(self):
        self.setup_attempt()
        d = self.actor('dispatch'); self.start(d); dr = self.finish(d)
        self.assertEqual(dr[0], 'ok', dr); self.assertTrue(dr[1]['sent'])
        a = MandateApp(self.tmp.name); a.mine(blocks=2)
        self.assertEqual(a.reconcile(op_id=self.op)['status'], 'OBSERVED_FINAL'); a.close()
        s = self.actor('settle'); self.start(s); self.assertEqual(self.finish(s)[0], 'ok')
        a = MandateApp(self.tmp.name)
        self.assertEqual(len(a.state()['postings']), 1); self.assertEqual(len(a.adapter.transfers()), 1)
        a.close()


def rail_submit(path, op, ready, go, out):
    a = MandateApp(path)
    try:
        row = execution._load_attempt(a.conn, a.latest_attempt(op))
        ready.set()
        if not go.wait(TIMEOUT): raise TimeoutError('start')
        try:
            result = a.adapter.submit(row['idempotency_key'], json.loads(row['request_json']))
            out.put(('ok', result, os.getpid()))
        except Exception as e:
            out.put(('error', type(e).__name__, str(e), os.getpid()))
    finally:
        a.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
