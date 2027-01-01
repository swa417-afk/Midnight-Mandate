"""Transactional outbox acceptance: local, synthetic adapters only."""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from midnight_mandate import engine, execution, notifications, recovery
from midnight_mandate.app import MandateApp
from midnight_mandate.canonical import command_digest
from midnight_mandate.errors import Rejected


class OutboxAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = MandateApp(self.tmp.name)
        self.addCleanup(lambda: self.app.close())
        d = self.app.create_mandate(owner='payer', agent='agent')['d_id']
        c = self.app.propose_service(d_id=d, provider='vendor', price=20)
        self.op = self.app.authorize(d_id=d, commitment_id=c['commitment_id'])['op_id']
        self.app.inject_fault(name='drop_response')
        self.app.execute(op_id=self.op)
        self.aid = self.app.latest_attempt(self.op)

    def recover(self):
        return self.app.recover(escalation_owner='synthetic-label')

    def snapshot(self):
        db = self.app.conn
        return (execution.attempt_status(db, self.aid),
                db.execute('SELECT count(*) FROM observations').fetchone()[0],
                db.execute('SELECT count(*) FROM escalation_events').fetchone()[0],
                db.execute('SELECT count(*) FROM notification_requests').fetchone()[0])

    def assert_held(self):
        row = self.app.conn.execute('SELECT status FROM reservations WHERE op_id=?', (self.op,)).fetchone()
        self.assertEqual(row, ('AuthorizedReserved',))
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings').fetchone()[0], 0)
        self.assertTrue(all(x[0] == 20 for x in self.app.conn.execute('SELECT r_val+d_val FROM accounting')))

    def test_crash_between_observation_and_queue_rolls_back_then_restart(self):
        before = self.snapshot()
        # Failure occurs after the observation mutation and event insertion but
        # before QUEUED insertion; SQLite must roll all three back.
        self.app.conn.execute("""CREATE TRIGGER fail_queue BEFORE INSERT ON notification_requests
            BEGIN SELECT RAISE(ABORT,'injected queue failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError): self.recover()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes').fetchone()[0], 1)
        self.assert_held()
        self.app.conn.execute('DROP TRIGGER fail_queue')
        self.app.close(); self.app = MandateApp(self.tmp.name)
        result = self.recover()['findings'][0]
        self.assertEqual(self.snapshot()[0], 'OBSERVED_PROVISIONAL')
        self.assertEqual(self.snapshot()[2:], (1, 1))
        self.assertEqual(self.app.conn.execute('SELECT event_id,state FROM notification_requests').fetchone(), (result['finding_key'], 'QUEUED'))
        stable = self.snapshot()
        self.recover(); self.assertEqual(self.snapshot(), stable)
        self.assert_held()

    def test_actual_process_death_before_queue_insert_recovers(self):
        before = self.snapshot()
        path = self.tmp.name
        self.app.close()
        code = """import os,sys
from midnight_mandate.app import MandateApp
a=MandateApp(sys.argv[1])
a.conn.create_function('crash_now', 0, lambda: os._exit(71))
a.conn.execute('CREATE TRIGGER die_before_queue BEFORE INSERT ON notification_requests BEGIN SELECT crash_now(); END')
a.recover(escalation_owner='synthetic-label')
"""
        child = subprocess.run([sys.executable,'-c',code,path], capture_output=True)
        self.assertEqual(child.returncode,71,child.stderr)
        self.app = MandateApp(path)
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes').fetchone()[0],1)
        self.app.conn.execute('DROP TRIGGER die_before_queue')
        self.recover(); self.assertEqual(self.snapshot()[2:], (1,1)); self.assert_held()

    def test_observation_and_queue_not_visible_before_commit(self):
        before = self.snapshot()
        orig = engine._append_journal
        def inspect(conn, now, event, payload, digest):
            if event == 'RECOVERY_ESCALATED':
                self.assertEqual(conn.execute('SELECT count(*) FROM notification_requests').fetchone()[0], 1)
                with sqlite3.connect(os.path.join(self.tmp.name,'mandate.sqlite3')) as other:
                    self.assertEqual(other.execute('SELECT count(*) FROM notification_requests').fetchone()[0], 0)
                    self.assertEqual(other.execute('SELECT count(*) FROM escalation_events').fetchone()[0], 0)
                    self.assertEqual(other.execute('SELECT status FROM executions WHERE attempt_id=?',(self.aid,)).fetchone()[0], before[0])
                raise RuntimeError('crash before commit')
            return orig(conn,now,event,payload,digest)
        with patch.object(engine, '_append_journal', side_effect=inspect):
            with self.assertRaises(RuntimeError): self.recover()
        self.assertEqual(self.snapshot(), before)
        self.recover(); self.assertEqual(self.snapshot()[2:], (1,1)); self.assert_held()

    def test_commit_failure_rolls_back_everything_but_prior_freeze(self):
        recovery._freeze(self.app.conn, self.app.clock.now(), self.op)
        before = self.snapshot()
        seen = []
        def authorize(action, a, b, c, d):
            if action == sqlite3.SQLITE_TRANSACTION and a == 'COMMIT' and not seen:
                seen.append(True)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        self.app.conn.set_authorizer(authorize)
        try:
            with self.assertRaises(sqlite3.DatabaseError): self.recover()
        finally:
            self.app.conn.set_authorizer(None)
        self.assertEqual(seen,[True]); self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes').fetchone()[0],1)
        self.assert_held(); self.recover(); self.assertEqual(self.snapshot()[2:],(1,1))

    def test_queue_precedes_explicit_configuration_and_send(self):
        key = self.recover()['findings'][0]['finding_key']
        conn = self.app.conn
        self.assertEqual(conn.execute('SELECT state FROM notification_requests WHERE event_id=?',(key,)).fetchone(),('QUEUED',))
        self.assertEqual(conn.execute('SELECT count(*) FROM notification_configs').fetchone()[0],0)
        self.assertEqual(conn.execute('SELECT count(*) FROM notification_lifecycle').fetchone()[0],0)
        sim = notifications.SimulatorNotificationAdapter(os.path.join(self.tmp.name,'sim.db'))
        with self.assertRaises(Rejected): notifications.send(conn,sim,event_id=key,now=20)
        notifications.configure(conn,event_id=key,now=20,timeout=10,primary='p',backup='b',secondary='s')
        notifications.send(conn,sim,event_id=key,now=21)
        self.assertEqual(conn.execute('SELECT state FROM notification_lifecycle ORDER BY id').fetchall(), [('PENDING',),('SENT',)])
        for sql in ('UPDATE notification_requests SET state="QUEUED"', 'DELETE FROM notification_requests', 'INSERT OR REPLACE INTO notification_requests SELECT * FROM notification_requests'):
            with self.assertRaises(sqlite3.IntegrityError): conn.execute(sql)
        self.assert_held()

    def test_old_cached_observe_rejected_even_on_marked_database(self):
        a = execution._load_attempt(self.app.conn,self.aid)
        receipt = self.app.adapter.query(a['idempotency_key'])
        # Model the old version's accepted observation and command cache without
        # its later escalation: exactly the historical crash boundary.
        execution.record_observation(self.app.conn,now=self.app.clock.now(),attempt_id=self.aid,
            outcome='OBSERVED_PROVISIONAL',receipt=receipt,
            command={'cmd':'recovery_observe','attempt_id':self.aid,'outcome':'OBSERVED_PROVISIONAL','receipt':receipt})
        before = self.snapshot()
        with self.assertRaises(Rejected) as exc: self.recover()
        self.assertEqual(exc.exception.code,'LEGACY_RECOVERY_UNSUPPORTED')
        self.assertEqual(self.snapshot(),before); self.assert_held()

    def test_unversioned_database_is_not_silently_backfilled(self):
        self.app.conn.execute("DELETE FROM meta WHERE key='recovery_outbox_protocol'")
        self.app.close(); self.app = MandateApp(self.tmp.name)
        with self.assertRaises(Rejected) as exc: self.recover()
        self.assertEqual(exc.exception.code, 'LEGACY_RECOVERY_UNSUPPORTED')
        self.assertEqual(self.snapshot()[2:], (0,0))
        self.assertIsNone(self.app.conn.execute("SELECT value FROM meta WHERE key='recovery_outbox_protocol'").fetchone())

    def test_legacy_finding_with_cached_command_fails_closed(self):
        conn = self.app.conn
        conn.execute("INSERT INTO recovery_findings VALUES ('legacy',?,?, 'UNKNOWN','UNRESOLVED','old',NULL,1)",(self.aid,self.op))
        old = {'cmd':'recovery_escalation','finding_key':'legacy','owner':'synthetic-label'}
        conn.execute('INSERT INTO commands VALUES (?,?,?)',(command_digest(old),json.dumps({'ok':True}),1))
        with self.assertRaises(Rejected) as exc: self.recover()
        self.assertEqual(exc.exception.code,'LEGACY_RECOVERY_UNSUPPORTED')
        self.assertEqual(conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],0)
        self.assert_held()

    def test_journal_separates_observation_and_escalation(self):
        self.recover(); self.recover()
        events = self.app.conn.execute("SELECT event_type FROM journal WHERE event_type IN ('EXECUTION_OBSERVED','RECOVERY_ESCALATED') ORDER BY seq").fetchall()
        self.assertEqual(events.count(('RECOVERY_ESCALATED',)),1)
        self.assertEqual(events[-2:], [('RECOVERY_ESCALATED',),('EXECUTION_OBSERVED',)])
        self.assertTrue(self.app.state()['verification']['ok'])


if __name__ == '__main__': unittest.main()
