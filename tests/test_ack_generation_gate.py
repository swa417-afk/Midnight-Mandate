"""Focused I10 generation-boundary qualification (local synthetic identities).
Original SWD engineering attribution: Sierra Warren / SWD LLC.
"""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from midnight_mandate import engine, notifications as n, store
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected
from tests import test_escalation_notifications as fixture


class AckGenerationGate(unittest.TestCase):
    setUp = fixture.I10Escalation.setUp
    event = fixture.I10Escalation.event
    config = fixture.I10Escalation.config
    states = fixture.I10Escalation.states
    exposure = fixture.I10Escalation.exposure

    def terminal_secondary(self):
        event = self.event()
        self.config(event)
        for sent, due in ((21,30),(31,40),(41,50)):
            n.send(self.app.conn,self.sim,event_id=event,now=sent)
            n.check_timeout(self.app.conn,event_id=event,now=due)
        self.assertEqual(self.states(event)[-1],(2,'UNACKNOWLEDGED','test-secondary'))
        return event

    def race(self, first):
        event = self.terminal_secondary()
        before = self.exposure()
        secondary = n.TestIdentity('test-secondary',frozenset({n.OWNER_ROLE}))
        db = str(Path(self.tmp.name)/'mandate.sqlite3')
        enters = threading.Event()
        release = threading.Event()
        ready = {k:threading.Event() for k in ('ack','reassign')}
        go = {k:threading.Event() for k in ready}
        attempting = {k:threading.Event() for k in ready}
        event_type = 'NOTIFICATION_ACKNOWLEDGED' if first=='ack' else 'NOTIFICATION_REASSIGNED'
        original = engine._append_journal

        def hold(conn,now,typ,payload,digest):
            if typ==event_type:
                enters.set()
                if not release.wait(5):
                    raise AssertionError('controlled race release timed out')
            return original(conn,now,typ,payload,digest)

        def run(kind):
            c=store.connect(db)
            try:
                ready[kind].set()
                if not go[kind].wait(5):
                    raise AssertionError('worker start timed out')
                attempting[kind].set()
                try:
                    if kind=='ack':
                        n.acknowledge(c,event_id=event,now=51,generation=2,
                                      identity=secondary,accept=True)
                    else:
                        n.reassign(c,event_id=event,now=51,identity=self.admin,
                                   target='test-backup')
                    return 'OK'
                except Rejected as exc:
                    return exc.code
            finally:
                c.close()

        second='reassign' if first=='ack' else 'ack'
        with patch.object(engine,'_append_journal',side_effect=hold):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futures={k:pool.submit(run,k) for k in ready}
                try:
                    self.assertTrue(all(e.wait(5) for e in ready.values()))
                    go[first].set()
                    self.assertTrue(enters.wait(5))
                    go[second].set()
                    self.assertTrue(attempting[second].wait(5))
                    self.assertFalse(futures[second].done())
                finally:
                    release.set()
                    for e in go.values(): e.set()
                self.assertEqual(futures[first].result(timeout=10),'OK')
                self.assertEqual(futures[second].result(timeout=10),
                    'NOT_UNACKNOWLEDGED' if first=='ack' else 'STALE_GENERATION')
        expected=(2,'ACKNOWLEDGED','test-secondary') if first=='ack' else (3,'PENDING','test-backup')
        self.assertEqual(self.states(event)[-1],expected)
        self.assertEqual(self.exposure(),before)
        self.assertTrue(self.app.state()['verification']['ok'])
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM financial_postings").fetchone()[0],0)

    def test_ack_linearizes_before_manual_reassignment(self):
        self.race('ack')

    def test_manual_reassignment_linearizes_before_old_ack(self):
        self.race('reassign')

    def test_process_restart_caller_binding_and_replay(self):
        event=self.terminal_secondary()
        before=self.exposure()
        n.reassign(self.app.conn,event_id=event,now=51,identity=self.admin,target='test-backup')
        n.send(self.app.conn,self.sim,event_id=event,now=52)
        self.app.close()
        child_code = r"""
import json, os, sys
from midnight_mandate import notifications as n
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected
app=MandateApp(sys.argv[1]); event=sys.argv[2]
assert n._current(app.conn,event)[:3]==(3,'SENT','test-backup')
bad=n.TestIdentity('test-secondary',frozenset({n.OWNER_ROLE}))
try:
    n.acknowledge(app.conn,event_id=event,now=53,generation=3,identity=bad,accept=True)
except Rejected as e:
    assert e.code=='TEST_IDENTITY_NOT_AUTHORIZED',e.code
else:
    raise AssertionError('wrong recipient accepted')
backup=n.TestIdentity('test-backup',frozenset({n.OWNER_ROLE}))
try:
    n.acknowledge(app.conn,event_id=event,now=54,generation=1,identity=backup,accept=True)
except Rejected as e:
    assert e.code=='STALE_GENERATION',e.code
else:
    raise AssertionError('old assignment accepted')
result=n.acknowledge(app.conn,event_id=event,now=55,generation=3,identity=backup,accept=True)
print(json.dumps(result),flush=True)
os._exit(73)
"""
        proc=subprocess.run([sys.executable,'-I','-B','-c',
            "import sys; sys.path.insert(0,sys.argv.pop(1)); "+child_code,
            str(Path(__file__).resolve().parents[1]),self.tmp.name,event],
            capture_output=True,text=True,timeout=20)
        self.app=MandateApp(self.tmp.name)
        self.assertEqual(proc.returncode,73,proc.stderr+proc.stdout)
        previous=json.loads(proc.stdout)
        self.assertEqual(self.states(event)[-1],(3,'ACKNOWLEDGED','test-backup'))
        journal_before=self.app.conn.execute('SELECT COUNT(*) FROM journal').fetchone()[0]
        lifecycle_before=list(self.states(event))
        backup=n.TestIdentity('test-backup',frozenset({n.OWNER_ROLE}))
        for now in (56,57,58):
            self.assertEqual(n.acknowledge(self.app.conn,event_id=event,now=now,
                generation=3,identity=backup,accept=True),previous)
        self.assertEqual(self.states(event),lifecycle_before)
        self.assertEqual(self.app.conn.execute('SELECT COUNT(*) FROM journal').fetchone()[0],journal_before)
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM journal WHERE event_type='NOTIFICATION_ACKNOWLEDGED'").fetchone()[0],1)
        self.assertEqual(self.app.conn.execute("SELECT COUNT(*) FROM financial_postings").fetchone()[0],0)
        self.assertEqual(self.exposure(),before)
        self.assertTrue(self.app.state()['verification']['ok'])
