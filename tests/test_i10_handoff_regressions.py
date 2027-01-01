"""Additional I10 simulator-only handoff regressions."""
import json
import unittest
import concurrent.futures
import threading
from unittest.mock import patch

from midnight_mandate import notifications as n, engine
from midnight_mandate.errors import Rejected
from tests import test_escalation_notifications as fixture


class HandoffRegressions(unittest.TestCase):
    setUp = fixture.I10Escalation.setUp
    event = fixture.I10Escalation.event
    config = fixture.I10Escalation.config
    states = fixture.I10Escalation.states
    exposure = fixture.I10Escalation.exposure

    def journal(self, event_type):
        return [json.loads(row[0]) for row in self.app.conn.execute(
            'SELECT payload_json FROM journal WHERE event_type=? ORDER BY seq', (event_type,))]

    def test_h08_denials_are_durable_idempotent_and_do_not_authorize(self):
        event=self.event(); self.config(event); n.send(self.app.conn,self.sim,event_id=event,now=21)
        before=self.exposure()
        wrong=n.TestIdentity('outsider',frozenset({n.OWNER_ROLE}))
        for ident,accept in ((wrong,True),(wrong,True),(self.primary,False),
                             (n.TestIdentity('test-primary',frozenset()),True)):
            with self.assertRaises(Rejected):
                n.acknowledge(self.app.conn,event_id=event,generation=0,now=22,identity=ident,accept=accept)
        self.assertEqual(len(self.journal('NOTIFICATION_ACK_REJECTED')),3)
        self.assertEqual(self.journal('NOTIFICATION_ACK_REJECTED')[0]['asserted_name'],'outsider')
        self.assertEqual(self.states(event)[-1][1], 'SENT')
        n.acknowledge(self.app.conn,event_id=event,generation=0,now=23,identity=self.primary,accept=True)
        # Failed authorization must not reuse a successful command with same name.
        with self.assertRaises(Rejected):
            n.acknowledge(self.app.conn,event_id=event,generation=0,now=24,identity=n.TestIdentity('test-primary',frozenset()),accept=True)
        self.app.close(); from midnight_mandate.app import MandateApp
        self.app=MandateApp(self.tmp.name)
        self.assertEqual(len(self.journal('NOTIFICATION_ACK_REJECTED')),4)
        self.assertEqual(self.states(event)[-1][1],'ACKNOWLEDGED')
        self.assertEqual(self.exposure(),before)
        self.assertTrue(self.app.state()['verification']['ok'])

    def test_h08_audit_failure_fails_closed(self):
        event=self.event(); self.config(event); n.send(self.app.conn,self.sim,event_id=event,now=21)
        with patch.object(engine,'_append_journal',side_effect=OSError('audit unavailable')):
            with self.assertRaises(OSError):
                n.acknowledge(self.app.conn,event_id=event,generation=0,now=22,identity=None,accept=True)
        self.assertFalse(self.app.conn.in_transaction)
        self.assertEqual(self.states(event)[-1][1],'SENT')
        self.assertEqual(self.journal('NOTIFICATION_ACK_REJECTED'),[])

    def test_h09_atomic_route_rollback_restart_and_exhaustion(self):
        event=self.event(); self.config(event); before=self.exposure()
        with patch.object(engine,'_append_journal',side_effect=OSError('journal failure')):
            with self.assertRaises(OSError): n.check_timeout(self.app.conn,event_id=event,now=30)
        self.assertEqual(self.states(event),[(0,'PENDING','test-primary')])
        result=n.check_timeout(self.app.conn,event_id=event,now=30)
        self.assertEqual(result['next_target'],'test-backup')
        self.app.close(); from midnight_mandate.app import MandateApp
        self.app=MandateApp(self.tmp.name)
        self.assertEqual(n.check_timeout(self.app.conn,event_id=event,now=30),result)
        with self.assertRaises(Rejected): n.check_timeout(self.app.conn,event_id=event,now=39)
        self.assertEqual(n.check_timeout(self.app.conn,event_id=event,now=40)['next_target'],'test-secondary')
        self.assertIsNone(n.check_timeout(self.app.conn,event_id=event,now=50)['next_target'])
        self.assertEqual(self.states(event)[-1],(2,'UNACKNOWLEDGED','test-secondary'))
        self.assertEqual(self.exposure(),before)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings').fetchone()[0],0)

    def test_h09_timeout_and_ack_are_serialized(self):
        from midnight_mandate.app import MandateApp
        event=self.event(); self.config(event); n.send(self.app.conn,self.sim,event_id=event,now=21)
        barrier=threading.Barrier(2)
        def run(kind):
            app=MandateApp(self.tmp.name)
            try:
                barrier.wait(timeout=5)
                try:
                    if kind == 'timeout': n.check_timeout(app.conn,event_id=event,now=30)
                    else: n.acknowledge(app.conn,event_id=event,generation=0,now=30,identity=self.primary,accept=True)
                    return kind, 'ok'
                except Rejected:
                    return kind, 'rejected'
            finally:
                app.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results=dict(pool.map(run,['timeout','ack']))
        self.assertEqual(sorted(results.values()),['ok','rejected'])
        states=self.states(event)
        if results['ack'] == 'ok':
            self.assertEqual(states[-1],(0,'ACKNOWLEDGED','test-primary'))
        else:
            self.assertEqual(states[-1],(1,'PENDING','test-backup'))
            self.assertEqual(len(self.journal('NOTIFICATION_ACK_REJECTED')),1)
        self.assertTrue(self.app.state()['verification']['ok'])

    def test_h11_receipt_after_ack_preserves_state_and_is_separate(self):
        event=self.event(); self.config(event); n.send(self.app.conn,self.sim,event_id=event,now=21)
        n.acknowledge(self.app.conn,event_id=event,generation=0,now=22,identity=self.primary,accept=True)
        states=self.states(event); self.sim.confirm_delivery(event,0,'late')
        first=n.delivered(self.app.conn,self.sim,event_id=event,now=23,confirmation='late')
        self.assertEqual(n.delivered(self.app.conn,self.sim,event_id=event,now=24,confirmation='late'),first)
        self.assertEqual(self.states(event),states)
        self.assertEqual(self.journal('NOTIFICATION_DELIVERED')[-1]['late'],True)
        self.assertEqual(len(self.journal('NOTIFICATION_DELIVERED')),1)
        self.assertEqual(len(self.journal('NOTIFICATION_ACKNOWLEDGED')),1)

    def test_h11_old_generation_receipt_cannot_replace_backup_state(self):
        event=self.event(); self.config(event); n.send(self.app.conn,self.sim,event_id=event,now=21)
        n.check_timeout(self.app.conn,event_id=event,now=30)
        n.send(self.app.conn,self.sim,event_id=event,now=31)
        n.acknowledge(self.app.conn,event_id=event,generation=1,now=32,identity=n.TestIdentity('test-backup',frozenset({n.OWNER_ROLE})),accept=True)
        states=self.states(event); self.sim.confirm_delivery(event,0,'old-receipt')
        n.delivered(self.app.conn,self.sim,event_id=event,now=33,generation=0,confirmation='old-receipt')
        self.assertEqual(self.states(event),states)
        self.assertEqual(self.journal('NOTIFICATION_DELIVERED')[-1]['generation'],0)
        with self.assertRaises(Rejected): n.delivered(self.app.conn,self.sim,event_id=event,now=34,generation=2,confirmation='old-receipt')
        self.assertTrue(self.app.state()['verification']['ok'])
