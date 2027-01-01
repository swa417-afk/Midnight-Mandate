"""Focused H10/H14 checks for the local notification simulator only."""
import json
import unittest

from midnight_mandate import notifications as n
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected
from tests import test_escalation_notifications as fixtures


class HandoffAuditTests(unittest.TestCase):
    setUp = fixtures.I10Escalation.setUp
    event = fixtures.I10Escalation.event
    config = fixtures.I10Escalation.config
    exposure = fixtures.I10Escalation.exposure

    def rows(self, sql, *args):
        return self.app.conn.execute(sql, args).fetchall()

    def lifecycle(self, event):
        return self.rows('SELECT generation,state,target,at,detail FROM notification_lifecycle '
                         'WHERE event_id=? ORDER BY id', event)

    def journal(self, kind):
        return [(ts, json.loads(payload)) for ts, payload in self.rows(
            'SELECT ts,payload_json FROM journal WHERE event_type=? ORDER BY seq', kind)]

    def counts(self):
        return tuple(self.rows(f'SELECT count(*) FROM {table}')[0][0] for table in
                     ('escalation_events','notification_requests','notification_lifecycle',
                      'journal','commands','financial_postings','recovery_freezes'))

    def reopen(self):
        self.app.close()
        self.app = MandateApp(self.tmp.name)
        self.sim = n.SimulatorNotificationAdapter(self.simpath)

    def test_h10_duplicate_on_time_receipt_survives_restart_without_new_transition(self):
        event = self.event(); self.config(event)
        n.send(self.app.conn, self.sim, event_id=event, now=21)
        held = self.exposure()
        nreceipt = 'on-time-simulator-receipt'
        self.sim.confirm_delivery(event, 0, nreceipt)
        self.assertTrue(self.sim.confirmed(event, 0, nreceipt))
        first = n.delivered(self.app.conn, self.sim, event_id=event, now=22, confirmation=nreceipt)
        evidence = self.journal('NOTIFICATION_DELIVERED')
        self.assertEqual(evidence, [(22, {'event_id':event,'generation':0,'target':'test-primary',
                                         'confirmation':nreceipt,'late':False})])
        lifecycle = self.lifecycle(event)
        self.assertEqual([row[1] for row in lifecycle], ['PENDING','SENT','DELIVERED'])
        counts = self.counts()
        self.assertEqual(counts[:3], (1, 1, 3))
        self.assertEqual(counts[-2:], (0, 1))
        self.assertEqual(n.delivered(self.app.conn, self.sim, event_id=event, now=23,
                                     confirmation=nreceipt), first)
        self.reopen()
        self.assertEqual(n.delivered(self.app.conn, self.sim, event_id=event, now=24,
                                     confirmation=nreceipt, generation=0), first)
        self.assertEqual(self.counts(), counts)
        self.assertEqual(self.lifecycle(event), lifecycle)
        self.assertEqual(self.journal('NOTIFICATION_DELIVERED'), evidence)
        self.assertFalse(self.journal('NOTIFICATION_ACKNOWLEDGED'))
        self.assertEqual(self.exposure(), held)
        self.assertTrue(self.app.state()['verification']['ok'])

    def test_h14_manual_reassignment_preserves_history_actor_and_time_after_restart(self):
        event = self.event(); self.config(event)
        held = self.exposure()
        self.assertEqual(n.check_timeout(self.app.conn, event_id=event, now=30)['next_target'], 'test-backup')
        self.assertEqual(n.check_timeout(self.app.conn, event_id=event, now=40)['next_target'], 'test-secondary')
        self.assertIsNone(n.check_timeout(self.app.conn, event_id=event, now=50)['next_target'])
        history = self.lifecycle(event)
        self.assertEqual(history[0][:4], (0,'PENDING','test-primary',20))
        self.assertEqual(history[-1][:4], (2,'UNACKNOWLEDGED','test-secondary',50))
        original = self.rows('SELECT * FROM escalation_events WHERE event_id=?', event)
        before = self.counts()
        outsider = n.TestIdentity('test-outsider', frozenset())
        with self.assertRaises(Rejected) as denied:
            n.reassign(self.app.conn, event_id=event, now=51, identity=outsider, target='test-backup')
        self.assertEqual(denied.exception.code, 'TEST_IDENTITY_NOT_AUTHORIZED')
        self.assertEqual(self.counts(), before)
        n.reassign(self.app.conn, event_id=event, now=52, identity=self.admin, target='test-backup')
        self.reopen()
        self.assertEqual(self.rows('SELECT * FROM escalation_events WHERE event_id=?', event), original)
        self.assertEqual(self.lifecycle(event), history + [
            (2,'REASSIGNED','test-secondary',52,'assigned to test-backup by admin'),
            (3,'PENDING','test-backup',52,'reassigned')])
        self.assertEqual(self.journal('NOTIFICATION_REASSIGNED'), [(52, {
            'event_id':event,'generation':3,'from':'test-secondary','target':'test-backup','identity':'admin'})])
        self.assertEqual(self.counts(), (before[0],before[1],before[2]+2,before[3]+1,before[4]+1,0,1))
        self.assertEqual(self.exposure(), held)
        self.assertFalse(self.journal('NOTIFICATION_ACKNOWLEDGED'))
        self.assertTrue(self.app.state()['verification']['ok'])
