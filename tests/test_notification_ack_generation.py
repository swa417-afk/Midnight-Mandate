"""I10 generation-binding regressions; synthetic simulator only.
Original SWD engineering attribution: Sierra Warren / SWD LLC.
"""
import json
import unittest

from midnight_mandate import notifications as n
from midnight_mandate.errors import Rejected
from tests import test_escalation_notifications as fixture


class AckGenerationRegressions(unittest.TestCase):
    setUp = fixture.I10Escalation.setUp
    event = fixture.I10Escalation.event
    config = fixture.I10Escalation.config
    states = fixture.I10Escalation.states
    exposure = fixture.I10Escalation.exposure

    def reassign_same_target(self):
        event = self.event()
        self.config(event)
        n.send(self.app.conn, self.sim, event_id=event, now=21)
        n.check_timeout(self.app.conn, event_id=event, now=30)
        n.send(self.app.conn, self.sim, event_id=event, now=31)
        n.check_timeout(self.app.conn, event_id=event, now=40)
        n.send(self.app.conn, self.sim, event_id=event, now=41)
        n.check_timeout(self.app.conn, event_id=event, now=50)
        n.reassign(self.app.conn, event_id=event, now=51, identity=self.admin,
                   target="test-backup")
        n.send(self.app.conn, self.sim, event_id=event, now=52)
        self.assertEqual(self.states(event)[-1], (3, "SENT", "test-backup"))
        return event

    def test_unbound_delayed_ack_cannot_accept_reassigned_target(self):
        event = self.reassign_same_target()
        backup = n.TestIdentity("test-backup", frozenset({n.OWNER_ROLE}))
        before = self.exposure()
        with self.assertRaises(Rejected) as caught:
            n.acknowledge(self.app.conn, event_id=event, now=53,
                          identity=backup, accept=True)
        self.assertEqual(caught.exception.code, "ACK_GENERATION_REQUIRED")
        self.assertEqual(self.states(event)[-1], (3, "SENT", "test-backup"))
        self.assertEqual(self.exposure(), before)

    def test_stale_generation_is_audited_and_current_ack_is_idempotent(self):
        event = self.reassign_same_target()
        backup = n.TestIdentity("test-backup", frozenset({n.OWNER_ROLE}))
        before = self.exposure()
        for _ in range(2):
            with self.assertRaises(Rejected) as caught:
                n.acknowledge(self.app.conn, event_id=event, generation=1,
                              now=53, identity=backup, accept=True)
            self.assertEqual(caught.exception.code, "STALE_GENERATION")
        payloads = [json.loads(row[0]) for row in self.app.conn.execute(
            "SELECT payload_json FROM journal WHERE event_type='NOTIFICATION_ACK_REJECTED'")]
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]["generation"], 3)
        self.assertEqual(payloads[0]["requested_generation"], 1)
        self.assertEqual(self.states(event)[-1], (3, "SENT", "test-backup"))
        self.app.close()
        from midnight_mandate.app import MandateApp
        self.app = MandateApp(self.tmp.name)
        with self.assertRaises(Rejected) as caught:
            n.acknowledge(self.app.conn, event_id=event, generation=1,
                          now=54, identity=backup, accept=True)
        self.assertEqual(caught.exception.code, "STALE_GENERATION")
        first = n.acknowledge(self.app.conn, event_id=event, generation=3,
                             now=55, identity=backup, accept=True)
        second = n.acknowledge(self.app.conn, event_id=event, generation=3,
                              now=56, identity=backup, accept=True)
        self.assertEqual(first, second)
        self.assertEqual(self.states(event)[-1], (3, "ACKNOWLEDGED", "test-backup"))
        self.assertEqual(self.exposure(), before)
        self.assertTrue(self.app.state()['verification']['ok'])

    def test_invalid_generation_never_aliases_zero(self):
        event = self.event()
        self.config(event)
        n.send(self.app.conn, self.sim, event_id=event, now=21)
        for generation in (False, True, -1, "0"):
            with self.assertRaises(Rejected) as caught:
                n.acknowledge(self.app.conn, event_id=event, generation=generation,
                              now=22, identity=self.primary, accept=True)
            self.assertEqual(caught.exception.code, "INVALID_ACK_GENERATION")
        self.assertEqual(self.states(event)[-1], (0, "SENT", "test-primary"))
        n.acknowledge(self.app.conn, event_id=event, generation=0,
                      now=23, identity=self.primary, accept=True)
        self.assertEqual(self.states(event)[-1], (0, "ACKNOWLEDGED", "test-primary"))
