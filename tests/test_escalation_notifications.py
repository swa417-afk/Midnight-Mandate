"""I10 notifications and local freeze: simulator-only adversarial tests."""
import concurrent.futures
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from midnight_mandate import engine, execution, notifications as n
from midnight_mandate.adapter import AdapterRejected, FakeLedgerAdapter
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected


class I10Escalation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.app = MandateApp(self.tmp.name); self.addCleanup(lambda: self.app.close())
        d = self.app.create_mandate(owner='payer', agent='agent')['d_id']
        deal = self.app.propose_service(d_id=d, provider='vendor', price=20)
        self.op = self.app.authorize(d_id=d, commitment_id=deal['commitment_id'])['op_id']
        self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=self.op)
        self.aid = self.app.latest_attempt(self.op)
        self.simpath = os.path.join(self.tmp.name, 'notifications-sim.sqlite3')
        self.sim = n.SimulatorNotificationAdapter(self.simpath)
        self.admin = n.TestIdentity('admin', frozenset({n.OWNER_ROLE}))
        self.primary = n.TestIdentity('test-primary', frozenset({n.OWNER_ROLE}))

    def event(self):
        self.app.recover(escalation_owner='legacy-label-not-identity')
        return self.app.conn.execute('SELECT event_id FROM escalation_events').fetchone()[0]

    def config(self,event):
        return n.configure(self.app.conn,event_id=event,now=20,timeout=10,
                           primary='test-primary',backup='test-backup',secondary='test-secondary')

    def states(self,event):
        return self.app.conn.execute('SELECT generation,state,target FROM notification_lifecycle WHERE event_id=? ORDER BY id',(event,)).fetchall()

    def exposure(self):
        return self.app.conn.execute('SELECT scope_type,a_val,c_val,r_val,d_val FROM accounting ORDER BY scope_type').fetchall()

    def test_authoritative_record_immutable_and_committed_before_simulator(self):
        before = self.exposure(); event = self.event()
        row = self.app.conn.execute('SELECT op_id,attempt_id,attempt_no,idempotency_key,reason,severity,evidence_state,exposure_state,exposure_amount,asset,required_action,owner_role FROM escalation_events WHERE event_id=?',(event,)).fetchone()
        self.assertEqual(row[0:4], (self.op,self.aid,1,'idem:'+self.op+':1'))
        self.assertTrue(all(row)); self.assertEqual(row[-1],n.OWNER_ROLE)
        for sql in ('UPDATE escalation_events SET reason="x"','DELETE FROM escalation_events',
                    'UPDATE recovery_freezes SET created_at=99','DELETE FROM recovery_freezes',
                    'INSERT OR REPLACE INTO recovery_freezes SELECT * FROM recovery_freezes'):
            with self.assertRaises(sqlite3.IntegrityError): self.app.conn.execute(sql)
        with self.assertRaises(sqlite3.IntegrityError):
            self.app.conn.execute('INSERT OR REPLACE INTO escalation_events SELECT * FROM escalation_events WHERE event_id=?', (event,))
        self.config(event)
        with self.assertRaises(sqlite3.IntegrityError):
            self.app.conn.execute('INSERT OR REPLACE INTO notification_configs SELECT * FROM notification_configs WHERE event_id=?', (event,))
        original = self.sim.send
        def observed(conn,e,g,t):
            other = sqlite3.connect(os.path.join(self.tmp.name,'mandate.sqlite3'))
            try: self.assertEqual(other.execute('SELECT count(*) FROM escalation_events WHERE event_id=?',(e,)).fetchone()[0],1)
            finally: other.close()
            return original(conn,e,g,t)
        with patch.object(self.sim,'send',side_effect=observed):
            n.send(self.app.conn,self.sim,event_id=event,now=21)
        self.assertEqual(self.exposure(),before)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings').fetchone()[0],0)

    def test_simulator_rejects_uncommitted_or_nonexistent_escalation(self):
        self.app.conn.execute('BEGIN IMMEDIATE')
        try:
            with self.assertRaises(Rejected):
                self.sim.send(self.app.conn, 'missing-event', 0, 'test-primary')
        finally:
            self.app.conn.rollback()
        with sqlite3.connect(self.simpath) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM simulated_messages').fetchone()[0], 0)

    def test_simulator_rejects_event_and_assignment_not_yet_committed(self):
        original=engine._append_journal
        def intercept(conn,now,event,payload,digest):
            if event == 'RECOVERY_ESCALATED':
                key=payload['finding_key']
                conn.execute('INSERT INTO notification_configs VALUES (?,?,?,?,?,?)', (key,10,'p','b','s',now))
                conn.execute("INSERT INTO notification_lifecycle(event_id,generation,state,target,at,detail) VALUES (?,0,'PENDING','p',?,'test')", (key,now))
                with self.assertRaises(Rejected): self.sim.send(conn,key,0,'p')
                raise RuntimeError('roll back event')
            return original(conn,now,event,payload,digest)
        with patch.object(engine,'_append_journal',side_effect=intercept):
            with self.assertRaises(RuntimeError): self.event()
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],0)
        with sqlite3.connect(self.simpath) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM simulated_messages').fetchone()[0],0)

    def test_crash_before_escalation_commit_creates_no_record_or_delivery_then_resume(self):
        orig = engine._append_journal
        def crash(conn,now,event,payload,digest):
            if event == 'RECOVERY_ESCALATED': raise RuntimeError('crash')
            return orig(conn,now,event,payload,digest)
        with patch.object(engine,'_append_journal',side_effect=crash):
            with self.assertRaises(RuntimeError): self.event()
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],0)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes').fetchone()[0],1)
        with self.assertRaises(Rejected): self.app.cancel(op_id=self.op)
        self.assertEqual(sqlite3.connect(self.simpath).execute('SELECT count(*) FROM simulated_messages').fetchone()[0],0)
        self.app.close(); self.app=MandateApp(self.tmp.name)
        event = self.event(); self.assertIsNotNone(event)
        self.event(); self.assertEqual(self.app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],1)

    def test_crash_after_simulator_send_retry_and_restart_is_idempotent(self):
        event=self.event(); self.config(event)
        with self.assertRaises(RuntimeError): n.send(self.app.conn,self.sim,event_id=event,now=21,crash_after_simulator=True)
        self.assertEqual([x[1] for x in self.states(event)],['PENDING'])
        self.app.close(); self.app=MandateApp(self.tmp.name)
        sim=n.SimulatorNotificationAdapter(self.simpath)
        n.send(self.app.conn,sim,event_id=event,now=22)
        self.assertFalse(n.send(self.app.conn,sim,event_id=event,now=23)['sent'])
        with sqlite3.connect(self.simpath) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM simulated_messages').fetchone()[0],1)
        self.assertEqual([x[1] for x in self.states(event)],['PENDING','SENT'])
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],1)

    def test_send_failure_does_not_claim_sent_or_release(self):
        event=self.event(); self.config(event); before=self.exposure()
        with patch.object(self.sim,'send',side_effect=OSError('simulated failure')):
            with self.assertRaises(OSError): n.send(self.app.conn,self.sim,event_id=event,now=21)
        self.assertEqual([x[1] for x in self.states(event)],['PENDING'])
        self.assertEqual(self.exposure(),before)
        n.send(self.app.conn,self.sim,event_id=event,now=22)
        self.assertEqual(self.exposure(),before)

    def test_sent_delivered_and_authorized_acceptance_are_distinct(self):
        event=self.event(); self.config(event); before=self.exposure()
        n.send(self.app.conn,self.sim,event_id=event,now=21)
        with self.assertRaises(Rejected): n.delivered(self.app.conn,self.sim,event_id=event,now=22,confirmation='receipt')
        self.sim.confirm_delivery(event,0,'receipt')
        n.delivered(self.app.conn,self.sim,event_id=event,now=22,confirmation='receipt')
        for ident,accept in [(n.TestIdentity('test-primary',frozenset()),True),
                             (n.TestIdentity('not-primary',frozenset({n.OWNER_ROLE})),True),
                             (self.primary,False)]:
            with self.assertRaises(Rejected): n.acknowledge(self.app.conn,event_id=event,generation=0,now=23,identity=ident,accept=accept)
        n.acknowledge(self.app.conn,event_id=event,generation=0,now=23,identity=self.primary,accept=True)
        n.acknowledge(self.app.conn,event_id=event,generation=0,now=23,identity=self.primary,accept=True)
        self.assertEqual([x[1] for x in self.states(event)],['PENDING','SENT','DELIVERED','ACKNOWLEDGED'])
        self.assertEqual(self.exposure(),before)
        with self.assertRaises(Rejected): self.app.cancel(op_id=self.op)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes').fetchone()[0],1)
        self.assertTrue(self.app.state()['verification']['ok'])

    def test_timeout_reassignment_backup_secondary_no_auto_resolution(self):
        event=self.event(); self.config(event); before=self.exposure()
        with self.assertRaises(Rejected): n.check_timeout(self.app.conn,event_id=event,now=29)
        n.send(self.app.conn,self.sim,event_id=event,now=21)
        first=n.check_timeout(self.app.conn,event_id=event,now=30)
        self.assertEqual(first['next_target'],'test-backup')
        self.assertEqual(n.check_timeout(self.app.conn,event_id=event,now=30),first)
        n.send(self.app.conn,self.sim,event_id=event,now=32)
        second=n.check_timeout(self.app.conn,event_id=event,now=40)
        self.assertEqual(second['next_target'],'test-secondary')
        self.assertEqual([x[1] for x in self.states(event)], ['PENDING','SENT','UNACKNOWLEDGED','REASSIGNED','PENDING','SENT','UNACKNOWLEDGED','REASSIGNED','PENDING'])
        self.assertEqual(self.exposure(),before)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],1)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM financial_postings').fetchone()[0],0)

    def test_freeze_blocks_direct_coordinator_and_bound_simulator_calls(self):
        self.event(); a=execution._load_attempt(self.app.conn,self.aid); before=self.exposure()
        with self.assertRaises(Rejected) as x: self.app.cancel(op_id=self.op)
        self.assertEqual(x.exception.code,'RECOVERY_FROZEN')
        with self.assertRaises(Rejected): execution.prepare_execution(self.app.conn,now=20,op_id=self.op,command={'cmd':'try-new'})
        with self.assertRaises(Rejected): engine.settle_intent(self.app.conn,now=20,op_id=self.op,asset='SIMUSD',locator='x',payer_account='p',provider_account='v',command={'cmd':'settle-direct'})
        with self.assertRaises(Rejected): self.app.resolve_no_effect(op_id=self.op)
        with self.assertRaises(AdapterRejected): self.app.adapter.fence(a['idempotency_key'],a['request_digest'])
        with self.assertRaises(AdapterRejected): self.app.adapter.submit(a['idempotency_key'],json.loads(a['request_json']))
        self.assertEqual(self.exposure(),before)

    def test_freeze_before_marker_blocks_direct_dispatch(self):
        d = self.app.create_mandate(owner='x',agent='y')['d_id']
        c = self.app.propose_service(d_id=d,provider='z',price=10)
        op = self.app.authorize(d_id=d,commitment_id=c['commitment_id'])['op_id']
        aid=execution.prepare_execution(self.app.conn,now=20,op_id=op,command={'cmd':'other'})['attempt_id']
        self.app.recover(escalation_owner='test')
        with self.assertRaises(Rejected): execution.dispatch_execution(self.app.conn,self.app.adapter,now=20,attempt_id=aid)
        self.assertEqual(execution.attempt_status(self.app.conn,aid),'PREPARED')
        self.assertEqual(len(self.app.adapter.transfers()),0)

    def test_concurrent_freeze_waits_for_inflight_simulated_effect(self):
        # Existing unknown attempt is used only as fixture; create another op and
        # block while its simulator holds the coordinator write lock.
        d=self.app.create_mandate(owner='other',agent='agent')['d_id']
        c=self.app.propose_service(d_id=d,provider='vendor',price=10)
        op=self.app.authorize(d_id=d,commitment_id=c['commitment_id'])['op_id']
        aid=execution.prepare_execution(self.app.conn,now=20,op_id=op,command={'cmd':'race-prep'})['attempt_id']
        inside=threading.Event(); release=threading.Event(); freeze_started=threading.Event()
        original=FakeLedgerAdapter._submit_unqualified_fixture
        def blocked(adapter,key,request):
            inside.set()
            if not release.wait(5): raise RuntimeError('test timed out')
            return original(adapter,key,request)
        def dispatch():
            app=MandateApp(self.tmp.name)
            try: return execution.dispatch_execution(app.conn,app.adapter,now=20,attempt_id=aid)
            finally: app.close()
        # Opening another app while submit holds the lock would itself block on
        # setup, so create both connection-owning workers before opening the gate.
        def freeze():
            import sqlite3
            from midnight_mandate import store, recovery
            conn=store.connect(os.path.join(self.tmp.name,'mandate.sqlite3'))
            try:
                freeze_started.set(); recovery._freeze(conn,20,op)
            finally: conn.close()
        with patch.object(FakeLedgerAdapter,'_submit_unqualified_fixture',blocked):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                action=pool.submit(dispatch); self.assertTrue(inside.wait(5))
                f=pool.submit(freeze); self.assertTrue(freeze_started.wait(5))
                self.assertFalse(f.done()); release.set(); action.result(timeout=5); f.result(timeout=5)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes WHERE op_id=?',(op,)).fetchone()[0],1)
        self.assertEqual(len(self.app.adapter.transfers()),1)
        with self.assertRaises(Rejected): self.app.cancel(op_id=op)

    def test_concurrent_fence_linearizes_before_freeze(self):
        from midnight_mandate import recovery, store
        inside=threading.Event(); release=threading.Event(); started=threading.Event()
        original=FakeLedgerAdapter._fence_fixture
        def blocked(adapter,key,digest=None):
            inside.set()
            if not release.wait(5): raise RuntimeError('test timed out')
            return original(adapter,key,digest)
        def fence():
            conn=store.connect(os.path.join(self.tmp.name,'mandate.sqlite3'))
            try: return execution.resolve_no_effect(conn,self.app.adapter,now=20,attempt_id=self.aid)
            finally: conn.close()
        def freeze():
            conn=store.connect(os.path.join(self.tmp.name,'mandate.sqlite3'))
            try:
                started.set(); recovery._freeze(conn,20,self.op)
            finally: conn.close()
        with patch.object(FakeLedgerAdapter,'_fence_fixture',blocked):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                a=pool.submit(fence); self.assertTrue(inside.wait(5))
                f=pool.submit(freeze); self.assertTrue(started.wait(5))
                self.assertFalse(f.done()); release.set(); a.result(timeout=5); f.result(timeout=5)
        self.assertEqual(self.app.conn.execute('SELECT count(*) FROM recovery_freezes WHERE op_id=?',(self.op,)).fetchone()[0],1)
        with self.assertRaises(Rejected): self.app.cancel(op_id=self.op)
        with self.assertRaises(Rejected): execution.prepare_execution(self.app.conn,now=20,op_id=self.op,command={'cmd':'retry-after-freeze'})
        self.assertEqual(len(self.app.adapter.transfers()),0)

    def test_concurrent_freeze_precedes_cancel_without_releasing_exposure(self):
        from midnight_mandate import recovery, store
        d=self.app.create_mandate(owner='cancel-owner',agent='agent')['d_id']
        c=self.app.propose_service(d_id=d,provider='vendor',price=10)
        op=self.app.authorize(d_id=d,commitment_id=c['commitment_id'])['op_id']
        execution.prepare_execution(self.app.conn,now=20,op_id=op,command={'cmd':'cancel-race-prepare'})
        before=self.exposure(); inside=threading.Event(); release=threading.Event(); started=threading.Event()
        original=engine._append_journal
        def wait_for_cancel(conn,now,event,payload,digest):
            if event == 'RECOVERY_FREEZE' and payload['op_id'] == op:
                inside.set()
                if not release.wait(5): raise RuntimeError('test timed out')
            return original(conn,now,event,payload,digest)
        def freeze():
            conn=store.connect(os.path.join(self.tmp.name,'mandate.sqlite3'))
            try: recovery._freeze(conn,20,op)
            finally: conn.close()
        def cancel():
            conn=store.connect(os.path.join(self.tmp.name,'mandate.sqlite3'))
            try:
                started.set()
                return engine.cancel_intent(conn,now=20,op_id=op,asset='SIMUSD',command={'cmd':'cancel-race'})
            finally: conn.close()
        with patch.object(engine,'_append_journal',side_effect=wait_for_cancel):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f=pool.submit(freeze); self.assertTrue(inside.wait(5))
                a=pool.submit(cancel); self.assertTrue(started.wait(5))
                self.assertFalse(a.done()); release.set(); f.result(timeout=5)
                with self.assertRaises(Rejected) as exc: a.result(timeout=5)
                self.assertEqual(exc.exception.code,'RECOVERY_FROZEN')
        self.assertEqual(self.exposure(),before)
        self.assertEqual(self.app.conn.execute('SELECT status FROM reservations WHERE op_id=?',(op,)).fetchone()[0],'AuthorizedReserved')

    def test_missing_config_bad_adapter_and_no_implicit_defaults(self):
        event=self.event()
        with self.assertRaises(Rejected): n.send(self.app.conn,self.sim,event_id=event,now=20)
        with self.assertRaises(ValueError): n.configure(self.app.conn,event_id=event,now=20,timeout=0,primary='a',backup='b',secondary='c')
        self.config(event)
        with self.assertRaises(ValueError): n.send(self.app.conn,object(),event_id=event,now=21)
        self.assertEqual([x[1] for x in self.states(event)],['PENDING'])

if __name__ == '__main__': unittest.main()
