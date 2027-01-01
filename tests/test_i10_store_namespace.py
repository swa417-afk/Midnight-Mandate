"""Independent simulator stores have scoped, durable recovery identifiers."""
import concurrent.futures
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from midnight_mandate import notifications, recovery, store
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected


class NamespaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def app_with_attempt(self, name, fault='timeout_before'):
        path = os.path.join(self.tmp.name, name)
        app = MandateApp(path)
        d = app.create_mandate(owner='payer', agent='agent')['d_id']
        c = app.propose_service(d_id=d, provider='vendor', price=20)
        op = app.authorize(d_id=d, commitment_id=c['commitment_id'])['op_id']
        app.inject_fault(name=fault)
        app.execute(op_id=op)
        return app, op

    @staticmethod
    def namespace(conn):
        return conn.execute("SELECT value FROM meta WHERE key='recovery_namespace_v1'").fetchone()[0]

    @staticmethod
    def event(app):
        finding = app.recover(escalation_owner='test-owner')['findings'][0]
        event = app.conn.execute('SELECT event_id FROM escalation_events').fetchone()[0]
        assert event == finding['finding_key']
        return event

    def test_independent_stores_shared_simulator_and_repeat(self):
        a, op_a = self.app_with_attempt('a')
        b, op_b = self.app_with_attempt('b')
        self.addCleanup(a.close); self.addCleanup(b.close)
        self.assertEqual(op_a, op_b)
        self.assertEqual(a.conn.execute('SELECT attempt_id,idempotency_key,request_digest,status FROM executions').fetchone(),
                         b.conn.execute('SELECT attempt_id,idempotency_key,request_digest,status FROM executions').fetchone())
        self.assertNotEqual(self.namespace(a.conn), self.namespace(b.conn))
        event_a, event_b = self.event(a), self.event(b)
        self.assertNotEqual(event_a, event_b)
        self.assertEqual(self.event(a), event_a); self.assertEqual(self.event(b), event_b)
        self.assertEqual(a.recover(escalation_owner='second-label')['findings'][0]['finding_key'], event_a)
        self.assertEqual(a.conn.execute('SELECT count(*) FROM recovery_escalations').fetchone()[0], 2)
        sim = notifications.SimulatorNotificationAdapter(os.path.join(self.tmp.name, 'shared-simulator.db'))
        for app, event, target in ((a,event_a,'a-primary'), (b,event_b,'b-primary')):
            notifications.configure(app.conn,event_id=event,now=20,timeout=10,primary=target,backup='backup',secondary='secondary')
            notifications.send(app.conn,sim,event_id=event,now=21)
            self.assertEqual(app.conn.execute('SELECT count(*) FROM recovery_findings').fetchone()[0],1)
            self.assertEqual(app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],1)
            self.assertEqual(app.conn.execute('SELECT count(*) FROM notification_requests').fetchone()[0],1)
        with sqlite3.connect(sim.path) as db:
            self.assertEqual(set(db.execute('SELECT event_id,generation,target FROM simulated_messages')),
                             {(event_a,0,'a-primary'),(event_b,0,'b-primary')})

    def test_restart_in_new_python_process_preserves_namespace_and_event(self):
        app, _ = self.app_with_attempt('restart')
        path = app.data_dir
        namespace = self.namespace(app.conn)
        event = self.event(app)
        app.close()
        code = ("import sys; from midnight_mandate.app import MandateApp; "
                "a=MandateApp(sys.argv[1]); "
                "print(a.conn.execute(\"SELECT value FROM meta WHERE key='recovery_namespace_v1'\").fetchone()[0]); "
                "print(a.recover(escalation_owner='test-owner')['findings'][0]['finding_key']); "
                "print(a.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0]); a.close()")
        child = subprocess.run([sys.executable, '-c', code, path], capture_output=True, text=True, check=True)
        self.assertEqual(child.stdout.splitlines(), [namespace, event, '1'])
        app = MandateApp(path); self.addCleanup(app.close)
        self.assertEqual(self.event(app), event)

    def test_concurrent_recovery_dedupes_both_finding_paths(self):
        for fault in ('timeout_before', 'drop_response'):
            with self.subTest(fault=fault):
                app, _ = self.app_with_attempt(fault, fault)
                path = app.data_dir
                self.addCleanup(app.close)
                barrier = threading.Barrier(2)
                def worker(_):
                    other = MandateApp(path)
                    try:
                        barrier.wait(timeout=10)
                        return other.recover(escalation_owner='test-owner')['findings'][0]['finding_key']
                    finally:
                        other.close()
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(pool.map(worker, range(2)))
                self.assertEqual(results[0], results[1])
                self.assertEqual(app.conn.execute('SELECT count(*) FROM escalation_events').fetchone()[0],1)
                self.assertEqual(app.conn.execute('SELECT count(*) FROM notification_requests').fetchone()[0],1)
                self.assertEqual(app.conn.execute("SELECT count(*) FROM journal WHERE event_type='RECOVERY_ESCALATED'").fetchone()[0],1)
                self.assertEqual(self.event(app), results[0])

    def test_concurrent_pristine_initialization_has_one_stable_namespace(self):
        path = os.path.join(self.tmp.name, 'fresh.db')
        first, second = store.connect(path), store.connect(path)
        first.close(); second.close()  # establish WAL before racing init
        barrier = threading.Barrier(2)
        def worker(_):
            conn = store.connect(path)
            try:
                barrier.wait(timeout=10)
                store.init_schema(conn)
                return self.namespace(conn)
            finally:
                conn.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            namespaces = list(pool.map(worker, range(2)))
        self.assertEqual(namespaces[0], namespaces[1])
        conn = store.connect(path); self.addCleanup(conn.close)
        store.init_schema(conn)
        self.assertEqual(self.namespace(conn), namespaces[0])

    def test_failed_initialization_rolls_back_schema_and_metadata(self):
        conn = store.connect(os.path.join(self.tmp.name, 'failure.db'))
        self.addCleanup(conn.close)
        with patch('midnight_mandate.store.uuid.uuid4', side_effect=OSError('injected failure')):
            with self.assertRaises(OSError): store.init_schema(conn)
        self.assertFalse(conn.in_transaction)
        self.assertIsNone(conn.execute("SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone())
        store.init_schema(conn)
        self.assertTrue(self.namespace(conn))

    def test_process_death_during_initialization_cannot_leave_partial_schema(self):
        path = os.path.join(self.tmp.name, 'crash.db')
        code = ("import os,sys; from midnight_mandate import store; "
                "c=store.connect(sys.argv[1]); "
                "store.uuid.uuid4=lambda: os._exit(71); store.init_schema(c)")
        child = subprocess.run([sys.executable, '-c', code, path], capture_output=True, text=True)
        self.assertEqual(child.returncode, 71, child.stderr)
        conn = store.connect(path); self.addCleanup(conn.close)
        self.assertIsNone(conn.execute("SELECT 1 FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' LIMIT 1").fetchone())
        store.init_schema(conn)
        self.assertTrue(self.namespace(conn))

    def test_any_existing_user_object_is_not_a_pristine_store(self):
        for object_sql in ('CREATE TABLE sqlitex (v TEXT)', 'CREATE VIEW existing_view AS SELECT 1'):
            with self.subTest(object_sql=object_sql):
                conn = sqlite3.connect(':memory:', isolation_level=None)
                try:
                    conn.execute(object_sql)
                    store.init_schema(conn)
                    self.assertEqual(conn.execute('PRAGMA foreign_keys').fetchone(), (1,))
                    self.assertIsNone(conn.execute("SELECT value FROM meta WHERE key='recovery_namespace_v1'").fetchone())
                    with self.assertRaises(Rejected): recovery._require_supported(conn)
                finally:
                    conn.close()

    def test_namespace_is_immutable_under_normal_sql(self):
        app, _ = self.app_with_attempt('immutable'); self.addCleanup(app.close)
        value = self.namespace(app.conn)
        for sql, params in (("UPDATE meta SET value='bad' WHERE key='recovery_namespace_v1'", ()),
                            ("DELETE FROM meta WHERE key='recovery_namespace_v1'", ()),
                            ("INSERT OR REPLACE INTO meta VALUES ('recovery_namespace_v1',?)", (value,)),
                            ("UPDATE meta SET key='recovery_namespace_v1' WHERE key='recovery_outbox_protocol'", ())):
            with self.assertRaises(sqlite3.IntegrityError): app.conn.execute(sql, params)
        self.assertEqual(self.namespace(app.conn), value)

    def test_missing_and_invalid_namespace_fail_closed_including_direct_send(self):
        for replacement in (None, '', 'not-a-uuid', '00000000000000000000000000000000'):
            with self.subTest(replacement=replacement):
                app, _ = self.app_with_attempt('bad-' + str(replacement))
                self.addCleanup(app.close)
                event = self.event(app)
                notifications.configure(app.conn,event_id=event,now=20,timeout=10,primary='p',backup='b',secondary='s')
                sim = notifications.SimulatorNotificationAdapter(os.path.join(app.data_dir,'notifications.db'))
                app.conn.execute('DROP TRIGGER recovery_namespace_no_delete')
                app.conn.execute('DROP TRIGGER recovery_namespace_no_update')
                if replacement is None:
                    app.conn.execute("DELETE FROM meta WHERE key='recovery_namespace_v1'")
                else:
                    app.conn.execute("UPDATE meta SET value=? WHERE key='recovery_namespace_v1'", (replacement,))
                app.close(); app = MandateApp(app.data_dir); self.addCleanup(app.close)
                for action in (lambda: app.recover(escalation_owner='test-owner'),
                               lambda: notifications.send(app.conn,sim,event_id=event,now=21)):
                    with self.assertRaises(Rejected) as exc: action()
                    self.assertEqual(exc.exception.code, 'LEGACY_RECOVERY_UNSUPPORTED')
                app.conn.execute('BEGIN IMMEDIATE')
                try:
                    with self.assertRaises(Rejected) as exc:
                        sim.send(app.conn,event,0,'p')
                    self.assertEqual(exc.exception.code, 'LEGACY_RECOVERY_UNSUPPORTED')
                finally: app.conn.rollback()
                with sqlite3.connect(sim.path) as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM simulated_messages').fetchone()[0],0)
                row = app.conn.execute("SELECT value FROM meta WHERE key='recovery_namespace_v1'").fetchone()
                self.assertEqual(row, None if replacement is None else (replacement,))

    def test_existing_protocol_two_store_never_gets_namespace_backfill(self):
        path = os.path.join(self.tmp.name, 'legacy.db')
        conn = store.connect(path); self.addCleanup(conn.close)
        conn.execute('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        conn.execute("INSERT INTO meta VALUES ('recovery_outbox_protocol','2')")
        store.init_schema(conn); store.init_schema(conn)
        self.assertIsNone(conn.execute("SELECT value FROM meta WHERE key='recovery_namespace_v1'").fetchone())
        with self.assertRaises(Rejected) as exc: recovery._require_supported(conn)
        self.assertEqual(exc.exception.code, 'LEGACY_RECOVERY_UNSUPPORTED')


if __name__ == '__main__':
    unittest.main()
