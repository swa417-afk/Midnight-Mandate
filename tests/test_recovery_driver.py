"""I10: manually initiated, non-dispatching simulator recovery."""
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from midnight_mandate import execution
from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = MandateApp(self.tmp.name)
        self.addCleanup(lambda: self.app.close())
        self.d = self.app.create_mandate(owner='payer', agent='agent')['d_id']
        self.op = self.new_op()

    def new_op(self):
        deal = self.app.propose_service(d_id=self.d, provider='vendor', price=20)
        return self.app.authorize(d_id=self.d, commitment_id=deal['commitment_id'])['op_id']

    def recover(self, owner='oncall-recovery'):
        with patch.object(self.app.adapter, 'submit', side_effect=AssertionError('submit')), \
             patch.object(self.app.adapter, 'fence', side_effect=AssertionError('fence')), \
             patch.object(execution, 'settle_from_attempt', side_effect=AssertionError('settle')), \
             patch.object(execution, 'resolve_no_effect', side_effect=AssertionError('fence')):
            return self.app.recover(escalation_owner=owner)

    def counts(self):
        return tuple(self.app.conn.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                     for table in ('recovery_findings', 'recovery_escalations', 'observations',
                                   'financial_postings', 'journal'))

    def held(self, amount=20, disputed=False):
        for scope in self.app.state()['scopes']:
            self.assertEqual((scope['A'], scope['C'], scope['R'], scope['D']),
                             (amount, 0, 0 if disputed else amount, amount if disputed else 0))
        self.assertEqual(self.app.state()['postings'], [])

    def test_drop_response_recover_repeat_and_reopen_no_duplicate_effect_or_posting(self):
        self.app.inject_fault(name='drop_response')
        self.assertEqual(self.app.execute(op_id=self.op)['status'], 'UNKNOWN')
        self.app.close(); self.app = MandateApp(self.tmp.name)
        one = self.recover()
        self.assertEqual(one['findings'][0]['status'], 'OBSERVED_PROVISIONAL')
        counts = self.counts()
        self.app.advance_clock(seconds=1)
        self.assertEqual(self.recover()['findings'][0]['finding_key'], one['findings'][0]['finding_key'])
        self.assertEqual(self.counts(), counts)
        self.app.close(); self.app = MandateApp(self.tmp.name)
        self.recover()
        self.assertEqual(self.counts(), counts)
        self.assertEqual(len(self.app.adapter.transfers()), 1)
        self.held()
        self.assertEqual(self.app.conn.execute('SELECT owner,status FROM recovery_escalations').fetchall(),
                         [('oncall-recovery', 'OPEN')])

    def test_recovery_after_fresh_python_process(self):
        self.app.inject_fault(name='drop_response'); self.app.execute(op_id=self.op)
        self.app.close()
        code = ("import sys; from midnight_mandate.app import MandateApp; "
                "a=MandateApp(sys.argv[1]); r=a.recover(escalation_owner='process-owner'); "
                "print(r['findings'][0]['status']); a.close()")
        result = subprocess.run([sys.executable, '-c', code, self.tmp.name], check=True,
                                capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), 'OBSERVED_PROVISIONAL')
        self.app = MandateApp(self.tmp.name)
        self.assertEqual(len(self.app.adapter.transfers()), 1)
        self.assertEqual(self.app.conn.execute('SELECT owner FROM recovery_escalations').fetchall(),
                         [('process-owner',)])
        self.held()

    def test_empty_lookup_outage_repeat_preserves_exposure_and_owner(self):
        self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=self.op)
        self.assertEqual(self.recover()['findings'][0]['finding'], 'UNRESOLVED')
        with patch.object(self.app.adapter, 'query', side_effect=ConnectionError):
            result = self.recover()
            self.assertEqual(result['findings'][0]['finding'], 'SOURCE_UNAVAILABLE')
            counts = self.counts(); self.recover(); self.assertEqual(self.counts(), counts)
        self.held()
        with self.assertRaises(Rejected): self.app.cancel(op_id=self.op)
        self.app.advance_clock(seconds=30); self.app.expire(op_id=self.op)
        self.recover(); self.held(disputed=True)
        self.assertEqual(len(self.app.adapter.transfers()), 0)
        self.assertEqual(self.app.conn.execute('SELECT DISTINCT owner FROM recovery_escalations').fetchall(),
                         [('oncall-recovery',)])

    def test_local_rail_database_outage_is_escalated(self):
        self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=self.op)
        with patch.object(self.app.adapter, 'query', side_effect=sqlite3.OperationalError('unavailable')):
            self.assertEqual(self.recover()['findings'][0]['finding'], 'SOURCE_UNAVAILABLE')
        self.held()

    def test_all_attempts_of_same_outstanding_operation_are_enumerated(self):
        self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=self.op)
        self.app.resolve_no_effect(op_id=self.op)  # explicit, before recovery
        execution.prepare_execution(self.app.conn, now=self.app.clock.now(), op_id=self.op,
                                    command={'cmd': 'prepare-second'})
        result = self.recover()
        self.assertEqual(result['attempts_examined'], 2)
        self.assertEqual({f['status'] for f in result['findings']}, {'FAILED_NO_EFFECT', 'PREPARED'})
        self.held()

    def test_provisional_receipt_survives_outage_and_missing_lookup(self):
        self.app.execute(op_id=self.op)
        aid = self.app.latest_attempt(self.op)
        before = execution._load_attempt(self.app.conn, aid)
        with patch.object(self.app.adapter, 'query', side_effect=TimeoutError): self.recover()
        with patch.object(self.app.adapter, 'query', return_value=None): self.recover()
        self.assertEqual(execution._load_attempt(self.app.conn, aid), before)
        self.held()

    def test_final_observation_does_not_settle_and_repeated_runs_are_idempotent(self):
        self.app.execute(op_id=self.op); self.app.mine(blocks=2)
        self.assertEqual(self.recover()['findings'][0]['status'], 'OBSERVED_FINAL')
        counts = self.counts(); self.recover(); self.assertEqual(self.counts(), counts)
        self.held(); self.assertEqual(len(self.app.adapter.transfers()), 1)

    def test_enumerates_every_outstanding_attempt_including_prepared(self):
        execution.prepare_execution(self.app.conn, now=self.app.clock.now(), op_id=self.op,
                                    command={'cmd': 'prepare-test'})
        other = self.new_op(); self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=other)
        result = self.recover()
        self.assertEqual(result['attempts_examined'], 2)
        self.assertEqual({f['op_id'] for f in result['findings']}, {self.op, other})
        self.assertEqual(len(self.app.adapter.transfers()), 0)
        self.held(amount=40)

    def test_named_owner_required_and_separate_owner_escalation(self):
        self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=self.op)
        for value in ('', '  ', None):
            with self.assertRaises(ValueError): self.app.recover(escalation_owner=value)
        self.recover('alice'); self.recover('bob'); self.recover('alice')
        self.assertEqual(self.app.conn.execute('SELECT COUNT(*) FROM recovery_findings').fetchone()[0], 1)
        self.assertEqual(self.app.conn.execute('SELECT owner,status FROM recovery_escalations ORDER BY owner').fetchall(),
                         [('alice', 'OPEN'), ('bob', 'OPEN')])

    def test_incompatible_observation_is_recorded_without_overwriting(self):
        self.app.execute(op_id=self.op)
        aid = self.app.latest_attempt(self.op)
        before = execution._load_attempt(self.app.conn, aid)
        altered = json.loads(before['receipt_json']); altered['locator']['transaction_id'] = 'different'
        with patch.object(self.app.adapter, 'query', return_value=altered):
            self.assertEqual(self.recover()['findings'][0]['finding'], 'POSSIBLE_CONTRADICTION')
        self.assertEqual(execution._load_attempt(self.app.conn, aid), before)
        self.held()

    def test_unqualified_positive_evidence_not_accepted(self):
        self.app.inject_fault(name='drop_response'); self.app.execute(op_id=self.op)
        record = self.app.adapter.query(execution._load_attempt(self.app.conn, self.app.latest_attempt(self.op))['idempotency_key'])
        record['mac'] = 'invalid'
        with patch.object(self.app.adapter, 'query', return_value=record):
            finding = self.recover()['findings'][0]
        self.assertEqual(finding['finding'], 'EVIDENCE_NOT_ACCEPTED')
        self.assertEqual(finding['detail'], 'EVIDENCE_AUTHENTICATION')
        self.assertEqual(execution.attempt_status(self.app.conn, self.app.latest_attempt(self.op)), 'UNKNOWN')
        self.held()

    def test_post_finality_and_settled_operations_not_monitored(self):
        self.app.execute(op_id=self.op); self.app.mine(blocks=2); self.app.reconcile(op_id=self.op)
        self.app.settle(op_id=self.op)
        self.assertEqual(self.recover()['attempts_examined'], 0)
        self.assertEqual(self.recover()['attempts_examined'], 0)
        self.assertEqual(len(self.app.state()['postings']), 1)
        self.assertEqual(len(self.app.adapter.transfers()), 1)

    def test_recovery_findings_journal_verifies(self):
        self.app.inject_fault(name='timeout_before'); self.app.execute(op_id=self.op); self.recover()
        self.assertTrue(self.app.state()['verification']['ok'])
        self.assertEqual(self.app.conn.execute("SELECT count(*) FROM journal WHERE event_type='RECOVERY_ESCALATED'").fetchone()[0], 1)
