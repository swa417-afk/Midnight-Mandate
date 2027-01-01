"""Candidate-lineage regression for durable exposure across abrupt process exit.

SWD engineering attribution remains Sierra Warren / SWD LLC.
These are synthetic simulator checks, without SIP authority or native rail claims.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from midnight_mandate.app import MandateApp
from midnight_mandate.errors import Rejected
from midnight_mandate import execution


CHILD = """
import json
import os
import sys
from midnight_mandate.app import MandateApp
from midnight_mandate.execution import SimulatedCrash

app = MandateApp(sys.argv[1])
mandate = app.create_mandate(owner='synthetic-owner', agent='synthetic-agent')
deal = app.propose_service(d_id=mandate['d_id'], provider='synthetic-vendor', price=20)
op = app.authorize(d_id=mandate['d_id'], commitment_id=deal['commitment_id'])['op_id']
print(json.dumps({'op': op}), flush=True)
mode = sys.argv[2]
try:
    if mode == 'drop_response':
        app.inject_fault(name=mode)
        assert app.execute(op_id=op)['status'] == 'UNKNOWN'
    else:
        app.execute(op_id=op, crash=mode)
        raise AssertionError('crash hook did not run')
except SimulatedCrash:
    pass
# Bypass close(), cleanup handlers and normal interpreter teardown.
os._exit(73)
"""


class ObligationContinuityProcessTests(unittest.TestCase):
    def assert_exposure(self, app, *, disputed):
        scopes = app.state()['scopes']
        self.assertEqual({s['scope_type'] for s in scopes},
                         {'owner', 'policy', 'delegation'})
        self.assertEqual(len(scopes), 3)
        expected = (20, 0, 0, 20, 20) if disputed else (20, 0, 20, 0, 20)
        for scope in scopes:
            self.assertEqual(tuple(scope[k] for k in ('A', 'C', 'R', 'D', 'O')),
                             expected, scope)
        self.assertEqual(app.conn.execute('SELECT COUNT(*) FROM executions').fetchone()[0], 1)
        self.assertEqual(app.conn.execute('SELECT COUNT(*) FROM financial_postings').fetchone()[0], 0)

    def assert_blocked(self, app, op, *, frozen=True):
        for action in (app.execute, app.cancel):
            with self.assertRaises(Rejected) as caught:
                action(op_id=op)
            expected = 'RECOVERY_FROZEN' if frozen else (
                'ATTEMPT_ACTIVE' if action == app.execute else 'POSSIBLE_EFFECT')
            self.assertEqual(caught.exception.code, expected)
        result = execution.dispatch_execution(
            app.conn, app.adapter, now=app.clock.now(),
            attempt_id=app.latest_attempt(op))
        self.assertFalse(result['sent'])

    def exercise_exit(self, mode, expected_effects):
        with tempfile.TemporaryDirectory(prefix='mandate-continuity-') as root:
            child = subprocess.run(
                [sys.executable, '-I', '-B', '-c',
                 "import sys; sys.path.insert(0, sys.argv.pop(1)); " + CHILD,
                 str(Path(__file__).resolve().parents[1]), root, mode],
                capture_output=True, text=True, timeout=20)
            self.assertEqual(child.returncode, 73, child.stderr)
            op = json.loads(child.stdout)['op']
            app = MandateApp(root)
            try:
                self.assertEqual(len(app.adapter.transfers()), expected_effects)
                self.assert_exposure(app, disputed=False)
                with patch.object(app.adapter, 'submit', side_effect=AssertionError('blind submit')), \
                     patch.object(app.adapter, 'fence', side_effect=AssertionError('automatic fence')), \
                     patch.object(app.adapter, 'query', side_effect=ConnectionError('synthetic outage')):
                    self.assert_blocked(app, op, frozen=False)
                    self.assert_exposure(app, disputed=False)
                    finding = app.recover(escalation_owner='synthetic-oncall')['findings'][0]
                    self.assertEqual(finding['finding'], 'SOURCE_UNAVAILABLE')
                    self.assert_blocked(app, op)
                    self.assert_exposure(app, disputed=False)
                app.close()
                app = MandateApp(root)
                with patch.object(app.adapter, 'submit', side_effect=AssertionError('blind submit')), \
                     patch.object(app.adapter, 'fence', side_effect=AssertionError('automatic fence')):
                    self.assert_blocked(app, op)
                    app.advance_clock(seconds=30)
                    app.expire(op_id=op)
                    self.assert_exposure(app, disputed=True)
                    app.mine(blocks=2)
                    finding = app.recover(escalation_owner='synthetic-oncall')['findings'][0]
                    expected_status = 'OBSERVED_FINAL' if expected_effects else 'DISPATCHING'
                    self.assertEqual(finding['status'], expected_status)
                    before = app.conn.execute('SELECT COUNT(*) FROM journal').fetchone()[0]
                    app.recover(escalation_owner='synthetic-oncall')
                    self.assertEqual(app.conn.execute('SELECT COUNT(*) FROM journal').fetchone()[0], before)
                    self.assert_blocked(app, op)
                    with self.assertRaises(Rejected) as caught:
                        app.settle(op_id=op)
                    self.assertEqual(caught.exception.code,
                                     'RECOVERY_FROZEN' if expected_effects else 'NOT_FINAL')
                    self.assert_exposure(app, disputed=True)
                    self.assertEqual(len(app.adapter.transfers()), expected_effects)
                    self.assertTrue(app.state()['verification']['ok'])
            finally:
                app.close()

    def test_marker_only_exit_retains_exposure_without_inventing_no_effect(self):
        self.exercise_exit('after_marker', 0)

    def test_effect_before_observation_exit_retains_exposure_until_manual_disposition(self):
        self.exercise_exit('after_adapter', 1)

    def test_lost_response_exit_retains_exposure_through_recovery_and_expiry(self):
        self.exercise_exit('drop_response', 1)
