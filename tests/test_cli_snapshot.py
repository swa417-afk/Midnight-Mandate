import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from midnight_mandate.app import MandateApp


class SnapshotCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'store #1'

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, '-B', '-m', 'midnight_mandate.merkle_cli',
             *args, '--dir', str(self.root)],
            capture_output=True, text=True, timeout=10)

    def test_missing_store_is_not_initialized(self):
        result = self.invoke('checkpoint')
        self.assertFalse(self.root.exists())
        self.assertEqual(result.returncode, 2)

    def test_existing_store_and_output_are_preserved(self):
        app = MandateApp(self.root)
        try:
            app.create_mandate(owner='synthetic', agent='demo')
            before = app.conn.execute('SELECT * FROM meta ORDER BY key').fetchall()
            cp = self.invoke('checkpoint')
            self.assertEqual(cp.returncode, 0, cp.stderr)
            proof = self.invoke('proof', '--seq', '1')
            self.assertEqual(proof.returncode, 0, proof.stderr)
            self.assertEqual(json.loads(cp.stdout)['merkle_root'],
                             json.loads(proof.stdout)['merkle_root'])
            out = self.root / 'prior.json'
            out.write_text(cp.stdout)
            self.assertEqual(self.invoke('verify-checkpoint', '--checkpoint', str(out)).returncode, 0)
            self.assertEqual(self.invoke('proof', '--seq', '1', '--out', str(out)).returncode, 2)
            self.assertEqual(out.read_text(), cp.stdout)
            self.assertEqual(before, app.conn.execute('SELECT * FROM meta ORDER BY key').fetchall())
        finally:
            app.close()
