import tempfile
import unittest

from midnight_mandate.app import MandateApp
from midnight_mandate.merkle import (
    create_journal_checkpoint,
    create_journal_inclusion_proof,
    verify_journal_checkpoint,
    verify_journal_inclusion_proof,
)


class MandateJournalMerkleIntegrationTests(unittest.TestCase):
    def test_real_mandate_app_journal_checkpoint_and_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = MandateApp(tmp)
            try:
                app.create_mandate(
                    owner="synthetic-owner",
                    agent="synthetic-agent",
                    cap_owner=100,
                    cap_policy=100,
                    cap_delegation=60,
                    max_tx=50,
                    fund_owner=100,
                )
                checkpoint = create_journal_checkpoint(app.conn)
                self.assertGreater(checkpoint["leaf_count"], 0)
                self.assertTrue(verify_journal_checkpoint(app.conn, checkpoint)["ok"])

                proof = create_journal_inclusion_proof(app.conn, 1)
                self.assertTrue(
                    verify_journal_inclusion_proof(proof, checkpoint["merkle_root"])
                )
                self.assertEqual(proof["event"]["seq"], "1")
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
