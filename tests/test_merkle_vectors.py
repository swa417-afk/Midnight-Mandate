import json
from pathlib import Path
import unittest

from midnight_mandate.canonical import event_digest
from midnight_mandate.merkle import (
    build_commitment, create_inclusion_proof, verify_inclusion_proof,
)


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "gsp-merkle-vectors-v0.1.json"


class MerkleGoldenVectorTests(unittest.TestCase):
    def test_fixture_event_digests_checkpoint_and_root(self):
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        entries = []
        for row in fixture["events"]:
            self.assertEqual(event_digest(row["event"]), row["evidence_digest"])
            entries.append({
                "sequence": row["sequence"],
                "evidence_digest": row["evidence_digest"],
            })
        checkpoint = build_commitment(entries, subject=fixture["subject"])
        self.assertEqual(checkpoint["merkle_root"], fixture["root"])
        self.assertEqual(checkpoint["checkpoint_digest"], fixture["checkpoint_digest"])
        self.assertEqual(checkpoint["leaf_count"], len(fixture["events"]))

    def test_independent_fixture_proofs(self):
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        entries = [
            {"sequence": row["sequence"], "evidence_digest": row["evidence_digest"]}
            for row in fixture["events"]
        ]
        checkpoint = build_commitment(entries, subject=fixture["subject"])
        for proof in fixture["proofs"]:
            self.assertTrue(verify_inclusion_proof(proof, fixture["root"],
                                                   expected_subject=fixture["subject"]))
            generated = create_inclusion_proof(entries, proof["sequence"], checkpoint)
            self.assertEqual(generated["siblings"], proof["siblings"])
            self.assertEqual(generated["merkle_root"], fixture["root"])
            self.assertEqual(generated["checkpoint_digest"], fixture["checkpoint_digest"])


if __name__ == "__main__":
    unittest.main()
