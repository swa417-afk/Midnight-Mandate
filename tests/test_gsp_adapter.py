import hashlib
import unittest

from midnight_mandate.gsp_adapter import (
    create_gsp_attestation_checkpoint,
    create_gsp_attestation_inclusion_proof,
    verify_gsp_attestation_inclusion_proof,
)


class GSPAttestationAdapterTests(unittest.TestCase):
    def setUp(self):
        self.attestations = [
            {"sequence": i, "attestation_digest": hashlib.sha256(
                f"synthetic-gsp-receipt-{i}".encode()
            ).hexdigest()}
            for i in range(1, 6)
        ]
        self.subject = "GSP-MORAL-RECEIPT:SYNTHETIC-TEST-DOMAIN"

    def test_checkpoint_and_receipt_inclusion(self):
        checkpoint = create_gsp_attestation_checkpoint(self.attestations, self.subject)
        proof = create_gsp_attestation_inclusion_proof(self.attestations, 3, checkpoint)
        self.assertTrue(verify_gsp_attestation_inclusion_proof(
            proof, checkpoint["merkle_root"],
            expected_subject=self.subject,
            expected_checkpoint_digest=checkpoint["checkpoint_digest"],
        ))
        self.assertEqual(checkpoint["subject"], self.subject)
        self.assertEqual(proof["sequence"], 3)

    def test_tampered_digest_is_not_included(self):
        checkpoint = create_gsp_attestation_checkpoint(self.attestations, self.subject)
        proof = create_gsp_attestation_inclusion_proof(self.attestations, 3, checkpoint)
        proof["evidence_digest"] = "0" * 64
        self.assertFalse(verify_gsp_attestation_inclusion_proof(
            proof, checkpoint["merkle_root"], expected_subject=self.subject
        ))

    def test_rejects_wrong_subject_and_bad_digest(self):
        with self.assertRaises(ValueError):
            create_gsp_attestation_checkpoint(self.attestations, "MIDNIGHT-MANDATE")
        bad = [dict(self.attestations[0], attestation_digest="not-a-digest")]
        with self.assertRaises(ValueError):
            create_gsp_attestation_checkpoint(bad, self.subject)

    def test_namespace_substitution_rejected(self):
        checkpoint = create_gsp_attestation_checkpoint(self.attestations, self.subject)
        proof = create_gsp_attestation_inclusion_proof(self.attestations, 3, checkpoint)
        self.assertFalse(verify_gsp_attestation_inclusion_proof(
            proof, checkpoint["merkle_root"],
            expected_subject="GSP-MORAL-RECEIPT:OTHER-DOMAIN"
        ))


if __name__ == "__main__":
    unittest.main()
