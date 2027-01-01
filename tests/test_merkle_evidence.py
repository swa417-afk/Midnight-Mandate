import json
import sqlite3
import unittest

from midnight_mandate.canonical import GENESIS_DIGEST, event_digest
from midnight_mandate.merkle import (
    build_commitment, create_inclusion_proof, create_journal_checkpoint,
    create_journal_inclusion_proof, leaf_hash, verify_checkpoint_envelope,
    verify_inclusion_proof, verify_journal_checkpoint,
    verify_journal_inclusion_proof,
)


def make_entries(count, first_sequence=1):
    entries, previous = [], GENESIS_DIGEST
    for offset in range(count):
        sequence = first_sequence + offset
        event = {
            "seq": str(sequence), "prev_digest": previous,
            "event_type": "SYNTHETIC_TEST_EVENT",
            "payload": {"ordinal": str(sequence)},
            "command_digest": f"{sequence:064x}", "ts": str(sequence),
        }
        digest = event_digest(event)
        entries.append({
            "sequence": sequence, "evidence_digest": digest, "event": event,
        })
        previous = digest
    return entries


def make_journal(entries):
    conn = sqlite3.connect(":memory:")
    conn.execute("""CREATE TABLE journal (
        seq INTEGER PRIMARY KEY, prev_digest TEXT NOT NULL, event_digest TEXT NOT NULL,
        event_type TEXT NOT NULL, payload_json TEXT NOT NULL,
        command_digest TEXT NOT NULL, ts INTEGER NOT NULL
    )""")
    for item in entries:
        event = item["event"]
        conn.execute(
            "INSERT INTO journal VALUES (?,?,?,?,?,?,?)",
            (int(event["seq"]), event["prev_digest"], item["evidence_digest"],
             event["event_type"], json.dumps(event["payload"], sort_keys=True),
             event["command_digest"], int(event["ts"])),
        )
    return conn


class MerkleEvidenceTests(unittest.TestCase):
    def test_empty_commitment_is_deterministic_and_subject_bound(self):
        cp = build_commitment([])
        self.assertEqual(cp["leaf_count"], 0)
        self.assertIsNone(cp["first_sequence"])
        self.assertIsNone(cp["last_sequence"])
        self.assertTrue(verify_checkpoint_envelope(cp))
        self.assertNotEqual(
            build_commitment([], subject="GSP-A")["merkle_root"],
            build_commitment([], subject="GSP-B")["merkle_root"],
        )

    def test_single_leaf(self):
        entries = make_entries(1)
        checkpoint = build_commitment(entries)
        proof = create_inclusion_proof(entries, 1, checkpoint)
        self.assertEqual(len(proof["siblings"]), 0)
        self.assertTrue(verify_inclusion_proof(proof, checkpoint["merkle_root"]))

    def test_all_inclusions_across_odd_and_even_tree_sizes(self):
        for count in range(1, 18):
            entries = make_entries(count, first_sequence=7)
            checkpoint = build_commitment(entries)
            for item in entries:
                proof = create_inclusion_proof(entries, item["sequence"], checkpoint)
                self.assertTrue(
                    verify_inclusion_proof(proof, checkpoint["merkle_root"]),
                    msg=f"count={count}, sequence={item['sequence']}",
                )

    def test_nonexistent_sequence_rejected(self):
        with self.assertRaises(KeyError):
            create_inclusion_proof(make_entries(3), 4)

    def test_tampered_proof_fields_rejected(self):
        entries = make_entries(5)
        checkpoint = build_commitment(entries)
        proof = create_inclusion_proof(entries, 5, checkpoint)
        self.assertTrue(verify_inclusion_proof(proof, checkpoint["merkle_root"]))

        changed = dict(proof)
        changed["evidence_digest"] = "0" * 64
        self.assertFalse(verify_inclusion_proof(changed, checkpoint["merkle_root"]))

        changed = dict(proof)
        changed["siblings"] = [dict(x) for x in proof["siblings"]]
        changed["siblings"][0]["hash"] = "0" * 64
        self.assertFalse(verify_inclusion_proof(changed, checkpoint["merkle_root"]))

        changed = dict(proof)
        changed["siblings"] = [dict(x) for x in proof["siblings"]]
        changed["siblings"][0]["side"] = "left"
        self.assertFalse(verify_inclusion_proof(changed, checkpoint["merkle_root"]))

        changed = dict(proof)
        changed["index"] = 0
        self.assertFalse(verify_inclusion_proof(changed, checkpoint["merkle_root"]))
        self.assertFalse(verify_inclusion_proof(proof, "f" * 64))
        self.assertFalse(verify_inclusion_proof(
            proof, checkpoint["merkle_root"], expected_checkpoint_digest="f" * 64
        ))

    def test_namespace_subject_bound_into_leaf_and_root(self):
        entries = make_entries(4)
        cp_a = build_commitment(entries, subject="GSP-MORAL-RECEIPT:DOMAIN-A")
        cp_b = build_commitment(entries, subject="GSP-MORAL-RECEIPT:DOMAIN-B")
        self.assertNotEqual(cp_a["merkle_root"], cp_b["merkle_root"])
        proof = create_inclusion_proof(entries, 2, cp_a)
        self.assertTrue(verify_inclusion_proof(
            proof, cp_a["merkle_root"], expected_subject=cp_a["subject"]
        ))
        self.assertFalse(verify_inclusion_proof(
            proof, cp_a["merkle_root"], expected_subject=cp_b["subject"]
        ))
        self.assertNotEqual(
            leaf_hash(1, "1" * 64, "NAMESPACE-A"),
            leaf_hash(1, "1" * 64, "NAMESPACE-B"),
        )

    def test_checkpoint_scope_and_range_are_validated(self):
        entries = make_entries(3, first_sequence=10)
        checkpoint = build_commitment(entries, subject="TEST-SUBJECT")
        self.assertTrue(verify_checkpoint_envelope(checkpoint))
        changed = dict(checkpoint)
        changed["first_sequence"] = 9
        self.assertFalse(verify_checkpoint_envelope(changed))
        with self.assertRaises(ValueError):
            create_inclusion_proof(entries, 10, changed)

    def test_noncontiguous_or_invalid_entries_rejected(self):
        with self.assertRaises(ValueError):
            build_commitment([
                {"sequence": 1, "evidence_digest": "1" * 64},
                {"sequence": 3, "evidence_digest": "2" * 64},
            ])
        with self.assertRaises(ValueError):
            build_commitment([{"sequence": 1, "evidence_digest": "not-a-hash"}])

    def test_sequence_is_bound_into_leaf(self):
        digest = "1" * 64
        self.assertNotEqual(leaf_hash(1, digest), leaf_hash(2, digest))

    def test_journal_checkpoint_and_proof_use_existing_hash_chain(self):
        entries = make_entries(6)
        conn = make_journal(entries)
        checkpoint = create_journal_checkpoint(conn)
        self.assertEqual(checkpoint["subject"], "MIDNIGHT-MANDATE-JOURNAL")
        self.assertEqual(checkpoint["journal_head"], entries[-1]["evidence_digest"])
        self.assertEqual(checkpoint["leaf_count"], 6)
        self.assertEqual(verify_journal_checkpoint(conn, checkpoint)["ok"], True)

        proof = create_journal_inclusion_proof(conn, 4)
        self.assertTrue(verify_journal_inclusion_proof(
            proof, checkpoint["merkle_root"],
            expected_checkpoint_digest=checkpoint["checkpoint_digest"],
        ))
        self.assertEqual(proof["event"]["seq"], "4")
        self.assertFalse(verify_journal_inclusion_proof(
            proof, checkpoint["merkle_root"], expected_checkpoint_digest="f" * 64
        ))

        tampered = dict(proof)
        tampered["event"] = dict(proof["event"])
        tampered["event"]["payload"] = {"ordinal": "forged"}
        self.assertFalse(verify_journal_inclusion_proof(tampered, checkpoint["merkle_root"]))

    def test_checkpoint_refuses_corrupt_journal(self):
        conn = make_journal(make_entries(3))
        conn.execute("UPDATE journal SET payload_json=? WHERE seq=2",
                     (json.dumps({"ordinal": "tampered"}),))
        with self.assertRaises(ValueError):
            create_journal_checkpoint(conn)

    def test_checkpoint_mismatch_detected_after_append(self):
        conn = make_journal(make_entries(2))
        checkpoint = create_journal_checkpoint(conn)
        more = make_entries(3)
        event = more[-1]["event"]
        conn.execute(
            "INSERT INTO journal VALUES (?,?,?,?,?,?,?)",
            (int(event["seq"]), event["prev_digest"], more[-1]["evidence_digest"],
             event["event_type"], json.dumps(event["payload"], sort_keys=True),
             event["command_digest"], int(event["ts"])),
        )
        self.assertFalse(verify_journal_checkpoint(conn, checkpoint)["ok"])


if __name__ == "__main__":
    unittest.main()
