"""Full-prefix Merkle consistency proofs for GSP reference qualification.

Version 0.1 intentionally uses a linear-size proof containing the ordered
attestation digests for the newer tree. This is simple to audit and verifies
append-only prefix preservation, but it is NOT a succinct logarithmic proof.
A compact RFC-6962/CT or Merkle Mountain Range profile is a future extension.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from .merkle import build_tree

SCHEMA = "GSP-MERKLE-FULL-PREFIX-CONSISTENCY/0.1"


def _entries(records: Iterable[Mapping]) -> list[dict]:
    out = []
    for record in records:
        sequence = record.get("sequence")
        digest = record.get("attestation_digest", record.get("evidence_digest"))
        if isinstance(sequence, str) and sequence.isdecimal():
            sequence = int(sequence)
        out.append({"sequence": sequence, "attestation_digest": digest})
    return out


def create_consistency_proof(old_records: Iterable[Mapping],
                             new_records: Iterable[Mapping]) -> dict:
    old_entries, new_entries = _entries(old_records), _entries(new_records)
    if len(new_entries) < len(old_entries):
        raise ValueError("new tree is smaller than old tree")
    if new_entries[:len(old_entries)] != old_entries:
        raise ValueError("new evidence is not an exact append-only extension")
    old_tree, new_tree = build_tree(old_entries), build_tree(new_entries)
    return {
        "schema": SCHEMA,
        "proof_type": "FULL_PREFIX_LINEAR",
        "old_size": len(old_entries),
        "new_size": len(new_entries),
        "old_root": old_tree["root"],
        "new_root": new_tree["root"],
        "new_entries": new_entries,
    }


def verify_consistency_proof(proof: Mapping, expected_old_root: str,
                             expected_new_root: str) -> bool:
    try:
        if proof.get("schema") != SCHEMA or proof.get("proof_type") != "FULL_PREFIX_LINEAR":
            return False
        if proof.get("old_root") != expected_old_root or proof.get("new_root") != expected_new_root:
            return False
        entries = proof.get("new_entries")
        old_size, new_size = proof.get("old_size"), proof.get("new_size")
        if not isinstance(entries, list) or len(entries) != new_size or old_size < 0 or old_size > new_size:
            return False
        if build_tree(entries)["root"] != expected_new_root:
            return False
        if build_tree(entries[:old_size])["root"] != expected_old_root:
            return False
        return True
    except (TypeError, ValueError, KeyError):
        return False
