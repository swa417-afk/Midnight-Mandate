"""Reconstruct and validate a GSP evidence record set from retained attestations.

This reconstructs the recorded audit sequence and verifies its integrity.
It does not rerun an AI model, recreate external services, establish that
observed claims were true, or recover evidence that was never retained.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from .hash_chain import verify_chain
from .merkle import build_tree, verify_inclusion_proof


def reconstruct_evidence(attestations: Iterable[Mapping], checkpoint: Mapping,
                         inclusion_proofs: Iterable[Mapping] = ()) -> dict:
    records = [dict(x) for x in attestations]
    chain = verify_chain(records)
    tree = build_tree(records)
    problems = []
    if not chain["ok"]:
        problems.extend("chain: " + x for x in chain["problems"])
    if checkpoint.get("merkle_root") != tree["root"]:
        problems.append("checkpoint Merkle root does not match reconstructed records")
    if checkpoint.get("leaf_count") != len(records):
        problems.append("checkpoint leaf count does not match reconstructed records")
    proof_results = []
    for proof in inclusion_proofs:
        ok = verify_inclusion_proof(proof, tree["root"])
        proof_results.append({"sequence": proof.get("sequence"), "ok": ok})
        if not ok:
            problems.append(f"inclusion proof failed for sequence {proof.get('sequence')}")
    return {
        "ok": not problems,
        "record_count": len(records),
        "journal_head": chain["head"],
        "merkle_root": tree["root"],
        "chain": chain,
        "proofs": proof_results,
        "records": records,
        "problems": problems,
        "scope": "RECORDED_EVIDENCE_RECONSTRUCTION_ONLY",
    }
