"""Combined GSP evidence-package verification."""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from .checkpoint import verify_checkpoint
from .hash_chain import verify_chain
from .merkle import build_tree, verify_inclusion_proof


def verify_evidence_package(attestations: Iterable[Mapping],
                            checkpoint: Mapping,
                            inclusion_proofs: Iterable[Mapping] = (),
                            verifier=None) -> dict:
    records = [dict(x) for x in attestations]
    chain_report = verify_chain(records)
    tree = build_tree(records)
    checkpoint_report = verify_checkpoint(checkpoint, verifier)
    problems = []
    if not chain_report["ok"]:
        problems.extend("chain: " + x for x in chain_report["problems"])
    if checkpoint.get("merkle_root") != tree["root"]:
        problems.append("Merkle root mismatch")
    if checkpoint.get("leaf_count") != len(records):
        problems.append("Merkle leaf-count mismatch")
    if not checkpoint_report["ok"]:
        problems.append("checkpoint: " + str(checkpoint_report.get("reason")))
    proof_reports = []
    for proof in inclusion_proofs:
        ok = verify_inclusion_proof(proof, tree["root"])
        proof_reports.append({"sequence": proof.get("sequence"), "ok": ok})
        if not ok:
            problems.append(f"inclusion proof failed for sequence {proof.get('sequence')}")
    return {
        "ok": not problems,
        "chain": chain_report,
        "checkpoint": checkpoint_report,
        "merkle_root": tree["root"],
        "proofs": proof_reports,
        "problems": problems,
        "security_boundary": {
            "attestation_authenticity": "NOT_ESTABLISHED_WITHOUT_ISSUER_SIGNATURE_VERIFICATION",
            "checkpoint_authenticity": checkpoint_report.get("authenticated", False),
            "retention": "NOT_ESTABLISHED_BY_THIS_VERIFIER",
            "event_truth": "NOT_ESTABLISHED_BY_HASH_INTEGRITY",
        },
    }
