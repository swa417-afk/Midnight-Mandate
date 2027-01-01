"""Merkle checkpoints, signature hooks and checkpoint-lineage verification."""
from __future__ import annotations

import base64
from collections.abc import Iterable, Mapping

from .canonical import digest_object
from .merkle import build_tree
from .signatures import require_provider, require_verifier

SCHEMA = "GSP-MERKLE-CHECKPOINT/0.1"
DOMAIN = b"GSP:MERKLE:CHECKPOINT:0.1\n"
ZERO_CHECKPOINT = "0" * 64


def _checkpoint_body(checkpoint: Mapping) -> dict:
    return {k: v for k, v in checkpoint.items()
            if k not in ("checkpoint_digest", "signature")}


def checkpoint_digest(checkpoint: Mapping) -> str:
    return digest_object(DOMAIN, _checkpoint_body(checkpoint))


def create_checkpoint(records: Iterable[Mapping], *, issuer_id: str,
                      created_at: str,
                      previous_checkpoint_digest: str = ZERO_CHECKPOINT) -> dict:
    entries = list(records)
    tree = build_tree(entries)
    if not isinstance(issuer_id, str) or not issuer_id.strip():
        raise ValueError("issuer_id is required")
    if not isinstance(created_at, str) or not created_at.strip():
        raise ValueError("created_at is required")
    checkpoint = {
        "schema": SCHEMA,
        "issuer_id": issuer_id,
        "created_at": created_at,
        "hash_algorithm": "SHA-256",
        "tree_algorithm": tree["algorithm"],
        "first_sequence": tree["first_sequence"],
        "last_sequence": tree["last_sequence"],
        "leaf_count": tree["leaf_count"],
        "merkle_root": tree["root"],
        "previous_checkpoint_digest": previous_checkpoint_digest,
        "signature_status": "UNSIGNED",
        "signature": None,
    }
    checkpoint["checkpoint_digest"] = checkpoint_digest(checkpoint)
    return checkpoint


def sign_checkpoint(checkpoint: Mapping, signer) -> dict:
    """Sign a checkpoint with an injected HSM/KMS/provider adapter."""
    require_provider(signer)
    result = dict(checkpoint)
    if result.get("signature_status") != "UNSIGNED" or result.get("signature") is not None:
        raise ValueError("checkpoint must be unsigned before signing")
    # The signed state is part of the digest, so set it before calculating
    # the digest and asking the signing provider to sign that exact value.
    result["signature_status"] = "SIGNED"
    digest = checkpoint_digest(result)
    result["checkpoint_digest"] = digest
    signature = signer.sign(bytes.fromhex(digest))
    result["signature"] = {
        "algorithm": signer.algorithm,
        "key_id": signer.key_id,
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return result


def verify_checkpoint(checkpoint: Mapping, verifier=None) -> dict:
    try:
        if checkpoint.get("schema") != SCHEMA:
            return {"ok": False, "reason": "SCHEMA"}
        supplied = checkpoint.get("checkpoint_digest")
        if supplied != checkpoint_digest(checkpoint):
            return {"ok": False, "reason": "DIGEST_MISMATCH"}
        signature = checkpoint.get("signature")
        if checkpoint.get("signature_status") == "UNSIGNED":
            if signature is not None:
                return {"ok": False, "reason": "UNSIGNED_WITH_SIGNATURE"}
            return {"ok": True, "signature_status": "UNSIGNED", "authenticated": False}
        if checkpoint.get("signature_status") != "SIGNED" or not isinstance(signature, Mapping):
            return {"ok": False, "reason": "SIGNATURE_METADATA"}
        if verifier is None:
            return {"ok": False, "reason": "VERIFIER_REQUIRED"}
        require_verifier(verifier)
        if signature.get("algorithm") != verifier.algorithm or signature.get("key_id") != verifier.key_id:
            return {"ok": False, "reason": "SIGNER_IDENTITY_MISMATCH"}
        raw = base64.b64decode(signature.get("value", ""), validate=True)
        ok = bool(verifier.verify(bytes.fromhex(supplied), raw))
        return {
            "ok": ok,
            "signature_status": "SIGNED",
            "authenticated": ok,
            "reason": None if ok else "SIGNATURE_INVALID",
        }
    except (AttributeError, ValueError, TypeError, KeyError):
        return {"ok": False, "reason": "MALFORMED_CHECKPOINT"}


def verify_checkpoint_lineage(checkpoints: Iterable[Mapping], verifiers=None) -> dict:
    """Verify digest-linked contiguous checkpoint ranges.

    This is a checkpoint lineage check, not a Merkle consistency proof.
    """
    items = list(checkpoints)
    providers = verifiers or {}
    problems, previous_digest, previous_last = [], ZERO_CHECKPOINT, None
    for index, cp in enumerate(items):
        signature = cp.get("signature") if isinstance(cp, Mapping) else None
        key_id = signature.get("key_id") if isinstance(signature, Mapping) else None
        report = verify_checkpoint(cp, providers.get(key_id))
        if not report["ok"]:
            problems.append(f"checkpoint {index}: {report.get('reason')}")
            continue
        if cp.get("previous_checkpoint_digest") != previous_digest:
            problems.append(f"checkpoint {index}: previous checkpoint link mismatch")
        first, last, count = cp.get("first_sequence"), cp.get("last_sequence"), cp.get("leaf_count")
        if not isinstance(count, int) or count < 1:
            problems.append(f"checkpoint {index}: empty or invalid checkpoint")
        elif not isinstance(first, int) or not isinstance(last, int) or last < first or last - first + 1 != count:
            problems.append(f"checkpoint {index}: invalid sequence range")
        elif previous_last is not None and first != previous_last + 1:
            problems.append(f"checkpoint {index}: sequence range is not contiguous")
        previous_digest = cp.get("checkpoint_digest", previous_digest)
        if isinstance(last, int):
            previous_last = last
    return {"ok": not problems, "count": len(items), "problems": problems}
