"""GSP-compatible Merkle commitments for ordered evidence digests.

This is additive. It does not replace the journal hash chain. Evidence
authentication, WORM retention, trusted checkpoint signing and succinct
append-only consistency proofs remain separate controls.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Iterable, Mapping

from .canonical import canonical_bytes, event_digest as journal_event_digest

SCHEMA = "GSP-MERKLE-EVIDENCE/0.1"
PROOF_SCHEMA = "GSP-MERKLE-INCLUSION-PROOF/0.1"
HASH_ALGORITHM = "SHA-256"
TREE_ALGORITHM = "GSP-BINARY-DUPLICATE-LAST/0.1"
DEFAULT_SUBJECT = "GENERIC-EVIDENCE-SEQUENCE"
JOURNAL_SUBJECT = "MIDNIGHT-MANDATE-JOURNAL"
LEAF_DOMAIN = b"GSP:MERKLE:LEAF:0.1\n"
NODE_DOMAIN = b"GSP:MERKLE:NODE:0.1\n"
EMPTY_DOMAIN = b"GSP:MERKLE:EMPTY:0.1\n"
CHECKPOINT_DOMAIN = b"GSP:MERKLE:CHECKPOINT:0.1\n"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_digest(value: object, label: str = "digest") -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"{label} must be 64 lowercase hexadecimal characters")
    return value


def _require_subject(value: object) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("subject must be a non-empty, trimmed string")
    return value


def _normalise_entries(entries: Iterable[Mapping]) -> list[dict]:
    """Normalise ordered sequence/evidence-digest records."""
    result = []
    previous = None
    for item in entries:
        if not isinstance(item, Mapping):
            raise TypeError("each evidence entry must be a mapping")
        sequence = item.get("sequence", item.get("seq"))
        digest = item.get("evidence_digest", item.get("event_digest", item.get("digest")))
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ValueError("sequence must be a positive integer")
        if previous is not None and sequence != previous + 1:
            raise ValueError("evidence sequence must be contiguous and ordered")
        result.append({
            "sequence": sequence,
            "evidence_digest": _require_digest(digest, "evidence_digest"),
        })
        previous = sequence
    return result


def leaf_hash(sequence: int, evidence_digest: str,
              subject: str = DEFAULT_SUBJECT) -> str:
    """Hash the subject, sequence and evidence digest with leaf domain separation."""
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("sequence must be a positive integer")
    evidence_digest = _require_digest(evidence_digest, "evidence_digest")
    subject = _require_subject(subject)
    payload = canonical_bytes({
        "subject": subject,
        "sequence": str(sequence),
        "evidence_digest": evidence_digest,
    })
    return _sha256(LEAF_DOMAIN + payload)


def node_hash(left: str, right: str) -> str:
    """Hash two child hashes using a distinct internal-node domain."""
    left = _require_digest(left, "left child")
    right = _require_digest(right, "right child")
    return _sha256(NODE_DOMAIN + bytes.fromhex(left) + bytes.fromhex(right))


def _leaf_hashes(entries: list[dict], subject: str) -> list[str]:
    return [
        leaf_hash(x["sequence"], x["evidence_digest"], subject)
        for x in entries
    ]


def _levels(leaves: list[str]) -> list[list[str]]:
    if not leaves:
        return []
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        if len(current) % 2:
            current = current + [current[-1]]
        levels.append([
            node_hash(current[i], current[i + 1])
            for i in range(0, len(current), 2)
        ])
    return levels


def merkle_root(entries: Iterable[Mapping],
                subject: str = DEFAULT_SUBJECT) -> str:
    """Return a subject-bound duplicate-last binary Merkle root."""
    normalised = _normalise_entries(entries)
    subject = _require_subject(subject)
    if not normalised:
        return _sha256(EMPTY_DOMAIN + canonical_bytes({"subject": subject}))
    return _levels(_leaf_hashes(normalised, subject))[-1][0]


def _checkpoint_digest(checkpoint: Mapping) -> str:
    payload = {k: v for k, v in checkpoint.items() if k != "checkpoint_digest"}
    return _sha256(CHECKPOINT_DOMAIN + canonical_bytes(payload))


def build_commitment(entries: Iterable[Mapping],
                     subject: str = DEFAULT_SUBJECT) -> dict:
    """Build a deterministic checkpoint envelope explicitly marked unsigned."""
    normalised = _normalise_entries(entries)
    subject = _require_subject(subject)
    root = merkle_root(normalised, subject)
    checkpoint = {
        "schema": SCHEMA,
        "subject": subject,
        "hash_algorithm": HASH_ALGORITHM,
        "tree_algorithm": TREE_ALGORITHM,
        "leaf_domain_hex": LEAF_DOMAIN.hex(),
        "node_domain_hex": NODE_DOMAIN.hex(),
        "empty_tree_domain_hex": EMPTY_DOMAIN.hex(),
        "first_sequence": normalised[0]["sequence"] if normalised else None,
        "last_sequence": normalised[-1]["sequence"] if normalised else None,
        "leaf_count": len(normalised),
        "merkle_root": root,
        "authentication": {
            "status": "UNSIGNED",
            "algorithm": None,
            "signer": None,
            "signature": None,
        },
    }
    checkpoint["checkpoint_digest"] = _checkpoint_digest(checkpoint)
    return checkpoint


def verify_checkpoint_envelope(checkpoint: Mapping) -> bool:
    """Check checkpoint self-consistency only; this does not authenticate it."""
    try:
        if checkpoint.get("schema") != SCHEMA:
            return False
        if checkpoint.get("hash_algorithm") != HASH_ALGORITHM:
            return False
        if checkpoint.get("tree_algorithm") != TREE_ALGORITHM:
            return False
        if checkpoint.get("leaf_domain_hex") != LEAF_DOMAIN.hex():
            return False
        if checkpoint.get("node_domain_hex") != NODE_DOMAIN.hex():
            return False
        if checkpoint.get("empty_tree_domain_hex") != EMPTY_DOMAIN.hex():
            return False
        _require_subject(checkpoint.get("subject"))
        _require_digest(checkpoint.get("merkle_root"), "merkle_root")
        _require_digest(checkpoint.get("checkpoint_digest"), "checkpoint_digest")
        count = checkpoint.get("leaf_count")
        first, last = checkpoint.get("first_sequence"), checkpoint.get("last_sequence")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            return False
        if count == 0:
            if first is not None or last is not None:
                return False
        else:
            if (isinstance(first, bool) or not isinstance(first, int) or first < 1
                    or isinstance(last, bool) or not isinstance(last, int)
                    or last < first or last - first + 1 != count):
                return False
        if "journal_head" in checkpoint:
            _require_digest(checkpoint.get("journal_head"), "journal_head")
        auth = checkpoint.get("authentication")
        if not isinstance(auth, Mapping) or auth.get("status") != "UNSIGNED":
            return False
        if any(auth.get(k) is not None for k in ("algorithm", "signer", "signature")):
            return False
        return _checkpoint_digest(checkpoint) == checkpoint["checkpoint_digest"]
    except (AttributeError, TypeError, ValueError):
        return False


def create_inclusion_proof(entries: Iterable[Mapping], sequence: int,
                           checkpoint: Mapping | None = None) -> dict:
    """Create an inclusion path for one sequence in an ordered evidence batch."""
    normalised = _normalise_entries(entries)
    if not normalised:
        raise ValueError("cannot create an inclusion proof for an empty batch")
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError("sequence must be an integer")
    first = normalised[0]["sequence"]
    index = sequence - first
    if index < 0 or index >= len(normalised) or normalised[index]["sequence"] != sequence:
        raise KeyError(f"sequence {sequence} is not present in the evidence batch")

    cp = dict(checkpoint) if checkpoint is not None else build_commitment(normalised)
    if not verify_checkpoint_envelope(cp):
        raise ValueError("checkpoint envelope is invalid or unsupported")
    subject = cp["subject"]
    levels = _levels(_leaf_hashes(normalised, subject))
    if (
        cp.get("merkle_root") != levels[-1][0]
        or cp.get("leaf_count") != len(normalised)
        or cp.get("first_sequence") != first
        or cp.get("last_sequence") != normalised[-1]["sequence"]
    ):
        raise ValueError("checkpoint does not describe this evidence batch")

    cursor = index
    siblings = []
    for level in levels[:-1]:
        if cursor % 2:
            sibling, side = level[cursor - 1], "left"
        elif cursor + 1 < len(level):
            sibling, side = level[cursor + 1], "right"
        else:
            sibling, side = level[cursor], "right"
        siblings.append({"side": side, "hash": sibling})
        cursor //= 2

    entry = normalised[index]
    return {
        "schema": PROOF_SCHEMA,
        "subject": subject,
        "tree_algorithm": TREE_ALGORITHM,
        "sequence": sequence,
        "first_sequence": first,
        "index": index,
        "leaf_count": len(normalised),
        "evidence_digest": entry["evidence_digest"],
        "siblings": siblings,
        "merkle_root": levels[-1][0],
        "checkpoint_digest": cp["checkpoint_digest"],
    }


def verify_inclusion_proof(proof: Mapping, expected_root: str,
                           expected_subject: str | None = None,
                           expected_checkpoint_digest: str | None = None) -> bool:
    """Verify membership against a trusted root and, optionally, trusted scope.

    This proves inclusion only. The caller must validate the original record's
    digest/signature and obtain the root/checkpoint through a trusted channel.
    """
    try:
        if proof.get("schema") != PROOF_SCHEMA or proof.get("tree_algorithm") != TREE_ALGORITHM:
            return False
        subject = _require_subject(proof.get("subject"))
        if expected_subject is not None and subject != _require_subject(expected_subject):
            return False
        expected_root = _require_digest(expected_root, "expected_root")
        root_in_proof = _require_digest(proof.get("merkle_root"), "proof merkle_root")
        if root_in_proof != expected_root:
            return False
        checkpoint_digest = _require_digest(
            proof.get("checkpoint_digest"), "checkpoint_digest"
        )
        if expected_checkpoint_digest is not None:
            if checkpoint_digest != _require_digest(
                expected_checkpoint_digest, "expected_checkpoint_digest"
            ):
                return False
        sequence, first = proof.get("sequence"), proof.get("first_sequence")
        index, count = proof.get("index"), proof.get("leaf_count")
        values = (sequence, first, index, count)
        if any(isinstance(x, bool) or not isinstance(x, int) for x in values):
            return False
        if sequence < first or count < 1 or index != sequence - first or index >= count:
            return False
        digest = _require_digest(proof.get("evidence_digest"), "evidence_digest")
        siblings = proof.get("siblings")
        if not isinstance(siblings, list):
            return False

        current = leaf_hash(sequence, digest, subject)
        cursor, width, level_no = index, count, 0
        while width > 1:
            if level_no >= len(siblings) or not isinstance(siblings[level_no], Mapping):
                return False
            item = siblings[level_no]
            sibling = _require_digest(item.get("hash"), "sibling hash")
            if cursor % 2:
                if item.get("side") != "left":
                    return False
                current = node_hash(sibling, current)
            else:
                if item.get("side") != "right":
                    return False
                if cursor + 1 >= width and sibling != current:
                    return False
                current = node_hash(current, sibling)
            cursor //= 2
            width = (width + 1) // 2
            level_no += 1
        return level_no == len(siblings) and cursor == 0 and current == expected_root
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def _verified_journal_rows(conn) -> tuple[list[dict], dict]:
    from .reconcile import verify_journal

    report = verify_journal(conn)
    if not report["ok"]:
        raise ValueError("journal verification failed: " + "; ".join(report["problems"]))
    rows = conn.execute(
        "SELECT seq, prev_digest, event_digest, event_type, payload_json, command_digest, ts "
        "FROM journal ORDER BY seq"
    ).fetchall()
    entries = []
    for seq, prev_digest, digest, event_type, payload_json, command_digest, ts in rows:
        event = {
            "seq": str(seq),
            "prev_digest": prev_digest,
            "event_type": event_type,
            "payload": json.loads(payload_json),
            "command_digest": command_digest,
            "ts": str(ts),
        }
        if journal_event_digest(event) != digest:
            raise ValueError(f"journal event digest mismatch at sequence {seq}")
        entries.append({
            "sequence": seq,
            "evidence_digest": digest,
            "event": event,
        })
    return entries, report


def create_journal_checkpoint(conn) -> dict:
    """Commit the current verified Mandate journal without modifying it."""
    entries, report = _verified_journal_rows(conn)
    checkpoint = build_commitment(entries, subject=JOURNAL_SUBJECT)
    checkpoint["journal_head"] = report["head"]
    checkpoint["checkpoint_digest"] = _checkpoint_digest(checkpoint)
    return checkpoint


def verify_journal_checkpoint(conn, checkpoint: Mapping) -> dict:
    """Compare an unsigned checkpoint with the current journal state."""
    try:
        if not verify_checkpoint_envelope(checkpoint):
            return {"ok": False, "reason": "INVALID_OR_UNAUTHENTICATED_CHECKPOINT_ENVELOPE"}
        expected = create_journal_checkpoint(conn)
        ok = dict(checkpoint) == expected
        return {
            "ok": ok,
            "reason": None if ok else "CHECKPOINT_DOES_NOT_MATCH_CURRENT_JOURNAL",
            "expected_root": expected["merkle_root"],
            "provided_root": checkpoint.get("merkle_root"),
            "signature_status": "UNSIGNED",
        }
    except (KeyError, TypeError, ValueError) as exc:
        return {"ok": False, "reason": str(exc), "signature_status": "UNSIGNED"}


def create_journal_inclusion_proof(conn, sequence: int) -> dict:
    """Create an inclusion proof and disclose the corresponding journal event."""
    entries, _ = _verified_journal_rows(conn)
    digest_entries = [
        {"sequence": x["sequence"], "evidence_digest": x["evidence_digest"]}
        for x in entries
    ]
    checkpoint = create_journal_checkpoint(conn)
    proof = create_inclusion_proof(digest_entries, sequence, checkpoint)
    proof["event"] = next(x["event"] for x in entries if x["sequence"] == sequence)
    return proof


def verify_journal_inclusion_proof(proof: Mapping, expected_root: str,
                                   expected_checkpoint_digest: str | None = None) -> bool:
    """Verify a disclosed Mandate event and its subject-bound inclusion path."""
    try:
        event = proof.get("event")
        if not isinstance(event, Mapping):
            return False
        if str(event.get("seq")) != str(proof.get("sequence")):
            return False
        if journal_event_digest(dict(event)) != proof.get("evidence_digest"):
            return False
        return verify_inclusion_proof(
            proof,
            expected_root,
            expected_subject=JOURNAL_SUBJECT,
            expected_checkpoint_digest=expected_checkpoint_digest,
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
