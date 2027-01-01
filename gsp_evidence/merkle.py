"""Ordered binary Merkle tree and inclusion proofs for GSP attestations."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping

from .canonical import digest_object

SCHEMA = "GSP-MERKLE/0.1"
PROOF_SCHEMA = "GSP-MERKLE-INCLUSION/0.1"
LEAF_DOMAIN = b"GSP:MERKLE:LEAF:0.1\n"
NODE_DOMAIN = b"GSP:MERKLE:NODE:0.1\n"
EMPTY_DOMAIN = b"GSP:MERKLE:EMPTY:0.1\n"


def _is_hex64(value) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
        return value == value.lower()
    except ValueError:
        return False


def _normalise(records: Iterable[Mapping]) -> list[dict]:
    result, previous = [], None
    for record in records:
        if not isinstance(record, Mapping):
            raise TypeError("each Merkle entry must be a mapping")
        sequence = record.get("sequence")
        digest = record.get("attestation_digest", record.get("evidence_digest"))
        if isinstance(sequence, str) and sequence.isdecimal() and str(int(sequence)) == sequence:
            sequence = int(sequence)
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ValueError("sequence must be a positive integer or canonical decimal string")
        if not _is_hex64(digest):
            raise ValueError("attestation_digest must be lowercase SHA-256 hex")
        if previous is not None and sequence != previous + 1:
            raise ValueError("Merkle entries must be contiguous and ordered")
        result.append({"sequence": sequence, "attestation_digest": digest})
        previous = sequence
    return result


def leaf_hash(sequence: int, attestation_digest: str) -> str:
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("sequence must be positive")
    if not _is_hex64(attestation_digest):
        raise ValueError("attestation digest must be lowercase SHA-256 hex")
    return digest_object(LEAF_DOMAIN, {
        "sequence": str(sequence),
        "attestation_digest": attestation_digest,
    })


def node_hash(left: str, right: str) -> str:
    if not _is_hex64(left) or not _is_hex64(right):
        raise ValueError("child hashes must be lowercase SHA-256 hex")
    return hashlib.sha256(NODE_DOMAIN + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def _levels(leaves: list[str]) -> list[list[str]]:
    if not leaves:
        return []
    levels = [leaves[:]]
    while len(levels[-1]) > 1:
        level = levels[-1]
        if len(level) % 2:
            level = level + [level[-1]]
        levels.append([node_hash(level[i], level[i + 1])
                       for i in range(0, len(level), 2)])
    return levels


def build_tree(records: Iterable[Mapping]) -> dict:
    entries = _normalise(records)
    levels = _levels([leaf_hash(x["sequence"], x["attestation_digest"]) for x in entries])
    root = levels[-1][0] if levels else hashlib.sha256(EMPTY_DOMAIN).hexdigest()
    return {
        "schema": SCHEMA,
        "algorithm": "GSP-BINARY-DUPLICATE-LAST/0.1",
        "first_sequence": entries[0]["sequence"] if entries else None,
        "last_sequence": entries[-1]["sequence"] if entries else None,
        "leaf_count": len(entries),
        "root": root,
        "levels": levels,
    }


def create_inclusion_proof(records: Iterable[Mapping], sequence: int) -> dict:
    entries = _normalise(records)
    if not entries:
        raise ValueError("cannot prove inclusion in an empty tree")
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError("sequence must be an integer")
    index = sequence - entries[0]["sequence"]
    if index < 0 or index >= len(entries) or entries[index]["sequence"] != sequence:
        raise KeyError(sequence)

    tree = build_tree(entries)
    cursor, siblings = index, []
    for level in tree["levels"][:-1]:
        if cursor % 2:
            siblings.append({"side": "left", "hash": level[cursor - 1]})
        elif cursor + 1 < len(level):
            siblings.append({"side": "right", "hash": level[cursor + 1]})
        else:
            siblings.append({"side": "right", "hash": level[cursor]})
        cursor //= 2

    return {
        "schema": PROOF_SCHEMA,
        "algorithm": tree["algorithm"],
        "sequence": sequence,
        "first_sequence": entries[0]["sequence"],
        "index": index,
        "leaf_count": len(entries),
        "attestation_digest": entries[index]["attestation_digest"],
        "siblings": siblings,
        "root": tree["root"],
    }


def verify_inclusion_proof(proof: Mapping, expected_root: str) -> bool:
    try:
        if proof.get("schema") != PROOF_SCHEMA:
            return False
        if proof.get("algorithm") != "GSP-BINARY-DUPLICATE-LAST/0.1":
            return False
        if not _is_hex64(expected_root) or proof.get("root") != expected_root:
            return False
        sequence, first = proof.get("sequence"), proof.get("first_sequence")
        index, count = proof.get("index"), proof.get("leaf_count")
        if any(isinstance(x, bool) or not isinstance(x, int)
               for x in (sequence, first, index, count)):
            return False
        if count < 1 or index != sequence - first or index < 0 or index >= count:
            return False
        current = leaf_hash(sequence, proof.get("attestation_digest"))
        width, cursor = count, index
        siblings = proof.get("siblings")
        if not isinstance(siblings, list):
            return False
        level_no = 0
        while width > 1:
            if level_no >= len(siblings):
                return False
            item = siblings[level_no]
            if not isinstance(item, Mapping) or not _is_hex64(item.get("hash")):
                return False
            sibling = item["hash"]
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
    except (AttributeError, TypeError, ValueError):
        return False
