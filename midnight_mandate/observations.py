"""Ticket I06: classify and persist rail observations.

Two additions, no behavior changes to safety rules:

1. classify() - the single authoritative mapping from an adapter record to an
   observation outcome + rationale. Previously this mapping was duplicated in
   dispatch_execution, reconcile_attempt and resolve_no_effect; a rail with a
   new record kind would have been classified inconsistently. Unknown kinds
   and unrecognized finality statuses classify to UNKNOWN (fail closed).

2. persist() - an append-only observations table recording every observation
   with its time, outcome, rationale, adapter identity and receipt digest, in
   the same transaction as the state mutation and journal entry.

This is still simulated-rail evidence; see evidence.py for the trust model.
"""
from __future__ import annotations

import hashlib
import json


def classify(record) -> tuple:
    """Map an adapter record (or None) to (outcome, rationale).

    Outcomes: UNKNOWN, OBSERVED_PROVISIONAL, OBSERVED_FINAL, FAILED_NO_EFFECT.
    Anything unrecognized is UNKNOWN - uncertainty is never resolved by guess.
    """
    if record is None:
        return ("UNKNOWN", "no knowledge; absence is not proof of no effect")
    if not isinstance(record, dict):
        return ("UNKNOWN", f"malformed record of type {type(record).__name__}")
    kind = record.get("kind")
    if kind == "TRANSFER":
        status = record.get("finality_status")
        if status == "ADAPTER_FINAL":
            return ("OBSERVED_FINAL", "qualified final receipt")
        if status == "PROVISIONAL":
            return ("OBSERVED_PROVISIONAL", "qualified provisional receipt")
        return ("UNKNOWN", f"unrecognized finality status {status!r}")
    if kind == "FENCED":
        return ("FAILED_NO_EFFECT", "authoritative fence tombstone")
    if kind == "ORPHANED":
        return ("UNKNOWN", "orphaned by reorganization; outcome unresolved")
    return ("UNKNOWN", f"unrecognized record kind {kind!r}")


def receipt_digest(receipt) -> str | None:
    if receipt is None:
        return None
    return hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def persist(conn, *, attempt_id: str, op_id: str, now: int, outcome: str,
            rationale: str, receipt) -> int:
    """Append one observation row. Must run inside the caller's transaction."""
    cur = conn.execute(
        "INSERT INTO observations (attempt_id, op_id, observed_at, outcome, rationale, "
        "source_adapter_id, source_adapter_version, receipt_digest) VALUES (?,?,?,?,?,?,?,?)",
        (attempt_id, op_id, now, outcome, rationale,
         receipt.get("adapter_id") if isinstance(receipt, dict) else None,
         receipt.get("adapter_version") if isinstance(receipt, dict) else None,
         receipt_digest(receipt)))
    return cur.lastrowid
