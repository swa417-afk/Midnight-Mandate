"""GSP attestation envelope and digest verification."""
from __future__ import annotations

import re
from collections.abc import Mapping

from .canonical import digest_object

SCHEMA = "GSP-ATTESTATION/0.1"
DOMAIN = b"GSP:ATTESTATION:0.1\n"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")
    return value


def create_attestation(
    *,
    sequence: int,
    event_id: str,
    issuer_id: str,
    occurred_at: str,
    event_type: str,
    policy_version: str,
    payload_digest: str,
    previous_digest: str,
) -> dict:
    """Create a hash-chained attestation over a previously committed payload.

    The payload itself is intentionally not embedded. Its digest binds the
    attestation to separately retained evidence.
    """
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("sequence must be a positive integer")
    for name, value in (
        ("event_id", event_id), ("issuer_id", issuer_id),
        ("occurred_at", occurred_at), ("event_type", event_type),
        ("policy_version", policy_version),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
    _digest(payload_digest, "payload_digest")
    _digest(previous_digest, "previous_digest")
    record = {
        "schema": SCHEMA,
        "canonical_profile": "GSP-CANONICAL-JSON/0.1",
        "sequence": str(sequence),
        "event_id": event_id,
        "issuer_id": issuer_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "policy_version": policy_version,
        "payload_digest": payload_digest,
        "previous_digest": previous_digest,
    }
    record["attestation_digest"] = digest_object(DOMAIN, record)
    return record


def verify_attestation(record: Mapping) -> bool:
    try:
        if record.get("schema") != SCHEMA:
            return False
        supplied = _digest(record.get("attestation_digest"), "attestation_digest")
        body = {k: v for k, v in record.items() if k != "attestation_digest"}
        expected = digest_object(DOMAIN, body)
        return supplied == expected
    except (AttributeError, TypeError, ValueError):
        return False
