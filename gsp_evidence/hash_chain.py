"""Sequential integrity checks for GSP attestations."""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from .attestation import verify_attestation

GENESIS = "0" * 64


def build_chain(events: Iterable[Mapping], *, first_sequence: int = 1,
                previous_digest: str = GENESIS) -> list[dict]:
    """Link pre-digested attestation bodies into a new ordered chain."""
    from .attestation import create_attestation

    result = []
    previous = previous_digest
    sequence = first_sequence
    for item in events:
        record = create_attestation(
            sequence=sequence,
            event_id=item["event_id"],
            issuer_id=item["issuer_id"],
            occurred_at=item["occurred_at"],
            event_type=item["event_type"],
            policy_version=item["policy_version"],
            payload_digest=item["payload_digest"],
            previous_digest=previous,
        )
        result.append(record)
        previous = record["attestation_digest"]
        sequence += 1
    return result


def verify_chain(records: Iterable[Mapping], *, expected_first_sequence: int = 1,
                 trusted_previous_digest: str = GENESIS) -> dict:
    """Verify a full chain or a segment anchored to a trusted previous digest."""
    problems = []
    previous = trusted_previous_digest
    expected_sequence = expected_first_sequence
    count = 0
    head = previous
    for index, record in enumerate(records):
        count += 1
        try:
            sequence_text = record.get("sequence")
            if not isinstance(sequence_text, str) or not sequence_text.isdecimal():
                problems.append(f"record {index}: sequence is not a canonical decimal string")
                continue
            sequence = int(sequence_text)
            if sequence != expected_sequence:
                problems.append(f"record {index}: expected sequence {expected_sequence}, got {sequence}")
            if record.get("previous_digest") != previous:
                problems.append(f"record {index}: previous digest mismatch")
            if not verify_attestation(record):
                problems.append(f"record {index}: attestation digest mismatch")
            supplied = record.get("attestation_digest")
            if isinstance(supplied, str):
                previous = supplied
                head = supplied
            expected_sequence = sequence + 1
        except AttributeError:
            problems.append(f"record {index}: not an attestation object")
            expected_sequence += 1
    return {
        "ok": not problems,
        "count": count,
        "first_sequence": expected_first_sequence if count else None,
        "last_sequence": expected_sequence - 1 if count else None,
        "head": head,
        "problems": problems,
    }
