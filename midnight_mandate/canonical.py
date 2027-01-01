"""Canonical encoding and journal event hashing.

Per MM-JOURNAL/0.2-draft section 3:

    event_digest = SHA-256(UTF8("MIDNIGHT-MANDATE:JOURNAL:0.2-DRAFT\\n")
                            || JCS(event excluding event_digest))

CAVEAT (honesty note, not glossed over): this module uses Python's
json.dumps(sort_keys=True, separators=(",", ":")) as a stand-in for real
RFC 8785 JSON Canonicalization Scheme (JCS). That is NOT a complete JCS
implementation -- JCS also pins exact number formatting (e.g. no
integers-as-floats, specific handling of -0, large numbers, etc). For this
reference model all amounts/sequence numbers/versions are passed as
pre-converted canonical decimal STRINGS (per spec: "All amounts, sequence
numbers, versions, period indexes and timestamps are canonical decimal
strings, no leading zeroes except zero"), which sidesteps most JCS number
pitfalls, but a real implementation must either vendor a proper RFC 8785
encoder or audit this carefully before any claim of interoperability.
"""
from __future__ import annotations

import hashlib
import json

DOMAIN = b"MIDNIGHT-MANDATE:JOURNAL:0.2-DRAFT\n"
GENESIS_DIGEST = "0" * 64


def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def event_digest(event: dict) -> str:
    stripped = {k: v for k, v in event.items() if k != "event_digest"}
    payload = DOMAIN + canonical_bytes(stripped)
    return hashlib.sha256(payload).hexdigest()


def command_digest(command: dict) -> str:
    """Canonical unsigned command binding, per section 3.

    Separate from journal hashing -- this hashes the *command*, not an
    event, and has no domain-separated event chain semantics. It is what
    MM-VS-09 (duplicate-command dedup) keys off of.
    """
    return hashlib.sha256(canonical_bytes(command)).hexdigest()


def as_decimal_str(n: int) -> str:
    if not isinstance(n, int):
        raise TypeError(f"expected int, got {type(n)}")
    if n < 0:
        raise ValueError("negative amounts are not canonical here")
    return str(n)
