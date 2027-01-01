"""Strict deterministic JSON encoding for GSP evidence records.

This is a deliberately constrained canonical JSON profile, not a claim of
full RFC 8785/JCS conformance. Floating point values are rejected. Integers,
strings, booleans, null, arrays and string-keyed objects are supported.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

CANONICAL_PROFILE = "GSP-CANONICAL-JSON/0.1"


def _validate(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        return
    if isinstance(value, float):
        raise TypeError(f"floating point values are not permitted at {path}")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"object key at {path} is not a string")
            _validate(item, f"{path}.{key}")
        return
    raise TypeError(f"unsupported value type {type(value).__name__} at {path}")


def canonical_bytes(value: Any) -> bytes:
    _validate(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_object(domain: bytes, value: Any) -> str:
    if not domain or not isinstance(domain, bytes):
        raise ValueError("a non-empty bytes domain is required")
    return sha256_hex(domain + canonical_bytes(value))
