"""Evidence-store abstraction and a create-only development implementation.

LocalCreateOnlyStore is NOT WORM. A filesystem administrator can modify or
remove its files. Production must use independently administered retention
controls (for example, a qualified object-lock/WORM service) and test bypass,
retention, legal hold, replication and deletion-denial behavior.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Protocol, runtime_checkable

from .canonical import canonical_bytes


@runtime_checkable
class EvidenceStore(Protocol):
    security_class: str

    def put(self, object_id: str, data: bytes, *, retention_until: str) -> dict:
        ...

    def get(self, object_id: str) -> bytes:
        ...


class LocalCreateOnlyStore:
    security_class = "LOCAL_CREATE_ONLY_NOT_WORM"

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _paths(self, object_id: str) -> tuple[Path, Path]:
        if not object_id or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in object_id):
            raise ValueError("object_id contains unsafe characters")
        return self.root / f"{object_id}.blob", self.root / f"{object_id}.manifest.json"

    def put(self, object_id: str, data: bytes, *, retention_until: str) -> dict:
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        if not isinstance(retention_until, str) or not retention_until:
            raise ValueError("retention_until is required")
        blob, manifest = self._paths(object_id)
        digest = hashlib.sha256(data).hexdigest()
        metadata = {
            "object_id": object_id,
            "content_sha256": digest,
            "size": len(data),
            "retention_until": retention_until,
            "security_class": self.security_class,
        }
        # Exclusive creation prevents this adapter from overwriting an object.
        with blob.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            with manifest.open("xb") as stream:
                stream.write(canonical_bytes(metadata) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            # Do not delete the created blob: preserve the incomplete record
            # for an operator to inspect rather than silently erase evidence.
            raise
        return metadata

    def get(self, object_id: str) -> bytes:
        blob, manifest = self._paths(object_id)
        metadata = json.loads(manifest.read_text(encoding="utf-8"))
        data = blob.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if metadata.get("content_sha256") != digest or metadata.get("size") != len(data):
            raise ValueError("stored evidence integrity mismatch")
        return data
