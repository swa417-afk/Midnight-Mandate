"""Signing-provider contracts for GSP attestations and checkpoints.

No software key or cloud credentials are embedded in this package. Production
implementations must delegate to an independently configured HSM/KMS or
qualified signing service and must expose a verifiable public-key identity.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class SigningProvider(Protocol):
    algorithm: str
    key_id: str

    def sign(self, message: bytes) -> bytes:
        """Return a detached signature for the exact message bytes."""
        ...


@runtime_checkable
class VerificationProvider(Protocol):
    algorithm: str
    key_id: str

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify a detached signature using the identified public key."""
        ...


class SigningConfigurationError(RuntimeError):
    pass


def require_provider(provider) -> None:
    for field in ("algorithm", "key_id", "sign"):
        if not hasattr(provider, field):
            raise SigningConfigurationError(f"signing provider lacks {field}")
    if not provider.algorithm or not provider.key_id:
        raise SigningConfigurationError("signing provider algorithm and key_id are required")


def require_verifier(provider) -> None:
    for field in ("algorithm", "key_id", "verify"):
        if not hasattr(provider, field):
            raise SigningConfigurationError(f"verification provider lacks {field}")
    if not provider.algorithm or not provider.key_id:
        raise SigningConfigurationError("verification provider algorithm and key_id are required")
