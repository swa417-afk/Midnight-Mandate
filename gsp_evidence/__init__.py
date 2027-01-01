"""GSP evidence integrity reference package.

Development reference only. The package defines evidence formats and
verification interfaces; production signatures and WORM retention require
independently qualified provider adapters.
"""
from .attestation import create_attestation, verify_attestation
from .hash_chain import build_chain, verify_chain
from .merkle import build_tree, create_inclusion_proof, verify_inclusion_proof
from .checkpoint import create_checkpoint, sign_checkpoint, verify_checkpoint
from .consistency import create_consistency_proof, verify_consistency_proof

__all__ = [
    "create_attestation", "verify_attestation",
    "build_chain", "verify_chain",
    "build_tree", "create_inclusion_proof", "verify_inclusion_proof",
    "create_checkpoint", "sign_checkpoint", "verify_checkpoint",
    "create_consistency_proof", "verify_consistency_proof",
]
