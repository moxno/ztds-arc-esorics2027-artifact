"""
ARC canonical serialization and hashing.

ARC v1 uses canonical CBOR so protocol digests remain deterministic
across independent implementations.
"""

from __future__ import annotations

import hashlib
from typing import Any

import cbor2


def canonical_encode(value: Any) -> bytes:
    """Serialize an ARC object using canonical CBOR."""
    return cbor2.dumps(value, canonical=True)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def domain_hash(domain: str, value: Any) -> bytes:
    """
    Hash a canonical ARC object with explicit domain separation.
    """
    if not isinstance(domain, str) or not domain:
        raise ValueError("domain must be a non-empty string")

    return sha256(
        domain.encode("ascii")
        + b"\x00"
        + canonical_encode(value)
    )


def hex_digest(domain: str, value: Any) -> str:
    return domain_hash(domain, value).hex()
