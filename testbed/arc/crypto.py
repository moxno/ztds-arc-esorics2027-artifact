"""
ARC v1 cryptographic helpers.

Prototype implementation uses Ed25519 for verifier and enclave signatures.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class ARCSignatureError(ValueError):
    pass


@dataclass(frozen=True)
class ARCKeyPair:
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    @classmethod
    def generate(cls):
        sk = Ed25519PrivateKey.generate()
        return cls(
            private_key=sk,
            public_key=sk.public_key(),
        )

    def public_bytes(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


def load_public_key(raw: bytes) -> Ed25519PublicKey:
    if not isinstance(raw, bytes) or len(raw) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes")

    return Ed25519PublicKey.from_public_bytes(raw)


def sign_digest(
    private_key: Ed25519PrivateKey,
    digest: bytes,
) -> bytes:
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("ARC digest must be exactly 32 bytes")

    return private_key.sign(digest)


def verify_digest(
    public_key: Ed25519PublicKey,
    signature: bytes,
    digest: bytes,
) -> bool:
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("ARC digest must be exactly 32 bytes")

    try:
        public_key.verify(signature, digest)
        return True
    except InvalidSignature:
        return False
