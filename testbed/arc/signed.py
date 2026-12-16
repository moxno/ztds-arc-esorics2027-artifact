"""
Signed ARC grant and response helpers.
"""

from __future__ import annotations

from dataclasses import dataclass

from .crypto import sign_digest, verify_digest, load_public_key
from .models import ARCGrant, ARCResponse


@dataclass(frozen=True)
class SignedARCGrant:
    grant: ARCGrant
    signature: bytes

    @classmethod
    def issue(cls, grant, verifier_private_key):
        return cls(
            grant=grant,
            signature=sign_digest(
                verifier_private_key,
                grant.digest(),
            ),
        )

    def verify(self, verifier_public_key) -> bool:
        return verify_digest(
            verifier_public_key,
            self.signature,
            self.grant.digest(),
        )


@dataclass(frozen=True)
class SignedARCResponse:
    response: ARCResponse
    signature: bytes

    @classmethod
    def issue(cls, response, enclave_private_key):
        return cls(
            response=response,
            signature=sign_digest(
                enclave_private_key,
                response.digest(),
            ),
        )

    def verify(self, enclave_public_key) -> bool:
        return verify_digest(
            enclave_public_key,
            self.signature,
            self.response.digest(),
        )
