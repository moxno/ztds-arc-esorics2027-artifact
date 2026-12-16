"""
ARC v1 enclave-side enforcement.

The enclave validates the verifier-signed ARCGrant, binds it to the exact
ARCRequest and local enclave response key, prevents grant replay, executes
the sanitized workload once, and signs the resulting ARCResponse.
"""

from __future__ import annotations

import time
from typing import Callable, Optional, Set

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import ARCKeyPair
from .models import ARCRequest, ARCResponse
from .signed import SignedARCGrant, SignedARCResponse


class ARCEnclaveError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ARCEnclaveExecutor:
    def __init__(
        self,
        *,
        verifier_public_key: Ed25519PublicKey,
        enclave_keypair: ARCKeyPair,
        enclave_module_id: str,
    ):
        if not isinstance(enclave_module_id, str) or not enclave_module_id:
            raise ValueError("enclave_module_id must be a non-empty string")

        self.verifier_public_key = verifier_public_key
        self.enclave_keypair = enclave_keypair
        self.enclave_module_id = enclave_module_id

        # ARC v1 replay cache.
        self.used_grant_ids: Set[str] = set()

    @property
    def enclave_public_key_bytes(self) -> bytes:
        return self.enclave_keypair.public_bytes()

    def execute(
        self,
        *,
        request: ARCRequest,
        signed_grant: SignedARCGrant,
        process_fn: Callable[[str], str],
        now: Optional[int] = None,
    ) -> SignedARCResponse:

        grant = signed_grant.grant

        # 1. Verifier authenticity.
        if not signed_grant.verify(self.verifier_public_key):
            raise ARCEnclaveError("REJECT_INVALID_GRANT")

        if now is None:
            now = int(time.time())

        # 2. Grant lifetime.
        if now >= grant.expires_at:
            raise ARCEnclaveError("REJECT_EXPIRED_GRANT")

        # 3. Request identity.
        if grant.rid != request.rid:
            raise ARCEnclaveError("REJECT_REQUEST_ID_MISMATCH")

        # 4. Exact request/workload context.
        if grant.request_digest != request.digest():
            raise ARCEnclaveError("REJECT_REQUEST_CONTEXT_MISMATCH")

        # 5. Grant must target this enclave instance/key.
        if grant.enclave_key != self.enclave_public_key_bytes:
            raise ARCEnclaveError("REJECT_ENCLAVE_KEY_MISMATCH")

        if grant.enclave_module_id != self.enclave_module_id:
            raise ARCEnclaveError("REJECT_ENCLAVE_ID_MISMATCH")

        # 6. One grant -> one protected execution.
        if grant.grant_id in self.used_grant_ids:
            raise ARCEnclaveError("REJECT_GRANT_REPLAY")

        # Mark used before executing. This is deliberately fail-closed:
        # a processing failure does not make the grant reusable.
        self.used_grant_ids.add(grant.grant_id)

        # 7. Protected workload execution.
        rt = process_fn(request.qt)

        if not isinstance(rt, str):
            raise ARCEnclaveError("REJECT_INVALID_RESPONSE_TYPE")

        # 8. Bind the response to the accepted request/grant.
        response = ARCResponse(
            version=1,
            grant_id=grant.grant_id,
            rid=request.rid,
            request_digest=request.digest(),
            response_seq=0,
            rt=rt,
        )

        # 9. Authenticate response under the enclave-bound key.
        return SignedARCResponse.issue(
            response,
            self.enclave_keypair.private_key,
        )
