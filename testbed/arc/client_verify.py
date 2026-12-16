"""
ARC v1 client-side grant and response enforcement.

The client-local map_ref is never serialized. It becomes accessible only
after all ARC grant and response checks succeed.
"""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Any, Callable, Dict, Optional, Set

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import load_public_key
from .models import ARCRequest
from .signed import SignedARCGrant, SignedARCResponse


class ARCValidationError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class OutstandingRequest:
    rid: str
    map_ref: Any
    Dreq: bytes

    expected_policy_id: str
    expected_policy_version: int
    expected_enclave_id: str
    expected_enclave_key: bytes

    grant_id: Optional[str] = None
    grant_expires_at: Optional[int] = None

    consumed: bool = False


class ARCClientVerifier:
    def __init__(self, verifier_public_key: Ed25519PublicKey):
        self.verifier_public_key = verifier_public_key
        self.outstanding: Dict[str, OutstandingRequest] = {}
        self.used_grant_ids: Set[str] = set()

    def register_request(
        self,
        *,
        request: ARCRequest,
        map_ref: Any,
        expected_policy_id: str,
        expected_policy_version: int,
        expected_enclave_id: str,
        expected_enclave_key: bytes,
    ) -> None:
        if request.rid in self.outstanding:
            raise ARCValidationError("REJECT_DUPLICATE_REQUEST_ID")

        self.outstanding[request.rid] = OutstandingRequest(
            rid=request.rid,
            map_ref=map_ref,
            Dreq=request.digest(),
            expected_policy_id=expected_policy_id,
            expected_policy_version=expected_policy_version,
            expected_enclave_id=expected_enclave_id,
            expected_enclave_key=expected_enclave_key,
        )

    def accept_grant(
        self,
        signed_grant: SignedARCGrant,
        *,
        now: Optional[int] = None,
    ) -> None:
        grant = signed_grant.grant

        if not signed_grant.verify(self.verifier_public_key):
            raise ARCValidationError("REJECT_INVALID_GRANT")

        state = self.outstanding.get(grant.rid)

        if state is None:
            raise ARCValidationError("REJECT_UNKNOWN_REQUEST")

        if state.consumed:
            raise ARCValidationError("REJECT_RESPONSE_REPLAY")

        if state.grant_id is not None:
            raise ARCValidationError("REJECT_GRANT_ALREADY_ACCEPTED")

        if grant.grant_id in self.used_grant_ids:
            raise ARCValidationError("REJECT_GRANT_REPLAY")

        if grant.request_digest != state.Dreq:
            raise ARCValidationError("REJECT_REQUEST_CONTEXT_MISMATCH")

        if grant.policy_id != state.expected_policy_id:
            raise ARCValidationError("REJECT_POLICY_ID_MISMATCH")

        if grant.policy_version != state.expected_policy_version:
            raise ARCValidationError("REJECT_POLICY_VERSION_MISMATCH")

        if grant.enclave_module_id != state.expected_enclave_id:
            raise ARCValidationError("REJECT_ENCLAVE_ID_MISMATCH")

        if grant.enclave_key != state.expected_enclave_key:
            raise ARCValidationError("REJECT_ENCLAVE_KEY_MISMATCH")

        if now is None:
            now = int(time.time())

        if now >= grant.expires_at:
            raise ARCValidationError("REJECT_EXPIRED_GRANT")

        self.used_grant_ids.add(grant.grant_id)
        state.grant_id = grant.grant_id
        state.grant_expires_at = grant.expires_at

    def _verify_response(
        self,
        signed_response: SignedARCResponse,
        *,
        now: Optional[int] = None,
    ) -> OutstandingRequest:
        response = signed_response.response

        state = self.outstanding.get(response.rid)

        if state is None:
            raise ARCValidationError("REJECT_UNKNOWN_REQUEST")

        if state.consumed:
            raise ARCValidationError("REJECT_RESPONSE_REPLAY")

        if state.grant_id is None or state.grant_expires_at is None:
            raise ARCValidationError("REJECT_NO_ACCEPTED_GRANT")

        if now is None:
            now = int(time.time())

        if now >= state.grant_expires_at:
            raise ARCValidationError("REJECT_EXPIRED_GRANT")

        if response.grant_id != state.grant_id:
            raise ARCValidationError("REJECT_GRANT_MISMATCH")

        if response.rid != state.rid:
            raise ARCValidationError("REJECT_REQUEST_ID_MISMATCH")

        if response.request_digest != state.Dreq:
            raise ARCValidationError("REJECT_REQUEST_CONTEXT_MISMATCH")

        if response.response_seq != 0:
            raise ARCValidationError("REJECT_RESPONSE_SEQUENCE")

        enclave_public_key = load_public_key(
            state.expected_enclave_key
        )

        if not signed_response.verify(enclave_public_key):
            raise ARCValidationError("REJECT_RESPONSE_SIGNATURE")

        return state

    def accept_and_rehydrate(
        self,
        signed_response: SignedARCResponse,
        *,
        rehydrate_fn: Callable[[str, Any], str],
        now: Optional[int] = None,
    ) -> str:
        """
        Verify ARC response context before exposing map_ref to rehydrate_fn.

        consumed becomes True before exposing map_ref to rehydrate_fn, so a
        rehydration error cannot make the response reusable.
        """
        state = self._verify_response(
            signed_response,
            now=now,
        )

        state.consumed = True

        result = rehydrate_fn(
            signed_response.response.rt,
            state.map_ref,
        )

        return result
