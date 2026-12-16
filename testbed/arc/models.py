"""
ARC v1 protocol data models.

No client-local reversible mapping contents or map_ref values are serialized.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

from .canonical import canonical_encode, domain_hash


ARC_REQUEST_DOMAIN = "ZTDS-ARC-REQUEST-v1"
ARC_GRANT_DOMAIN = "ZTDS-ARC-GRANT-v1"
ARC_RESPONSE_DOMAIN = "ZTDS-ARC-RESPONSE-v1"


def _require_nonempty(name: str, value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


@dataclass(frozen=True)
class ARCRequest:
    version: int
    rid: str
    cnonce: bytes
    gamma: bytes
    qt: str

    def __post_init__(self):
        if self.version != 1:
            raise ValueError("unsupported ARCRequest version")

        _require_nonempty("rid", self.rid)

        if not isinstance(self.qt, str) or not self.qt:
            raise ValueError("qt must be a non-empty string")

        if not isinstance(self.cnonce, bytes) or len(self.cnonce) != 32:
            raise ValueError("cnonce must be exactly 32 bytes")

        if not isinstance(self.gamma, bytes) or len(self.gamma) != 32:
            raise ValueError("gamma must be exactly 32 bytes")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "rid": self.rid,
            "cnonce": self.cnonce,
            "gamma": self.gamma,
            "qt": self.qt,
        }

    def canonical(self) -> bytes:
        return canonical_encode(self.to_dict())

    def digest(self) -> bytes:
        return domain_hash(
            ARC_REQUEST_DOMAIN,
            self.to_dict(),
        )


@dataclass(frozen=True)
class ARCGrant:
    version: int
    grant_id: str
    rid: str
    request_digest: bytes
    policy_id: str
    policy_version: int
    enclave_module_id: str
    pcr_digest: bytes
    enclave_key: bytes
    issued_at: int
    expires_at: int

    def __post_init__(self):
        if self.version != 1:
            raise ValueError("unsupported ARCGrant version")

        _require_nonempty("grant_id", self.grant_id)
        _require_nonempty("rid", self.rid)
        _require_nonempty("policy_id", self.policy_id)
        _require_nonempty("enclave_module_id", self.enclave_module_id)

        if not isinstance(self.request_digest, bytes) or len(self.request_digest) != 32:
            raise ValueError("request_digest must be exactly 32 bytes")

        if not isinstance(self.pcr_digest, bytes) or len(self.pcr_digest) != 32:
            raise ValueError("pcr_digest must be exactly 32 bytes")

        if not isinstance(self.enclave_key, bytes) or not self.enclave_key:
            raise ValueError("enclave_key must be non-empty bytes")

        if not isinstance(self.policy_version, int) or self.policy_version < 0:
            raise ValueError("policy_version must be a non-negative integer")

        if not isinstance(self.issued_at, int):
            raise ValueError("issued_at must be an integer")

        if not isinstance(self.expires_at, int):
            raise ValueError("expires_at must be an integer")

        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be greater than issued_at")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "grant_id": self.grant_id,
            "rid": self.rid,
            "request_digest": self.request_digest,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "enclave_module_id": self.enclave_module_id,
            "pcr_digest": self.pcr_digest,
            "enclave_key": self.enclave_key,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def canonical(self) -> bytes:
        return canonical_encode(self.to_dict())

    def digest(self) -> bytes:
        return domain_hash(
            ARC_GRANT_DOMAIN,
            self.to_dict(),
        )


@dataclass(frozen=True)
class ARCResponse:
    version: int
    grant_id: str
    rid: str
    request_digest: bytes
    response_seq: int
    rt: str

    def __post_init__(self):
        if self.version != 1:
            raise ValueError("unsupported ARCResponse version")

        _require_nonempty("grant_id", self.grant_id)
        _require_nonempty("rid", self.rid)

        if not isinstance(self.request_digest, bytes) or len(self.request_digest) != 32:
            raise ValueError("request_digest must be exactly 32 bytes")

        if self.response_seq != 0:
            raise ValueError("ARC v1 permits only response_seq == 0")

        if not isinstance(self.rt, str):
            raise ValueError("rt must be a string")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "grant_id": self.grant_id,
            "rid": self.rid,
            "request_digest": self.request_digest,
            "response_seq": self.response_seq,
            "rt": self.rt,
        }

    def canonical(self) -> bytes:
        return canonical_encode(self.to_dict())

    def digest(self) -> bytes:
        return domain_hash(
            ARC_RESPONSE_DOMAIN,
            self.to_dict(),
        )
