#!/usr/bin/env python3

"""
ARC v1 Nitro runtime — live grant-enforcement milestone.

Security chain:

    verifier-signed ARCGrant
            ->
    enclave validates grant + exact ARCRequest
            ->
    protected execution
            ->
    enclave-signed ARCResponse

The ARC response signing key skE remains enclave-local and pkE is
cryptographically bound into AWS Nitro attestation evidence.
"""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import time
from pathlib import Path

import cbor2

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from nsm_client import NSMClient


VSOCK_PORT = 5000

ARC_USER_DATA = b"ZTDS-ARC-v1"

ARC_REQUEST_DOMAIN = b"ZTDS-ARC-REQUEST-v1"
ARC_GRANT_DOMAIN = b"ZTDS-ARC-GRANT-v1"
ARC_RESPONSE_DOMAIN = b"ZTDS-ARC-RESPONSE-v1"

POLICY_ID = "policy-ztds"
POLICY_VERSION = 2
ENCLAVE_MODULE_ID = "ztds-arc-nitro-site1"


# ------------------------------------------------------------------
# Verifier trust anchor
#
# pkV is embedded in the enclave image and therefore covered by
# the enclave PCR measurements.
# ------------------------------------------------------------------

VERIFIER_PUBLIC_KEY_BYTES = Path(
    "/app/verifier_public_key.bin"
).read_bytes()

if len(VERIFIER_PUBLIC_KEY_BYTES) != 32:
    raise RuntimeError(
        "embedded verifier public key must be 32 bytes"
    )

VERIFIER_PUBLIC_KEY = (
    Ed25519PublicKey.from_public_bytes(
        VERIFIER_PUBLIC_KEY_BYTES
    )
)


# ------------------------------------------------------------------
# Enclave-local ARC response identity
# ------------------------------------------------------------------

ARC_PRIVATE_KEY = Ed25519PrivateKey.generate()

ARC_PUBLIC_KEY = ARC_PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)

if len(ARC_PUBLIC_KEY) != 32:
    raise RuntimeError(
        "ARC response public key must be 32 bytes"
    )


nsm = NSMClient()

used_grant_ids = set()


def canonical_encode(value):
    return cbor2.dumps(
        value,
        canonical=True,
    )


def domain_hash(domain, value):
    return hashlib.sha256(
        domain
        + b"\x00"
        + canonical_encode(value)
    ).digest()


def request_digest(request):
    return domain_hash(
        ARC_REQUEST_DOMAIN,
        request,
    )


def grant_digest(grant):
    return domain_hash(
        ARC_GRANT_DOMAIN,
        grant,
    )


def response_digest(response):
    return domain_hash(
        ARC_RESPONSE_DOMAIN,
        response,
    )


def decode_arc_request(wire):
    return {
        "version": wire["version"],
        "rid": wire["rid"],
        "cnonce": base64.b64decode(
            wire["cnonce_b64"],
            validate=True,
        ),
        "gamma": bytes.fromhex(
            wire["gamma_hex"]
        ),
        "qt": wire["qt"],
    }


def decode_arc_grant(wire):
    return {
        "version": wire["version"],
        "grant_id": wire["grant_id"],
        "rid": wire["rid"],
        "request_digest": bytes.fromhex(
            wire["request_digest_hex"]
        ),
        "policy_id": wire["policy_id"],
        "policy_version": wire["policy_version"],
        "enclave_module_id": (
            wire["enclave_module_id"]
        ),
        "pcr_digest": bytes.fromhex(
            wire["pcr_digest_hex"]
        ),
        "enclave_key": base64.b64decode(
            wire["enclave_key_b64"],
            validate=True,
        ),
        "issued_at": wire["issued_at"],
        "expires_at": wire["expires_at"],
    }


def handle_attestation(request):
    encoded_nonce = request.get("nonce")

    if not isinstance(encoded_nonce, str):
        raise ValueError(
            "attestation nonce missing"
        )

    nonce = base64.b64decode(
        encoded_nonce,
        validate=True,
    )

    if len(nonce) != 32:
        raise ValueError(
            "ARC attestation nonce must "
            "be exactly 32 bytes"
        )

    document = nsm.get_attestation_document(
        user_data=ARC_USER_DATA,
        nonce=nonce,
        public_key=ARC_PUBLIC_KEY,
    )

    return {
        "status": "ok",

        "attestation_document":
            base64.b64encode(
                document
            ).decode("ascii"),

        # Diagnostic only.
        "diagnostic_public_key_b64":
            base64.b64encode(
                ARC_PUBLIC_KEY
            ).decode("ascii"),
    }


def validate_grant(
    arc_request,
    arc_grant,
    signature,
):
    if arc_grant["version"] != 1:
        raise ValueError(
            "unsupported ARCGrant version"
        )

    try:
        VERIFIER_PUBLIC_KEY.verify(
            signature,
            grant_digest(arc_grant),
        )
    except InvalidSignature as exc:
        raise ValueError(
            "REJECT_INVALID_GRANT"
        ) from exc

    now = int(time.time())

    if now >= arc_grant["expires_at"]:
        raise ValueError(
            "REJECT_EXPIRED_GRANT"
        )

    if (
        arc_grant["policy_id"]
        != POLICY_ID
    ):
        raise ValueError(
            "REJECT_POLICY_ID_MISMATCH"
        )

    if (
        arc_grant["policy_version"]
        != POLICY_VERSION
    ):
        raise ValueError(
            "REJECT_POLICY_VERSION_MISMATCH"
        )

    if (
        arc_grant["enclave_module_id"]
        != ENCLAVE_MODULE_ID
    ):
        raise ValueError(
            "REJECT_ENCLAVE_ID_MISMATCH"
        )

    if (
        arc_grant["enclave_key"]
        != ARC_PUBLIC_KEY
    ):
        raise ValueError(
            "REJECT_ENCLAVE_KEY_MISMATCH"
        )

    if (
        arc_grant["rid"]
        != arc_request["rid"]
    ):
        raise ValueError(
            "REJECT_REQUEST_ID_MISMATCH"
        )

    actual_dreq = request_digest(
        arc_request
    )

    if (
        arc_grant["request_digest"]
        != actual_dreq
    ):
        raise ValueError(
            "REJECT_REQUEST_CONTEXT_MISMATCH"
        )

    grant_id = arc_grant["grant_id"]

    if grant_id in used_grant_ids:
        raise ValueError(
            "REJECT_GRANT_REPLAY"
        )

    # Fail closed: once accepted for execution,
    # this grant cannot be reused even if processing fails.
    used_grant_ids.add(
        grant_id
    )

    return actual_dreq


def process_query(qt):
    """
    Minimal deterministic token-preserving workload for the
    live ARC security experiment.
    """

    return (
        "ENCLAVE_RESPONSE: Successfully processed "
        f"prompt: {qt}"
    )


def handle_execute_arc(request):
    arc_request = decode_arc_request(
        request["arc_request"]
    )

    arc_grant = decode_arc_grant(
        request["arc_grant"]
    )

    grant_signature = (
        base64.b64decode(
            request["grant_signature_b64"],
            validate=True,
        )
    )

    dreq = validate_grant(
        arc_request,
        arc_grant,
        grant_signature,
    )

    rt = process_query(
        arc_request["qt"]
    )

    response = {
        "version": 1,
        "grant_id": (
            arc_grant["grant_id"]
        ),
        "rid": arc_request["rid"],
        "request_digest": dreq,
        "response_seq": 0,
        "rt": rt,
    }

    signature = ARC_PRIVATE_KEY.sign(
        response_digest(response)
    )

    return {
        "status": "ok",

        "arc_response": {
            "version": 1,
            "grant_id":
                response["grant_id"],
            "rid":
                response["rid"],
            "request_digest_hex":
                response[
                    "request_digest"
                ].hex(),
            "response_seq": 0,
            "rt": rt,
        },

        "signature_b64":
            base64.b64encode(
                signature
            ).decode("ascii"),
    }



def handle_benchmark_baseline(request):
    """
    BENCHMARK-ONLY path.

    Same vsock transport and deterministic enclave workload as ARC,
    but intentionally omits ARC grant validation and response signing.

    This command exists only in the performance EIF and MUST NOT be
    used as a production/security deployment path.
    """

    qt = request.get("qt")

    if not isinstance(qt, str):
        raise ValueError("qt must be a string")

    return {
        "status": "ok",
        "rt": process_query(qt),
    }


def handle_request(request):
    command = request.get(
        "command"
    )

    if command == "attest":
        return handle_attestation(
            request
        )

    if command == "benchmark_baseline":
        return handle_benchmark_baseline(
            request
        )

    if command == "execute_arc":
        return handle_execute_arc(
            request
        )

    return {
        "status": "error",
        "error": (
            f"unsupported ARC command: "
            f"{command}"
        ),
    }


def serve():
    server = socket.socket(
        socket.AF_VSOCK,
        socket.SOCK_STREAM,
    )

    server.bind(
        (
            socket.VMADDR_CID_ANY,
            VSOCK_PORT,
        )
    )

    server.listen()

    print(
        f"[ARC Enclave] listening on "
        f"vsock port {VSOCK_PORT}",
        flush=True,
    )

    print(
        "[ARC Enclave] verifier trust "
        "anchor loaded",
        flush=True,
    )

    print(
        "[ARC Enclave] Ed25519 response "
        "key generated internally",
        flush=True,
    )

    print(
        f"[ARC Enclave] NSM available: "
        f"{nsm.is_available()}",
        flush=True,
    )

    while True:
        conn, _ = server.accept()

        with conn:
            try:
                data = b""

                while b"\n" not in data:
                    chunk = conn.recv(
                        4096
                    )

                    if not chunk:
                        break

                    data += chunk

                if not data:
                    continue

                request = json.loads(
                    data.strip().decode(
                        "utf-8"
                    )
                )

                response = handle_request(
                    request
                )

            except Exception as exc:
                response = {
                    "status": "error",
                    "error": (
                        f"{type(exc).__name__}: "
                        f"{exc}"
                    ),
                }

            conn.sendall(
                (
                    json.dumps(response)
                    + "\n"
                ).encode("utf-8")
            )


if __name__ == "__main__":
    serve()
