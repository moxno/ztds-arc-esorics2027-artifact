#!/usr/bin/env python3

import base64
import hashlib
import json
import socket

import cbor2

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)


ENCLAVE_CID = 16
VSOCK_PORT = 5000

ARC_RESPONSE_DOMAIN = (
    b"ZTDS-ARC-RESPONSE-v1"
)


def canonical_encode(value):
    return cbor2.dumps(
        value,
        canonical=True,
    )


def response_digest(response):
    return hashlib.sha256(
        ARC_RESPONSE_DOMAIN
        + b"\x00"
        + canonical_encode(response)
    ).digest()


def vsock_request(request):
    sock = socket.socket(
        socket.AF_VSOCK,
        socket.SOCK_STREAM,
    )

    sock.connect(
        (
            ENCLAVE_CID,
            VSOCK_PORT,
        )
    )

    sock.sendall(
        (
            json.dumps(request)
            + "\n"
        ).encode("utf-8")
    )

    response = b""

    while b"\n" not in response:
        chunk = sock.recv(4096)

        if not chunk:
            break

        response += chunk

    sock.close()

    return json.loads(
        response.strip().decode(
            "utf-8"
        )
    )


def main():
    request_digest = hashlib.sha256(
        b"ARC live request workload"
    ).digest()

    result = vsock_request(
        {
            "command": "sign_response",
            "grant_id": "live-grant-001",
            "rid": "live-request-001",
            "request_digest_hex": (
                request_digest.hex()
            ),
            "rt": (
                "CONFIRMED: Report for "
                "[NAME_1] ([EMAIL_1]) "
                "is complete."
            ),
        }
    )

    if result.get("status") != "ok":
        raise RuntimeError(
            f"enclave response failed: {result}"
        )

    wire = result["arc_response"]

    response = {
        "version": wire["version"],
        "grant_id": wire["grant_id"],
        "rid": wire["rid"],
        "request_digest": bytes.fromhex(
            wire["request_digest_hex"]
        ),
        "response_seq": (
            wire["response_seq"]
        ),
        "rt": wire["rt"],
    }

    signature = base64.b64decode(
        result["signature_b64"]
    )

    trusted_key_bytes = open(
        "arc-attested-response-key.bin",
        "rb",
    ).read()

    if len(trusted_key_bytes) != 32:
        raise RuntimeError(
            "trusted ARC pkE is not 32 bytes"
        )

    trusted_key = (
        Ed25519PublicKey.from_public_bytes(
            trusted_key_bytes
        )
    )

    digest = response_digest(
        response
    )

    trusted_key.verify(
        signature,
        digest,
    )

    print(
        "LIVE ARC RESPONSE SIGNATURE: PASS"
    )
    print(
        "rid:",
        response["rid"],
    )
    print(
        "grant_id:",
        response["grant_id"],
    )
    print(
        "response_seq:",
        response["response_seq"],
    )
    print(
        "request_digest:",
        response[
            "request_digest"
        ].hex(),
    )
    print(
        "signature bytes:",
        len(signature),
    )


if __name__ == "__main__":
    main()
