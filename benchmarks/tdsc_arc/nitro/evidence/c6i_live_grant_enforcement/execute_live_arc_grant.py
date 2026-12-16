#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import time
from pathlib import Path

import cbor2

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


ENCLAVE_CID = 16
VSOCK_PORT = 5000

ARC_REQUEST_DOMAIN = b"ZTDS-ARC-REQUEST-v1"
ARC_GRANT_DOMAIN = b"ZTDS-ARC-GRANT-v1"
ARC_RESPONSE_DOMAIN = b"ZTDS-ARC-RESPONSE-v1"

POLICY_ID = "policy-ztds"
POLICY_VERSION = 2
ENCLAVE_MODULE_ID = "ztds-arc-nitro-site1"

PRIVATE_KEY_PATH = Path(
    "secrets/arc-verifier-private-key.bin"
)

ATTESTED_KEY_PATH = Path(
    "arc-attested-response-key.bin"
)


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
        response.strip().decode("utf-8")
    )


def main():
    skv_bytes = PRIVATE_KEY_PATH.read_bytes()

    if len(skv_bytes) != 32:
        raise RuntimeError(
            "verifier private key must be 32 bytes"
        )

    skv = Ed25519PrivateKey.from_private_bytes(
        skv_bytes
    )

    pke = ATTESTED_KEY_PATH.read_bytes()

    if len(pke) != 32:
        raise RuntimeError(
            "attested enclave key must be 32 bytes"
        )

    rid = "live-arc-request-001"

    arc_request = {
        "version": 1,
        "rid": rid,
        "cnonce": os.urandom(32),
        "gamma": hashlib.sha256(
            b"detector-v1|policy-v2|token-v1"
        ).digest(),
        "qt": (
            "Employee [NAME_1] "
            "([EMAIL_1]) submitted the report."
        ),
    }

    dreq = domain_hash(
        ARC_REQUEST_DOMAIN,
        arc_request,
    )

    now = int(time.time())

    # For this milestone the verifier's PCR appraisal has
    # already succeeded before issuing the grant.
    pcr_digest = hashlib.sha256(
        b"ARC-v4-approved-PCR-policy"
    ).digest()

    grant = {
        "version": 1,
        "grant_id": "live-arc-grant-001",
        "rid": rid,
        "request_digest": dreq,
        "policy_id": POLICY_ID,
        "policy_version": POLICY_VERSION,
        "enclave_module_id": ENCLAVE_MODULE_ID,
        "pcr_digest": pcr_digest,
        "enclave_key": pke,
        "issued_at": now,
        "expires_at": now + 60,
    }

    grant_signature = skv.sign(
        domain_hash(
            ARC_GRANT_DOMAIN,
            grant,
        )
    )

    wire_request = {
        "version": arc_request["version"],
        "rid": arc_request["rid"],
        "cnonce_b64": base64.b64encode(
            arc_request["cnonce"]
        ).decode("ascii"),
        "gamma_hex": arc_request[
            "gamma"
        ].hex(),
        "qt": arc_request["qt"],
    }

    wire_grant = {
        "version": grant["version"],
        "grant_id": grant["grant_id"],
        "rid": grant["rid"],
        "request_digest_hex": grant[
            "request_digest"
        ].hex(),
        "policy_id": grant["policy_id"],
        "policy_version": grant[
            "policy_version"
        ],
        "enclave_module_id": grant[
            "enclave_module_id"
        ],
        "pcr_digest_hex": grant[
            "pcr_digest"
        ].hex(),
        "enclave_key_b64": base64.b64encode(
            grant["enclave_key"]
        ).decode("ascii"),
        "issued_at": grant["issued_at"],
        "expires_at": grant["expires_at"],
    }

    result = vsock_request(
        {
            "command": "execute_arc",
            "arc_request": wire_request,
            "arc_grant": wire_grant,
            "grant_signature_b64":
                base64.b64encode(
                    grant_signature
                ).decode("ascii"),
        }
    )

    print("Enclave result:")
    print(
        json.dumps(
            result,
            indent=2,
        )
    )

    if result.get("status") != "ok":
        raise RuntimeError(
            f"ARC enclave rejected request: {result}"
        )

    wire_response = result["arc_response"]

    response = {
        "version": wire_response["version"],
        "grant_id": wire_response[
            "grant_id"
        ],
        "rid": wire_response["rid"],
        "request_digest": bytes.fromhex(
            wire_response[
                "request_digest_hex"
            ]
        ),
        "response_seq": wire_response[
            "response_seq"
        ],
        "rt": wire_response["rt"],
    }

    signature = base64.b64decode(
        result["signature_b64"]
    )

    trusted_pk = (
        Ed25519PublicKey.from_public_bytes(
            pke
        )
    )

    trusted_pk.verify(
        signature,
        domain_hash(
            ARC_RESPONSE_DOMAIN,
            response,
        ),
    )

    if response["rid"] != rid:
        raise RuntimeError(
            "response rid mismatch"
        )

    if response["grant_id"] != grant[
        "grant_id"
    ]:
        raise RuntimeError(
            "response grant mismatch"
        )

    if response["request_digest"] != dreq:
        raise RuntimeError(
            "response request digest mismatch"
        )

    if response["response_seq"] != 0:
        raise RuntimeError(
            "response sequence mismatch"
        )

    print()
    print(
        "LIVE ARC GRANT VALIDATION: PASS"
    )
    print(
        "LIVE ARC RESPONSE SIGNATURE: PASS"
    )
    print(
        "rid:", response["rid"]
    )
    print(
        "grant_id:",
        response["grant_id"],
    )
    print(
        "Dreq:",
        response["request_digest"].hex(),
    )
    print(
        "signature bytes:",
        len(signature),
    )


if __name__ == "__main__":
    main()
