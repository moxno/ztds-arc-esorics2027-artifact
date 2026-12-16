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

from cryptography.exceptions import InvalidSignature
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


def local_rehydrate(rt, mapping):
    restored = rt

    for token, original in mapping.items():
        restored = restored.replace(
            token,
            original,
        )

    return restored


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


def build_request(rid):
    return {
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


def make_wire_request(request):
    return {
        "version": request["version"],
        "rid": request["rid"],
        "cnonce_b64": base64.b64encode(
            request["cnonce"]
        ).decode("ascii"),
        "gamma_hex": request["gamma"].hex(),
        "qt": request["qt"],
    }


def issue_grant(
    *,
    request,
    grant_id,
    skv,
    pke,
):
    dreq = domain_hash(
        ARC_REQUEST_DOMAIN,
        request,
    )

    now = int(time.time())

    grant = {
        "version": 1,
        "grant_id": grant_id,
        "rid": request["rid"],
        "request_digest": dreq,
        "policy_id": POLICY_ID,
        "policy_version": POLICY_VERSION,
        "enclave_module_id": ENCLAVE_MODULE_ID,

        # Verifier appraisal already completed.
        "pcr_digest": hashlib.sha256(
            b"ARC-v4-approved-PCR-policy"
        ).digest(),

        "enclave_key": pke,
        "issued_at": now,
        "expires_at": now + 60,
    }

    signature = skv.sign(
        domain_hash(
            ARC_GRANT_DOMAIN,
            grant,
        )
    )

    wire_grant = {
        "version": grant["version"],
        "grant_id": grant["grant_id"],
        "rid": grant["rid"],
        "request_digest_hex": (
            grant["request_digest"].hex()
        ),
        "policy_id": grant["policy_id"],
        "policy_version": (
            grant["policy_version"]
        ),
        "enclave_module_id": (
            grant["enclave_module_id"]
        ),
        "pcr_digest_hex": (
            grant["pcr_digest"].hex()
        ),
        "enclave_key_b64": (
            base64.b64encode(
                grant["enclave_key"]
            ).decode("ascii")
        ),
        "issued_at": grant["issued_at"],
        "expires_at": grant["expires_at"],
    }

    return (
        grant,
        wire_grant,
        signature,
    )


def execute(
    request,
    wire_grant,
    signature,
):
    result = vsock_request(
        {
            "command": "execute_arc",
            "arc_request":
                make_wire_request(request),
            "arc_grant": wire_grant,
            "grant_signature_b64":
                base64.b64encode(
                    signature
                ).decode("ascii"),
        }
    )

    if result.get("status") != "ok":
        raise RuntimeError(
            f"ARC execution failed: {result}"
        )

    return result


def decode_response(result):
    wire = result["arc_response"]

    return {
        "version": wire["version"],
        "grant_id": wire["grant_id"],
        "rid": wire["rid"],
        "request_digest": bytes.fromhex(
            wire["request_digest_hex"]
        ),
        "response_seq": wire["response_seq"],
        "rt": wire["rt"],
    }


def verify_for_context(
    *,
    response,
    signature,
    expected_request,
    expected_grant,
    pke,
    map_ref,
):
    """
    Returns (accepted, result, map_accessed, reason).
    """

    map_accessed = False

    expected_dreq = domain_hash(
        ARC_REQUEST_DOMAIN,
        expected_request,
    )

    if (
        response["rid"]
        != expected_request["rid"]
    ):
        return (
            False,
            None,
            map_accessed,
            "REJECT_REQUEST_ID_MISMATCH",
        )

    if (
        response["grant_id"]
        != expected_grant["grant_id"]
    ):
        return (
            False,
            None,
            map_accessed,
            "REJECT_GRANT_MISMATCH",
        )

    if (
        response["request_digest"]
        != expected_dreq
    ):
        return (
            False,
            None,
            map_accessed,
            "REJECT_REQUEST_CONTEXT_MISMATCH",
        )

    if response["response_seq"] != 0:
        return (
            False,
            None,
            map_accessed,
            "REJECT_RESPONSE_SEQUENCE",
        )

    trusted_pk = (
        Ed25519PublicKey.from_public_bytes(
            pke
        )
    )

    try:
        trusted_pk.verify(
            signature,
            domain_hash(
                ARC_RESPONSE_DOMAIN,
                response,
            ),
        )
    except InvalidSignature:
        return (
            False,
            None,
            map_accessed,
            "REJECT_RESPONSE_SIGNATURE",
        )

    # Only after every ARC check succeeds.
    map_accessed = True

    result = local_rehydrate(
        response["rt"],
        map_ref,
    )

    return (
        True,
        result,
        map_accessed,
        "ACCEPT",
    )


def main():
    skv = (
        Ed25519PrivateKey.from_private_bytes(
            PRIVATE_KEY_PATH.read_bytes()
        )
    )

    pke = ATTESTED_KEY_PATH.read_bytes()

    if len(pke) != 32:
        raise RuntimeError(
            "attested pkE must be 32 bytes"
        )

    alice_map = {
        "[NAME_1]": "Mr. Alice Smith",
        "[EMAIL_1]":
            "alice.smith@example.com",
    }

    bob_map = {
        "[NAME_1]": "Mr. Bob Jones",
        "[EMAIL_1]":
            "bob.jones@example.com",
    }

    alice_request = build_request(
        "alice-live-rid"
    )

    bob_request = build_request(
        "bob-live-rid"
    )

    (
        alice_grant,
        alice_wire_grant,
        alice_grant_signature,
    ) = issue_grant(
        request=alice_request,
        grant_id="alice-live-grant",
        skv=skv,
        pke=pke,
    )

    (
        bob_grant,
        _bob_wire_grant,
        _bob_grant_signature,
    ) = issue_grant(
        request=bob_request,
        grant_id="bob-live-grant",
        skv=skv,
        pke=pke,
    )

    alice_result = execute(
        alice_request,
        alice_wire_grant,
        alice_grant_signature,
    )

    alice_response = decode_response(
        alice_result
    )

    alice_signature = base64.b64decode(
        alice_result["signature_b64"]
    )

    print("=== LIVE ALICE ARC RESPONSE ===")
    print(
        json.dumps(
            alice_result,
            indent=2,
        )
    )

    # ---------------------------------------------------------
    # Baseline-style behavior:
    # Ignore authenticated response context and apply Bob's map
    # directly to Alice's tokenized response.
    # ---------------------------------------------------------

    baseline_bob = local_rehydrate(
        alice_response["rt"],
        bob_map,
    )

    baseline_confusion = (
        "Mr. Bob Jones"
        in baseline_bob
        and
        "bob.jones@example.com"
        in baseline_bob
    )

    print()
    print("=== CURRENT-STYLE WRONG MAP ===")
    print(baseline_bob)
    print(
        "Semantic cross-context substitution:",
        baseline_confusion,
    )

    # ---------------------------------------------------------
    # ARC behavior:
    # Present Alice's signed response to Bob's expected context.
    # No mapping may be accessed until ARC context checks pass.
    # ---------------------------------------------------------

    (
        accepted,
        restored,
        bob_map_accessed,
        reason,
    ) = verify_for_context(
        response=alice_response,
        signature=alice_signature,
        expected_request=bob_request,
        expected_grant=bob_grant,
        pke=pke,
        map_ref=bob_map,
    )

    print()
    print("=== LIVE ARC CROSS-CONTEXT ATTACK ===")
    print(
        "Accepted:",
        accepted,
    )
    print(
        "Decision:",
        reason,
    )
    print(
        "Bob mapping accessed:",
        bob_map_accessed,
    )

    if restored is not None:
        print(
            "Unexpected restored response:",
            restored,
        )

    passed = (
        baseline_confusion
        and
        not accepted
        and
        not bob_map_accessed
    )

    print()
    print("=== LIVE DIFFERENTIAL RESULT ===")
    print(
        "Current-style context confusion:",
        baseline_confusion,
    )
    print(
        "ARC explicit rejection:",
        not accepted,
    )
    print(
        "ARC prevented Bob-map access:",
        not bob_map_accessed,
    )
    print(
        "LIVE P8 DIFFERENTIAL:",
        "PASS" if passed else "FAIL",
    )

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
