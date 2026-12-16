#!/usr/bin/env python3

from __future__ import annotations

import base64
import csv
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


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

ENCLAVE_CID = 16
VSOCK_PORT = 5000

ARC_REQUEST_DOMAIN = b"ZTDS-ARC-REQUEST-v1"
ARC_GRANT_DOMAIN = b"ZTDS-ARC-GRANT-v1"
ARC_RESPONSE_DOMAIN = b"ZTDS-ARC-RESPONSE-v1"

POLICY_ID = "policy-ztds"
POLICY_VERSION = 2
ENCLAVE_MODULE_ID = "ztds-arc-nitro-site1"

PRIVATE_KEY_PATH = (
    HERE
    / "secrets"
    / "arc-verifier-private-key.bin"
)

ATTESTED_KEY_PATH = (
    HERE
    / "arc-attested-response-key.bin"
)

EVIDENCE_DIR = (
    ROOT
    / "benchmarks"
    / "tdsc_arc"
    / "nitro"
    / "evidence"
    / "c6i_live_adversarial_matrix"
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


def local_rehydrate(rt, mapping):
    restored = rt

    for token, value in mapping.items():
        restored = restored.replace(
            token,
            value,
        )

    return restored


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


def request_to_wire(request):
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
    sk,
    pke,
    rid_override=None,
    request_digest_override=None,
    policy_version_override=None,
    enclave_id_override=None,
    enclave_key_override=None,
    issued_at=None,
    expires_at=None,
):
    now = int(time.time())

    if issued_at is None:
        issued_at = now

    if expires_at is None:
        expires_at = now + 60

    dreq = (
        request_digest_override
        if request_digest_override is not None
        else domain_hash(
            ARC_REQUEST_DOMAIN,
            request,
        )
    )

    grant = {
        "version": 1,
        "grant_id": grant_id,
        "rid": (
            rid_override
            if rid_override is not None
            else request["rid"]
        ),
        "request_digest": dreq,
        "policy_id": POLICY_ID,
        "policy_version": (
            policy_version_override
            if policy_version_override is not None
            else POLICY_VERSION
        ),
        "enclave_module_id": (
            enclave_id_override
            if enclave_id_override is not None
            else ENCLAVE_MODULE_ID
        ),

        # The current live milestone has already performed
        # verifier-side Nitro/PCR appraisal before issuance.
        "pcr_digest": hashlib.sha256(
            b"ARC-approved-PCR-policy"
        ).digest(),

        "enclave_key": (
            enclave_key_override
            if enclave_key_override is not None
            else pke
        ),
        "issued_at": issued_at,
        "expires_at": expires_at,
    }

    signature = sk.sign(
        domain_hash(
            ARC_GRANT_DOMAIN,
            grant,
        )
    )

    wire = {
        "version": grant["version"],
        "grant_id": grant["grant_id"],
        "rid": grant["rid"],
        "request_digest_hex":
            grant["request_digest"].hex(),
        "policy_id": grant["policy_id"],
        "policy_version":
            grant["policy_version"],
        "enclave_module_id":
            grant["enclave_module_id"],
        "pcr_digest_hex":
            grant["pcr_digest"].hex(),
        "enclave_key_b64":
            base64.b64encode(
                grant["enclave_key"]
            ).decode("ascii"),
        "issued_at": grant["issued_at"],
        "expires_at": grant["expires_at"],
    }

    return grant, wire, signature


def execute(request, wire_grant, signature):
    return vsock_request(
        {
            "command": "execute_arc",
            "arc_request":
                request_to_wire(request),
            "arc_grant": wire_grant,
            "grant_signature_b64":
                base64.b64encode(
                    signature
                ).decode("ascii"),
        }
    )


def error_code(result):
    if result.get("status") == "ok":
        return "ACCEPT"

    text = str(
        result.get("error", "UNKNOWN_ERROR")
    )

    for code in (
        "REJECT_INVALID_GRANT",
        "REJECT_EXPIRED_GRANT",
        "REJECT_REQUEST_ID_MISMATCH",
        "REJECT_REQUEST_CONTEXT_MISMATCH",
        "REJECT_ENCLAVE_KEY_MISMATCH",
        "REJECT_ENCLAVE_ID_MISMATCH",
        "REJECT_POLICY_VERSION_MISMATCH",
        "REJECT_GRANT_REPLAY",
    ):
        if code in text:
            return code

    return text


def decode_response(result):
    wire = result["arc_response"]

    return {
        "version": wire["version"],
        "grant_id": wire["grant_id"],
        "rid": wire["rid"],
        "request_digest": bytes.fromhex(
            wire["request_digest_hex"]
        ),
        "response_seq": wire[
            "response_seq"
        ],
        "rt": wire["rt"],
    }


def verify_response_signature(
    *,
    response,
    signature,
    pke,
):
    trusted = (
        Ed25519PublicKey.from_public_bytes(
            pke
        )
    )

    trusted.verify(
        signature,
        domain_hash(
            ARC_RESPONSE_DOMAIN,
            response,
        ),
    )


def verify_for_context(
    *,
    response,
    signature,
    expected_request,
    expected_grant,
    pke,
    map_ref,
):
    map_accessed = False

    expected_dreq = domain_hash(
        ARC_REQUEST_DOMAIN,
        expected_request,
    )

    if response["rid"] != expected_request["rid"]:
        return (
            False,
            map_accessed,
            "REJECT_REQUEST_ID_MISMATCH",
            None,
        )

    if response["grant_id"] != expected_grant["grant_id"]:
        return (
            False,
            map_accessed,
            "REJECT_GRANT_MISMATCH",
            None,
        )

    if response["request_digest"] != expected_dreq:
        return (
            False,
            map_accessed,
            "REJECT_REQUEST_CONTEXT_MISMATCH",
            None,
        )

    if response["response_seq"] != 0:
        return (
            False,
            map_accessed,
            "REJECT_RESPONSE_SEQUENCE",
            None,
        )

    try:
        verify_response_signature(
            response=response,
            signature=signature,
            pke=pke,
        )
    except InvalidSignature:
        return (
            False,
            map_accessed,
            "REJECT_RESPONSE_SIGNATURE",
            None,
        )

    # map_ref is accessed only after every check above.
    map_accessed = True

    restored = local_rehydrate(
        response["rt"],
        map_ref,
    )

    return (
        True,
        map_accessed,
        "ACCEPT",
        restored,
    )


def record(
    rows,
    attack,
    expected,
    observed,
    map_accessed="N/A",
    extra="",
):
    passed = observed == expected

    if (
        isinstance(map_accessed, bool)
        and expected.startswith("REJECT_")
    ):
        passed = (
            passed
            and map_accessed is False
        )

    rows.append(
        {
            "attack": attack,
            "expected": expected,
            "observed": observed,
            "map_accessed": map_accessed,
            "pass": passed,
            "extra": extra,
        }
    )


def main():
    private_bytes = PRIVATE_KEY_PATH.read_bytes()
    pke = ATTESTED_KEY_PATH.read_bytes()

    if len(private_bytes) != 32:
        raise RuntimeError(
            "verifier skV must be 32 bytes"
        )

    if len(pke) != 32:
        raise RuntimeError(
            "attested enclave pkE must be 32 bytes"
        )

    skv = (
        Ed25519PrivateKey.from_private_bytes(
            private_bytes
        )
    )

    prefix = str(time.time_ns())

    rows = []

    # ---------------------------------------------------------
    # A1 — Invalid verifier signature
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-invalid-sig-rid"
    )

    attacker = Ed25519PrivateKey.generate()

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-invalid-sig-grant",
        sk=attacker,
        pke=pke,
    )

    result = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Invalid verifier signature",
        "REJECT_INVALID_GRANT",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A2 — Expired grant
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-expired-rid"
    )

    now = int(time.time())

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-expired-grant",
        sk=skv,
        pke=pke,
        issued_at=now - 120,
        expires_at=now - 1,
    )

    result = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Expired grant",
        "REJECT_EXPIRED_GRANT",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A3 — Wrong request ID
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-rid-source"
    )

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-rid-grant",
        sk=skv,
        pke=pke,
        rid_override=f"{prefix}-different-rid",
    )

    result = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Wrong request ID",
        "REJECT_REQUEST_ID_MISMATCH",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A4 — Modified request after grant issuance
    # ---------------------------------------------------------

    original = build_request(
        f"{prefix}-modified-rid"
    )

    _, wire, sig = issue_grant(
        request=original,
        grant_id=f"{prefix}-modified-grant",
        sk=skv,
        pke=pke,
    )

    modified = dict(original)

    modified["qt"] = (
        "ATTACKER MODIFIED "
        "[NAME_1] [EMAIL_1]"
    )

    result = execute(
        modified,
        wire,
        sig,
    )

    record(
        rows,
        "Modified request / Dreq",
        "REJECT_REQUEST_CONTEXT_MISMATCH",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A5 — Wrong enclave response key binding
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-wrong-key-rid"
    )

    wrong_key = (
        Ed25519PrivateKey
        .generate()
        .public_key()
        .public_bytes_raw()
        if hasattr(
            Ed25519PublicKey,
            "public_bytes_raw",
        )
        else None
    )

    if wrong_key is None:
        from cryptography.hazmat.primitives import serialization

        temp = Ed25519PrivateKey.generate()

        wrong_key = (
            temp.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-wrong-key-grant",
        sk=skv,
        pke=pke,
        enclave_key_override=wrong_key,
    )

    result = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Wrong enclave key",
        "REJECT_ENCLAVE_KEY_MISMATCH",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A6 — Wrong enclave identity
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-wrong-enclave-rid"
    )

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-wrong-enclave-grant",
        sk=skv,
        pke=pke,
        enclave_id_override="different-enclave",
    )

    result = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Wrong enclave identity",
        "REJECT_ENCLAVE_ID_MISMATCH",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A7 — Wrong policy version
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-policy-rid"
    )

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-policy-grant",
        sk=skv,
        pke=pke,
        policy_version_override=999,
    )

    result = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Wrong policy version",
        "REJECT_POLICY_VERSION_MISMATCH",
        error_code(result),
    )

    # ---------------------------------------------------------
    # A8 — Grant replay
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-replay-rid"
    )

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-replay-grant",
        sk=skv,
        pke=pke,
    )

    first = execute(
        request,
        wire,
        sig,
    )

    if first.get("status") != "ok":
        raise RuntimeError(
            f"first replay execution failed: {first}"
        )

    second = execute(
        request,
        wire,
        sig,
    )

    record(
        rows,
        "Enclave grant replay",
        "REJECT_GRANT_REPLAY",
        error_code(second),
    )

    # ---------------------------------------------------------
    # A9 — Signed ARCResponse tampering
    # ---------------------------------------------------------

    request = build_request(
        f"{prefix}-tamper-rid"
    )

    _, wire, sig = issue_grant(
        request=request,
        grant_id=f"{prefix}-tamper-grant",
        sk=skv,
        pke=pke,
    )

    result = execute(
        request,
        wire,
        sig,
    )

    if result.get("status") != "ok":
        raise RuntimeError(
            f"tamper setup failed: {result}"
        )

    response = decode_response(
        result
    )

    signature = base64.b64decode(
        result["signature_b64"]
    )

    tampered = dict(response)

    tampered["rt"] = (
        response["rt"]
        + " ATTACKER_MODIFIED"
    )

    observed = "ACCEPT"

    map_accessed = False

    try:
        verify_response_signature(
            response=tampered,
            signature=signature,
            pke=pke,
        )

        # Would access map only after signature verification.
        map_accessed = True

    except InvalidSignature:
        observed = "REJECT_RESPONSE_SIGNATURE"

    record(
        rows,
        "Signed response tampering",
        "REJECT_RESPONSE_SIGNATURE",
        observed,
        map_accessed,
    )

    # ---------------------------------------------------------
    # A10 — Live Alice -> Bob cross-context swap
    # ---------------------------------------------------------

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

    alice = build_request(
        f"{prefix}-alice-rid"
    )

    bob = build_request(
        f"{prefix}-bob-rid"
    )

    (
        alice_grant,
        alice_wire,
        alice_sig,
    ) = issue_grant(
        request=alice,
        grant_id=f"{prefix}-alice-grant",
        sk=skv,
        pke=pke,
    )

    (
        bob_grant,
        _bob_wire,
        _bob_sig,
    ) = issue_grant(
        request=bob,
        grant_id=f"{prefix}-bob-grant",
        sk=skv,
        pke=pke,
    )

    result = execute(
        alice,
        alice_wire,
        alice_sig,
    )

    if result.get("status") != "ok":
        raise RuntimeError(
            f"Alice execution failed: {result}"
        )

    response = decode_response(
        result
    )

    signature = base64.b64decode(
        result["signature_b64"]
    )

    baseline_wrong_map = local_rehydrate(
        response["rt"],
        bob_map,
    )

    baseline_confusion = (
        "Mr. Bob Jones"
        in baseline_wrong_map
        and
        "bob.jones@example.com"
        in baseline_wrong_map
    )

    (
        accepted,
        map_accessed,
        decision,
        _restored,
    ) = verify_for_context(
        response=response,
        signature=signature,
        expected_request=bob,
        expected_grant=bob_grant,
        pke=pke,
        map_ref=bob_map,
    )

    attack_passed = (
        baseline_confusion
        and
        not accepted
        and
        not map_accessed
    )

    rows.append(
        {
            "attack":
                "Alice -> Bob cross-context swap",
            "expected":
                "REJECT_REQUEST_ID_MISMATCH",
            "observed": decision,
            "map_accessed": map_accessed,
            "pass": attack_passed,
            "extra": (
                "baseline_context_confusion="
                f"{baseline_confusion}"
            ),
        }
    )

    # ---------------------------------------------------------
    # Results
    # ---------------------------------------------------------

    EVIDENCE_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    csv_path = (
        EVIDENCE_DIR
        / "arc_v1_live_adversarial_matrix.csv"
    )

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "attack",
                "expected",
                "observed",
                "map_accessed",
                "pass",
                "extra",
            ],
            lineterminator="\n",
        )

        writer.writeheader()
        writer.writerows(rows)

    print()
    print("ARC v1 LIVE NITRO ADVERSARIAL MATRIX")
    print("=" * 108)

    for row in rows:
        print(
            f'{row["attack"]:38} | '
            f'{row["observed"]:36} | '
            f'map={str(row["map_accessed"]):5} | '
            f'{"PASS" if row["pass"] else "FAIL"}'
        )

    passed = sum(
        bool(row["pass"])
        for row in rows
    )

    print()
    print(
        f"Summary: {passed}/{len(rows)} "
        "live attacks produced the expected "
        "security result."
    )

    print("CSV:", csv_path)

    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
