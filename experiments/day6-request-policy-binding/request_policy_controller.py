import base64
import json
import os
import socket
from pathlib import Path

from policy import ZTDSPolicy
from session_pdp import SessionPDP
from authorization_session import AuthorizationError
from claims_verifier import (
    verify_attestation_claims,
    AttestationVerificationError,
)

BASE = Path(__file__).parent

POLICY_V1 = BASE / "policy.json"
POLICY_V2 = BASE / "policy_v2.json"

DOC_PATH = Path("attestation-document.cose")
NONCE_PATH = Path("attestation-nonce.txt")

WORKLOAD = "ZTDS Day6 transaction-bound protected workload"

REQUEST_1 = "txn-day6-live-0001"
ATTACK_REQUEST = "txn-day6-live-attacker"

REQUEST_POLICY_V1 = "txn-day6-policy-v1-0001"
REQUEST_POLICY_V2 = "txn-day6-policy-v2-0001"


def vsock_request(policy, request):
    sock = socket.socket(
        socket.AF_VSOCK,
        socket.SOCK_STREAM,
    )

    sock.connect(
        (
            policy.enclave_cid,
            policy.vsock_port,
        )
    )

    sock.sendall(
        (json.dumps(request) + "\n").encode()
    )

    response = b""

    while True:
        chunk = sock.recv(4096)

        if not chunk:
            break

        response += chunk

        if b"\n" in response:
            break

    sock.close()

    return json.loads(
        response.strip().decode()
    )


def get_verified_claims(policy):
    nonce = os.urandom(32)

    response = vsock_request(
        policy,
        {
            "command": "attest",
            "nonce": base64.b64encode(
                nonce
            ).decode(),
        },
    )

    if response.get("status") != "ok":
        raise RuntimeError(
            f"Attestation request failed: {response}"
        )

    DOC_PATH.write_bytes(
        base64.b64decode(
            response["attestation_document"]
        )
    )

    NONCE_PATH.write_text(
        nonce.hex() + "\n"
    )

    claims = verify_attestation_claims(
        document_path=DOC_PATH,
        nonce_path=NONCE_PATH,
        trusted_root_sha256=policy.root_sha256,
    )

    print("[Day6] fresh Nitro attestation: PASS")

    return claims


def release_workload(policy):
    return vsock_request(
        policy,
        {
            "command": "process",
            "payload": WORKLOAD,
        },
    )


def main():
    policy_v1 = ZTDSPolicy.load(POLICY_V1)
    policy_v2 = ZTDSPolicy.load(POLICY_V2)

    pdp = SessionPDP(policy_v1)

    print("=" * 72)
    print("ZTDS DAY 6 — REQUEST BINDING + POLICY UPDATE SAFETY")
    print("=" * 72)

    # TEST A: request binding
    print("\n=== TEST A: REQUEST-ID BINDING ===")

    claims = get_verified_claims(policy_v1)

    decision = pdp.evaluate_attestation(
        claims,
        request_id=REQUEST_1,
        workload=WORKLOAD,
    )

    print(
        f"[Day6] policy decision: {decision.decision}"
    )

    if not decision.accepted:
        raise RuntimeError(
            f"Unexpected DENY: {decision.reasons}"
        )

    print(
        f"[Day6] session bound to request: "
        f"{pdp.active_session.request_id}"
    )

    try:
        pdp.authorize_action(
            action="process",
            request_id=ATTACK_REQUEST,
            workload=WORKLOAD,
            enclave_module_id=decision.enclave_module_id,
            verified_pcrs=decision.verified_pcrs,
            consume=False,
        )
    except AuthorizationError as exc:
        print(
            f"[Day6] REQUEST SUBSTITUTION DENY: {exc}"
        )
    else:
        raise RuntimeError(
            "Request substitution was authorized"
        )

    pdp.authorize_action(
        action="process",
        request_id=REQUEST_1,
        workload=WORKLOAD,
        enclave_module_id=decision.enclave_module_id,
        verified_pcrs=decision.verified_pcrs,
    )

    print(
        "[Day6] legitimate request authorization: PASS"
    )
    print(
        "[Day6] releasing transaction-bound workload"
    )

    response = release_workload(policy_v1)

    print("[Day6] enclave response:")
    print(json.dumps(response, indent=2))

    duplicate_claims = get_verified_claims(
        policy_v1
    )

    try:
        pdp.evaluate_attestation(
            duplicate_claims,
            request_id=REQUEST_1,
            workload=WORKLOAD,
        )
    except AuthorizationError as exc:
        print(
            f"[Day6] DUPLICATE TRANSACTION DENY: {exc}"
        )
    else:
        raise RuntimeError(
            "Consumed transaction ID was re-authorized"
        )

    # TEST B: policy update
    print("\n=== TEST B: POLICY UPDATE INVALIDATION ===")

    claims_v1 = get_verified_claims(policy_v1)

    decision_v1 = pdp.evaluate_attestation(
        claims_v1,
        request_id=REQUEST_POLICY_V1,
        workload=WORKLOAD,
    )

    if not decision_v1.accepted:
        raise RuntimeError(
            f"Unexpected v1 DENY: {decision_v1.reasons}"
        )

    print("[Day6] policy-v1 session issued")

    pdp.authorize_action(
        action="process",
        request_id=REQUEST_POLICY_V1,
        workload=WORKLOAD,
        enclave_module_id=decision_v1.enclave_module_id,
        verified_pcrs=decision_v1.verified_pcrs,
        consume=False,
    )

    print(
        "[Day6] v1 session valid before update: PASS"
    )

    pdp.update_policy(policy_v2)

    print(
        f"[Day6] active policy version: "
        f"{pdp.policy.document['version']}"
    )

    print(
        f"[Day6] old session revoked: "
        f"{pdp.active_session is None}"
    )

    try:
        pdp.authorize_action(
            action="process",
            request_id=REQUEST_POLICY_V1,
            workload=WORKLOAD,
            enclave_module_id=decision_v1.enclave_module_id,
            verified_pcrs=decision_v1.verified_pcrs,
        )
    except AuthorizationError as exc:
        print(
            f"[Day6] OLD POLICY SESSION DENY: {exc}"
        )
    else:
        raise RuntimeError(
            "Old policy session remained usable"
        )

    # TEST C: fresh authorization under v2
    print("\n=== TEST C: FRESH POLICY V2 ===")

    claims_v2 = get_verified_claims(policy_v2)

    decision_v2 = pdp.evaluate_attestation(
        claims_v2,
        request_id=REQUEST_POLICY_V2,
        workload=WORKLOAD,
    )

    print(
        f"[Day6] policy-v2 decision: "
        f"{decision_v2.decision}"
    )

    if not decision_v2.accepted:
        raise RuntimeError(
            f"Unexpected v2 DENY: {decision_v2.reasons}"
        )

    print(
        f"[Day6] new session policy version: "
        f"{pdp.active_session.policy_version}"
    )

    pdp.authorize_action(
        action="process",
        request_id=REQUEST_POLICY_V2,
        workload=WORKLOAD,
        enclave_module_id=decision_v2.enclave_module_id,
        verified_pcrs=decision_v2.verified_pcrs,
    )

    print(
        "[Day6] fresh v2 request authorization: PASS"
    )

    response = release_workload(policy_v2)

    print("[Day6] v2 enclave response:")
    print(json.dumps(response, indent=2))

    print("\n" + "=" * 72)
    print("DAY 6 LIVE SECURITY TESTS: PASS")
    print("=" * 72)


if __name__ == "__main__":
    try:
        main()
    except (
        AttestationVerificationError,
        AuthorizationError,
        RuntimeError,
    ) as exc:
        print(f"[Day6] TEST FAILURE: {exc}")
        raise SystemExit(1)
