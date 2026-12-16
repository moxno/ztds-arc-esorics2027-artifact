import argparse
import base64
import json
import os
import socket
import time
from pathlib import Path

from policy import ZTDSPolicy
from policy_engine import PolicyEngine
from authorization_session import (
    AuthorizationSession,
    AuthorizationError,
)
from claims_verifier import (
    verify_attestation_claims,
    AttestationVerificationError,
)


POLICY_PATH = Path(__file__).with_name("policy.json")
ATTESTATION_PATH = Path("attestation-document.cose")
NONCE_PATH = Path("attestation-nonce.txt")

PROTECTED_PAYLOAD = "ZTDS Day4 protected workload"


def vsock_request(cid, port, request):
    client = socket.socket(
        socket.AF_VSOCK,
        socket.SOCK_STREAM,
    )

    client.connect((cid, port))

    client.sendall(
        (json.dumps(request) + "\n").encode("utf-8")
    )

    response = b""

    while True:
        chunk = client.recv(4096)

        if not chunk:
            break

        response += chunk

        if b"\n" in response:
            break

    client.close()

    return json.loads(
        response.strip().decode("utf-8")
    )


def request_attestation(policy):
    nonce = os.urandom(32)

    response = vsock_request(
        policy.enclave_cid,
        policy.vsock_port,
        {
            "command": "attest",
            "nonce": base64.b64encode(
                nonce
            ).decode("utf-8"),
        },
    )

    if response.get("status") != "ok":
        raise RuntimeError(
            f"Attestation request failed: {response}"
        )

    document = base64.b64decode(
        response["attestation_document"]
    )

    ATTESTATION_PATH.write_bytes(document)
    NONCE_PATH.write_text(nonce.hex() + "\n")

    print("[Day4 PDP] fresh attestation received")
    print(
        f"[Day4 PDP] attestation bytes: "
        f"{len(document)}"
    )


def release_workload(policy):
    return vsock_request(
        policy.enclave_cid,
        policy.vsock_port,
        {
            "command": "process",
            "payload": PROTECTED_PAYLOAD,
        },
    )


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--delay-before-workload",
        type=float,
        default=0.0,
        help=(
            "Seconds to wait after issuing the authorization "
            "session before attempting workload release."
        ),
    )

    args = parser.parse_args()

    policy = ZTDSPolicy.load(POLICY_PATH)

    print("=" * 68)
    print("ZTDS DAY 4 — POLICY + SESSION AUTHORIZATION")
    print("=" * 68)

    # -----------------------------------------------------
    # Phase 1: request fresh Nitro attestation
    # -----------------------------------------------------

    try:
        request_attestation(policy)

    except Exception as exc:
        print(
            f"[Day4 PDP] DECISION: DENY "
            f"(attestation request failed: {exc})"
        )
        print(
            "[Day4 PDP] protected workload NOT released"
        )
        raise SystemExit(1)

    # -----------------------------------------------------
    # Phase 2: cryptographically verify signed evidence
    # -----------------------------------------------------

    try:
        claims = verify_attestation_claims(
            document_path=ATTESTATION_PATH,
            nonce_path=NONCE_PATH,
            trusted_root_sha256=policy.root_sha256,
        )

    except (
        AttestationVerificationError,
        Exception,
    ) as exc:
        print(
            f"[Day4 PDP] DECISION: DENY "
            f"(cryptographic verification failed: {exc})"
        )
        print(
            "[Day4 PDP] protected workload NOT released"
        )
        raise SystemExit(1)

    print(
        "[Day4 PDP] cryptographic verification: PASS"
    )

    # -----------------------------------------------------
    # Phase 3: evaluate explicit policy object
    # -----------------------------------------------------

    engine = PolicyEngine(policy)
    decision = engine.evaluate(claims)

    print(
        f"[Day4 PDP] policy decision: "
        f"{decision.decision}"
    )

    if not decision.accepted:
        print(
            f"[Day4 PDP] reasons: "
            f"{decision.reasons}"
        )
        print(
            "[Day4 PDP] protected workload NOT released"
        )
        raise SystemExit(1)

    # -----------------------------------------------------
    # Phase 4: issue short-lived authorization context
    # -----------------------------------------------------

    session = AuthorizationSession.issue(
        decision=decision.decision,
        policy=policy,
        enclave_module_id=decision.enclave_module_id,
        verified_pcrs=decision.verified_pcrs,
    )

    print(
        f"[Day4 PDP] authorization session issued: "
        f"{session.session_id}"
    )

    print(
        f"[Day4 PDP] session TTL: "
        f"{policy.session_ttl_seconds}s"
    )

    if args.delay_before_workload > 0:
        print(
            f"[Day4 PDP] waiting "
            f"{args.delay_before_workload:.1f}s "
            f"before workload release"
        )

        time.sleep(
            args.delay_before_workload
        )

    # -----------------------------------------------------
    # Phase 5: authorize action immediately before release
    # -----------------------------------------------------

    try:
        session.authorize("process")

    except AuthorizationError as exc:
        print(
            f"[Day4 PDP] SESSION DENY: {exc}"
        )
        print(
            "[Day4 PDP] protected workload NOT released"
        )
        raise SystemExit(1)

    print(
        "[Day4 PDP] session authorization: PASS"
    )
    print(
        "[Day4 PDP] releasing protected workload"
    )

    # -----------------------------------------------------
    # Phase 6: workload crosses enclave boundary
    # -----------------------------------------------------

    try:
        response = release_workload(policy)

    except Exception as exc:
        print(
            f"[Day4 PDP] workload transport failed: "
            f"{exc}"
        )
        raise SystemExit(1)

    print("[Day4 PDP] enclave response:")
    print(
        json.dumps(
            response,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
