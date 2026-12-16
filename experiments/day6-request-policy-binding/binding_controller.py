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

POLICY_PATH = Path(__file__).with_name("policy.json")

ATTESTATION_PATH = Path("attestation-document.cose")
NONCE_PATH = Path("attestation-nonce.txt")

PROTECTED_PAYLOAD = "ZTDS Day5 bound protected workload"


def vsock_request(policy, request):
    client = socket.socket(
        socket.AF_VSOCK,
        socket.SOCK_STREAM,
    )

    client.connect(
        (
            policy.enclave_cid,
            policy.vsock_port,
        )
    )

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
        policy,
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

    print("[Day5] fresh attestation received")


def release_workload(policy):
    return vsock_request(
        policy,
        {
            "command": "process",
            "payload": PROTECTED_PAYLOAD,
        },
    )


def main():
    policy = ZTDSPolicy.load(POLICY_PATH)

    print("=" * 68)
    print("ZTDS DAY 5 — SESSION BINDING + REPLAY RESISTANCE")
    print("=" * 68)

    # --------------------------------------------------
    # Fresh attestation
    # --------------------------------------------------

    request_attestation(policy)

    try:
        claims = verify_attestation_claims(
            document_path=ATTESTATION_PATH,
            nonce_path=NONCE_PATH,
            trusted_root_sha256=policy.root_sha256,
        )

    except AttestationVerificationError as exc:
        print(
            f"[Day5] cryptographic verification DENY: {exc}"
        )
        print("[Day5] protected workload NOT released")
        raise SystemExit(1)

    print("[Day5] cryptographic verification: PASS")

    # --------------------------------------------------
    # Policy decision + workload-bound session
    # --------------------------------------------------

    pdp = SessionPDP(policy)

    decision = pdp.evaluate_attestation(
        claims,
        workload=PROTECTED_PAYLOAD,
    )

    print(
        f"[Day5] policy decision: {decision.decision}"
    )

    if not decision.accepted:
        print(f"[Day5] reasons: {decision.reasons}")
        print("[Day5] protected workload NOT released")
        raise SystemExit(1)

    session = pdp.active_session

    print(
        f"[Day5] bound session issued: "
        f"{session.session_id}"
    )

    print(
        f"[Day5] workload SHA-256: "
        f"{session.workload_sha256}"
    )

    # --------------------------------------------------
    # First authorized release
    # --------------------------------------------------

    try:
        pdp.authorize_action(
            action="process",
            workload=PROTECTED_PAYLOAD,
            enclave_module_id=decision.enclave_module_id,
            verified_pcrs=decision.verified_pcrs,
        )

    except AuthorizationError as exc:
        print(f"[Day5] SESSION DENY: {exc}")
        print("[Day5] protected workload NOT released")
        raise SystemExit(1)

    print("[Day5] first session authorization: PASS")
    print("[Day5] releasing protected workload")

    response = release_workload(policy)

    print("[Day5] enclave response:")
    print(json.dumps(response, indent=2))

    # --------------------------------------------------
    # Replay attempt using SAME authorization session
    # --------------------------------------------------

    print()
    print("[Day5] attempting replay with consumed session")

    try:
        pdp.authorize_action(
            action="process",
            workload=PROTECTED_PAYLOAD,
            enclave_module_id=decision.enclave_module_id,
            verified_pcrs=decision.verified_pcrs,
        )

    except AuthorizationError as exc:
        print(f"[Day5] REPLAY DENY: {exc}")
        print(
            "[Day5] protected workload NOT re-released"
        )
        return

    raise RuntimeError(
        "Replay protection failure: consumed session was reused"
    )


if __name__ == "__main__":
    main()
