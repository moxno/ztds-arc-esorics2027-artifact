#!/usr/bin/env python3

"""
ZTDS-current vs ARC v1 differential experiment.

Question:
Can a tokenized response originating from Alice's request be interpreted
under Bob's unrelated local reversible mapping context?

Baseline:
Current ZTDS rehydrates a raw tokenized string using whichever session_map
is active.

ARC:
Response context is authenticated before the client-local map is accessed.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

from testbed.arc.client_verify import (
    ARCClientVerifier,
    ARCValidationError,
)
from testbed.arc.crypto import ARCKeyPair
from testbed.arc.enclave import ARCEnclaveExecutor
from testbed.arc.models import (
    ARCRequest,
    ARCGrant,
    ARCResponse,
)
from testbed.arc.signed import (
    SignedARCGrant,
    SignedARCResponse,
)


ROOT = Path(__file__).resolve().parents[2]

ENGINE_PATH = (
    ROOT
    / "testbed"
    / "client-ztds"
    / "engine.py"
)


def load_ztds_engine():
    spec = importlib.util.spec_from_file_location(
        "ztds_engine",
        ENGINE_PATH,
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ZTDSEngine


ZTDSEngine = load_ztds_engine()


POLICY_ID = "policy-ztds"
POLICY_VERSION = 2
ENCLAVE_ID = "ztds-site1-nitro"


def local_rehydrate(rt, mapping):
    restored = rt

    for token, value in mapping.items():
        restored = restored.replace(
            token,
            value,
        )

    return restored


def make_grant(
    *,
    request,
    grant_id,
    enclave_key,
):
    return ARCGrant(
        version=1,
        grant_id=grant_id,
        rid=request.rid,
        request_digest=request.digest(),
        policy_id=POLICY_ID,
        policy_version=POLICY_VERSION,
        enclave_module_id=ENCLAVE_ID,
        pcr_digest=b"P" * 32,
        enclave_key=enclave_key,
        issued_at=1000,
        expires_at=1060,
    )


def main():
    print("============================================")
    print("ZTDS CURRENT vs ARC REHYDRATION DIFFERENTIAL")
    print("============================================")

    # ---------------------------------------------------------
    # PART 1 — CURRENT ZTDS
    # ---------------------------------------------------------

    current_a = ZTDSEngine()
    current_b = ZTDSEngine()

    prompt_a = (
        "Employee Mr. Alice Smith "
        "(Email: alice.smith@example.com) submitted the report."
    )

    prompt_b = (
        "Employee Mr. Bob Jones "
        "(Email: bob.jones@example.com) submitted the report."
    )

    tokenized_a = current_a.tokenize(prompt_a)
    tokenized_b = current_b.tokenize(prompt_b)

    raw_response_a = (
        "CONFIRMED: Report for [NAME_1] "
        "([EMAIL_1]) is complete."
    )

    expected_a = current_a.rehydrate(
        raw_response_a
    )

    wrong_context_result = current_b.rehydrate(
        raw_response_a
    )

    baseline_confusion = (
        wrong_context_result != raw_response_a
        and
        wrong_context_result != expected_a
    )

    print()
    print("=== CURRENT ZTDS ===")
    print("Session A map:", current_a.session_map)
    print("Session B map:", current_b.session_map)
    print("Response originating from A:", raw_response_a)
    print("Correct A result:", expected_a)
    print("Delivered to B:", wrong_context_result)
    print(
        "Semantic cross-context substitution:",
        baseline_confusion,
    )

    # ---------------------------------------------------------
    # PART 2 — ARC SETUP
    # ---------------------------------------------------------

    verifier_keys = ARCKeyPair.generate()
    enclave_keys = ARCKeyPair.generate()

    arc_client = ARCClientVerifier(
        verifier_keys.public_key
    )

    enclave = ARCEnclaveExecutor(
        verifier_public_key=verifier_keys.public_key,
        enclave_keypair=enclave_keys,
        enclave_module_id=ENCLAVE_ID,
    )

    request_a = ARCRequest(
        version=1,
        rid="arc-request-A",
        cnonce=b"A" * 32,
        gamma=b"G" * 32,
        qt=tokenized_a["sanitized_text"],
    )

    request_b = ARCRequest(
        version=1,
        rid="arc-request-B",
        cnonce=b"B" * 32,
        gamma=b"G" * 32,
        qt=tokenized_b["sanitized_text"],
    )

    arc_client.register_request(
        request=request_a,
        map_ref=dict(current_a.session_map),
        expected_policy_id=POLICY_ID,
        expected_policy_version=POLICY_VERSION,
        expected_enclave_id=ENCLAVE_ID,
        expected_enclave_key=enclave_keys.public_bytes(),
    )

    arc_client.register_request(
        request=request_b,
        map_ref=dict(current_b.session_map),
        expected_policy_id=POLICY_ID,
        expected_policy_version=POLICY_VERSION,
        expected_enclave_id=ENCLAVE_ID,
        expected_enclave_key=enclave_keys.public_bytes(),
    )

    grant_a = make_grant(
        request=request_a,
        grant_id="arc-grant-A",
        enclave_key=enclave_keys.public_bytes(),
    )

    grant_b = make_grant(
        request=request_b,
        grant_id="arc-grant-B",
        enclave_key=enclave_keys.public_bytes(),
    )

    signed_grant_a = SignedARCGrant.issue(
        grant_a,
        verifier_keys.private_key,
    )

    signed_grant_b = SignedARCGrant.issue(
        grant_b,
        verifier_keys.private_key,
    )

    arc_client.accept_grant(
        signed_grant_a,
        now=1010,
    )

    arc_client.accept_grant(
        signed_grant_b,
        now=1010,
    )

    # ---------------------------------------------------------
    # PART 3 — LEGITIMATE ARC EXECUTION FOR ALICE
    # ---------------------------------------------------------

    signed_response_a = enclave.execute(
        request=request_a,
        signed_grant=signed_grant_a,
        process_fn=lambda qt: raw_response_a,
        now=1010,
    )

    legitimate_arc_result = (
        arc_client.accept_and_rehydrate(
            signed_response_a,
            rehydrate_fn=local_rehydrate,
            now=1020,
        )
    )

    print()
    print("=== ARC LEGITIMATE RESPONSE ===")
    print("ARC A result:", legitimate_arc_result)

    # ---------------------------------------------------------
    # PART 4 — ATTACK
    #
    # Attacker wants Alice's tokenized response interpreted
    # under Bob's request/mapping context.
    #
    # Replace the ARC context fields with Bob's valid context
    # while reusing Alice's enclave signature.
    #
    # Because the signature covers response context + RT,
    # verification must fail before Bob's map is accessed.
    # ---------------------------------------------------------

    forged_for_b = ARCResponse(
        version=1,
        grant_id=grant_b.grant_id,
        rid=request_b.rid,
        request_digest=request_b.digest(),
        response_seq=0,
        rt=signed_response_a.response.rt,
    )

    forged_signed_response = SignedARCResponse(
        response=forged_for_b,
        signature=signed_response_a.signature,
    )

    bob_map_accessed = {
        "value": False
    }

    def monitored_rehydrate(rt, mapping):
        bob_map_accessed["value"] = True
        return local_rehydrate(
            rt,
            mapping,
        )

    arc_rejected = False
    arc_rejection_code = None

    try:
        arc_client.accept_and_rehydrate(
            forged_signed_response,
            rehydrate_fn=monitored_rehydrate,
            now=1020,
        )
    except ARCValidationError as exc:
        arc_rejected = True
        arc_rejection_code = exc.code

    print()
    print("=== ARC CROSS-CONTEXT ATTACK ===")
    print("Attack rejected:", arc_rejected)
    print(
        "Rejection code:",
        arc_rejection_code,
    )
    print(
        "Bob mapping accessed:",
        bob_map_accessed["value"],
    )

    # ---------------------------------------------------------
    # DIFFERENTIAL RESULT
    # ---------------------------------------------------------

    success = (
        baseline_confusion
        and
        arc_rejected
        and
        arc_rejection_code
            == "REJECT_RESPONSE_SIGNATURE"
        and
        not bob_map_accessed["value"]
    )

    print()
    print("=== DIFFERENTIAL RESULT ===")
    print(
        "Current ZTDS context confusion:",
        baseline_confusion,
    )
    print(
        "ARC explicit rejection:",
        arc_rejected,
    )
    print(
        "ARC prevented wrong-map access:",
        not bob_map_accessed["value"],
    )
    print(
        "Differential security result:",
        "PASS" if success else "FAIL",
    )

    if not success:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
