#!/usr/bin/env python3

"""
ARC v1 adversarial differential matrix.

Evaluates current ZTDS return-path behavior where directly comparable and
ARC v1 rejection behavior across context-confusion, tampering, replay,
wrong-key, grant, expiry, request-context, and enclave-restart attacks.

This harness does not modify the baseline ZTDS implementation.
"""

from __future__ import annotations

import csv
import importlib.util
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from testbed.arc.client_verify import ARCClientVerifier, ARCValidationError
from testbed.arc.crypto import ARCKeyPair
from testbed.arc.enclave import ARCEnclaveExecutor, ARCEnclaveError
from testbed.arc.models import ARCRequest, ARCGrant, ARCResponse
from testbed.arc.signed import SignedARCGrant, SignedARCResponse


ROOT = Path(__file__).resolve().parents[2]
ENGINE_PATH = ROOT / "testbed" / "client-ztds" / "engine.py"
EVIDENCE_DIR = ROOT / "benchmarks" / "tdsc_arc" / "evidence"

POLICY_ID = "policy-ztds"
POLICY_VERSION = 2
ENCLAVE_ID = "ztds-site1-nitro"


def load_baseline_engine():
    spec = importlib.util.spec_from_file_location("ztds_engine", ENGINE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ZTDSEngine


ZTDSEngine = load_baseline_engine()


@dataclass
class MatrixResult:
    attack: str
    baseline: str
    arc_decision: str
    map_accessed: str
    passed: bool


def local_rehydrate(rt, mapping):
    restored = rt
    for token, value in mapping.items():
        restored = restored.replace(token, value)
    return restored


def baseline_contexts():
    a = ZTDSEngine()
    b = ZTDSEngine()

    a.tokenize(
        "Employee Mr. Alice Smith "
        "(Email: alice.smith@example.com) submitted the report."
    )

    b.tokenize(
        "Employee Mr. Bob Jones "
        "(Email: bob.jones@example.com) submitted the report."
    )

    return a, b


def make_arc_env(*, expires_at=1060):
    verifier = ARCKeyPair.generate()
    enclave_keys = ARCKeyPair.generate()

    client = ARCClientVerifier(verifier.public_key)

    request_a = ARCRequest(
        version=1,
        rid="arc-request-A",
        cnonce=b"A" * 32,
        gamma=b"G" * 32,
        qt="Employee [NAME_1] ([EMAIL_1]) submitted the report.",
    )

    request_b = ARCRequest(
        version=1,
        rid="arc-request-B",
        cnonce=b"B" * 32,
        gamma=b"G" * 32,
        qt="Employee [NAME_1] ([EMAIL_1]) submitted the report.",
    )

    map_a = {
        "[NAME_1]": "Mr. Alice Smith",
        "[EMAIL_1]": "alice.smith@example.com",
    }

    map_b = {
        "[NAME_1]": "Mr. Bob Jones",
        "[EMAIL_1]": "bob.jones@example.com",
    }

    for request, mapping in (
        (request_a, map_a),
        (request_b, map_b),
    ):
        client.register_request(
            request=request,
            map_ref=mapping,
            expected_policy_id=POLICY_ID,
            expected_policy_version=POLICY_VERSION,
            expected_enclave_id=ENCLAVE_ID,
            expected_enclave_key=enclave_keys.public_bytes(),
        )

    def make_grant(request, grant_id):
        grant = ARCGrant(
            version=1,
            grant_id=grant_id,
            rid=request.rid,
            request_digest=request.digest(),
            policy_id=POLICY_ID,
            policy_version=POLICY_VERSION,
            enclave_module_id=ENCLAVE_ID,
            pcr_digest=b"P" * 32,
            enclave_key=enclave_keys.public_bytes(),
            issued_at=1000,
            expires_at=expires_at,
        )

        return SignedARCGrant.issue(
            grant,
            verifier.private_key,
        )

    grant_a = make_grant(request_a, "arc-grant-A")
    grant_b = make_grant(request_b, "arc-grant-B")

    client.accept_grant(grant_a, now=1010)
    client.accept_grant(grant_b, now=1010)

    executor = ARCEnclaveExecutor(
        verifier_public_key=verifier.public_key,
        enclave_keypair=enclave_keys,
        enclave_module_id=ENCLAVE_ID,
    )

    return {
        "verifier": verifier,
        "enclave_keys": enclave_keys,
        "client": client,
        "executor": executor,
        "request_a": request_a,
        "request_b": request_b,
        "grant_a": grant_a,
        "grant_b": grant_b,
        "map_a": map_a,
        "map_b": map_b,
    }


def monitor():
    state = {"accessed": False}

    def rehydrate(rt, mapping):
        state["accessed"] = True
        return local_rehydrate(rt, mapping)

    return state, rehydrate


def response_for_a(env):
    return env["executor"].execute(
        request=env["request_a"],
        signed_grant=env["grant_a"],
        process_fn=lambda qt: (
            "CONFIRMED: Report for [NAME_1] "
            "([EMAIL_1]) is complete."
        ),
        now=1011,
    )


def expect_client_rejection(
    env,
    signed_response,
    expected_codes,
    *,
    now=1020,
):
    state, rehydrate = monitor()

    code = "ACCEPTED"

    try:
        env["client"].accept_and_rehydrate(
            signed_response,
            rehydrate_fn=rehydrate,
            now=now,
        )
    except ARCValidationError as exc:
        code = exc.code

    passed = code in expected_codes and not state["accessed"]

    return code, state["accessed"], passed


def test_cross_context():
    baseline_a, baseline_b = baseline_contexts()

    raw = (
        "CONFIRMED: Report for [NAME_1] "
        "([EMAIL_1]) is complete."
    )

    correct = baseline_a.rehydrate(raw)
    confused = baseline_b.rehydrate(raw)

    baseline_confused = confused != raw and confused != correct

    env = make_arc_env()
    signed_a = response_for_a(env)

    forged = ARCResponse(
        version=1,
        grant_id=env["grant_b"].grant.grant_id,
        rid=env["request_b"].rid,
        request_digest=env["request_b"].digest(),
        response_seq=0,
        rt=signed_a.response.rt,
    )

    forged_signed = SignedARCResponse(
        response=forged,
        signature=signed_a.signature,
    )

    code, accessed, arc_ok = expect_client_rejection(
        env,
        forged_signed,
        {"REJECT_RESPONSE_SIGNATURE"},
    )

    return MatrixResult(
        "Cross-context response substitution",
        "Semantic substitution" if baseline_confused else "No confusion observed",
        code,
        str(accessed),
        baseline_confused and arc_ok,
    )


def test_response_modification():
    baseline_a, _ = baseline_contexts()

    modified_raw = (
        "ATTACKER MODIFIED: [NAME_1] "
        "([EMAIL_1]) approved."
    )

    baseline_result = baseline_a.rehydrate(modified_raw)

    env = make_arc_env()
    signed_a = response_for_a(env)

    modified = ARCResponse(
        version=1,
        grant_id=signed_a.response.grant_id,
        rid=signed_a.response.rid,
        request_digest=signed_a.response.request_digest,
        response_seq=0,
        rt="ATTACKER MODIFIED: [NAME_1] ([EMAIL_1]) approved.",
    )

    forged = SignedARCResponse(
        response=modified,
        signature=signed_a.signature,
    )

    code, accessed, arc_ok = expect_client_rejection(
        env,
        forged,
        {"REJECT_RESPONSE_SIGNATURE"},
    )

    baseline_accepts = "Alice" in baseline_result

    return MatrixResult(
        "Tokenized response modification",
        "Rehydrated modified text" if baseline_accepts else "No substitution observed",
        code,
        str(accessed),
        baseline_accepts and arc_ok,
    )


def test_response_replay():
    baseline_a, _ = baseline_contexts()

    raw = "Result for [NAME_1]"
    first_baseline = baseline_a.rehydrate(raw)
    second_baseline = baseline_a.rehydrate(raw)

    baseline_replays = first_baseline == second_baseline

    env = make_arc_env()
    signed_a = response_for_a(env)

    env["client"].accept_and_rehydrate(
        signed_a,
        rehydrate_fn=local_rehydrate,
        now=1020,
    )

    code, accessed, arc_ok = expect_client_rejection(
        env,
        signed_a,
        {"REJECT_RESPONSE_REPLAY"},
        now=1021,
    )

    return MatrixResult(
        "Response replay",
        "Accepted repeatedly" if baseline_replays else "Replay behavior differed",
        code,
        str(accessed),
        baseline_replays and arc_ok,
    )


def test_wrong_enclave_key():
    env = make_arc_env()
    attacker = ARCKeyPair.generate()

    response = ARCResponse(
        version=1,
        grant_id=env["grant_a"].grant.grant_id,
        rid=env["request_a"].rid,
        request_digest=env["request_a"].digest(),
        response_seq=0,
        rt="Result for [NAME_1]",
    )

    forged = SignedARCResponse.issue(
        response,
        attacker.private_key,
    )

    code, accessed, passed = expect_client_rejection(
        env,
        forged,
        {"REJECT_RESPONSE_SIGNATURE"},
    )

    return MatrixResult(
        "Wrong enclave response key",
        "No response-origin authentication",
        code,
        str(accessed),
        passed,
    )


def test_grant_substitution():
    env = make_arc_env()

    response = ARCResponse(
        version=1,
        grant_id=env["grant_b"].grant.grant_id,
        rid=env["request_a"].rid,
        request_digest=env["request_a"].digest(),
        response_seq=0,
        rt="Result for [NAME_1]",
    )

    signed = SignedARCResponse.issue(
        response,
        env["enclave_keys"].private_key,
    )

    code, accessed, passed = expect_client_rejection(
        env,
        signed,
        {"REJECT_GRANT_MISMATCH"},
    )

    return MatrixResult(
        "Grant substitution",
        "No return-path grant binding",
        code,
        str(accessed),
        passed,
    )


def test_expired_response():
    baseline_a, _ = baseline_contexts()

    raw = "Result for [NAME_1]"
    baseline_result = baseline_a.rehydrate(raw)
    baseline_accepts = "Alice" in baseline_result

    env = make_arc_env(expires_at=1015)

    signed_a = env["executor"].execute(
        request=env["request_a"],
        signed_grant=env["grant_a"],
        process_fn=lambda qt: raw,
        now=1011,
    )

    code, accessed, arc_ok = expect_client_rejection(
        env,
        signed_a,
        {"REJECT_EXPIRED_GRANT"},
        now=1015,
    )

    return MatrixResult(
        "Response after grant expiration",
        "No return-path expiry check" if baseline_accepts else "No substitution observed",
        code,
        str(accessed),
        baseline_accepts and arc_ok,
    )


def test_request_digest_modification():
    env = make_arc_env()

    response = ARCResponse(
        version=1,
        grant_id=env["grant_a"].grant.grant_id,
        rid=env["request_a"].rid,
        request_digest=b"X" * 32,
        response_seq=0,
        rt="Result for [NAME_1]",
    )

    signed = SignedARCResponse.issue(
        response,
        env["enclave_keys"].private_key,
    )

    code, accessed, passed = expect_client_rejection(
        env,
        signed,
        {"REJECT_REQUEST_CONTEXT_MISMATCH"},
    )

    return MatrixResult(
        "Request-digest substitution",
        "No request digest on baseline return path",
        code,
        str(accessed),
        passed,
    )


def test_unknown_request_id():
    env = make_arc_env()

    response = ARCResponse(
        version=1,
        grant_id="arc-grant-A",
        rid="unknown-request",
        request_digest=env["request_a"].digest(),
        response_seq=0,
        rt="Result for [NAME_1]",
    )

    signed = SignedARCResponse.issue(
        response,
        env["enclave_keys"].private_key,
    )

    code, accessed, passed = expect_client_rejection(
        env,
        signed,
        {"REJECT_UNKNOWN_REQUEST"},
    )

    return MatrixResult(
        "Unknown request ID",
        "No request ID on baseline return path",
        code,
        str(accessed),
        passed,
    )


def test_enclave_grant_replay():
    env = make_arc_env()

    env["executor"].execute(
        request=env["request_a"],
        signed_grant=env["grant_a"],
        process_fn=lambda qt: "Result for [NAME_1]",
        now=1011,
    )

    code = "ACCEPTED"

    try:
        env["executor"].execute(
            request=env["request_a"],
            signed_grant=env["grant_a"],
            process_fn=lambda qt: "Result for [NAME_1]",
            now=1012,
        )
    except ARCEnclaveError as exc:
        code = exc.code

    return MatrixResult(
        "Enclave grant replay",
        "No ARC enclave grant replay cache",
        code,
        "N/A",
        code == "REJECT_GRANT_REPLAY",
    )


def test_restart_old_grant():
    env = make_arc_env()

    replacement_key = ARCKeyPair.generate()

    replacement = ARCEnclaveExecutor(
        verifier_public_key=env["verifier"].public_key,
        enclave_keypair=replacement_key,
        enclave_module_id=ENCLAVE_ID,
    )

    code = "ACCEPTED"

    try:
        replacement.execute(
            request=env["request_a"],
            signed_grant=env["grant_a"],
            process_fn=lambda qt: "Result for [NAME_1]",
            now=1011,
        )
    except ARCEnclaveError as exc:
        code = exc.code

    return MatrixResult(
        "Enclave restart with old grant",
        "No response-key continuity in baseline",
        code,
        "N/A",
        code == "REJECT_ENCLAVE_KEY_MISMATCH",
    )


def main():
    tests: list[Callable[[], MatrixResult]] = [
        test_cross_context,
        test_response_modification,
        test_response_replay,
        test_wrong_enclave_key,
        test_grant_substitution,
        test_expired_response,
        test_request_digest_modification,
        test_unknown_request_id,
        test_enclave_grant_replay,
        test_restart_old_grant,
    ]

    results = [test() for test in tests]

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    csv_path = EVIDENCE_DIR / "arc_v1_adversarial_matrix.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)

        writer.writerow(
            [
                "attack",
                "current_ztds",
                "arc_decision",
                "wrong_map_accessed",
                "pass",
            ]
        )

        for result in results:
            writer.writerow(
                [
                    result.attack,
                    result.baseline,
                    result.arc_decision,
                    result.map_accessed,
                    result.passed,
                ]
            )

    print()
    print("ARC v1 ADVERSARIAL MATRIX")
    print("=" * 100)

    for result in results:
        print(
            f"{result.attack:38} | "
            f"{result.arc_decision:32} | "
            f"map={result.map_accessed:5} | "
            f"{'PASS' if result.passed else 'FAIL'}"
        )

    print()
    print("CSV:", csv_path)

    passed = sum(result.passed for result in results)

    print(
        f"Summary: {passed}/{len(results)} attacks "
        "produced the expected differential/security result."
    )

    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
