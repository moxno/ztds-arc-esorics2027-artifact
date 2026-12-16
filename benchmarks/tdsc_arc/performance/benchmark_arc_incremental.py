#!/usr/bin/env python3

"""
ZTDS Day-6 vs ZTDS+ARC incremental performance benchmark.

Track A — Current ZTDS:
    real Day-6 AuthorizationSession.issue()
    -> real Day-6 AuthorizationSession.authorize()
    -> ordinary local rehydration

Track B — ZTDS + ARC:
    ARCRequest construction
    -> real Day-6 AuthorizationSession.issue()
    -> real Day-6 AuthorizationSession.authorize()
    -> verifier-signed ARCGrant
    -> client grant validation
    -> enclave grant validation/execution/response signature
    -> client ARC response validation
    -> local rehydration

Track C — ARC return-path extension:
    enclave grant verification/execution/response signing
    -> client ARC response verification
    -> local rehydration

This is a LOCAL microbenchmark.
It does not include live Nitro NSM/vsock/cloud latency.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import platform
import statistics
import sys
import time
from pathlib import Path

import cbor2
import cryptography

from testbed.arc.canonical import canonical_encode
from testbed.arc.client_verify import ARCClientVerifier
from testbed.arc.crypto import ARCKeyPair
from testbed.arc.enclave import ARCEnclaveExecutor
from testbed.arc.models import ARCRequest, ARCGrant
from testbed.arc.signed import SignedARCGrant


ROOT = Path(__file__).resolve().parents[3]

DAY6_AUTH_PATH = (
    ROOT
    / "experiments"
    / "day6-request-policy-binding"
    / "authorization_session.py"
)

OUTPUT_DIR = (
    ROOT
    / "benchmarks"
    / "tdsc_arc"
    / "performance"
    / "evidence"
)

POLICY_ID = "policy-ztds"
POLICY_VERSION = 2
ENCLAVE_ID = "ztds-site1-nitro"
SESSION_TTL = 60

SIZES = {
    "1KiB": 1024,
    "4KiB": 4096,
    "16KiB": 16384,
    "64KiB": 65536,
}

VERIFIED_PCRS = {
    0: "a1" * 48,
    1: "b2" * 48,
    2: "c3" * 48,
}


def load_day6_authorization():
    spec = importlib.util.spec_from_file_location(
        "day6_authorization_session",
        DAY6_AUTH_PATH,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module.AuthorizationSession


AuthorizationSession = load_day6_authorization()


class PolicyStub:
    """
    Minimal policy object exposing exactly the interface consumed by the
    real Day-6 AuthorizationSession implementation.
    """

    def __init__(self):
        self.document = {
            "policy_id": POLICY_ID,
            "version": POLICY_VERSION,
        }

        self.session_ttl_seconds = SESSION_TTL
        self.allowed_actions = frozenset({"process"})


POLICY = PolicyStub()


def percentile(values, pct):
    values = sorted(values)

    if not values:
        return 0.0

    index = (len(values) - 1) * pct / 100.0
    lo = int(index)
    hi = min(lo + 1, len(values) - 1)
    fraction = index - lo

    return (
        values[lo] * (1.0 - fraction)
        + values[hi] * fraction
    )


def summarize_ns(values):
    return {
        "count": len(values),
        "mean_us": statistics.mean(values) / 1000.0,
        "median_us": statistics.median(values) / 1000.0,
        "p95_us": percentile(values, 95) / 1000.0,
        "p99_us": percentile(values, 99) / 1000.0,
        "min_us": min(values) / 1000.0,
        "max_us": max(values) / 1000.0,
    }


def make_exact_payload(target_bytes, prefix):
    encoded_prefix = prefix.encode("utf-8")

    if len(encoded_prefix) > target_bytes:
        raise ValueError("prefix exceeds target payload size")

    result = prefix + ("X" * (target_bytes - len(encoded_prefix)))

    assert len(result.encode("utf-8")) == target_bytes

    return result


def local_rehydrate(rt, mapping):
    restored = rt

    for token, original in mapping.items():
        restored = restored.replace(token, original)

    return restored


def pcr_digest():
    return hashlib.sha256(
        canonical_encode(VERIFIED_PCRS)
    ).digest()


def current_ztds_trial(
    *,
    index,
    size_name,
    workload,
    response_payload,
):
    """
    Track A: actual Day-6 forward authorization + ordinary rehydration.
    """

    rid = f"baseline-{size_name}-{index}"

    start = time.perf_counter_ns()

    session = AuthorizationSession.issue(
        decision="ACCEPT",
        policy=POLICY,
        enclave_module_id=ENCLAVE_ID,
        verified_pcrs=VERIFIED_PCRS,
        request_id=rid,
        workload=workload,
        now=1000.0,
    )

    session.authorize(
        action="process",
        request_id=rid,
        workload=workload,
        policy=POLICY,
        enclave_module_id=ENCLAVE_ID,
        verified_pcrs=VERIFIED_PCRS,
        now=1001.0,
    )

    mapping = {
        "[NAME_1]": "Mr. Alice Smith",
        "[EMAIL_1]": "alice.smith@example.com",
    }

    result = local_rehydrate(
        response_payload,
        mapping,
    )

    end = time.perf_counter_ns()

    if "Mr. Alice Smith" not in result:
        raise RuntimeError("baseline rehydration failed")

    return end - start


def arc_full_trial(
    *,
    index,
    size_name,
    qt,
    response_payload,
    verifier_keys,
    enclave_keys,
):
    """
    Track B: same real Day-6 authorization path plus complete ARC extension.
    """

    rid = f"arc-{size_name}-{index}"
    grant_id = f"grant-{size_name}-{index}"

    start = time.perf_counter_ns()

    request = ARCRequest(
        version=1,
        rid=rid,
        cnonce=b"N" * 32,
        gamma=b"G" * 32,
        qt=qt,
    )

    # ARCRequest is the workload protected by the existing Day-6 mechanism.
    protected_workload = request.canonical()

    day6_session = AuthorizationSession.issue(
        decision="ACCEPT",
        policy=POLICY,
        enclave_module_id=ENCLAVE_ID,
        verified_pcrs=VERIFIED_PCRS,
        request_id=rid,
        workload=protected_workload,
        now=1000.0,
    )

    day6_session.authorize(
        action="process",
        request_id=rid,
        workload=protected_workload,
        policy=POLICY,
        enclave_module_id=ENCLAVE_ID,
        verified_pcrs=VERIFIED_PCRS,
        now=1001.0,
    )

    client = ARCClientVerifier(
        verifier_keys.public_key
    )

    mapping = {
        "[NAME_1]": "Mr. Alice Smith",
        "[EMAIL_1]": "alice.smith@example.com",
    }

    client.register_request(
        request=request,
        map_ref=mapping,
        expected_policy_id=POLICY_ID,
        expected_policy_version=POLICY_VERSION,
        expected_enclave_id=ENCLAVE_ID,
        expected_enclave_key=enclave_keys.public_bytes(),
    )

    grant = ARCGrant(
        version=1,
        grant_id=grant_id,
        rid=rid,
        request_digest=request.digest(),
        policy_id=POLICY_ID,
        policy_version=POLICY_VERSION,
        enclave_module_id=ENCLAVE_ID,
        pcr_digest=pcr_digest(),
        enclave_key=enclave_keys.public_bytes(),
        issued_at=1000,
        expires_at=1060,
    )

    signed_grant = SignedARCGrant.issue(
        grant,
        verifier_keys.private_key,
    )

    client.accept_grant(
        signed_grant,
        now=1002,
    )

    executor = ARCEnclaveExecutor(
        verifier_public_key=verifier_keys.public_key,
        enclave_keypair=enclave_keys,
        enclave_module_id=ENCLAVE_ID,
    )

    signed_response = executor.execute(
        request=request,
        signed_grant=signed_grant,
        process_fn=lambda ignored_qt: response_payload,
        now=1003,
    )

    result = client.accept_and_rehydrate(
        signed_response,
        rehydrate_fn=local_rehydrate,
        now=1004,
    )

    end = time.perf_counter_ns()

    if "Mr. Alice Smith" not in result:
        raise RuntimeError("ARC rehydration failed")

    return (
        end - start,
        request,
        grant,
        signed_grant,
        signed_response,
    )


def arc_return_only_trial(
    *,
    index,
    size_name,
    qt,
    response_payload,
    verifier_keys,
    enclave_keys,
):
    """
    Track C: isolate ARC's new return-path extension.

    Existing forward authorization + grant/client setup occur outside timer.
    Timed region starts immediately before enclave ARC execution.
    """

    rid = f"return-{size_name}-{index}"
    grant_id = f"return-grant-{size_name}-{index}"

    request = ARCRequest(
        version=1,
        rid=rid,
        cnonce=b"N" * 32,
        gamma=b"G" * 32,
        qt=qt,
    )

    protected_workload = request.canonical()

    # Existing Day-6 controls are exercised, but outside the timed return path.
    day6_session = AuthorizationSession.issue(
        decision="ACCEPT",
        policy=POLICY,
        enclave_module_id=ENCLAVE_ID,
        verified_pcrs=VERIFIED_PCRS,
        request_id=rid,
        workload=protected_workload,
        now=1000.0,
    )

    day6_session.authorize(
        action="process",
        request_id=rid,
        workload=protected_workload,
        policy=POLICY,
        enclave_module_id=ENCLAVE_ID,
        verified_pcrs=VERIFIED_PCRS,
        now=1001.0,
    )

    client = ARCClientVerifier(
        verifier_keys.public_key
    )

    mapping = {
        "[NAME_1]": "Mr. Alice Smith",
        "[EMAIL_1]": "alice.smith@example.com",
    }

    client.register_request(
        request=request,
        map_ref=mapping,
        expected_policy_id=POLICY_ID,
        expected_policy_version=POLICY_VERSION,
        expected_enclave_id=ENCLAVE_ID,
        expected_enclave_key=enclave_keys.public_bytes(),
    )

    grant = ARCGrant(
        version=1,
        grant_id=grant_id,
        rid=rid,
        request_digest=request.digest(),
        policy_id=POLICY_ID,
        policy_version=POLICY_VERSION,
        enclave_module_id=ENCLAVE_ID,
        pcr_digest=pcr_digest(),
        enclave_key=enclave_keys.public_bytes(),
        issued_at=1000,
        expires_at=1060,
    )

    signed_grant = SignedARCGrant.issue(
        grant,
        verifier_keys.private_key,
    )

    client.accept_grant(
        signed_grant,
        now=1002,
    )

    executor = ARCEnclaveExecutor(
        verifier_public_key=verifier_keys.public_key,
        enclave_keypair=enclave_keys,
        enclave_module_id=ENCLAVE_ID,
    )

    start = time.perf_counter_ns()

    signed_response = executor.execute(
        request=request,
        signed_grant=signed_grant,
        process_fn=lambda ignored_qt: response_payload,
        now=1003,
    )

    result = client.accept_and_rehydrate(
        signed_response,
        rehydrate_fn=local_rehydrate,
        now=1004,
    )

    end = time.perf_counter_ns()

    if "Mr. Alice Smith" not in result:
        raise RuntimeError("ARC return-path rehydration failed")

    return end - start


def wire_overhead(
    *,
    request,
    grant,
    signed_grant,
    signed_response,
    request_payload_bytes,
    response_payload_bytes,
):
    request_wire = len(request.canonical())

    grant_wire = (
        len(grant.canonical())
        + len(signed_grant.signature)
    )

    response_wire = (
        len(signed_response.response.canonical())
        + len(signed_response.signature)
    )

    request_metadata = (
        request_wire
        - request_payload_bytes
    )

    response_metadata = (
        response_wire
        - response_payload_bytes
    )

    # The entire grant is ARC control metadata.
    total_metadata = (
        request_metadata
        + grant_wire
        + response_metadata
    )

    return {
        "request_wire_bytes": request_wire,
        "grant_wire_bytes": grant_wire,
        "response_wire_bytes": response_wire,
        "request_metadata_bytes": request_metadata,
        "response_metadata_bytes": response_metadata,
        "total_metadata_bytes": total_metadata,
    }


def benchmark_size(
    *,
    size_name,
    target_bytes,
    trials,
    warmup,
):
    qt = make_exact_payload(
        target_bytes,
        "Request [NAME_1] [EMAIL_1] ",
    )

    response_payload = make_exact_payload(
        target_bytes,
        "Response [NAME_1] [EMAIL_1] ",
    )

    verifier_keys = ARCKeyPair.generate()
    enclave_keys = ARCKeyPair.generate()

    # Warmup.
    for i in range(warmup):
        current_ztds_trial(
            index=-(i + 1),
            size_name=size_name,
            workload=qt,
            response_payload=response_payload,
        )

        arc_full_trial(
            index=-(i + 1),
            size_name=size_name,
            qt=qt,
            response_payload=response_payload,
            verifier_keys=verifier_keys,
            enclave_keys=enclave_keys,
        )

        arc_return_only_trial(
            index=-(i + 1),
            size_name=size_name,
            qt=qt,
            response_payload=response_payload,
            verifier_keys=verifier_keys,
            enclave_keys=enclave_keys,
        )

    baseline_samples = []
    arc_samples = []
    return_samples = []

    final_objects = None

    for i in range(trials):
        baseline_samples.append(
            current_ztds_trial(
                index=i,
                size_name=size_name,
                workload=qt,
                response_payload=response_payload,
            )
        )

        arc_elapsed, request, grant, signed_grant, signed_response = (
            arc_full_trial(
                index=i,
                size_name=size_name,
                qt=qt,
                response_payload=response_payload,
                verifier_keys=verifier_keys,
                enclave_keys=enclave_keys,
            )
        )

        arc_samples.append(arc_elapsed)

        return_samples.append(
            arc_return_only_trial(
                index=i,
                size_name=size_name,
                qt=qt,
                response_payload=response_payload,
                verifier_keys=verifier_keys,
                enclave_keys=enclave_keys,
            )
        )

        final_objects = (
            request,
            grant,
            signed_grant,
            signed_response,
        )

    baseline = summarize_ns(baseline_samples)
    arc = summarize_ns(arc_samples)
    arc_return = summarize_ns(return_samples)

    incremental_mean_us = (
        arc["mean_us"]
        - baseline["mean_us"]
    )

    incremental_pct = (
        incremental_mean_us
        / baseline["mean_us"]
        * 100.0
    )

    request, grant, signed_grant, signed_response = final_objects

    wire = wire_overhead(
        request=request,
        grant=grant,
        signed_grant=signed_grant,
        signed_response=signed_response,
        request_payload_bytes=target_bytes,
        response_payload_bytes=target_bytes,
    )

    return {
        "size": size_name,
        "payload_bytes": target_bytes,
        "baseline_samples": baseline_samples,
        "arc_samples": arc_samples,
        "return_samples": return_samples,
        "baseline": baseline,
        "arc": arc,
        "arc_return": arc_return,
        "incremental_mean_us": incremental_mean_us,
        "incremental_pct": incremental_pct,
        "wire": wire,
    }


def write_raw(results, path):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")

        writer.writerow(
            [
                "size",
                "trial",
                "current_ztds_ns",
                "ztds_arc_ns",
                "arc_return_extension_ns",
            ]
        )

        for result in results:
            for i, values in enumerate(
                zip(
                    result["baseline_samples"],
                    result["arc_samples"],
                    result["return_samples"],
                )
            ):
                baseline, arc, ret = values

                writer.writerow(
                    [
                        result["size"],
                        i,
                        baseline,
                        arc,
                        ret,
                    ]
                )


def write_summary(results, path):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")

        writer.writerow(
            [
                "size",
                "payload_bytes",
                "current_ztds_mean_us",
                "current_ztds_p95_us",
                "current_ztds_p99_us",
                "ztds_arc_mean_us",
                "ztds_arc_p95_us",
                "ztds_arc_p99_us",
                "incremental_mean_us",
                "incremental_pct",
                "arc_return_mean_us",
                "arc_return_p95_us",
                "arc_return_p99_us",
                "request_metadata_bytes",
                "grant_bytes",
                "response_metadata_bytes",
                "total_arc_metadata_bytes",
            ]
        )

        for r in results:
            writer.writerow(
                [
                    r["size"],
                    r["payload_bytes"],
                    f'{r["baseline"]["mean_us"]:.6f}',
                    f'{r["baseline"]["p95_us"]:.6f}',
                    f'{r["baseline"]["p99_us"]:.6f}',
                    f'{r["arc"]["mean_us"]:.6f}',
                    f'{r["arc"]["p95_us"]:.6f}',
                    f'{r["arc"]["p99_us"]:.6f}',
                    f'{r["incremental_mean_us"]:.6f}',
                    f'{r["incremental_pct"]:.3f}',
                    f'{r["arc_return"]["mean_us"]:.6f}',
                    f'{r["arc_return"]["p95_us"]:.6f}',
                    f'{r["arc_return"]["p99_us"]:.6f}',
                    r["wire"]["request_metadata_bytes"],
                    r["wire"]["grant_wire_bytes"],
                    r["wire"]["response_metadata_bytes"],
                    r["wire"]["total_metadata_bytes"],
                ]
            )


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--trials",
        type=int,
        default=1000,
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=100,
    )

    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    results = []

    print("ZTDS vs ZTDS+ARC INCREMENTAL MICROBENCHMARK")
    print("=" * 78)
    print("Real forward control: Day-6 AuthorizationSession")
    print(
        f"Trials/config: {args.trials} | "
        f"Warmup/config: {args.warmup}"
    )
    print()

    for size_name, target_bytes in SIZES.items():
        print(
            f"Running {size_name} "
            f"({target_bytes} bytes)..."
        )

        r = benchmark_size(
            size_name=size_name,
            target_bytes=target_bytes,
            trials=args.trials,
            warmup=args.warmup,
        )

        results.append(r)

        print(
            f"  Current ZTDS mean: "
            f"{r['baseline']['mean_us']:.3f} us"
        )

        print(
            f"  ZTDS+ARC mean:     "
            f"{r['arc']['mean_us']:.3f} us"
        )

        print(
            f"  Incremental ARC:   "
            f"{r['incremental_mean_us']:.3f} us "
            f"({r['incremental_pct']:.1f}%)"
        )

        print(
            f"  ARC return stage:  "
            f"{r['arc_return']['mean_us']:.3f} us"
        )

        print(
            f"  ARC metadata:      "
            f"{r['wire']['total_metadata_bytes']} bytes"
        )

        print()

    raw_path = OUTPUT_DIR / "arc_v1_incremental_raw.csv"
    summary_path = OUTPUT_DIR / "arc_v1_incremental_summary.csv"
    env_path = OUTPUT_DIR / "arc_v1_incremental_environment.json"

    write_raw(results, raw_path)
    write_summary(results, summary_path)

    env = {
        "benchmark_scope": (
            "local differential microbenchmark using real Day-6 "
            "AuthorizationSession; not live Nitro"
        ),
        "baseline": (
            "Day-6 issue + authorize + ordinary rehydration"
        ),
        "arc": (
            "same Day-6 control path plus ARC request/grant/"
            "response enforcement"
        ),
        "return_track": (
            "ARC enclave grant verification/execution/response signing "
            "+ client response verification + rehydration"
        ),
        "day6_authorization_source": str(DAY6_AUTH_PATH),
        "python": sys.version,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cryptography": cryptography.__version__,
        "cbor2": getattr(cbor2, "__version__", "unknown"),
        "trials_per_size": args.trials,
        "warmup_per_size": args.warmup,
        "payload_sizes": SIZES,
    }

    env_path.write_text(
        json.dumps(env, indent=2, sort_keys=True) + "\n"
    )

    print("=" * 78)
    print("Evidence:")
    print(" ", raw_path)
    print(" ", summary_path)
    print(" ", env_path)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
