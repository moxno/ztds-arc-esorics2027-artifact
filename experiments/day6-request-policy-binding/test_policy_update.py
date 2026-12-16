import sys

sys.path.insert(
    0,
    "experiments/day6-request-policy-binding"
)

from policy import ZTDSPolicy
from session_pdp import SessionPDP
from authorization_session import AuthorizationError


policy_v1 = ZTDSPolicy.load(
    "experiments/day6-request-policy-binding/policy.json"
)

policy_v2 = ZTDSPolicy.load(
    "experiments/day6-request-policy-binding/policy_v2.json"
)

WORKLOAD = "ZTDS Day6 policy-update workload"

REQUEST_V1 = "txn-policy-v1-0001"
REQUEST_V2 = "txn-policy-v2-0001"

claims = {
    "root_verified": True,
    "certificate_chain_verified": True,
    "cose_signature_verified": True,
    "nonce_verified": True,
    "root_sha256": policy_v1.root_sha256,
    "cose_algorithm": "ES384",
    "pcr_digest": "SHA384",
    "user_data": policy_v1.required_user_data,
    "attestation_age_seconds": 2.0,
    "module_id": "enclave-A",
    "pcrs": policy_v1.expected_pcrs,
}

pdp = SessionPDP(policy_v1)

# Issue authorization under policy v1.
decision_v1 = pdp.evaluate_attestation(
    claims,
    request_id=REQUEST_V1,
    workload=WORKLOAD,
    now=1000.0,
)

print(f"Policy v1 decision: {decision_v1.decision}")
print(
    "Session issued under policy version:",
    pdp.active_session.policy_version
)

print(
    "Session valid before policy update:",
    pdp.authorize_action(
        action="process",
        request_id=REQUEST_V1,
        workload=WORKLOAD,
        enclave_module_id="enclave-A",
        verified_pcrs=policy_v1.expected_pcrs,
        now=1010.0,
        consume=False,
    )
)

# Activate policy v2.
pdp.update_policy(policy_v2)

print(
    "Policy updated to version:",
    pdp.policy.document["version"]
)

print(
    "Old session revoked by update:",
    pdp.active_session is None
)

# Old v1 authorization must now fail.
try:
    pdp.authorize_action(
        action="process",
        request_id=REQUEST_V1,
        workload=WORKLOAD,
        enclave_module_id="enclave-A",
        verified_pcrs=policy_v1.expected_pcrs,
        now=1020.0,
    )
except AuthorizationError as exc:
    print(
        f"Old policy session denied: PASS ({exc})"
    )

# Fresh request under policy v2.
decision_v2 = pdp.evaluate_attestation(
    claims,
    request_id=REQUEST_V2,
    workload=WORKLOAD,
    now=1030.0,
)

print(f"Policy v2 decision: {decision_v2.decision}")

print(
    "New session policy version:",
    pdp.active_session.policy_version
)

print(
    "Fresh v2 request authorized:",
    pdp.authorize_action(
        action="process",
        request_id=REQUEST_V2,
        workload=WORKLOAD,
        enclave_module_id="enclave-A",
        verified_pcrs=policy_v2.expected_pcrs,
        now=1040.0,
    )
)
