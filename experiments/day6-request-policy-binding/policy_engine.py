from dataclasses import dataclass
import hmac


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    reasons: tuple
    enclave_module_id: str
    verified_pcrs: dict

    @property
    def accepted(self):
        return self.decision == "ACCEPT"


class PolicyEngine:
    def __init__(self, policy):
        self.policy = policy

    @staticmethod
    def _same_hex(actual, expected):
        if not isinstance(actual, str):
            return False

        return hmac.compare_digest(
            actual.lower(),
            expected.lower(),
        )

    def evaluate(self, claims):
        reasons = []

        # Cryptographic prerequisites
        if not claims.get("root_verified", False):
            reasons.append("AWS root trust verification failed")

        if not claims.get(
            "certificate_chain_verified",
            False
        ):
            reasons.append(
                "Certificate-chain verification failed"
            )

        if not claims.get(
            "cose_signature_verified",
            False
        ):
            reasons.append(
                "COSE signature verification failed"
            )

        if not claims.get("nonce_verified", False):
            reasons.append("Nonce verification failed")

        # Explicit trust anchor
        actual_root = claims.get("root_sha256", "")

        if not self._same_hex(
            actual_root,
            self.policy.root_sha256,
        ):
            reasons.append("Trust-anchor fingerprint mismatch")

        # Algorithms
        att = self.policy.document["attestation"]

        if claims.get("cose_algorithm") != att[
            "cose_algorithm"
        ]:
            reasons.append("Unexpected COSE algorithm")

        if claims.get("pcr_digest") != att[
            "pcr_digest"
        ]:
            reasons.append("Unexpected PCR digest")

        # Signed protocol context
        if claims.get(
            "user_data"
        ) != self.policy.required_user_data:
            reasons.append("Signed user_data mismatch")

        age = claims.get("attestation_age_seconds")

        if not isinstance(age, (int, float)):
            reasons.append("Invalid attestation age")

        elif (
            age < 0
            or age
            > self.policy.max_attestation_age_seconds
        ):
            reasons.append(
                "Attestation outside freshness window"
            )

        # Enclave workload measurements
        actual_pcrs = claims.get("pcrs", {})

        for index, expected in (
            self.policy.expected_pcrs.items()
        ):
            actual = actual_pcrs.get(index)

            if not self._same_hex(
                actual,
                expected,
            ):
                reasons.append(
                    f"PCR{index} policy mismatch"
                )

        decision = (
            "ACCEPT"
            if not reasons
            else "DENY"
        )

        return PolicyDecision(
            decision=decision,
            reasons=tuple(reasons),
            enclave_module_id=claims.get(
                "module_id",
                "unknown",
            ),
            verified_pcrs=dict(actual_pcrs),
        )
