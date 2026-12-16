import unittest

from testbed.arc.client_verify import (
    ARCClientVerifier,
    ARCValidationError,
)
from testbed.arc.crypto import ARCKeyPair
from testbed.arc.models import (
    ARCRequest,
    ARCGrant,
    ARCResponse,
)
from testbed.arc.signed import (
    SignedARCGrant,
    SignedARCResponse,
)


class ARCClientVerifierTests(unittest.TestCase):

    def setUp(self):
        self.verifier = ARCKeyPair.generate()
        self.enclave = ARCKeyPair.generate()

        self.request = ARCRequest(
            version=1,
            rid="rid-001",
            cnonce=b"N" * 32,
            gamma=b"G" * 32,
            qt="Employee [NAME_1] has access.",
        )

        self.client = ARCClientVerifier(
            self.verifier.public_key
        )

        self.client.register_request(
            request=self.request,
            map_ref={
                "[NAME_1]": "Alice Smith",
            },
            expected_policy_id="policy-ztds",
            expected_policy_version=2,
            expected_enclave_id="ztds-site1-nitro",
            expected_enclave_key=self.enclave.public_bytes(),
        )

    def make_grant(
        self,
        *,
        request_digest=None,
        policy_id="policy-ztds",
        policy_version=2,
        enclave_module_id="ztds-site1-nitro",
        enclave_key=None,
        issued_at=1000,
        expires_at=1060,
    ):
        if request_digest is None:
            request_digest = self.request.digest()

        if enclave_key is None:
            enclave_key = self.enclave.public_bytes()

        return ARCGrant(
            version=1,
            grant_id="grant-001",
            rid=self.request.rid,
            request_digest=request_digest,
            policy_id=policy_id,
            policy_version=policy_version,
            enclave_module_id=enclave_module_id,
            pcr_digest=b"P" * 32,
            enclave_key=enclave_key,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def accept_valid_grant(self):
        grant = self.make_grant()

        signed = SignedARCGrant.issue(
            grant,
            self.verifier.private_key,
        )

        self.client.accept_grant(
            signed,
            now=1010,
        )

        return grant

    def make_response(
        self,
        *,
        grant_id="grant-001",
        request_digest=None,
        rt="Result for [NAME_1]",
        signer=None,
    ):
        if request_digest is None:
            request_digest = self.request.digest()

        if signer is None:
            signer = self.enclave

        response = ARCResponse(
            version=1,
            grant_id=grant_id,
            rid=self.request.rid,
            request_digest=request_digest,
            response_seq=0,
            rt=rt,
        )

        return SignedARCResponse.issue(
            response,
            signer.private_key,
        )

    def test_valid_response_rehydrates_correct_map(self):
        self.accept_valid_grant()

        signed_response = self.make_response()

        def rehydrate(rt, mapping):
            restored = rt

            for token, value in mapping.items():
                restored = restored.replace(
                    token,
                    value,
                )

            return restored

        result = self.client.accept_and_rehydrate(
            signed_response,
            rehydrate_fn=rehydrate,
            now=1020,
        )

        self.assertEqual(
            result,
            "Result for Alice Smith",
        )

    def test_expired_grant_rejected(self):
        grant = self.make_grant(
            issued_at=1000,
            expires_at=1010,
        )

        signed = SignedARCGrant.issue(
            grant,
            self.verifier.private_key,
        )

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_grant(
                signed,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_EXPIRED_GRANT",
        )

    def test_wrong_request_digest_grant_rejected(self):
        grant = self.make_grant(
            request_digest=b"X" * 32,
        )

        signed = SignedARCGrant.issue(
            grant,
            self.verifier.private_key,
        )

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_grant(
                signed,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_REQUEST_CONTEXT_MISMATCH",
        )

    def test_wrong_policy_version_rejected(self):
        grant = self.make_grant(
            policy_version=999,
        )

        signed = SignedARCGrant.issue(
            grant,
            self.verifier.private_key,
        )

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_grant(
                signed,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_POLICY_VERSION_MISMATCH",
        )

    def test_wrong_enclave_key_grant_rejected(self):
        attacker = ARCKeyPair.generate()

        grant = self.make_grant(
            enclave_key=attacker.public_bytes(),
        )

        signed = SignedARCGrant.issue(
            grant,
            self.verifier.private_key,
        )

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_grant(
                signed,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_ENCLAVE_KEY_MISMATCH",
        )

    def test_wrong_response_key_rejected_before_map_access(self):
        self.accept_valid_grant()

        attacker = ARCKeyPair.generate()

        signed_response = self.make_response(
            signer=attacker,
        )

        map_accessed = {"value": False}

        def rehydrate(rt, mapping):
            map_accessed["value"] = True
            return rt

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_and_rehydrate(
                signed_response,
                rehydrate_fn=rehydrate,
                now=1020,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_RESPONSE_SIGNATURE",
        )

        self.assertFalse(
            map_accessed["value"]
        )

    def test_grant_substitution_rejected_before_map_access(self):
        self.accept_valid_grant()

        signed_response = self.make_response(
            grant_id="grant-attacker",
        )

        map_accessed = {"value": False}

        def rehydrate(rt, mapping):
            map_accessed["value"] = True
            return rt

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_and_rehydrate(
                signed_response,
                rehydrate_fn=rehydrate,
                now=1020,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_GRANT_MISMATCH",
        )

        self.assertFalse(
            map_accessed["value"]
        )

    def test_response_replay_rejected(self):
        self.accept_valid_grant()

        signed_response = self.make_response()

        def rehydrate(rt, mapping):
            return rt.replace(
                "[NAME_1]",
                mapping["[NAME_1]"],
            )

        first = self.client.accept_and_rehydrate(
            signed_response,
            rehydrate_fn=rehydrate,
            now=1020,
        )

        self.assertEqual(
            first,
            "Result for Alice Smith",
        )

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_and_rehydrate(
                signed_response,
                rehydrate_fn=rehydrate,
                now=1021,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_RESPONSE_REPLAY",
        )

    def test_rehydration_exception_still_consumes_request_fail_closed(self):
        self.accept_valid_grant()
        signed_response = self.make_response()
        calls = {"count": 0}

        def failing_rehydrate(rt, mapping):
            calls["count"] += 1
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            self.client.accept_and_rehydrate(
                signed_response,
                rehydrate_fn=failing_rehydrate,
                now=1020,
            )

        self.assertEqual(calls["count"], 1)

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_and_rehydrate(
                signed_response,
                rehydrate_fn=failing_rehydrate,
                now=1021,
            )

        self.assertEqual(ctx.exception.code, "REJECT_RESPONSE_REPLAY")
        self.assertEqual(calls["count"], 1)

    def test_accept_grant_rejects_duplicate_grant_and_consumed_request(self):
        self.accept_valid_grant()

        second_grant = ARCGrant(
            version=1,
            grant_id="grant-002",
            rid=self.request.rid,
            request_digest=self.request.digest(),
            policy_id="policy-ztds",
            policy_version=2,
            enclave_module_id="ztds-site1-nitro",
            pcr_digest=b"P" * 32,
            enclave_key=self.enclave.public_bytes(),
            issued_at=1000,
            expires_at=1060,
        )
        signed_second = SignedARCGrant.issue(second_grant, self.verifier.private_key)

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_grant(signed_second, now=1010)
        self.assertEqual(ctx.exception.code, "REJECT_GRANT_ALREADY_ACCEPTED")

        signed_response = self.make_response()
        self.client.accept_and_rehydrate(
            signed_response,
            rehydrate_fn=lambda rt, m: rt.replace("[NAME_1]", m["[NAME_1]"]),
            now=1020,
        )

        with self.assertRaises(ARCValidationError) as ctx2:
            self.client.accept_grant(signed_second, now=1021)
        self.assertEqual(ctx2.exception.code, "REJECT_RESPONSE_REPLAY")

    def test_accept_grant_rejects_reused_grant_id_across_requests(self):
        self.accept_valid_grant()

        req2 = ARCRequest(
            version=1,
            rid="rid-002",
            cnonce=b"M" * 32,
            gamma=b"G" * 32,
            qt="Employee [NAME_2] has access.",
        )
        self.client.register_request(
            request=req2,
            map_ref={"[NAME_2]": "Bob Jones"},
            expected_policy_id="policy-ztds",
            expected_policy_version=2,
            expected_enclave_id="ztds-site1-nitro",
            expected_enclave_key=self.enclave.public_bytes(),
        )

        reused_grant = ARCGrant(
            version=1,
            grant_id="grant-001",
            rid=req2.rid,
            request_digest=req2.digest(),
            policy_id="policy-ztds",
            policy_version=2,
            enclave_module_id="ztds-site1-nitro",
            pcr_digest=b"P" * 32,
            enclave_key=self.enclave.public_bytes(),
            issued_at=1000,
            expires_at=1060,
        )
        signed_reused = SignedARCGrant.issue(reused_grant, self.verifier.private_key)

        with self.assertRaises(ARCValidationError) as ctx:
            self.client.accept_grant(signed_reused, now=1010)
        self.assertEqual(ctx.exception.code, "REJECT_GRANT_REPLAY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
