import unittest

from testbed.arc.crypto import ARCKeyPair
from testbed.arc.enclave import (
    ARCEnclaveExecutor,
    ARCEnclaveError,
)
from testbed.arc.models import ARCRequest, ARCGrant
from testbed.arc.signed import SignedARCGrant


class ARCEnclaveTests(unittest.TestCase):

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

        self.executor = ARCEnclaveExecutor(
            verifier_public_key=self.verifier.public_key,
            enclave_keypair=self.enclave,
            enclave_module_id="ztds-site1-nitro",
        )

    def make_grant(
        self,
        *,
        grant_id="grant-001",
        rid=None,
        request_digest=None,
        enclave_key=None,
        enclave_module_id="ztds-site1-nitro",
        issued_at=1000,
        expires_at=1060,
        signer=None,
    ):
        if rid is None:
            rid = self.request.rid

        if request_digest is None:
            request_digest = self.request.digest()

        if enclave_key is None:
            enclave_key = self.enclave.public_bytes()

        if signer is None:
            signer = self.verifier

        grant = ARCGrant(
            version=1,
            grant_id=grant_id,
            rid=rid,
            request_digest=request_digest,
            policy_id="policy-ztds",
            policy_version=2,
            enclave_module_id=enclave_module_id,
            pcr_digest=b"P" * 32,
            enclave_key=enclave_key,
            issued_at=issued_at,
            expires_at=expires_at,
        )

        return SignedARCGrant.issue(
            grant,
            signer.private_key,
        )

    def test_valid_grant_executes_and_signs_response(self):
        signed_grant = self.make_grant()

        signed_response = self.executor.execute(
            request=self.request,
            signed_grant=signed_grant,
            process_fn=lambda qt: f"Processed {qt}",
            now=1010,
        )

        self.assertTrue(
            signed_response.verify(
                self.enclave.public_key
            )
        )

        self.assertEqual(
            signed_response.response.rid,
            self.request.rid,
        )

        self.assertEqual(
            signed_response.response.request_digest,
            self.request.digest(),
        )

        self.assertEqual(
            signed_response.response.grant_id,
            "grant-001",
        )

    def test_grant_signed_by_wrong_verifier_rejected(self):
        attacker = ARCKeyPair.generate()

        signed_grant = self.make_grant(
            signer=attacker,
        )

        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=lambda qt: qt,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_INVALID_GRANT",
        )

    def test_expired_grant_rejected(self):
        signed_grant = self.make_grant(
            issued_at=1000,
            expires_at=1010,
        )

        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=lambda qt: qt,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_EXPIRED_GRANT",
        )

    def test_modified_request_rejected(self):
        signed_grant = self.make_grant()

        modified_request = ARCRequest(
            version=1,
            rid=self.request.rid,
            cnonce=self.request.cnonce,
            gamma=self.request.gamma,
            qt="ATTACKER MODIFIED PAYLOAD",
        )

        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=modified_request,
                signed_grant=signed_grant,
                process_fn=lambda qt: qt,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_REQUEST_CONTEXT_MISMATCH",
        )

    def test_wrong_enclave_key_rejected(self):
        another_enclave = ARCKeyPair.generate()

        signed_grant = self.make_grant(
            enclave_key=another_enclave.public_bytes(),
        )

        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=lambda qt: qt,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_ENCLAVE_KEY_MISMATCH",
        )

    def test_wrong_enclave_identity_rejected(self):
        signed_grant = self.make_grant(
            enclave_module_id="different-enclave",
        )

        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=lambda qt: qt,
                now=1010,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_ENCLAVE_ID_MISMATCH",
        )

    def test_grant_replay_rejected(self):
        signed_grant = self.make_grant()

        first = self.executor.execute(
            request=self.request,
            signed_grant=signed_grant,
            process_fn=lambda qt: f"Processed {qt}",
            now=1010,
        )

        self.assertTrue(
            first.verify(self.enclave.public_key)
        )

        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=lambda qt: f"Processed {qt}",
                now=1011,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_GRANT_REPLAY",
        )

    def test_processing_failure_does_not_make_grant_reusable(self):
        signed_grant = self.make_grant()

        def fail_processing(qt):
            raise RuntimeError("simulated enclave workload failure")

        with self.assertRaises(RuntimeError):
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=fail_processing,
                now=1010,
            )

        # ARC intentionally marks the grant used before execution.
        with self.assertRaises(ARCEnclaveError) as ctx:
            self.executor.execute(
                request=self.request,
                signed_grant=signed_grant,
                process_fn=lambda qt: qt,
                now=1011,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_GRANT_REPLAY",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
