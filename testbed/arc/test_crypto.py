import unittest

from testbed.arc.crypto import ARCKeyPair
from testbed.arc.models import ARCRequest, ARCGrant, ARCResponse
from testbed.arc.signed import SignedARCGrant, SignedARCResponse


class ARCCryptoTests(unittest.TestCase):

    def make_request(self):
        return ARCRequest(
            version=1,
            rid="rid-001",
            cnonce=b"N" * 32,
            gamma=b"G" * 32,
            qt="Employee [NAME_1] has access.",
        )

    def make_grant(self, enclave_key: bytes):
        req = self.make_request()

        return ARCGrant(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            policy_id="policy-ztds",
            policy_version=2,
            enclave_module_id="ztds-site1-nitro",
            pcr_digest=b"P" * 32,
            enclave_key=enclave_key,
            issued_at=1000,
            expires_at=1060,
        )

    def test_valid_grant_signature(self):
        verifier = ARCKeyPair.generate()
        enclave = ARCKeyPair.generate()

        grant = self.make_grant(enclave.public_bytes())

        signed = SignedARCGrant.issue(
            grant,
            verifier.private_key,
        )

        self.assertTrue(
            signed.verify(verifier.public_key)
        )

    def test_wrong_verifier_key_rejected(self):
        verifier = ARCKeyPair.generate()
        attacker = ARCKeyPair.generate()
        enclave = ARCKeyPair.generate()

        signed = SignedARCGrant.issue(
            self.make_grant(enclave.public_bytes()),
            verifier.private_key,
        )

        self.assertFalse(
            signed.verify(attacker.public_key)
        )

    def test_modified_grant_fails_signature(self):
        verifier = ARCKeyPair.generate()
        enclave = ARCKeyPair.generate()

        original = self.make_grant(enclave.public_bytes())

        signed = SignedARCGrant.issue(
            original,
            verifier.private_key,
        )

        modified = ARCGrant(
            version=original.version,
            grant_id=original.grant_id,
            rid=original.rid,
            request_digest=original.request_digest,
            policy_id=original.policy_id,
            policy_version=999,
            enclave_module_id=original.enclave_module_id,
            pcr_digest=original.pcr_digest,
            enclave_key=original.enclave_key,
            issued_at=original.issued_at,
            expires_at=original.expires_at,
        )

        forged = SignedARCGrant(
            grant=modified,
            signature=signed.signature,
        )

        self.assertFalse(
            forged.verify(verifier.public_key)
        )

    def test_valid_enclave_response_signature(self):
        enclave = ARCKeyPair.generate()
        req = self.make_request()

        response = ARCResponse(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            response_seq=0,
            rt="Result for [NAME_1]",
        )

        signed = SignedARCResponse.issue(
            response,
            enclave.private_key,
        )

        self.assertTrue(
            signed.verify(enclave.public_key)
        )

    def test_modified_response_rejected(self):
        enclave = ARCKeyPair.generate()
        req = self.make_request()

        original = ARCResponse(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            response_seq=0,
            rt="Result for [NAME_1]",
        )

        signed = SignedARCResponse.issue(
            original,
            enclave.private_key,
        )

        modified = ARCResponse(
            version=1,
            grant_id=original.grant_id,
            rid=original.rid,
            request_digest=original.request_digest,
            response_seq=0,
            rt="ATTACKER MODIFIED RESPONSE",
        )

        forged = SignedARCResponse(
            response=modified,
            signature=signed.signature,
        )

        self.assertFalse(
            forged.verify(enclave.public_key)
        )

    def test_wrong_enclave_key_rejected(self):
        enclave_a = ARCKeyPair.generate()
        enclave_b = ARCKeyPair.generate()

        req = self.make_request()

        response = ARCResponse(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            response_seq=0,
            rt="Result for [NAME_1]",
        )

        signed = SignedARCResponse.issue(
            response,
            enclave_a.private_key,
        )

        self.assertFalse(
            signed.verify(enclave_b.public_key)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
