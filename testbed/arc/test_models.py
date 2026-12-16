import unittest

from testbed.arc.canonical import canonical_encode
from testbed.arc.models import ARCRequest, ARCGrant, ARCResponse


class ARCModelTests(unittest.TestCase):

    def make_request(self):
        return ARCRequest(
            version=1,
            rid="rid-001",
            cnonce=b"N" * 32,
            gamma=b"G" * 32,
            qt="Employee [NAME_1] has access.",
        )

    def test_request_serialization_is_deterministic(self):
        req = self.make_request()
        self.assertEqual(req.canonical(), req.canonical())
        self.assertEqual(req.digest(), req.digest())

    def test_canonical_dict_order_does_not_change_encoding(self):
        a = {
            "version": 1,
            "rid": "rid-001",
            "qt": "[NAME_1]",
        }

        b = {
            "qt": "[NAME_1]",
            "rid": "rid-001",
            "version": 1,
        }

        self.assertEqual(
            canonical_encode(a),
            canonical_encode(b),
        )

    def test_request_content_change_changes_digest(self):
        a = self.make_request()

        b = ARCRequest(
            version=1,
            rid=a.rid,
            cnonce=a.cnonce,
            gamma=a.gamma,
            qt="Employee [NAME_1] has admin access.",
        )

        self.assertNotEqual(a.digest(), b.digest())

    def test_grant_binds_request_digest(self):
        req = self.make_request()

        grant = ARCGrant(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            policy_id="policy-ztds",
            policy_version=2,
            enclave_module_id="ztds-site1-nitro",
            pcr_digest=b"P" * 32,
            enclave_key=b"K" * 32,
            issued_at=1000,
            expires_at=1060,
        )

        self.assertEqual(
            grant.request_digest,
            req.digest(),
        )

    def test_response_binds_grant_request(self):
        req = self.make_request()

        resp = ARCResponse(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            response_seq=0,
            rt="Result for [NAME_1]",
        )

        self.assertEqual(resp.rid, req.rid)
        self.assertEqual(resp.request_digest, req.digest())

    def test_response_modification_changes_digest(self):
        req = self.make_request()

        original = ARCResponse(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            response_seq=0,
            rt="Result for [NAME_1]",
        )

        modified = ARCResponse(
            version=1,
            grant_id="grant-001",
            rid=req.rid,
            request_digest=req.digest(),
            response_seq=0,
            rt="MODIFIED result for [NAME_1]",
        )

        self.assertNotEqual(
            original.digest(),
            modified.digest(),
        )

    def test_mapping_state_is_absent_from_serialized_objects(self):
        req = self.make_request()
        serialized = req.canonical()

        self.assertNotIn(b"Alice Smith", serialized)
        self.assertNotIn(b"session_map", serialized)
        self.assertNotIn(b"map_ref", serialized)

    def test_arc_v1_rejects_nonzero_response_sequence(self):
        req = self.make_request()

        with self.assertRaises(ValueError):
            ARCResponse(
                version=1,
                grant_id="grant-001",
                rid=req.rid,
                request_digest=req.digest(),
                response_seq=1,
                rt="stream chunk",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
