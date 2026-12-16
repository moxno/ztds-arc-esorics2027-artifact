import unittest

from benchmarks.tdsc_sota.baselines.adapters.ztds_arc import (
    ZTDSARCAdapter,
    _rehydrate_from_mapping,
)

from testbed.arc.client_verify import (
    ARCValidationError,
)

from testbed.arc.models import (
    ARCResponse,
)

from testbed.arc.signed import (
    SignedARCResponse,
)


class ZTDSARCAdapterTests(unittest.TestCase):
    def setUp(self):
        self.text = (
            "Employee Ms. Maya Nguyen, "
            "SSN 232-15-2401, "
            "Email Maya.Nguyen@healthnet-portal.org, "
            "MRN MRN-8445337."
        )

    def test_protect_tokenizes_supported_entities(self):
        adapter = ZTDSARCAdapter()

        result = adapter.protect(
            self.text
        )

        self.assertNotIn(
            "Ms. Maya Nguyen",
            result.protected_text,
        )
        self.assertNotIn(
            "232-15-2401",
            result.protected_text,
        )
        self.assertNotIn(
            "Maya.Nguyen@healthnet-portal.org",
            result.protected_text,
        )
        self.assertNotIn(
            "MRN-8445337",
            result.protected_text,
        )

        self.assertIn(
            "[NAME_1]",
            result.protected_text,
        )
        self.assertIn(
            "[SSN_1]",
            result.protected_text,
        )
        self.assertIn(
            "[EMAIL_1]",
            result.protected_text,
        )
        self.assertIn(
            "[MRN_1]",
            result.protected_text,
        )

        self.assertTrue(
            result.restorable
        )

    def test_authorized_restore_is_exact(self):
        adapter = ZTDSARCAdapter()

        result = adapter.protect(
            self.text
        )

        restored = adapter.restore(
            result.protected_text,
            result.state,
        )

        self.assertEqual(
            restored,
            self.text,
        )

    def test_response_replay_is_rejected(self):
        adapter = ZTDSARCAdapter()

        result = adapter.protect(
            self.text
        )

        restored = adapter.restore(
            result.protected_text,
            result.state,
        )

        self.assertEqual(
            restored,
            self.text,
        )

        with self.assertRaises(
            ARCValidationError
        ) as ctx:
            adapter.restore(
                result.protected_text,
                result.state,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_RESPONSE_REPLAY",
        )

    def test_expired_grant_blocks_restoration(self):
        adapter = ZTDSARCAdapter()

        result = adapter.protect(
            self.text
        )

        result.state[
            "restore_now"
        ] = result.state[
            "grant"
        ].expires_at

        with self.assertRaises(
            ARCValidationError
        ) as ctx:
            adapter.restore(
                result.protected_text,
                result.state,
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_EXPIRED_GRANT",
        )

    def test_request_context_mismatch_is_rejected(self):
        adapter = ZTDSARCAdapter()

        result = adapter.protect(
            self.text
        )

        state = result.state

        response = ARCResponse(
            version=1,
            grant_id=state[
                "grant"
            ].grant_id,
            rid=state[
                "request"
            ].rid,
            request_digest=b"X" * 32,
            response_seq=0,
            rt=result.protected_text,
        )

        signed = (
            SignedARCResponse.issue(
                response,
                state[
                    "enclave"
                ].private_key,
            )
        )

        with self.assertRaises(
            ARCValidationError
        ) as ctx:
            state[
                "client"
            ].accept_and_rehydrate(
                signed,
                rehydrate_fn=(
                    _rehydrate_from_mapping
                ),
                now=state[
                    "restore_now"
                ],
            )

        self.assertEqual(
            ctx.exception.code,
            "REJECT_REQUEST_CONTEXT_MISMATCH",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
