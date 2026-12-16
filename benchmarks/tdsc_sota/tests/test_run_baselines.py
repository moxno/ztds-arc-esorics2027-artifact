import unittest

from benchmarks.tdsc_sota.run_baselines import (
    BASELINE_TARGETS,
    build_baseline,
    run_baseline,
)


class BaselineRunnerTests(unittest.TestCase):
    def test_registry_contains_expected_baselines(self):
        self.assertEqual(
            set(BASELINE_TARGETS),
            {
                "no_protection",
                "fixed_redaction",
                "casper_default",
                "casper_ner_pseudo",
                "has_label",
                "presidio_full",
                "ztds_arc",
                "ztds_arc_hybrid",
            },
        )

    def test_build_no_protection(self):
        baseline = build_baseline(
            "no_protection"
        )

        self.assertEqual(
            baseline.name,
            "no_protection",
        )

    def test_run_baseline_uses_common_contract(self):
        baseline = build_baseline(
            "no_protection"
        )

        text = "Alice Smith works at Acme Corp."

        output = run_baseline(
            baseline,
            text,
        )

        self.assertEqual(
            output["baseline"],
            "no_protection",
        )

        self.assertEqual(
            output["protected_text"],
            text,
        )

        self.assertEqual(
            output["detected_entities"],
            [],
        )

        self.assertFalse(
            output["restorable"]
        )

        self.assertIn(
            "processing_ms",
            output,
        )

        self.assertIn(
            "metadata",
            output,
        )

    def test_unknown_baseline_is_rejected(self):
        with self.assertRaises(ValueError):
            build_baseline(
                "not_a_baseline"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
