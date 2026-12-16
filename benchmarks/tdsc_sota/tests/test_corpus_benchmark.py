import unittest

from benchmarks.tdsc_sota.run_corpus_benchmark import (
    classify_entity_occurrences,
    transformation_ratio,
)


class CorpusBenchmarkMetricTests(unittest.TestCase):
    def test_exact_plaintext_survival_is_leakage(self):
        entities = [
            {
                "type": "SSN",
                "value": "123-45-6789",
            }
        ]

        outcomes = classify_entity_occurrences(
            entities,
            "User SSN: 123-45-6789",
        )

        self.assertEqual(
            len(outcomes),
            1,
        )
        self.assertFalse(
            outcomes[0]["protected"]
        )
        self.assertTrue(
            outcomes[0]["leaked"]
        )

    def test_removed_plaintext_is_protected(self):
        entities = [
            {
                "type": "SSN",
                "value": "123-45-6789",
            }
        ]

        outcomes = classify_entity_occurrences(
            entities,
            "User SSN: [SSN]",
        )

        self.assertTrue(
            outcomes[0]["protected"]
        )
        self.assertFalse(
            outcomes[0]["leaked"]
        )

    def test_partial_transformation_counts_as_exact_value_protection(self):
        entities = [
            {
                "type": "IBAN",
                "value": "DE25314733972540590005",
            }
        ]

        outcomes = classify_entity_occurrences(
            entities,
            "IBAN: DE[PHONE][PHONE]",
        )

        self.assertTrue(
            outcomes[0]["protected"]
        )

    def test_duplicate_values_use_multiset_occurrence_counting(self):
        entities = [
            {
                "type": "NAME",
                "value": "Alice Smith",
            },
            {
                "type": "NAME",
                "value": "Alice Smith",
            },
        ]

        outcomes = classify_entity_occurrences(
            entities,
            "Alice Smith and <PERSON>",
        )

        protected = sum(
            item["protected"]
            for item in outcomes
        )
        leaked = sum(
            item["leaked"]
            for item in outcomes
        )

        self.assertEqual(
            protected,
            1,
        )
        self.assertEqual(
            leaked,
            1,
        )

    def test_duplicate_values_all_removed(self):
        entities = [
            {
                "type": "NAME",
                "value": "Alice Smith",
            },
            {
                "type": "NAME",
                "value": "Alice Smith",
            },
        ]

        outcomes = classify_entity_occurrences(
            entities,
            "<PERSON> and <PERSON>",
        )

        self.assertEqual(
            sum(
                item["protected"]
                for item in outcomes
            ),
            2,
        )
        self.assertEqual(
            sum(
                item["leaked"]
                for item in outcomes
            ),
            0,
        )

    def test_transformation_ratio_is_zero_for_unchanged_text(self):
        text = "Alice Smith works at Acme Corp."

        self.assertEqual(
            transformation_ratio(
                text,
                text,
            ),
            0.0,
        )

    def test_transformation_ratio_increases_when_text_changes(self):
        original = (
            "Alice Smith works at Acme Corp."
        )
        protected = (
            "<PERSON> works at <ORG>"
        )

        self.assertGreater(
            transformation_ratio(
                original,
                protected,
            ),
            0.0,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
