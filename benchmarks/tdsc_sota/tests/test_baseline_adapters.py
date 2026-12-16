from __future__ import annotations

import unittest

from benchmarks.tdsc_sota.baselines.adapters.casper_default import (
    CasperDefaultAdapter,
)
from benchmarks.tdsc_sota.baselines.adapters.fixed_redaction import (
    FixedRedactionAdapter,
)
from benchmarks.tdsc_sota.baselines.adapters.no_protection import (
    NoProtectionAdapter,
)


SAMPLE = (
    "Contact Alice at alice@example.com or "
    "415-555-1212. Server: 192.168.1.20."
)


class BaselineAdapterTests(unittest.TestCase):

    def test_no_protection_preserves_text(self):
        adapter = NoProtectionAdapter()

        result = adapter.protect(SAMPLE)

        self.assertEqual(
            result.protected_text,
            SAMPLE,
        )

        self.assertFalse(
            result.restorable
        )

    def test_fixed_redaction_removes_supported_values(self):
        adapter = FixedRedactionAdapter()

        result = adapter.protect(SAMPLE)

        self.assertNotIn(
            "alice@example.com",
            result.protected_text,
        )

        self.assertNotIn(
            "415-555-1212",
            result.protected_text,
        )

        self.assertNotIn(
            "192.168.1.20",
            result.protected_text,
        )

    def test_casper_default_detects_but_does_not_modify(self):
        adapter = CasperDefaultAdapter()

        result = adapter.protect(SAMPLE)

        self.assertEqual(
            result.protected_text,
            SAMPLE,
        )

        labels = {
            entity["type"]
            for entity in result.detected_entities
        }

        self.assertIn("EMAIL", labels)
        self.assertIn("PHONE", labels)
        self.assertIn("IPV4", labels)

        self.assertTrue(
            result.metadata["warning_only"]
        )

        self.assertFalse(
            result.metadata["prompt_modified"]
        )

    def test_casper_ssn_anchor_matches_artifact_behavior(self):
        adapter = CasperDefaultAdapter()

        standalone = adapter.protect(
            "123-45-6789"
        )

        embedded = adapter.protect(
            "SSN is 123-45-6789"
        )

        standalone_labels = {
            e["type"]
            for e in standalone.detected_entities
        }

        embedded_labels = {
            e["type"]
            for e in embedded.detected_entities
        }

        self.assertIn(
            "SSN",
            standalone_labels,
        )

        # Casper's published regex is ^...$, so an SSN embedded
        # in a larger sentence is not matched by that rule.
        self.assertNotIn(
            "SSN",
            embedded_labels,
        )




class _FakeEnt:
    def __init__(
        self,
        start,
        end,
        label,
        text,
    ):
        self.start_char = start
        self.end_char = end
        self.label_ = label
        self.text = text


class _FakeDoc:
    def __init__(self, ents):
        self.ents = ents


class _FakeNLP:
    def __call__(self, text):
        alice_start = text.index(
            "Alice Smith"
        )

        acme_start = text.index(
            "Acme Corp"
        )

        return _FakeDoc(
            [
                _FakeEnt(
                    alice_start,
                    alice_start
                    + len("Alice Smith"),
                    "PERSON",
                    "Alice Smith",
                ),
                _FakeEnt(
                    acme_start,
                    acme_start
                    + len("Acme Corp"),
                    "ORG",
                    "Acme Corp",
                ),
            ]
        )


class HideAndSeekLabelAdapterTests(
    unittest.TestCase
):

    def test_has_label_replaces_supported_entities(self):
        from benchmarks.tdsc_sota.baselines.adapters.has_label import (
            HaSLabelAdapter,
        )

        adapter = (
            HaSLabelAdapter()
        )

        adapter._nlp = _FakeNLP()

        text = (
            "Alice Smith works at "
            "Acme Corp."
        )

        result = adapter.protect(
            text
        )

        self.assertEqual(
            result.protected_text,
            "<PERSON> works at <ORG>.",
        )

        labels = [
            e["type"]
            for e in result.detected_entities
        ]

        self.assertEqual(
            labels,
            ["PERSON", "ORG"],
        )

        self.assertFalse(
            result.restorable
        )

    def test_has_label_preserves_unsupported_entity(self):
        from benchmarks.tdsc_sota.baselines.adapters.has_label import (
            HaSLabelAdapter,
        )

        class FakeUnsupported:
            def __call__(self, text):
                return _FakeDoc(
                    [
                        _FakeEnt(
                            0,
                            len(text),
                            "PRODUCT",
                            text,
                        )
                    ]
                )

        adapter = (
            HaSLabelAdapter()
        )

        adapter._nlp = (
            FakeUnsupported()
        )

        text = "SecretWidget"

        result = adapter.protect(
            text
        )

        self.assertEqual(
            result.protected_text,
            text,
        )

        self.assertEqual(
            result.detected_entities,
            [],
        )

    def test_casper_ner_pseudo_provenance_is_casper_inspired_spacy(self):
        from benchmarks.tdsc_sota.baselines.adapters.casper_ner_pseudo import (
            CasperNERPseudoAdapter,
        )

        self.assertEqual(
            CasperNERPseudoAdapter.provenance,
            "casper-inspired-spacy-ner-adapter",
        )

    def test_track_c_single_model_provenance_and_reference_agreement_construct(self):
        import json
        from pathlib import Path
        from benchmarks.tdsc_sota.run_track_c_llm_utility import MODEL_ID

        cache_path = Path(
            "benchmarks/tdsc_sota/results/track_c_llm_utility/track_c_llm_cache.json"
        )
        summary_path = Path(
            "benchmarks/tdsc_sota/results/track_c_llm_utility/track_c_llm_utility_summary.json"
        )
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
        self.assertEqual(len(cache), 180)
        for key, entry in cache.items():
            self.assertEqual(entry.get("model_used"), MODEL_ID, f"Mismatch on {key}")

        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertEqual(
            summary.get("reference_construct"),
            "unprotected_llm_response_agreement",
        )
        for bname, bmetrics in summary["results"].items():
            self.assertIn("classification_agreement", bmetrics, f"Missing on {bname}")
            self.assertNotIn("classification_accuracy", bmetrics)


if __name__ == "__main__":
    unittest.main(verbosity=2)
