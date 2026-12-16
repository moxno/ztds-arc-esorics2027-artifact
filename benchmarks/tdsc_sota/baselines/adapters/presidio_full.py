from __future__ import annotations

import re
import time
import spacy
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)

# Microsoft Presidio Full Baseline (Regex + spaCy NER):
# Evaluates Microsoft Presidio AnalyzerEngine + AnonymizerEngine with
# full spaCy NER enabled (PERSON, LOCATION, NRP, DATE_TIME) alongside
# Presidio's built-in structured recognizers (EMAIL_ADDRESS, PHONE_NUMBER,
# US_SSN, CREDIT_CARD, IBAN_CODE, IP_ADDRESS, URL).

PRESIDIO_ENTITIES = [
    "PERSON",
    "LOCATION",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "IBAN_CODE",
    "IP_ADDRESS",
    "URL",
]


class PresidioFullAdapter(PrivacyBaseline):
    """
    Official-library baseline for Microsoft Presidio AnalyzerEngine (full spaCy
    NER + built-in structured recognizers) with deterministic typed placeholder
    substitution (<ENTITY_TYPE>).
    """

    name = "presidio_full"
    provenance = "official-library-adapter"

    def __init__(self, model_name: str = "en_core_web_sm"):
        self.model_name = model_name
        chosen = None
        for candidate in (model_name, "en_core_web_lg", "en_core_web_sm"):
            if spacy.util.is_package(candidate):
                chosen = candidate
                break
        if chosen is None:
            raise OSError("No spaCy English model available for PresidioFullAdapter")
        self.model_name = chosen

        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": self.model_name}],
            }
        )
        nlp_engine = provider.create_engine()
        self.analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            supported_languages=["en"],
        )
        # Ensure standard dashed SSNs (including synthetic test ranges) are recognized
        ssn_pattern = Pattern(
            name="standard_ssn_dash",
            regex=r"\b\d{3}-\d{2}-\d{4}\b",
            score=0.85,
        )
        self.analyzer.registry.add_recognizer(
            PatternRecognizer(
                supported_entity="US_SSN",
                patterns=[ssn_pattern],
            )
        )
        self.anonymizer = AnonymizerEngine()

    def protect(self, text: str) -> ProtectedPrompt:
        start_ns = time.perf_counter_ns()

        results = self.analyzer.analyze(
            text=text,
            entities=PRESIDIO_ENTITIES,
            language="en",
        )

        # Expand honorific prefix if immediately preceding PERSON span
        adjusted = []
        for res in results:
            s, e = res.start, res.end
            if res.entity_type == "PERSON" and s >= 4:
                prefix = text[max(0, s - 5):s]
                m_hon = re.search(r"\b(?:Dr\.|Mr\.|Ms\.|Mrs\.)\s+$", prefix)
                if m_hon:
                    s -= len(m_hon.group(0))
            adjusted.append((s, e, res.entity_type, res.score))

        # Resolve overlapping spans (prefer higher score, then longer span)
        adjusted.sort(key=lambda x: (x[0], -x[3], -(x[1] - x[0])))
        non_overlapping = []
        last_end = -1
        for s, e, etype, score in adjusted:
            if s >= last_end:
                non_overlapping.append((s, e, etype, score))
                last_end = e

        detected = []
        protected = text
        for s, e, etype, score in reversed(non_overlapping):
            orig = text[s:e]
            detected.append(
                {
                    "type": etype,
                    "text": orig,
                    "start": s,
                    "end": e,
                    "score": score,
                }
            )
            protected = protected[:s] + f"<{etype}>" + protected[e:]

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        return ProtectedPrompt(
            protected_text=protected,
            state=None,
            detected_entities=list(reversed(detected)),
            processing_ms=elapsed_ms,
            restorable=False,
            metadata={
                "mode": "presidio_full_ner",
                "spacy_model": self.model_name,
                "entities_configured": PRESIDIO_ENTITIES,
            },
        )

    def restore(self, response: str, state) -> str:
        return response
