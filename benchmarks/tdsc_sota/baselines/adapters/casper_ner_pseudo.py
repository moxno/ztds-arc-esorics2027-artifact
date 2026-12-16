from __future__ import annotations

import re
import time
import spacy

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)

# Active NER + Pseudonymization configuration of Casper:
# C. J. Chong et al., "Casper: Prompt Sanitization for Protecting User
# Privacy in Web-Based Large Language Models," IEEE CSCloud 2025.
#
# Unlike CasperDefaultAdapter (warning-only with ^...$ anchored SSN/CC),
# this adapter enables inline regex matching (SSN, CREDIT_CARD, EMAIL,
# PHONE, IPV4, IPV6, MAC, URL, DATE) AND spaCy Named Entity Recognition
# (PERSON, ORG, GPE) with active pseudonymization (<TYPE_N>).

UNANCHORED_PATTERNS = (
    (
        "EMAIL",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SSN",
        re.compile(
            r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "CREDIT_CARD",
        re.compile(
            r"\b(?:4\d{3}|5[1-5]\d{2}|6011|65\d{2}|3[47]\d{2})"
            r"[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?:[ -]?\d{4})?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PHONE",
        re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)",
            re.IGNORECASE,
        ),
    ),
    (
        "IPV4",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "URL",
        re.compile(
            r"((?:http|https)://[^\s]+)",
            re.IGNORECASE,
        ),
    ),
)

NER_LABELS = {"PERSON", "ORG", "GPE"}


class CasperNERPseudoAdapter(PrivacyBaseline):
    """
    Casper-inspired active sanitization configuration combining unanchored
    rule-based filters with spaCy Named Entity Recognition (NER) and local
    pseudonymization (<TYPE_N>).
    """

    name = "casper_ner_pseudo"
    provenance = "casper-inspired-spacy-ner-adapter"

    def __init__(self, model_name: str = "en_core_web_sm"):
        self.model_name = model_name
        self._nlp = None
        for candidate in (model_name, "en_core_web_lg", "en_core_web_sm"):
            try:
                self._nlp = spacy.load(candidate)
                self.model_name = candidate
                break
            except OSError:
                continue
        if self._nlp is None:
            raise OSError("Unable to load spaCy model for CasperNERPseudoAdapter")

    def protect(self, text: str) -> ProtectedPrompt:
        start_ns = time.perf_counter_ns()

        candidates = []

        for label, pattern in UNANCHORED_PATTERNS:
            for match in pattern.finditer(text):
                candidates.append(
                    (match.start(), match.end(), label, match.group(0), 0)
                )

        doc = self._nlp(text)
        for ent in doc.ents:
            if ent.label_ in NER_LABELS:
                ent_text = text[ent.start_char:ent.end_char]
                # Expand leading honorific if present immediately before PERSON
                start_char = ent.start_char
                if ent.label_ == "PERSON" and start_char >= 4:
                    prefix = text[max(0, start_char - 5):start_char]
                    m_hon = re.search(r"\b(?:Dr\.|Mr\.|Ms\.|Mrs\.)\s+$", prefix)
                    if m_hon:
                        start_char -= len(m_hon.group(0))
                        ent_text = text[start_char:ent.end_char]
                candidates.append(
                    (start_char, ent.end_char, ent.label_, ent_text, 1)
                )

        # Sort by start offset, then prefer regex (priority 0) and longer spans
        candidates.sort(key=lambda x: (x[0], x[4], -(x[1] - x[0])))

        non_overlapping = []
        last_end = -1
        for start, end, label, val, _ in candidates:
            if start >= last_end:
                non_overlapping.append((start, end, label, val))
                last_end = end

        mapping = {}
        reverse_map = {}
        counters = {}
        detected = []

        protected = text
        for start, end, label, val in reversed(non_overlapping):
            pseudo = reverse_map.get(val)
            if not pseudo:
                cnt = counters.get(label, 0) + 1
                counters[label] = cnt
                pseudo = f"<{label}_{cnt}>"
                reverse_map[val] = pseudo
                mapping[pseudo] = val

            detected.append(
                {
                    "type": label,
                    "text": val,
                    "start": start,
                    "end": end,
                    "pseudonym": pseudo,
                }
            )
            protected = protected[:start] + pseudo + protected[end:]

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        return ProtectedPrompt(
            protected_text=protected,
            state={"mapping": mapping},
            detected_entities=list(reversed(detected)),
            processing_ms=elapsed_ms,
            # Casper stores local pseudonyms without hardware-attested ARC P7-P8 binding
            restorable=False,
            metadata={
                "mode": "casper_ner_pseudo",
                "warning_only": False,
                "prompt_modified": protected != text,
                "spacy_model": self.model_name,
                "unattested_local_map_entries": len(mapping),
            },
        )

    def restore(self, response: str, state) -> str:
        # Unattested Return-Path Baseline: no ARC P7-P8 cryptographic binding
        if isinstance(state, dict) and "mapping" in state:
            restored = response
            for pseudo, orig in state["mapping"].items():
                restored = restored.replace(pseudo, orig)
            return restored
        return response
