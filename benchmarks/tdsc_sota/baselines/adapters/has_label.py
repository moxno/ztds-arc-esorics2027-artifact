from __future__ import annotations

import time

import spacy

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)


# Source-faithful extraction from:
#
# alohachen/Hide-and-Seek
# commit e985c79f72f66ccba1cac5ba757a8dfcf49efed8
# utils.py::get_labelled_text()
#
# This adapter evaluates the published label-anonymization path,
# not the separate LoRA Hide/Seek generative pipeline.

LABEL_SET = {
    "DATE",
    "MONEY",
    "PERCENT",
    "QUANTITY",
    "TIME",
    "GPE",
    "LOC",
    "PERSON",
    "WORK_OF_ART",
    "ORG",
    "NORP",
    "LAW",
    "FAC",
    "LANGUAGE",
}


def merge_adjacent_same_label(spans):
    """
    Mirrors HaS merge_labeled_spans():

    Adjacent spans are merged only when:
      previous.end == current.start
      AND labels are equal.
    """
    merged = []

    for start, end, label in spans:
        if (
            merged
            and merged[-1][1] == start
            and merged[-1][2] == label
        ):
            merged[-1][1] = end
        else:
            merged.append(
                [start, end, label]
            )

    return merged


class HaSLabelAdapter(PrivacyBaseline):
    name = "has_label"
    provenance = "official-artifact-adapter"

    artifact_repository = "alohachen/Hide-and-Seek"
    artifact_commit = (
        "e985c79f72f66ccba1cac5ba757a8dfcf49efed8"
    )
    artifact_source = "utils.py::get_labelled_text"

    def __init__(
        self,
        model_name: str = "en_core_web_trf",
    ):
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
            raise OSError(
                f"Unable to load spaCy model {model_name!r} or fallbacks."
            )

    @property
    def nlp(self):
        return self._nlp

    @nlp.setter
    def nlp(self, value):
        self._nlp = value

    def protect(
        self,
        text: str,
    ) -> ProtectedPrompt:
        start_ns = time.perf_counter_ns()

        doc = self.nlp(text)

        spans = [
            [
                ent.start_char,
                ent.end_char,
                ent.label_,
            ]
            for ent in doc.ents
            if ent.label_ in LABEL_SET
        ]

        spans = merge_adjacent_same_label(
            spans
        )

        # Preserve the original values for evaluation metadata.
        detected = [
            {
                "type": label,
                "text": text[start:end],
                "start": start,
                "end": end,
            }
            for start, end, label in spans
        ]

        protected = text

        # Faithful equivalent of the artifact's offset-updating
        # replacement procedure. Reverse-order substitution gives
        # the same output for its non-overlapping spaCy spans while
        # avoiding offset drift.
        for start, end, label in reversed(
            spans
        ):
            protected = (
                protected[:start]
                + f"<{label}>"
                + protected[end:]
            )

        elapsed_ms = (
            time.perf_counter_ns()
            - start_ns
        ) / 1_000_000

        return ProtectedPrompt(
            protected_text=protected,
            state=None,
            detected_entities=detected,
            processing_ms=elapsed_ms,

            # get_labelled_text() does not preserve a reversible
            # entity mapping. Recovery belongs to the separate
            # HaS Seek model, which is evaluated independently.
            restorable=False,

            metadata={
                "mode": "has_label",
                "spacy_model":
                    self.model_name,
                "artifact_repository":
                    self.artifact_repository,
                "artifact_commit":
                    self.artifact_commit,
                "artifact_source":
                    self.artifact_source,
                "replacement_style":
                    "<ENTITY_LABEL>",
            },
        )

    def restore(
        self,
        response: str,
        state,
    ) -> str:
        # HaS-label alone has no recovery mapping.
        return response
