from __future__ import annotations

import re
import time

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)


PATTERNS = {
    "EMAIL": re.compile(
        r"\b[A-Za-z0-9._%+-]+@"
        r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),
    "PHONE": re.compile(
        r"(?:\+1\s?)?"
        r"\(?\d{3}\)?[\s.-]?"
        r"\d{3}[\s.-]?\d{4}"
    ),
    "SSN": re.compile(
        r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b"
    ),
    "IPV4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|"
        r"[01]?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|"
        r"[01]?\d?\d)\b"
    ),
}


class FixedRedactionAdapter(PrivacyBaseline):
    name = "fixed_redaction"
    provenance = "exact-local-baseline"

    def protect(self, text: str) -> ProtectedPrompt:
        start = time.perf_counter_ns()

        protected = text
        detected = []

        for label, pattern in PATTERNS.items():
            matches = list(pattern.finditer(protected))

            for match in reversed(matches):
                detected.append(
                    {
                        "type": label,
                        "text": match.group(0),
                    }
                )

                protected = (
                    protected[:match.start()]
                    + f"[{label}]"
                    + protected[match.end():]
                )

        return ProtectedPrompt(
            protected_text=protected,
            detected_entities=detected,
            state=None,
            restorable=False,
            processing_ms=(
                time.perf_counter_ns() - start
            ) / 1_000_000,
            metadata={
                "replacement":
                    "non-reversible typed redaction",
            },
        )

    def restore(self, response: str, state) -> str:
        return response
