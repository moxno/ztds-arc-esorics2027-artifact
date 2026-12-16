from __future__ import annotations

import re
import time

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)


# Faithful extraction of the generic rule-based checks from:
#
# redoubt-lab/Casper
# commit 282a35680c21aa1fe1f04037e83da4f5191ee7c5
# src/service-worker/sw-check.ts
#
# Casper-default is detection/warning only. It does not sanitize or
# pseudonymize the prompt unless optional features are enabled.

PATTERNS = (
    (
        "IPV4",
        re.compile(
            r"(?:(?:25[0-5]|2[0-4][0-9]|"
            r"[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|"
            r"[01]?[0-9][0-9]?)",
            re.IGNORECASE,
        ),
    ),
    (
        "IPV6",
        re.compile(
            r"(?:[A-F0-9]{1,4}:){7}[A-F0-9]{1,4}",
            re.IGNORECASE,
        ),
    ),
    (
        "MAC",
        re.compile(
            r"(?:[0-9A-Fa-f]{2}[:-]){5}"
            r"(?:[0-9A-Fa-f]{2})",
            re.IGNORECASE,
        ),
    ),
    (
        "EMAIL",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@"
            r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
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
    (
        "PHONE",
        re.compile(
            r"(?:\+1\s?)?"
            r"\(?\d{3}\)?[\s.-]?"
            r"\d{3}[\s.-]?\d{4}",
            re.IGNORECASE,
        ),
    ),
    (
        "DATE",
        re.compile(
            r"(?:\d{2}[/-]\d{2}[/-]\d{4})"
            r"|(?:\d{4}[/-]\d{2}[/-]\d{2})",
            re.IGNORECASE,
        ),
    ),

    # These three patterns are intentionally anchored because the
    # Casper artifact anchors them with ^...$.
    (
        "CREDIT_CARD",
        re.compile(
            r"^(?:4\d{3}|5[1-5]\d{2}|6011|65\d{2}|3[47]\d{2})"
            r"[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}"
            r"(?:[ -]?\d{4})?$",
            re.IGNORECASE,
        ),
    ),
    (
        "SSN",
        re.compile(
            r"^\d{3}[-\s]?\d{2}[-\s]?\d{4}$",
            re.IGNORECASE,
        ),
    ),
    (
        "PASSWORD",
        re.compile(
            r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)"
            r"(?=.*[@$!%*?&])"
            r"[A-Za-z\d@$!%*?&]{8,}$",
            re.IGNORECASE,
        ),
    ),
)


class CasperDefaultAdapter(PrivacyBaseline):
    """
    Official-artifact adapter for Casper's default rule-based mode.

    Casper-default detects privacy-sensitive patterns and warns the user.
    It does not rewrite the prompt. Therefore protected_text intentionally
    equals the original input.
    """

    name = "casper_default"
    provenance = "official-artifact-adapter"

    artifact_repository = "redoubt-lab/Casper"
    artifact_commit = (
        "282a35680c21aa1fe1f04037e83da4f5191ee7c5"
    )
    artifact_source = "src/service-worker/sw-check.ts"

    def protect(self, text: str) -> ProtectedPrompt:
        start = time.perf_counter_ns()

        detected = []

        for label, pattern in PATTERNS:
            for match in pattern.finditer(text):
                detected.append(
                    {
                        "type": label,
                        "text": match.group(0),
                        "start": match.start(),
                        "end": match.end(),
                    }
                )

        elapsed_ms = (
            time.perf_counter_ns() - start
        ) / 1_000_000

        return ProtectedPrompt(
            # Faithful to Casper-default:
            # detection generates warnings but does not rewrite input.
            protected_text=text,
            state=None,
            detected_entities=detected,
            processing_ms=elapsed_ms,
            restorable=False,
            metadata={
                "mode": "default_rule_based",
                "warning_only": True,
                "prompt_modified": False,
                "artifact_repository":
                    self.artifact_repository,
                "artifact_commit":
                    self.artifact_commit,
                "artifact_source":
                    self.artifact_source,
            },
        )

    def restore(self, response: str, state) -> str:
        return response
