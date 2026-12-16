from __future__ import annotations

import time

from benchmarks.tdsc_sota.baselines.base import (
    PrivacyBaseline,
    ProtectedPrompt,
)


class NoProtectionAdapter(PrivacyBaseline):
    name = "no_protection"
    provenance = "exact-local-baseline"

    def protect(self, text: str) -> ProtectedPrompt:
        start = time.perf_counter_ns()

        result = ProtectedPrompt(
            protected_text=text,
            state=None,
            detected_entities=[],
            restorable=False,
            metadata={
                "protection": "none",
            },
        )

        result.processing_ms = (
            time.perf_counter_ns() - start
        ) / 1_000_000

        return result

    def restore(self, response: str, state) -> str:
        return response
