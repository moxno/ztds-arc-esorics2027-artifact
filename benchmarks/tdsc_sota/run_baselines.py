from __future__ import annotations

import argparse
import importlib
import json

from benchmarks.tdsc_sota.baselines.base import PrivacyBaseline


BASELINE_TARGETS: dict[str, tuple[str, str]] = {
    "no_protection": (
        "benchmarks.tdsc_sota.baselines.adapters.no_protection",
        "NoProtectionAdapter",
    ),
    "fixed_redaction": (
        "benchmarks.tdsc_sota.baselines.adapters.fixed_redaction",
        "FixedRedactionAdapter",
    ),
    "casper_default": (
        "benchmarks.tdsc_sota.baselines.adapters.casper_default",
        "CasperDefaultAdapter",
    ),
    "casper_ner_pseudo": (
        "benchmarks.tdsc_sota.baselines.adapters.casper_ner_pseudo",
        "CasperNERPseudoAdapter",
    ),
    "has_label": (
        "benchmarks.tdsc_sota.baselines.adapters.has_label",
        "HaSLabelAdapter",
    ),
    "presidio_full": (
        "benchmarks.tdsc_sota.baselines.adapters.presidio_full",
        "PresidioFullAdapter",
    ),
    "ztds_arc": (
        "benchmarks.tdsc_sota.baselines.adapters.ztds_arc",
        "ZTDSARCAdapter",
    ),
    "ztds_arc_hybrid": (
        "benchmarks.tdsc_sota.baselines.adapters.ztds_arc_hybrid",
        "ZTDSARCHybridAdapter",
    ),
}


def build_baseline(name: str) -> PrivacyBaseline:
    try:
        module_name, class_name = BASELINE_TARGETS[name]
    except KeyError as exc:
        supported = ", ".join(sorted(BASELINE_TARGETS))
        raise ValueError(
            f"Unknown baseline {name!r}. Supported: {supported}"
        ) from exc

    module = importlib.import_module(module_name)
    adapter_class = getattr(module, class_name)

    return adapter_class()


def run_baseline(
    baseline: PrivacyBaseline,
    text: str,
) -> dict:
    result = baseline.protect(text)

    return {
        "baseline": baseline.name,
        "provenance": baseline.provenance,
        "protected_text": result.protected_text,
        "detected_entities": result.detected_entities,
        "processing_ms": result.processing_ms,
        "restorable": result.restorable,
        "metadata": result.metadata,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Run a TDSC SOTA privacy baseline through the common "
            "PrivacyBaseline interface."
        )
    )

    parser.add_argument(
        "--baseline",
        required=True,
        choices=sorted(BASELINE_TARGETS),
    )

    parser.add_argument(
        "--text",
        required=True,
        help="Input text to protect.",
    )

    args = parser.parse_args()

    baseline = build_baseline(args.baseline)
    output = run_baseline(
        baseline,
        args.text,
    )

    print(
        json.dumps(
            output,
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
