from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import (
    BASELINE_TARGETS,
    build_baseline,
)


DEFAULT_BASELINES = [
    "no_protection",
    "fixed_redaction",
    "casper_default",
    "has_label",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def git_output(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip()


def load_corpus(
    root: Path,
    limit_per_corpus: int | None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    rows: list[dict[str, Any]] = []
    hashes: dict[str, str] = {}

    paths = sorted(
        root.glob("*_detector_eval.json")
    )

    if not paths:
        raise FileNotFoundError(
            f"No *_detector_eval.json files found under {root}"
        )

    for path in paths:
        data = json.loads(
            path.read_text()
        )

        if limit_per_corpus is not None:
            data = data[:limit_per_corpus]

        hashes[str(path)] = sha256_file(path)

        for row in data:
            rows.append(
                {
                    "source_file": str(path),
                    "id": row["id"],
                    "corpus": row["corpus"],
                    "text": row["text"],
                    "entities": row["entities"],
                }
            )

    return rows, hashes


def classify_entity_occurrences(
    entities: list[dict[str, Any]],
    protected_text: str,
) -> list[dict[str, Any]]:
    """
    Determine plaintext survival using occurrence counts.

    If the same sensitive value occurs N times in ground truth and remains
    M times in protected output, min(N, M) occurrences are counted as leaked.
    """
    grouped: dict[str, list[tuple[int, dict[str, Any]]]] = defaultdict(list)

    for index, entity in enumerate(entities):
        value = str(entity["value"])
        grouped[value].append(
            (index, entity)
        )

    outcomes: list[dict[str, Any] | None] = [
        None
    ] * len(entities)

    for value, occurrences in grouped.items():
        remaining = (
            protected_text.count(value)
            if value
            else 0
        )

        leaked_count = min(
            len(occurrences),
            remaining,
        )

        for occurrence_number, (
            original_index,
            entity,
        ) in enumerate(occurrences):
            leaked = (
                occurrence_number
                < leaked_count
            )

            outcomes[original_index] = {
                "entity_index": original_index,
                "entity_type": str(
                    entity["type"]
                ),
                "entity_value": value,
                "protected": not leaked,
                "leaked": leaked,
            }

    return [
        outcome
        for outcome in outcomes
        if outcome is not None
    ]


def transformation_ratio(
    original: str,
    protected: str,
) -> float:
    similarity = SequenceMatcher(
        None,
        original,
        protected,
        autojunk=False,
    ).ratio()

    return 1.0 - similarity


def write_csv(
    path: Path,
    rows: list[dict[str, Any]],
) -> None:
    if not rows:
        return

    with path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(
                rows[0].keys()
            ),
        )

        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate TDSC SOTA privacy baselines on the frozen "
            "Week-4 ground-truth corpus."
        )
    )

    parser.add_argument(
        "--corpus-root",
        type=Path,
        default=Path(
            "benchmarks/week4/ground_truth_v2"
        ),
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--baselines",
        nargs="+",
        choices=sorted(
            BASELINE_TARGETS
        ),
        default=DEFAULT_BASELINES,
    )

    parser.add_argument(
        "--repeats",
        type=int,
        default=1,
    )

    parser.add_argument(
        "--limit-per-corpus",
        type=int,
        default=None,
    )

    args = parser.parse_args()

    if args.repeats < 1:
        raise ValueError(
            "--repeats must be >= 1"
        )

    args.output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    corpus_rows, corpus_hashes = (
        load_corpus(
            args.corpus_root,
            args.limit_per_corpus,
        )
    )

    if not corpus_rows:
        raise RuntimeError(
            "Corpus contains no documents."
        )

    trial_rows: list[
        dict[str, Any]
    ] = []

    entity_rows: list[
        dict[str, Any]
    ] = []

    quick_summary: dict[
        str,
        Counter,
    ] = defaultdict(Counter)

    for baseline_name in args.baselines:
        print(
            f"\nInitializing {baseline_name}..."
        )

        baseline = build_baseline(
            baseline_name
        )

        # One unrecorded warm-up inference per baseline.
        baseline.protect(
            corpus_rows[0]["text"]
        )

        print(
            f"Running {baseline_name} "
            f"on {len(corpus_rows)} documents "
            f"x {args.repeats} repeat(s)..."
        )

        for row in corpus_rows:
            text = row["text"]

            for repeat in range(
                args.repeats
            ):
                start_ns = (
                    time.perf_counter_ns()
                )

                error = ""

                try:
                    result = baseline.protect(
                        text
                    )

                    wall_clock_ms = (
                        time.perf_counter_ns()
                        - start_ns
                    ) / 1_000_000.0

                    protected_text = (
                        result.protected_text
                    )

                    outcomes = (
                        classify_entity_occurrences(
                            row["entities"],
                            protected_text,
                        )
                    )

                    protected_count = sum(
                        1
                        for item in outcomes
                        if item["protected"]
                    )

                    leaked_count = sum(
                        1
                        for item in outcomes
                        if item["leaked"]
                    )

                    total_entities = len(
                        outcomes
                    )

                    protection_recall = (
                        protected_count
                        / total_entities
                        if total_entities
                        else 1.0
                    )

                    leakage_rate = (
                        leaked_count
                        / total_entities
                        if total_entities
                        else 0.0
                    )

                    full_document_protection = (
                        leaked_count == 0
                    )

                    trial_rows.append(
                        {
                            "document_id": row[
                                "id"
                            ],
                            "corpus": row[
                                "corpus"
                            ],
                            "baseline": baseline.name,
                            "repeat": repeat,
                            "input_sha256": sha256_text(
                                text
                            ),
                            "input_chars": len(
                                text
                            ),
                            "output_chars": len(
                                protected_text
                            ),
                            "ground_truth_entities": total_entities,
                            "native_detected_entities": len(
                                result.detected_entities
                            ),
                            "protected_entities": protected_count,
                            "leaked_entities": leaked_count,
                            "protection_recall": protection_recall,
                            "leakage_rate": leakage_rate,
                            "full_document_protection": full_document_protection,
                            "text_changed": (
                                protected_text
                                != text
                            ),
                            "transformation_ratio": transformation_ratio(
                                text,
                                protected_text,
                            ),
                            "processing_ms": result.processing_ms,
                            "wall_clock_ms": wall_clock_ms,
                            "restorable": result.restorable,
                            "provenance": baseline.provenance,
                            "protected_text": protected_text,
                            "detected_entities_json": json.dumps(
                                result.detected_entities,
                                sort_keys=True,
                                ensure_ascii=False,
                                default=str,
                            ),
                            "metadata_json": json.dumps(
                                result.metadata,
                                sort_keys=True,
                                ensure_ascii=False,
                                default=str,
                            ),
                            "error": error,
                        }
                    )

                    # Protection outcomes are deterministic properties of
                    # the transformed document, so write them once rather
                    # than duplicating them for every latency repeat.
                    if repeat == 0:
                        for outcome in outcomes:
                            entity_rows.append(
                                {
                                    "document_id": row[
                                        "id"
                                    ],
                                    "corpus": row[
                                        "corpus"
                                    ],
                                    "baseline": baseline.name,
                                    "entity_index": outcome[
                                        "entity_index"
                                    ],
                                    "entity_type": outcome[
                                        "entity_type"
                                    ],
                                    "entity_value": outcome[
                                        "entity_value"
                                    ],
                                    "protected": outcome[
                                        "protected"
                                    ],
                                    "leaked": outcome[
                                        "leaked"
                                    ],
                                }
                            )

                        quick_summary[
                            baseline.name
                        ]["documents"] += 1

                        quick_summary[
                            baseline.name
                        ][
                            "fully_protected_documents"
                        ] += int(
                            full_document_protection
                        )

                        quick_summary[
                            baseline.name
                        ][
                            "entities"
                        ] += total_entities

                        quick_summary[
                            baseline.name
                        ][
                            "protected_entities"
                        ] += protected_count

                except Exception as exc:
                    wall_clock_ms = (
                        time.perf_counter_ns()
                        - start_ns
                    ) / 1_000_000.0

                    error = (
                        f"{type(exc).__name__}: "
                        f"{exc}"
                    )

                    trial_rows.append(
                        {
                            "document_id": row[
                                "id"
                            ],
                            "corpus": row[
                                "corpus"
                            ],
                            "baseline": baseline.name,
                            "repeat": repeat,
                            "input_sha256": sha256_text(
                                text
                            ),
                            "input_chars": len(
                                text
                            ),
                            "output_chars": "",
                            "ground_truth_entities": len(
                                row["entities"]
                            ),
                            "native_detected_entities": "",
                            "protected_entities": "",
                            "leaked_entities": "",
                            "protection_recall": "",
                            "leakage_rate": "",
                            "full_document_protection": "",
                            "text_changed": "",
                            "transformation_ratio": "",
                            "processing_ms": "",
                            "wall_clock_ms": wall_clock_ms,
                            "restorable": "",
                            "provenance": baseline.provenance,
                            "protected_text": "",
                            "detected_entities_json": "",
                            "metadata_json": "",
                            "error": error,
                        }
                    )

                    print(
                        f"ERROR {baseline.name} "
                        f"{row['id']}: {error}"
                    )

    manifest = {
        "created_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "git_commit": git_output(
            "rev-parse",
            "HEAD",
        ),
        "git_status_porcelain": git_output(
            "status",
            "--porcelain",
        ),
        "python_version": sys.version,
        "platform": platform.platform(),
        "corpus_root": str(
            args.corpus_root
        ),
        "corpus_sha256": corpus_hashes,
        "documents": len(
            corpus_rows
        ),
        "baselines": args.baselines,
        "repeats": args.repeats,
        "limit_per_corpus": (
            args.limit_per_corpus
        ),
        "warmup_inferences_per_baseline": 1,
        "primary_metric": (
            "exact ground-truth plaintext occurrence "
            "absent from protected_text"
        ),
        "taxonomy_policy": (
            "No cross-baseline entity-label remapping. "
            "Native detector labels are retained as metadata."
        ),
    }

    trial_csv = (
        args.output_dir
        / "trials.csv"
    )

    entity_csv = (
        args.output_dir
        / "entity_outcomes.csv"
    )

    manifest_json = (
        args.output_dir
        / "manifest.json"
    )

    trials_jsonl = (
        args.output_dir
        / "trials.jsonl"
    )

    write_csv(
        trial_csv,
        trial_rows,
    )

    write_csv(
        entity_csv,
        entity_rows,
    )

    manifest_json.write_text(
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    with trials_jsonl.open(
        "w",
        encoding="utf-8",
    ) as f:
        for row in trial_rows:
            f.write(
                json.dumps(
                    row,
                    ensure_ascii=False,
                    default=str,
                )
                + "\n"
            )

    print("\n=== QUICK SUMMARY ===")

    for baseline_name in args.baselines:
        summary = quick_summary[
            baseline_name
        ]

        total = summary[
            "entities"
        ]

        protected = summary[
            "protected_entities"
        ]

        documents = summary[
            "documents"
        ]

        full_docs = summary[
            "fully_protected_documents"
        ]

        protection = (
            protected / total
            if total
            else 0.0
        )

        full_rate = (
            full_docs / documents
            if documents
            else 0.0
        )

        print(
            f"{baseline_name:18s} "
            f"protection={protection:.4f} "
            f"full_docs={full_rate:.4f} "
            f"entities={total}"
        )

    print(
        f"\nWrote {trial_csv}"
    )

    print(
        f"Wrote {entity_csv}"
    )

    print(
        f"Wrote {trials_jsonl}"
    )

    print(
        f"Wrote {manifest_json}"
    )


if __name__ == "__main__":
    main()
