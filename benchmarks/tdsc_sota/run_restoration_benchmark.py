from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota.run_corpus_benchmark import (
    classify_entity_occurrences,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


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
    rows = []
    hashes = {}

    for path in sorted(
        root.glob("*_detector_eval.json")
    ):
        data = json.loads(path.read_text())

        if limit_per_corpus is not None:
            data = data[:limit_per_corpus]

        hashes[str(path)] = sha256_file(path)

        for row in data:
            rows.append(row)

    return rows, hashes


def main() -> None:
    parser = argparse.ArgumentParser()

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
        "--repeats",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--limit-per-corpus",
        type=int,
        default=None,
    )

    args = parser.parse_args()

    args.output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    rows, corpus_hashes = load_corpus(
        args.corpus_root,
        args.limit_per_corpus,
    )

    adapter = build_baseline(
        "ztds_arc"
    )

    trial_rows = []
    entity_rows = []

    # Unrecorded warm-up.
    warm = adapter.protect(
        rows[0]["text"]
    )
    adapter.restore(
        warm.protected_text,
        warm.state,
    )

    for row in rows:
        text = row["text"]

        for repeat in range(args.repeats):
            protect_start = (
                time.perf_counter_ns()
            )

            result = adapter.protect(
                text
            )

            protect_wall_ms = (
                time.perf_counter_ns()
                - protect_start
            ) / 1_000_000.0

            outcomes = (
                classify_entity_occurrences(
                    row["entities"],
                    result.protected_text,
                )
            )

            protected_count = sum(
                item["protected"]
                for item in outcomes
            )

            leaked_count = sum(
                item["leaked"]
                for item in outcomes
            )

            restore_start = (
                time.perf_counter_ns()
            )

            restored = adapter.restore(
                result.protected_text,
                result.state,
            )

            restore_wall_ms = (
                time.perf_counter_ns()
                - restore_start
            ) / 1_000_000.0

            exact_restoration = (
                restored == text
            )

            trial_rows.append(
                {
                    "document_id": row["id"],
                    "corpus": row["corpus"],
                    "baseline": "ztds_arc",
                    "repeat": repeat,
                    "ground_truth_entities": len(
                        outcomes
                    ),
                    "protected_entities": (
                        protected_count
                    ),
                    "leaked_entities": (
                        leaked_count
                    ),
                    "protection_rate": (
                        protected_count
                        / len(outcomes)
                        if outcomes
                        else 1.0
                    ),
                    "native_detected_entities": len(
                        result.detected_entities
                    ),
                    "token_count": (
                        result.metadata.get(
                            "token_count",
                            0,
                        )
                    ),
                    "protect_processing_ms": (
                        result.processing_ms
                    ),
                    "protect_wall_ms": (
                        protect_wall_ms
                    ),
                    "restore_wall_ms": (
                        restore_wall_ms
                    ),
                    "end_to_end_ms": (
                        protect_wall_ms
                        + restore_wall_ms
                    ),
                    "exact_restoration": (
                        exact_restoration
                    ),
                    "restored_matches_input": (
                        exact_restoration
                    ),
                }
            )

            if repeat == 0:
                for outcome in outcomes:
                    entity_rows.append(
                        {
                            "document_id": (
                                row["id"]
                            ),
                            "corpus": (
                                row["corpus"]
                            ),
                            "baseline": (
                                "ztds_arc"
                            ),
                            "entity_index": (
                                outcome[
                                    "entity_index"
                                ]
                            ),
                            "entity_type": (
                                outcome[
                                    "entity_type"
                                ]
                            ),
                            "entity_value": (
                                outcome[
                                    "entity_value"
                                ]
                            ),
                            "protected": (
                                outcome[
                                    "protected"
                                ]
                            ),
                            "leaked": (
                                outcome[
                                    "leaked"
                                ]
                            ),
                        }
                    )

    with (
        args.output_dir / "trials.csv"
    ).open(
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(
                trial_rows[0]
            ),
        )
        writer.writeheader()
        writer.writerows(
            trial_rows
        )

    with (
        args.output_dir
        / "entity_outcomes.csv"
    ).open(
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(
                entity_rows[0]
            ),
        )
        writer.writeheader()
        writer.writerows(
            entity_rows
        )

    manifest = {
        "created_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "git_commit": git_output(
            "rev-parse",
            "HEAD",
        ),
        "git_status_porcelain": (
            git_output(
                "status",
                "--porcelain",
            )
        ),
        "python_version": sys.version,
        "platform": platform.platform(),
        "documents": len(rows),
        "repeats": args.repeats,
        "baseline": "ztds_arc",
        "corpus_sha256": corpus_hashes,
        "warmup_runs": 1,
        "protection_metric": (
            "exact ground-truth plaintext "
            "occurrence absent from protected_text"
        ),
        "restoration_metric": (
            "restored text exactly equals "
            "original input text"
        ),
        "authorization_path": (
            "SignedARCGrant + "
            "SignedARCResponse + "
            "ARCClientVerifier.accept_and_rehydrate"
        ),
    }

    (
        args.output_dir
        / "manifest.json"
    ).write_text(
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    total_entities = sum(
        row["ground_truth_entities"]
        for row in trial_rows
        if row["repeat"] == 0
    )

    total_protected = sum(
        row["protected_entities"]
        for row in trial_rows
        if row["repeat"] == 0
    )

    exact_restores = sum(
        row["exact_restoration"]
        for row in trial_rows
    )

    print(
        "\n=== ZTDS+ARC RESTORATION SUMMARY ==="
    )

    print(
        f"protection="
        f"{total_protected}/{total_entities} "
        f"({total_protected/total_entities:.4f})"
    )

    print(
        f"exact_restoration="
        f"{exact_restores}/{len(trial_rows)} "
        f"({exact_restores/len(trial_rows):.4f})"
    )

    print(
        f"trial_rows={len(trial_rows)}"
    )
    print(
        f"entity_rows={len(entity_rows)}"
    )


if __name__ == "__main__":
    main()
