from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import random
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota.run_corpus_benchmark import (
    classify_entity_occurrences,
)

BASELINES = [
    "no_protection",
    "fixed_redaction",
    "casper_default",
    "has_label",
    "ztds_arc",
]

SEED = 20261018


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def git_output(*args: str) -> str:
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()


def load_corpus(root: Path):
    rows = []
    hashes = {}

    for path in sorted(root.glob("*_detector_eval.json")):
        data = json.loads(path.read_text())
        hashes[str(path)] = sha256_file(path)
        rows.extend(data)

    return rows, hashes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--corpus-root",
        type=Path,
        default=Path(
            "benchmarks/week4/ground_truth_v2"
        ),
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=5,
    )
    args = parser.parse_args()

    args.output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    corpus, corpus_hashes = load_corpus(
        args.corpus_root
    )

    adapters = {}

    print("Initializing baselines...")

    for name in BASELINES:
        print(f"  {name}")
        adapters[name] = build_baseline(name)

    # Exactly one unrecorded warm-up per configuration.
    warm_text = corpus[0]["text"]

    print("\nWarm-up...")

    for name in BASELINES:
        result = adapters[name].protect(warm_text)

        if name == "ztds_arc":
            restored = adapters[name].restore(
                result.protected_text,
                result.state,
            )
            assert restored == warm_text

    rng = random.Random(SEED)

    trial_rows = []
    entity_rows = []

    print(
        f"\nRunning {len(corpus)} documents "
        f"x {args.repeats} repeats "
        f"x {len(BASELINES)} configurations..."
    )

    for repeat in range(args.repeats):
        print(f"Repeat {repeat + 1}/{args.repeats}")

        for document_index, row in enumerate(corpus):
            text = row["text"]

            order = BASELINES.copy()
            rng.shuffle(order)

            for order_position, name in enumerate(order):
                adapter = adapters[name]

                start_ns = time.perf_counter_ns()

                result = adapter.protect(text)

                protect_wall_ms = (
                    time.perf_counter_ns()
                    - start_ns
                ) / 1_000_000.0

                outcomes = classify_entity_occurrences(
                    row["entities"],
                    result.protected_text,
                )

                protected_count = sum(
                    item["protected"]
                    for item in outcomes
                )

                leaked_count = sum(
                    item["leaked"]
                    for item in outcomes
                )

                restore_wall_ms = ""
                exact_restoration = ""
                end_to_end_ms = protect_wall_ms

                if name == "ztds_arc":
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

                    end_to_end_ms = (
                        protect_wall_ms
                        + restore_wall_ms
                    )

                trial_rows.append(
                    {
                        "document_id": row["id"],
                        "corpus": row["corpus"],
                        "repeat": repeat,
                        "document_index": document_index,
                        "baseline": name,
                        "order_position": order_position,
                        "ground_truth_entities": len(outcomes),
                        "protected_entities": protected_count,
                        "leaked_entities": leaked_count,
                        "protection_rate": (
                            protected_count / len(outcomes)
                            if outcomes else 1.0
                        ),
                        "native_detected_entities": len(
                            result.detected_entities
                        ),
                        "protect_processing_ms": (
                            result.processing_ms
                        ),
                        "protect_wall_ms": protect_wall_ms,
                        "restore_wall_ms": restore_wall_ms,
                        "end_to_end_ms": end_to_end_ms,
                        "exact_restoration": exact_restoration,
                    }
                )

                if repeat == 0:
                    for outcome in outcomes:
                        entity_rows.append(
                            {
                                "document_id": row["id"],
                                "corpus": row["corpus"],
                                "baseline": name,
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

    def write_csv(path, rows):
        with path.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as f:
            writer = csv.DictWriter(
                f,
                fieldnames=list(rows[0]),
            )
            writer.writeheader()
            writer.writerows(rows)

    write_csv(
        args.output_dir / "trials.csv",
        trial_rows,
    )

    write_csv(
        args.output_dir / "entity_outcomes.csv",
        entity_rows,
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
        "documents": len(corpus),
        "repeats": args.repeats,
        "baselines": BASELINES,
        "randomized_order": True,
        "random_seed": SEED,
        "warmups_per_baseline": 1,
        "corpus_sha256": corpus_hashes,
        "protection_metric": (
            "exact ground-truth plaintext occurrence "
            "absent from protected payload"
        ),
        "ztds_restoration_metric": (
            "ARC-authorized restored text exactly equals "
            "original input"
        ),
    }

    (
        args.output_dir / "manifest.json"
    ).write_text(
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    print("\n=== MATCHED SESSION SUMMARY ===")

    for name in BASELINES:
        first = [
            r for r in trial_rows
            if r["baseline"] == name
            and r["repeat"] == 0
        ]

        protected = sum(
            r["protected_entities"]
            for r in first
        )

        total = sum(
            r["ground_truth_entities"]
            for r in first
        )

        timings = sorted(
            float(r["protect_wall_ms"])
            for r in trial_rows
            if r["baseline"] == name
        )

        median = timings[len(timings) // 2]

        print(
            f"{name:18s} "
            f"protection={protected}/{total} "
            f"({protected/total:.4f}) "
            f"median_protect_ms={median:.6f}"
        )

    ztds = [
        r for r in trial_rows
        if r["baseline"] == "ztds_arc"
    ]

    exact = sum(
        r["exact_restoration"] is True
        for r in ztds
    )

    restore = sorted(
        float(r["restore_wall_ms"])
        for r in ztds
    )

    e2e = sorted(
        float(r["end_to_end_ms"])
        for r in ztds
    )

    print(
        f"\nZTDS exact restoration="
        f"{exact}/{len(ztds)}"
    )

    print(
        "ZTDS median restore ms="
        f"{restore[len(restore)//2]:.6f}"
    )

    print(
        "ZTDS median end-to-end ms="
        f"{e2e[len(e2e)//2]:.6f}"
    )

    print(
        f"\ntrial_rows={len(trial_rows)}"
    )

    print(
        f"entity_rows={len(entity_rows)}"
    )


if __name__ == "__main__":
    main()
