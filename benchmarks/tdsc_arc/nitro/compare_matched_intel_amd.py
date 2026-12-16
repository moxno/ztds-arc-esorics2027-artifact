#!/usr/bin/env python3

import csv
from pathlib import Path

BASE = Path("benchmarks/tdsc_arc/nitro/performance")

INTEL_LAT = BASE / "c6i_matched" / "arc_v1_matched_latency_summary.csv"
AMD_LAT = BASE / "c6a_matched" / "arc_v1_matched_latency_summary.csv"

INTEL_THR = BASE / "c6i_matched_throughput" / "arc_v1_matched_throughput_summary.csv"
AMD_THR = BASE / "c6a_matched_throughput" / "arc_v1_matched_throughput_summary.csv"

OUT_CSV = BASE / "intel_amd_arc_comparison.csv"
OUT_MD = BASE / "intel_amd_arc_comparison.md"


def read_by_size(path):
    with path.open(newline="", encoding="utf-8") as f:
        return {
            row["size"]: row
            for row in csv.DictReader(f)
        }


ilat = read_by_size(INTEL_LAT)
alat = read_by_size(AMD_LAT)
ithr = read_by_size(INTEL_THR)
athr = read_by_size(AMD_THR)

sizes = ["1KiB", "4KiB", "16KiB", "64KiB"]

rows = []

for size in sizes:
    il = ilat[size]
    al = alat[size]
    it = ithr[size]
    at = athr[size]

    intel_inc = float(il["incremental_mean_ms"])
    amd_inc = float(al["incremental_mean_ms"])

    intel_arc_ops = float(it["arc_ops_per_sec"])
    amd_arc_ops = float(at["arc_ops_per_sec"])

    row = {
        "size": size,

        "intel_baseline_mean_ms":
            float(il["baseline_mean_ms"]),
        "amd_baseline_mean_ms":
            float(al["baseline_mean_ms"]),

        "intel_arc_mean_ms":
            float(il["arc_mean_ms"]),
        "amd_arc_mean_ms":
            float(al["arc_mean_ms"]),

        "intel_incremental_ms":
            intel_inc,
        "amd_incremental_ms":
            amd_inc,

        "amd_vs_intel_incremental_pct":
            (amd_inc / intel_inc - 1.0) * 100.0,

        "intel_baseline_ops_per_sec":
            float(it["baseline_ops_per_sec"]),
        "amd_baseline_ops_per_sec":
            float(at["baseline_ops_per_sec"]),

        "intel_arc_ops_per_sec":
            intel_arc_ops,
        "amd_arc_ops_per_sec":
            amd_arc_ops,

        "amd_vs_intel_arc_ops_pct":
            (amd_arc_ops / intel_arc_ops - 1.0) * 100.0,

        "intel_throughput_reduction_pct":
            float(it["throughput_reduction_pct"]),
        "amd_throughput_reduction_pct":
            float(at["throughput_reduction_pct"]),
    }

    rows.append(row)


with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=list(rows[0].keys()),
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(rows)


lines = [
    "# Intel C6i vs AMD C6a — Matched ARC Replication",
    "",
    "| Payload | Intel ARC mean | AMD ARC mean | Intel ARC increment | AMD ARC increment | AMD vs Intel increment | Intel ARC ops/s | AMD ARC ops/s |",
    "|---|---:|---:|---:|---:|---:|---:|---:|",
]

for r in rows:
    lines.append(
        f'| {r["size"]} '
        f'| {r["intel_arc_mean_ms"]:.4f} ms '
        f'| {r["amd_arc_mean_ms"]:.4f} ms '
        f'| {r["intel_incremental_ms"]:.4f} ms '
        f'| {r["amd_incremental_ms"]:.4f} ms '
        f'| {r["amd_vs_intel_incremental_pct"]:+.1f}% '
        f'| {r["intel_arc_ops_per_sec"]:.1f} '
        f'| {r["amd_arc_ops_per_sec"]:.1f} |'
    )

OUT_MD.write_text(
    "\n".join(lines) + "\n",
    encoding="utf-8",
)

print("Intel vs AMD ARC comparison")
print("=" * 80)

for r in rows:
    print(
        f'{r["size"]:5} | '
        f'increment Intel {r["intel_incremental_ms"]:.4f} ms | '
        f'AMD {r["amd_incremental_ms"]:.4f} ms | '
        f'delta {r["amd_vs_intel_incremental_pct"]:+.1f}% | '
        f'ARC ops Intel {r["intel_arc_ops_per_sec"]:.1f} | '
        f'AMD {r["amd_arc_ops_per_sec"]:.1f}'
    )

print()
print("CSV:", OUT_CSV)
print("Markdown:", OUT_MD)
