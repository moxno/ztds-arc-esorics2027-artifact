#!/usr/bin/env python3
"""
ESORICS 2027 External Real-World Public Benchmark (TAB / ECHR) + PIIBench-5000 Hybrid Ablation.

1. Evaluates 8 configurations across 254 real European Court of Human Rights rulings
   from the Text Anonymization Benchmark (TAB, Pilan et al., 2022; MIT License):
   - echr_test.json (127 docs) + echr_dev.json (127 docs) = 254 documents
   - Reports Direct-PERSON recall, Total-PERSON (Direct+Quasi) recall, All-Masked
     Entity recall, Median/p95 Latency, and ARC-authorized restoration rate.
2. Runs ZTDSARCHybridAdapter on the frozen 5,000-document PIIBench-5000 corpus
   and merges with the verified Track A baseline results to complete the Pareto curve.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota.run_corpus_benchmark import classify_entity_occurrences

TAB_URLS = {
    "echr_test.json": "https://raw.githubusercontent.com/NorskRegnesentral/text-anonymization-benchmark/master/echr_test.json",
    "echr_dev.json": "https://raw.githubusercontent.com/NorskRegnesentral/text-anonymization-benchmark/master/echr_dev.json",
}

ALL_BASELINES = [
    "no_protection",
    "casper_default",
    "has_label",
    "fixed_redaction",
    "casper_ner_pseudo",
    "presidio_full",
    "ztds_arc",
    "ztds_arc_hybrid",
]


def load_tab_documents(cache_dir: Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    docs: list[dict[str, Any]] = []
    sha_map: dict[str, str] = {}

    for fname, url in TAB_URLS.items():
        tmp_path = Path("/tmp") / fname
        local_path = cache_dir / fname
        if local_path.exists():
            raw_bytes = local_path.read_bytes()
        elif tmp_path.exists():
            raw_bytes = tmp_path.read_bytes()
            local_path.write_bytes(raw_bytes)
        else:
            with urllib.request.urlopen(url, timeout=30) as resp:
                raw_bytes = resp.read()
            local_path.write_bytes(raw_bytes)

        sha_map[fname] = hashlib.sha256(raw_bytes).hexdigest()
        parsed = json.loads(raw_bytes.decode("utf-8"))
        for item in parsed:
            first_ann = next(iter(item["annotations"].values()))
            mentions = first_ann.get("entity_mentions", [])
            direct_person = [
                {"type": "PERSON", "value": m["span_text"]}
                for m in mentions
                if m.get("identifier_type") == "DIRECT" and m.get("entity_type") == "PERSON"
            ]
            all_person = [
                {"type": "PERSON", "value": m["span_text"]}
                for m in mentions
                if m.get("identifier_type") in ("DIRECT", "QUASI") and m.get("entity_type") == "PERSON"
            ]
            all_masked = [
                {"type": m["entity_type"], "value": m["span_text"], "id_type": m["identifier_type"]}
                for m in mentions
                if m.get("identifier_type") in ("DIRECT", "QUASI")
            ]
            docs.append({
                "split": fname,
                "doc_id": item["doc_id"],
                "text": item["text"],
                "direct_person": direct_person,
                "all_person": all_person,
                "all_masked": all_masked,
            })

    return docs, sha_map


def score_mentions(entities: list[dict[str, Any]], protected_text: str) -> tuple[int, int]:
    if not entities:
        return 0, 0
    outcomes = classify_entity_occurrences(entities, protected_text)
    prot = sum(1 for o in outcomes if o["protected"])
    return prot, len(entities)


def evaluate_tab(docs: list[dict[str, Any]]) -> dict[str, Any]:
    adapters = {name: build_baseline(name) for name in ALL_BASELINES}
    results: dict[str, Any] = {}

    print(f"--- [TAB / ECHR External Benchmark] Evaluating {len(ALL_BASELINES)} configurations on {len(docs)} real court rulings ---")
    for name in ALL_BASELINES:
        adapter = adapters[name]
        # Warmup
        adapter.protect(docs[0]["text"][:2000])

        timings: list[float] = []
        dp_prot = dp_tot = 0
        ap_prot = ap_tot = 0
        am_prot = am_tot = 0
        restore_ok = 0

        for doc in docs:
            t0 = time.perf_counter_ns()
            res = adapter.protect(doc["text"])
            timings.append((time.perf_counter_ns() - t0) / 1_000_000.0)

            p1, t1 = score_mentions(doc["direct_person"], res.protected_text)
            p2, t2 = score_mentions(doc["all_person"], res.protected_text)
            p3, t3 = score_mentions(doc["all_masked"], res.protected_text)
            dp_prot += p1; dp_tot += t1
            ap_prot += p2; ap_tot += t2
            am_prot += p3; am_tot += t3

            if name in ("ztds_arc", "ztds_arc_hybrid"):
                restored = adapter.restore(res.protected_text, res.state)
                if restored == doc["text"]:
                    restore_ok += 1

        ts = sorted(timings)
        med = ts[len(ts) // 2]
        p95 = ts[int(len(ts) * 0.95)]
        results[name] = {
            "baseline": name,
            "documents": len(docs),
            "direct_person_protected": dp_prot,
            "direct_person_total": dp_tot,
            "direct_person_recall": round(dp_prot / dp_tot, 4) if dp_tot else 0.0,
            "all_person_protected": ap_prot,
            "all_person_total": ap_tot,
            "all_person_recall": round(ap_prot / ap_tot, 4) if ap_tot else 0.0,
            "all_masked_protected": am_prot,
            "all_masked_total": am_tot,
            "all_masked_recall": round(am_prot / am_tot, 4) if am_tot else 0.0,
            "median_ms": round(med, 3),
            "p95_ms": round(p95, 3),
            "arc_restore_rate": round(restore_ok / len(docs), 4) if name in ("ztds_arc", "ztds_arc_hybrid") else "No",
        }
        r = results[name]
        print(
            f"  {name:18s} | Direct-PERSON={r['direct_person_recall']*100:6.2f}% "
            f"| All-PERSON={r['all_person_recall']*100:6.2f}% "
            f"| All-Masked={r['all_masked_recall']*100:6.2f}% "
            f"| Med={med:6.2f}ms"
        )
    return results


def evaluate_piibench_hybrid(piibench_path: Path) -> dict[str, Any]:
    print("\n--- [PIIBench-5000 Pareto Ablation] Evaluating ZTDS+ARC (Hybrid) on frozen 5,000 docs (30,000 entities) ---")
    records = json.loads(piibench_path.read_text(encoding="utf-8"))
    adapter = build_baseline("ztds_arc_hybrid")
    adapter.protect(records[0]["text"])

    timings: list[float] = []
    sup_prot = sup_tot = all_prot = all_tot = full_sup = full_all = restore_ok = 0
    per_type_tot: Counter = Counter()
    per_type_prot: Counter = Counter()

    for row in records:
        txt = row["text"]
        t0 = time.perf_counter_ns()
        res = adapter.protect(txt)
        timings.append((time.perf_counter_ns() - t0) / 1_000_000.0)

        outcomes = classify_entity_occurrences(row["entities"], res.protected_text)
        d_sup_leak = d_all_leak = 0
        for meta, out in zip(row["entities"], outcomes):
            cat = meta.get("category", "supported")
            et = meta["type"]
            ok = bool(out["protected"])
            per_type_tot[et] += 1
            if ok:
                per_type_prot[et] += 1
            all_tot += 1
            if ok:
                all_prot += 1
            else:
                d_all_leak += 1
            if cat == "supported":
                sup_tot += 1
                if ok:
                    sup_prot += 1
                else:
                    d_sup_leak += 1
        if d_sup_leak == 0:
            full_sup += 1
        if d_all_leak == 0:
            full_all += 1

        # Spot-check ARC restore on every record (fast Ed25519)
        restored = adapter.restore(res.protected_text, res.state)
        if restored == txt:
            restore_ok += 1

    ts = sorted(timings)
    med = ts[len(ts) // 2]
    p95 = ts[int(len(ts) * 0.95)]
    metrics = {
        "baseline": "ztds_arc_hybrid",
        "documents": len(records),
        "supported_entities": sup_tot,
        "supported_protected": sup_prot,
        "supported_protection_rate": round(sup_prot / sup_tot, 6) if sup_tot else 0.0,
        "all_entities": all_tot,
        "all_protected": all_prot,
        "all_protection_rate": round(all_prot / all_tot, 6) if all_tot else 0.0,
        "full_docs_supported_rate": round(full_sup / len(records), 6),
        "full_docs_all_rate": round(full_all / len(records), 6),
        "median_protect_ms": round(med, 4),
        "p95_protect_ms": round(p95, 4),
        "authorized_restore_rate": round(restore_ok / len(records), 6),
        "per_type_protection": {
            k: round(per_type_prot[k] / per_type_tot[k], 4) for k in sorted(per_type_tot)
        },
    }
    print(
        f"  ztds_arc_hybrid      | Supported={metrics['supported_protection_rate']*100:6.2f}% "
        f"| All-Class={metrics['all_protection_rate']*100:6.2f}% "
        f"| Median={med:6.3f}ms | Restore={restore_ok}/{len(records)}"
    )
    return metrics


def main() -> None:
    out_dir = Path("benchmarks/esorics_2027/results")
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = Path("/tmp/tab_echr_cache")

    docs, sha_map = load_tab_documents(cache_dir)
    tab_results = evaluate_tab(docs)
    (out_dir / "tab_benchmark_summary.json").write_text(
        json.dumps(
            {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "dataset": "Text Anonymization Benchmark (TAB, ECHR dev+test)",
                "source_urls": TAB_URLS,
                "source_sha256": sha_map,
                "documents": len(docs),
                "results": tab_results,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    piibench_path = Path("benchmarks/tdsc_sota/piibench_5000/piibench_5000_eval.json")
    hybrid_metrics = evaluate_piibench_hybrid(piibench_path)
    (out_dir / "piibench_hybrid_summary.json").write_text(
        json.dumps(
            {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "corpus": str(piibench_path),
                "ztds_arc_hybrid": hybrid_metrics,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Saved TAB & PIIBench-Hybrid summaries -> {out_dir}")


if __name__ == "__main__":
    main()
