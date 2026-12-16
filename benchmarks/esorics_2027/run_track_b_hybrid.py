#!/usr/bin/env python3
"""
ESORICS 2027 Track B Utility Comparison: ZTDS-DFA vs ZTDS-Hybrid vs Baselines (300 Docs).
Runs ZTDSARCHybridAdapter through the identical Track B deterministic classification,
QA Token F1/EM, ROUGE-L, and ARC restoration harness as run_track_b_utility.py.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota import run_track_b_utility as tb


def eval_adapter(name: str, rows: list[dict[str, Any]], refs: dict[str, Any]) -> dict[str, Any]:
    adapter = build_baseline(name)
    cls_ok = qa_pre_f1 = qa_post_f1 = qa_em = r1 = r2 = rl = ent_hits = ent_tot = 0
    n = len(rows)
    qa_pre_list, qa_post_list, r1_list, r2_list, rl_list = [], [], [], [], []

    for row in rows:
        doc_id = row["id"]
        txt = row["text"]
        c = row["corpus"]

        prot_cls = adapter.protect(txt)
        if classify_document_safe(prot_cls.protected_text, c) == refs["cls"][doc_id]:
            cls_ok += 1

        prot_qa = adapter.protect(txt) if name in ("ztds_arc", "ztds_arc_hybrid") else prot_cls
        qa_raw = tb.generate_qa_response(prot_qa.protected_text, c)
        qa_restored = adapter.restore(qa_raw, prot_qa.state)
        qa_pre_list.append(tb.token_f1(qa_raw, refs["qa"][doc_id]))
        qa_post_list.append(tb.token_f1(qa_restored, refs["qa"][doc_id]))
        if qa_restored == refs["qa"][doc_id]:
            qa_em += 1

        prot_sum = adapter.protect(txt) if name in ("ztds_arc", "ztds_arc_hybrid") else prot_cls
        sum_raw = tb.generate_summary_response(prot_sum.protected_text, c)
        sum_restored = adapter.restore(sum_raw, prot_sum.state)
        r1_list.append(tb.rouge_n(sum_restored, refs["sum"][doc_id], 1))
        r2_list.append(tb.rouge_n(sum_restored, refs["sum"][doc_id], 2))
        rl_list.append(tb.rouge_l(sum_restored, refs["sum"][doc_id]))

        for ent in row["entities"]:
            ent_tot += 1
            if str(ent["value"]) in sum_restored:
                ent_hits += 1

    return {
        "baseline": name,
        "cls_acc": round(cls_ok / n, 4),
        "qa_pre_f1": round(sum(qa_pre_list) / n, 4),
        "qa_post_f1": round(sum(qa_post_list) / n, 4),
        "qa_em": round(qa_em / n, 4),
        "rouge_1": round(sum(r1_list) / n, 4),
        "rouge_2": round(sum(r2_list) / n, 4),
        "rouge_l": round(sum(rl_list) / n, 4),
        "entity_restore_rate": round(ent_hits / ent_tot, 4) if ent_tot else 0.0,
    }


def classify_document_safe(txt: str, c: str) -> str:
    return tb.classify_document(txt, c)


def main() -> None:
    out_dir = Path("benchmarks/esorics_2027/results")
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for p in sorted(Path("benchmarks/week4/ground_truth_v2").glob("*_detector_eval.json")):
        rows.extend(json.loads(p.read_text(encoding="utf-8")))

    refs = {"cls": {}, "qa": {}, "sum": {}}
    for row in rows:
        did, txt, c = row["id"], row["text"], row["corpus"]
        refs["cls"][did] = tb.classify_document(txt, c)
        refs["qa"][did] = tb.generate_qa_response(txt, c)
        refs["sum"][did] = tb.generate_summary_response(txt, c)

    out = {}
    for name in ["ztds_arc", "ztds_arc_hybrid", "casper_ner_pseudo", "presidio_full"]:
        m = eval_adapter(name, rows, refs)
        out[name] = m
        print(
            f"  {name:18s} | Cls={m['cls_acc']*100:6.2f}% | QA_Post_F1={m['qa_post_f1']:.4f} "
            f"| QA_EM={m['qa_em']*100:6.2f}% | R-L={m['rouge_l']:.4f} | Rest={m['entity_restore_rate']*100:6.2f}%"
        )

    out_file = out_dir / "track_b_hybrid_summary.json"
    out_file.write_text(
        json.dumps(
            {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "documents": len(rows),
                "results": out,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Saved -> {out_file}")


if __name__ == "__main__":
    main()
