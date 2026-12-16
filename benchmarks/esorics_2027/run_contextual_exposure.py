#!/usr/bin/env python3
"""
ESORICS 2027 Residual Contextual Quasi-Identifier Exposure Study (TAB / ECHR).

Evaluates GDPR Art. 4(5) & NIST SP 800-188 risk boundary quantitatively on
254 real ECHR court rulings:
  Even after direct-identifier sanitization, how many QUASI-identifiers
  (DATETIME, LOC, ORG, DEM, CODE, QUANTITY, MISC, QUASI-PERSON) persist?
Measures residual quasi-identifier density per document and per category
across: no_protection, fixed_redaction, casper_ner_pseudo, presidio_full,
ztds_arc, ztds_arc_hybrid.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.esorics_2027.run_tab_external_benchmark import load_tab_documents, score_mentions
from benchmarks.tdsc_sota.run_baselines import build_baseline

BASELINES = [
    "no_protection",
    "fixed_redaction",
    "casper_ner_pseudo",
    "presidio_full",
    "ztds_arc",
    "ztds_arc_hybrid",
]


def main() -> None:
    out_dir = Path("benchmarks/esorics_2027/results")
    out_dir.mkdir(parents=True, exist_ok=True)
    docs, _ = load_tab_documents(Path("/tmp/tab_echr_cache"))

    summary: dict[str, Any] = {}
    print(f"--- [TAB Contextual Exposure] Measuring Residual QUASI-Identifiers Across {len(docs)} ECHR Documents ---")

    for name in BASELINES:
        adapter = build_baseline(name)
        direct_tot = direct_prot = 0
        quasi_tot = quasi_leaked = 0
        docs_with_residual_quasi = 0
        type_quasi_tot: Counter = Counter()
        type_quasi_leaked: Counter = Counter()

        for doc in docs:
            res = adapter.protect(doc["text"])
            # Direct identifiers from raw TAB annotations
            first_ann = None
            raw_path = Path("/tmp/tab_echr_cache") / doc["split"]
            # Use pre-parsed all_masked separated by id_type
            direct_ents = [m for m in doc["all_masked"] if m["id_type"] == "DIRECT"]
            quasi_ents = [m for m in doc["all_masked"] if m["id_type"] == "QUASI"]

            dp, dt = score_mentions(direct_ents, res.protected_text)
            qp, qt = score_mentions(quasi_ents, res.protected_text)
            direct_prot += dp
            direct_tot += dt
            quasi_tot += qt
            q_leak_doc = qt - qp
            quasi_leaked += q_leak_doc
            if q_leak_doc > 0:
                docs_with_residual_quasi += 1

            by_t: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for q in quasi_ents:
                by_t[q["type"]].append(q)
            for et, qlist in by_t.items():
                ep, etot = score_mentions(qlist, res.protected_text)
                type_quasi_tot[et] += etot
                type_quasi_leaked[et] += (etot - ep)

        summary[name] = {
            "baseline": name,
            "documents": len(docs),
            "direct_protection_rate": round(direct_prot / direct_tot, 4) if direct_tot else 0.0,
            "quasi_total": quasi_tot,
            "quasi_leaked_residual": quasi_leaked,
            "quasi_residual_rate": round(quasi_leaked / quasi_tot, 4) if quasi_tot else 0.0,
            "mean_residual_quasi_per_doc": round(quasi_leaked / len(docs), 2),
            "pct_docs_with_residual_quasi": round(docs_with_residual_quasi / len(docs), 4),
            "per_type_quasi_residual_rate": {
                k: round(type_quasi_leaked[k] / type_quasi_tot[k], 4) for k in sorted(type_quasi_tot)
            },
        }
        r = summary[name]
        print(
            f"  {name:18s} | DirectProt={r['direct_protection_rate']*100:5.2f}% "
            f"| ResidualQUASI={r['quasi_residual_rate']*100:5.2f}% "
            f"| MeanQUASI/Doc={r['mean_residual_quasi_per_doc']:5.2f}"
        )

    out_file = out_dir / "contextual_exposure_summary.json"
    out_file.write_text(
        json.dumps(
            {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "documents": len(docs),
                "summary": summary,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Saved -> {out_file}")


if __name__ == "__main__":
    main()
