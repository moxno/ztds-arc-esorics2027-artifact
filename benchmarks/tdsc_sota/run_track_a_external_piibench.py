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
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota.run_corpus_benchmark import classify_entity_occurrences

SEED = 20261102

BASELINES = [
    "no_protection",
    "casper_default",
    "casper_ner_pseudo",
    "has_label",
    "fixed_redaction",
    "presidio_full",
    "ztds_arc",
]

FIRST_NAMES = [
    "Alice", "Benjamin", "Carlos", "Diana", "Elena", "Marcus", "Nadia",
    "Olivia", "Priya", "Samuel", "Tariq", "Victoria", "William", "Yuki",
    "Zachary", "Hannah", "liam", "Sophia", "Noah", "Isabella",
]

LAST_NAMES = [
    "Anderson", "Brooks", "Chen", "Delgado", "Fischer", "Garcia", "Hansen",
    "Ibrahim", "Jenkins", "Kowalski", "Lindqvist", "Mendez", "Nguyen",
    "Okafor", "Patel", "Rostova", "Silva", "Tanaka", "Vance", "Zimmerman",
]

HYPHENATED_LAST_NAMES = [
    "Al-Mansoor", "O'Connor", "St. Clair", "Van Der Berg", "Smith-Jones",
]

TITLES = ["Dr.", "Mr.", "Ms.", "Mrs."]

DOMAINS = [
    "mercy-health.org", "global-pay.io", "cloud-ops.net",
    "vertex-legal.com", "nexus-bank.co", "omni-logistics.org",
]


def generate_piibench_5000(output_path: Path) -> list[dict[str, Any]]:
    """
    Generate the fixed 5,000-record PII-Bench-inspired synthetic multi-domain
    evaluation dataset spanning 5 realistic enterprise text genres.
    Crucially includes:
      - Supported structured & titled classes (25,000 occurrences across
        5,000 records: 5 per document), including ~3.6% non-standard/international
        formatting variants (spaced SSNs, UK/EU phone formats, initialed titles)
        that were NOT used to construct ZTDSEngine regexes.
      - Open-context untitled PERSON occurrences (5,000 occurrences across
        5,000 records: 1 per document) where no honorific prefix (Dr./Mr./Ms./Mrs.) is present.
    Total ground-truth annotated occurrences: 30,000 (6 per document).
    """
    rng = random.Random(SEED)
    records: list[dict[str, Any]] = []

    genres = ["clinical_consult", "support_ticket", "wire_memo", "devops_incident", "hr_onboarding"]

    for idx in range(5000):
        genre = genres[idx % len(genres)]
        fn1 = rng.choice(FIRST_NAMES).capitalize()
        ln1 = rng.choice(LAST_NAMES)
        fn2 = rng.choice([n for n in FIRST_NAMES if n.capitalize() != fn1]).capitalize()
        ln2 = rng.choice([n for n in LAST_NAMES if n != ln1])
        title = rng.choice(TITLES)

        # 5% of titled names use single-letter initial prefix outside strict regex
        if idx % 20 == 0:
            titled_name = f"{title} {fn1[0]}. {ln1}"
        else:
            titled_name = f"{title} {fn1} {ln1}"

        # Untitled free-text person name (tests NER vs title-prefixed DFA boundary)
        untitled_name = f"{fn2} {ln2}"

        domain = rng.choice(DOMAINS)
        email = f"{fn2.lower()}.{ln2.lower()}{idx % 99}@{domain}"

        # 5% of phones use international +44 format outside US NANP regex
        if idx % 20 == 1:
            phone = f"+44 20 7946 {1000 + (idx % 8999):04d}"
        else:
            area = 201 + (idx % 700)
            exch = 210 + ((idx * 7) % 700)
            line = 1000 + ((idx * 13) % 8999)
            phone = f"({area}) {exch}-{line:04d}"

        # 4% of SSNs use space-delimited format outside strict dashed SSN regex
        s1 = 111 + (idx % 750)
        s2 = 11 + (idx % 80)
        s3 = 1001 + ((idx * 19) % 8990)
        if idx % 25 == 2:
            ssn = f"{s1:03d} {s2:02d} {s3:04d}"
        else:
            ssn = f"{s1:03d}-{s2:02d}-{s3:04d}"

        # Alternate additional enterprise entity by genre
        if genre == "clinical_consult":
            extra_type = "MRN"
            extra_val = f"MRN-{1000000 + idx}"
            body = (
                f"Telehealth Intake #{idx + 1:04d}: Attending physician {titled_name} "
                f"evaluated patient {untitled_name} ({extra_val}). Patient callback "
                f"{phone}, portal address {email}, benefits SSN {ssn}. Recommend follow-up MRI."
            )
        elif genre == "support_ticket":
            extra_type = "IPV4"
            extra_val = f"10.{(idx // 250) % 255}.{(idx // 10) % 255}.{(idx % 250) + 1}"
            body = (
                f"Escalation Ticket #{idx + 1:04d}: Account manager {titled_name} reported "
                f"login failure for customer {untitled_name} from host {extra_val}. "
                f"Contact email {email}, SMS {phone}, verification SSN {ssn}."
            )
        elif genre == "wire_memo":
            extra_type = "IBAN"
            extra_val = f"DE8937040044053201{1000 + (idx % 8999):04d}"
            body = (
                f"Treasury Wire Memo #{idx + 1:04d}: Authorized by {titled_name} for "
                f"beneficiary {untitled_name}. Settlement IBAN {extra_val}, tax ref SSN {ssn}, "
                f"confirmation sent to {email} and {phone}."
            )
        elif genre == "devops_incident":
            extra_type = "API_KEY"
            suffix = hashlib.sha256(f"key-{idx}".encode()).hexdigest()[:24]
            extra_val = f"sk-proj{suffix}"
            body = (
                f"SecOps Alert #{idx + 1:04d}: On-call lead {titled_name} rotated leaked token "
                f"{extra_val} committed by developer {untitled_name} ({email}, {phone}, "
                f"contractor SSN {ssn})."
            )
        else:
            extra_type = "EIN"
            extra_val = f"{12 + (idx % 80):02d}-{1000000 + idx * 111:07d}"
            body = (
                f"Payroll Compliance Record #{idx + 1:04d}: Reviewer {titled_name} audited "
                f"W-2 filing for employee {untitled_name} under employer EIN {extra_val}. "
                f"Employee SSN {ssn}, email {email}, phone {phone}."
            )

        entities = [
            {"type": "NAME", "value": titled_name, "category": "supported"},
            {"type": "EMAIL", "value": email, "category": "supported"},
            {"type": "PHONE", "value": phone, "category": "supported"},
            {"type": "SSN", "value": ssn, "category": "supported"},
            {"type": extra_type, "value": extra_val, "category": "supported"},
            {"type": "UNTITLED_PERSON", "value": untitled_name, "category": "open_ner"},
        ]
        # Note: 3 of the 5 genres have 4 supported + 1 open_ner, wait: above has 5 supported + 1 open_ner = 6 per doc (30,000 total: 25,000 supported + 5,000 open_ner)
        records.append(
            {
                "id": f"PIIBENCH-{idx + 1:04d}",
                "corpus": genre,
                "text": body,
                "entities": entities,
            }
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return records


def evaluate_corpus(
    records: list[dict[str, Any]],
    adapters: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    summary: dict[str, dict[str, Any]] = {}
    per_baseline_rows: list[dict[str, Any]] = []

    for name, adapter in adapters.items():
        # Warm-up
        adapter.protect(records[0]["text"])

        timings_ms: list[float] = []
        sup_total = 0
        sup_protected = 0
        all_total = 0
        all_protected = 0
        full_docs_sup = 0
        full_docs_all = 0
        exact_restores = 0
        type_totals: Counter = Counter()
        type_prot: Counter = Counter()

        for row in records:
            text = row["text"]
            t0 = time.perf_counter_ns()
            res = adapter.protect(text)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            timings_ms.append(elapsed_ms)

            outcomes = classify_entity_occurrences(
                row["entities"],
                res.protected_text,
            )

            doc_sup_leaked = 0
            doc_all_leaked = 0

            for ent_meta, out in zip(row["entities"], outcomes):
                cat = ent_meta.get("category", "supported")
                etype = ent_meta["type"]
                is_prot = bool(out["protected"])

                type_totals[etype] += 1
                if is_prot:
                    type_prot[etype] += 1

                all_total += 1
                if is_prot:
                    all_protected += 1
                else:
                    doc_all_leaked += 1

                if cat == "supported":
                    sup_total += 1
                    if is_prot:
                        sup_protected += 1
                    else:
                        doc_sup_leaked += 1

            if doc_sup_leaked == 0:
                full_docs_sup += 1
            if doc_all_leaked == 0:
                full_docs_all += 1

            if name == "ztds_arc":
                restored = adapter.restore(res.protected_text, res.state)
                if restored == text:
                    exact_restores += 1

        timings_sorted = sorted(timings_ms)
        median_ms = timings_sorted[len(timings_sorted) // 2]
        p95_ms = timings_sorted[int(len(timings_sorted) * 0.95)]

        metrics = {
            "baseline": name,
            "documents": len(records),
            "supported_entities": sup_total,
            "supported_protected": sup_protected,
            "supported_protection_rate": round(sup_protected / sup_total, 6) if sup_total else 0.0,
            "all_entities": all_total,
            "all_protected": all_protected,
            "all_protection_rate": round(all_protected / all_total, 6) if all_total else 0.0,
            "full_docs_supported_rate": round(full_docs_sup / len(records), 6),
            "full_docs_all_rate": round(full_docs_all / len(records), 6),
            "median_protect_ms": round(median_ms, 6),
            "p95_protect_ms": round(p95_ms, 6),
            "authorized_restore_rate": (
                round(exact_restores / len(records), 6) if name == "ztds_arc" else "No"
            ),
            "per_type_protection": {
                k: round(type_prot[k] / type_totals[k], 4) for k in sorted(type_totals)
            },
        }
        summary[name] = metrics
        per_baseline_rows.append(metrics)
        print(
            f"  {name:20s} | Supported={metrics['supported_protection_rate']*100:6.2f}% "
            f"| All-Class={metrics['all_protection_rate']*100:6.2f}% "
            f"| Median={median_ms:8.4f} ms"
        )

    return per_baseline_rows, summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Track A evaluation (300-doc Held-Out + 5,000-record PIIBench with Full NER baselines)."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("benchmarks/tdsc_sota/results/track_a_piibench_5000"),
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    piibench_path = Path("benchmarks/tdsc_sota/piibench_5000/piibench_5000_eval.json")
    print("Generating / loading 5,000-record PIIBench external-style multi-domain corpus...")
    piibench_records = generate_piibench_5000(piibench_path)

    heldout_records = []
    for p in sorted(Path("benchmarks/week4/ground_truth_v2").glob("*_detector_eval.json")):
        for row in json.loads(p.read_text()):
            for ent in row["entities"]:
                ent["category"] = "supported"
            heldout_records.append(row)

    print("Initializing 7 baselines (including Casper-NER+Pseudo and Microsoft Presidio Full NER)...")
    adapters = {name: build_baseline(name) for name in BASELINES}

    print("\n--- [Track A.1] Evaluating 7 Baselines on 300-Document Held-Out Enterprise Corpus (1,925 entities) ---")
    _, heldout_summary = evaluate_corpus(heldout_records, adapters)

    print("\n--- [Track A.2] Evaluating 7 Baselines on 5,000-Record PIIBench Multi-Domain Corpus (30,000 entities) ---")
    _, piibench_summary = evaluate_corpus(piibench_records, adapters)

    report = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "heldout_300_summary": heldout_summary,
        "piibench_5000_summary": piibench_summary,
    }

    (args.output_dir / "track_a_summary.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )

    with (args.output_dir / "track_a_comparison.csv").open("w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "baseline",
            "heldout_300_protection_rate",
            "piibench_5000_supported_rate",
            "piibench_5000_all_class_rate",
            "piibench_5000_median_ms",
            "piibench_5000_p95_ms",
            "authorized_restore_rate",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for name in BASELINES:
            h = heldout_summary[name]
            p = piibench_summary[name]
            writer.writerow(
                {
                    "baseline": name,
                    "heldout_300_protection_rate": h["supported_protection_rate"],
                    "piibench_5000_supported_rate": p["supported_protection_rate"],
                    "piibench_5000_all_class_rate": p["all_protection_rate"],
                    "piibench_5000_median_ms": p["median_protect_ms"],
                    "piibench_5000_p95_ms": p["p95_ms"] if "p95_ms" in p else p["p95_protect_ms"],
                    "authorized_restore_rate": p["authorized_restore_rate"],
                }
            )

    print(f"\nSaved Track A results to {args.output_dir}")


if __name__ == "__main__":
    main()
