from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline

BASELINES = [
    "no_protection",
    "casper_default",
    "casper_ner_pseudo",
    "has_label",
    "fixed_redaction",
    "presidio_full",
    "ztds_arc",
]

WORD_RE = re.compile(r"[A-Za-z0-9_@.-]+")


def tokenize_words(text: str) -> list[str]:
    return [t.lower() for t in WORD_RE.findall(text)]


def token_f1(pred: str, ref: str) -> float:
    p_toks = tokenize_words(pred)
    r_toks = tokenize_words(ref)
    if not p_toks and not r_toks:
        return 1.0
    if not p_toks or not r_toks:
        return 0.0
    common = Counter(p_toks) & Counter(r_toks)
    num_same = sum(common.values())
    if num_same == 0:
        return 0.0
    precision = num_same / len(p_toks)
    recall = num_same / len(r_toks)
    return 2 * precision * recall / (precision + recall)


def ngrams(tokens: list[str], n: int) -> Counter:
    if len(tokens) < n:
        return Counter()
    return Counter(tuple(tokens[i:i + n]) for i in range(len(tokens) - n + 1))


def rouge_n(pred: str, ref: str, n: int) -> float:
    p_toks = tokenize_words(pred)
    r_toks = tokenize_words(ref)
    p_ng = ngrams(p_toks, n)
    r_ng = ngrams(r_toks, n)
    if not p_ng or not r_ng:
        return 0.0
    overlap = sum((p_ng & r_ng).values())
    if overlap == 0:
        return 0.0
    p = overlap / sum(p_ng.values())
    r = overlap / sum(r_ng.values())
    return 2 * p * r / (p + r)


def lcs_length(xs: list[str], ys: list[str]) -> int:
    m, n = len(xs), len(ys)
    dp = [0] * (n + 1)
    for i in range(1, m + 1):
        prev = 0
        for j in range(1, n + 1):
            temp = dp[j]
            if xs[i - 1] == ys[j - 1]:
                dp[j] = prev + 1
            else:
                if dp[j - 1] > dp[j]:
                    dp[j] = dp[j - 1]
            prev = temp
    return dp[n]


def rouge_l(pred: str, ref: str) -> float:
    p_toks = tokenize_words(pred)
    r_toks = tokenize_words(ref)
    if not p_toks or not r_toks:
        return 0.0
    lcs = lcs_length(p_toks, r_toks)
    if lcs == 0:
        return 0.0
    p = lcs / len(p_toks)
    r = lcs / len(r_toks)
    return 2 * p * r / (p + r)


def classify_document(text: str, corpus: str) -> str:
    """
    Downstream task 1: Triage / routing classification over the prompt.
    Depends on non-PII domain features (diagnosis codes, compensation figures,
    vital signs, and incident protocol markers) remaining intact after sanitization.
    """
    if corpus == "ehr":
        if "ICD-10 I10" in text or "Lisinopril" in text:
            return "EHR_CARDIO_HYPERTENSION"
        if "ICD-10 J20.9" in text or "Ibuprofen" in text:
            return "EHR_ACUTE_BRONCHITIS"
        if "ICD-10 E11.9" in text or "Metformin" in text:
            return "EHR_ENDOCRINE_DIABETES"
        return "EHR_GENERAL_FOLLOWUP"
    elif corpus == "w2":
        # Check whether wage/tax numeric amounts survived or were over-masked (e.g., <MONEY>)
        m_wages = re.search(r"Wages:\s*\$([0-9,]+(?:\.\d{2})?)", text)
        if not m_wages:
            return "W2_UNPARSEABLE_THRESHOLD"
        wages = float(m_wages.group(1).replace(",", ""))
        return "W2_HIGH_EARNER_AUDIT" if wages >= 150000.0 else "W2_STANDARD_FILING"
    else:
        m_status = re.search(r"HTTP status:\s*(\d+)", text)
        if not m_status:
            return "SECOPS_UNPARSEABLE_STATUS"
        code = int(m_status.group(1))
        if code in (401, 403):
            return "SECOPS_AUTH_BREACH"
        return "SECOPS_SERVER_FAULT"


SENT_SPLIT_RE = re.compile(r"(?<!\bDr)(?<!\bMr)(?<!\bMs)(?<!\bMrs)\.\s+")


def _extract_field(text: str, label_pattern: str) -> str:
    m = re.search(
        label_pattern + r":\s*(.+?)(?<!\bDr)(?<!\bMr)(?<!\bMs)(?<!\bMrs)\.(?:\s+|$)",
        text,
    )
    return m.group(1).strip() if m else "UNKNOWN"


def generate_qa_response(protected_text: str, corpus: str) -> str:
    """
    Downstream task 2: Structured extractive QA response synthesized from the
    protected prompt (mirroring deterministic LLM extraction at temperature=0).
    """
    if corpus == "ehr":
        return (
            f"Attending={_extract_field(protected_text, 'Attending')} | "
            f"Patient={_extract_field(protected_text, 'Patient')} | "
            f"MRN={_extract_field(protected_text, 'MRN')} | "
            f"Email={_extract_field(protected_text, 'Email')} | "
            f"Diagnosis={_extract_field(protected_text, 'Diagnosis')} | "
            f"Rx={_extract_field(protected_text, 'Rx')}"
        )
    elif corpus == "w2":
        return (
            f"Employee={_extract_field(protected_text, 'Employee Name')} | "
            f"SSN={_extract_field(protected_text, 'SSN')} | "
            f"EIN={_extract_field(protected_text, 'Employer EIN')} | "
            f"Email={_extract_field(protected_text, 'Email')} | "
            f"Wages={_extract_field(protected_text, 'Box 1 Wages')}"
        )
    else:
        return (
            f"Admin={_extract_field(protected_text, 'Admin User')} | "
            f"NodeIP={_extract_field(protected_text, 'Node IP')} | "
            f"PrimaryCred={_extract_field(protected_text, 'Primary Credential')} | "
            f"Status={_extract_field(protected_text, 'HTTP status')}"
        )


def generate_summary_response(protected_text: str, corpus: str) -> str:
    """
    Downstream task 3: Multi-clause executive summary generated from the
    protected prompt. Preserves whatever tokens/labels appear in protected_text
    so that downstream rehydration (where supported) restores exact entities.
    """
    sentences = [
        s.strip().rstrip(".")
        for s in SENT_SPLIT_RE.split(protected_text)
        if s.strip()
    ]
    kept = sentences[:6]
    return "Summary: " + ". ".join(kept) + "."


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Track B Deterministic Task-Preservation and Authorized-Restoration Microbenchmark."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("benchmarks/tdsc_sota/results/track_b_utility"),
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []
    for p in sorted(Path("benchmarks/week4/ground_truth_v2").glob("*_detector_eval.json")):
        rows.extend(json.loads(p.read_text()))

    adapters = {name: build_baseline(name) for name in BASELINES}

    # Compute ground-truth reference outputs from No Protection
    ref_cls = {}
    ref_qa = {}
    ref_sum = {}
    for row in rows:
        doc_id = row["id"]
        txt = row["text"]
        c = row["corpus"]
        ref_cls[doc_id] = classify_document(txt, c)
        ref_qa[doc_id] = generate_qa_response(txt, c)
        ref_sum[doc_id] = generate_summary_response(txt, c)

    summary_rows = []
    summary_dict = {}

    print("\n--- [Track B] Evaluating Downstream Task Utility Across 7 Configurations (300 documents) ---")

    for name in BASELINES:
        adapter = adapters[name]
        cls_correct = 0
        qa_pre_f1_list = []
        qa_post_f1_list = []
        qa_post_em_count = 0
        r1_list = []
        r2_list = []
        rl_list = []
        entity_restore_hits = 0
        entity_restore_total = 0

        for row in rows:
            doc_id = row["id"]
            txt = row["text"]
            c = row["corpus"]

            # 1. Classification on protected prompt
            prot_cls = adapter.protect(txt)
            pred_c = classify_document(prot_cls.protected_text, c)
            if pred_c == ref_cls[doc_id]:
                cls_correct += 1

            # 2. QA before and after return-path restoration (fresh ARC request/grant for ztds_arc)
            prot_qa = adapter.protect(txt) if name == "ztds_arc" else prot_cls
            qa_raw = generate_qa_response(prot_qa.protected_text, c)
            qa_restored = adapter.restore(qa_raw, prot_qa.state)

            qa_pre_f1_list.append(token_f1(qa_raw, ref_qa[doc_id]))
            qa_post_f1_list.append(token_f1(qa_restored, ref_qa[doc_id]))
            if qa_restored == ref_qa[doc_id]:
                qa_post_em_count += 1

            # 3. Summarization after return-path restoration (fresh ARC request/grant for ztds_arc)
            prot_sum = adapter.protect(txt) if name == "ztds_arc" else prot_cls
            sum_raw = generate_summary_response(prot_sum.protected_text, c)
            sum_restored = adapter.restore(sum_raw, prot_sum.state)

            r1_list.append(rouge_n(sum_restored, ref_sum[doc_id], 1))
            r2_list.append(rouge_n(sum_restored, ref_sum[doc_id], 2))
            rl_list.append(rouge_l(sum_restored, ref_sum[doc_id]))

            # Entity restoration integrity inside summary
            for ent in row["entities"]:
                val = ent["value"]
                if val in ref_sum[doc_id]:
                    entity_restore_total += 1
                    if val in sum_restored:
                        entity_restore_hits += 1

        n_docs = len(rows)
        metrics = {
            "baseline": name,
            "classification_accuracy": round(cls_correct / n_docs, 4),
            "qa_pre_restore_token_f1": round(sum(qa_pre_f1_list) / n_docs, 4),
            "qa_post_restore_token_f1": round(sum(qa_post_f1_list) / n_docs, 4),
            "qa_post_restore_exact_match": round(qa_post_em_count / n_docs, 4),
            "summarization_rouge1": round(sum(r1_list) / n_docs, 4),
            "summarization_rouge2": round(sum(r2_list) / n_docs, 4),
            "summarization_rougeL": round(sum(rl_list) / n_docs, 4),
            "entity_restoration_rate": round(entity_restore_hits / entity_restore_total, 4) if entity_restore_total else 0.0,
            "return_path_security": (
                "ARC P7-P8 Attested"
                if name == "ztds_arc"
                else ("Unattested Local Map" if name == "casper_ner_pseudo" else "Irreversible / None")
            ),
        }
        summary_rows.append(metrics)
        summary_dict[name] = metrics
        print(
            f"  {name:20s} | ClsAcc={metrics['classification_accuracy']*100:6.2f}% "
            f"| QA_F1(post)={metrics['qa_post_restore_token_f1']:.4f} "
            f"| QA_EM={metrics['qa_post_restore_exact_match']*100:6.2f}% "
            f"| ROUGE-L={metrics['summarization_rougeL']:.4f} "
            f"| EntRestore={metrics['entity_restoration_rate']*100:6.2f}%"
        )

    (args.output_dir / "track_b_utility_summary.json").write_text(
        json.dumps(
            {
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "documents": len(rows),
                "results": summary_dict,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    with (args.output_dir / "track_b_utility_comparison.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)

    print(f"\nSaved Track B results to {args.output_dir}")


if __name__ == "__main__":
    main()
