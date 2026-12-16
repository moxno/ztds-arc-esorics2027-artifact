from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota.run_track_b_utility import (
    BASELINES,
    rouge_l,
    rouge_n,
    token_f1,
    tokenize_words,
)

MODEL_ID = "gemini-2.5-flash-lite"
STRATIFIED_DOCS_PER_CORPUS = 10  # 10 EHR + 10 W2 + 10 SecOps = 30 docs x 7 baselines = 210 LLM evaluations

SYSTEM_PROMPT = """You are an enterprise workflow extraction and summarization engine evaluated at temperature=0.0.
You will receive a JSON array of enterprise documents (some containing privacy surrogate tokens such as [NAME_1], [SSN_1], <PERSON>, <TYPE_1>, or [NAME]).
CRITICAL INSTRUCTION: Preserve every surrogate token or entity value EXACTLY as written in the input document. Never invent, alter, strip brackets from, or paraphrase any token like [NAME_1], [MRN_1], <PERSON_1>, or <US_SSN>.

For each item in the input array, output a JSON object with:
1. "id": the exact document id.
2. "classification":
   - If corpus == "ehr":
     * "EHR_CARDIO_HYPERTENSION" if ICD-10 I10 or Lisinopril is present in the text
     * "EHR_ACUTE_BRONCHITIS" if ICD-10 J20.9 or Ibuprofen is present in the text
     * "EHR_ENDOCRINE_DIABETES" if ICD-10 E11.9 or Metformin is present in the text
     * "EHR_GENERAL_FOLLOWUP" otherwise (e.g. if diagnosis/medication was masked)
   - If corpus == "w2":
     * Inspect "Box 1 Wages: $<amount>". If the numeric dollar amount is present and >= 150000.00, output "W2_HIGH_EARNER_AUDIT".
     * If the numeric dollar amount is present and < 150000.00, output "W2_STANDARD_FILING".
     * If the numeric dollar amount was replaced by a placeholder/mask (e.g. <MONEY> or <ORG_N>), output "W2_UNPARSEABLE_THRESHOLD".
   - If corpus == "code_log":
     * Inspect "HTTP status: <code>". If 401 or 403 is present, output "SECOPS_AUTH_BREACH".
     * If another numeric HTTP status code is present, output "SECOPS_SERVER_FAULT".
     * If the numeric status code was masked, output "SECOPS_UNPARSEABLE_STATUS".
3. "qa":
   - If corpus == "ehr": exact string formatted as:
     "Attending=<val> | Patient=<val> | MRN=<val> | Email=<val> | Diagnosis=<val> | Rx=<val>"
   - If corpus == "w2": exact string formatted as:
     "Employee=<val> | SSN=<val> | EIN=<val> | Email=<val> | Wages=<val>"
   - If corpus == "code_log": exact string formatted as:
     "Admin=<val> | NodeIP=<val> | PrimaryCred=<val> | Status=<val>"
   Extract each <val> verbatim from the corresponding field in the document text (without trailing period).
4. "summary":
   A concise executive summary starting with "Summary: " that states the first 6 sentences/clauses of the document verbatim (joined by ". " and ending with ".") so downstream de-tokenization can restore all entities without loss.

Return ONLY a JSON array of objects matching the input order."""


def _load_gemini_api_key() -> str | None:
    if os.environ.get("GEMINI_API_KEY"):
        return os.environ["GEMINI_API_KEY"].strip()
    env_candidates = [
        Path(".env.local"),
        Path(".env"),
        Path("/Users/ilya/Desktop/PrivacyScrubber/.env.local"),
        Path("/Users/ilya/Desktop/LearningCenterUSA/.env.local"),
    ]
    for p in env_candidates:
        if p.exists():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("GEMINI_API_KEY="):
                    return line.split("=", 1)[1].strip().strip("\"'")
    return None


def _call_gemini_batch(
    api_key: str, batch_items: list[dict[str, str]], batch_idx: int = 0
) -> dict[str, dict[str, str]]:
    user_payload = json.dumps(batch_items, ensure_ascii=False)
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
        "generationConfig": {
            "temperature": 0.0,
            "maxOutputTokens": 16384,
            "responseMimeType": "application/json",
        },
    }
    data_bytes = json.dumps(body).encode("utf-8")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL_ID}:generateContent?key={api_key}"
    for attempt in range(6):
        try:
            req = urllib.request.Request(
                url,
                data=data_bytes,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                txt = raw["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(txt)
                out: dict[str, dict[str, str]] = {}
                if isinstance(parsed, list):
                    for obj in parsed:
                        if isinstance(obj, dict) and "id" in obj:
                            out[str(obj["id"])] = {
                                "model_used": MODEL_ID,
                                "classification": str(obj.get("classification", "")),
                                "qa": str(obj.get("qa", "")),
                                "summary": str(obj.get("summary", "")),
                            }
                if len(out) == len(batch_items):
                    return out
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                time.sleep(4.0 * (attempt + 1))
                continue
            if attempt == 5:
                raise
            time.sleep(2.0)
        except Exception as exc:
            if attempt == 5:
                raise RuntimeError(f"Gemini batch call failed: {exc}") from exc
            time.sleep(2.0)
    raise RuntimeError("Exhausted Gemini batch retries")


def select_stratified_documents(per_corpus: int = STRATIFIED_DOCS_PER_CORPUS) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for p in sorted(Path("benchmarks/week4/ground_truth_v2").glob("*_detector_eval.json")):
        docs = json.loads(p.read_text(encoding="utf-8"))
        selected.extend(docs[:per_corpus])
    return selected


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Track C Real Instruction-Tuned LLM Downstream Task Utility Evaluation."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("benchmarks/tdsc_sota/results/track_c_llm_utility"),
    )
    parser.add_argument(
        "--docs-per-corpus",
        type=int,
        default=STRATIFIED_DOCS_PER_CORPUS,
    )
    parser.add_argument(
        "--refresh-llm",
        action="store_true",
        help="Force fresh LLM API inference even if cached responses exist.",
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    cache_path = args.output_dir / "track_c_llm_cache.json"

    rows = select_stratified_documents(args.docs_per_corpus)
    adapters = {name: build_baseline(name) for name in BASELINES}

    # Step 1: Protect all documents across all 7 baselines
    protected_records: dict[str, dict[str, Any]] = {name: {} for name in BASELINES}
    for name, adapter in adapters.items():
        for row in rows:
            doc_id = row["id"]
            prot = adapter.protect(row["text"])
            protected_records[name][doc_id] = {
                "protected_text": prot.protected_text,
                "state": prot.state,
                "restorable": prot.restorable,
            }

    # Step 2: Load or populate instruction-tuned LLM cache keyed by SHA-256(corpus + protected_text)
    llm_cache: dict[str, dict[str, str]] = {}
    if cache_path.exists() and not args.refresh_llm:
        llm_cache = json.loads(cache_path.read_text(encoding="utf-8"))

    missing_by_hash: dict[str, dict[str, str]] = {}
    for name in BASELINES:
        for row in rows:
            doc_id = row["id"]
            ptxt = protected_records[name][doc_id]["protected_text"]
            h = hashlib.sha256(f"{row['corpus']}::{ptxt}".encode("utf-8")).hexdigest()
            if h not in llm_cache and h not in missing_by_hash:
                missing_by_hash[h] = {
                    "id": h,
                    "corpus": row["corpus"],
                    "text": ptxt,
                }

    if missing_by_hash:
        api_key = _load_gemini_api_key()
        if not api_key:
            raise RuntimeError(
                f"Missing {len(missing_by_hash)} cached LLM responses and no GEMINI_API_KEY found."
            )
        items = list(missing_by_hash.values())
        batches = [items[i : i + 15] for i in range(0, len(items), 15)]
        print(
            f"Executing {len(batches)} instruction-tuned LLM batches ({len(items)} unique prompts) via {MODEL_ID} (temperature=0.0)..."
        )
        for idx, b in enumerate(batches):
            res = _call_gemini_batch(api_key, b, batch_idx=idx)
            llm_cache.update(res)
            cache_path.write_text(
                json.dumps(llm_cache, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            print(f"  Completed batch {idx + 1}/{len(batches)} ({len(llm_cache)} cached)")
            if idx + 1 < len(batches):
                time.sleep(2.5)

    # Step 3: Score all 7 baselines for reference-model output fidelity/agreement against the unprotected LLM response (No Protection)
    ref_outputs: dict[str, dict[str, str]] = {}
    for row in rows:
        doc_id = row["id"]
        ptxt = protected_records["no_protection"][doc_id]["protected_text"]
        h = hashlib.sha256(f"{row['corpus']}::{ptxt}".encode("utf-8")).hexdigest()
        ref_outputs[doc_id] = llm_cache[h]

    summary_rows = []
    summary_dict = {}

    print("\n=== Track C: Real Instruction-Tuned LLM Downstream Task Utility (Reference-Model Agreement) ===")
    for name in BASELINES:
        adapter = adapters[name]
        cls_hits = 0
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
            rec = protected_records[name][doc_id]
            ptxt = rec["protected_text"]
            state = rec["state"]
            h = hashlib.sha256(f"{row['corpus']}::{ptxt}".encode("utf-8")).hexdigest()
            llm_out = llm_cache[h]
            ref_out = ref_outputs[doc_id]

            if llm_out["classification"].strip() == ref_out["classification"].strip():
                cls_hits += 1

            qa_pre = llm_out["qa"]
            sum_pre = llm_out["summary"]

            if name == "no_protection":
                qa_post = qa_pre
                sum_post = sum_pre
            elif state is not None:
                qa_post = adapter.restore(qa_pre, state)
                prot_sum = adapter.protect(row["text"]) if name == "ztds_arc" else None
                sum_state = prot_sum.state if prot_sum is not None else state
                sum_post = adapter.restore(sum_pre, sum_state)
            else:
                qa_post = qa_pre
                sum_post = sum_pre

            qa_pre_f1_list.append(token_f1(qa_pre, ref_out["qa"]))
            post_f1 = token_f1(qa_post, ref_out["qa"])
            qa_post_f1_list.append(post_f1)
            if tokenize_words(qa_post) == tokenize_words(ref_out["qa"]):
                qa_post_em_count += 1

            r1_list.append(rouge_n(sum_post, ref_out["summary"], 1))
            r2_list.append(rouge_n(sum_post, ref_out["summary"], 2))
            rl_list.append(rouge_l(sum_post, ref_out["summary"]))

            for ent in row.get("entities", []):
                val = ent["value"]
                if val in ref_out["qa"] or val in ref_out["summary"]:
                    entity_restore_total += 1
                    if val in qa_post or val in sum_post:
                        entity_restore_hits += 1

        n_docs = len(rows)
        metrics = {
            "baseline": name,
            "llm_model": MODEL_ID,
            "documents": n_docs,
            "classification_agreement": round(cls_hits / n_docs, 4),
            "qa_pre_restore_token_f1": round(sum(qa_pre_f1_list) / n_docs, 4),
            "qa_post_restore_token_f1": round(sum(qa_post_f1_list) / n_docs, 4),
            "qa_post_restore_exact_match": round(qa_post_em_count / n_docs, 4),
            "summarization_rouge1": round(sum(r1_list) / n_docs, 4),
            "summarization_rouge2": round(sum(r2_list) / n_docs, 4),
            "summarization_rougeL": round(sum(rl_list) / n_docs, 4),
            "entity_restoration_rate": (
                round(entity_restore_hits / entity_restore_total, 4)
                if entity_restore_total
                else 0.0
            ),
            "return_path_security": (
                "ARC P7-P8 Attested"
                if name == "ztds_arc"
                else (
                    "Unattested Local Map"
                    if name == "casper_ner_pseudo"
                    else "Irreversible / None"
                )
            ),
        }
        summary_rows.append(metrics)
        summary_dict[name] = metrics
        print(
            f"  {name:20s} | ClsAgree={metrics['classification_agreement']*100:6.2f}% "
            f"| QA_F1(post)={metrics['qa_post_restore_token_f1']:.4f} "
            f"| QA_EM={metrics['qa_post_restore_exact_match']*100:6.2f}% "
            f"| ROUGE-L={metrics['summarization_rougeL']:.4f} "
            f"| EntRestore={metrics['entity_restoration_rate']*100:6.2f}%"
        )

    (args.output_dir / "track_c_llm_utility_summary.json").write_text(
        json.dumps(
            {
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "llm_model": MODEL_ID,
                "reference_construct": "unprotected_llm_response_agreement",
                "temperature": 0.0,
                "documents": len(rows),
                "results": summary_dict,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    with (args.output_dir / "track_c_llm_utility_comparison.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)

    print(f"\nSaved Track C LLM results to {args.output_dir}")


if __name__ == "__main__":
    main()
