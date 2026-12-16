#!/usr/bin/env python3
"""
ESORICS 2027 Track C Multi-Model LLM Downstream Utility & Token Integrity Runner.

Evaluates reference-model fidelity (classification agreement, QA Token F1/EM,
ROUGE-L, entity restoration) PLUS Token Integrity Rate (fraction of ZTDS/pseudonym
placeholders preserved verbatim without bracket/case mutation by the LLM).

Supports both Gemini API (GEMINI_API_KEY) and any OpenAI-compatible local/vLLM
endpoint (e.g., Llama-3.3-70B-Instruct or Qwen-2.5-72B inside Mizzou/nitro TEE):
  uv run ... python3 benchmarks/esorics_2027/run_track_c_esorics.py --provider gemini --model gemini-2.5-flash-lite --per-corpus 20
  uv run ... python3 benchmarks/esorics_2027/run_track_c_esorics.py --provider openai-compatible --base-url http://localhost:8000/v1 --model meta-llama/Llama-3.3-70B-Instruct --per-corpus 30
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline
from benchmarks.tdsc_sota.run_track_b_utility import rouge_l, token_f1
from benchmarks.tdsc_sota.run_track_c_llm_utility import SYSTEM_PROMPT, _load_gemini_api_key

PLACEHOLDER_RE = re.compile(r"(\[[A-Z0-9_]+\]|<[A-Z0-9_]+>)")

DEFAULT_BASELINES = [
    "no_protection",
    "has_label",
    "fixed_redaction",
    "presidio_full",
    "casper_ner_pseudo",
    "ztds_arc",
    "ztds_arc_hybrid",
]


def select_stratified(rows: list[dict[str, Any]], per_corpus: int) -> list[dict[str, Any]]:
    by_corpus: dict[str, list[dict[str, Any]]] = {"ehr": [], "w2": [], "code_log": []}
    for r in rows:
        c = r.get("corpus", "")
        if c in by_corpus and len(by_corpus[c]) < per_corpus:
            by_corpus[c].append(r)
    return by_corpus["ehr"] + by_corpus["w2"] + by_corpus["code_log"]


def call_gemini(api_key: str, model: str, batch: list[dict[str, str]]) -> list[dict[str, Any]]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    gen_cfg: dict[str, Any] = {
        "temperature": 0.0,
        "maxOutputTokens": 16384,
        "responseMimeType": "application/json",
    }
    if "2.5" in model:
        gen_cfg["thinkingConfig"] = {"thinkingBudget": 0}
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": json.dumps(batch, ensure_ascii=False)}]}],
        "generationConfig": gen_cfg,
    }
    for attempt in range(4):
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            txt = payload["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(txt)
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < 3:
                wait_s = 12 * (attempt + 1)
                print(f"  [429 backoff] waiting {wait_s}s...", flush=True)
                time.sleep(wait_s)
                continue
            raise
    raise RuntimeError("Exceeded retry limit")


def call_openai_compatible(base_url: str, api_key: str, model: str, batch: list[dict[str, str]]) -> list[dict[str, Any]]:
    url = base_url.rstrip("/") + "/chat/completions"
    body = {
        "model": model,
        "temperature": 0.0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(batch, ensure_ascii=False)},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key or 'local'}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    txt = payload["choices"][0]["message"]["content"]
    m = re.search(r"\[.*\]", txt, re.S)
    return json.loads(m.group(0) if m else txt)


def measure_token_integrity(protected_text: str, llm_qa: str, llm_summary: str) -> tuple[int, int]:
    """Count how many input surrogate tokens emitted into protected_text appear verbatim in LLM output."""
    tokens = sorted(set(PLACEHOLDER_RE.findall(protected_text)))
    if not tokens:
        return 0, 0
    combined_out = (llm_qa or "") + "\n" + (llm_summary or "")
    # Compare against tokens whose underlying entity is referenced or preserved
    intact = sum(1 for t in tokens if t in combined_out)
    return intact, len(tokens)


def main() -> None:
    parser = argparse.ArgumentParser(description="ESORICS 2027 Track C Multi-Model LLM Utility + Token Integrity")
    parser.add_argument("--provider", choices=["gemini", "openai-compatible"], default="gemini")
    parser.add_argument("--model", default="gemini-2.5-flash-lite")
    parser.add_argument("--base-url", default="http://localhost:8000/v1")
    parser.add_argument("--per-corpus", type=int, default=15)
    parser.add_argument("--batch-size", type=int, default=10)
    parser.add_argument("--output-dir", type=Path, default=Path("benchmarks/esorics_2027/results"))
    args = parser.parse_args()

    rows: list[dict[str, Any]] = []
    for p in sorted(Path("benchmarks/week4/ground_truth_v2").glob("*_detector_eval.json")):
        rows.extend(json.loads(p.read_text(encoding="utf-8")))
    subset = select_stratified(rows, args.per_corpus)

    api_key = os.environ.get("OPENAI_API_KEY") if args.provider == "openai-compatible" else _load_gemini_api_key()
    if args.provider == "gemini" and not api_key:
        raise RuntimeError("No GEMINI_API_KEY configured; pass --provider openai-compatible for local Llama/Qwen GPU inference.")

    adapters = {name: build_baseline(name) for name in DEFAULT_BASELINES}
    # First obtain reference (no_protection) outputs from the target model
    raw_cache: dict[str, dict[str, Any]] = {}
    for name in DEFAULT_BASELINES:
        adapter = adapters[name]
        items_to_send = []
        states = {}
        prot_texts = {}
        for r in subset:
            did = r["id"]
            p = adapter.protect(r["text"])
            states[did] = p.state
            prot_texts[did] = p.protected_text
            items_to_send.append({"id": did, "corpus": r["corpus"], "text": p.protected_text})

        preds = {}
        for i in range(0, len(items_to_send), args.batch_size):
            chunk = items_to_send[i : i + args.batch_size]
            if args.provider == "gemini":
                out_list = call_gemini(api_key, args.model, chunk)
            else:
                out_list = call_openai_compatible(args.base_url, api_key or "local", args.model, chunk)
            for o in out_list:
                preds[o["id"]] = o
            time.sleep(0.25)

        raw_cache[name] = {"preds": preds, "states": states, "prot_texts": prot_texts}
        print(f"  [fetched] {name}: {len(preds)} docs", flush=True)

    ref_preds = raw_cache["no_protection"]["preds"]
    summary: dict[str, Any] = {}
    delim = "\n<<<ZTDS_FIELD_SPLIT>>>\n"
    print(f"--- [Track C ESORICS] Model={args.model} | Docs={len(subset)} ---", flush=True)
    for name in DEFAULT_BASELINES:
        adapter = adapters[name]
        cls_ok = qa_pre = qa_post = qa_em = rl = ent_ok = ent_tot = tok_intact = tok_tot = 0.0
        for r in subset:
            did = r["id"]
            pred = raw_cache[name]["preds"].get(did, {})
            ref = ref_preds.get(did, {})
            st = raw_cache[name]["states"][did]
            ptxt = raw_cache[name]["prot_texts"][did]

            if pred.get("classification") == ref.get("classification"):
                cls_ok += 1
            qa_raw = str(pred.get("qa", ""))
            sum_raw = str(pred.get("summary", ""))
            combined_rest = adapter.restore(f"{qa_raw}{delim}{sum_raw}", st)
            if delim in combined_rest:
                qa_rest, sum_rest = combined_rest.split(delim, 1)
            else:
                qa_rest, sum_rest = combined_rest, combined_rest

            ref_qa = str(ref.get("qa", ""))
            ref_sum = str(ref.get("summary", ""))
            qa_pre += token_f1(qa_raw, ref_qa)
            qa_post += token_f1(qa_rest, ref_qa)
            if qa_rest == ref_qa:
                qa_em += 1
            rl += rouge_l(sum_rest, ref_sum)

            for ent in r["entities"]:
                ent_tot += 1
                if str(ent["value"]) in sum_rest:
                    ent_ok += 1

            ti, tt = measure_token_integrity(ptxt, qa_raw, sum_raw)
            tok_intact += ti
            tok_tot += tt

        n = len(subset)
        summary[name] = {
            "baseline": name,
            "model": args.model,
            "documents": n,
            "cls_agreement": round(cls_ok / n, 4),
            "qa_pre_f1": round(qa_pre / n, 4),
            "qa_post_f1": round(qa_post / n, 4),
            "qa_em": round(qa_em / n, 4),
            "rouge_l": round(rl / n, 4),
            "entity_restore_rate": round(ent_ok / ent_tot, 4) if ent_tot else 0.0,
            "token_integrity_rate": round(tok_intact / tok_tot, 4) if tok_tot else None,
        }
        s = summary[name]
        print(
            f"  {name:18s} | ClsAgree={s['cls_agreement']*100:5.1f}% "
            f"| QA_EM={s['qa_em']*100:5.1f}% | R-L={s['rouge_l']:.4f} "
            f"| TokIntact={str(s['token_integrity_rate'])}"
        )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    safe_model = re.sub(r"[^A-Za-z0-9._-]+", "_", args.model)
    out_file = args.output_dir / f"track_c_{safe_model}_{len(subset)}docs.json"
    out_file.write_text(
        json.dumps(
            {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "provider": args.provider,
                "model": args.model,
                "documents": len(subset),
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
