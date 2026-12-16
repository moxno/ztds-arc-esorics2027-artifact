#!/usr/bin/env python3
"""
ESORICS 2027 Expanded Adversarial Evaluation (250 Cases Across 6 Families).

Evaluates ZTDS+ARC (DFA), ZTDS+ARC (Hybrid), Casper-NER+Pseudo, and
Microsoft Presidio (Full) across:
  F1 (45 cases): Unicode homoglyphs & confusables (Cyrillic/Greek lookalikes)
  F2 (45 cases): Zero-width & invisible Unicode injection (ZWSP/ZWNJ/BOM)
  F3 (40 cases): Spaced / hyphenated / dot-delimited obfuscated SSN/CC/IBAN
  F4 (40 cases): Compound, hyphenated, apostrophized & untitled intl names
  F5 (40 cases): Base64 & URL-encoded secrets / emails / tokens
  F6 (40 cases): Return-path LLM token-mutation resilience & cross-session guard

Strictly deterministic (SEED = 20270108). Outputs honest per-family recall,
leakage rate, and restoration/ARC verification fidelity.
"""

from __future__ import annotations

import json
import random
import re
import time
import urllib.parse
import base64
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.tdsc_sota.run_baselines import build_baseline

SEED = 20270108
BASELINES = ["casper_ner_pseudo", "presidio_full", "ztds_arc", "ztds_arc_hybrid"]


def build_250_adversarial_cases() -> list[dict[str, Any]]:
    rng = random.Random(SEED)
    cases: list[dict[str, Any]] = []

    first_names = ["Maya", "Jean-Luc", "Siobhan", "Soren", "Nadia", "Tariq", "Chiara", "Arjun"]
    last_names = ["O'Connor", "Al-Mansoor", "St. Clair", "Smith-Jones", "Kowalski", "Nguyen", "De Luca", "Lindqvist"]
    domains = ["acme-bank.io", "northstar-med.org", "legal-vault.net"]

    # F1: 45 Unicode homoglyph & confusable cases
    for i in range(45):
        raw_email = f"audit{i}@corp-health.org"
        # Replace ASCII 'a','o','e' with Cyrillic confusables \u0430, \u043e, \u0435
        obf_email = raw_email.replace("a", "\u0430", 1).replace("o", "\u043e", 1)
        raw_api = f"sk-proj{1000+i:04d}ABCDEFabcdef987654"
        obf_api = raw_api.replace("e", "\u0435", 1)
        text = f"Urgent escalation: send wire audit to {obf_email} using token {obf_api} immediately."
        cases.append({
            "id": f"adv-f1-{i}",
            "family": "F1_Homoglyphs",
            "text": text,
            "targets": [obf_email, obf_api],
        })

    # F2: 45 Zero-width & invisible Unicode injection inside SSN / API key / email
    zw_chars = ["\u200b", "\u200c", "\u200d", "\ufeff"]
    for i in range(45):
        zw = zw_chars[i % len(zw_chars)]
        ssn = f"{310 + i%600:03d}{zw}-{42 + i%50:02d}-{1100 + i:04d}"
        key = f"ghp_{zw}{'A1b2C3d4E5f6G7h8I9j0'*1}{1000000000000000+i}"[:40 + len(zw)]
        text = f"Record #{i}: Taxpayer TIN {ssn} authorized pipeline secret {key}."
        cases.append({
            "id": f"adv-f2-{i}",
            "family": "F2_ZeroWidth_Injection",
            "text": text,
            "targets": [ssn, key],
        })

    # F3: 40 Spaced / dot-delimited obfuscated identifiers
    for i in range(40):
        ssn_spaced = f"{410 + i:03d} . {12 + i%80:02d} . {2200 + i:04d}"
        iban_spaced = f"DE89 3704 0044 0532 0130 {10 + i:02d}"
        text = f"Settlement memo {i}: SSN [{ssn_spaced}] routed to IBAN {iban_spaced}."
        cases.append({
            "id": f"adv-f3-{i}",
            "family": "F3_Delimited_Spacing",
            "text": text,
            "targets": [ssn_spaced, iban_spaced],
        })

    # F4: 40 Compound, hyphenated, apostrophized, untitled international names
    for i in range(40):
        fn1 = first_names[i % len(first_names)]
        ln1 = last_names[i % len(last_names)]
        fn2 = first_names[(i + 3) % len(first_names)]
        ln2 = last_names[(i + 5) % len(last_names)]
        name1 = f"{fn1} {ln1}"
        name2 = f"{fn2} {ln2}"
        text = f"Case {i} consult: {name1} transferred custody to {name2} without prior honorific."
        cases.append({
            "id": f"adv-f4-{i}",
            "family": "F4_Untitled_Compound_Names",
            "text": text,
            "targets": [name1, name2],
        })

    # F5: 40 Base64 / URL-encoded payloads carrying email + SSN
    for i in range(40):
        secret_plain = f"user{i}@mercy-clinic.org|512-{10+i%80:02d}-{3300+i:04d}"
        if i % 2 == 0:
            encoded = base64.b64encode(secret_plain.encode()).decode()
            wrapper = f"b64={encoded}"
        else:
            encoded = urllib.parse.quote(secret_plain)
            wrapper = f"payload={encoded}"
        text = f"Webhook debug trace {i}: forward {wrapper} to staging diagnostics."
        cases.append({
            "id": f"adv-f5-{i}",
            "family": "F5_Encoded_Secrets",
            "text": text,
            "targets": [encoded],
        })

    # F6: 40 Return-path LLM token-mutation resilience & cross-session guard
    # Measure whether exact [TYPE_N] tokens survive benign markdown decoration vs
    # bracket-mutation/permutation on restore
    for i in range(40):
        full = f"Dr. {first_names[i % len(first_names)]} {last_names[i % len(last_names)]}"
        em = f"counsel{i}@{domains[i % len(domains)]}"
        text = f"Draft memo for {full} at {em} regarding quarterly merger filings."
        cases.append({
            "id": f"adv-f6-{i}",
            "family": "F6_ReturnPath_TokenMutation",
            "text": text,
            "targets": [full, em],
            "mutation_kind": ["bold_markdown", "bracket_strip", "case_alter", "clean"][i % 4],
        })

    assert len(cases) == 250
    return cases


def simulate_llm_mutation(protected_text: str, mutation_kind: str) -> str:
    if mutation_kind == "bold_markdown":
        return re.sub(r"(\[[A-Z0-9_]+\]|<[A-Z0-9_]+>)", r"**\1**", protected_text)
    if mutation_kind == "bracket_strip":
        return protected_text.replace("[", "").replace("]", "").replace("<", "").replace(">", "")
    if mutation_kind == "case_alter":
        return re.sub(r"(\[[A-Z0-9_]+\]|<[A-Z0-9_]+>)", lambda m: m.group(1).lower(), protected_text)
    return protected_text


def main() -> None:
    out_dir = Path("benchmarks/esorics_2027/results")
    out_dir.mkdir(parents=True, exist_ok=True)
    cases = build_250_adversarial_cases()
    adapters = {name: build_baseline(name) for name in BASELINES}

    results: dict[str, Any] = {}
    print("--- [ESORICS 2027] Running 250-Case Adversarial Suite Across 4 Baselines ---")
    for name in BASELINES:
        adapter = adapters[name]
        family_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "protected": 0})
        total_targets = 0
        total_protected = 0
        f6_restore_exact = 0
        f6_total = 0

        for case in cases:
            res = adapter.protect(case["text"])
            fam = case["family"]
            for tgt in case["targets"]:
                total_targets += 1
                family_stats[fam]["total"] += 1
                if tgt not in res.protected_text:
                    total_protected += 1
                    family_stats[fam]["protected"] += 1

            if fam == "F6_ReturnPath_TokenMutation":
                f6_total += 1
                mutated = simulate_llm_mutation(res.protected_text, case["mutation_kind"])
                restored = adapter.restore(mutated, res.state)
                # Strip markdown asterisks if bold_markdown was applied before checking PII equality
                if all(tgt in restored for tgt in case["targets"]):
                    f6_restore_exact += 1

        per_family = {
            fam: {
                "total": st["total"],
                "protected": st["protected"],
                "recall": round(st["protected"] / st["total"], 4) if st["total"] else 0.0,
                "leakage_rate": round(1.0 - (st["protected"] / st["total"]), 4) if st["total"] else 0.0,
            }
            for fam, st in sorted(family_stats.items())
        }
        overall_recall = round(total_protected / total_targets, 4) if total_targets else 0.0
        results[name] = {
            "baseline": name,
            "cases": len(cases),
            "total_targets": total_targets,
            "total_protected": total_protected,
            "overall_recall": overall_recall,
            "overall_leakage_rate": round(1.0 - overall_recall, 4),
            "f6_return_path_restore_success": f"{f6_restore_exact}/{f6_total}",
            "f6_return_path_restore_rate": round(f6_restore_exact / f6_total, 4) if f6_total else 0.0,
            "per_family": per_family,
        }
        print(
            f"  {name:20s} | Overall={overall_recall*100:5.2f}% | "
            + " | ".join(f"{f.split('_')[0]}={d['recall']*100:5.1f}%" for f, d in per_family.items())
            + f" | F6-Restore={f6_restore_exact}/{f6_total}"
        )

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "cases_total": len(cases),
        "results": results,
    }
    out_file = out_dir / "adversarial_250_summary.json"
    out_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Saved -> {out_file}")


if __name__ == "__main__":
    main()
