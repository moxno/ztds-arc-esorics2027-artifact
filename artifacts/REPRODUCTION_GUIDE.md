# ZTDS+ARC ESORICS 2027 Winter — Artifact Reproduction Guide

All commands below assume the repository root (`ztds-arc-esorics2027-artifact/`, tag `v2.0.0-esorics2027-winter`). Python commands use `uv` for deterministic ephemeral dependency resolution.

## 1. Formal Verification (Z3 SMT + ProVerif 2.05)
```bash
# Run both Z3 SMT (L0..L5) and ProVerif 2.05 (if installed on PATH):
bash formal_verification/run_verification.sh

# Standalone Z3 SMT verification (refreshes formal_verification/z3_verification_results.json):
uv run --with z3-solver python3 formal_verification/verify_ztds_arc_z3.py

# Standalone ProVerif 2.05 unbounded verification:
proverif formal_verification/ztds_arc.pv
```
Expected verified outputs are archived at:
- `formal_verification/z3_verification_results.json`
- `formal_verification/proverif_verification_output.txt`

## 2. Full Regression & Adversarial Differential Test Suite
```bash
# Core ARC v1 cryptography, data model, enclave, client verifier, and SOTA adapter unit tests (54 tests):
uv run --with pytest --with cryptography --with cbor2 \
  --with "spacy>=3.8,<3.9" \
  --with "en-core-web-sm @ https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl" \
  --with presidio-analyzer --with presidio-anonymizer \
  python3 -m pytest testbed/arc/ benchmarks/tdsc_sota/tests/ -v

# 10-Vector ARC adversarial differential matrix:
PYTHONPATH=. uv run --with cryptography --with cbor2 python3 benchmarks/tdsc_arc/adversarial_matrix.py

# Rehydration continuity differential test (Unattested vs ARC):
PYTHONPATH=. uv run --with cryptography --with cbor2 python3 benchmarks/tdsc_arc/rehydration_continuity_differential.py

# Policy update / session revocation verification:
uv run --with cryptography python3 experiments/day6-request-policy-binding/test_policy_update.py
```
Expected verbatim output is saved in `artifacts/regression_test_results.txt`.

## 3. Empirical Benchmark Runners
```bash
# External real-world TAB/ECHR benchmark (254 rulings) + PIIBench-5000 Hybrid ablation:
PYTHONPATH=. uv run --with cryptography --with cbor2 --with spacy --with presidio-analyzer --with presidio-anonymizer \
  python3 benchmarks/esorics_2027/run_tab_external_benchmark.py

# PIIBench-5000 Pareto curve across all 7 non-hybrid baselines (SEED=20261102):
PYTHONPATH=. uv run --with cryptography --with cbor2 --with spacy --with presidio-analyzer --with presidio-anonymizer \
  python3 benchmarks/tdsc_sota/run_track_a_external_piibench.py

# 250-Case Adversarial Obfuscation Suite (SEED=20270108):
PYTHONPATH=. uv run --with cryptography --with cbor2 --with spacy --with presidio-analyzer --with presidio-anonymizer \
  python3 benchmarks/esorics_2027/run_adversarial_250.py

# Track B deterministic downstream utility (300 docs):
PYTHONPATH=. uv run --with cryptography --with cbor2 --with spacy --with presidio-analyzer --with presidio-anonymizer \
  python3 benchmarks/esorics_2027/run_track_b_hybrid.py

# Track C live external Gemini inference (Mode 2 utility evaluation, requires GEMINI_API_KEY):
PYTHONPATH=. uv run --with cryptography --with cbor2 --with spacy --with presidio-analyzer --with presidio-anonymizer \
  python3 benchmarks/esorics_2027/run_track_c_esorics.py --provider gemini --model gemini-2.5-flash --per-corpus 10

# Residual GDPR Art. 4(5) quasi-identifier exposure on TAB/ECHR:
PYTHONPATH=. uv run --with cryptography --with cbor2 --with spacy --with presidio-analyzer --with presidio-anonymizer \
  python3 benchmarks/esorics_2027/run_contextual_exposure.py
```

## 4. Check Artifact Integrity
```bash
shasum -a 256 -c SHA256SUMS.txt
```
