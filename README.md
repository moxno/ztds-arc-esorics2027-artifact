# ZTDS+ARC: ESORICS 2027 Evaluation Artifact (`v2.0.1-esorics2027-winter`)

Immutable open-science evaluation artifact for **"Zero-Trust Data Sanitization: Client-Side Tokenization and Attested Return-Path Continuity"** (*ESORICS 2027 — Winter Cycle*).

- **Authors:** Ilya Sibiryakov (First Author, ZTDS Open Standard Working Group, `ilya@ztds.ai`) and Cliford Fanyuy (Second & Corresponding Author, Dept. of EECS, University of Missouri, `cfmgd@umsystem.edu`)
- **Pinned Release Tag:** `v2.0.1-esorics2027-winter`
- **Reference Protocol & Standard:** `https://ztds.ai` (`draft-sibiryakov-ztds-protocol`)

## Artifact Structure

| Directory / File | Contents |
| :--- | :--- |
| `formal_verification/` | Applied pi-calculus **ProVerif 2.05** model (`ztds_arc.pv`), verbatim transcript (`proverif_verification_output.txt`), and **Z3 SMT** verifier (`verify_ztds_arc_z3.py`, `z3_verification_results.json`, `L0`–`L5`). |
| `testbed/arc/` | Core ARC v1 cryptographic primitives, Ed25519 grants, 5-field `ARCResponse` wire tuple, single-use fail-closed `ARCClientVerifier` (`P8`), and pytest suite (`test_client_verify.py`, `test_enclave.py`, `test_crypto.py`, `test_models.py`). |
| `testbed/arc-nitro/` | Non-debug AWS Nitro Enclave (`c6i.xlarge` / `c6a.xlarge`) vsock & NSM attestation testbed. |
| `testbed/client-ztds/` | Deterministic client-side ZTDS reference sanitizers (`engine.py`, `engine.js`). |
| `experiments/day6-request-policy-binding/` | Policy update, authorization session, and request-policy binding tests. |
| `benchmarks/esorics_2027/` | TAB/ECHR external corpus runner, adversarial obfuscation suite (250 cases, `F1`–`F6`), Track B/C utility scripts, GDPR Art. 4(5) quasi-identifier exposure script, and result summaries (`results/*.json`). |
| `benchmarks/tdsc_arc/` | 10-vector ARC adversarial matrix, rehydration continuity differential test, and Intel `c6i.xlarge` / AMD `c6a.xlarge` Nitro latency & throughput evidence (`1,800` cold-path trials + `417,999` steady-state ops). |
| `benchmarks/tdsc_sota/` | SOTA baseline adapters (`ZTDS-DFA`, `ZTDS-Hybrid`, `Casper-Default`, `Casper-Insp. NER+Pseudo`, `Presidio`), `PIIBench-5000` summary, Track B summary, and unit tests. |
| `artifacts/` | Pinned `DEPENDENCY_VERSIONS.txt`, `REPRODUCTION_GUIDE.md`, `CHANGELOG_ESORICS_2027.md`, and verbatim `regression_test_results.txt`. |
| `SHA256SUMS.txt` | Cryptographic SHA-256 digest manifest covering every file in this snapshot. |

## Quick Verification & Reproduction

Requirements: Python 3.12+, [`uv`](https://docs.astral.sh/uv/), and (for ProVerif source re-run) `proverif` `2.05`.

```bash
# 1. Verify immutable file digests
shasum -a 256 -c SHA256SUMS.txt

# 2. Formal verification (Z3 SMT L0..L5 + ProVerif 2.05 if installed)
bash formal_verification/run_verification.sh
uv run --with z3-solver python3 formal_verification/verify_ztds_arc_z3.py

# 3. Core ARC & SOTA regression tests (57 pytest assertions)
uv run --with pytest --with cryptography --with cbor2 \
  --with "spacy>=3.8,<3.9" \
  --with "en-core-web-sm @ https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl" \
  --with presidio-analyzer --with presidio-anonymizer \
  python3 -m pytest testbed/arc/ benchmarks/tdsc_sota/tests/ -v

# 4. Differential & policy-binding checks
PYTHONPATH=. uv run --with cryptography --with cbor2 python3 benchmarks/tdsc_arc/adversarial_matrix.py
PYTHONPATH=. uv run --with cryptography --with cbor2 python3 benchmarks/tdsc_arc/rehydration_continuity_differential.py
uv run --with cryptography python3 experiments/day6-request-policy-binding/test_policy_update.py
```

Full empirical benchmark reproduction instructions (TAB/ECHR, `PIIBench-5000`, 250-case adversarial, Tracks B–C, and residual exposure) are documented in [`artifacts/REPRODUCTION_GUIDE.md`](./artifacts/REPRODUCTION_GUIDE.md). Archived `formal_verification/z3_verification_results.json` timings match Table 1 and Appendix A verbatim (wall-clock solver timings vary slightly across host runs while SAT/UNSAT verdicts are deterministic).
