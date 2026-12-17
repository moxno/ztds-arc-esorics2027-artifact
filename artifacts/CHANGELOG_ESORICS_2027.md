# Changelog — ESORICS 2027 Winter Revision (Post-Review Audit)

Mapped directly to Cliford Fanyuy's 6-point pre-lock review of commit `50e020c`:

## 1. Manuscript Corrections
- **Completed truncated sentence (Section 5.4):** Fixed unescaped `%` characters in `sections/05_evaluation.tex` (original `50.0%` plus adjacent `11.1%` and `55.0%` occurrences), ensuring `F1`, `F2`, `F5`, and complete `F6` token-mutation results render cleanly in the PDF without comment-truncation. Verified across all `.tex` files with automated regex check (0 unescaped `%` remaining).
- **Fixed SMT / formal verification terminology:** Updated Abstract, Section 1, Section 3.2, Table 1 (`tab:z3_formal`), Conclusion, and Appendix A (`sections/08_appendix.tex`) to clarify that Z3 SMT proves the *violation conditions* (negated safety properties) of P5--P8 unsatisfiable (`UNSAT`) under the stated symbolic assumptions rather than calling the security properties themselves `UNSAT`.
- **Replaced "classification accuracy" with "classification agreement":** Updated Abstract, Section 5.5, Table 6 (`tab:utility`), and Conclusion to reflect agreement against unmasked model/task reference outputs rather than independent ground truth.
- **Scoped return-path claim:** Replaced `"unexamined return-path flaw"` / `"vulnerability"` in Abstract and Section 1 with `"return-path integrity gap"` scoped strictly to our evaluated client-side sanitization approaches.
- **Clarified $S_{\mathrm{RAM}}$ definition:** Explicitly stated in Abstract, Section 1, Section 2.1, Section 4.1, and Conclusion that $S_{\mathrm{RAM}}$ denotes volatile application-level session memory/state (Web Worker / isolated process heap), not hardware static RAM (SRAM).

## 2. Benchmark Methodology & Reproducibility
- **Documented `PIIBench-5000` provenance:** Explicitly documented `PIIBench-5000` in Abstract, Section 5.3, Table 4, and `run_track_a_external_piibench.py` (fixed stale docstring `17,500`/`22,500` -> `25,000`/`30,000`) as an author-constructed, PII-Bench-inspired synthetic multi-domain corpus (`SEED=20261102`, 5 genres, 5,000 deduplicated docs, 30,000 entities) distinct from the original PII-Bench dataset and from external TAB/ECHR.
- **Relabeled Casper adapter accurately:** Relabeled `Casper-NER+Pseudo` throughout manuscript prose and Tables 3--7 as **Casper-inspired Regex + spaCy-NER + Pseudonymization** (`Casper-Insp. NER+Pseudo`), while keeping `Casper-Default` tied to `redoubt-lab/Casper` commit `282a35680c21` and Table 8 comparison aligned with Chong et al. (CSCloud 2025).
- **Verified raw figures & exact rejection codes:** Audited Nitro replication tables against `nitro_vs_proxy_comparison.csv` and `intel_amd_arc_comparison.csv` (clarified Table 2 header as `Tput Speedup` and added exact per-size ARC latency/increments on 4KiB/16KiB/64KiB rows); updated Section 5.4 rejection codes (`REJECT_REQUEST_CONTEXT_MISMATCH`, `REJECT_ENCLAVE_KEY_MISMATCH`) and `F6` 15/40 breakdown (`10/10 clean` + `5/10 bold_markdown` full restore, `20/20 bracket/case-altered` rejected, `5/10` partial compound-name regex boundaries).
- **Separated detection, restoration, and privacy metrics:** Added explicit clarifications in Section 5.2, Section 5.3, and Table 3--4 headers (`ARC Restore (Det.)`) that 100.00% authorized restoration reflects detected tokens only and does not imply 100% detection recall or anonymization.
- **Distinguished Track C from Mode 1:** Explicitly separated Mode 2 external `gemini-2.5-flash` utility inference (Track C, Section 5.5, Table 6) from hardware-attested Mode 1 ARC security guarantees (P5--P8).

## 3. Bibliography & Table 8 Audit
- Verified and corrected all 31 bibliography entries against primary DOIs, ACL Anthology, IEEE, ACM, NDSS, AAAI, NIST, and arXiv records, and re-sorted entries strictly alphabetically per Springer LNCS `splncs04`:
  - `alsa2025kdd`: Replaced `ALSA Authors` with `Ma, H., Lu, W., Liang, Y., Wang, T., Zhang, Q., Zhu, Y., Si, J.` (KDD 2025, vol. 2, pp. 2042--2053).
  - `vtr2025`: Fixed author order and title (`Shaaban, M., Elmahallawy, M., Carroll, T.E.: Veil-Then-Reveal: Protecting PII privacy via reversible pseudo-anonymization in zero-trust user--LLM interaction. arXiv:2610.22800 (2026)`).
  - `chowdhury2024preempt`: Corrected venue year to `NDSS Symp. (2026)`.
  - `siyan2025papillon`: Added `NAACL-HLT, pp. 3371--3390 (2025)`.
  - `tong2024inferdpt`: Added `IEEE TDSC 22(5), 4625--4640 (2025)`.
  - `garfinkel2023deid`, `rammouz2026nitro`, `rezabek2026attestation`, `shen2026piibench`, `shen2026prosan`, `zhan2025portcullis`, `chong2025casper`, `chrapek2025cc`, `zhao2024llc`: verified author lists, venues, volumes, years, and page ranges.
- Audited Table 8 (`tab:related_matrix`) against cited works (clarified `Portcullis` gateway isolation/proof column as `No (Gateway TEE)` / `Attestation/Empirical`, `Casper` as `Optional Map`, and `ZTDS+ARC` as `Bijective (Detected)` / `Z3 + ProVerif`).

## 4. Formal Verification & Protocol Consistency Audit
- **Live ProVerif 2.05 execution:** Compiled and ran ProVerif 2.05 on `formal_verification/ztds_arc.pv` (fixed Verifier-originated challenge `nonceE` in Step 1 and strict outer/signed response envelope matching in `ClientProcess`). Saved verbatim output, command, and timestamp to `formal_verification/proverif_verification_output.txt`: all 4 queries return `true` (`not attacker(local_map_secret[]) is true`, plus P5--P8 injective correspondences) with non-vacuity reachability confirmed.
- **Z3 SMT strengthening (`formal_verification/verify_ztds_arc_z3.py`):** Added `L0_ARC_Honest_Reachability` (`SAT`, 42.88 ms non-vacuity check), `L5_InSession_TokenSwap_Scope` (`SAT`, 3.19 ms scope boundary check), plus explicit `enclave_id`, `grant_id`, and strict grant TTL inequalities (`L1`..`L4` violations `UNSAT`, Baseline `L3B`/`L4B` `SAT`); refreshed `z3_verification_results.json`.
- **Protocol alignment & symbolic-vs-implementation scope:** Harmonized Section 2.3, Section 3.1, Figures 1--2, `testbed/arc/`, ProVerif, and Z3 on $D_{\mathrm{req}}$, grant binding, enclave identity, TTL freshness, and single-use consumption; explicitly stated that symbolic proofs do not establish runtime code-bug freedom or multi-thread concurrency safety outside the single-threaded prototype.

## 5. Artifact Availability, Tests & Packaging
- Corrected private repository claim (`github.com/moxno/ztds-tifs`) in Acknowledgments and Section 4.2 to accurately state private-branch maintenance plus immutable packaged evaluation artifacts pending de-identified public release.
- Fixed stale `BASELINE_TARGETS` assertion in `benchmarks/tdsc_sota/tests/test_run_baselines.py` (`ztds_arc_hybrid`).
- Ran complete regression suite: **54/54 pytest tests**, **10/10 ARC adversarial matrix**, **rehydration continuity differential**, and **Day-6 policy update** all PASS (`manuscript_esorics/artifacts/regression_test_results.txt`).
- Recompiled stock Springer LNCS PDF (`manuscript_esorics/ZTDS_ARC_ESORICS2027_Winter.pdf`: 16p body+Conclusion / 18p total; 0 undefined citations/refs).
- Added dependency locks, reproduction guide, artifact manifest, and SHA-256 checksums in `manuscript_esorics/artifacts/`.

---

## Round-2 Technical Audit Corrections (Post-`59303e9`)

Mapped directly to Cliford Fanyuy's follow-up technical checks prior to freezing the submission:

1. **Cold-Path Nitro Trial Count Consistency (`main.tex`, `sections/05_evaluation.tex`):**
   - Harmonized Abstract, Section 5.1 prose, and Table 2 (`tab:nitro_repl`) caption to report the combined **1,800 cold-path Nitro trials** (`1,200` on Intel `c6i.xlarge` from `nitro_latency_summary.csv` + `600` on AMD `c6a.xlarge` from `c6a_latency_summary.csv`) alongside `417,999` steady-state operations.
2. **P8 Fail-Closed Consumption Semantics (`testbed/arc/client_verify.py`, `testbed/arc/test_client_verify.py`, `sections/03_protocol_formal.tex`):**
   - Moved `state.consumed = True` in `ARCClientVerifier.accept_and_rehydrate()` *before* invoking `rehydrate_fn(rt, state.map_ref)`, guaranteeing fail-closed single-use request consumption even if downstream rehydration raises an exception.
   - Hardened `ARCClientVerifier.accept_grant()` with `used_grant_ids: Set[str]` and guards (`REJECT_RESPONSE_REPLAY` on consumed requests, `REJECT_GRANT_ALREADY_ACCEPTED` against overwriting an accepted grant on the same `rid`, and `REJECT_GRANT_REPLAY` against reusing `grant_id` across requests).
   - Added 3 unit tests in `testbed/arc/test_client_verify.py` (total **57/57 pytest tests PASS**) and updated Section 3.1 Step 4 and Step 7.
3. **ProVerif / Z3 / Prototype Grant-Binding Equivalence (`formal_verification/ztds_arc.pv`, `verify_ztds_arc_z3.py`, `sections/03_protocol_formal.tex`, `sections/08_appendix.tex`):**
   - Removed the unimplemented $H(\tau_s)$ modeling discrepancy from both `ztds_arc.pv` and `verify_ztds_arc_z3.py`, aligning $\sigma_E$ directly with the exact 5-field `ARCResponse` wire tuple (`(rt, rid, Dreq, grant_id, SEQ_0)` / `response_seq == 0`) signed in `testbed/arc/models.py` and `testbed/arc-nitro/enclave_arc_app.py`.
   - Re-ran live **ProVerif 2.05** (`all 4 queries is true`) and **Z3 SMT** (`L0` SAT 31.92 ms, `L1`..`L4` UNSAT 2.22--3.68 ms, `L3B`/`L4B` SAT, `L5` SAT 3.47 ms), and synced Table 1 and Appendix A verbatim with `z3_verification_results.json`.
4. **LNCS Recompilation & Manifest Refresh:**
   - Recompiled `manuscript_esorics/ZTDS_ARC_ESORICS2027_Winter.pdf` (16 pages body+Conclusion / 19 pages total including References & Appendix A; strictly within ESORICS limits; 0 undefined citations/refs) and refreshed `ARTIFACT_MANIFEST.json` and `SHA256SUMS.txt`.
5. **Immutable Public Artifact Release & Manuscript Link Sync (`v2.0.0-esorics2027-winter`):**
   - Published clean de-identified public artifact repository at `https://github.com/moxno/ztds-arc-esorics2027-artifact` (immutable release tag `v2.0.0-esorics2027-winter`, commit `654c9f1be41d9c90e1ab3e50bbee784f53a1da09`, unauthenticated `HTTP 200` verified) containing 152 artifact files verified standalone (`shasum -a 256 -c SHA256SUMS.txt`, Z3/ProVerif 2.05, `57/57` pytest, adversarial/continuity/policy tests).
   - Replaced private `moxno/ztds-tifs` references in `manuscript_esorics/main.tex` and `manuscript_esorics/sections/04_prototype.tex` with the live public URL and release tag, recompiled `ZTDS_ARC_ESORICS2027_Winter.pdf`, and refreshed `ARTIFACT_MANIFEST.json` / `SHA256SUMS.txt`.

---

## Round-3 Editorial & Consistency Polish (Post-`75aea19`, `v2.0.1-esorics2027-winter`)

Mapped directly to Cliford Fanyuy's final pre-freeze review of commit `75aea19`:

1. **Abstract Trimming (`main.tex`):** Tightened the Abstract to 230--240 words while retaining all formal and empirical headline numbers (`S_RAM`, Mode 1 P5--P8, Z3/ProVerif 2.05, 1,800 cold-path Nitro trials, 417,999 ops, +0.492--0.698 ms ARC overhead, `PIIBench-5000` 30k entities, `ZTDS-DFA` 97.20%, `ZTDS-Hybrid` 97.59%, 254 TAB rulings).
2. **NSM Device Access Description (`sections/03_protocol_formal.tex`, `formal_verification/ztds_arc.pv`):** Clarified that enclave $C_j$ queries the local Nitro Secure Module device (`/dev/nsm`) and returns $E_e$ to $V$ via the parent `virtio-vsock` channel; updated comment in `ztds_arc.pv` line 8 accordingly.
3. **Formal P8 Grant Registration vs. Request Consumption (`sections/02_threat_model.tex`):** Explicitly separated single-use grant registration ($\text{gid}$ registered at most once per $r$ and rejected if reused across requests or replayed inside the enclave) from fail-closed client request consumption ($\neg\operatorname{Consumed}(r)$, set prior to dereferencing `map_ref`).
4. **Count Fix in Section 5.3 (`sections/05_evaluation.tex`):** Corrected `"five"` to `"seven"` structured/titled domain identifiers (`NAME`, `EMAIL`, `MRN`, `IPV4`, `IBAN`, `API_KEY`, `EIN`).
5. **TAB Latency Wording & Adversarial Recall Acknowledgment (`sections/05_evaluation.tex`):** Updated Section 5.2 to `"with 14.7% lower median latency"` and updated Section 5.4 to explicitly acknowledge that `ZTDS-DFA` (26.09%) and `ZTDS-Hybrid` (40.87%) remain below `Presidio-Full` (46.52%) and `Casper-Insp. NER+Pseudo` (47.83%) in aggregate adversarial detection recall without pre-scan normalization.
6. **Precision / $F_1$ Limitation (`sections/07_limitations_conclusion.tex`):** Explicitly acknowledged that TAB/ECHR, `PIIBench-5000`, and adversarial benchmarks report entity-level recall alongside Track B/C downstream over-masking metrics rather than span-level precision/$F_1$ where exhaustive negative-span annotations or matched tokenizers are unavailable.
7. **Public Artifact README, Z3 Timing Synchronization & `v2.0.1-esorics2027-winter`:** Synchronized the public artifact `README.md` title verbatim with `main.tex`, aligned `z3_verification_results.json`, ProVerif outputs, Table 1, and Appendix A across both repositories, and bumped the immutable artifact release tag to `v2.0.1-esorics2027-winter`.
