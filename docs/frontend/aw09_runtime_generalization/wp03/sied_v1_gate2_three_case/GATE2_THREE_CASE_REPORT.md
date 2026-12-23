# SIGMAGEN — Gate 2 Three-Case Offline Validation Report

**Status:** `OFFLINE_THREE_CASE_REVIEW_READY`  
**Live LLM Authorization:** `NOT_GRANTED` (Zero Ollama/Groq inference executed)  
**Scope:** `PUB05` (`pub_05_splunk_schtasks`), `SYN01` (`syn_01_certutil_decode`), `SYN06` (`syn_06_dns_dga_beacon`), and `SYN08` (`syn_08_insufficient_evidence_ctrl` control) across M2 (graph-free flat BM25 + `all-MiniLM-L6-v2` Dense + RRF) and M3 (flat BM25 + Dense + RRF + native KG expansion via ST-2 V2 & `attack_procedure.target_technique_id`, equal `max_reference_guidance = 12` budget).

> [!NOTE]
> All results below are deterministic offline development outcomes using `SentenceTransformerEncoder` (`all-MiniLM-L6-v2`, `require_real_dense=True`), `DETERMINISTIC_FIXTURE_NOT_LLM` selection, `C0 V2`, actual `DetectionSpecValidator`, `DeterministicSigmaCompiler`, `PySigmaAdapter`, and diagnostic replay. Validator scores are **not** calibrated correctness probabilities.

---

## 1. Paired M2 vs M3 Results Table

| Case | Arm | ST-1 Obs | ST-2 (Exact / Cand) | Flat / KG / Paths / Retained | Cands (Unique Preds) | Selected | C0 V2 | Validator | Sigma / pySigma | TP / FP / TN / FN | Unknown | Exact Recall | Unseen Recall | KG in Selected |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `pub_05_splunk_schtasks` | **M2** | 1 | 0 / 0 | 12 / 0 / 0 / 12 | 46 (6) | 2 | **PASS** (`ACCEPTED`) | `VERIFIED` | `COMPILED` / `True` | 1 / 0 / 2 / 0 | 0 | `N/A` | `1/1` | 0 |
| `pub_05_splunk_schtasks` | **M3** | 1 | 1 / 0 | 8 / 1 / 1 / 9 | 33 (6) | 2 | **PASS** (`ACCEPTED`) | `VERIFIED` | `COMPILED` / `True` | 1 / 0 / 2 / 0 | 0 | `N/A` | `1/1` | 0 |
| `syn_01_certutil_decode` | **M2** | 2 | 0 / 0 | 12 / 0 / 0 / 12 | 6 (2) | 4 | **PASS** (`ACCEPTED`) | `VERIFIED` | `COMPILED` / `True` | 3 / 0 / 2 / 0 | 1 | `1/1` | `2/2` | 0 |
| `syn_01_certutil_decode` | **M3** | 2 | 1 / 2 | 8 / 4 / 4 / 12 | 4 (2) | 4 | **PASS** (`ACCEPTED`) | `VERIFIED` | `COMPILED` / `True` | 3 / 0 / 2 / 0 | 1 | `1/1` | `2/2` | 0 |
| `syn_06_dns_dga_beacon` | **M2** | 2 | 0 / 0 | 12 / 0 / 0 / 12 | 0 (0) | 0 | **ABSTAIN** (`REJECTED_EMPTY_SELECTION`) | `NOT_RUN` | `NOT_RUN` / `null` | `-` | 1 | `NOT_EVALUATED` | `NOT_EVALUATED` | 0 |
| `syn_06_dns_dga_beacon` | **M3** | 2 | 1 / 8 | 8 / 4 / 4 / 12 | 0 (0) | 0 | **ABSTAIN** (`REJECTED_EMPTY_SELECTION`) | `NOT_RUN` | `NOT_RUN` / `null` | `-` | 1 | `NOT_EVALUATED` | `NOT_EVALUATED` | 0 |
| `syn_08_insufficient_evidence_ctrl` | **M2** | 0 | 0 / 0 | 12 / 0 / 0 / 12 | 0 (0) | 0 | **ABSTAIN** (`REJECTED_EMPTY_SELECTION`) | `NOT_RUN` | `NOT_RUN` / `null` | `-` | 1 | `NOT_EVALUATED` | `NOT_EVALUATED` | 0 |
| `syn_08_insufficient_evidence_ctrl` | **M3** | 0 | 0 / 0 | 8 / 0 / 0 / 8 | 0 (0) | 0 | **ABSTAIN** (`REJECTED_EMPTY_SELECTION`) | `NOT_RUN` | `NOT_RUN` / `null` | `-` | 1 | `NOT_EVALUATED` | `NOT_EVALUATED` | 0 |

---

## 2. Key Findings & Honest Assessment

- **PUB05 & SYN01 End-to-End Success:** Both `PUB05` (`Image|endswith: \schtasks.exe and CommandLine|contains: /create`) and `SYN01` (`(Image|endswith: \certutil.exe and CommandLine|contains: -decode)` across 2 observations) compiled valid Sigma rules (`pySigma` `0` errors) and achieved `0` false positives (`PUB05`: `TP=1, FP=0, TN=2, FN=0`; `SYN01`: `TP=3, FP=0, TN=2, FN=0`, `1/1` exact-repeat, `2/2` unseen-variant).
- **SYN06 Legitimate Abstention (`dns_query`):** `SYN06` (`QueryName` DGA domain strings) produced `0` grounded `QueryName` candidates in `GSEL V2` because high-entropy DGA domain strings do not appear literally in CTI/ATT&CK reference texts, and `GSEL V2` abstained cleanly (`REJECTED_EMPTY_SELECTION`) rather than fabricating predicates.
- **SYN08 Control Abstention:** `SYN08` (`st1_obs_count=0`) abstained cleanly in both M2 and M3.
- **KG Contribution:** M3's `target_ref` / ST-2 V2 seeding discovered `1` KG-exclusive record in `PUB05`, `4` in `SYN01`, and `4` in `SYN06`. However, `kg_contributed_to_selected = 0` because flat `attack_procedure` records already provided literal token support (`\schtasks.exe`, `/create`, `\certutil.exe`, `-decode`).

---

## 3. Deliverables & Verification

- Paired CSV: [GATE2_PAIRED_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/GATE2_PAIRED_RESULTS.csv)
- Full Lineage: [GATE2_FULL_LINEAGE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/GATE2_FULL_LINEAGE.json)
- Replay Results: [GATE2_REPLAY_RESULTS.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/GATE2_REPLAY_RESULTS.json)
- Frozen Config Manifest: [GATE2_CONFIGURATION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/GATE2_CONFIGURATION_MANIFEST.json)
- Generated Sigma YAML Rules: [pub_05_splunk_schtasks_M2_RULE.yml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/pub_05_splunk_schtasks_M2_RULE.yml), [pub_05_splunk_schtasks_M3_RULE.yml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/pub_05_splunk_schtasks_M3_RULE.yml), [syn_01_certutil_decode_M2_RULE.yml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/syn_01_certutil_decode_M2_RULE.yml), [syn_01_certutil_decode_M3_RULE.yml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate2_three_case/syn_01_certutil_decode_M3_RULE.yml)
- Unit & Integration Tests (`pytest tests/unit/test_critical_pipeline_integration.py tests/unit/test_c0_v2_verification.py tests/unit/test_gsel_v2_grounding.py -v`): **14 passed in 23.75s** (`0` failed, `0` skipped).
