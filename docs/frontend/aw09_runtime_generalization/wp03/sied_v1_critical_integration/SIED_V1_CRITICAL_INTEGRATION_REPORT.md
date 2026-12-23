# SIGMAGEN — Critical Upstream Repair & Integrated Offline Validation Report

**Status:** `CRITICAL_PIPELINE_INTEGRATION_REVIEW_READY`  
**Live V2 Authorization:** `NOT_GRANTED` (Offline development & diagnostic validation only; zero Ollama/Groq inference executed)  
**Scope:** P01 (ST-1 V2) + P02 (ST-2 V2) + P03 (Shared Retrieval V2 & Fusion V2) + P04 (GSEL V2 + Hardened C0 V2 + Validator + SigmaCompiler + pySigma + Diagnostic Replay) + P05 (Before/After Evaluation, Held-Out Manifest, Review Bundle).

---

## 1. Acceptance Matrix

| ID | Requirement | Status | Observed Evidence |
| :--- | :--- | :--- | :--- |
| **P01** | ST-1 V2 escaped-quote repair & structured telemetry preservation | **PASS** | CommandLine exact match improved from `14/16` (ST-1 V1) to `16/16` (ST-1 V2); strict per-event boundaries preserved (`1` per public case, `2` per `syn_01`–`syn_07`, `0` for `syn_08`). Unit test `test_st1_v2_escaped_quote_repair` PASSED. |
| **P02** | ST-2 V2 blind-safe separation (`EXACT_ENTITY_RESOLUTION`, `REFERENCE_BEHAVIORAL_ASSOCIATION`, `CANDIDATE_TECHNIQUE_HYPOTHESIS`) | **PASS** | `0` ground-truth hints injected; across 16 cases produced `6` exact entity resolutions, `19` behavioral associations, and `28` candidate technique hypotheses (vs `10` total matches in 1 case for ST-2 V1). |
| **P03** | Shared detection catalog V2 + paired M2 (flat BM25) vs M3 (flat BM25 + KG graph expansion) + Fusion V2 | **PASS** (Execution) / **NOT_EVALUATED** (Relevance) | Built `shared_detection_catalog_v2.json` (`14,589` records: `11,321` CTI, `1,758` analytic, `697` technique, `697` strategy, `116` telemetry_source). M3 discovered `1`–`6` additional KG records in `15/16` non-control cases. Independent retrieval relevance judgments not available (`NOT_EVALUATED_NO_INDEPENDENT_JUDGMENTS`). |
| **P04** | Integrated GSEL V2 + Hardened C0 V2 + `DetectionSpecValidator` + `DeterministicSigmaCompiler` + `PySigmaAdapter` + Diagnostic Replay | **PASS** (Contract & Gates) / **PARTIAL** (End-to-End Yield on `pub_05` top-10 BM25) | `test_critical_pipeline_integration.py` (2/2), `test_c0_v2_verification.py` (5/5), `test_gsel_v2_grounding.py` (2/2) all PASSED (`9/9`, `0` failed, `0` skipped). Hardened 25-spec regression (`run_corrective_validation_pack.py`): `12/25` (C0 R1) → `23/25` (C0 V2), `23/23` pySigma passed, synthetic retrospective `TP=9, FP=0, TN=18, FN=11`. On `pub_05` with raw top-10 BM25 (`INTEGRATED_LINEAGE_EXAMPLES.json`), short `cti_reference` records crowded out `schtasks.exe /Create` tokens so GSEL V2 safely abstained (`0` candidates, `REJECTED_EMPTY_SELECTION`); `syn_08` also safely abstained (`0` candidates). |
| **P05** | Before/after evaluation, held-out manifest (`NOT_GRANTED`), compact review bundle | **PASS** | All CSV/JSON/MD/ZIP artifacts exported and SHA-256 indexed; `HELD_OUT_EXPERIMENT_MANIFEST_V2_PENDING.json` records `live_authorization: "NOT_GRANTED"`. |

---

## 2. P01 — ST-1 V2 Extraction Correctness

- **Root Cause Found:** `backend/tickets/observable_extractor.py:105` (`COMMAND_LINE_ASSIGN_PATTERN`) used `\"([^\r\n\"]+)\"`, truncating `CommandLine` strings at the first escaped quote `\"` (affecting `pub_02_otrf_netsh_firewall` and `pub_05_splunk_schtasks`).
- **Correction Implemented:** [st1_v2.py](file:///c:/CT502H/thesis-cti/backend/tickets/st1_v2.py) (`ingest_st1_v2`) fixes escaped-quote parsing via `((?:\\.|[^\"\r\n])+)` and prefers structured telemetry records while preserving strict per-event `event_uid`, complete original fields, normalized fields, and source provenance without merging independent observations.
- **Before / After:** Exact `CommandLine` match across all 16 SIED V1 cases improved from `14/16` (ST-1 V1) to `16/16` (ST-1 V2). Full per-case metrics are in [ST1_ST2_BEFORE_AFTER.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_critical_integration/ST1_ST2_BEFORE_AFTER.csv).

---

## 3. P02 — ST-2 V2 Blind-Safe Knowledge Association

- **Correction Implemented:** [st2_v2.py](file:///c:/CT502H/thesis-cti/backend/tickets/enrichment/st2_v2.py) (`enrich_st2_v2`) separates:
  1. `EXACT_ENTITY_RESOLUTION` (`CONFIRMED_EXACT_MATCH` against `outputs/canonical_entities.json`),
  2. `REFERENCE_BEHAVIORAL_ASSOCIATION` (`CANDIDATE_HYPOTHESIS` from KG V2 analytic `name` / `log_sources` matching), and
  3. `CANDIDATE_TECHNIQUE_HYPOTHESIS` (`CANDIDATE_HYPOTHESIS` via `HAS_ANALYTIC` + `DETECTS` edges).
- **Blindness:** Zero scenario ground-truth ATT&CK IDs or evaluation labels are read or injected.
- **Before / After:** ST-1/ST-2 V1 yielded `10` total matches (all in `pub_01_otrf_bitsadmin_download`, `0` in the other 15 cases). ST-2 V2 yielded `6` exact entity resolutions, `19` behavioral associations, and `28` candidate technique hypotheses across `12/15` non-control cases (`0` on `syn_08_insufficient_evidence_ctrl`).

---

## 4. P03 — Shared Detection Knowledge Catalog V2 & Paired M2/M3 Retrieval/Fusion

- **Implementation:** [shared_retrieval_v2.py](file:///c:/CT502H/thesis-cti/backend/services/shared_retrieval_v2.py) builds [shared_detection_catalog_v2.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_critical_integration/shared_detection_catalog_v2.json) (`14,589` records) and runs:
  - **M2 (`retrieve_flat_m2`):** Flat BM25 over all 5 record kinds (`cti_reference`, `analytic`, `attack_technique`, `detection_strategy`, `telemetry_source`).
  - **M3 (`retrieve_with_kg_m3`):** Identical M2 flat BM25 plus deterministic KG V2 graph expansion (`DETECTS`, `HAS_ANALYTIC`) seeded from ST-2 V2 blind candidate hypotheses and flat-retrieved analytics/strategies.
  - **Fusion (`fuse_v2_research`):** Strictly isolates `observed_facts` (`AUTHORITATIVE_OBSERVED_TELEMETRY`) from `reference_guidance` (`NON_AUTHORITATIVE_REFERENCE`).
- **Observed Results ([PAIRED_RETRIEVAL_FUSION_V2_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_critical_integration/PAIRED_RETRIEVAL_FUSION_V2_RESULTS.csv)):** M2 retrieved `10` flat records per case (`0`–`3` analytics/strategies); M3 discovered `1`–`6` additional KG records (`1`–`6` graph paths) across all `15` non-control cases and `0` on `syn_08`. Independent retrieval relevance remains `NOT_EVALUATED_NO_INDEPENDENT_JUDGMENTS`.
- **Diagnostic Finding:** Short `cti_reference` entries frequently outrank longer ATT&CK `analytic` and `detection_strategy` documents under unweighted BM25, reducing behavioral token density in top-10 flat results (`pub_05_splunk_schtasks` had only `1` analytic in top-10 M2).

---

## 5. P04 — Integrated GSEL V2, Hardened C0 V2, Validator, Sigma Compiler, and Replay

- **GSEL V2 ([gsel_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gsel_v2.py)):** Enforces four-tier epistemic grounding (`observed_facts`, `schema_constraints`, `reference_guidance`, `behavioral_hypotheses`) and `materialize_gsel_v2_candidates(...)` producing `DetectionSpecification`-compatible specs (`selection_conditions` + `rationale`).
- **Hardened C0 V2 ([typed_predicate_grounding_c0_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/typed_predicate_grounding_c0_v2.py)):** `verify_gsel_v2_spec_with_c0_v2(...)` enforces executable verification requirements (pairing `Image` with command/target predicates), separates `atomic_support`, `branch_support`, and `incident_applicable`, and rejects unknown IDs, duplicate IDs, provenance tampering, incompatible logsources, and missing/ambiguous detection objectives.
- **Unit & Integration Test Verification (Latest Run):**
  - `pytest tests/unit/test_critical_pipeline_integration.py tests/unit/test_c0_v2_verification.py tests/unit/test_gsel_v2_grounding.py -v`: **9 passed in 0.82s** (`0` failed, `0` skipped).
- **Hardened 25-Specification Regression (`run_corrective_validation_pack.py`):**
  - Materialized specs tested: `25`
  - `C0 R1` accepted: `12/25`
  - `C0 V2` accepted: `23/25` (`23/23` passed `PySigmaAdapter.analyze_yaml`)
  - Synthetic retrospective replay confusion matrix (SIED V1 development set, deterministic fixture, not LLM): `TP=9, FP=0, TN=18, FN=11`
- **Integrated Offline Lineage Examples ([INTEGRATED_LINEAGE_EXAMPLES.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_critical_integration/INTEGRATED_LINEAGE_EXAMPLES.json)):**
  - `syn_08_insufficient_evidence_ctrl` (M2 & M3): `gsel_v2_candidates=0`, `materialization_status="REJECTED_EMPTY_SELECTION"`, `c0_v2_accepted=false` (correct abstention).
  - `pub_05_splunk_schtasks` (M2 & M3, raw top-10 BM25): `gsel_v2_candidates=0`, `materialization_status="REJECTED_EMPTY_SELECTION"` because top-10 BM25 was dominated by short `cti_reference` strings lacking `schtasks.exe` / `/Create` behavioral tokens.

---

## 6. P05 — Held-Out Readiness & Preserved Baseline Artifacts

- **Held-Out Manifest:** [HELD_OUT_EXPERIMENT_MANIFEST_V2_PENDING.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_critical_integration/HELD_OUT_EXPERIMENT_MANIFEST_V2_PENDING.json) specifies `campaign_id="WP03_GSEL_V2_HELD_OUT_EVAL_PENDING"`, `live_authorization="NOT_GRANTED"`, and `dataset_requirement="NEW_HELD_OUT_CASES_REQUIRED (SIED V1 reserved as diagnostic development set)"`.
- **Preserved Production Defaults:** Original `C0 R1`, `GSEL V1`, `ST-1`, `ST-2`, `APP-4.4C-SUP`, `APP-4.4D`, and all historical SIED V1 artifacts remain unmodified.
