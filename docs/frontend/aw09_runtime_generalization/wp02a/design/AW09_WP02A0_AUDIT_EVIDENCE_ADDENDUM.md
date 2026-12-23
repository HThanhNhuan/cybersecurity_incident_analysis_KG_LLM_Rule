# AW09-WP02A.0 — Audit Evidence Addendum (`R01`, `R02`, `R03`)

**Document ID:** `AW09_WP02A0_AUDIT_EVIDENCE_ADDENDUM.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.0`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION  
**Authoritative Database Reconciled:** `data/app.db` (`1,445,888` bytes; SHA-256 `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`)  
**Machine-Readable Companion:** [`wp02a0_r01_r03_reconciliation.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/design/wp02a0_r01_r03_reconciliation.json)  
**Date (UTC):** `2026-12-02`

---

## R01 — Reconciled KG Exposure Denominators (`46` `KG_ASSISTED` Runs)

Reconciliation of every `generation_runs` row with `generation_architecture == "KG_ASSISTED"` in `data/app.db` (`N = 46`, strictly separating unreached stages and missing step metadata from confirmed zero exposure):

### R01.1 Stage Progression & Reachability (`N = 46`)

| Stage | Reached | `SUCCESS` | `FAILED` | `SKIPPED` |
|---|---:|---:|---:|---:|
| Stage 5: `KG_COMPLETED` | `46 / 46` | **`46`** | `0` | `0` |
| Stage 6: `FUSION_COMPLETED` | `46 / 46` | **`46`** | `0` | `0` |
| Stage 7: `CONTEXT_BUILT` | `46 / 46` | **`39`** | `7` (`APPLICATION_INTEGRATION_BLOCKER`) | `0` |
| Stage 8: `DRAFT_GENERATED` | `39 / 46` | **`27`** | `12` (`LLM_DRAFT_FAILED` / `LLM_GENERATION_DISABLED`) | `7` |

### R01.2 Exact Exposure Classification (`N = 46`, Mutually Exclusive)

| Classification Bucket | Count | Denominator | Definition & Semantics |
|---|---:|---:|---|
| **`NOT_REACHED_CONTEXT_BUILT`** | **`7`** | `7 / 46` (`15.2%`) | Stage 7 failed (`APPLICATION_INTEGRATION_BLOCKER`); `DetectionGenerationContext` was never built or sent to any provider. |
| **`MISSING_EXPOSURE_METADATA`** | **`6`** | `6 / 46` (`13.0%`) | Reached `CONTEXT_BUILT = SUCCESS`, but older persisted `step_metadata` lacks `kg_discovered_evidence_ids`, `supporting_evidence_ids`, and/or `included_evidence_ids` list schemas. **Strictly NOT counted as observed zero.** |
| **`ZERO_CONTEXT_EXPOSURE_WITHOUT_SERIALIZED_EXTERNAL_PROMPT`** | **`33`** | `33 / 46` (`71.7%` of all `KG_ASSISTED`; **`33 / 33 = 100.0%`** of runs with complete exposure metadata) | Recorded full ID arrays (`kg_discovered_evidence_ids`, `supporting_evidence_ids`, `included_evidence_ids`); exact set overlap between `KG_COMPLETED` discoveries and `FUSION_COMPLETED` / `CONTEXT_BUILT` = **`0`**, AND zero external LLM serialized requests occurred. |
| **`ZERO_EXPOSURE_COMPLETE_EXTERNAL_PROMPT`** | **`0`** | `0 / 46` | Reached external LLM serialization with `0` KG items. |
| **`POSITIVE_RECORDED_EXPOSURE`** | **`0`** | `0 / 46` | Any run with `>= 1` KG-discovered item or KG triple exposed in `FUSION_COMPLETED`, `CONTEXT_BUILT`, or serialized external LLM prompt. |

**Conclusion & Distinction:** Context inclusion (whether `included_evidence_ids` contains KG discoveries) is established across **`33 / 33`** runs with complete exposure metadata (`33 / 46` overall, `0` positive, `6` missing metadata, `7` pre-context failures). Serialized external LLM request exposure across all `46` `KG_ASSISTED` runs is **`0 / 46`** because `0` external LLM API calls occurred in `data/app.db`.

---

## R02 — Protected Integrity Scope & Manuscript Resolution

1. **WP01 Original Manifest Coverage (`949` files) — Verified Unchanged:**
   - Original manifests (`wp01_before_fingerprints.json`, `wp01_after_fingerprints.json`) remain untouched.
   - Re-hashing all `949` paths prior to `WP02A.0` yields: **`949` matched, `0` modified, `0` deleted**.
2. **Scope Gap Identified & Fixed in Expanded `WP02A.0` Baseline (`977` files):**
   - Inspection revealed that WP01's glob pattern skipped **`12`** files in `docs/research/app44d/` (including `APP44D_EVOLUTION_DELTA_LEDGER.json`, `APP44D_FREEZE_MANIFEST.json`, `APP44D_FREEZE_MANIFEST_V2.json`, `APP44D_RESEARCH_FREEZE_V2.zip`).
   - Adding those `12` frozen `app44d` files plus the `16` read-only WP01 deliverable files yields an expanded **`977`-file** protected manifest recorded separately in [`wp02a0_before_fingerprints.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/design/wp02a0_before_fingerprints.json), covering: `backend/**/*`, `frontend/src/**/*`, `frontend/package.json`, `data/**/*.db`, `outputs/**/*`, `docs/research/app44d/**/*`, `docs/experiments/**/*`, `docs/frontend/aw09_runtime_generalization/wp01/**/*`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, `app44c_sup_v3_freeze_package/**/*`, and `scratch/thesis_reference/ThesisTemplate (2).docx`.
3. **Manuscript Filename Discrepancy Resolution:**
   - Full repository scan for `*.docx` (excluding `.git`/`.venv`) returns **exclusively one file**:
     - Path: `scratch/thesis_reference/ThesisTemplate (2).docx`
     - Size: `9,803,120` bytes
     - SHA-256: `722668bfd1da58a34d14b3a7d70d284fc186e777b515fd79ca920e19dd278f87`
   - As formally confirmed in TR-01 User Confirmation (`Revision: 292`), `ThesisTemplate (2).docx` and the earlier download filename `ThesisTemplate (2)(10).docx` denote the **identical manuscript binary** (`(10)` was solely a local download suffix).

---

## R03 — Reconciled Provider Provenance Across All `54` Application Runs

Reconciliation of every `generation_runs` record (`N = 54` in `data/app.db`) paired with its Stage 8 `DRAFT_GENERATED` `step_metadata` (never inferring external invocation from `mode == "LIVE_GENERATION"`):

| Mutually Exclusive Provenance Category | Count | Denominator | Underlying Sub-Breakdown |
|---|---:|---:|---|
| **`CONFIRMED_CONTROLLED_EXECUTION`** | **`28`** | `28 / 54` (`51.9%`) | All `28` record `DRAFT_GENERATED = SUCCESS`, `provider_class = "ControlledDemoLLMProvider"`, `provider_mode = "CONTROLLED_TEST_PROVIDER"`, `model_identifier = "controlled-deterministic-v1"` (`26` completed runs + `2` runs failed later at Stage 9 `SPEC_VERIFIED`). |
| **`CONFIRMED_EXTERNAL_EXECUTION`** | **`0`** | `0 / 54` (`0.0%`) | Zero application DB runs record `provider_mode == "EXTERNAL_LIVE_PROVIDER"` (`OpenAIResponsesProvider` / `GeminiProvider`). |
| **`GENERATION_NOT_REACHED`** | **`13`** | `13 / 54` (`24.1%`) | `3` `FROZEN_DEMO` benchmark imports (`DRAFT_GENERATED = NOT_AVAILABLE`) + `10` `LIVE_GENERATION` runs aborted prior to Stage 8 (`3` at Stage 4 `RETRIEVAL_COMPLETED`, `7` at Stage 7 `CONTEXT_BUILT`). |
| **`FAILED_AT_DRAFT_GENERATED_PROVIDER_METADATA_UNAVAILABLE`** | **`13`** | `13 / 54` (`24.1%`) | `6` aborted with `LLM_GENERATION_DISABLED` (`OPENAI_LIVE_ENABLED=false`) + `7` raised exceptions (`LLM_DRAFT_FAILED`). Because `GenerationWorkflowService:1148-1167` omitted provider/model/attempt fields on exception/disabled paths, both `provider_metadata` and external request evidence are unavailable in DB. |

### Separate Offline External LLM Pilot Cohorts (Non-Database)
Preserved strictly outside `data/app.db` in research artifacts:
- **Offline Gemini Stability Pilot (`outputs/llm_stability_gemini_final/`):** `GeminiProvider` (`gemini-3.6-flash`, `temperature=0.0`), `15` attempts across `3` tickets -> `6` HTTP timeout/429 failures, `9` schema-valid responses, `1` `VERIFIED` (`11.1%`), `8` `NEEDS_REVISION` (`LOG_SOURCE_GROUNDING`: 8, `OPERATOR_VALIDITY`: 1). Plus `1`-run smoke in `outputs/llm_stability_gemini_smoke/`.
- **Offline OpenAI Pilot (`outputs/live_llm_pilot/llm12b_live_pilot_report.md`):** `OpenAIResponsesProvider` (`gpt-6-luna`), `3` smoke attempts (`Attempt #1` HTTP 400 on `temperature`, `Attempt #2` HTTP 200 `NEEDS_REVISION`, `Attempt #3` HTTP 200 `VERIFIED`).
