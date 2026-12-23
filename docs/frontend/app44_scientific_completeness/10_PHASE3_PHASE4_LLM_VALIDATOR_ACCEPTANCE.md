# APP-4.4C — Phase 3 & Phase 4 LLM Grounding & Deterministic Validator Acceptance Report (Tasks C8 & C9)

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Phase Scope:** APP-4.4C (Tasks C8 & C9 — Phase 3/4 UI Transparency & End-to-End DB ↔ API ↔ DOM Acceptance)  
**Acceptance Harness:** `scripts/verify_app44c_phase3_phase4_acceptance.cjs`  
**Unit & Negative-Control Suite:** `tests/test_app44c_llm_validator_explainability.py`  
**Structured Evidence Artifact:** `docs/frontend/app44_scientific_completeness/llm_validator_acceptance_evidence.json`  
**Final Verdict:** `APP44C_PASS`

---

## 1. Executive Summary

This report documents the end-to-end verification of Phase 3 (`Phase3Proposal.vue` — Stage 8 `DRAFT_GENERATED`) and Phase 4 (`Phase4Verification.vue` — Stages 9–12 `SPEC_VERIFIED` → `RULE_COMPILED` → `RULE_VALIDATED` → `RULE_READY`) across:
1. **Controlled Positive Run (`56e14d61-c19f-48f9-a3a7-2011db81b25d`):** Proves exact DB ↔ API ↔ Browser DOM agreement for provider identity (`ControlledDemoLLMProvider`, `CONTROLLED_TEST_PROVIDER`), context/prompt SHA-256 digests (`system_prompt_sha256`, `user_prompt_sha256`, `prompt_text_sha256`), evidence bundle identity (`2d170b0a-0857-50a2-a60f-19aef9eb4ec5`), confirmed evidence body inclusion (`10/10` items), field-level evidence grounding (`SUPPORTED`), 10/10 Stage 9 constraint gates (`PASS`), and compiled Sigma YAML (`ecbbfee6-581d-425e-b837-e5fe904c3ef0`).
2. **Multiple Fail-Closed Negative Runs:**
   - **Unknown Telemetry Field (`78bac8b4-e228-450f-97c6-be4448caa8ac`):** `ParentCommandLineHallucinated` marked `UNSUPPORTED` in Phase 3 and `REJECTED` (`UNSUPPORTED`) in Phase 4 (`C5_TELEMETRY_FIELD_WHITELIST = FAIL`, `SEMANTIC_GROUNDING_REJECTION`, `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`).
   - **Contradictory Detection Conditions (`29d6b914-9a0a-4741-91ed-645e1f000a9f`):** `Image equals powershell.exe` AND `Image equals cmd.exe` rejected by `C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION = FAIL` (`SEMANTIC_GROUNDING_REJECTION`, `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`).
   - **Malformed Draft JSON (`a95c0f38-162f-4ee4-9d09-cb29174fa4e0`):** Truncated JSON string rejected at the parser/schema boundary (`C0_SCHEMA_AND_PARSER_BOUNDARY = FAIL`, `SCHEMA_REJECTION`, `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`).
3. **Historical Run Without Stage 8 Draft / Field Decisions (`run-app44c-hist-missing-s8-s9` & `108a4177-f33c-499b-871e-e77868ecddb8`):** Renders `PROVIDER_NOT_RECORDED`, `DRAFT_NOT_RECORDED`, `prompt_capture_status = NOT_RECORDED`, and `FIELD_DECISIONS_NOT_RECORDED` without reconstructing prompts or synthesizing `MODIFIED` field decisions.

---

## 2. Task C8 — Phase 3 & Phase 4 UI Explainability Enhancements

### 2.1 Phase 3 (`frontend/src/components/workspace/Phase3Proposal.vue`)
- **Section A (Model Execution Metadata):** Displays `provider_class`, `model_identifier`, `execution_mode` (`CONTROLLED_TEST_PROVIDER` vs `EXTERNAL_LIVE_PROVIDER`), `stage8Status`, and `preservedDraftAvailability` (`DRAFT_PERSISTED` vs `SPEC_FALLBACK (STAGE 9)` vs `DRAFT_NOT_RECORDED`).
- **Section B (Grounded Prompt Context Budget & Constraints):**
  - Displays `Evidence Bundle ID` (`data-testid="phase3-bundle-id"`), `System Prompt SHA-256` (`data-testid="system-prompt-sha256"`), `User Prompt SHA-256` (`data-testid="user-prompt-sha256"`), `Combined Prompt SHA-256` (`data-testid="combined-prompt-sha256"`), `Prompt Capture Status` (`data-testid="prompt-capture-status"`), and `Truncation Diagnostics` (`data-testid="context-truncation-summary"`).
  - Separates **Ordered Context Selected IDs**, **IDs Present in Prompt Text**, and **Evidence Body Confirmed in Prompt** (`BODY_CONFIRMED_IN_PROMPT` badge per slot).
  - Provides an expandable **Supplied Context Evidence Content Ledger** (`data-testid="context-evidence-content-ledger"`) and **Persisted Runtime Prompt Inspector** (`data-testid="persisted-prompt-inspector"`).
- **Section C (Stage 8 Unverified Draft Inspector):**
  - Displays `draft_sha256`, `draft_schema_version` (`v1.0`), `raw_provider_response_captured` (`CAPTURED`), raw `detection_objective`, and a clearly badged `UI_DERIVED_SUMMARY (Not LLM Output)` (`data-testid="ui-derived-objective-summary"`).
  - Includes the **Field-Level Evidence Grounding Ledger** (`data-testid="phase3-field-grounding-ledger"`) showing `Condition → Citations → Source Record → Supporting Excerpt → Schema Field Mapping → Grounding Status (SUPPORTED / UNSUPPORTED / UNTRACEABLE / NOT_RECORDED)`.

### 2.2 Phase 4 (`frontend/src/components/workspace/Phase4Verification.vue`)
- **Stage 9 Deterministic Validator Explainability Panel (`data-testid="stage9-validator-explainability"`):**
  - Displays Compilation Gate Outcome (`COMPILATION_PERMITTED` vs `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`, `data-testid="compilation-gate-outcome"`).
  - Displays `Rejection Category` (`SCHEMA_REJECTION` vs `SEMANTIC_GROUNDING_REJECTION`, `data-testid="validator-failure-category"`) when Stage 9 fails.
  - Displays `Allowed LogSources` and `Allowed Telemetry Fields` (`data-testid="validator-allowed-schema"`).
  - Provides an expandable **Applied Deterministic Constraints** ledger (`data-testid="validator-applied-constraints"`) showing each gate (`C1`–`C10` or `C0`) and its `PASS`/`FAIL` status.
  - Enhances the **Field Validation Decisions (Stage 9)** table (`data-testid="field-decisions-table"`) with a dedicated `Grounding` badge column (`SUPPORTED` / `UNSUPPORTED` / `UNTRACEABLE` / `NOT_RECORDED`) and source record citations, while preserving `FIELD_DECISIONS_NOT_RECORDED` when absent.

---

## 3. Task C9 — End-to-End DB ↔ API ↔ Browser DOM Agreement

### 3.1 Positive Run (`56e14d61-c19f-48f9-a3a7-2011db81b25d`)

| Verification Dimension | Persisted SQLite / API Value | Browser DOM Value (`1440x900`) | Status |
| :--- | :--- | :--- | :--- |
| `provider_class` | `ControlledDemoLLMProvider` | `ControlledDemoLLMProvider` | **PASS** |
| `model_identifier` | `controlled-deterministic-v1` | `controlled-deterministic-v1` | **PASS** |
| `provider_mode` | `CONTROLLED_TEST_PROVIDER` | `CONTROLLED_TEST_PROVIDER` | **PASS** |
| `evidence_bundle_id` | `2d170b0a-0857-50a2-a60f-19aef9eb4ec5` | `2d170b0a-0857-50a2-a60f-19aef9eb4ec5` | **PASS** |
| `system_prompt_sha256` | `b0f3ad12cac0a025001bcbb6f38c773b2d2315be58875a921a56941699a6599a` | `b0f3ad12cac0a025…` | **PASS** |
| `user_prompt_sha256` | `bcce82f26d2240d7cede2edcf449c2a74a91eda5e2d9ba9fce8f2cdbbf89ca3f` | `bcce82f26d2240d7…` | **PASS** |
| `prompt_capture_status` | `CAPTURED_AT_RUNTIME` | `CAPTURED_AT_RUNTIME` | **PASS** |
| `draft_sha256` | `3b5a4c7d6580ebd2cc180e3e28627c24584e87a65f1e82974b8f7bf0fbbfde69` | `3b5a4c7d6580…` | **PASS** |
| `ui_derived_concise_objective` | `Proposes host process_creation detection targeting Image, CommandLine grounded in 1 cited evidence item(s) before deterministic verification.` | Exact match (`UI_DERIVED_SUMMARY (Not LLM Output)`) | **PASS** |
| Phase 3 `sel_image` / `sel_cmd` Grounding | `SUPPORTED` / `SUPPORTED` | `SUPPORTED` / `SUPPORTED` | **PASS** |
| Phase 4 Compilation Gate | `sigma_compilation_blocked = false` | `COMPILATION_PERMITTED` | **PASS** |
| Phase 4 Applied Constraints | `10/10 PASS` (`C1`–`C10`) | `Applied Deterministic Constraints (10/10 PASS)` | **PASS** |
| Phase 4 Field Decisions Count | `4` (`2 required_field` + `2 selection_condition`, all `ACCEPTED` / `SUPPORTED`) | `4` rows | **PASS** |
| Phase 4 Compiled Sigma YAML | `ecbbfee6-581d-425e-b837-e5fe904c3ef0` | Exact byte-for-byte match | **PASS** |

### 3.2 Negative & Historical Runs Browser Verification

| Run Type & ID | Phase 3 DOM Verification | Phase 4 DOM Verification | Sigma Compilation Blocked? | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Unknown Telemetry Field** (`78bac8b4-e228-450f-97c6-be4448caa8ac`) | `sel_unknown_field` badge = `UNSUPPORTED`; handoff = `STAGE_9_NEEDS_REVISION` | Gate = `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`; Category = `SEMANTIC_GROUNDING_REJECTION`; `ParentCommandLineHallucinated` = `REJECTED` (`UNSUPPORTED`) | Yes (`# No compiled Sigma YAML recorded for this rule`) | **PASS** |
| **Contradictory Conditions** (`29d6b914-9a0a-4741-91ed-645e1f000a9f`) | Shows `sel_img_a and sel_img_b` (`powershell.exe` vs `cmd.exe`) | Gate = `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`; Category = `SEMANTIC_GROUNDING_REJECTION`; table shows `Contradictory detection condition involving 'sel_img_a'` & `'sel_img_b'` (`REJECTED`) | Yes (`0` rules created) | **PASS** |
| **Malformed Draft JSON** (`a95c0f38-162f-4ee4-9d09-cb29174fa4e0`) | Shows schema/parser rejection placeholder | Gate = `SIGMA_COMPILATION_BLOCKED_BY_STAGE_9`; Category = `SCHEMA_REJECTION`; `FIELD_DECISIONS_NOT_RECORDED` | Yes (`0` rules created) | **PASS** |
| **Historical Run Missing Stage 8/9 Provenance** (`run-app44c-hist-missing-s8-s9`) | `PROVIDER_NOT_RECORDED`, `DRAFT_NOT_RECORDED`, `prompt_capture_status = NOT_RECORDED` | `FIELD_DECISIONS_NOT_RECORDED` (zero fabricated `MODIFIED` or `ACCEPTED` rows) | N/A (Historical record) | **PASS** |

---

## 4. Verified 1440x900 Screenshots & Invariants

All 5 PNG screenshots were captured via headless Chrome CDP at `1440x900` under `docs/frontend/app44_scientific_completeness/screenshots/` and verified for PNG header magic bytes and exact dimensions:

1. `app44c_phase3_positive_draft_1440x900.png` (`1440x900`, `741,178` bytes)
2. `app44c_phase4_positive_verified_1440x900.png` (`1440x900`, `683,871` bytes)
3. `app44c_phase4_rejected_unknown_field_1440x900.png` (`1440x900`, `675,713` bytes)
4. `app44c_phase4_rejected_contradictory_1440x900.png` (`1440x900`, `675,676` bytes)
5. `app44c_phase3_historical_not_recorded_1440x900.png` (`1440x900`, `670,926` bytes)

### Authoritative Database & Build Integrity
- **Frontend Production Build (`vue-tsc --noEmit && vite build`):** Exited with code `0` (`1772 modules transformed`, zero TypeScript or bundle errors).
- **Pytest Suite (`tests/test_app44c_llm_validator_explainability.py`):** `3/3` test suites passed (covering all 4 grounding classifications, all 3 contradiction patterns, the 5-intervention sensitivity study, and all 10 fail-closed/historical cases).
- **Authoritative SQLite Database (`data/app.db`) SHA-256:**
  - Pre-run: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`
  - Post-run: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` (`UNMODIFIED_VERIFIED = true`)
