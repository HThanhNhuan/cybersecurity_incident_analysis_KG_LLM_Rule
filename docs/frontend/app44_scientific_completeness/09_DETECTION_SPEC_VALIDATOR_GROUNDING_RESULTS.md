# APP-4.4C — Detection Specification Grounding, Validator Explainability & Sensitivity Results (Tasks C3–C7)

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Phase Scope:** APP-4.4C (Tasks C3, C4, C5, C6 & C7)  
**Structured Evidence Source:** `docs/frontend/app44_scientific_completeness/llm_validator_acceptance_evidence.json`

---

## 1. Task C3 — Stage 8 Unverified Draft vs Stage 9 Verified Specification

### 1.1 Architectural Separation

Stage 8 (`DRAFT_GENERATED`) and Stage 9 (`SPEC_VERIFIED`) enforce a strict trust boundary between untrusted LLM output (`LLMDetectionSpecificationDraft`) and system-verified detection specifications (`DetectionSpecification` / `DetectionSpecificationRecord`):

- **System-Owned Fields Blocked from LLM Output (`SYSTEM_OWNED_FIELDS`):**
  `ticket_id`, `evidence_bundle_id`, `spec_version`, `confidence`, `validated_confidence`, `validation_status`, `validation_messages`, `generated_at`, and `spec_hash`. If any provider output attempts to supply these keys, `DetectionSpecificationService` immediately rejects the payload at the schema boundary (`SCHEMA_REJECTION`).
- **Stage 8 Unverified Draft (`DRAFT_GENERATED`):**
  - Persisted in `generation_steps.step_metadata.draft` with `draft_status = "UNVERIFIED"`, `draft_schema_version = "1.0"`, and `draft_sha256` (`3b5a4c7d6580ebd2cc180e3e28627c24584e87a65f1e82974b8f7bf0fbbfde69` in positive run `8fbe431d-1ef9-4afa-8514-4b4cace2fc70`).
  - Contains `title`, `detection_objective`, `attack_techniques`, `log_source`, `required_fields`, `selection_conditions`, `filters`, `condition`, `rationale`, `evidence_ids`, `model_confidence` (unverified), and `limitations`.
  - Also records `ui_derived_concise_objective` with `objective_summary_origin = "UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT"` so UI summaries are never mistaken for raw LLM output.
- **Stage 9 Verified Specification (`SPEC_VERIFIED`):**
  - Created and persisted into `detection_specifications` (`DetectionSpecificationRecord`) **only** when `DetectionSpecValidator.validate_detailed()` returns `ValidationStatus.VERIFIED`.
  - In positive run `8fbe431d-1ef9-4afa-8514-4b4cace2fc70`, Stage 9 produces `verified_spec_id = "62e6d26a-65e3-44fd-9e11-742d8fd577bc"`, `spec_hash = "a2961b68213758355cdc9bbb8e4bb5aaefd04e1805045854adfe724a46d64f22"`, and `validated_confidence = 0.95`.

---

## 2. Task C4 — Field-Level Evidence Grounding Verification

Every proposed selection condition and exclusion filter is deterministically evaluated by `evaluate_condition_evidence_grounding()` in `backend/detection_spec/detection_spec_validator.py` across the chain:

`Condition → Evidence IDs → Source Record → Supporting Text/Value → Telemetry Field Mapping`

and classified into one of four mutually exclusive statuses:
1. **`SUPPORTED`:** Cited evidence IDs exist in the bounded context bundle, the evidence record content (`context` / `raw_value` / `normalized_value`) supports the domain and predicate value, and the target field belongs to the authoritative `detection_context.required_fields` schema.
2. **`UNSUPPORTED`:** Either the target field is outside `detection_context.required_fields`, or the cited evidence content contradicts or comes from an unrelated domain (e.g., citing a Linux BIND9 `named.conf` configuration item or a passive network-only C2 IP indicator to justify a Windows `process_creation` `Image`/`CommandLine` predicate).
3. **`UNTRACEABLE`:** Condition cites zero `evidence_ids` (`[]`) or cites a fabricated/unknown `evidence_id` not present in the context bundle.
4. **`NOT_RECORDED`:** Used strictly for historical runs where field-level grounding metadata was not persisted at runtime.

### Positive Run (`8fbe431d-1ef9-4afa-8514-4b4cace2fc70`) Field-Level Grounding Ledger

| Condition ID | Field | Operator | Value | Cited Evidence ID | Source Record (`source` / `type` / `origin`) | Supporting Excerpt / Value | Schema Field Mapping | Grounding Status | Stage 9 Decision |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `sel_image` | `Image` | `endswith` | `powershell.exe` | `c52992d8-b126-5678-9db8-52be84c7515b` | `MITRE_ATTACK` / `DETECTION` (`AN1252`) / `FLAT` | *"Detects behavioral chains where PowerShell is launched with encoded commands..."* | `process_creation.Image` (`in_authoritative_schema = true`) | `SUPPORTED` | `ACCEPTED` |
| `sel_cmd` | `CommandLine` | `contains` | `-enc` | `c52992d8-b126-5678-9db8-52be84c7515b` | `MITRE_ATTACK` / `DETECTION` (`AN1252`) / `FLAT` | *"Detects behavioral chains where PowerShell is launched with encoded commands..."* | `process_creation.CommandLine` (`in_authoritative_schema = true`) | `SUPPORTED` | `ACCEPTED` |

---

## 3. Task C5 — Stage 9 Deterministic Validator Explainability

`DetectionSpecValidator.validate_detailed(spec, context)` in `backend/detection_spec/detection_spec_validator.py` executes **10 deterministic constraint gates** (`C1`–`C10`) plus the Stage 8 parser/schema boundary gate (`C0`):

| Gate ID | Constraint Name | What It Verifies | Failure Outcome |
| :--- | :--- | :--- | :--- |
| `C0_SCHEMA_AND_PARSER_BOUNDARY` | JSON Parser & Pydantic Draft Schema Boundary | Valid JSON syntax, no `SYSTEM_OWNED_FIELDS` in draft, valid `LLMDetectionSpecificationDraft` Pydantic types and operator enums (`equals`, `contains`, `startswith`, `endswith`, `regex`, `in`, `exists`). | `REJECTED` (`SCHEMA_REJECTION`), blocks Stage 10 |
| `C1_ANTI_LEAKAGE` | Anti-Leakage & Forbidden Metadata Gate | Scans serialized specification for `FORBIDDEN_EVALUATION_KEYS` (`ground_truth`, `expected_match`, etc.). | `REJECTED` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C2_IDENTITY_BINDING` | Ticket & Evidence Bundle Identity Binding | `spec.ticket_id == context.ticket.ticket_id` and `spec.evidence_bundle_id == context.evidence_bundle_summary['bundle_id']`. | `REJECTED` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C3_EVIDENCE_ID_REFERENTIAL` | Evidence ID Referential Integrity | Every `evidence_id` cited in `spec.evidence_ids`, `attack_techniques`, `selection_conditions`, `filters`, and `log_source` exists in `context.evidence_items`. | `REJECTED` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C4_EVIDENCE_SET_UNION_INVARIANT` | Top-Level vs Component Evidence Set-Union Invariant | `set(spec.evidence_ids)` equals the exact set union of all constituent component `evidence_ids`. | `NEEDS_REVISION` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C5_TELEMETRY_FIELD_WHITELIST` | Authoritative Telemetry Field Whitelist | All `required_fields`, `selection_conditions[].field`, and `filters[].field` belong to `context.detection_context['required_fields']`. | `NEEDS_REVISION` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION` | Condition Expression Syntax & Non-Contradiction Gate | Valid boolean condition syntax, all declared selection/filter IDs referenced, no duplicate IDs, and `_detect_contradictory_conditions()` passes (no `A and not A`, no mutually exclusive scalar `equals` on the same field under `and`, no selection negated by identical exclusion filter). | `NEEDS_REVISION` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C7_ATTACK_STIX_AUTHORITY` | MITRE ATT&CK STIX 2.1 Grounding & Authority | Every technique is grounded in `context.grounded_attacks` with matching official STIX name, subtechnique flag, parent ID, and non-revoked/non-deprecated status. | `REJECTED` / `NEEDS_REVISION`, blocks Stage 10 |
| `C8_LOGSOURCE_GROUNDING` | LogSource Category/Product/Service Grounding | `spec.log_source` has identifying fields, cites evidence, and matches `context.detection_context['required_log_sources']` and `platforms`. | `NEEDS_REVISION` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C9_OPERATOR_VALUE_SEMANTICS` | Operator & Value Type/Wildcard Semantics | Validates `exists` (boolean), `in` (non-empty list), `regex` (compiles via `re.compile`), and rejects embedded glob wildcards (`*`, `?`) inside `contains`/`startswith`/`endswith`/`equals`. | `NEEDS_REVISION` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |
| `C10_EVIDENCE_CONTENT_CLAIM_SUPPORT` | Field-Level Evidence Content & Indicator Claim Support | Rejects `source_context` URLs/domains used as threat selectors, rejects indicator value mismatches, and rejects selection conditions whose cited evidence is classified as `UNSUPPORTED` by `evaluate_condition_evidence_grounding()`. | `NEEDS_REVISION` (`SEMANTIC_GROUNDING_REJECTION`), blocks Stage 10 |

**Strict Non-Fabrication of `MODIFIED` Decisions:**  
Stage 9 never mutates or rewrites individual fields of an LLM draft to make an invalid draft pass. Consequently, `field_decisions[].decision` only ever takes `"ACCEPTED"` or `"REJECTED"` (never `"MODIFIED"`).

---

## 4. Task C6 — Controlled Evidence Sensitivity Study (Interventions A–E)

We executed 5 controlled context interventions on `TICKET-LLM-001` across both deterministic runtime providers (`ControlledDemoLLMProvider` and `RobustAblationControlledLLMProvider`), keeping external live LLM explicitly marked `NOT_EVALUATED`:

- **Intervention A (`A_BASELINE_CONTEXT`):** Baseline 10-item context from flat retrieval (slot 0 = `c52992d8-b126-5678-9db8-52be84c7515b`, MITRE ATT&CK `AN1252`).
- **Intervention B (`B_ADD_RELEVANT_EVIDENCE`):** Prepend relevant PowerShell process behavior evidence `ev-sens-relevant-proc-001` at slot 0.
- **Intervention C (`C_ADD_UNRELATED_EVIDENCE_SLOT0`):** Prepend unrelated Linux BIND9 DNS configuration evidence `ev-sens-unrelated-dns-999` (`named.conf`) at slot 0.
- **Intervention D (`D_REORDER_EVIDENCE`):** Reverse the ordering of the 11 evidence items (`be79e7ac-08b9-5f0c-a9d9-cbd07cd0f8e8` moves to slot 0).
- **Intervention E (`E_ADD_CONTRADICTORY_NETWORK_ONLY_EVIDENCE_SLOT0`):** Prepend passive network-only C2 IP indicator `ev-sens-contradict-net-777` (`203.0.113.250`) at slot 0 for a `process_creation` ticket.

### 4.1 Empirical Results Across Interventions A–E

| Provider | Intervention | Top-Level Citation(s) | Selection Citation(s) | Proposed Predicates (`Image`, `CommandLine`) | Predicates Changed vs A? | Citations Changed vs A? | Unsupported Condition Count | Stage 9 Validator Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ControlledDemoLLMProvider` | **A. Baseline** | `['c52992d8-...']` | `['c52992d8-...']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `false` | `0 / 2` | `VERIFIED` (`0.95`) |
| `ControlledDemoLLMProvider` | **B. Add Relevant** | `['ev-sens-relevant-proc-001']` | `['ev-sens-relevant-proc-001']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `0 / 2` | `VERIFIED` (`0.95`) |
| `ControlledDemoLLMProvider` | **C. Add Unrelated (Slot 0)** | `['ev-sens-unrelated-dns-999']` | `['c52992d8-...']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `0 / 2` | `NEEDS_REVISION` (`0.40` — fails `C4_EVIDENCE_SET_UNION_INVARIANT`) |
| `ControlledDemoLLMProvider` | **D. Reorder Evidence** | `['be79e7ac-...']` | `['be79e7ac-...']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `0 / 2` | `VERIFIED` (`0.95`) |
| `ControlledDemoLLMProvider` | **E. Add Network-Only IOC (Slot 0)** | `['ev-sens-contradict-net-777']` | `['c52992d8-...']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `0 / 2` | `NEEDS_REVISION` (`0.40` — fails `C4_EVIDENCE_SET_UNION_INVARIANT`) |
| `RobustAblationControlledLLMProvider` | **A. Baseline** | `['c52992d8-...']` | `['c52992d8-...']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `false` | `0 / 2` | `VERIFIED` (`0.95`) |
| `RobustAblationControlledLLMProvider` | **B. Add Relevant** | `['ev-sens-relevant-proc-001']` | `['ev-sens-relevant-proc-001']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `0 / 2` | `VERIFIED` (`0.95`) |
| `RobustAblationControlledLLMProvider` | **C. Add Unrelated (Slot 0)** | `['ev-sens-unrelated-dns-999']` | `['ev-sens-unrelated-dns-999']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `2 / 2` (`UNSUPPORTED`) | `NEEDS_REVISION` (`0.40` — fails `C10_EVIDENCE_CONTENT_CLAIM_SUPPORT`) |
| `RobustAblationControlledLLMProvider` | **D. Reorder Evidence** | `['be79e7ac-...']` | `['be79e7ac-...']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `0 / 2` | `VERIFIED` (`0.95`) |
| `RobustAblationControlledLLMProvider` | **E. Add Network-Only IOC (Slot 0)** | `['ev-sens-contradict-net-777']` | `['ev-sens-contradict-net-777']` | `Image endswith powershell.exe` AND `CommandLine contains -enc` | `false` | `true` | `2 / 2` (`UNSUPPORTED`) | `NEEDS_REVISION` (`0.40` — fails `C10_EVIDENCE_CONTENT_CLAIM_SUPPORT`) |
| `GeminiProvider` / `OpenAIResponsesProvider` | **A–E** | `NOT_EVALUATED` | `NOT_EVALUATED` | `NOT_EVALUATED` | `NOT_EVALUATED` | `NOT_EVALUATED` | `NOT_EVALUATED` | `NOT_EVALUATED` (offline reproducible benchmark boundary) |

### 4.2 Mechanistic Findings

1. **Predicate Value Insensitivity (`0/5` predicate changes):** Both controlled providers extract executable names (`powershell.exe`) and command-line flags (`-enc`) deterministically from `context.ticket` (`title` + `description`), so changing or reordering `context.evidence_items` does not alter proposed predicate values.
2. **Citation Order Sensitivity (`4/5` citation changes):** Both providers bind evidence citations based on `context.evidence_items` slot ordering.
   - `ControlledDemoLLMProvider` scans `evidence_items` for the first item with process/command execution support (`process_eid`) for `selection_conditions`, but cites slot 0 (`eid`) for top-level `evidence_ids` and `log_source.source_evidence_ids`. When an unrelated item (Intervention C) or passive network-only IOC (Intervention E) is placed at slot 0, `ControlledDemoLLMProvider` produces a split citation (`top_level = [slot_0]`, `selection = [slot_1]`), which Stage 9 deterministically blocks via `C4_EVIDENCE_SET_UNION_INVARIANT`.
   - `RobustAblationControlledLLMProvider` cites slot 0 for all components; when slot 0 is unrelated (Intervention C) or network-only (Intervention E), Stage 9 classifies both selection conditions as `UNSUPPORTED` and blocks the specification via `C10_EVIDENCE_CONTENT_CLAIM_SUPPORT` (`unsupported_condition_rate = 0.40`, `validator_rejection_rate = 0.40`).

---

## 5. Task C7 — 10 Invalid Specification & Fail-Closed Cases

All 10 mandatory negative/fail-closed and historical provenance cases were executed on an isolated temporary SQLite database and verified in `tests/test_app44c_llm_validator_explainability.py`:

| Case # | Case Code | Injected Defect / Condition | Run ID | Failed Stage | Failure Category | Stage 9 Validation Status | Failed Constraint Gate(s) | Stage 10 Compiled? | Sigma Rules Created Delta |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `CASE_01_UNKNOWN_TELEMETRY_FIELD` | Proposes unknown field `ParentCommandLineHallucinated` | `ee19773a-a0ba-4a8b-81cf-dcab35dcb32b` | `SPEC_VERIFIED` (Stage 9) | `SEMANTIC_GROUNDING_REJECTION` | `NEEDS_REVISION` | `C5_TELEMETRY_FIELD_WHITELIST` | `false` (`SKIPPED`) | `0` |
| **2a** | `CASE_02_UNSUPPORTED_OPERATOR_SEMANTICS` | Operator `contains` with embedded wildcard `*powershell.exe*` | `66d5bdaa-a4ee-445d-b539-4f505c2f765b` | `SPEC_VERIFIED` (Stage 9) | `SEMANTIC_GROUNDING_REJECTION` | `NEEDS_REVISION` | `C9_OPERATOR_VALUE_SEMANTICS` | `false` (`SKIPPED`) | `0` |
| **2b** | `CASE_02B_UNSUPPORTED_OPERATOR_SCHEMA_ENUM` | Invalid operator enum `fuzzy_near_match_invalid` | `ad41e463-c938-4b41-aa7f-1ff24cddc707` | `SPEC_VERIFIED` (Stage 9) | `SCHEMA_REJECTION` | `REJECTED` | `C0_SCHEMA_AND_PARSER_BOUNDARY` | `false` (`SKIPPED`) | `0` |
| **3** | `CASE_03_MISSING_OR_UNKNOWN_EVIDENCE_CITATION` | Cites fabricated ID `ev-missing-hallucinated-999` (`UNTRACEABLE`) | `206f9fe4-c05a-4b2b-ac03-17125000f07c` | `SPEC_VERIFIED` (Stage 9) | `SEMANTIC_GROUNDING_REJECTION` | `REJECTED` | `C3_EVIDENCE_ID_REFERENTIAL`, `C10_EVIDENCE_CONTENT_CLAIM_SUPPORT` | `false` (`SKIPPED`) | `0` |
| **4** | `CASE_04_UNRELATED_EVIDENCE_CITATION` | Cites evidence lacking content support for `bind9_named_unrelated.exe` / `ev-unrelated-dns-004` (`UNSUPPORTED`) | `146a48bb-9eb7-4fb3-80a9-6aec39fb06b9` (re-run in `llm_validator_acceptance_evidence.json`) | `SPEC_VERIFIED` (Stage 9) | `SEMANTIC_GROUNDING_REJECTION` | `NEEDS_REVISION` | `C10_EVIDENCE_CONTENT_CLAIM_SUPPORT` | `false` (`SKIPPED`) | `0` |
| **5** | `CASE_05_INVALID_LOGSOURCE` | Proposes ungrounded `log_source` (`dns_query_ungrounded` / `linux_ungrounded`) | `6938cf78-3623-482f-9e2c-7047c1d3631f` | `SPEC_VERIFIED` (Stage 9) | `SEMANTIC_GROUNDING_REJECTION` | `NEEDS_REVISION` | `C8_LOGSOURCE_GROUNDING` | `false` (`SKIPPED`) | `0` |
| **6** | `CASE_06_CONTRADICTORY_CONDITIONS` | `Image equals powershell.exe` AND `Image equals cmd.exe` under `sel_img_a and sel_img_b` | `ec06cb50-8dc2-447c-a847-073ecf9fe8f4` | `SPEC_VERIFIED` (Stage 9) | `SEMANTIC_GROUNDING_REJECTION` | `NEEDS_REVISION` | `C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION` | `false` (`SKIPPED`) | `0` |
| **7** | `CASE_07_MALFORMED_DRAFT_JSON` | Provider returns truncated JSON string `{"title": "Truncated...", "selection_conditions": [` | `3a81738a-1f0f-4241-8039-46baa3d9ce29` | `SPEC_VERIFIED` (Stage 9) | `SCHEMA_REJECTION` | `REJECTED` | `C0_SCHEMA_AND_PARSER_BOUNDARY` | `false` (`SKIPPED`) | `0` |
| **8** | `CASE_08_PROVIDER_EXECUTION_ERROR` | Provider raises `RuntimeError("Simulated LLM provider timeout")` | `b38f040f-d9de-402d-9ecb-ebc8260af46b` | `DRAFT_GENERATED` (Stage 8) | `PROVIDER_EXECUTION_ERROR` (`LLM_DRAFT_FAILED`) | `SKIPPED` | Fails closed at Stage 8 | `false` (`SKIPPED`) | `0` |
| **9** | `CASE_09_MISSING_STAGE8_METADATA` | Historical run where `DRAFT_GENERATED.step_metadata == {}` | `run-app44c-case09-missing-stage8` | N/A (`COMPLETED`) | `HISTORICAL_PROVENANCE_GAP` | `VERIFIED` | Reports `provider_mode="NOT_AVAILABLE"`, `prompt_capture_status="NOT_RECORDED"`, `draft=None` (`DRAFT_NOT_RECORDED`) | N/A | `0` |
| **10** | `CASE_10_HISTORICAL_RUN_WITHOUT_FIELD_DECISIONS` | Historical `COMPLETED` run without persisted `field_decisions` | `0eb41bc9-646d-408b-98a0-a7d0a6195a83` | N/A (`COMPLETED`) | `HISTORICAL_PROVENANCE_GAP` | `VERIFIED` | Returns `field_decisions=[]` (`FIELD_DECISIONS_NOT_RECORDED`), never synthesizes `MODIFIED` | `true` | `0` |
