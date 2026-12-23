# SigmaGen — WP03 Root Cause Investigation & Recovery Plan

**Status:** `READ_ONLY_INVESTIGATION_COMPLETE_AWAITING_HUMAN_APPROVAL`  
**Baseline Preserved:** `WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1` (`32/32` requests, `31` `VERIFICATION_REJECTED`, `1` `MODEL_ABSTENTION`, `0` verified, `0` compiled; `0` new inference calls).

---

## 1. Root Cause Matrix for All 32 Requests (Categories A–F)

Every rejected request in WP03 experienced **compounding** failures across multiple categories (A–F), not a single isolated bug:

| Category | Root Cause | Affected Requests (out of 32) | Observed Mechanism in Code & Outputs |
| --- | --- | --- | --- |
| **A. Knowledge-source coverage gap** | Frozen MITRE/CTI-REALM evidence chunks are narrative prose rather than structured telemetry schemas or atomic `Field op Value` rules. | `32/32` | `evidence_items` contain `mitre_attack` / `cti_realm` analytic descriptions (e.g., *"Detected through Sysmon logs"*) without structured field-value predicates. |
| **B. Retrieval / evidence-admission gap** | Canonical telemetry schemas (`SIGMA_SCHEMA_FIELDS`) and ATT&CK authority objects are not retrieved/hydrated into `grounded_attacks` or `detection_context`. | `32/32` | `grounded_attacks: []` in inspected frozen context even when `detection_context.attack_techniques` is non-empty (`["T1213.006"]`) and `evidence_type: "attack_mapping"` items are admitted. |
| **C. Typed-grounding extraction gap** | `TypedPredicateGroundingServiceR1` + `IntegratedOfflinePipelineA55.build_evidence_bundle` fail to extract `LOGSOURCE` / `DETECTION_FIELD` from narrative telemetry mentions (`TELEMETRY_SOURCE` is ignored in `build_evidence_bundle`). | `32/32` | `integrated_pipeline_a55.py` lines 238–250 only promote `ct == "LOGSOURCE"` (ignoring `TELEMETRY_SOURCE`), `DETECTION_FIELD` canonical keys, and `ATOMIC_PREDICATE_RE` matches (`Field op Value`), leaving `required_log_sources: []` and `required_fields: []` across all 32 requests. |
| **D. Serialization / prompt-construction gap** | `prompt_builder.py` instructs the LLM to pick fields from `detection_context.required_log_sources` and `category_allowed_fields`, but neither `category_allowed_fields` nor `compatible_services` is serialized when grounding is empty. | `32/32` | Without an allowlist in `detection_context`, `gpt-oss:20b` guessed non-Sigma categories (`process`, `network_traffic`, `firewall`, `authentication`, `browser_extension`) and snake_case/ECS fields (`command_line` 13x, `process_name` 4x, `image` 2x, `process.name` 2x). |
| **E. LLM generation error** | Even within raw JSON drafts, the LLM committed structural, citation, and logic errors. | `26/32` | `20` requests: top-level `evidence_ids` != union of component citations; `9` requests (`10` msgs): `Claim support mismatch`; `6` requests (`7` msgs): unsupported ATT&CK IDs; `1` request (`6` msgs): unknown evidence IDs; `1` request (`1` msg): contradictory conditions on `status`; `1` request: missing identifying `log_source` fields; `1` request (`LOC-13-M3`): abstention (`selection_conditions: []`). |
| **F. Validator / schema-contract mismatch** | `verify_proposed_detection_spec` in `typed_predicate_grounding_r1.py` enforces exact PascalCase membership in `SIGMA_SCHEMA_FIELDS[schema_key]` AND requires exact `atomic_by_ev` predicate matches in cited evidence; `RevisionOrchestrator` in `draft_revision.py` was not invoked. | `31/32` | `29` requests (`45` violations) failed `INCOMPATIBLE_SCHEMA`; `2` requests (`2` violations) failed `NO_ATOMIC_PREDICATE_SUPPORT` + `1` `CITED_EVIDENCE_NOT_ADMITTED`; `31` requests failed `spec_validator` (`30` `NEEDS_REVISION`, `1` `REJECTED`). |

*(Per-request breakdown across all 32 requests is preserved in [WP03_LOCAL_VERIFICATION_FAILURE_ANALYSIS.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_VERIFICATION_FAILURE_ANALYSIS.csv).)*

---

## 2. Existing Knowledge Coverage & Missing-Data Analysis

| Knowledge Item | Repository Location | Current Status in WP03 |
| --- | --- | --- |
| **Log sources & platform compatibility** | `LOGSOURCE_PLATFORM_MAP`, `LOGSOURCE_TOKEN_RE`, `TELEMETRY_SERVICE_RE` in `backend/detection_spec/typed_predicate_grounding.py` | **Present in repo, not typed/serialized:** `TELEMETRY_SERVICE_RE` recognizes `sysmon`, `powershell`, `auditd`, etc., but `build_evidence_bundle` (`integrated_pipeline_a55.py` line 238) ignores `TELEMETRY_SOURCE` records. |
| **Canonical telemetry fields** | `SIGMA_SCHEMA_FIELDS` (`typed_predicate_grounding.py` lines 52–63) & `discover_telemetry_schema` (`backend/rule_backend/telemetry_schema.py`) | **Present in repo, not serialized to LLM:** `SIGMA_SCHEMA_FIELDS` covers 10 categories/services (`process_creation`, `file_event`, `registry_event`, `dns_query`, `network_connection`, `process_access`, `sysmon`, `powershell`, `ps_script`, `security`), but is never injected into `detection_context.category_allowed_fields` for frozen tickets. |
| **Supported operators** | `SUPPORTED_OPERATOR_MAP` (`backend/rule_generation/sigma_compiler.py` lines 39–46) | **Present & followed by LLM:** `48/48` selection operators in the 32 responses used valid operators (`contains`: 24, `equals`: 20, `regex`: 4). |
| **Detection predicates** | `ATOMIC_PREDICATE_RE` (`typed_predicate_grounding_r1.py`) | **Absent from frozen MITRE narrative chunks:** Narrative CTI text rarely uses literal `Field op Value` syntax, causing `0` atomic predicates in WP03. |
| **Event types / Event IDs & correlation** | `data/app.db` / `SIGMA_SCHEMA_FIELDS` | **Partially absent from frozen catalog:** `EventID` is in `SIGMA_SCHEMA_FIELDS`, but incident-specific Event ID mappings and multi-event correlation rules are absent from the frozen catalog. |
| **Evidence provenance** | `EvidenceBundle` / `ProvenanceSummary` (`integrated_pipeline_a55.py`) | **Present and preserved.** |

**Supplemental Sources (Only Where Genuine Gaps Exist):**
- Authoritative Sigma taxonomy / logsource-to-field specification (extending `SIGMA_SCHEMA_FIELDS` with canonical aliases such as `process` -> `process_creation`, `network_traffic` -> `network_connection`, and field case/alias normalization `command_line` -> `CommandLine`, `image` -> `Image`).
- Incident-grounded telemetry sample schema (`telemetry_schema.py`) when real or replay logs exist for a ticket.

---

## 3. Existing Architecture & Contract Assessment

- **`integrated_pipeline_a55.py`:** `build_evidence_bundle` enforces strict provenance, but drops `TELEMETRY_SOURCE` from `required_log_sources` and never populates `category_allowed_fields` or `compatible_services` in `detection_context` (fields that `prompt_builder.py` lines 70–71 explicitly tell the LLM to consult).
- **`typed_predicate_grounding_r1.py`:** `verify_proposed_detection_spec` is fail-closed and sound against prompt-injection/ungrounded claims, but requires exact case-sensitive `SIGMA_SCHEMA_FIELDS` match and exact `atomic_by_ev` predicate match, making verification impossible when the input bundle itself has `required_fields: []` and `atomic_by_ev: {}`.
- **`prompt_builder.py`:** `SYSTEM_PROMPT_TEMPLATE` (`condition_aligned_v1`) already matches `sigma_compiler.py` condition contracts (`condition_validation.valid == True` on `31/31` non-abstaining drafts).
- **`draft_revision.py`:** `ControlledDeterministicRepairEngine` + `RevisionOrchestrator` **already exist** with deterministic repairs `T1` (drop unknown IDs), `T2` (lexical citation reassignment), `T3` (wildcard strip), `T4` (drop unknown-field components), `T5`/`T8`/`T9` (bounded logsource/service/dataset alignment), `T6` (top-level `evidence_ids` union recomputation — which alone fixes `20/31` WP03 specs!), and `T7` (drop ungrounded ATT&CK entries — which fixes `6/31` WP03 specs!). However, `RevisionOrchestrator` was never wired into the WP03 execution/evaluation pipeline.
- **`detection_spec_validator.py` & `sigma_compiler.py`:** Both contracts are aligned on operators and condition grammar; failures were upstream grounding + LLM field naming + uninvoked deterministic revision.

---

## 4. Minimal Recovery Plan (Exact File-Level Scope — Pending Approval)

1. **Pre-generation grounding completeness check (`backend/detection_spec/integrated_pipeline_a55.py`):**
   - Add a deterministic pre-generation readiness flag on `DetectionContext` (`grounding_completeness`: `COMPLETE` | `LOGSOURCE_ONLY` | `INSUFFICIENT_TELEMETRY`) so downstream stages distinguish absent telemetry knowledge from LLM failure before calling an LLM.
2. **Authoritative telemetry grounding (`backend/detection_spec/typed_predicate_grounding_r1.py`, `backend/detection_spec/integrated_pipeline_a55.py`):**
   - Promote grounded `TELEMETRY_SOURCE` records (e.g., `sysmon`, `powershell`) into `required_log_sources` / `compatible_services` via `LOGSOURCE_PLATFORM_MAP` and `SIGMA_SCHEMA_FIELDS`.
   - Serialize `category_allowed_fields` (from `SIGMA_SCHEMA_FIELDS` / `telemetry_schema.py`) and `compatible_services` into `detection_context` equivalently for **both M2 and M3** (preserving strict KG isolation: base telemetry schema is identical across arms; KG only contributes graph-discovered evidence and relations).
   - Hydrate `grounded_attacks` from `detection_context.attack_techniques` + authoritative MITRE metadata when `attack_mapping` evidence is admitted.
3. **Grounded structured generation (`backend/detection_spec/prompt_builder.py` — new versioned prompt `grounded_telemetry_v1`):**
   - Keep `condition_aligned_v1` frozen for historical WP03; introduce a new versioned prompt instructing exact PascalCase field names from `detection_context.category_allowed_fields` and explicit abstention (`selection_conditions: []`) when `grounding_completeness == INSUFFICIENT_TELEMETRY`.
4. **Controlled revision & safe abstention (`backend/detection_spec/draft_revision.py`, `backend/detection_spec/detection_spec_service.py`):**
   - Enable `RevisionOrchestrator(policy="R1_SINGLE_REVISION")` using `ControlledDeterministicRepairEngine` (`T1`, `T3`, `T4`, `T5`, `T6`, `T7`, `T8`, `T9`) plus a deterministic PascalCase Sigma field-alias canonicalizer (`command_line` -> `CommandLine`, `image` -> `Image`, etc.) when the target field is in `category_allowed_fields`.
   - Never fabricate evidence support or repair `CLAIM_SUPPORT_MISMATCH` / `CONTRADICTED` predicates deterministically; route unrepairable drafts to safe abstention or bounded LLM re-generation.

**Engineering Recovery vs. Independent Scientific Evaluation:** All changes above apply **only** to a newly versioned pipeline/prompt (`v2` / `grounded_telemetry_v1`), leaving frozen WP03 manifests, `APP-4.4C-SUP`, `APP-4.4D`, and the 32 completed local baseline outputs completely untouched.

---

## 5. Offline Test Plan & Acceptance Criteria

Before any live inference:
1. **Unit tests for telemetry grounding & M2/M3 equivalence:** Verify `build_evidence_bundle` populates identical `category_allowed_fields` and `compatible_services` for M2 and M3 while preserving zero graph leakage into M2.
2. **Offline replay on the 32 frozen WP03 raw responses (zero LLM calls):** Run `ControlledDeterministicRepairEngine` (`T1`–`T9`) on the 31 existing `VERIFICATION_REJECTED` outputs to measure exact deterministic resolution of `TOP_LEVEL_EVIDENCE_INCONSISTENCY` (`20`), `UNSUPPORTED_ATTACK_MAPPING` (`7`), and `UNKNOWN_EVIDENCE_ID` (`6`).
3. **Validator & compiler contract tests:** Verify canonicalized `DetectionSpecification` passes `DetectionSpecValidator` and `DeterministicSigmaCompiler` (`PySigmaAdapter`) without weakening any gate.
4. **Definition of Done:** `100%` offline pytest pass (`0` skipped), `0` modifications to frozen WP03/APP-4.4C-SUP/APP-4.4D artifacts, and verified M2/M3 base-telemetry parity.

---

## 6. Supplemental Pilot Proposal (Separately Versioned)

- **Pilot ID:** `WP03_LOCAL_RECOVERY_PILOT_V2` (separate manifest, ledger, and output directory).
- **Scope:** `2` paired incidents (`4` requests max):
  1. `TKT-8840` (`M2` + `M3`): representative case where M3 cited KG-exclusive evidence (`e799d6a0-51f4-5035-b308-32afa80cb86c`).
  2. `TICKET-LIVE-E2E-003` (`M2` + `M3`): representative abstention case (`LOC-13-M3`) to test whether grounded `category_allowed_fields` + `R1` deterministic revision converts abstention/rejection into a verified Sigma rule without weakening gates.
- **Model & Budget:** Same local `gpt-oss:20b` (`MXFP4`, `num_gpu=0`, `num_ctx=16384`, `num_predict=8192`), `4` dispatches max, `0` Groq calls.

---

## 7. Risks & Scientific Limitations

- **Narrative CTI vs. Telemetry Grounding Gap:** Even with `SIGMA_SCHEMA_FIELDS` serialized, MITRE ATT&CK prose chunks may still lack incident-specific atomic `Field op Value` assertions required by `verify_proposed_detection_spec` (`NO_ATOMIC_PREDICATE_SUPPORT`) unless `C0` distinguishes narrative reference guidance from telemetry-replay verification or supplemental structured telemetry is available.
- **Revision Confounding:** Deterministic repair (`T1`–`T9`) improves engineering compilability, so raw pre-revision vs. post-revision metrics must be reported separately in the thesis to avoid overstating raw LLM or KG capability.
- **No Ground-Truth Leakage:** Recovery prompts must never inject ground-truth labels, expected ATT&CK IDs, or target Sigma YAML.
