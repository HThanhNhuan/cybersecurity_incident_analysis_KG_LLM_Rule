# AW09-WP02A.3-B0 — Bounded Revision & Controlled Repair Design (`B0-T04`)

**Target Modules:** `backend/detection_spec/draft_revision.py` · `backend/detection_spec/detection_spec_service.py` · `backend/application/services/generation_workflow_service.py`  
**Prior Design Continuity:** Preserves `REVISION_POLICIES = {"R0": 0, "R1": 1, "R2": 3}`, `predicate_preservation` (`detection_weakened`), strict non-fabrication guarantees, and `CONTROLLED_DETERMINISTIC_REPAIR` vs. `GENUINE_LLM_SELF_CORRECTION` provenance separation.

---

## 1. Current Gap Analysis Observed in `draft_revision.py` & `GenerationWorkflowService`

Direct audit (`backend/detection_spec/draft_revision.py:317-540`, `generation_workflow_service.py:1783-1790, 2284-2331`, and `wp02a3_b0_diagnostics.json`) establishes:

1. **Deterministic `T5` Cannot Clear Prompt-Induced Unsupported `log_source.service`:**
   - `T5` (`draft_revision.py:394-404`) only repairs `log_source.category` when `len(required_log_sources) == 1`.
   - When Gemini emitted `"category": "process_creation", "service": "sysmon"` (obeying `PromptBuilder`'s `<sysmon | powershell | ...>` placeholder), `ControlledDeterministicRepairEngine.repair()` returned **`NO_GROUNDED_CORRECTION_AVAILABLE`**.
2. **No Deterministic Handling for Unsupported `dataset` or Missing Multi-Category Alias Alignment:**
   - Similarly, ungrounded `"dataset"` strings fail `C8` with zero deterministic repair rule.
3. **Single-Turn Live LLM Repair Is Unwired in `GenerationWorkflowService`:**
   - `DetectionSpecificationService.generate_specification()` supports `max_repair_attempts` (`0` or `1`, `detection_spec_service.py:241`), building a validated `RepairPromptBuilder` prompt (`REPAIR_SYSTEM_PROMPT_TEMPLATE` / `REPAIR_USER_PROMPT_TEMPLATE`) with anti-leakage checks (`FORBIDDEN_REPAIR_LEAKAGE_KEYS`).
   - However, `GenerationWorkflowService._run_live_generation()` (`L1783-1790`) invokes `spec_service.generate_specification(...)` without forwarding any configurable `max_repair_attempts`, keeping single-turn LLM repair unreachable during workflow runs, AND as noted in `B0-T00`, lines `2334-2337` bind repair invocation IDs self-referentially.
4. **`draft_revision_attempts` Has `0` Historical Live Rows:**
   - Because `revision_policy` defaults to `None` in runtime factory/API entrypoints, bounded `R1`/`R2` deterministic revision was never invoked on the `8` live `NEEDS_REVISION` Gemini runs.

---

## 2. Proposed Minimal & Auditable `B1` Corrections

### 2.1 Deterministic Bounded Transformations (Additions to `ControlledDeterministicRepairEngine`)

Strictly mechanical, provenance-preserving additions (never fabricating indicators, fields, or ATT&CK IDs):
- **`T8 — Ground unsupported `log_source.service`:** When `E_UNSUPPORTED_LOGSOURCE` specifically cites `log_source.service` AND `log_source.category` is already valid in `required_log_sources` AND `service` is not in `compatible_services` / `required_log_sources`:
  - Clear `log_source.service = None` cleanly when `compatible_services` is empty `[]` (neutralizes schema-hint leakage to `service` without weakening any `selection_conditions` or `filters`), OR align to the single `compatible_services` entry only when `len(compatible_services) == 1` and unambiguous.
  - Record an explicit `CLEAR_UNGROUNDED_SERVICE` / `ALIGN_SERVICE` transformation entry in `tx`.
- **`T9 — Clear ungrounded `log_source.dataset`:** When `E_UNSUPPORTED_LOGSOURCE` specifically cites `log_source.dataset` and `supported_datasets` is empty `[]`, set `log_source.dataset = None` (with full audit entry) only when `category` + predicates remain intact (`detection_weakened == False`).
- **Keep `T4` Anti-Weakening Guard Strict:** Never allow `R1`/`R2` to drop all positive `selection_conditions` or drop mandatory predicates silently (`predicate_preservation` continues tracking `valid_predicates_dropped`, `detection_weakened`, `repair_status`). If dropping an ungrounded field leaves `selection_conditions` empty or breaks the boolean condition AST, fail closed (`unrepairable`, `FAILED_NO_GROUNDED_CORRECTION`).

### 2.2 Explicit Separation of Deterministic Revision vs. Live LLM Repair

| Mechanism | Purpose & Provenance Tag | When Used |
|---|---|---|
| **`DetectionSpecificationService` Single-Turn Repair (`max_repair_attempts <= 1`)** | `REPAIR_DRAFT` (`ProviderExecutionTelemetry` recorded with **caller-supplied pre-dispatched `expected_repair_invocation_id`**) | Only under explicit live/experiment policy enabling LLM repair on `NEEDS_REVISION`; fixes subtle citation/condition mistakes via LLM reasoning under anti-leakage `RepairPromptBuilder` |
| **`RevisionOrchestrator` (`R0`/`R1`/`R2`) + `ControlledDeterministicRepairEngine`** | `CONTROLLED_DETERMINISTIC_REPAIR` (`CONTROLLED_TEST` category, `prompt_sha256=None`, `NO_PROMPT_DETERMINISTIC_REPAIR`, persisted in `draft_revision_attempts`) | Deterministic post-validation sanitization (`T1`–`T9`) such as stripping redundant wildcards (`T3`), recomputing `evidence_ids` union (`T6`), or clearing prompt-induced `service`/`dataset` (`T8`/`T9`); **never relabeled as LLM self-correction** |

### 2.3 Exact `GenerationWorkflowService` Wiring Plan for `B1`

1. Expose explicit `enable_single_turn_llm_repair: bool = False` (bounded strictly to `max_repair_attempts <= 1`) on `GenerationWorkflowService`, defaulting cleanly so baseline `R0` / zero-repair comparisons remain deterministic and exact.
2. Pre-generate `expected_repair_inv_id = new_invocation_id()` in `GenerationWorkflowService` whenever single-turn repair is enabled, pass it into `spec_service.generate_specification(..., repair_invocation_id=expected_repair_inv_id)`, and bind `active_expected_inv_id = expected_repair_inv_id` (zero self-referential `repair_inv_id_val` assignment; zero `None` bypass).
3. Ensure both `repair_prompt_exposure` and `draft_revision_attempts` preserve complete, non-fabricated audit trails.
