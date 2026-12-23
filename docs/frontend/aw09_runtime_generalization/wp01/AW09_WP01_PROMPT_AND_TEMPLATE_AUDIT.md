# AW09-WP01 — Prompt, Template & Hardcoding Audit (WP01-A / WP01-C)

**Workstream:** `WP01-A` & `WP01-C`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Date (UTC):** `2026-12-02`

---

## 1. Prompt Templates & Dynamic Context Construction

### 1.1 `DetectionPromptBuilder` (`backend/detection_spec/prompt_builder.py:1-246`)

`DetectionPromptBuilder` builds a generic structural system + user prompt without hardcoded case rules:
- **System instructions:** Instructs model to output JSON matching `LLMDetectionSpecificationDraft` (`12` model-owned fields only, strictly excluding `SYSTEM_OWNED_FIELDS` such as `spec_hash`, `validation_status`, `validated_confidence`, `ticket_id`, `bundle_id`), and enforces the **`EVIDENCE CONSISTENCY INVARIANT`**: `set(top_level evidence_ids) == COMPONENT_EVIDENCE` (added after OpenAI Attempt #2 in `outputs/live_llm_pilot/llm12b_live_pilot_report.md:22`).
- **Untrusted delimiter escaping:** User context JSON (`DetectionGenerationContext`) is serialized deterministically (stripping `assembled_at` to preserve cache/fingerprint stability) and wrapped inside `<UNTRUSTED_SECURITY_DATA>...</UNTRUSTED_SECURITY_DATA>` after escaping any embedded delimiter tags (`prompt_builder.py`).

### 1.2 `DetectionContextAssembler` (`backend/detection_spec/context_assembler.py:1-429`) & Budget (`context_models.py:1-107`)

- **Hard Token/Char Budgets (`DetectionContextBudget`):** `max_evidence_items=20`, `max_context_chars=32000`, `max_evidence_raw_chars=500`, `max_evidence_context_chars=500`.
- **Structural Defect #1 — No Graph Context Slot:** `DetectionGenerationContext` (`context_models.py`) contains ticket metadata, required fields/log sources, and `evidence_items`, but **no `graph_context`, `kg_paths`, or `kg_triples` field** despite `EvidenceBundle.graph_context` (up to `max_graph_context_edges=25`) being built upstream.
- **Structural Defect #2 — Unimplemented Token Estimator:** `CONTEXT_BUILT.step_metadata` records `"bounded_token_estimate": "NOT_AVAILABLE"` (`generation_workflow_service.py` / run `108a4177` metadata).
- **Structural Defect #3 — Mismatched Field/Service Schema Expectations with External LLMs:**
  In `outputs/llm_stability_gemini_final/llm_stability_trials.csv`, **8 out of 9** schema-valid `gemini-3.6-flash` responses on `TICKET-LLM-001` and `TICKET-LIVE-E2E-002` were rejected by `DetectionSpecValidator` (`NEEDS_REVISION`, `0.40` confidence) because Gemini populated `log_source.service = "powershell"` or `"sysmon"` alongside `category = "process_creation"`. Because `GroundingContractAdapter` sets `required_log_sources = ["process_creation"]` (category only, `service` omitted) and runtime `GenerationWorkflowService:1145-1146` disables LLM repair (`max_repair_attempts=0`), **88.9% of valid Gemini drafts immediately fail Stage 9 and abort the run.**

---

## 2. Inventory of Hardcoded Constraints & Case-Specific Branches

| Component & Locator | Exact Hardcoding / Constraint | Impact on Generalization |
|---|---|---|
| **`GroundingContractAdapter`** (`backend/application/integration/grounding_contract_adapter.py:165-177`) | Mutually exclusive `if process ... elif network ... else fail-closed` branch allowing ONLY: (1) `required_fields=['Image', 'CommandLine']`, `required_log_sources=['process_creation']`; OR (2) `required_fields=['DestinationIp', 'DestinationPort']`, `required_log_sources=['network_connection']`. | **Critical bottleneck:** Any ticket involving registry persistence, file creation (`devicefileevents.jsonl` exists on disk!), DNS, `process_access` (`Event ID 10`), authentication, cloud/O365 logs, or **multi-behavior** (process + network) either collapses into 1 category or fails closed with `APPLICATION_INTEGRATION_BLOCKER`. |
| **`ControlledDemoLLMProvider`** (`backend/application/integration/controlled_demo_llm_provider.py:126-173`) | Strictly rejects any context where `set(required_fields) != {'Image', 'CommandLine'}` or `required_log_sources != ['process_creation']` (`lines 126-131`). Uses regex for `.exe` or 6 hardcoded binaries (`powershell`, `pwsh`, `cmd`, `schtasks`, `certutil`, `rundll32`) and `-flag`/`/flag` or hardcoded keyword rules (`encoded`/`base64` -> `"-enc"`, `create` -> `"/create"`). Always emits fixed template `condition: "sel_image and sel_cmd"` and title `"Grounded Detection Rule for {executable}"`. | Even **valid network tickets** (`TICKET-LIVE-NET-001`) that pass `GroundingContractAdapter` fail at Stage 8 because `ControlledDemoLLMProvider` rejects `network_connection`. Behavioral tickets without `.exe` + flag fail closed (`TICKET-LIVE-NEG-001`). Rules miss variants (`-EncodedCommand`, `procdump64.exe`, `comsvcs.dll`). |
| **`ControlledDeterministicRepairEngine`** (`backend/detection_spec/draft_revision.py`) | Deterministic heuristic patcher (`CONTROLLED_DETERMINISTIC_REPAIR`), distinct from `RepairPromptBuilder` (`DetectionSpecificationService` LLM single-repair). | Not invoked in live API workflow (`revision_policy=None` in `dependencies.py`). |
| **`GenerationWorkflowService` KG Log Strings** (`generation_workflow_service.py:1069-1071`) | Hardcodes `"kg_triples_injected_count": 0` and `"kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 0"` directly in step metadata! | Confirms structurally that KG triples are never injected into the prompt by the workflow service. |
| **`ReplayWorkflowService._resolve_executable_rule()`** (`replay_workflow_service.py:150-217`) | Line `169`: matches frozen benchmark rules via `if data.get("title") == rule_rec.title or case_id in rule_rec.logical_rule_id.lower()`. Hardcodes local MDE `deviceprocessevents.jsonl` normalization (`FolderPath/FileName -> Image`, `ProcessCommandLine -> CommandLine`). `devicenetworkevents.jsonl` missing -> `TELEMETRY_MISSING`. | Non-frozen custom rules compile to AST, **can** run MDE process replay via persisted `DetectionSpecificationRecord`, but fail/no-match on network or non-`Image`/`CommandLine` schemas. |
| **`EvaluationWorkflowService`** (`evaluation_workflow_service.py:69-93, 153-182`) | Requires `authoritative_case_id` in `{"case_01_powershell_encoded", "case_02_scheduled_task", "case_03_c2_network_connection"}`. Otherwise returns `GROUND_TRUTH_UNAVAILABLE` with `null` metrics. | Zero newly generated custom rules can be quantitatively evaluated through the backend/UI workflow. |
| **`ObservableExtractor`** (`backend/tickets/observable_extractor.py:70-73`) | `DOMAIN_PATTERN` matches Windows filenames like `schtasks.exe`, which Stage 2 then records as rejected malformed domain observables (`run 108a4177` `TICKET_INGESTED`: `Invalid domain 'schtasks.exe': filename artifact, not a domain`). | Pollutes quality gate (`invalid_observable_count = 1`, `PASS_WITH_WARNINGS`) even on valid process tickets. |
| **Static Ticket & Case Seed** (`AuthoritativeSeedLoader` + UI `AuthoritativeCasesView` / `EvaluationView`) | `EvaluationView.vue:667-701` hardcodes 4 preset UUIDs (3 benchmark cases + `37ef869b...` live certutil UUID). `DashboardQueryService` (`dashboard_query_service.py:36-53`) returns hardcoded static benchmark summary numbers (`macro_precision=0.8889`, etc.) rather than dynamic DB aggregates for controlled evaluation. | Couples UI quick-selection to exact `data/app.db` UUIDs; blends static frozen metrics alongside live application counts. |
