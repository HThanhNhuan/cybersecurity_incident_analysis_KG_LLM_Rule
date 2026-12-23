# AW09-WP01 — Actual LLM Provider Trace (WP01-A)

**Workstream:** `WP01-A — Actual LLM Runtime Audit`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Date (UTC):** `2026-12-02`

---

## 1. End-to-End Execution Path: Security Ticket → Detection Specification → Sigma Rule

```
POST /api/v1/tickets (backend/api/routes/tickets.py)
  └─ TicketIngestionService (ST-1: backend/tickets/ticket_ingestion_service.py)
       ├─ ObservableExtractor (backend/tickets/observable_extractor.py)
       ├─ ObservableNormalizer (backend/tickets/observable_normalizer.py)
       └─ TicketQualityGate (backend/tickets/ticket_quality_gate.py)
  └─ Persists `security_tickets` row (status="INGESTED")

POST /api/v1/tickets/{ticket_id}/generation-runs (backend/api/routes/generation.py:60)
  └─ DI: get_generation_workflow() (backend/api/dependencies.py:119-134)
       └─ Checks ResearchRuntimeFactory.is_enabled() (`RESEARCH_RUNTIME_ENABLED=true`)
            └─ ResearchRuntimeFactory (backend/application/integration/research_runtime_factory.py)
                 ├─ HybridRetrievalService
                 ├─ GraphExpansionService (if outputs/kg_v1_runtime valid)
                 ├─ GroundingContractAdapter (backend/application/integration/grounding_contract_adapter.py)
                 └─ llm_provider = LLMRuntimeFactory.get_llm_provider()
  └─ GenerationWorkflowService.execute_live_run() (backend/application/services/generation_workflow_service.py)
       ├─ Stage 1  CREATED
       ├─ Stage 2  TICKET_INGESTED         (ST-1 ingestion/normalization check)
       ├─ Stage 3  ENRICHMENT_COMPLETED    (ST-2 TicketEnrichmentService, outputs/v1_2_comparison + ATT&CK STIX)
       ├─ Stage 4  RETRIEVAL_COMPLETED     (Fail-closed if retriever is None -> APPLICATION_INTEGRATION_BLOCKER)
       ├─ Stage 5  KG_COMPLETED            (Skipped if FLAT_RETRIEVAL_NO_KG; executed via GraphExpansionService if KG_ASSISTED)
       ├─ Stage 6  FUSION_COMPLETED        (EvidenceFusionService -> EvidenceBundle)
       ├─ Stage 7  CONTEXT_BUILT           (GroundingContractAdapter -> DetectionContextAssembler)
       ├─ Stage 8  DRAFT_GENERATED         (DetectionSpecificationService -> active LLMProvider)
       ├─ Stage 9  SPEC_VERIFIED           (DetectionSpecValidator; optional revision_policy if injected)
       ├─ Stage 10 RULE_COMPILED           (DeterministicSigmaCompiler -> SigmaRule AST & YAML)
       ├─ Stage 11 RULE_VALIDATED          (ExternalSigmaValidator: pySigma AST + JSON schema; persisted validation_runs)
       └─ Stage 12 RULE_READY              (Persists sigma_rules, optional Splunk translation_runs, webhooks)
```

---

## 2. Inventory of LLM Provider Implementations & Selection Precedence

### 2.1 Provider Selection (`backend/application/integration/llm_runtime_factory.py:48-155`)

`LLMRuntimeFactory.get_llm_provider()` resolves providers in strict priority order:

| Priority | Trigger Condition | Class & Module | Reported Mode / Readiness | Fallback Behavior |
|---:|---|---|---|---|
| 1 | `test_provider_override` injected | Any `LLMProvider` | Test override | None |
| 2 | `LLM_PROVIDER=gemini` or (`GEMINI_API_KEY` set and `GEMINI_LIVE_ENABLED=true`) | `GeminiProvider` (`backend/detection_spec/gemini_provider.py`) | `AVAILABLE` (external HTTP JSON mode) | Raises / returns `LLM_GENERATION_DISABLED` if explicitly requested without key; otherwise falls through if env disabled |
| 3 | `LLM_PROVIDER=openai` or `OPENAI_LIVE_ENABLED=true` | `OpenAIResponsesProvider` (`backend/detection_spec/openai_provider.py`) | `AVAILABLE` (OpenAI Responses `.responses.parse`) | Raises / fails closed if `OPENAI_API_KEY` or `OPENAI_MODEL` empty |
| 4 | `CONTROLLED_LLM_ENABLED=true` | `ControlledDemoLLMProvider` (`backend/application/integration/controlled_demo_llm_provider.py`) | `AVAILABLE_CONTROLLED` (`CONTROLLED_TEST_PROVIDER`) | Active in `scripts/start_backend_research.ps1` |
| 5 | None of the above enabled | `None` | `DISABLED` | Fails Stage 8 with `LLM_GENERATION_DISABLED` (`HTTP 409`) |

> [!WARNING]
> **`CapabilitiesResponse` Ambiguity (`backend/api/routes/system.py:85-93`):** When `llm_status == "AVAILABLE_CONTROLLED"` (priority 4 above) alongside available retrieval/KG/grounding adapters, `GET /api/v1/capabilities` reports `live_generation.status = "AVAILABLE"`. Additionally, `CapabilitiesResponse` schema docstring (`backend/api/schemas/system.py:49`) lists `"AVAILABLE, LIMITED, NOT_CONFIGURED, DISABLED"` without `"AVAILABLE_CONTROLLED"`.

### 2.2 Detailed Provider Comparison

| Provider Class | Mechanism | Default / Configured Model | API / Transport & Parsing | Retry, Timeout, Error Handling |
|---|---|---|---|---|
| `OpenAIResponsesProvider` (`backend/detection_spec/openai_provider.py:1-423`) | External HTTPS SDK (`openai.OpenAI`) | Strictly requires non-empty `OPENAI_MODEL` (no silent fallback model) | Calls `client.responses.parse(model=self.model, instructions=system_prompt, input=user_prompt, text_format=LLMDetectionSpecificationDraft)`; parses `output_parsed` or JSON `output_text` | Timeout clamped `[5.0, 120.0]`s; `max_retries` capped at `1` (`0.05s` backoff) on rate-limit/timeout/5xx; `0` retries on auth/bad-request |
| `GeminiProvider` (`backend/detection_spec/gemini_provider.py:1-461`) | External HTTPS REST (`httpx.Client`) | Defaults to `gemini-2.5-flash` in `probe_readiness` / constructor when `GEMINI_MODEL` unset | Calls `POST {base_url}/models/{clean_model}:generateContent` with `x-goog-api-key`, `temperature=0.0`, `responseMimeType="application/json"`, `systemInstruction`, single `user` content | Timeout clamped `[5.0, 120.0]`s (default `30.0s`); `max_retries` capped at `1` (`0.1s` sleep) on non-quota 429/5xx/timeout/network; `0` retries on 401/403/404/`RESOURCE_EXHAUSTED`/malformed JSON |
| `ControlledDemoLLMProvider` (`backend/application/integration/controlled_demo_llm_provider.py:1-213`) | **Deterministic local regex template** | Fixed `"controlled-deterministic-v1"` | Rejects non-`{'Image', 'CommandLine'}` or non-`['process_creation']`; regex scans narrative for `.exe` or `(powershell\|pwsh\|cmd\|schtasks\|certutil\|rundll32)` and CLI flags; returns fixed `sel_image and sel_cmd` draft | Fails fast (~13 ms) if no binary/flag token matches |
| `FakeLLMProvider` (`backend/detection_spec/llm_provider.py:39-105`) | Unit-test stub | `"fake-llm"` | Returns pre-seeded fixture/canned response | Test double only |
| `LiveLLMProvider` (`backend/detection_spec/llm_provider.py:107-122`) | Unimplemented stub | N/A | Raises `NotImplementedError` | Placeholder class only |

---

## 3. Distinguishing Execution Categories Across the Codebase

| Execution Category | Exact Implementation / Artifacts | Actual External LLM Call? | Status in `data/app.db` (`54` runs) |
|---|---|---|---|
| **1. Frozen Benchmark Import** | `GenerationWorkflowService.open_frozen_case()` | No | `3 / 54` (`FROZEN_DEMO::COMPLETED`, `DRAFT_GENERATED = NOT_AVAILABLE`) |
| **2. Controlled Deterministic Generation** | `ControlledDemoLLMProvider` (`CONTROLLED_TEST_PROVIDER`) | **No** | **`28 / 54`** (`26` `COMPLETED`, `2` failed Stage 9 `SPEC_VERIFIED`) |
| **3. Actual External LLM Execution (Runtime API)** | `OpenAIResponsesProvider` or `GeminiProvider` via `GenerationWorkflowService` | Yes | **`0 / 54`** (`0` completed, `0` successful; `7` failed `LLM_DRAFT_FAILED` + `6` failed `LLM_GENERATION_DISABLED`) |
| **4. Actual External LLM Execution (Offline Scripts)** | Pilot scripts recorded in `outputs/live_llm_pilot/` & `outputs/llm_stability_gemini_final/` | Yes | Stored only in offline file artifacts, **not** imported into `data/app.db` |
| **5. Generic Prompt + Dynamic Grounded Context** | `DetectionContextAssembler` + `DetectionPromptBuilder` | Prepared for LLM calls | Built for live runs, ignored by `ControlledDemoLLMProvider` except `ticket.title`, `raw_text`, `evidence_items[0].evidence_id`, `required_fields`, `required_log_sources` |

---

## 4. Forensic Audit of Run `108a4177-f33c-499b-871e-e77868ecddb8`

The reviewer observed `mode = "LIVE_GENERATION"`, `status = "COMPLETED"`, and `duration_ms = 13` on `DRAFT_GENERATED` for run `108a4177-f33c-499b-871e-e77868ecddb8`. Read-only inspection of `data/app.db` (`wp01_db_evidence_summary.json`) establishes the complete provenance without ambiguity:

| Attribute | Persisted Value in `data/app.db` | Forensic Conclusion |
|---|---|---|
| `generation_runs.id` | `108a4177-f33c-499b-871e-e77868ecddb8` | Completed in `3.72s` (`2026-11-10T07:09:33.513484` to `07:09:37.234366`) |
| Linked Ticket | `TICKET-LIVE-E2E-002` (`"Scheduled Task Creation via Schtasks Command Line"`, `raw_hash`: `dd682ac3...`) | Synthetic E2E verification ticket for `schtasks.exe /create` |
| `mode` / `generation_architecture` | `LIVE_GENERATION` / `KG_ASSISTED` | Executed live pipeline controller, **not** `FROZEN_DEMO` |
| Stage 2 (`TICKET_INGESTED`) | `quality_gate_result.status = "PASS_WITH_WARNINGS"`, `valid_observable_count = 0`, `rejected_observables = [{"claimed_type": "domain", "raw_value": "schtasks.exe"}]` | Zero valid extracted observables; `schtasks.exe` misclassified then rejected as a domain |
| Stage 5 (`KG_COMPLETED`) | `kg_candidate_count = 20`, `kg_path_count = 34`, `kg_edge_count = 48`, `20` `kg_discovered_evidence_ids` | KG traversed runtime graph (`1ms`) |
| Stage 6 (`FUSION_COMPLETED`) | `candidate_count = 70`, `selected_evidence_count = 10` (`8` ATT&CK, `2` CTI-REALM) | **Zero (`0 / 20`)** `kg_discovered_evidence_ids` survived into `supporting_evidence_ids` |
| Stage 7 (`CONTEXT_BUILT`) | `evidence_items_count = 10` (identical `10` flat retrieval items), `required_fields = ["Image", "CommandLine"]`, `required_log_sources = ["process_creation"]`, `bounded_token_estimate = "NOT_AVAILABLE"` | Context had zero KG-discovered items and no serialized graph triples |
| **Stage 8 (`DRAFT_GENERATED`)** | `duration_ms = 13`, `provider_class = "ControlledDemoLLMProvider"`, `provider_mode = "CONTROLLED_TEST_PROVIDER"`, `model_identifier = "controlled-deterministic-v1"`, `title = "Grounded Detection Rule for schtasks.exe"` | **DEFINITIVELY NOT AN EXTERNAL LLM CALL.** Executed local deterministic regex generator (`ControlledDemoLLMProvider`). |
| Stage 9 (`SPEC_VERIFIED`) | `validation_status = "VERIFIED"`, `validated_confidence = 0.95`, `duration_ms = 0`, `condition = "sel_image and sel_cmd"` | Verified deterministically (`0` repair attempts) |
| Stage 10–12 (`RULE_READY`) | `sigma_rules.id = "d08a623b-e643-4270-bcc0-4d9391b73880"`, `logical_rule_id = "LR-TEST-002"`, `version = 1`, `status = "ACTIVE"` | Validated (`3527 ms`), compiled, Splunk-translated (`0` replay runs, `0` evaluation runs attached) |

**Conclusion for Run `108a4177`:** External HTTP request / prompt text / API response ID / token usage for an external LLM are **`NOT_AVAILABLE`** because **no external LLM was invoked**. Persisted step metadata proves `ControlledDemoLLMProvider` generated the draft locally in `13 ms`. Notice also that `persisted_system_prompt_text` and `persisted_user_prompt_text` fields added later in `GenerationWorkflowService:1337-1340` were not present when this `2026-11-10` run was recorded.

---

## 5. Failure, Validation & Revision Behavior Across All `54` DB Runs

- **29 Completed Runs:** `3` `FROZEN_DEMO` + `26` `ControlledDemoLLMProvider` (`0` external LLM).
- **25 Failed Runs Breakdown (`wp01_db_evidence_summary.json`):**
  - `7` at Stage 8 (`DRAFT_GENERATED`, `LLM_DRAFT_FAILED`): `ControlledDemoLLMProvider` rejected non-process/unsupported inputs or an unconfigured/failed draft occurred (`TICKET-DEMO-LIVE-001`, `TICKET-LLM-001`, etc.).
  - `7` at Stage 7 (`CONTEXT_BUILT`, `APPLICATION_INTEGRATION_BLOCKER`): `GroundingContractAdapter` rejected tickets whose observables did not map cleanly to `process_creation` (`Image`/`CommandLine`) or `network_connection` (`DestinationIp`/`DestinationPort`) (`TICKET-TEST-RUNDLL32-01` x3, `TICKET-DEMO-THESIS-001` x2, negative/generic tickets).
  - `6` at Stage 8 (`DRAFT_GENERATED`, `LLM_GENERATION_DISABLED`): Server started with `OPENAI_LIVE_ENABLED=false` and `CONTROLLED_LLM_ENABLED=false` (`TICKET-RECOVERY-LLM-OFF-001` x5, etc.).
  - `3` at Stage 4 (`RETRIEVAL_COMPLETED`, `APPLICATION_INTEGRATION_BLOCKER`): Server started with `RESEARCH_RUNTIME_ENABLED=false` (`retriever=None`).
  - `2` at Stage 9 (`SPEC_VERIFIED`, `DETECTION_SPEC_NOT_VERIFIED`): Draft failed `DetectionSpecValidator` and aborted because **`max_repair_attempts=0`** and **`revision_policy=None`** (`draft_revision_attempts = 0` rows in DB).
