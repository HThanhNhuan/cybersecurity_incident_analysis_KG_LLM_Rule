# AW09-WP02A.4-B1-R1 — Revised Executable Live Pilot Protocol

**Execution Status:** `NOT_EXECUTED` (Awaiting explicit reviewer authorization).
**Hard Budget Ceiling:** `<= 10` actual external LLM dispatches total (`<= 6` primary, `<= 2` repair, `<= 2` transient retry), enforced intra-process by `PilotExecutionContext` + `SharedPilotBudgetGuard`.
**Excluded Slot:** **P06 (Gemini secondary)** is explicitly **excluded** from this pilot because `gemini_provider.py` is outside the B1-R1 allowlist and does not share `SharedPilotBudgetGuard`.

## 1. Locked Model & Transport Configuration

- `LLM_EXECUTION_POLICY=external_strict`
- `LLM_PROVIDER=groq`
- `GROQ_LIVE_ENABLED=true`
- `GROQ_MODEL=openai/gpt-oss-20b`
- `GROQ_STRUCTURED_OUTPUT_MODE=json_object` *(explicitly locked for cross-model reliability with full local `LLMDetectionSpecificationDraft.model_validate` + `DetectionSpecValidator` verification; actual account availability remains `NOT_VERIFIED` until authorized run)*
- Direct TLS transport (`trust_env=False`, `follow_redirects=False`, `verify=True`, SDK `max_retries=0`)

## 2. Isolated Pilot Storage & Command Template

- **Isolated SQLite DB:** `sqlite:///C:/Temp/wp02a4_pilot/pilot_app.db` (copied from `data/app.db` before start; historical `data/app.db` untouched).
- **Isolated Outputs:** `APP_OUTPUTS_DIR=C:\Temp\wp02a4_pilot\outputs`
- **Preflight Readiness Check (0 external calls):**
  ```powershell
  $env:APP_DATABASE_URL="sqlite:///C:/Temp/wp02a4_pilot/pilot_app.db"
  $env:LLM_EXECUTION_POLICY="external_strict"
  $env:LLM_PROVIDER="groq"
  $env:GROQ_LIVE_ENABLED="true"
  $env:GROQ_MODEL="openai/gpt-oss-20b"
  $env:GROQ_STRUCTURED_OUTPUT_MODE="json_object"
  .venv\Scripts\python.exe -c "from backend.api.routes.system import get_capabilities; print(get_capabilities().model_dump_json(indent=2))"
  ```

## 3. Pilot Run Matrix (5 Primary + 1 Negative Control)

| Slot | Target | Treatment / Mode | Expected Dispatches | Expected Evidence / Artifacts |
|---|---|---|---:|---|
| **P01** | Historical Case 01 (`process_creation`, integration control) | `KG_ASSISTED` | 1 | `ELIGIBLE_EXTERNAL_VERIFIED`, `scientific_cohort_eligible=True`, `PASS` replay |
| **P02** | Fresh Integration Ticket (`file_event`) | `KG_ASSISTED` | 1 (+repair reserve) | Multi-category `file_event` grounding + Stage 8 telemetry |
| **P03** | Fresh Integration Ticket (`registry_event`) | `KG_ASSISTED` | 1 | Honest `TOOL_ERROR (UNSUPPORTED_DATASET)` if replay reached, else `NOT_REACHED` |
| **P04** | Fresh Integration Ticket (`dns_query`) | `KG_ASSISTED` | 1 | Honest `NOT_REACHED` or `TOOL_ERROR (UNSUPPORTED_DATASET)` |
| **P05** | Historical Case 01 (`FLAT_RETRIEVAL` counterpart of P01) | `FLAT_RETRIEVAL` | 1 | Identical non-treatment settings with P01; `kg_mode=NOT_AVAILABLE_FLAT_RETRIEVAL` |
| **N01** | Insufficient-grounding negative control | `KG_ASSISTED` | 0 | Fail-closed pre-LLM (`0` transport dispatches) |

## 4. Stop & Abort Conditions

- Any `401` (`GroqAuthenticationError`), `403/404` (`GroqPermissionDeniedError`), `GroqQuotaError`, `GroqBudgetExceededError`, or unexpected `PROXY_ROUTED`/`CUSTOM_MOUNT`/`model_mismatch` immediately halts the pilot.
- Unused budget is never consumed merely to reach 10 dispatches.
