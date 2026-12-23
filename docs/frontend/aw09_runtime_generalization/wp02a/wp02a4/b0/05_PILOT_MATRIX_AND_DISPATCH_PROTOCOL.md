# AW09-WP02A.4-B0 — Bounded Pilot Matrix & Dispatch Protocol

**Work Package:** `AW09-WP02A.4-B0` (Design Only — Zero External Dispatches Executed)
**Hard Dispatch Cap:** `<= 10` total external LLM dispatches across the entire future WP02A.4 pilot (including any single-turn repair dispatches).

## 1. Pilot Dispatch Budget & Accounting Rules

- **Total Cap:** `10` external dispatches maximum (hard-enforced by a pilot dispatch counter / abort gate).
- **Primary Vendor:** **GroqCloud** (`LLM_PROVIDER=groq`, `LLM_EXECUTION_POLICY=external_strict`, `GROQ_LIVE_ENABLED=true`, explicit `GROQ_MODEL`).
- **Secondary Vendor:** **Gemini** (`LLM_PROVIDER=gemini`, `GEMINI_LIVE_ENABLED=true`, explicit `GEMINI_MODEL`) — reserved for explicit operator-triggered comparative verification (no silent fallback from GroqCloud).
- **OpenAI Compatibility:** Preserved via `OpenAIResponsesProvider` (`LLM_PROVIDER=openai`); not required to consume pilot dispatches unless explicitly authorized.
- **Zero-Dispatch Preflight Gate:** Before any live dispatch, `/api/v1/capabilities` must report `readiness_state == "configured_unverified"` and `external_execution_verified == False` with 0 external calls.

## 2. Proposed Bounded Pilot Matrix (8 Primary Dispatches + 2 Repair Reserve = 10 Max)

| Slot | Provider | Case / Category | Condition / Repair Policy | Max Dispatches | Expected Evidence / Check |
|---:|---|---|---|---|---|
| P-01 | GroqCloud (`primary`) | Case 01 (`process_creation`, PowerShell encoded) | `KG_ASSISTED`, repair `DISABLED` | 1 | Real `chat.completions` `provider_request_id`, `ELIGIBLE_EXTERNAL_VERIFIED`, `PASS` replay |
| P-02 | GroqCloud (`primary`) | Case 02 (`process_creation`, Scheduled Task / Persistence) | `KG_ASSISTED`, repair `DISABLED` | 1 | `ELIGIBLE_EXTERNAL_VERIFIED`, `PASS` or `NO_MATCH` replay |
| P-03 | GroqCloud (`primary`) | Case 03 (`process_creation`, Rundll32 / Proxy Exec) | `KG_ASSISTED`, repair `DISABLED` | 1 | `ELIGIBLE_EXTERNAL_VERIFIED`, benchmark evaluation metrics |
| P-04 | GroqCloud (`primary`) | Fresh Ticket (`file_event`, MDE `DeviceFileEvents`) | `KG_ASSISTED`, repair `ENABLED_MAX_1` | 1 (+1 reserve) | Verify single-turn repair provenance if `NEEDS_REVISION` |
| P-05 | GroqCloud (`primary`) | Fresh Ticket (`registry_event` or `process_access`) | `KG_ASSISTED`, repair `DISABLED` | 1 | Verify multi-category grounding + honest `TOOL_ERROR (UNSUPPORTED_DATASET)` |
| P-06 | GroqCloud (`primary`) | Paired Ablation (`FLAT_RETRIEVAL` on Case 01) | `FLAT_RETRIEVAL`, repair `DISABLED` | 1 | Verify `kg_mode=NOT_AVAILABLE_FLAT_RETRIEVAL` isolation |
| P-07 | Gemini (`secondary`) | Case 01 (`process_creation`, explicit secondary check) | `KG_ASSISTED`, repair `DISABLED` | 1 | Cross-vendor provenance (`generativelanguage.googleapis.com`, `GeminiProvider`) |
| P-08 | Gemini (`secondary`) | Fresh Ticket (`file_event`, explicit secondary check) | `KG_ASSISTED`, repair `ENABLED_MAX_1` | 1 (+1 reserve) | Cross-vendor `file_event` grounding + optional repair attribution |

**Total Primary Dispatches:** `8`
**Repair Reserve:** `2` (allocated across P-04 and P-08 only if `SPEC_VERIFIED == NEEDS_REVISION`)
**Hard Ceiling:** `10` total external dispatches.

## 3. Abort & Stop Conditions

1. **Pre-Dispatch Failure:** Any `401` (`AuthenticationError`), `403/404` (`PermissionDeniedError`), `QUOTA_EXHAUSTED`, or `CUSTOM_UNVERIFIED_ENDPOINT` / proxy mismatch aborts the pilot immediately with `0` retries.
2. **Budget Exhaustion:** Reaching `10` total dispatches immediately halts further live runs.
3. **Secret Leakage Check:** Post-pilot scan of all DB rows, logs, and artifacts must find zero occurrences of `GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, `gsk_`, `AIza`, or `sk-`.
