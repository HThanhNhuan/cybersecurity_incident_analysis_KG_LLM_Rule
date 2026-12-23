# DEMO-01 — Workstream B: Live Ingestion & Preflight Audit

- **Status**: **`LIVE_DEMO_PREFLIGHT_READY`** (when submitted with the supported structured key-value `raw_content` contract; 0 LLM calls executed).

## 1. Supported Frontend & Backend Input Contract
- **Frontend Form**: `frontend/src/views/TicketsView.vue` + `IngestReportModal.vue` -> `POST /api/v1/tickets`.
- **Backend Schema** (`backend/api/schemas/tickets.py:TicketCreateRequest`, `extra="forbid"`):
  - `ticket_id`: `str` (1–64 chars, unique business ID)
  - `title`: `str` (1–255 chars)
  - `severity`: `CRITICAL | HIGH | MEDIUM | LOW | INFO`
  - `raw_content`: `str` (min 1 char)
- **Generation Trigger**: `POST /api/v1/tickets/{ticket_id}/generation-runs` with `methodology="task03j_e2_brgdg_v1"`, `provider_mode="ollama"`, `async_exec=true`.

## 2. Why Prose-Only Live Runs Recorded Zero Authorized Observations
- `ST-1` (`TicketIngestionService` / `observable_extractor.py`) extracts narrative indicators (`executable_name`, `file_path`, `url`, `command_line`) from unstructured prose and persists them to `security_tickets.observables` (which Ticket Inspector displays).
- However, `adapt_application_to_e2_inputs` (`backend/application/e2_methodology/e2_adapter.py`) enforces strict observation authorization (`FINAL-07B-R1` / `FINAL-07E`): narrative indicators lacking execution context are classified `NON_AUTHORIZED` (`AMBIGUOUS_INDICATOR_WITHOUT_EXECUTION_CONTEXT`) unless `raw_content` contains explicit structured telemetry key-value lines (`Platform:`, `Logsource:`, `Image:`, `CommandLine:`, etc.).
- **Verification**: Offline execution of `TicketIngestionService` -> `TicketEnrichmentService` -> `adapt_application_to_e2_inputs` on `DEMO-LIVE-01` and `DEMO-LIVE-02` with multiline `Platform / Logsource / Image / CommandLine` lines yielded `authorized_observed_count=1` (`source_kind="STRUCTURED_TELEMETRY"`, `origin="ST1_RAW_TELEMETRY"`). No backend ingestion code change is required when using the supported structured key-value format.
