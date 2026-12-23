# FINAL07E — Mandatory Authorization Boundary

## 1. Narrative-Only Observation Dispatch Gate (`e2_pipeline.py`)
To ensure that repairing `enriched_ticket.observables` delivery never allows narrative-derived observables (including the 5 documented residual classifier failures or pre-populated/alias branches) to trigger live LLM generation:
- Right after Stage 7 deterministic feasibility in `run_retained_e2_pipeline()`, the pipeline checks whether `observed_records` contains at least one provenance-backed structured telemetry record (`source_kind == "STRUCTURED_TELEMETRY"` or `origin == "ST1_RAW_TELEMETRY"`).
- If `observed_records` contains only `NARRATIVE_OBSERVABLE` records, the pipeline **fails closed before Stage 8 provider dispatch**:
  - `terminal_status = "ABSTAINED"`
  - `provider_executed = False`
  - `abstention_origin = "NARRATIVE_ONLY_OBSERVATION_GATE"`
  - `abstention_reason = "STRUCTURED_TELEMETRY_REQUIRED_FOR_LIVE_DISPATCH"`

## 2. Preserved Residual Limitations
- All five documented residual narrative classifier failures (`BND-01`–`BND-05`) and pre-populated `normalized_fields` / `_FIELD_ALIASES` bypass behavior in `e2_adapter.py` are preserved without starting a general regex-hardening milestone.
- Narrative observables remain visible in `adapter_diagnostics` and `stage7_diagnostics` for inspection, while structured telemetry is strictly required for live provider dispatch.
