# FINAL07A — Observation Handoff Audit

- **Target Boundary:** ST-1 (`TICKET_INGESTED`) + `raw_content` → `backend/application/e2_methodology/e2_adapter.py:adapt_application_to_e2_inputs` → `observed_records` & `logsource_category`.
- **Schtasks Live Run (`79907452-a8be-428e-96c4-888bf68c2159`):**
  - Ticket `raw_content`: `"Observed schtasks.exe /Create configuring scheduled task persistence."` (prose only; no `Image:`/`CommandLine:` key-value lines).
  - ST-1 `TICKET_INGESTED` persisted 1 observable: `{"type": "executable_name", "normalized_value": "schtasks.exe", "role": "INDICATOR"}`.
  - `_FIELD_ALIASES` in `e2_adapter.py:25–50` maps `"image"`, `"process_image"`, `"process"` → `"Image"`, **but omits `"executable_name"`**.
  - Result: `nf` remained `{}` (`e2_adapter.py:195`), `obs_records` became `[]`, `merged_fields` became `{}`, and `_infer_logsource_and_platform` returned `("unknown", "unknown")`.
- **Startup Folder Live Run (`2ba17182-411b-4fa6-864b-bc0123930691`):**
  - Ticket `raw_content`: `"Inert synthetic scenario: script engine dropping payload into Windows Startup folder."`
  - ST-1 extracted `0` observables (`[]`). No structured telemetry fields existed; `observed_records=[]` is an expected method boundary rather than an adapter drop.
- **Smoke Runs 001–003 (`073637e9`, `79dea520`, `4b388066`):**
  - Tickets contained explicit `Platform: windows`, `Logsource: process_creation`, `Image: ...`, `CommandLine: ...`.
  - `_extract_structured_telemetry_from_text` succeeded, producing 1 `ST1_RAW_TELEMETRY` `observed_record` with both `Image` and `CommandLine`.
