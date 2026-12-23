# FINAL07B — Observation Authorization Contract (P0)

## 1. Purpose
Define the strict, fail-closed observation authorization rules implemented in `backend/application/e2_methodology/e2_adapter.py` (`adapt_application_to_e2_inputs`).

## 2. Six-Category Observation Distinction

| Category | Handling | Example |
|---|---|---|
| 1. **Structured Observed Telemetry** | Always authorized verbatim in `OBS-01` (`ST1_RAW_TELEMETRY`); never overwritten by ST-1 observables. | `Image: C:\Windows\System32\cmd.exe`, `CommandLine: ...` |
| 2. **Explicitly Observed Narrative Behavior** | `executable_name` promoted verbatim to `Image` only if local clause contains explicit observed-execution cues (`observed`, `executed`, `launched`, `spawned`, `ran`, `running`, `started`, `created`, `triggered`, `detected`) or authorized role (`ACTOR`, `TARGET`, `PROCESS`, `EXECUTED`) / tag (`observed_execution`, `process_image`), and no structured `Image` conflicts. | `"Observed schtasks.exe /Create configuring scheduled task persistence."` -> `{"Image": "schtasks.exe"}` |
| 3. **Reference-Only Executable Mentions** | Rejected (`REFERENCE_ONLY_MENTION`) and recorded in `non_authorized_observables`. | `"Techniques associated with persistence, e.g., schtasks.exe, are commonly abused."` |
| 4. **Hypothetical / Analyst Recommendations** | Rejected (`HYPOTHETICAL_OR_RECOMMENDATION`) and recorded in `non_authorized_observables`. | `"Analysts should monitor for rundll32.exe..."` |
| 5. **Negated Observations** | Rejected (`NEGATED_OBSERVATION`) when `negated_observation` tag is present. | `"No schtasks.exe execution was observed..."` |
| 6. **Ambiguous / Ungrounded Indicators** | Rejected (`AMBIGUOUS_INDICATOR`, `UNGROUNDED_DOMAIN_WITHOUT_DNS_QUERY_ROLE`, `UNGROUNDED_IP_WITHOUT_NETWORK_DESTINATION_ROLE`, `PROCESS_IMAGE_OR_UNGROUNDED_FILE_PATH`) without fabricating `Image`, `CommandLine`, `QueryName`, `DestinationIp`, `TargetFilename`, `platform`, or `logsource_category`. | `"Alert summary mentioning schtasks.exe in ticket notes."` |

## 3. Conflict & Integrity Rules
- Structured `Image` never overwritten; conflicting `executable_name` is logged in `adapter_diagnostics.field_conflicts` with `resolution = "RETAINED_STRUCTURED_TELEMETRY"` (or `"RETAINED_FIRST_AUTHORIZED_IMAGE"`).
- Missing provenance never silently defaults to `FLAT`; unmapped origins resolve to `UNKNOWN`.
- Frozen E2 methodology (`gsel_v2.py`, `task03j_*`, `task03e_*`, `task03g_*`) remains unmodified.
