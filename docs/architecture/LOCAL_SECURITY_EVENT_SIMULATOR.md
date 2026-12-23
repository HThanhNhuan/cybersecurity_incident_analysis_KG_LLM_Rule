# Local Security Event Simulator Architecture & Operator Guide

## 1. Purpose
The Local Security Event Simulator (`scripts/simulate_security_event.py`) is an external application driver designed to close the security-input producer gap for the thesis demonstrator. It ingests structured security-event fixtures, translates them deterministically into the frozen APP-3 `TicketCreateRequest` contract, and posts them to the FastAPI application layer.

## 2. Why Event Simulator Instead of Browser Extension
During early architectural planning, an in-browser telemetry sensor was conceptually designed. However, implementing an operational Chrome/WebExtension presents significant non-scientific burdens:
* **Maintenance & Fragility:** Browser extensions require managing Manifest V3 lifecycle events, background service workers, cross-origin permissions, and DOM mutation drift.
* **Lack of Research Grounding:** Browser extension plumbing does not contribute to the thesis core research (CTI entity resolution, hybrid retrieval, runtime KG expansion, and deterministic Sigma compilation).
* **Controlled Reproducibility:** A standalone local event simulator provides deterministic, repeatable, and easily testable security event ingestion across environments without browser dependencies.

## 3. Internal Simulator Event Schema
The simulator uses an internal event model (`SimulatorEvent` in `scripts/security_event_adapter.py`) decoupled from internal backend models:

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `event_type` | `str` | Yes | Telemetry event type (supported: `process_creation`). |
| `severity` | `str` | Yes | Alert severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`. |
| `image` | `str` | Yes* | Executable binary path/name (required for `process_creation`). |
| `command_line` | `str` | Yes* | Command-line invocation (required for `process_creation`). |
| `hostname` | `str` | No | Source host identifier (e.g. `WORKSTATION-042`). |
| `parent_image`| `str` | No | Spawning parent executable (e.g. `cmd.exe`). |
| `username` | `str` | No | Executing user account. |
| `timestamp` | `str` | No | Event UTC ISO timestamp. |
| `source` | `str` | No | Ingestion source identifier (default: `local_simulator`). |

## 4. Adapter Mapping & APP-3 Contract Boundary
The frozen APP-3 endpoint `POST /api/v1/tickets` strictly enforces `extra="forbid"` on `TicketCreateRequest`. The simulator adapter (`scripts/security_event_adapter.py`) maps the rich event model into the four allowed fields:

```
[SimulatorEvent]
  event_type: "process_creation"
  hostname: "WORKSTATION-042"
  image: "powershell.exe"
  parent_image: "cmd.exe"
  command_line: "powershell.exe -NoP ... -Enc SQBFAFgA..."
  username: "demo_user"
  timestamp: "2026-10-31T08:00:00Z"
  severity: "HIGH"
         |
         v (SimulatorEventAdapter)
[TicketCreateRequest (HTTP POST)]
  ticket_id: "TICKET-DEMO-FEA71563"  (or explicit --ticket-id)
  title: "Suspicious Encoded PowerShell Execution Detected"
  severity: "HIGH"
  raw_content: "Synthetic process_creation event on host WORKSTATION-042: parent_image=cmd.exe image=powershell.exe command_line=\"powershell.exe -NoP ... -Enc SQBFAFgA...\" username=demo_user timestamp=2026-10-31T08:00:00Z source=local_simulator"
```

## 5. Ticket ID Strategy
The adapter supports two operational modes:
1. **Explicit Ticket ID:** Passed via `--ticket-id <ID>`. Allows operators to assign predictable demonstration IDs (e.g. `TICKET-DEMO-001`).
2. **Deterministic Hash-Derived ID:** When omitted, the adapter computes a SHA-256 digest of normalized key event elements (`event_type`, `hostname`, `image`, `command_line`, `severity`) and truncates it to 8 uppercase hex characters: `TICKET-DEMO-<8-HEX>`.
3. **Reserved ID Protection:** The authoritative research ticket IDs (`TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`) are strictly reserved. Attempting to use or generate them raises a `ValueError`.

## 6. CLI Usage & Flags
```bash
python scripts/simulate_security_event.py --file <path_to_fixture_json> [OPTIONS]
```

### Supported Flags:
* `--file`, `-f` (Required): Path to the event fixture JSON.
* `--api-base`: Base URL for the thesis FastAPI application (default: `http://127.0.0.1:8000/api/v1`).
* `--ticket-id`: Explicit ticket ID override.
* `--title`: Explicit incident title override.
* `--generate`: Trigger a rule generation run immediately after ticket ingestion.
* `--logical-rule-id`: Logical rule group ID to associate with the generation run.
* `--dry-run`: Format and print the adapted `TicketCreateRequest` payload without making HTTP requests.
* `--reuse-existing`: If the ticket ID already exists (HTTP 409), reuse it instead of exiting with an error.

## 7. Execution Examples

### A. Dry-Run Mode (Validation Only)
```bash
python scripts/simulate_security_event.py \
  --file scripts/fixtures/security_events/case_01_powershell_encoded.json \
  --dry-run
```
Output:
```json
[DRY-RUN] Adapted TicketCreateRequest payload:
{
  "ticket_id": "TICKET-DEMO-FEA71563",
  "title": "Suspicious Encoded PowerShell Execution Detected",
  "severity": "HIGH",
  "raw_content": "Synthetic process_creation event on host WORKSTATION-042: parent_image=cmd.exe image=powershell.exe command_line=\"powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA...\" username=demo_user timestamp=2026-10-31T08:00:00Z source=local_simulator"
}
```

### B. Ticket Ingestion
```bash
python scripts/simulate_security_event.py \
  --file scripts/fixtures/security_events/case_01_powershell_encoded.json \
  --ticket-id TICKET-DEMO-001
```
Output:
```
[SUCCESS] Ticket ingested successfully:
  Ticket ID: TICKET-DEMO-001
  Internal UUID: b82b0e67-d86b-4e12-824c-9f7a7596adba
  Severity: HIGH
  Status: INGESTED
```

### C. Ingestion with Generation Run
```bash
python scripts/simulate_security_event.py \
  --file scripts/fixtures/security_events/case_01_powershell_encoded.json \
  --ticket-id TICKET-DEMO-001 \
  --generate \
  --reuse-existing
```
Output (upon successful generation):
```
[SUCCESS] Live generation run completed:
  Generation Run ID: 4c3e80f4-9c56-4c7b-b27b-1cb81c7f9bc8
  Status: COMPLETED
  Stage: RULE_READY
  Generation Architecture: KG_ASSISTED
  Rule ID: b52c67d3-8884-48f8-b39e-b9ef5e0e64f8
```
*(Note: `GenerationRunResponse` clearly distinguishes execution mode from generation architecture: `mode = "LIVE_GENERATION"`, `generation_architecture = "KG_ASSISTED"`, `status = "COMPLETED"`, and `current_stage = "RULE_READY"`. It does not expose `rule_id` as a top-level field; the simulator extracts `rule_id` from the `RULE_READY` step's `step_metadata` if present).*

## 8. Duplicate Ticket Handling
When `POST /api/v1/tickets` returns `HTTP 409 DUPLICATE_TICKET_ID`:
* **Default Behavior (without `--reuse-existing`):** Reports a clear error and exits with non-zero exit code (`1`).
* **With `--reuse-existing`:** Logs that the ticket exists and continues. If `--generate` was requested, proceeds to post the generation run against the existing ticket.

## 9. Capability Distinction: Ingestion Success vs. Live Generation Success
The simulator explicitly decouples input ingestion from detection generation:
* **INPUT INTEGRATION SUCCESS:** Successfully posts to `POST /api/v1/tickets` and returns HTTP 201 Created. The incident telemetry is safely persisted.
* **FULL LIVE DETECTION GENERATION:** Triggered via `POST /api/v1/tickets/{ticket_id}/generation-runs`.
  * **Success Semantics:** Returns HTTP 201 with `GenerationRunResponse` (`status = "COMPLETED"`, `current_stage = "RULE_READY"`).
  * **Fail-Closed Semantics:** In the current runtime configuration, `live_generation = LIMITED`. If external LLMs, live vector indices, or runtime KG endpoints are unconfigured, the generation workflow fails closed at documented validation gates. The API returns the canonical APP-3 error envelope:
    ```json
    {
      "error": {
        "code": "LLM_GENERATION_DISABLED",
        "message": "Live LLM generation is disabled in current runtime configuration.",
        "stage": "DETECTION_DRAFT_GENERATION"
      },
      "generation_run_id": "optional-run-uuid"
    }
    ```
    The simulator parses and surfaces the exact error code, stage, message, and generation_run_id without masking failures.

## 10. Safety Constraints
The simulator strictly enforces host safety:
* **Metadata-Only:** Submits synthetic event descriptions and command-line arguments.
* **Zero Host Execution:** Contains no `subprocess`, `os.system`, `popen`, or shell execution calls.
* **No Payload Decoding:** Does not decode or execute the base64-encoded PowerShell script block.
* **Target Isolation:** Only connects to the configured HTTP `api-base` endpoint.

## 11. Demonstration Fixtures
1. **Case 01: Encoded PowerShell Execution (`scripts/fixtures/security_events/case_01_powershell_encoded.json`)**:
   Models `cmd.exe` executing `powershell.exe -Enc SQBFAFgA...` mapping to ATT&CK `T1059.001`.
2. **Case 02: Scheduled Task Creation (`scripts/fixtures/security_events/case_02_scheduled_task.json`)**:
   Models `schtasks.exe /create /tn ...` mapping to ATT&CK `T1053.005`.

## 12. Known Limitations & Extensibility
* **Logsource Specialization:** Currently optimized for Windows process creation telemetry (`Sysmon EventID 1` / `EventID 4688`).
* **Future Adapter Compatibility:** The `SimulatorEventAdapter` architecture is designed to be reusable by future input adapters (e.g., a Vue analyst submission form or a SIEM webhook ingestion connector) by translating external payloads into the canonical `TicketCreateRequest` format.

