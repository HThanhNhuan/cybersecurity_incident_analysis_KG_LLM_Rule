# Security Input & Sensor Architecture

## 1. Purpose & Scope
This document specifies the architecture, data contracts, and design boundaries for security event ingestion. It reconciles repository findings regarding historical browser extension concepts with the current security ticket pipeline and defines the minimal viable integration for end-to-end demonstration.

## 2. Current Input Mechanisms in Repository
The current repository ingests security inputs via three distinct pathways:
1. **Application Database Seeding:** The `AuthoritativeSeedLoader` (`backend/application/seed/authoritative_seed_loader.py`) seeds the application database with authoritative frozen cases (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`) during startup.
2. **REST API Ticket Ingestion:** The frozen APP-3 endpoint `POST /api/v1/tickets` ingests structured JSON matching `TicketCreateRequest` (`backend/api/schemas/tickets.py`), which is persisted as a `SecurityTicketRecord`.
3. **Automated Test Fixtures:** Research unit and integration tests (`tests/test_security_ticket_ingestion.py`, `tests/test_ticket_enrichment.py`) directly instantiate `RawSecurityTicketInput` (`backend/tickets/ticket_models.py`) objects to evaluate ST-1 and ST-2 pipelines.

## 3. Historical Browser Extension Audit & Reality
An exhaustive audit of the repository codebase reveals the following factual history:
* **Directory State:** The directory `extension/` exists in the repository root as an empty, unpopulated directory.
* **Executable Code:** No Chrome WebExtension (`manifest.json`, content scripts, background service workers) or Firefox extension was ever implemented or committed.
* **Historical Ingestion Concept:** A browser-oriented security sensor was historically designed during early architectural planning to capture client-side threats (phishing, malicious drive-by downloads, suspicious DOM redirects).
* **Backend Model Traces:** Conceptual schema traces exist in `backend/models/security_ticket.py`, specifically the `BrowserTelemetry` model (`url`, `domain`, `page_title`, `page_context`, `referrer`, `user_agent`).
* **Classification:** **`DESIGN_ONLY`**. The browser extension represents an unbuilt telemetry concept. It is not an operational producer. For the thesis demonstration, it is deferred as an optional future input adapter.

## 4. Distinction: Historical Models vs. Current ST-1 Contract
To maintain architectural clarity, the codebase enforces a strict separation between historical conceptual models and the active ST-1 contract:

### A. Historical Telemetry Model (`backend/models/security_ticket.py`)
* Model: `BrowserTelemetry`
* Fields: `url: Optional[str]`, `domain: Optional[str]`, `page_title: Optional[str]`, `page_context: Optional[str]`, `referrer: Optional[str]`, `user_agent: Optional[str]`.
* Role: Retained for backward compatibility with base `SecurityTicket` schema definitions.

### B. Current ST-1 Contract (`backend/tickets/ticket_models.py`)
* Model: `RawSecurityTicketInput`
* Exact Fields:
  * `source: str` (default: `"browser_extension"`; supported values: `"browser_extension"`, `"analyst_manual"`, `"alert_replay"`)
  * `source_url: Optional[str]` (origin URL if applicable)
  * `page_title: Optional[str]` (headline or alert title)
  * `raw_text: Optional[str]` (unsanitized narrative text or event log snippet)
  * `analyst_note: Optional[str]` (optional investigative note)
  * `submitted_observables: List[SubmittedObservable]` (optional explicit observables)
  * `severity: Optional[TicketSeverity]` (default: `TicketSeverity.INFO`)
  * `captured_at: Optional[datetime]` (event timestamp)
  * `metadata: Dict[str, Any]` (transport metadata excluded from evaluation scope)

## 5. APP-3 Application API Contract & Adapter Boundary
A critical architectural boundary exists between the external REST API and internal research models:

### A. The Frozen APP-3 API Contract (`POST /api/v1/tickets`)
The application ingestion endpoint accepts exclusively `TicketCreateRequest` (`backend/api/schemas/tickets.py`), which enforces `extra="forbid"`:
```json
{
  "ticket_id": "string",
  "title": "string",
  "severity": "string",
  "raw_content": "string"
}
```
> [!IMPORTANT]
> Fields such as `description`, `source_type`, `source_metadata`, `raw_observables`, or `browser_telemetry` are strictly forbidden by `TicketCreateRequest` and will trigger an HTTP 422 Unprocessable Entity error.

### B. The Application-to-Research Adapter
The transition from persisted database entity to research pipeline is managed by `GenerationWorkflowService` (`backend/application/services/generation_workflow_service.py`):
```
Client / Simulator
        |
        v [TicketCreateRequest (HTTP JSON)]
POST /api/v1/tickets
        |
        v
SecurityTicketRecord (SQLite Persistence)
        |
        v POST /api/v1/tickets/{ticket_id}/generation-runs
GenerationWorkflowService
        |
        v [Constructs RawSecurityTicketInput]
RawSecurityTicketInput(
    source="analyst_manual",
    page_title=ticket.title,
    raw_text=ticket.raw_content,
    severity=ticket.severity.lower()
)
        |
        v
ST-1: TicketIngestionService
        |
        v
ST-2: TicketEnrichmentService
```

## 6. Current Missing Gap Classification
Based on the repository audit, the current operational state is classified as:
> **Class C (Ticket model exists but sensor/extension missing) + Class D (Only manual ticket creation exists via API).**

The internal pipeline (ST-1, ST-2, GenerationWorkflow) is fully implemented, but there is no automated external producer emitting security events into `POST /api/v1/tickets`.

## 7. Candidate Input Mechanisms Comparison
Four candidate integration approaches were evaluated to close the producer gap:

| Evaluation Criterion | Option A: Full Browser Extension | Option B: Local Security Event Simulator (Recommended) | Option C: Analyst Web Form (Vue) | Option D: SIEM Alert Ingestion Adapter |
| :--- | :--- | :--- | :--- | :--- |
| **Implementation Effort** | High (MV3 manifest, permissions, DOM scraping, cross-origin) | Low (Self-contained Python CLI script) | Low (Standard Vue 3 form component) | Medium (API polling, auth tokens, schema mapping) |
| **Scientific Relevance** | Low (Engineering UI plumbing) | High (Standardized reproducible benchmark feed) | Medium (Realistic SOC workflow) | Medium (Integration connector) |
| **Demo Clarity** | High (Visual browser trigger) | High (Clean console and API logs) | High (Clean form UI in demonstrator) | Low (Background API polling) |
| **Safety & Control** | Low (Risk of live web navigation/malware) | High (Safe synthetic metadata-only payloads) | High (Analyst-controlled input text) | High (Passive log replay) |
| **Reproducibility** | Fragile (Browser updates, DOM drift) | Deterministic for the controlled local fixture | Deterministic for manual inputs | Depends on external SIEM |
| **Codebase Alignment** | Disconnected from Python backend | Directly targets existing REST endpoints | Directly targets existing REST endpoints | Requires external SIEM instance |
| **Scope Inflation Risk** | High (Maintenance trap) | Low scope-inflation risk | Low scope-inflation risk | Medium |

## 8. Recommended Input MVP Architecture (APP-3.5B)
The recommended architectural solution combines **Option B (Local Security Event Simulator)** as the primary automated driver with **Option C (Analyst Web Form in Vue)** as the secondary interactive interface:

```
[Local Security Event Simulator]
        | (Raw Event JSON)
        v
[Simulator Event Adapter]
        | (Formats TicketCreateRequest)
        v
[POST /api/v1/tickets] <--- [Analyst Web Form (Vue 3 APP-4)]
        |
        v
[SecurityTicketRecord]
        |
        v POST /api/v1/tickets/{ticket_id}/generation-runs
[GenerationWorkflowService]
        |
        v
[RawSecurityTicketInput (source="analyst_manual")]
        |
        v
[ST-1: TicketIngestionService]
        |
        v
[ST-2: TicketEnrichmentService]
```

## 9. Safe Demonstration Scenario: Case 01 (`case_01_powershell_encoded`)
The primary demonstration scenario is **Case 01: Suspicious Encoded PowerShell Execution**:
* **Canonical Metadata:**
  * `case_id: case_01_powershell_encoded`
  * `ticket_id: TICKET-LLM-001`
  * `logical_rule_id: LR-WIN-PS-001`
  * `title: Suspicious Encoded PowerShell Execution`
  * `severity: HIGH`
* **Threat Narrative:** An endpoint sensor observes `cmd.exe` executing `powershell.exe` with base64 encoded command arguments (`-enc ...`).
* **Safety Rationale:** Uses safe synthetic metadata-only demonstration. The simulator does not execute the encoded PowerShell payload; it submits synthetic event metadata only.
* **Detection Grounding:** Directly maps to MITRE ATT&CK `T1059.001` and Windows Event ID 4688 / Sysmon Event ID 1.

## 10. Corrected Payload Schemas

### A. Simulator Event Input (Internal Simulator Schema)
The event simulator reads or generates structured raw security telemetry:
```json
{
  "event_type": "process_creation",
  "hostname": "WORKSTATION-042",
  "image": "powershell.exe",
  "command_line": "powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA...",
  "severity": "HIGH"
}
```

### B. APP-3 TicketCreateRequest (Actual HTTP Payload)
The simulator event adapter serializes rich event context into `raw_content` and submits the valid HTTP payload:
```json
{
  "ticket_id": "TICKET-DEMO-001",
  "title": "Suspicious Encoded PowerShell Execution Detected",
  "severity": "HIGH",
  "raw_content": "Endpoint event on WORKSTATION-042: process_creation image=powershell.exe command_line='powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA...'"
}
```

## 11. Live Generation Capability Boundary
The simulator successfully closes the **security-input producer gap**:
```
Simulator Event ---> Adapter ---> TicketCreateRequest ---> POST /api/v1/tickets
```
However, an important distinction must be maintained:
* **INPUT INTEGRATION SUCCESS:** Successfully ingests and persists the ticket via `POST /api/v1/tickets` and returns HTTP 201 Created.
* **FULL LIVE DETECTION GENERATION SUCCESS:** Triggered via `POST /api/v1/tickets/{ticket_id}/generation-runs`. In the current runtime configuration, `live_generation = LIMITED`. Depending on configuration, live LLM drafting, vector databases, or runtime KG endpoints may be disabled or unconfigured, causing generation runs to fail closed at documented integration boundaries. The simulator and ticket adapter remain fully functional and useful regardless of downstream LLM availability.

## 12. Threat Model Limitations & Non-Goals
* **Non-Goal 1: No Live Exploit Delivery:** The input layer does not execute live exploit payloads, malicious web downloads, or memory injection.
* **Non-Goal 2: No Full EDR Agent:** The system does not implement kernel drivers, ETW subscribers, or Windows hooking engines.
* **Non-Goal 3: No Browser Sandboxing:** The system does not provide runtime browser sandbox isolation or DOM script rewriting.
