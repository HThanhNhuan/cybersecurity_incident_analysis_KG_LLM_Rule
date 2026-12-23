# WP03-A-R1 Database Schema and Empty-Body Root Cause

## 1. SQLite Schema (`data/runtime/app_working.db::security_tickets`)

Columns verified via read-only `PRAGMA table_info(security_tickets)`:
`id (VARCHAR(36))`, `ticket_id (VARCHAR(64))`, `title (VARCHAR(255))`, `severity (VARCHAR(32))`, `status (VARCHAR(32))`, **`raw_content (TEXT)`**, `raw_hash (VARCHAR(64))`, `observables (JSON)`, `quality_gate_result (JSON)`, `created_at (DATETIME)`, `updated_at (DATETIME)`.

## 2. Root Cause

`scripts/run_wp03_a_readiness.py` queried `r.get("description") or ""`. Because `security_tickets` stores the incident body in **`raw_content`** (not `description`), `r.get("description")` returned `None`, causing all 16 held-out incidents in WP03-A to be processed with empty `""` bodies.

## 3. Restoration in WP03-A-R1

`scripts/run_wp03_a_r1_readiness.py` extracts `raw_content` (`89`–`251` characters per ticket), `raw_hash`, and `quality_gate_result`, and normalizes via `NormalizedSecurityTicket` + `TicketEnrichmentService.enrich()`, restoring all authentic observables and incident narratives (`WP03_A_R1_AUTHENTIC_INCIDENT_INPUT_TRACE.json`).
