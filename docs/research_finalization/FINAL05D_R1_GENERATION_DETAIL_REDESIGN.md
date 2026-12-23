# FINAL-05D-R1 Generation Run Detail Redesign

## Target Component
- `frontend/src/views/GenerationRunDetailView.vue`

## Design & Functional Changes
1. **Azure Lavender Light Theme:** Replaced the legacy dark-accented 3617-line layout, oversized hero banner, and nested dark sidebar with a clean light-theme structure (`#F0F3FC` canvas, `#FFFFFF` cards, `#DCE3F5` borders, `#303F69` headings, `#4F67D8` primary).
2. **Compact Header & Run Switcher:** Added breadcrumb (`Generation Runs / Run Detail`), status badge, methodology/provider chips, copyable Run ID, compact run selector dropdown + UUID jump input, and direct cross-links (`Analysis Workspace`, `Security Ticket`, `Detection Rule`).
3. **Four Summary Cards:**
   - **Execution Status** (`currentRun.status` + `current_stage`).
   - **Successful Stages** (`successfulStagesCount / 12` + failed/skipped counts).
   - **Recorded Duration** (`totalRunDurationFormatted`, displaying `N/A` when unrecorded).
   - **Rule Outcome** (actual validation status e.g. `CONFORMANCE_VERIFIED` + evaluation status when a rule exists, or explicit abstention/failure outcome).
4. **4-Group Interactive 12-Stage Pipeline:** Grouped into `01–03 Intake & Enrichment`, `04–07 Evidence & Context`, `08–09 Selection & Verification`, and `10–12 Compilation & Validation`. Clicking any stage selects it and opens `Stage Trace`.
5. **Four Horizontal Tabs:**
   - **Overview:** Failure/abstention diagnostic banner, Run Identity & Provider Telemetry (showing `0 dispatches (preflight abstention)` for `ABSTAINED`), and Stage Duration Breakdown table.
   - **Stage Trace:** 35%/65% split list and stage detail inspector with structured views for Stages 08–12 (`DRAFT_GENERATED`, `SPEC_VERIFIED`, `RULE_COMPILED`, `RULE_VALIDATED`, `RULE_READY`) and expandable raw step metadata.
   - **Rule & Artifacts:** Persisted Sigma YAML in light `CodeViewer`, parsed YAML `level`/`status`, selected predicates, validation records, evaluation continuity link, and explicit empty state when no rule was generated.
   - **Diagnostics:** Link to `/research/trace/:runId` plus collapsed raw Generation Run and E2 Investigation JSON payloads.
6. **Strict Run Isolation:** Monotonic `activeLoadSeq` guard and immediate clearing of `e2Investigation`, `ruleDetail`, `ruleValidations`, `ruleTranslations`, and `ruleEvaluations` on run change prevent Run 003 artifacts from leaking into Run 001 (`ABSTAINED`) or Run 002 (`FAILED`).
