# AW09-WP02A.0 — Grounding Expansion & Bounded Revision Design (`WP02A.3`)

**Document ID:** `AW09_WP02A0_GROUNDING_REVISION_DESIGN.md`  
**Scope:** Implementation plan only (`WP02A.3` — NO code edits executed)  
**Date (UTC):** `2026-12-02`

---

## 1. Fixes to Observable Extraction (`ST-1`)

### Target File: `backend/tickets/observable_extractor.py:70-73, 236-250`
- **Existing Behavior:** `DOMAIN_PATTERN` matches Windows binaries/scripts (`schtasks.exe`, `powershell.exe`, `certutil.exe`, `rundll32.exe`, `cmd.exe`), emitting `RawCandidateObservable(claimed_type="domain")` which `ObservableNormalizer` rejects, degrading Stage 2 quality scores (`run 108a4177`: `PASS_WITH_WARNINGS`, `invalid_observable_count=1`, `"Invalid domain 'schtasks.exe': filename artifact, not a domain."`).
- **Proposed Behavior:** Define `EXECUTABLE_AND_SCRIPT_TLDS = {"exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "msi", "scr", "cpl", "lnk", "lnk", "txt", "log", "yml", "yaml", "json", "xml", "reg"}` (deduplicated set). Inside `extract_from_text()` step `#8 Domains`, if `val.rsplit(".", 1)[-1].lower()` belongs to `NON_DOMAIN_FILE_SUFFIXES`, skip domain extraction (do not emit false domain candidates; never strip real domain TLDs such as `.com`, `.net`, `.io`, `.ru`, `.xyz`). Also capture optional filename observables only under a clean `filename` type if explicitly submitted, never misclassified as `domain`.

---

## 2. Minimal Grounding Schema Expansion (`GroundingContractAdapter`)

### Target File: `backend/application/integration/grounding_contract_adapter.py:11-177`
- **Existing Behavior:** Exclusive `if process ... elif network ... else empty` gate restricts outputs to `process_creation` (`Image`, `CommandLine`) or `network_connection` (`DestinationIp`, `DestinationPort`).
- **Proposed Behavior (Data-Driven Registry Mapping — Zero Incident-Specific Rules):**
  Define `LOGSOURCE_SCHEMA_REGISTRY` mapping generic telemetry evidence signals (extracted observable types, grounded ATT&CK `data_sources` / technique prefixes, and structural log keywords — never executable names!) to Sigma-compatible contracts:
  1. `process_creation`: fields `["Image", "CommandLine", "ParentImage", "User"]`, platform `"windows"` (or grounded ticket OS), optional compatible services `["sysmon", "security"]`.
  2. `file_event`: fields `["TargetFilename", "Image", "CommandLine"]` (supported by on-disk MDE `devicefileevents.jsonl` via `FolderPath/FileName` mapping!).
  3. `registry_event`: fields `["TargetObject", "Details", "Image"]`.
  4. `network_connection`: fields `["DestinationIp", "DestinationPort", "Image", "DestinationHostname"]` (when domain/URL/IPv4 indicators exist).
  5. `dns_query`: fields `["QueryName", "Image"]` (when domain indicators appear in host DNS query context).
  6. `process_access`: fields `["SourceImage", "TargetImage", "GrantedAccess"]`.
  7. `authentication` (service `security` / `sshd`): fields `["TargetUserName", "IpAddress", "LogonType", "Status"]` (only when auth telemetry evidence supports it; fail closed if no matching telemetry mapping exists in replay when replay is invoked).
- **Multi-Signal Priority & Conflict Rules:** If a ticket has strong primary observables (e.g., `DestinationIp`/`domain` WITHOUT process flags -> `network_connection`/`dns_query`; file path / `file_event` cues -> `file_event`; registry path `HKLM\`/`HKCU\` -> `registry_event`; process/command cues -> `process_creation`). Record both primary and secondary detected categories in `GroundingTrace`, while constraining the drafted spec's `log_source` to a single verifiable Sigma `category` supported by evidence and setting `platforms` explicitly (e.g. `["windows"]`) on `bundle.detection_context.platforms`!
- **Negative Controls Preserved:** Tickets lacking any actionable observable, grounded technique, or supported behavioral telemetry category still leave `required_fields=[]` and `required_log_sources=[]` and fail closed with `APPLICATION_INTEGRATION_BLOCKER` (never guessing fields).

---

## 3. Aligning `log_source.service` Grounding Semantics

### Target Files: `backend/detection_spec/detection_spec_validator.py:1092-1162` & `backend/detection_spec/prompt_builder.py`
- **Root Cause Verified (`outputs/llm_stability_gemini_final/llm_stability_trials.csv`):** `8/9` Gemini drafts were marked `NEEDS_REVISION` because Gemini populated `log_source.service="sysmon"` or `"powershell"` alongside `log_source.category="process_creation"`, while `DetectionSpecValidator:1124-1135` only allowed `service` if `"sysmon"` appeared inside `required_log_sources` or `ev.source`. Meanwhile, [`DeterministicSigmaCompiler`](file:///c:/CT502H/thesis-cti/backend/rule_generation/sigma_compiler.py) and official Sigma specification permit standard category-compatible Sigma services (`sysmon`, `security`, `powershell`, `powershell-classic`, `dns-server`, etc.) OR omitting `service` (`None`) when `category` + `product` suffice.
- **Minimal Scientifically Rigorous Solution (No Weakening of Verification):**
  1. Do **NOT** allow arbitrary ungrounded services (`DetectionSpecValidator` must continue failing closed if an LLM invents `"okta"`, `"aws-cloudtrail"`, or `"sysmon"` for an incompatible category!).
  2. Have `GroundingContractAdapter` populate explicit `supported_services` (via `detection_context.required_log_sources` or `compatible_services` metadata, derived strictly from grounded category capabilities — e.g. `process_creation` on `windows` maps to telemetry channels `sysmon`, `security` only when grounded by evidence, while `powershell` scriptblock events map cleanly or `service` stays `null`).
  3. Instruct the LLM explicitly in `DetectionPromptBuilder` (`SYSTEM_PROMPT_TEMPLATE`): *"Populate `log_source.product` and `log_source.category` from `detection_context`; leave `log_source.service` as `null` unless explicitly grounded in `detection_context.compatible_services` or an evidence item."*
  4. In `DetectionSpecValidator:1124-1135`, validate `spec.log_source.service` against explicit grounded `(category -> allowed_services)` telemetry compatibility **derived from `detection_context`**, still rejecting any unsupported/hallucinated service (e.g., `powershell` service on `network_connection`, or unknown service names).

---

## 4. Bounded Single-Attempt Specification Revision (`max_repair_attempts = 1`)

### Target Files: `backend/application/services/generation_workflow_service.py:1145-1472`, `backend/detection_spec/detection_spec_service.py:201-287`, `backend/persistence/repositories/revision_attempt_repo.py`

1. **Clear Distinction Between Retry and Repair:**
   - **API Transient Retry (`<= 1` inside Provider):** Network timeout or non-quota HTTP 429/5xx BEFORE receiving a valid JSON draft. Logged in Stage 8 `DRAFT_GENERATED.provider_telemetry.retry_reasons`.
   - **Specification Repair Attempt (`<= 1` inside `DetectionSpecificationService`):** Executed ONLY AFTER a schema-valid `LLMDetectionSpecificationDraft` fails `DetectionSpecValidator` with `ValidationStatus.NEEDS_REVISION` (never on `REJECTED` boundary/leakage violations!).
2. **Exact Revision Flow (`WP02A.3`):**
   - Enable `max_repair_attempts = 1` via configurable DI flag (`SPEC_REPAIR_MAX_ATTEMPTS`, default `1` when external LLM active, `0` if controlled provider).
   - Preserve original unverified draft hash (`original_draft_sha256`), original status, and full `validator` messages.
   - Invoke existing `RepairPromptBuilder.build_repair_prompt(context, draft, validation_messages)` (which already enforces anti-leakage sanitization!) via `provider.generate(...)`.
   - Persist an immutable insert-only row in existing table `draft_revision_attempts` (`DraftRevisionAttemptRecord` via `RevisionAttemptRepository.add_session_attempts()`, no DB schema change needed!), recording `policy="BOUNDED_R1"`, `engine_class`, `execution_mode="LLM_BOUNDED_REPAIR"`, `prompt_sha256`, `feedback_sha256`, `original_draft_sha256`, `revised_draft_sha256`, `applied_error_codes`, `status`, and `duration_ms`.
   - Re-run `DetectionSpecValidator` + `predicate_preservation()` (`draft_revision.py:621-650`). If still not `VERIFIED` (or if `validation_status in (REJECTED, NEEDS_REVISION)` or detection weakened below threshold), **STOP and fail closed at Stage 9 (`DETECTION_SPEC_NOT_VERIFIED`) — NEVER compile into Sigma (`Stage 10`)**.
