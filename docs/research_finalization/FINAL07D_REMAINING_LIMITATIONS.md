# FINAL07D — Remaining Limitations

1. **Behavioral Specificity (`P2` Deferred)**:
   - `POS-01` (like Run 003) compiles `CommandLine|contains: -WindowStyle` rather than `-WindowStyle Hidden`, causing `2` false positives (`EV-03`, `EV-04`) on near-neighbor benign `-WindowStyle` variants. `BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE` remains structural/requirement coverage (`SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER`).
2. **Narrative Authorization & `EnrichedTicket` Schema**:
   - **5 residual classifier failures** remain (`"The analyst detected schtasks.exe on disk."`, `"Observed a file named schtasks.exe."`, `"cmd.exe executed a scan for schtasks.exe."`, `"Example: schtasks.exe was executed."`, `"The report denies that schtasks.exe was executed."`).
   - Pre-populated `normalized_fields` and other `_FIELD_ALIASES` branches bypass `_classify_executable_name_observation()`.
   - Live `GenerationWorkflowService` passes `TicketEnrichmentService().enrich()` (`observables` on `enriched_ticket.observables`, `enriched_ticket.ticket = None`), causing `st1_extracted_count = 0` in `PRE-01` (`5a4039c7...`).
3. **CTI Corpus & KG Lexical Coverage**:
   - `11,539` indexed flat records (`evidence_catalog_cache.json`) yielded `0` `encodedcommand`/`-enc` matches and `0` combined `schtasks`+`/create` matches; Schtasks `KG_ONLY` item `054a9891...` concerns macOS `cron`.
4. **Pre-Existing Closures**:
   - `ISS-009` (`APP-4.4D` build integrity blocker), `Task05C` (`DEFERRED`), and `FINAL06_UI_SCOPE_CLOSED_WITH_EXPLICIT_LIMITS` remain unchanged.
