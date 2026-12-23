# FINAL07E — Remaining Limitations

1. **Demonstrator Scope & Narrative Gate**: Live provider dispatch requires provenance-backed structured telemetry (`STRUCTURED_TELEMETRY`); narrative-only inputs abstain at `NARRATIVE_ONLY_OBSERVATION_GATE`.
2. **Residual Narrative Classifier & Bypass Paths**: The 5 documented synthetic classifier failures (`BND-01`–`BND-05`) and pre-populated `normalized_fields` / `_FIELD_ALIASES` paths remain un-generalized.
3. **Behavioral Specificity (`P2` Deferred)**: Single-token `CommandLine|contains: -WindowStyle` specificity limitation persists (`EV-03`, `EV-04` false positives); `BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE` remains structural/requirement coverage (`SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER`).
4. **Corpus & KG Lexical Coverage**: `11,539` indexed flat records lack `encodedcommand`/`-enc` and combined `schtasks`+`/create` lexical matches; Schtasks `KG_ONLY` item `054a9891...` concerns macOS `cron`.
5. **No Post-Patch Live Run**: `FINAL07E` contract repair was verified via real-model offline integration tests (`45/45` pytest) and side-effect-free `POS-01` preflight; no post-patch live Ollama call was executed.
6. **Pre-Existing Closures**: `ISS-009` (`APP-4.4D` production build integrity blocker), `Task05C` (`DEFERRED`), and `FINAL06_UI_SCOPE_CLOSED_WITH_EXPLICIT_LIMITS` remain unchanged.
