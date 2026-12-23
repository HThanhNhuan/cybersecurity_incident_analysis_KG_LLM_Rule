# FINAL07B — Residual Limitations

1. **P2 Methodology & Corpus Limitations Preserved**:
   - `Smoke-001` (`073637e9...`) remains `NO_SUPPORTED_CANDIDATE_MAPPING` because `outputs/kg_v2_runtime/runtime_nodes.jsonl` contains 0 nodes mentioning `encodedcommand` or ` -enc `.
   - `Schtasks` (`79907452...`) remains `INSUFFICIENT_EVIDENCE` even after recovering `Image: schtasks.exe` because the ticket lacks structured `CommandLine` (`/Create`) and Stage 6 `KG_ONLY` item `054a9891-5ee4-5598-8701-1a2e6cea224e` describes macOS `cron` (`T1053.003`), not Windows `schtasks.exe /Create`.
   - `Startup Folder` (`2ba17182...`) remains `INSUFFICIENT_EVIDENCE` (0 ST-1 observables).
2. **Prospective-Only Stage 7 Diagnostics**:
   - Historical `requirements.json` and `manifest.json` files are preserved unmodified; `stage7_diagnostics` is `None` for historical runs and populated only for new prospective runs.
3. **No Live LLM / FastAPI Restart Executed**:
   - Zero live Ollama calls or runtime DB mutations were performed during `FINAL07B`; the running FastAPI process (if any) must be restarted before any future live test run so it loads the updated `e2_adapter.py` and `e2_pipeline.py`.
4. **Pre-Existing Closures Preserved**:
   - `ISS-009` official production build integrity blocker (`APP-4.4D`), `Task05C` (`DEFERRED`), and `FINAL06_UI_SCOPE_CLOSED_WITH_EXPLICIT_LIMITS` remain unchanged.
