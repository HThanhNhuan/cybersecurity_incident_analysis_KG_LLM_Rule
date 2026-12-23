# SigmaGen — Final Research and Application Handoff

**Status**: **`FINAL07E_READY_FOR_RESEARCHER_CLOSURE`**

## 1. Supported Application Demonstration Scope
- **Supported Live Generation Path**: Structured Security Tickets (`Platform`, `Logsource`, `Image`, `CommandLine`, etc.) -> ST-1 `TicketIngestionService` -> ST-2 `TicketEnrichmentService` (`EnrichedSecurityTicket.observables`) -> `HybridRetrievalService` + `GraphService` -> `e2_adapter.py` (`DIRECT_ENRICHED_TICKET`, `STRUCTURED_TELEMETRY`) -> retained `task03j_e2_brgdg_v1` (`e2_pipeline.py`) -> C0 + behavioral verification -> deterministic Sigma compilation -> `pySigma` external validation -> optional approved-dataset evaluation.
- **Fail-Closed Safety**: Insufficient-evidence inputs (`PREFLIGHT_FEASIBILITY`) and narrative-only inputs (`NARRATIVE_ONLY_OBSERVATION_GATE`) abstain deterministically with `0` LLM dispatches.

## 2. Authoritative Scientific Artifacts
- **Frozen E2 Research Baseline**: `docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` (`SHA-256 = e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`), `RETAIN_E2_WITH_EXPLICIT_LIMITS`.
- **Operational Smoke DB**: `data/app_ollama_smoke.db` (`SHA-256 = b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5`), Run 003 Sigma YAML (`9da71c40...`), Run 003 evaluation (`41b2b8fd...`).
- **Isolated `FINAL07C/D` Verification**: `data/app_final07c_verify.db` (`14d42a91...`), `POS-01` Sigma YAML (`ef706c7a...`), `POS-01` evaluation (`d939151f...`).

## 3. Exact Operational Startup Configuration
- **Backend**: FastAPI (`uvicorn backend.api.main:app --host 127.0.0.1 --port 8000`) with `APP_DATABASE_URL=sqlite:///C:/CT502H/thesis-cti/data/app_ollama_smoke.db`
- **Local Ollama**: `http://127.0.0.1:11434`, model `gpt-oss:20b`, pinned digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `timeout=1800s`
- **Flags**: `OLLAMA_LIVE_ENABLED=true` (when live generation is authorized), `CONTROLLED_LLM_ENABLED=false`, `OPENAI_LIVE_ENABLED=false`, `WEBHOOKS_ENABLED=false`
- **Frontend**: Vue dev server (`http://127.0.0.1:5173`, `FINAL06_UI_SCOPE_CLOSED_WITH_EXPLICIT_LIMITS`; `ISS-009` production build gate preserved).
