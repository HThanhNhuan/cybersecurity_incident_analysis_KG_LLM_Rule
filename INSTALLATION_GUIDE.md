# SigmaGen — Installation Guide (Windows / Portable)

## 1. Required Software & Hardware

| Component | Verified Version / Requirement | Notes |
|---|---|---|
| **OS** | Windows 10 / 11 (x64) | Verified in isolated directory with spaces in path |
| **Python** | `3.11.9` | Dedicated `.venv` recommended |
| **Node.js / npm** | `v20.11.1` / `10.2.4` | Required for Vue 3 + Vite frontend |
| **RAM / Disk** | 8 GB+ RAM (16 GB+ for live `gpt-oss:20b`), ~3 GB free disk (venv + `node_modules`) | Submission package itself is ~431 MB |
| **Ollama** *(Optional, Level 3 / Live Demo only)* | `http://127.0.0.1:11434` with `gpt-oss:20b` (`MXFP4`, digest `f38aa0c5...`) | Not required for offline replay or UI inspection |

---

## 2. Exact Installation Commands (PowerShell)

**Backend:**
```powershell
cd C:\path\to\SigmaGen_Thesis_Final
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip check
Copy-Item .env.example .env
```
**Expected Output:**
- `Successfully installed ...` (67 packages including `fastapi`, `SQLAlchemy`, `pySigma`, `sentence-transformers`, `torch`)
- `pip check` prints: `No broken requirements found.`

**Frontend:**
```powershell
cd C:\path\to\SigmaGen_Thesis_Final\frontend
npm ci
npm run build
```
**Expected Output:**
- `added 105 packages ...`
- `vite v6.4.5 building for production...` → `✓ built in ~10s`

> **Build vs. Historical Research Verification (`ISS-009`):** `npm run build` runs `vite build` cleanly. Historical research verification is separated into `npm run verify:aw08` (passes) and `npm run verify:research` (which exposes pre-existing `ISS-009` hash drift on `backend/rule_execution/app44d_mde_mapping.py`). `npm run typecheck` (`vue-tsc`) also reports pre-existing typecheck errors in `aw04V01Phase2Intelligence.spec.ts` and `Phase4Verification.vue`.

---

## 3. Environment Configuration (`.env`)

`.env.example` provides safe offline defaults:
- `APP_DATABASE_URL=sqlite:///./data/app_ollama_smoke.db` (relative portable path)
- `OLLAMA_LIVE_ENABLED=false`, `CONTROLLED_LLM_ENABLED=false`, `OPENAI_LIVE_ENABLED=false`, `GEMINI_LIVE_ENABLED=false`, `WEBHOOKS_ENABLED=false`

---

## 4. Startup Commands & Default URLs

**Terminal 1 — Backend:**
```powershell
cd C:\path\to\SigmaGen_Thesis_Final
.\.venv\Scripts\Activate.ps1
$env:APP_DATABASE_URL = "sqlite:///./data/app_ollama_smoke.db"
uvicorn backend.api.main:app --host 127.0.0.1 --port 8000
```
- Backend API & OpenAPI Docs: `http://127.0.0.1:8000/docs`

**Terminal 2 — Frontend:**
```powershell
cd C:\path\to\SigmaGen_Thesis_Final\frontend
npm run dev -- --host 127.0.0.1 --port 5173
```
- Frontend Web UI: `http://127.0.0.1:5173`

---

## 5. Troubleshooting

- **Port 8000 or 5173 already in use:** Change `--port` (e.g. `8001` / `5174`) or stop the conflicting local process.
- **`/api/v1/research/e2-summary` returns `503`:** Ensure `docs/research_refinement/task05b_final_evaluation/` and `docs/research_finalization/` are intact.
- **SQLite path errors:** Use forward slashes in `sqlite:///./data/app_ollama_smoke.db` when running from the package root.
