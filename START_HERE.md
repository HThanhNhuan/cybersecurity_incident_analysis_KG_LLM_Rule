# START HERE — SigmaGen University Thesis Submission

**Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
*(Cybersecurity Incident Analysis Based on Large Language Models and Knowledge Graphs for Detection Rule Generation)*

---

## 1. What This Package Contains

SigmaGen is an end-to-end research and demonstration platform that ingests Windows security incident tickets, performs hybrid CTI retrieval (`BM25` + `all-MiniLM-L6-v2` + `RRF`) and Knowledge Graph expansion, generates grounded detection specifications (`task03j_e2_brgdg_v1`), validates behavioral and `pySigma` conformance, and compiles deterministic Sigma rules.

```text
SigmaGen_Thesis_Final/
├── backend/          # FastAPI API, ST-1/2 enrichment, retrieval, KG, E2 pipeline, Sigma compiler
├── frontend/         # Vue 3 + Vite interactive workspace (Phases 1–5 & Research dashboard)
├── data/             # SQLite snapshots: app_ollama_smoke.db (demo), app_final07c_verify.db, app.db
├── datasets/         # SIED V1 16-ticket benchmark & evaluation events
├── outputs/          # Precomputed retrieval cache, runtime KG, and evaluation outputs
├── docs/             # Authoritative FINAL01–07 research results, E2 closure (e944ef14...), & DEMO01
├── scripts/          # Verification, prebuild, and research benchmark scripts
└── tests/            # Backend unit and integration test suites
```

---

## 2. Required Software

- **Windows 10/11 (x64)**
- **Python `3.11.9`**
- **Node.js `v20.11.1` / npm `10.2.4`**
- **Ollama** *(optional, live demo only — `gpt-oss:20b`, digest `f38aa0c5...`)*

---

## 3. Quick Installation & Startup (Offline Safe Mode)

```powershell
# 1. Backend virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env

# 2. Frontend dependencies & production build
cd frontend
npm ci
npm run build
cd ..

# 3. Start Backend (Terminal 1)
$env:APP_DATABASE_URL = "sqlite:///./data/app_ollama_smoke.db"
uvicorn backend.api.main:app --host 127.0.0.1 --port 8000

# 4. Start Frontend (Terminal 2)
cd frontend
npm run dev -- --host 127.0.0.1 --port 5173
```

Open **`http://127.0.0.1:5173`** in your browser (`http://127.0.0.1:8000/docs` for API docs).

---

## 4. What to Inspect First

1. **Offline Frozen Research Replay (`PUB05`):** Open `http://127.0.0.1:5173/generation-runs/7b1fb40e-1286-5f43-8878-08acd7ea3bd6` (0 LLM calls).
2. **Existing Live-Generated Run (`Run 003`):** Open `http://127.0.0.1:5173/generation-runs/4b388066-3ed8-4ed0-8f16-5f69cc3bb568`.
3. **Research Results (`RQ1`–`RQ4`, `80` cells, `57` rules, `285` SIED rows):** Open `http://127.0.0.1:5173/research` or inspect `docs/research_finalization/final01_comparative_evaluation/`.
4. **Optional Live Ollama Demo:** See **Option B** in [DEMO_GUIDE.md](DEMO_GUIDE.md) (`gpt-oss:20b` must be pulled locally first).

---

## 5. Detailed Documentation & Known Limitations

- **Docs:** [README.md](README.md) | [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) | [DEMO_GUIDE.md](DEMO_GUIDE.md) | [REPRODUCIBILITY.md](REPRODUCIBILITY.md) | [DATASETS.md](DATASETS.md) | [FILE_MANIFEST.csv](FILE_MANIFEST.csv)
- **Known Limitations:**
  1. Live `gpt-oss:20b` inference was **not executed** during submission validation.
  2. `npm run verify:research` exposes pre-existing `ISS-009` (`app44d_mde_mapping.py` hash drift vs. historical `APP44D_FREEZE_MANIFEST_V2.json`); `npm run build` (`vite build`) succeeds cleanly.
  3. `npm run typecheck` (`vue-tsc`) still fails on missing legacy `../../../AW_04_V01/data/*.json` fixtures in `aw04V01Phase2Intelligence.spec.ts`.
  4. `data/app.db` (historical baseline) has 1 pre-existing FK violation; use `data/app_ollama_smoke.db` for demonstrations.
