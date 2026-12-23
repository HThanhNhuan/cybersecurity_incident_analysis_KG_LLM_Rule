# SigmaGen — Defended Thesis Submission Package

**Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
**English Title:** *Cybersecurity Incident Analysis Based on Large Language Models and Knowledge Graphs for Detection Rule Generation*  
**Retained Methodology:** `task03j_e2_brgdg_v1` (`RETAIN_E2_WITH_EXPLICIT_LIMITS`)  
**Frozen E2 Manifest SHA-256:** `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`

---

## Three Usage Levels (Clearly Separated)

| Level | Description | Verification Status | Guide |
|---|---|---|---|
| **1. Running the Submitted Application** | Clean Python 3.11.9 + Node 20.11.1 install, FastAPI + Vite startup, UI browsing, and new ticket ingestion | **Verified (Offline Mode)** | [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) |
| **2. Inspecting / Replaying Frozen Research** | Replaying `PUB05` (`FROZEN_E2_RESEARCH_REPLAY`), inspecting existing `Run 003`, and auditing `FINAL01` (`80` cells, `57` rules, `285` SIED rows) | **Verified (0 LLM Calls)** | [DEMO_GUIDE.md](DEMO_GUIDE.md) |
| **3. Performing a Fresh Research Experiment** | Running new `gpt-oss:20b` E2 trials or full corpus/KG reconstruction | **Documented Only (Not Executed in Validation)** | [REPRODUCIBILITY.md](REPRODUCIBILITY.md), [DATASETS.md](DATASETS.md) |

---

## Quick Navigation

- [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) — Hardware/software requirements, exact install commands, `.env` setup, startup commands, URLs, and troubleshooting
- [DEMO_GUIDE.md](DEMO_GUIDE.md) — Step-by-step offline frozen replay (`PUB05`), existing live result inspection (`Run 003`), and optional live Ollama (`gpt-oss:20b`) procedure
- [REPRODUCIBILITY.md](REPRODUCIBILITY.md) — Frozen E2 manifest verification, `FINAL01` ledger structure, `ISS-009` disclosure, and research reconstruction
- [DATASETS.md](DATASETS.md) — Bundled vs. external datasets, versions, licenses, and acquisition instructions
- [FILE_MANIFEST.csv](FILE_MANIFEST.csv) — SHA-256 manifest of all files in this package
