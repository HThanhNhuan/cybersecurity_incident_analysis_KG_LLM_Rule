# FINAL07C — Run 003 Regression Comparison

| Dimension | Run 003 (`4b388066-3ed8-4ed0-8f16-5f69cc3bb568`) | FINAL07C `POS-01` (`fd261149-130d-4cc9-817b-36dc5d43e997`) |
|---|---|---|
| **Database / Artifacts** | `data/app_ollama_smoke.db` / `data/run_artifacts/` | `data/app_final07c_verify.db` / `data/run_artifacts_final07c/` |
| **Input Ticket** | `TKT-FINAL04C-SMOKE-003` (structured `Image` + `CommandLine`) | `TKT-FINAL07C-POS-01` (identical structured `raw_hash = 33f52ec64c3deb13...`) |
| **Model & Digest** | `gpt-oss:20b` (`f38aa0c5...`) | `gpt-oss:20b` (`f38aa0c5...`) |
| **Terminal Status** | `COMPLETED` (`RULE_READY`) | `COMPLETED` (`RULE_READY`) |
| **Rule / Sigma UUID** | `dba23720-...` / `1df7adf8-...` | `dcc394da-...` / `929ac244-...` |
| **Detection Predicates** | `Image|endswith: \powershell.exe` AND `CommandLine|contains: -WindowStyle` | `Image|endswith: \powershell.exe` AND `CommandLine|contains: -WindowStyle` |
| **External Validation** | `PASS` | `PASS` (`pySigma 1.5.1`) |
| **Stage 7 Diagnostics** | `None` (`NOT_RECORDED`, historical run preserved) | Populated across adapter, step 7, `requirements.json`, `manifest.json`, and API |
| **Limitation** | `-WindowStyle` single-token specificity | `-WindowStyle` single-token specificity persists |
