# SigmaGen — Research Reproducibility & Limitations

## 1. Authoritative Defended Baseline (`task03j_e2_brgdg_v1`)

- **Closure Decision:** `SIGMAGEN_THESIS_VERSION_CLOSED_WITH_EXPLICIT_LIMITS` (`docs/research_finalization/SIGMAGEN_RESEARCHER_FINAL_CLOSURE.md`)
- **Frozen Execution Manifest:** `docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` (`SHA-256 = e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`, `28` locked `input_hashes`, `93` closure files in `e944ef14ed95/`)
- **Authoritative Comparative Artifacts (`FINAL01`):**
  - `FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv`: `16` tickets (`15` positive, `1` negative control `syn_08`) × `5` configs = `80` cells (`48` LLM cells, `37` unique `gpt-oss:20b` responses).
  - `FINAL01_285_EVENT_LEDGER.csv`: `285` SIED rows = **5 configurations evaluated over 57 events** (not 285 independent events).
  - `FINAL01_FIVE_CONFIGURATION_METRICS.json`: `M3` (`13/15` compiled, `36/57` determinate, Cond `P=84.62%`, `R=73.33%`, `F1=78.57%`, `FPR=9.52%`, E2E attack recall `11/17 = 64.71%`).
  - `FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv`: Separate non-pooled benign suite (`3/8 = 37.50%` FPR).
  - `FINAL01_SEMANTIC_REVIEW_REGISTER.csv` & `FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv`: `57` compiled rule instances.

---

## 2. Offline Verification Commands (Verified)

```powershell
# 1. Verify Frozen E2 Manifest + 28 Input Hashes
python -c "import json, hashlib; from pathlib import Path; m=Path('docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json'); print('MANIFEST', hashlib.sha256(m.read_bytes()).hexdigest()); d=json.loads(m.read_text()); print('INPUTS_OK', all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in d['input_hashes'].items()))"

# 2. Verify AW-08 Research Bundle
cd frontend
npm run verify:aw08

# 3. Run Backend Contract & Adapter Tests (isolated DB)
cd ..
pytest tests/unit/test_final07b_e2_adapter_safety.py tests/unit/test_final07b_r1_authorization_hardening.py tests/integration/test_final07e_contract_integration.py -q
```

---

## 3. Important Scientific & Engineering Limitations

1. **Bounded Demonstrator Closure:** Unseen generalization, exclusive `GRAPH_ONLY` detection gain (`0` compiled), and production readiness are **not** claimed.
2. **Pre-existing `ISS-009` (`verify:research`):** `backend/rule_execution/app44d_mde_mapping.py` (`b1994827...`) differs from historical `APP44D_FREEZE_MANIFEST_V2.json` (`fcbff100...`). Exposed transparently via `npm run verify:research`; `npm run build` (`vite build`) is separated so application builds succeed without hiding `ISS-009`.
3. **Historical `data/app.db`:** Retained unmodified for provenance; contains `1` pre-existing FK violation (`evidence_snapshots` rowid `52`). Use `data/app_ollama_smoke.db` for demonstrations.
4. **Fresh Experiment Reconstruction (Not Executed):** Re-running `scripts/run_task03j_e2_closure_benchmark.py` requires local Ollama `gpt-oss:20b` (`~10,200s` total E2 inference latency) and full external datasets (`DATASETS.md`).
