# Task 03J-E2 Batch 03 Acceptance Audit Report

**Recommendation:** **`PASS` — `TASK03J_E2_BATCH_03_ACCEPTANCE_READY`** (`Additional LLM inference executed = 0`; remaining unique inference budget = `7`).

## 1. Execution Integrity Summary ([TASK03J_E2_B03_INTEGRITY_REPORT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_e2_batch03_audit/TASK03J_E2_B03_INTEGRITY_REPORT.json))
- **Manifest & Input Hashes:** Exact match to frozen manifest `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`; `0` input-hash mismatches.
- **Frozen Per-Cell Artifacts:** `192 / 192` present **and exact SHA-256 hash-verified** (`requests`, `registries`, `alias_maps`, `requirements`; `0` hash mismatches).
- **Responses & Checkpoints:** `30` unique response artifacts (`10` migrated E1 + `20` newly executed E2; `0` `response_content_sha256` mismatches; all `30` match pinned `model_digest = f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `model = gpt-oss:20b`, `transport_status = OK`, `done_reason = stop`, and `runtime_config`); `32` response-backed checkpoints (including `2` reused responses) + `9` deterministic preflight abstentions (`response_sha256 = 'NONE'`); exact `10 / 10` Batch 03 membership; `0` Batch 04 checkpoints; lock released (`[]`).
- **Cumulative Unique Inference Accounting (Reconciled from 30 Responses):** `30` unique responses, `8309.029` seconds inference latency, `130612` prompt tokens, `51153` output tokens.
- **Dispatch Journals & Prior Acceptances:** `40` E2 journal entries (`20` `DISPATCH_STARTED` / `DISPATCH_COMPLETED` pairs, `0` duplicates/unclosed/errors) + `20` E1 journal entries; `batch_01_ACCEPTED.json` (`21` checkpoint + `12` response hashes) and `batch_02_ACCEPTED.json` (`10` checkpoint + `10` response hashes) contents verified (`0` errors); `batch_03_ACCEPTED.json` not prematurely created.

## 2. Cumulative 41-Cell Provisional Evaluation (Task 04B Accounting)
Full denominator = `15` positive cases per configuration (`pending` explicitly tracked: `M2_A = 2`, `M3 = 2`, `M2_B = 3`):

| Metric | `M2_A` (14 done, 2 pending) | `M3` (14 done, 2 pending) | `M2_B` (13 done, 3 pending) |
| --- | ---: | ---: | ---: |
| Compiled Positive Cases (`/15`) | **8 / 15** (6 struct, 2 partial) | **11 / 15** (8 struct, 3 partial) | **8 / 15** (7 struct, 1 partial) |
| Grounding Rejections (`C0_REJECTED`) | **1** (`pub_03`) | **0** | **0** |
| Behavioral Rejections | **2** (`pub_08`, `syn_02`) | **0** | **2** |
| Abstentions (Pos / Neg Ctrl) | 2 / 1 | 2 / 1 | 2 / 1 |
| SIED Conditional (Eval / TP / FP / TN / FN) | 23 / 7 / 1 / 14 / 1 | 28 / 8 / 2 / 15 / 3 | 19 / 5 / 2 / 11 / 1 |
| Conditional Precision / Recall / F1 | 87.50% / 87.50% / 87.50% | 80.00% / 72.73% / 76.19% | 71.43% / 83.33% / 76.92% |
| Conditional FPR | 6.67% | 11.76% | 15.38% |
| Provisional End-to-End Attack Recall | 53.85% (`7/13`) | 61.54% (`8/13`) | 45.45% (`5/11`) |
| Benign Robustness (FP / TN / FPR) | 3 / 5 / 37.50% | 3 / 5 / 37.50% | 2 / 2 / 50.00% |
| Selected KG (`FLAT_ONLY` / `BOTH` / `GRAPH_ONLY` / `UNRES`) | 30 / 0 / 0 / 1 | 19 / 10 / 0 / 2 | 29 / 0 / 0 / 1 |
| Verified KG (`FLAT_ONLY` / `BOTH` / `GRAPH_ONLY`) | 23 / 0 / 0 | 19 / 10 / 0 | 23 / 0 / 0 |
| Compiled KG (`FLAT_ONLY` / `BOTH` / `GRAPH_ONLY`) | 24 / 0 / 0 | 21 / 10 / 0 | 24 / 0 / 0 |
| Unique Live Requests Used | 11 | 10 | 9 |

### Matched Comparison vs. Frozen Task 04B Deterministic Baseline
- On `14` completed `M2_A` cases: E2 `M2_A` compiled `8` (`TP=7, FP=1, TN=14, FN=1`) vs. Task 04B `D-A` compiled `11` (`TP=9, FP=2, TN=15, FN=2`).
- On `14` completed `M3` cases: E2 `M3` compiled `11` (`TP=8, FP=2, TN=15, FN=3`) vs. Task 04B `D-G` compiled `10` (`TP=8, FP=2, TN=13, FN=1`).

## 3. Researcher Acceptance & Batch 04 Execution Commands
Execution is technically sound; recommend accepting Batch 03 and completing the final `7` unique live requests in Batch 04 without modifying E2:

**Step 1 — Record Researcher Acceptance of Batch 03:**
```powershell
.\.venv\Scripts\python.exe -c "import json; from pathlib import Path; from scripts.run_task03j_e2_closure_benchmark import record_batch_acceptance_e2; rd=Path('docs/research_refinement/task03j_e2_closure_runs/e944ef14ed95'); m=json.loads(Path('docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json').read_text(encoding='utf-8')); print(record_batch_acceptance_e2(run_dir=rd, manifest_sha256='e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127', batch_id='batch_03', frozen_manifest=m))"
```

**Step 2 — Execute Batch 04 (max 7 new live requests):**
```powershell
.\.venv\Scripts\python.exe scripts/run_task03j_e2_closure_benchmark.py --mode execute --expected-manifest-sha256 e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127 --batch-id batch_04 --authorize-live-batch --max-new-live-requests 7
```
