# SIGMAGEN — TASK 03D ROOT CAUSE AND CANDIDATE FEASIBILITY AUDIT

## 1. Independent Result Reconciliation

Verified directly from [TASK03C_LIVE_RESULTS.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03_full_benchmark/TASK03C_LIVE_RESULTS.json) and [TASK03C_EVENT_LEVEL_REPLAY.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03_full_benchmark/TASK03C_EVENT_LEVEL_REPLAY.json) (zero new LLM calls):

- **Total Cells:** `48` (`48` valid structured decisions).
- **Positive Cases (`15` × `3` = `45` cells):** `8` `SUCCEEDED` (`PUB05` × 3, `SYN01` × 3, `SYN05` `M2_A`/`M3`), `26` `C0_V2_REJECTED`, `10` `ABSTAINED`, `1` `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` (`SYN05` `M2_B`).
- **Control Case (`syn_08_insufficient_evidence_ctrl` × `3`):** `3` `ABSTAINED`.
- **Positive Generation Coverage:** `M2_A = 3/15 (20.00%)`, `M3 = 3/15 (20.00%)`, `M2_B = 2/15 (13.33%)`. The **80% (12/15)** target was **not** achieved.
- **Recalculated Replay Metrics (exact match to `TASK03C_AGGREGATE_METRICS.csv`):**
  - `M2_A`: `TP=6, FP=0, TN=6, FN=0`, `Unknown=2`, `Skipped=1`
  - `M3`: `TP=6, FP=0, TN=6, FN=0`, `Unknown=2`, `Skipped=1`
  - `M2_B`: `TP=4, FP=0, TN=4, FN=0`, `Unknown=1`, `Skipped=1`
- **Schema Reconciliation:** `TASK03C_AGGREGATE_METRICS.csv` and `TASK03C_CASE_LEVEL_RESULTS.csv` match `aggregate_replay_traces` (`confusion_matrix.{tp,fp,tn,fn}`, `metrics.{precision,recall,f1,fpr}`, `accounting.{unknown_label_events,skipped_events}`).

---

## 2. Candidate Feasibility Audit (`12/48` Cells Feasible)

Deterministic feasibility testing across all 48 cells ([TASK03D_CANDIDATE_FEASIBILITY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03d_audit/TASK03D_CANDIDATE_FEASIBILITY_MATRIX.csv)) revealed that **only 12 of 48 cells (4 of 15 positive cases: `PUB05`, `PUB07`, `SYN01`, `SYN05`)** contain *any* candidate combination in the GSEL registry capable of passing `C0 V2`:

| Root Cause Category | Cases Affected | Cells | Exact Mechanism |
| :--- | :--- | :---: | :--- |
| **`GSEL_PREDICATE_EXTRACTION_GAP` / `NO_FEASIBLE_CANDIDATE_COMBINATION`** | `PUB01`, `PUB02`, `PUB03`, `PUB06`, `PUB08`, `SYN02`, `SYN03`, `SYN04`, `SYN07` | 27 | `extract_cli_tokens_contextual` misses 1-char flags (`/s`, `/n`, `/u`, `/y`, `/d`), multi-word subcommands (`advfirewall firewall`), and `.dll`/`.hta`/`.sct` extension suffixes when synthetic filenames (`tmp12345.dll`, `update.hta`, `calc.sct`) are not repeated literally in CTI text. Thus `PUB01`, `PUB02`, `PUB08`, `SYN02`, `SYN03`, `SYN04` yield `1–26` duplicate candidate records for **1 unique executable predicate** (`Image` or `CommandLine`), which `C0 V2` rejects (`MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE`). `PUB03` yields `0` candidates (`ABSTAINED`). `PUB06` lacks `Image` (`\powershell.exe`) in `T1547.001` references. `SYN07` fails `OBJECTIVE_COMPATIBILITY_PENDING_REVIEW` because `ticket["description"]` says `"Startup folder"` without literal backslashes (`\Start Menu\Programs\Startup\`). |
| **`UNSUPPORTED_DETECTION_SEMANTICS`** | `PUB04`, `SYN06` (`dns_query`) | 6 | `QueryName` contains/endswith cannot express DGA entropy/length (`SYN06`) or PowerShell `HttpListener` host query `WORKSTATION5` (`PUB04`). Both yield `0` candidates and abstain as designed. |
| **`C0_IMPLEMENTATION_DEFECT` (Lexical Objective Check)** | `PUB07` (`M2_A`, `M3`, `M2_B`) | 3 | Registry **is feasible** (`\powershell.exe`, `-exec`, `-enc`), and LLM selected all 3! `C0 V2` rejected them (`OBJECTIVE_COMPATIBILITY_PENDING_REVIEW`) because `sel_tokens` (`powershell.exe`, `-enc`, `-exec`) did not appear verbatim in `"Detect execution of PowerShell with both the bypass execution policy flag and a base64-encoded command line argument"`. |
| **`OBJECTIVE_SCREENING_DEFECT` (Quoted Phrase)** | `SYN05` (`M2_B`) | 1 | LLM wrote `"CommandLine contains 'Shadowcopy Delete'"` in `required_detection_claims`; Task 01's `_extract_indicator_tokens` only extracts CLI flags, `.exe`/`.dll` filenames, and TLDs, so `"Shadowcopy Delete"` failed screening (`OBJECTIVE_CONSISTENCY_PENDING_REVIEW`). |
| **`EXPECTED_SAFETY_REJECTION`** | `SYN08` (control) | 3 | Insufficient evidence (`0` observations, `0` candidates) -> `ABSTAINED` as designed. |

---

## 3. Graph Provenance Accounting Defect

In [run_task03c_full_benchmark.py](file:///c:/CT502H/thesis-cti/scripts/run_task03c_full_benchmark.py), `res["graph_provenance"] = verify_selected_graph_provenance(...)` ran only at the end of `_evaluate_cell_downstream`, **after** 7 early-return paths (`C0_V2_REJECTED`, etc.).

As documented in [TASK03D_GRAPH_PROVENANCE_CORRECTION.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03d_audit/TASK03D_GRAPH_PROVENANCE_CORRECTION.csv), **3 `M3` cells actually selected `GRAPH_DISCOVERED` predicates** (`3/15` positive `M3` cells, not `0/15`), though all 3 were rejected by `C0 V2` before compilation:

| Case ID (`M3`) | Status | Available Graph Cands (Uniq) | Actually Selected Graph Preds | Verified / Compiled Graph Preds | Selected Graph Predicate |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `pub_01_otrf_bitsadmin_download` | `C0_V2_REJECTED` | 1 (1) | **1** (masked as `0`) | 0 / 0 | `Image:endswith:\bitsadmin.exe` (`analytic:AN0274`) |
| `syn_02_mshta_remote_hta` | `C0_V2_REJECTED` | 2 (1) | **1** (masked as `0`) | 0 / 0 | `Image:endswith:\mshta.exe` (`analytic:AN1397`) |
| `syn_07_startup_folder_drop` | `C0_V2_REJECTED` | 1 (1) | **1** (masked as `0`) | 0 / 0 | `Image:endswith:\powershell.exe` (`analytic:AN0430`) |

**Status:** `TASK03D_ROOT_CAUSE_AUDIT_READY`
