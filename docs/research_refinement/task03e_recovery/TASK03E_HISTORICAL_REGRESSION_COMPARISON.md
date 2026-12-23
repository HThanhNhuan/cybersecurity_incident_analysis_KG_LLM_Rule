# SIGMAGEN — TASK 03E HISTORICAL REGRESSION COMPARISON

## 1. Protocol & Representation Evolution

| Stage | Scope | Candidate Representation | Feasibility / Coverage | Replay Schema Note |
| :--- | :--- | :--- | :--- | :--- |
| **Gate 5 (V3)** | 3 dev cases (`PUB05`, `SYN01`, `SYN06`) | `GSEL V2` (unconstrained CLI regex) | `4/6` live generation coverage (`2/3` per arm) | `TP=4, FP=0, TN=4, FN=0` per arm |
| **Task 03 (Dev)** | 3 dev cases (`M2_A`, `M3`, `M2_B`) | `Task 02` contextual CLI + `Task 01` | `3/9` live (`6/9` offline reconciled) | `TP=4, FP=0, TN=4, FN=0` per config (reconciled) |
| **Task 03C (Full)** | 16 SIED V1 cases (48 cells) | `Task 02` contextual CLI (`/{2,}` flags only) | `12/48` feasible (`4/15` pos); live `3/15` (`M2_A`, `M3`), `2/15` (`M2_B`) | `TASK03C_AGGREGATE_METRICS.csv` mapped `f1`/`fpr` instead of `BinaryMetrics.f1_score`/`false_positive_rate` |
| **Task 03E (Offline)** | 16 SIED V1 cases (48 cells) | `task03e_recovery_v1` (flags, extensions, URLs, 2-grams, stem matching, canonical registry) | **`M2_A=10/15 (66.67%)`**, **`M3=11/15 (73.33%)`**, **`M2_B=11/15 (73.33%)`** feasible (offline, 0 LLM calls) | `BinaryMetrics.f1_score` & `false_positive_rate` verified |

## 2. Why Coverage Dropped Between Gate 5/C0 V2 and Task 03C

During the constrained-selection transition (`task02_kg_refinement_v1`), `extract_cli_tokens_contextual` tightened flag extraction (`/{2,}`) and removed URL/extension/subcommand extraction to eliminate prose-hyphen noise (`DNS-based`). While that fixed noisy tokens on `PUB05`/`SYN01`, it unintentionally collapsed 6 process-creation cases (`PUB01`, `PUB02`, `PUB08`, `SYN02`, `SYN03`, `SYN04`) to a single `Image` or `CommandLine` predicate, making `C0 V2` `MUST_PAIR` unsatisfiable. Task 03E restores generalizable token extraction without relaxing `C0` grounding.
