# Task 04B Scientific Claim Boundaries (Reconciled)

## 1. Reconciled Quantitative Summary (`D-A` vs `D-G`)
- **Compilation & Abstention (unchanged frozen outcomes):** `12 / 16` compiled & pySigma-valid per config (`24 / 32` overall); `3 / 16` abstained (`pub_04`, `syn_06`, negative control `syn_08`); `1 / 16` rejected at behavioral verification (`syn_07`).
- **SIED V1 Conditional Detection (positive cases, compiled rules, `ATTACK`/`BENIGN`, determinate `MATCH`/`NO_MATCH` only):**
  - `32 / 57` events per config (`64 / 114` overall): `TP = 11`, `FP = 2`, `TN = 17`, `FN = 2` per config.
  - Conditional Precision = **`84.6154%`**, Conditional Recall = **`84.6154%`**, Conditional F1 = **`84.6154%`**, Conditional FPR = **`10.5263%`**.
  - End-to-End Attack Recall = **`11 / 17 = 64.7059%`**.
  - Excluded non-evaluated categories preserved separately per config: `NO_RULE_AVAILABLE = 12`, `SKIPPED = 8`, `UNKNOWN_LABEL = 2`, `NEGATIVE_CONTROL = 2`, `INDETERMINATE = 1`.
- **Benign Robustness (reconciled from nested `confusion_matrix` + traces):**
  - `PUB05`: `FP = 2`, `TN = 2`; `SYN01`: `FP = 1`, `TN = 3`.
  - Aggregate per config: **`FP = 3`, `TN = 5`, `FPR = 37.5%`** (combined `FP = 6`, `TN = 10`) — correcting Task 04A's erroneous `0 / 8` report caused by reading top-level `fp` instead of `confusion_matrix["fp"]`.

## 2. KG Attribution & Rule Equivalence Reconciliation
- **Selected vs. Compiled Predicates:** `36` selected predicates per config (`D-A`: `36` `FLAT_ONLY`; `D-G`: `25` `FLAT_ONLY`, `11` `BOTH`, `0` `GRAPH_ONLY`) vs. **`34` compiled predicates** (`syn_07`'s `2` selected predicates were rejected before compilation).
- **Rule Equivalence (`D-A` vs. `D-G`):**
  - `8` tickets: `EQUIVALENT_RULE_DIFFERENT_PROVENANCE` (normalized DNF Sigma rules are identical, while `D-G` includes `BOTH` flat+graph provenance).
  - `4` tickets: `IDENTICAL_RULE_SEMANTICS_SAME_PROVENANCE`.
  - `4` tickets: `BOTH_UNCOMPILED_OR_ABSTAINED`.
  - `0` tickets: `GENUINE_GRAPH_EXCLUSIVE_CONTRIBUTION` (`0` `GRAPH_ONLY` predicates selected or compiled).

## 3. Timing & Semantic Audit Boundaries
- **Timing:** Recorded latency (`~0.016s` mean) measures **selection + downstream verification + compilation only** (`selection_plus_downstream_verification_and_compilation_latency_s`); it excludes upstream retrieval, candidate construction, and SIED replay, and `deterministic_selection_latency_s` (`0.0` on 31/32 cells) reflects `time.monotonic()` coarse resolution rather than true zero runtime.
- **Semantic Assessment (`TASK04B_SEMANTIC_ALIGNMENT_AUDIT.csv`):** Conducted as a **retrospective semantic review** grounded in tickets, observations, requirements, specs, and YAML (not derived from replay counts), with `researcher_acceptance = PENDING_RESEARCHER_REVIEW`.
- **Execution Boundary:** `Additional LLM inference executed = 0`. Original Task 04A artifacts, frozen E2 manifest, and ongoing E2 Batch 03 execution were not modified or interrupted.
