# SIGMAGEN — THESIS CHAPTERS 3 & 4 SCIENTIFIC HANDOFF SUMMARY

## 1. Chapter 3 (Methodology) — Frozen Architectural & Verification Contributions

1. **Separated Semantic Decision vs. Deterministic Materialization (V3):**
   - LLM outputs structured `predicate_groups` (bounded DNF) over prompt-local `Cxx` aliases; backend deterministically handles ID resolution, provenance reconstruction, and Boolean serialization.
   - Empty candidate registries enforce schema-level abstention (`abstain=true`, `predicate_groups=[]`).
2. **Task 01 Semantic Verification & DNF Canonicalization:**
   - Separates `required_detection_claims` from `contextual_notes`; verifies mandatory claims across **all** DNF branches (not merely token presence); blocks unresolved mandatory claims (`PENDING_REVIEW`); keeps free-text narratives audited conservatively (`UNVERIFIED_CLAIM` unless explicitly verified); collapses equivalent DNF branches (`canonicalize_verified_dnf_spec`) with equivalence and revalidation checks.
   - **Task 03 Reconciliation Adapter:** Resolves exact `Cxx` aliases in `required_detection_claims` through the request-local candidate registry and DNF branch semantics, while retaining `PENDING_REVIEW` on unknown/unselected/partial-branch aliases, unsupported free-text claims, or empty mandatory claims.
3. **Task 02 Logsource-Aware ST-2, Analytic KG Expansion & Attribution:**
   - Restricts ST-2/KG expansion to explicit telemetry/event-ID compatibility (`COMPATIBLE` / `INCOMPATIBLE` / `UNKNOWN`, with numeric-boundary `EventCode` matching) and evaluates all observation contexts.
   - Records explicit predicate attribution (`FLAT_ONLY` / `GRAPH_ONLY` / `BOTH`) and separates graph citations from graph-supported selected and compiled predicates.

---

## 2. Chapter 4 (Experimental Evaluation) — Consolidated Verified Numbers

### A. Gate 5 Frozen V3 Baseline (`gpt-oss:20b`, 6 live requests: `PUB05`, `SYN01`, `SYN06` × `M2`/`M3`)
- **Generation Coverage:** `4/6` overall (`2/3` per arm; `SYN06` abstained on empty registry).
- **Per-Arm SIED V1 Replay (Compiled Rules):** `TP=4, FP=0, TN=4, FN=0`, Exact-Repeat Recall `1/1`, Unseen-Variant Recall `3/3`, `SYN06` `N/A`.
- **KG Contribution:** Graph citations in `2/3` `M3` cases; `0` graph-derived selected predicates; no observed detection improvement from KG.

### B. Task 03 Integrated Refined Evaluation (`gpt-oss:20b`, 7 unique live requests across 9 cells: `M2_A`, `M3`, `M2_B`)
- **Unique Live Request Cost:** `7` unique requests (`PUB05`: 3, `SYN01`: 3, `SYN06`: 1 shared across `M2_A`/`M3`/`M2_B` with identical serialized request SHA-256).
- **Primary Live-Batch Coverage:** **`3/9`** (`SYN01` `3/3` `SUCCEEDED`; `PUB05` `3/3` blocked at `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` due to `Cxx` alias-token mismatch; `SYN06` `3/3` `ABSTAINED`).
- **Post-Hoc Deterministic Offline Reprocessing Coverage:** **`6/9`** (`2/3` per config: `PUB05` `3/3` + `SYN01` `3/3` `SUCCEEDED`; `SYN06` `3/3` `ABSTAINED`).
- **DNF Canonicalization in Action (`SYN01`):** `4/2 -> 2/1` (`M2_A`, `M3`) and `8/4 -> 2/1` (`M2_B`) with identical replay outcomes.
- **Conditional SIED V1 Detection Performance (Per Config on Reprocessed Compiled Rules: `PUB05` + `SYN01`):** `TP=4, FP=0, TN=4, FN=0` (`Precision=1.0, Recall=1.0`, Exact-Repeat `1/1`, Unseen-Variant `3/3`).
- **Benign Robustness Evaluation (`10`-event curated cohort; `8` evaluated across `PUB05` + `SYN01`):**
  - `PUB05`: `TN=2, FP=2` (`FPR=0.50` on hard-negative `schtasks.exe /Create` admin tasks).
  - `SYN01`: `TN=3, FP=1` (`FPR=0.25` on hard-negative PKI `certutil.exe -decode`).
  - Honest limitation: CLI-flag signatures for dual-use utilities cannot alone separate malicious intent from authorized administrative invocations.
- **Controlled KG Ablation (Protocol A `M2_A` vs `M3`; Protocol B `M2_B` vs `M3`):**
  - `M3` discovered `2` compatible analytics on `PUB05` (`+1` `GRAPH_ONLY` candidate `ParentImage | contains | cmd.exe`) and `2` on `SYN01` (`0` `GRAPH_ONLY`).
  - Across all 9 cells: `graph_supported_selected = 0`, `graph_supported_compiled = 0` (even when `M3` cited graph aliases), and `M3` consumed more prompt tokens than equal-reference-count `M2_B` (`7,051` vs `6,759` on `PUB05`; `2,966` vs `2,785` on `SYN01`).
- **Dataset Scope Caveat:** All 16 SIED V1 cases had prior exposure in historical evaluation/development runs; accordingly, any expansion beyond `PUB05`/`SYN01`/`SYN06` must be reported as **broader benchmark evaluation** rather than independent held-out evaluation.
