# SIGMAGEN — TASK 03I-B PROPOSED EMPIRICAL PROTOCOL

## 1. Runtime & Fairness Constraints (Identical Across `M2_A`, `M3`, `M2_B`)

- **Model & Digest:** `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`)
- **Runtime:** `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `http_timeout_seconds=1800.0`, `retries=0`, `fallback=false`, `automatic_repair=false`.
- **Policy:** Identical extraction (`build_task03i_b_candidates`), constraint-closure representation (`analyze_constraint_closure`), C0 verification, and downstream validation across all three configurations. Never rerun `M3` selectively.

---

## 2. Protocol Comparison

### Protocol A — Full Paired 48-Cell Benchmark (Recommended if Extraction Changes Materially)
- **Why Necessary:** Adding `build_task03i_b_candidates` + explicit constraint-closure representation changes candidate registries and prompt schemas (notably `syn_04` across all 3 arms, and all non-empty cells if constraint closure is exposed in prompts). A full paired run guarantees zero prompt-mismatch confounding between first-pass and revised cells.
- **Expected Unique Inference Budget:** `38` `NEW_LIVE_REQUEST` + `4` `REUSED_IDENTICAL_BATCH_RESPONSE` + `6` `DETERMINISTIC_PREFLIGHT_ABSTENTION` = `48` cells (matching the Task 03G dispatch structure).
- **Context Budget:** All payloads verified `< 10,240` buffered input tokens (`num_ctx=16384 - num_predict=6144`).

### Protocol B — Bounded Configuration-Independent Recovery (Generation-Side Criteria Only)
- **Scope:** Re-run only cells whose candidate registry changed (`syn_04` × 3 configs = `3` calls) plus non-abstained cells eligible under generation-side criteria (`pub_06__M2_B`, `pub_07__M2_A`, `syn_07__M2_A`, `syn_07__M3`) = **7** unique live requests across `M2_A`, `M3`, `M2_B` (preserving unchanged first-pass responses).
- **Limitation:** Does not test whether explicit constraint-closure prompts alter first-pass selection on the remaining cells; therefore Protocol A is scientifically cleaner for a thesis-grade paired comparison.

**Execution Status:** **NOT EXECUTED.** Awaiting explicit researcher authorization.
