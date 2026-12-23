# Task 04A Verification & Evaluation Parity Report

## 1. Upstream Input Parity
- `D-A` receives the exact frozen generation inputs of `M2_A` (`build_all_48_task03j_e1_cells()`).
- `D-G` receives the exact frozen generation inputs of `M3` (`build_all_48_task03j_e1_cells()`).
- Preserved E2 closure manifest SHA-256: `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`.

## 2. Downstream Verification Parity
Every `D-A` and `D-G` decision passes through the **exact unmodified E2 downstream pipeline** (`evaluate_task03j_e2_downstream` in `scripts/run_task03j_e2_benchmark.py`):
1. Schema validation & alias resolution (`validate_and_resolve_task03j_e1_decision`)
2. Candidate materialization (`materialize_gsel_v2_candidates`)
3. C0 grounding verification (`verify_task03g_c0`)
4. Task 03J-E2 behavioral verifier (`verify_task03j_e2_behavioral_alignment` — P43-P46)
5. DNF canonicalizer & post-canonicalization C0 (`canonicalize_task03g_spec`)
6. Sigma YAML compilation & `pySigma` validation

## 3. Ground-Truth Replay Parity
- Executed **only after** all 32 deterministic decisions, specs, and Sigma YAML artifacts are frozen and hashed.
- Uses the exact `replay_task03_rule(case_id=..., spec_dict=..., include_benign_robustness=True)` against `BAL_GT_PATH` (`114` event-ledger rows = `57` SIED V1 events x `2` configs) and `BENIGN_EVENTS_PATH`.
- Uncompiled / abstained cells score `NON_MATCH` on every event for that ticket in the 114-row ledger.
