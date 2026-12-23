# C0 V2 Implementation and Offline Regression Report

**Module:** `backend/detection_spec/typed_predicate_grounding_c0_v2.py` (separately versioned; `C0 R1` and production defaults untouched)  
**Unit Tests:** `tests/unit/test_c0_v2_verification.py` (**4 passed in 0.49s**, `0` failed, `0` skipped)  
**Offline Regression Artifacts:** `C0_V1_VS_V2_OFFLINE_COMPARISON.csv`, `C0_V2_BRANCH_SUPPORT_TRACES.json`

---

## 1. C0 V2 Verification Rules Implemented

1. **Full `C0 R1` Atomic & Logsource Pre-Checks:** Runs `TypedPredicateGroundingServiceR1.verify_proposed_detection_spec` first; never bypasses atomic predicate support, ticket binding, or logsource/field checks.
2. **Bounded Structured DNF Normalization:** Parses `condition` via `backend.rule_execution.predicate_evaluator.parse_condition` (`MAX_AST_NODES = 256`, `MAX_DNF_CLAUSES = 64`), rejecting `NOT` negation and complexity blowups.
3. **Branch-Level Provenance & Soundness:**
   - Rejects cross-observation conjunctions (`CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED`) whenever a DNF branch mixes predicates from `> 1` observation `ev_id`.
   - Rejects over-broad disjunctions (`OVERBROAD_DISJUNCTION_BRANCH_OMITS_ESSENTIAL_FIELD`) whenever a DNF branch omits essential behavioral/target fields (`CommandLine`, `TargetObject`, `TargetFilename`, `QueryName`, `DestinationIp`, `DestinationHostname`, or `Image` without a command/target predicate).
   - **Objective-Aware `ParentImage` Gate:** Allows omitting `ParentImage` **only** when neither `ticket` nor `detection_objective` references parent-child spawning or the parent executable.

---

## 2. Offline Regression on All `25` Materialized SIED V1 Specifications

- **Tested:** All `25` materialized specs (`14` public + `11` synthetic; `0` new inference calls).
- **`C0 R1` Accepted:** `12/25` (`12` public, `0` synthetic).
- **`C0 V2` Accepted & `pySigma` Validated:** **`23/25`** (`14/14` public, `9/11` synthetic; `100%` of `C0 V2`-accepted specs compiled via `DeterministicSigmaCompiler` and passed `PySigmaAdapter`).
- **Two `C0 V2` Rejections (Soundness Preserved):**
  1. `SIEDBAL-SYN_02_MSHTA_REMOTE_HTA-M2` (`p1 or p2 or p3 or p4`): rejected with `OVERBROAD_DISJUNCTION_BRANCH_OMITS_ESSENTIAL_FIELD` (two branches omit `CommandLine`).
  2. `SIEDBAL-SYN_06_DNS_DGA_BEACON-M2` (`(p_ps or p_cmd) and p_query_from_gen1`): rejected with `CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED` because the second DNF branch conjoined `GEN_02` `cmd.exe` with `GEN_01` `QueryName` rather than `GEN_02`'s own `QueryName` predicate.
- **Retrospective Diagnostic Replay (`RETROSPECTIVE_DEVELOPMENT_DIAGNOSTIC`, Synthetic Cohort `9` Compiled Rules):** `TP = 9, FP = 0, TN = 18, FN = 11` (all `9` exact-repeat positives matched with `0` FP, while all `11` unseen positive variants remained `FN` due to `equals`-only predicates).
