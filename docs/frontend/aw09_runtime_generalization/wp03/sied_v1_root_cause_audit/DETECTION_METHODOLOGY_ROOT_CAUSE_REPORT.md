# Detection Methodology Root-Cause Report (SIED V1 Balanced Campaign)

**Campaign:** `WP03_SIED_V1_BALANCED_PAIRED_KG_EVAL_V1` (`32` live dispatches, `0` additional inference)  
**Supporting Matrices:** `END_TO_END_EVIDENCE_CONTRIBUTION_MATRIX.csv`, `DATASET_TO_DETECTION_LOGIC_LINEAGE.json`, `KG_ACTUAL_UTILIZATION_AUDIT.csv`, `C0_MULTI_OBSERVATION_ROOT_CAUSE_MATRIX.csv`

---

## 1. Root Cause 1 — Why Compilation Yield Was Limited (`12/30` Positive Requests Compiled)

1. **Multi-Observation `C0` Gate (`11/13` Verification Rejections):**
   - Location: `backend/detection_spec/typed_predicate_grounding_r1.py:1082-1105`.
   - `C0` checks `if len(cited_pvs) == 1 and not raw_filters:` and otherwise unconditionally emits `UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION`.
   - In the `7` multi-observation synthetic cases (`syn_01`–`syn_07`), `11` specs materialized (`6` M2 + `5` M3; `11/11` passed `DetectionSpecValidator` `VERIFIED`), and **`10/11`** rejected conditions are **DNF OR-of-ANDs candidates** across `GEN_01` and `GEN_02` requiring formal `C0 V2` verification (not yet proven valid prior to `C0 V2`). Only **`1/11`** (`SIEDBAL-SYN_02_MSHTA_REMOTE_HTA-M2`: `p1 or p2 or p3 or p4`) was confirmed over-broad by our offline counterexample on benign `SYN02_EVAL_03` (`status='MATCH'` FP vs `status='NO_MATCH'` TN for DNF).
2. **Single-Observation `C0` Exact-Equivalence Constraint (`2/13` Verification Rejections):**
   - Location: `backend/detection_spec/typed_predicate_grounding_r1.py:1093`.
   - `_are_conditions_equivalent(mapped_cond, src_cond, src_vars)` requires the LLM to select **100% of all extracted fields** from a single observation (`Image and CommandLine and ParentImage`). When `PUB_01-M3` and `PUB_03-M3` omitted incidental `ParentImage`, `C0` rejected them with `CONDITION_SEMANTIC_MISMATCH`.
3. **Model Over-Abstention (`5/30` Positive Requests):**
   - `gpt-oss:20b` set `abstain: true` on `pub_01-M2`, `pub_08-M3`, `syn_04-M2/M3`, and `syn_06-M3` even when `2–4` grounded predicates were present (in `pub_08-M3`, `syn_04-M3`, `syn_06-M3`, the rationale text even stated that the predicates matched!).

---

## 2. Root Cause 2 — Why Unseen-Variant Recall Was `0.0` (`0/2` M2, `0/1` M3)

- `GroundedPredicateSelectionV1` (`backend/detection_spec/grounded_predicate_selection.py:110-165`) restricts `selectable_predicate_ids` exclusively to exact `equals` predicates extracted from `E_gen`.
- Consequently, compiled rules overfit to exact `CommandLine` strings (`"Disk Diag"` in `pub_05`, `,MessageBoxThread` in `pub_08`), observing `0` FP on the `8` evaluated public benign negatives (`TN=8`, without implying a general zero-FPR guarantee) and `0.0` recall on unseen positive variants.

---

## 3. Root Cause 3 — Why M3 KG Enrichment Had No Positive Effect

1. **Actual Absence in Model Output (Not Serialization Loss or Reporting Error):** `LLMPredicateSelectionDraft` (`grounded_predicate_selection.py:93-108`) includes `attack_techniques` and `rationale`, yet `gpt-oss:20b` emitted `attack_techniques: []` in `15/15` positive M3 responses and never cited `kg-v2-*` IDs in `rationale`.
2. **Registry Exclusion:** `build_grounded_predicate_registry` (`grounded_predicate_selection.py:110-165`) bars `kg_only_predicates` and `reference_only_predicates` from `selectable_predicate_ids`, so M2 and M3 have identical selectable predicate sets.
3. **Unused Detection Knowledge in `outputs/kg_v2_runtime/`:** `1,758` `analytic`, `697` `detection_strategy`, and `116` `telemetry_source` nodes exist in `outputs/kg_v2_runtime/` but were not retrieved into M3.

---

## 4. Offline Diagnostic Baseline Assessment (No Inference)

- **Established by Code/Data-Flow Inspection (No New Inference Needed):**
  1. `0/7` synthetic compilation yield is deterministically caused by `C0` line `1083` (`len(cited_pvs) > 1`), not by `DetectionSpecValidator` or Sigma compilation.
  2. `0/15` M3 `attack_techniques` citations is an actual model output absence, not a schema or parser bug.
  3. `0.0` unseen-variant recall on `PUB05_EVAL_01` and `PUB08_EVAL_01` is deterministically guaranteed by `equals`-only `CommandLine` predicates in the registry.
- **Requires a Future Controlled Ablation Experiment:**
  - Whether a **minimal observed-registry-only baseline** (without narrative context or KG) reduces `gpt-oss:20b` over-abstention (`5/30` positive abstentions) and `+427` token distraction, and whether exposing `analytic`/`detection_strategy` KG nodes with behavioral `contains`/`endswith` predicates improves unseen-variant recall without inflating FPR.
