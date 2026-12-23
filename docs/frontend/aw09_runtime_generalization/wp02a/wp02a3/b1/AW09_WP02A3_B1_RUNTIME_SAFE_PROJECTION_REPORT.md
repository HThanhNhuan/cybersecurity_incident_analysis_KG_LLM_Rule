# AW09-WP02A.3-B1 — Runtime-Safe Projection Report

**Document ID:** `AW09_WP02A3_B1_RUNTIME_SAFE_PROJECTION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Retrieval Index Runtime-Safe Projection

Verified directly against [`RetrievalRuntimeLoader.load_retrieval_service`](file:///C:/CT502H/thesis-cti/backend/application/integration/retrieval_runtime_loader.py) and `wp02a3_b1_diagnostics.json`:
- **Raw catalog records:** `11,539`
- **Prohibited `benchmark_ground_truth` excluded:** `218`
- **Runtime-indexed safe records:** `11,321` (preserving all `174` legitimate non-BGT `cti_realm_benchmark` reference/observation records)
- **Canonical entities:** `3,713` total (`39` mixed-origin canonical entities sanitized by stripping prohibited `source_evidence_ids` and flags; `0` dropped)
- **Dense cache alignment:** `raw_dense_cache_vectors = 11,539`, `sliced_runtime_vectors = 11,321`, `embedding_dim = 384`, `dense_component_status = "AVAILABLE_ALIGNED"`, `dense_alignment_verified = True`, `use_cache = False` (no disk rewrite of `outputs/retrieval_v1/dense_cache.npz`).
- **Disk vs in-memory distinction:** `raw_artifact_physically_isolated = False`, `in_memory_projected_clean = True`.
- **B0 leakage query reproduction:** Both B0 leakage queries return zero `benchmark_ground_truth` records in top-20 (`blocked_prohibited_ids == []` post-index).

---

## 2. Knowledge Graph Runtime-Safe Projection

Verified directly against [`RuntimeGraphLoader.load_runtime_graph`](file:///C:/CT502H/thesis-cti/backend/application/integration/runtime_graph_loader.py):

| Runtime KG Artifact | Raw Nodes | BGT Excluded | Runtime Nodes | Runtime Edges | Raw Isolated | In-Memory Clean |
|---|---|---|---|---|---|---|
| `outputs/kg_v1_runtime` | `15,418` | `218` | `15,200` | `6,640` | `False` | `True` |
| `outputs/kg_strong_eval/runtime_strong` | `15,453` | `218` | `15,235` | `6,640` | `False` | `True` |

Stage 5 quarantine metadata in `GenerationWorkflowService` accurately reports `RUNTIME_PROJECTED_ISOLATED_GRAPH` when the on-disk artifact contained projected BGT nodes (`historical_artifact_physically_isolated = False`, `in_memory_projection_isolated = True`) and `PHYSICALLY_ISOLATED_RUNTIME_GRAPH` when uncontaminated.

---

## 3. Root-Cause Reconciliation of `test_r1_02` (`kg_only_fusion_evidence_count`)

Diagnostic runs (`tasks 44117, 44125, 44146, 44154, 44158, 44166, 44170`) established the exact mathematical cause of `kg_only_fusion_evidence_count == 0` on `case_01_powershell_encoded.json`:
1. **Before W3 (`SIMULATED PRE-W3`, `task-44166`):** `cmd.exe` and `powershell.exe` were misclassified and rejected as invalid `.exe` domains (`observables=[]`), leaving `FLAT` #10 without `ExactMatch` boosts (`~0.3185`), so 2-hop `KG_ONLY` candidate `26553ac7` (`0.3410`) entered `SELECTED` (`kg_only_fusion_evidence_count = 1`).
2. **With W3 active (`FILTERED_11321`, `task-44046` & `task-44054`):** `cmd.exe` and `powershell.exe` are validly extracted as `executable_name`, matching `ExactMatchRetriever` in `FLAT` and lifting all 10 `SELECTED` `FLAT` items to `>= 0.4168`.
3. **Disposition of all 13 `KG_ONLY` candidates:** All `13` (`26553ac7`, `66569b08`, `5915cb0c`, `f4e026af`, `687f89d8`, `29c84bf2`, `756d41e3`, `0acadc98`, `6967b82c`, `1b0a87cd`, `22d5d8cd`, `990bf864`, `afc5dda1`) scored `0.295`–`0.341` at `graph_hops = 2` and were legitimately excluded by budget cutoff (`BELOW_FUSION_BUDGET_CUTOFF`), not by regression or BGT projection (`6,640/6,640` non-BGT edges intact). Because those 2-hop candidates fell below `top_k=10`, their 18 candidate edges were filtered as `DISCONNECTED_GRAPH_EDGE` relative to the top-10 `SELECTED` anchors.
4. **Independent Positive Control:** `test_r1_02` retains the version-aware `case_01` discovery checks (`DISCOVERED['KG_ONLY'] >= 1`, `delta_kg_candidates >= 1`, `delta_kg_paths >= 1`) and adds an independent 1-hop `KG_ONLY` runtime control (`ev-kg-admit-only`) proving `kg_only_fusion_evidence_count >= 1` and `VERIFIED` attribution when a `KG_ONLY` neighbor enters an open fusion slot.
