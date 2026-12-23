# FINAL07B — P2 Deferral and Next-Phase Boundary

## 1. Preserved P2 Deferral
The following methodology-level items remain **explicitly deferred** and unmodified under `FINAL07B`:
- `backend/detection_spec/gsel_v2.py` (candidate generation / predicate synthesis)
- `backend/services/task03j_e_brgdg.py` (`map_requirements_to_candidates_v2`, `attrs=[]` contract in `e2_pipeline.py` line 284, and `assess_task03j_e_feasibility`)
- `backend/services/task03e_recovery.py`, `backend/services/task03g_evaluator.py`, `backend/services/task03j_e2_brgdg.py`
- `RETAIN_E2_WITH_EXPLICIT_LIMITS` governance decision

## 2. Why P2 Remains Separate
Any change to `gsel_v2.py`, `attrs=[]`, requirement-to-candidate mapping, or CTI corpus / KG retrieval ranking alters the retained E2 scientific methodology (`task03j_e2_brgdg_v1`) and requires separate researcher authorization and experimental validation rather than application-layer integration fixes.
