# SIGMAGEN — TASK 03F FINAL OFFLINE ACCEPTANCE REPORT

## 1. Executive Summary

Task 03F implemented targeted evidence-utility-aware flat reranking (`pool_k=36 -> top_k`, strictly label-free) and constraint-aware selection payload construction in [task03f_recovery.py](file:///c:/CT502H/thesis-cti/backend/services/task03f_recovery.py), evaluated offline across all **48 cells** (`16` SIED V1 cases × `M2_A`, `M3`, `M2_B`) with **zero new LLM inference**.

| Methodology | `M2_A` Pos Feasible | `M3` Pos Feasible | `M2_B` Pos Feasible | `SYN08` Control | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Task 03C (Live)** | 3/15 (20.00%) | 3/15 (20.00%) | 2/15 (13.33%) | `ABSTAINED` | Original live baseline (`4/15` feasible) |
| **Task 03E (Offline)** | 10/15 (66.67%) | 11/15 (73.33%) | 11/15 (73.33%) | `EMPTY_REGISTRY` | Improved extraction + normalized C0 |
| **Task 03F (Offline `complete_c0`)** | **13/15 (86.67%)** | **13/15 (86.67%)** | **13/15 (86.67%)** | `EMPTY_REGISTRY` | **Exceeds 12/15 (80%) target** (`struct=13/15`, `ground=13/15`) |
| **Task 03F (Downstream Witness)** | 11/15 (73.33%) | 11/15 (73.33%) | 11/15 (73.33%) | `NOT_RUN` | `pub_06` & `syn_07` blocked in `canonicalize_verified_dnf_spec` because it still invokes legacy `verify_gsel_v2_spec_with_c0_v2` |

---

## 2. WP-B Corpus & Utility Reranking Findings

- **`SYN04` (`procdump.exe -accepteula -ma lsass.exe`):** Supporting records (`entity:attack_technique:T1003.001` with `procdump`/`-ma`/`.dmp`, plus `-accepteula` procedures) existed in the 26,007-record catalog outside top-12 and were promoted into top-12 by `retrieve_flat_utility_reranked_task03f`.
- **`PUB03` (`esentutl.exe /y /vss ... /d ...`):** `/vss` is absent from the entire 26,007-record catalog (`0` hits), while `esentutl` (`12` hits) and `/y`/`/d` exist outside top-12 and were promoted, making `PUB03` `complete_c0_feasible=True` (`\esentutl.exe` + `/y`).
- **`SYN07` (`M2_A` vs `M3` vs `M2_B`):** `M2_B` already contained `relationship--fe86edf0-d69f-48bc-bdb7-7fd8a8dbcb82` (rank 13, `"PowerShell"` + `"startup"`), matching `M3`'s `analytic:AN0430` support; utility reranking promoted `relationship--fe86edf0...` into top-12 for `M2_A` as well.
- **`PUB04`, `SYN06` (`dns_query`), `SYN08` (control):** Preserved as `STRUCTURALLY_INFEASIBLE` / `UNSUPPORTED_SEMANTICS` / `EMPTY_REGISTRY`.

---

## 3. Next Benchmark Readiness

- Draft manifest: [TASK03F_NEXT_BENCHMARK_MANIFEST_DRAFT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03f_acceptance/TASK03F_NEXT_BENCHMARK_MANIFEST_DRAFT.json) (`40` unique live requests across `48` cells; historical LLM responses are **not** reused because request semantics and canonical registries changed).
- All historical artifacts verified intact in [TASK03F_ARTIFACT_INTEGRITY_REPORT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03f_acceptance/TASK03F_ARTIFACT_INTEGRITY_REPORT.json) (Gate 5 `cd71857ca67bd15e21cf51092f4fda51f5d5c7e8e8a9885be96b98d708b203f7`).

**Status:** `TASK03F_FINAL_OFFLINE_ACCEPTANCE_RESULTS_READY`
