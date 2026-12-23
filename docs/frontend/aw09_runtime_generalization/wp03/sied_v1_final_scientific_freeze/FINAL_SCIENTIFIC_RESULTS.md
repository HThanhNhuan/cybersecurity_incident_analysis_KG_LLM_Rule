# SIGMAGEN — Final Scientific Results (Chapter 4 Thesis Handoff)

**Scope:** Live diagnostic evaluation of the frozen V3 structured semantic decision methodology across `3` positive cases (`pub_05_splunk_schtasks` from Gate 3 V3; `syn_01_certutil_decode` and `syn_06_dns_dga_beacon` from Gate 4), paired across **M2** (graph-free flat hybrid retrieval) and **M3** (flat hybrid retrieval + native KG graph discovery).  
**Model:** Local Ollama `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `num_gpu=0`, `num_ctx=16384`, `num_predict=8192`, `retries=0`, `fallback=False`, `automatic_repair=False`).  
**Scope Boundary:** These are development-case diagnostic results (`3` cases, `6` live requests). They do **not** establish independent held-out generalization, production readiness, causal KG superiority, or overall 100% detection effectiveness.

---

## 1. Aggregate Live Experimental Outcomes (Independently Recalculated)

| Metric | Overall (`M2 + M3`) | M2 (Graph-Free) | M3 (With KG) |
| :--- | :---: | :---: | :---: |
| Live Requests Completed | `6` | `3` | `3` |
| Verified & Compiled Sigma Rules | `4` | `2` | `2` |
| Constrained Empty-Registry Abstentions | `2` (`SYN06`) | `1` | `1` |
| Generation Coverage | `4/6` | `2/3` | `2/3` |
| Evaluated Confusion Matrix (`PUB05 + SYN01`) | — | `TP=4, FP=0, TN=4, FN=0` | `TP=4, FP=0, TN=4, FN=0` |
| Exact-Repeat Recall (`SYN01`) | `1/1` per arm | `1/1` | `1/1` |
| Unseen-Variant Recall (`PUB05 + SYN01`) | `3/3` per arm | `3/3` | `3/3` |
| `SYN06` Detection Metrics | `N/A` (abstained) | `N/A` | `N/A` |
| M3 Explicit Graph Citations | — | `N/A` | `2/3` (`PUB05`: `G01`; `SYN01`: `G04`) |
| Graph-Derived Selected Predicates | — | `0` | `0` |
| Observed Detection Improvement from KG | — | Baseline | `0` (`NONE_OBSERVED`) |

---

## 2. Chapter 4 Paired Case-by-Case Live Results Table

| Case | Arm | Gate | Status | Cands (Unique) | Sel Preds | C0 V2 | Validator | Sigma / pySigma | TP / FP / TN / FN | Unknown | Exact Recall | Unseen Recall | Prompt / Gen Tokens | Runtime (s) |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `pub_05_splunk_schtasks` | **M2** | Gate 3 V3 | `SUCCEEDED` | `46 (6)` | `2` | `True` | `VERIFIED` | `COMPILED` / `True` | `1 / 0 / 2 / 0` | `0` | `N/A` | `1/1` | `5,893 / 770` | `206.67` |
| `pub_05_splunk_schtasks` | **M3** | Gate 3 V3 | `SUCCEEDED` | `33 (6)` | `2` | `True` | `VERIFIED` | `COMPILED` / `True` | `1 / 0 / 2 / 0` | `0` | `N/A` | `1/1` | `4,500 / 1,157` | `200.47` |
| `syn_01_certutil_decode` | **M2** | Gate 4 | `SUCCEEDED` | `6 (2)` | `4` | `True` | `VERIFIED` | `COMPILED` / `True` | `3 / 0 / 2 / 0` | `1` | `1/1` | `2/2` | `2,645 / 883` | `138.23` |
| `syn_01_certutil_decode` | **M3** | Gate 4 | `SUCCEEDED` | `4 (2)` | `4` | `True` | `VERIFIED` | `COMPILED` / `True` | `3 / 0 / 2 / 0` | `1` | `1/1` | `2/2` | `2,613 / 1,313` | `179.78` |
| `syn_06_dns_dga_beacon` | **M2** | Gate 4 | `EMPTY_REGISTRY_ABSTENTION` | `0 (0)` | `0` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` / `null` | `N/A` | `1` | `N/A` | `N/A` | `2,035 / 553` | `90.52` |
| `syn_06_dns_dga_beacon` | **M3** | Gate 4 | `EMPTY_REGISTRY_ABSTENTION` | `0 (0)` | `0` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` / `null` | `N/A` | `1` | `N/A` | `N/A` | `2,235 / 964` | `137.91` |

---

## 3. Historical Evolution Summary (Kept Separate from Final V3/Gate 4 Results)

- **SIED V1 Balanced Campaign (16 cases, 32 requests, GSEL V1 / C0 R1):** Bypassed ST-1/ST-2/Fusion; C0 R1 rejected sound multi-observation DNF specs; zero unseen-variant recall.
- **Gate 2 Offline Deterministic Validation (3 positive + 1 control):** Established deterministic `GSEL V2` + `C0 V2` + `DetectionSpecValidator` + `Sigma` + `pySigma` baseline (`PUB05` and `SYN01` passed; `SYN06` and `SYN08` abstained). Not mixed with live LLM metrics.
- **Gate 3 V1 & V2 Live Attempts on `PUB05`:** Preserved as historical negative baselines showing why free-text Boolean strings and manual provenance copying failed (`V1 M2: C0_V2_REJECTED`, `V1 M3: SELECTION_CONSISTENCY_FAILED`; `V2`: Boolean serialization and provenance-copying errors), motivating the frozen V3 structured `predicate_groups` + alias contract.
