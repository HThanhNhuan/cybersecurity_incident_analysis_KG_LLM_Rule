# SIGMAGEN SIED V1 — Ground-Truth Review & Final Campaign Readiness Report

**Campaign ID:** `WP03_SIED_V1_FINAL_PAIRED_KG_EVAL_V1`  
**Manifest SHA-256:** `9c00f0f90f473238fc6acd330409fe2579ea14231f30266870205b048841949d`  
**Ground-Truth Review Status:** `PENDING_RESEARCHER_REVIEW`  
**Live Authorization:** `NOT_GRANTED` (`0` Ollama / `0` Groq calls executed)

---

## 1. Independent Dataset Audit Summary (`SIED_V1_INDEPENDENT_DATASET_AUDIT.json`)

| Verified Count | Value | Source |
| --- | ---: | --- |
| Total security cases | `16` | `8` public lab + `8` synthetic controlled |
| Total generation observations (`E_gen`) | `22` | `8` public + `14` synthetic |
| Total evaluation events (`E_eval`) | `57` | `100%` disjoint from `E_gen` (`0` leakage) |
| Exact-repeat positives | `7` | Synthetic cohort (`syn_01`–`syn_07`) |
| Unseen positive variants | `11` | `3` public (`pub_02`, `pub_05`, `pub_08`) + `8` synthetic |
| Benign negatives | `24` | `9` public + `15` synthetic |
| Unknown / boundary events | `15` | `7` public + `8` synthetic |
| File hash mismatches | `0` | Checked across `139` files in `SIED_V1_FILE_HASHES.json` |

---

## 2. Per-Cohort Metric & Generalization Eligibility (`SIED_V1_METRIC_ELIGIBILITY_MATRIX.csv`)

| Cohort | Total Cases | Gen-Eligible | Recall-Eligible | Precision & F1-Eligible | FPR-Eligible | Generalization-Eligible |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `PUBLIC_TELEMETRY` | `8` | `8` | `3` | `2` | `5` | `3` |
| `SYNTHETIC_CONTROLLED` | `8` | `7` (+`1` ctrl) | `7` | `7` | `7` | `7` |
| **Total** | **`16`** | **`15`** | **`10`** | **`9`** | **`12`** | **`10`** |

- `10/15` replay-eligible cases are **generalization-eligible** (`pub_02`, `pub_05`, `pub_08`, `syn_01`–`syn_07`); `5` public cases (`pub_01`, `pub_03`, `pub_04`, `pub_06`, `pub_07`) lack same-logsource unseen positive variants and report `N/A` for generalization.

---

## 3. KG Contribution Audit (`SIED_V1_KG_CONTRIBUTION_OPPORTUNITY_MATRIX.csv`)

- Native KG retrieval was executed against `outputs/kg_v2_runtime/` (`15,810` nodes, `13,987` edges).
- `15/15` positive cases resolve native KG nodes (`14/15` have native graph edges; `pub_02` `T1562.004` has `1` native evidence node and `0` edges).
- `M2` and `M3` share identical selectable predicate registries (`3`–`4` predicates for positives; `0` for `syn_08`).

---

## 4. Offline Engineering Readiness Validation

- `pytest tests/unit/test_wp03_sied_v1_final_eval.py -v`: **2 passed in 15.99s** (`0` failed, `0` skipped, mocked Ollama HTTP transport only — **not** scientific LLM results):
  - All `30` positive requests (`15` cases × `M2`/`M3`) passed `GroundedPredicateSelectionV1`, `deterministic_v1`, `C0`, `DetectionSpecValidator`, Sigma Compiler, `pySigma`, and `app44d_pipeline.replay_events` on `evaluation_events.jsonl`.
  - Both `syn_08_insufficient_evidence_ctrl` requests (`M2`/`M3`) were blocked without opt-in and returned `MODEL_ABSTENTION` (`compiler_invoked=False`) when opted in.

---

## 5. Checkpoint & Remaining Blockers

1. **Researcher Ground-Truth Approval Pending:** Review all `57` rows in `SIED_V1_GROUND_TRUTH_REVIEW_TEMPLATE.csv` / `SIED_V1_GROUND_TRUTH_REVIEW.md`.
2. **Live Authorization Not Granted:** `SIED_V1_AUTHORIZATION_PENDING.json` remains `NOT_GRANTED` (`32` requests max: `30` positive + `2` abstention controls).
3. **Observation-Level vs Behavior-Level Scope:** Grounded registries are observation-level (`equals`) predicates; `pub_02` (`delete rule`), `pub_08` (no `,MessageBoxThread`), and synthetic unseen variants test whether exact observation predicates overfit vs generalize.
