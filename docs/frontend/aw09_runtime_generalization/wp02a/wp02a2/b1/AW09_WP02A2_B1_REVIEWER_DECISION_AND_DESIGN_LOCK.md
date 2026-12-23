# AW09-WP02A.2-B1 — Reviewer Decision, Pre-Implementation Gate & Design Lock

**Document ID:** `AW09_WP02A2_B1_REVIEWER_DECISION_AND_DESIGN_LOCK.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator

---

## 1. Recorded Reviewer Decisions

- **`AW09_WP02A1_R2_CONDITIONALLY_ACCEPTED`**
- **`AW09_WP02A2_B0_CONDITIONALLY_ACCEPTED_WITH_MANDATORY_DESIGN_CORRECTIONS`**

All prior `WP01`, `WP02A.0`, `WP02A.1`, `WP02A.1-R1`, `WP02A.1-R2`, and `WP02A.2-B0` reports and review archives remain preserved unchanged.

---

## 2. Pre-Implementation Gate Artifacts & Baseline Check

| Gate Requirement | Artifact / Verification Result |
|---|---|
| **Fresh Non-Allowlist & Protected Before Manifest** | [`wp02a2_b1_protected_before.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_protected_before.json) (`1,261` paths across `data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, prior `wp01`/`wp02a` docs & archives, `scratch/thesis_reference/**`, `frontend/**`, and all `backend/**` & `tests/**` paths outside exact allowlist) |
| **Exact Source & Test File Allowlist** | [`wp02a2_b1_allowlist.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_allowlist.json) (`15` production files + `3` new offline test files) |
| **Pre-B1 Repository Status Snapshot** | [`wp02a2_b1_pre_git_status.txt`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_pre_git_status.txt) (`567` status lines from prior uncommitted `WP02A.1-R2` baseline recorded cleanly before B1 edits) |
| **Locked Corrected Acceptance Criteria** | [`wp02a2_b1_proposed_acceptance_criteria.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_proposed_acceptance_criteria.json) (`AC-WP02A2-01` .. `AC-WP02A2-10`, incorporating `B0-F01`–`B0-F10`) |

---

## 3. Contract Conflict Check & Locked Design Resolutions (`B0-F01` – `B0-F10`)

Inspection of [`score_normalizer.py`](file:///c:/CT502H/thesis-cti/backend/fusion/score_normalizer.py#L99-L267), [`detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L325-L1520), [`runtime_graph_loader.py`](file:///c:/CT502H/thesis-cti/backend/application/integration/runtime_graph_loader.py#L155-L205), [`knowledge_graph_builder.py`](file:///c:/CT502H/thesis-cti/backend/graph/knowledge_graph_builder.py#L254-L295), and [`tests/test_detection_specification.py`](file:///c:/CT502H/thesis-cti/tests/test_detection_specification.py#L1570-L1595) identified **three compatibility constraints** resolved explicitly before editing:

1. **No Breaking Changes to `DetectionGenerationContext` vs Prompt Projection (`B0-F04` + existing `tests/test_detection_specification.py`):**
   - Existing unit tests assert `context.context_provenance["total_context_evidence_items"] == len(context.evidence_items)` and `context.context_truncation_diagnostics == context.context_provenance["context_truncation_diagnostics"]` on the `DetectionGenerationContext` model (`tests/test_detection_specification.py:1579, 1593`).
   - Meanwhile `B0-F04` requires **zero** operational arm labels, lineage counters, exclusion diagnostics, run identifiers, timestamps, or ranking-only metadata (`candidate_origin`, `final_score`, `graph_relevance_score`) inside the LLM prompt.
   - **Resolution:** Retain internal provenance fields on `DetectionGenerationContext` for Stage 7 audit consistency, and introduce a dedicated **`DetectionContextAssembler.build_prompt_projection(context)`** containing strictly detection-substantive prompt-facing fields (`ticket`, `grounded_attacks`, `grounded_entities`, prompt-facing `evidence_items`, `graph_context`, `detection_context`, `generation_constraints`). Enforce `max_context_chars` (`32000`, and custom test budgets) against **both** the exact escaped/indented serialized prompt projection JSON AND `context.model_dump_json()`.

2. **Bottleneck Graph Score Without Inferring From Textual Strings (`B0-F05` + `test_evidence_fusion.py`):**
   - `tests/test_evidence_fusion.py:678-694` passes `discovered_evidence_ids` + string `path_explanations` without `traversed_edges` or structured path metadata; `tests/test_evidence_fusion.py:300-301` asserts missing path metadata yields `graph_relevance_score == 0.0`.
   - **Resolution:** Never infer `hop` by counting `->`/`<-` arrows in string `path_explanations`. Require structured path edge chains (from `GraphExpansionService` `expansion_stats` or `traversed_edges` adjacency matching valid edges), computing `path_confidence = min(edge.confidence for edge in valid_path)` and `graph_relevance_score = round(path_confidence / max(1, hop), 4)` for both `GRAPH_DISCOVERED` and `DUAL`, selecting shortest path first, highest bottleneck confidence second, deterministic path-key tie-break third; return `0.0` when structured path metadata is absent. Also verify `ScoreNormalizer.normalize_graph_score` clamps `[0.0, 1.0]` cleanly without min-max zero-range distortion (all-equal inputs keep their exact scalar value instead of dividing by zero).

3. **Scenario Quarantine Without Fabricating Scenario IDs or New Seed Enrichment (`B0-F03`):**
   - `GraphExpansionService.expand()` previously allowed `BENCHMARK_SCENARIO` nodes when `origin_scenario_id is None` (`graph_expansion_service.py:194-200`).
   - **Resolution:** Block `BENCHMARK_SCENARIO` traversal whenever `origin_scenario_id is None` (or `!= origin_scenario_norm`), block `EVALUATION_ONLY` scope and `benchmark_ground_truth` evidence across Stage 5/6/7, preserve existing `seed_evidence_ids` seeding (zero unauthorized seed enrichment), never fabricate `origin_scenario_id`, and emit explicit `prospective_quarantine_status` + `prospective_evaluation_eligible` in Stage 5 `step_metadata`.

4. **Validator & Schema Preservation (`B0-F01`, `B0-F09`):**
   - Preserve `C1`–`C10` validation semantics and `DetectionSpecification` / `LLMDetectionSpecificationDraft` schemas unchanged. Derive evidence-level claim attribution strictly from existing validator outputs (`field_decisions`, `criterion_traces`, `validate_detailed`), emitting `NOT_VERIFIABLE` / `UNTRACEABLE` whenever support cannot be established from existing validator semantics. Maintain separate evidence-item and graph-triple ledgers (`graph_triple` `CITED`/`VERIFIED` -> `NOT_APPLICABLE` because `DetectionSpecification` has no triple-level citation field).
