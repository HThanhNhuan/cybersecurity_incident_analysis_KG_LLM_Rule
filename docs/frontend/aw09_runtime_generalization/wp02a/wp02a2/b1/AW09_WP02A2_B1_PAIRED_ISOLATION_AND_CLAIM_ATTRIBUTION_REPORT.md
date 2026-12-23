# AW09-WP02A.2-B1 — Paired Isolation & Claim Attribution Report

**Document ID:** `AW09_WP02A2_B1_PAIRED_ISOLATION_AND_CLAIM_ATTRIBUTION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Paired Treatment Purity & Arm Isolation (`B0-F04`)

1. **Prompt-Facing Projection Purity:**
   - [`DetectionContextAssembler.build_prompt_projection`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py) and `sanitize_prompt_projection_json` strip all arm labels (`FLAT_RETRIEVAL_NO_KG`, `KG_ASSISTED`), origin flags (`FLAT`, `GRAPH_DISCOVERED`, `DUAL`), scoring metadata (`final_score`, `graph_relevance_score`, `graph_hops`), exclusion diagnostics, lineage counts, run IDs, and timestamps before prompt assembly in [`prompt_builder.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py).
   - Paired comparison (`compare_paired_prompt_payloads`) between `FLAT_RETRIEVAL_NO_KG` and `KG_ASSISTED` confirms:
     - `exact_system_prompt_equal = True` (`2,887` chars in both arms).
     - `system_prompt_changed = False`, `ticket_changed = False`, `grounded_attacks_changed = False`, `grounded_entities_changed = False`, `constraints_changed = False`, `request_settings_changed = False`.
     - Zero leaked extra keys (`test_b0_f04_paired_prompt_comparison_purity_and_diffs`); identical prompt-facing inputs yield byte-for-byte identical prompts regardless of arm assignment.
     - On `case_01_powershell_encoded.json`, user prompt differences reflect exclusively genuine evidence (`+26553ac7-eab9-50da-9559-28fea3906d1f`, `-bd9d7b8a-fe85-53a9-b9d7-c4c4c6260404`, ordering) and `10` added `graph_context` triples (`has_new_evidence_exposure = True`, `has_relational_exposure = True`, `has_substantive_content_change = True`).
2. **Assigned Architecture Preservation Under Zero KG Contribution:**
   - Even when the runtime KG returns zero expansions (`test_b0_f02_b0_f06_post_dispatch_failure_vs_pre_dispatch_and_empty_graph_kg_arm`), the run retains `generation_architecture = "KG_ASSISTED"` rather than relabeling itself as `FLAT_RETRIEVAL_NO_KG`.
3. **Sequential & Multi-Thread Cross-Run Isolation:**
   - Verified in `test_b0_f03_b0_f04_scenario_ineligibility_and_sequential_concurrent_isolation`: running `KG_ASSISTED -> FLAT_RETRIEVAL_NO_KG -> KG_ASSISTED` sequentially and `4` threads concurrently against shared retriever/graph singletons produces zero cross-run contamination of `evidence_lineage`, `graph_triple_lineage`, or prompt attachments.

---

## 2. Strict Evidence-Level Claim Attribution (`B0-F01`, `B0-F09`)

[`DetectionSpecValidator.build_evidence_claim_attribution`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) derives evidence-level contribution verdicts solely from real validator outcomes without mutating `C1`–`C10` validation logic:

1. **Strict Five-Condition Promotion Gate:**
   - An evidence ID is promoted (`promoted_to_verified = True`) **only** when:
     1. Overall specification validation status is `VERIFIED` (never `NEEDS_REVISION` or `REJECTED`);
     2. The citing claim (`selection_condition` / `filter_condition` / grounded reference) has validator `decision == "ACCEPTED"`;
     3. The `evidence_id` was serialized inside the exact `serialized_invocation_id` that produced the draft (unknown, missing, or unserialized IDs fail with `UNTRACEABLE`);
     4. The validator's internal per-evidence proof (`per_evidence_support`) confirms `SUPPORTS_CLAIM` (checks like `C8 log_source` that only validate context globally yield `NOT_VERIFIABLE` and never promote);
     5. Required provenance constraints hold.
2. **Verified Negative Controls:**
   - **Mixed-citation NC (`test_b0_f01_mixed_citation_negative_control_and_six_stage_lineage`):** When a `VERIFIED` spec cites one supporting `FLAT_ONLY` evidence ID (`SUPPORTS_CLAIM`) on an `ACCEPTED` condition and cites a `KG_ONLY` ID only on a `C8` global `log_source` check (`NOT_VERIFIABLE`) or unverified condition, only the `FLAT_ONLY` ID promotes to `VERIFIED`, while the `KG_ONLY` ID stays unpromoted (`NOT_VERIFIABLE`) in `unpromoted_evidence_statuses`.
   - **Unknown / Omitted Citations (`test_b0_f01_unknown_and_omitted_citations_rejected_not_promoted`):** Unserialized or fabricated `evidence_id`s are partitioned into `CITED.unknown_or_invalid_citations` and never enter `VERIFIED`; context-serialized items omitted by the draft remain `SERIALIZED` without false `CITED`/`VERIFIED` promotion.
   - **No Synthetic Triple Claims (`B0-F09`):** `graph_triple_verification_status` remains `"NOT_APPLICABLE"` across all runs.
