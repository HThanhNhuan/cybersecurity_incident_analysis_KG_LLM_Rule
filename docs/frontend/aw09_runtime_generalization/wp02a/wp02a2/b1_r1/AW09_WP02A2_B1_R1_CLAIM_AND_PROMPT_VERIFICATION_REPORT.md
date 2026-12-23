# AW09-WP02A.2-B1-R1 — Claim Attribution, Prompt Verification & Prospective Boundary Report

**Document ID:** `AW09_WP02A2_B1_R1_CLAIM_AND_PROMPT_VERIFICATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1-R1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Fail-Closed Evidence Claim Attribution Closure (`R1-03`)

Inspection of [`DetectionSpecValidator.build_evidence_claim_attribution`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L1669-L2052) identified and closed four concrete fail-closed vulnerabilities without altering `C1`–`C10` validation semantics:

| Audited Edge Case (`R1-03`) | B1 Behavior | B1-R1 Fail-Closed Behavior | Verified By |
|---|---|---|---|
| `serialized_evidence_ids=None` | Defaulted `is_serialized=True` | `is_serialized=False`, `supp_status="UNTRACEABLE"`, `0` promoted | `test_r1_03_fail_closed_attribution_negative_controls_and_repair_invocation_binding` (`NC-1`) |
| `serialized_invocation_id=None` / blank | Accepted without validation | `invocation_traceable=False`, `supp_status="UNTRACEABLE"`, `0` promoted | `NC-2` |
| `provenance_requirements_satisfied` omitted | Defaulted to `True` | Defaults to `False`; blocks promotion as `PROVENANCE_NOT_SATISFIED` | `NC-3` |
| Missing (`UNKNOWN_ORIGIN`) or conflicting origin | Accepted first non-None / `UNKNOWN_ORIGIN` | Marks `origin_conflict=True` / rejects `UNKNOWN_ORIGIN`, `attribution_status="NOT_VERIFIABLE"` | `NC-4`, `NC-10` |
| Missing `per_evidence_support` records | `NOT_VERIFIABLE` | Preserved `NOT_VERIFIABLE` / blocked from `VERIFIED` | `NC-6` |
| Evidence serialized in different invocation | Not checked (`expected_invocation_id` absent) | Rejects mismatch (`serialized_invocation_id != expected_invocation_id`) as `UNTRACEABLE` | `NC-5` |
| Primary vs repair invocation attribution | Checked APP-4.4C flag instead of `DetectionSpecificationService` repair replacement | Binds strictly to `REPAIR_DRAFT` when repair replaced spec (`SUPERCEDED_BY_REPAIR` on primary), and binds to `PRIMARY_DRAFT` when repair failed parse & kept primary | `NC-8`, `NC-9` |
| Mixed supported + unsupported citations | Mixed citation NC passed | Preserved & tightened (only `VERIFIED` spec + `ACCEPTED` claim + `SUPPORTS_CLAIM` + valid provenance promotes) | `test_b0_f01_mixed_citation_negative_control_and_six_stage_lineage`, `NC-7` |

---

## 2. Prompt Exposure & Invocation Correlation Integrity (`R1-04`)

[`prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_exposure_verifier.py) and [`generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) now fail closed on every required `R1-04` control (`test_r1_04_graph_triple_duplicates_missing_trusted_ctx_and_empty_bodies_fail_closed` & `tests/integration/test_wp02a2_lineage_and_attribution.py`):
- Duplicate identical `graph_context` triples -> `FAILED_INVALID_PROMPT_BLOCK` / `DUPLICATE_GRAPH_TRIPLE`.
- Conflicting duplicate `graph_context` triples (`hop` / `confidence_tier` mismatch on `(src, rel, dst)`) -> `FAILED_INVALID_PROMPT_BLOCK` / `CONFLICTING_DUPLICATE_GRAPH_TRIPLE`.
- Missing `trusted_context=None` -> `FAILED_MISSING_TRUSTED_CONTEXT` / `MISSING_TRUSTED_CONTEXT` (across both prompt and outbound envelope verification).
- Altered or empty evidence bodies -> `FAILED_CONTEXT_MISMATCH` (`prompt_mismatched_body_ids` / `prompt_empty_body_ids`).
- Invocation correlation mismatch -> `FAILED_INVOCATION_MISMATCH` / `INVOCATION_CORRELATION_MISMATCH`; prompt verification failure passes `active_ser_eids = set()` so zero unverified citations can promote.
- Provider pre-dispatch failure, mocked post-dispatch HTTP 500, and malformed draft `DRAFT_PARSE_REJECTED` preserve separate statuses (`prompt_construction_status`, `prompt_serialization_status`, `envelope_verification_status`, `dispatch_status`, `external_execution_status`), and mocked Gemini/OpenAI executions strictly retain `actual_external_dispatch_count = 0` and `external_execution_verified = False`.
- All WP02A.1-R2 residual limitations `RES-01` through `RES-06` remain preserved.

---

## 3. Prospective Eligibility Boundary (`R1-05`)

- All `218` `benchmark_ground_truth` `EvidenceNode`s in the historical graph artifacts (`outputs/kg_v1_runtime/`) remain completely preserved and unmodified.
- Stage 5 `quarantine_audit` accurately records `physically_isolated_runtime_graph = False` whenever `benchmark_ground_truth > 0`, `scenario_nodes_in_graph > 0`, or `eval_edges_in_graph > 0`, forcing `prospective_quarantine_status = "INELIGIBLE_PROHIBITED_SCENARIO_OR_EVAL_MATERIAL"` and `prospective_evaluation_eligible = False`.
- **Future WP02A.3 / Pilot Prerequisite:** Live prospective evaluation requires constructing and separately SHA-256 fingerprinting a dedicated **runtime-safe graph projection** that physically omits all `BENCHMARK_SCENARIO` nodes, evaluation edges, and `benchmark_ground_truth` `EvidenceNode`s (`physically_isolated_runtime_graph == True`). That graph projection is explicitly **deferred** and NOT implemented in B1-R1.
