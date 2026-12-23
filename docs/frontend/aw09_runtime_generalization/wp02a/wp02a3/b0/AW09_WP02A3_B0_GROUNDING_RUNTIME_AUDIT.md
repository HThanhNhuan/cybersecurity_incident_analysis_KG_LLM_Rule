# AW09-WP02A.3-B0 — Grounding & Runtime Generalization Audit (`B0-T00` & System-Wide Baseline)

**Project:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
**Authorization Gate:** `AW09-WP02A.3-B0` (Read-Only Investigation, Scientific Design & Isolated Offline Diagnostics)  
**Predecessor Status:** `AW09_WP02A2_B1_R1_CONDITIONALLY_ACCEPTED`

---

## 1. Executive Summary

Although `AW09-WP02A.1` established strict LLM execution provenance and `AW09-WP02A.2-B1-R1` closed graph fusion scoring, prompt exposure, evidence-level claim attribution, and runtime DB isolation, live and realistic multi-category CTI detection engineering still fails or degrades silently due to six interlocking barriers identified directly in code, artifacts, database records, and isolated offline diagnostics:

1. **Residual Provenance Contract & Repair Invocation Weakness (`B0-T00`):**
   - `DetectionSpecValidator.build_evidence_claim_attribution()` (`backend/detection_spec/detection_spec_validator.py:1679-1710`) defaults `expected_invocation_id: Optional[str] = None` and accepts `expected_invocation_id is None` as `inv_id_matches = True`. In isolated testing on a `VERIFIED` specification, omitting `expected_invocation_id` allowed an arbitrary `serialized_invocation_id="arbitrary-stale-or-forged-inv-id"` to promote `ev_diag_real_001` into `verified_evidence_ids`, whereas supplying `expected_invocation_id="expected-inv-uuid-1234"` correctly blocked it as `UNTRACEABLE`.
   - Inside `GenerationWorkflowService._run_live_generation()` (`backend/application/services/generation_workflow_service.py:2334-2349`), primary runs generate an independent pre-dispatch `expected_inv_id = new_invocation_id()` (`L1780`). However, when `llm_repair_replaced_spec` is `True` (`L2334-2337`), BOTH `active_ser_inv_id` and `active_expected_inv_id` are assigned `repair_inv_id_val` from the repair telemetry object itself (because `DetectionSpecificationService.generate_specification()` generates `repair_invocation_id = new_invocation_id()` internally at `detection_spec_service.py:244` rather than receiving an expected repair ID from the workflow caller), and `L2348` retains an `active_expected_inv_id is None` fallback.
   - Furthermore, `GenerationWorkflowService` (`L1783-1790`) does not pass `max_repair_attempts` to `DetectionSpecificationService.generate_specification()`, so `max_repair_attempts` defaults to `0` (`detection_spec_service.py:67`) and live single-turn LLM repair never fires in workflow runs unless wired.
2. **Upstream Executable-vs-Domain Collisions (`ST-1`):** `ObservableExtractor` (`backend/tickets/observable_extractor.py`) extracts `.exe`/`.dll`/script filenames as `claimed_type="domain"`; `ObservableNormalizer` rejects listed extensions (`.exe`, `.dll`) causing `PASS_WITH_WARNINGS` and dropping executable names, while missing extensions (`.hta`, `.lnk`) are accepted as valid `domain` indicators and misrouted to `network_connection`.
3. **Narrow & Exclusive Telemetry Schema Contract (`Stage 7`):** `GroundingContractAdapter` (`backend/application/integration/grounding_contract_adapter.py:25-186`) only supports `process_creation` (`Image`, `CommandLine`) and `network_connection` (`DestinationIp`, `DestinationPort`) in an exclusive `if ... elif ... else` branch, leaving `platforms` and `compatible_services` empty and dropping `network_connection` whenever a ticket also contains process indicators.
4. **Prompt vs. Validator `C8` & Operator `C9` Self-Contradictions:** `USER_PROMPT_TEMPLATE` (`backend/detection_spec/prompt_builder.py:75`) explicitly instructs LLMs to emit `"service": "<sysmon | powershell | ...>"`, yet `DetectionSpecValidator` (`C8`, `L1168-1179`) rejects `service='sysmon'` / `'powershell'` unless present in `required_log_sources` or evidence `source` strings. Meanwhile `C9` accepts `SelectionOperator.EXISTS`, which `DeterministicSigmaCompiler` (`backend/rule_generation/sigma_compiler.py:39-46`) rejects with `UNSUPPORTED_OPERATOR`.
5. **Stage 4 Flat Retrieval & Entity Store `benchmark_ground_truth` Leakage (`B0-T05`):** Both `outputs/retrieval_v1/evidence_catalog_cache.json` (`11,539` records, **`218` `benchmark_ground_truth`**) and `outputs/canonical_entities.json` / `canonical_entities_v1_2.json` (**`39` canonical entities referencing `bgt` IDs**) retain evaluation material. While `RuntimeEvidenceIndex` (`ST-2`), `EvidenceFusionService` (`Stage 6`), and `DetectionContextAssembler` (`Stage 7`) filter out `benchmark_ground_truth`, `RetrievalRuntimeLoader` + `HybridRetrievalService` (`Stage 4`) index all `11,539` records unguarded, returning `benchmark_ground_truth` records in top-k (`5/10` on `linux_060` query, `7/10` on `T1059` query) with `evidence_role=None` on `RetrievalResult`. Additionally, `outputs/kg_v1_runtime/runtime_nodes.jsonl` still carries those `218` orphaned `benchmark_ground_truth` `EvidenceNode`s (`0` edges), causing `GraphExpansionService` to flag `physically_isolated_runtime_graph=False`.
6. **Downstream Replay & Evaluation Boundaries (`Stage 11–12`):** `ReplayWorkflowService` (`L84-85`) falls back to `deviceprocessevents.jsonl` for non-process/non-network categories and coerces unknown operators to `EQUALS` (`L182-183`), while MDE normalizers (`app44d_mde_mapping.py`) only map `DeviceProcessEvents`, even though `83,318` `DeviceFileEvents` rows already exist on disk.

---

## 2. Read-Only Protected Baseline & Boundary Compliance

- **Pre-audit protected manifest (`wp02a3_b0_protected_before.json`):** `1,511` files across `backend/**`, `tests/**`, `frontend/**`, `scripts/**`, `data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `scratch/thesis_reference/**`, `wp01`–`wp02a2`, and `AW08_C03_FINAL_CLOSURE_REVIEW.zip`.
- **`data/app.db` SHA-256 (unchanged throughout):** `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`.
- **External LLM API calls executed:** `0`.
- **Historical DB writes executed:** `0`.
- **Source or test edits executed:** `0`.
- **Residual Limitations `RES-01`–`RES-06`:** Preserved without modification or silent reinterpretation.

---

## 3. `B0-T00` Detailed Audit: Call Sites & Reachable Provenance Binding

### 3.1 Exhaustive Call-Site Inventory of `DetectionSpecValidator.build_evidence_claim_attribution()`

| Location | Caller / Assertion Context | How `expected_invocation_id` Is Passed |
|---|---|---|
| `backend/application/services/generation_workflow_service.py:2389` | Only production call site inside `_run_live_generation()` | `active_expected_inv_id`: pre-generated `expected_inv_id` on primary path (`L1780, L2341`), or **self-referentially `repair_inv_id_val`** on repair path (`L2336-2337`) |
| `tests/integration/test_wp02a2_lineage_and_attribution.py:715,729,743,757,773,791,805,909` | Direct unit/integration contract assertions (8 calls) | Explicit test values covering matched, mismatched, blank, and omitted `expected_invocation_id` cases |

### 3.2 Exact Root Causes & Isolated Reproduction (`wp02a3_b0_diagnostics.json`)

1. **Contract-level `None` bypass (`backend/detection_spec/detection_spec_validator.py:1679-1710`):**
   ```python
   expected_invocation_id: Optional[str] = None
   ...
   inv_id_matches = (
       (expected_invocation_id is None)
       or (inv_id_present and serialized_invocation_id == expected_invocation_id)
   )
   ```
   - **Observed diagnostic (`clean_verified_contract_test`):** Under a `VERIFIED` specification, calling `build_evidence_claim_attribution(..., serialized_invocation_id="arbitrary-stale-or-forged-inv-id", expected_invocation_id=None, provenance_requirements_satisfied=True)` yielded `invocation_traceable=True`, `attribution_status="VERIFIED"`, and `verified_evidence_ids=["ev_diag_real_001"]`. Passing `expected_invocation_id="expected-inv-uuid-1234"` cleanly rejected it (`unpromoted_evidence_statuses={"ev_diag_real_001": "UNTRACEABLE"}`).
2. **Reachable Workflow Repair Self-Assignment (`generation_workflow_service.py:2334-2349`):**
   - When `llm_repair_replaced_spec` is `True`, lines `2336-2337` execute:
     ```python
     active_ser_inv_id = repair_inv_id_val
     active_expected_inv_id = repair_inv_id_val
     ```
     Because `DetectionSpecificationService.generate_specification()` generates `repair_invocation_id = new_invocation_id()` internally (`detection_spec_service.py:244`) without accepting a caller-provided expected repair ID, comparing `active_ser_inv_id == active_expected_inv_id` compares `repair_tel.invocation_id` to itself. (Note: if `repair_inv_id_val` is `None` or blank, `active_inv_valid` at `L2343` blocks promotion; the defect is lack of caller-independent expected repair binding.)
   - **Recommended minimal `B1` fix (defer implementation until `B1` approval):**
     1. Require non-blank `expected_invocation_id` matching `serialized_invocation_id` inside `DetectionSpecValidator.build_evidence_claim_attribution()` (remove the `expected_invocation_id is None` bypass, updating the relevant `test_wp02a2_lineage_and_attribution.py` contract test cleanly).
     2. Allow `DetectionSpecificationService.generate_specification()` to accept an optional caller-supplied `repair_invocation_id`, pre-generated by `GenerationWorkflowService` pre-dispatch alongside `expected_inv_id`, and remove the `active_expected_inv_id is None` fallback at `generation_workflow_service.py:2348`.
