# AW09-WP02A.3-B0 — Staged `AW09-WP02A.3-B1` Implementation Plan

**Companion Allowlist:** [wp02a3_b0_proposed_b1_allowlist.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_proposed_b1_allowlist.json)  
**Authorization Rule:** No file in this plan may be edited until the reviewer issues explicit `AW09-WP02A.3-B1` authorization. Zero external LLM calls during offline `B1` implementation/verification.

---

## 1. Proposed Staged Execution Order for `B1`

### Workstream 1 — Close `B0-T00` Attribution & Repair Invocation Provenance
1. **`backend/detection_spec/detection_spec_validator.py`:** Remove the `expected_invocation_id is None` bypass in `build_evidence_claim_attribution()` so promotion requires a non-blank `expected_invocation_id` matching `serialized_invocation_id`.
2. **`backend/detection_spec/detection_spec_service.py`:** Add optional `repair_invocation_id: Optional[str] = None` parameter to `generate_specification()`, using caller-supplied ID when provided instead of only self-generating internally.
3. **`backend/application/services/generation_workflow_service.py`:** Pre-generate `expected_repair_inv_id = new_invocation_id()` before calling `DetectionSpecificationService` when single-turn repair is enabled, pass it explicitly, assign `active_expected_inv_id = expected_repair_inv_id` (zero self-referential assignment), remove the `active_expected_inv_id is None` bypass at `L2348`, and add an explicit `enable_single_turn_llm_repair: bool = False` option.
4. **`tests/integration/test_wp02a2_lineage_and_attribution.py`:** Update direct-call contract assertions where `expected_invocation_id` was previously omitted so the tightened fail-closed contract passes cleanly.

### Workstream 2 — Close `B0-T05` Runtime Retrieval & KG Projection Leakage
5. **`backend/application/integration/retrieval_runtime_loader.py`:** Enforce fail-closed filtering of `benchmark_ground_truth` evidence records (`218` items) and BGT references inside `evidence_to_canonical_map` at load time, indexing strictly `11,321` runtime-safe items without modifying `outputs/retrieval_v1/` files on disk (verify safe slice/projection with `dense_cache.npz` offline).
6. **`backend/services/hybrid_retrieval_service.py`:** Add defense-in-depth runtime filter asserting zero `benchmark_ground_truth` records exit `retrieve()`.
7. **`backend/application/integration/runtime_graph_loader.py`:** Project out `benchmark_ground_truth` `EvidenceNode`s (`218` nodes) and any incident edges upon loading `runtime_nodes.jsonl`/`runtime_edges.jsonl` into memory (`15,200` runtime-safe nodes), ensuring `GraphExpansionService` reports `physically_isolated_runtime_graph=True` without mutating `outputs/kg_v1_runtime/`.

### Workstream 3 — Expand Multi-Category Grounding & Prompt/Validator/Repair Consistency (`B0-T03` & `B0-T04`)
8. **`backend/services/normalization_service.py` & `backend/tickets/observable_extractor.py` & `observable_normalizer.py`:** Expand `NON_TLD_FILE_EXTENSIONS` (`.hta`, `.lnk`, `.js`, `.jse`, `.wsf`, `.wsh`, `.scr`, `.cpl`, `.reg`, etc.), classify executable/file/registry/process-access observables cleanly instead of rejecting them as malformed domains, and preserve strict gTLD domain separation.
9. **`backend/application/integration/grounding_contract_adapter.py`:** Replace the exclusive `if ... elif ... else` branch with additive multi-category schema derivation across `{process_creation, network_connection, file_event, registry_event, dns_query, process_access}` plus `platforms` and `compatible_services`.
10. **`backend/detection_spec/prompt_builder.py`:** Fix `"service": "<sysmon | powershell | ...>"` to forbid hallucinated services unless explicitly present in `detection_context.compatible_services`; align operator list with compiled operators.
11. **`backend/detection_spec/detection_spec_validator.py`:** Extend `C8` cleanly for `compatible_services` consistency, align `C9` with `DeterministicSigmaCompiler` supported operators (`UNSUPPORTED_OPERATOR` parity on `EXISTS`), and add `C10` field-specific claim-support checks for `file_event`, `registry_event`, `dns_query`, `process_access` while keeping `C1`–`C10` and `source_context` isolation completely intact.
12. **`backend/detection_spec/draft_revision.py`:** Add bounded `T8` (clear ungrounded `service` when `compatible_services` is empty `[]`) & `T9` (clear ungrounded `dataset` when `supported_datasets` is empty `[]`) without weakening predicates.

### Workstream 4 — Harden Downstream Replay Boundaries (`B0-T06`)
13. **`backend/rule_execution/app44d_mde_mapping.py` & `backend/application/services/replay_workflow_service.py`:** Add explicit `DeviceFileEvents` normalization profile (`mde_file_events_v1`), replace silent `else -> deviceprocessevents.jsonl` fallback with fail-closed `UNSUPPORTED_TELEMETRY_DATASET`, and fail closed on unknown operators instead of silently coercing to `EQUALS`.

---

## 2. Strictly Protected & Out-of-Bounds Paths

- All historical databases (`data/**`), output caches/KGs (`outputs/**`), frozen packages (`app44c_sup_v3_freeze_package/**`), thesis reference/research/experiment docs, and `AW09` audit packages (`wp01`–`wp02a2`, `wp02a3/b0`) MUST remain byte-identical under `isolated_test_runner.py`.
- All new unit/integration tests in `B1` (`test_wp02a3_grounding_and_observables.py`, `test_wp02a3_runtime_safe_projection.py`, `test_wp02a3_e2e_multi_category_offline.py`) and any touched existing tests MUST run exclusively inside `isolated_test_runner.py`.
