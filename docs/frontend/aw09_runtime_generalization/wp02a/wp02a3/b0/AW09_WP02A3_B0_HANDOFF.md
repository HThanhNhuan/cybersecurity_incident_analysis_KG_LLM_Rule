# AW09-WP02A.3-B0 — Reviewer Handoff Summary

**Decision Requested:** Review `AW09-WP02A.3-B0` findings, designs, and proposed `B1` allowlist; issue authorization (or targeted corrections) for `AW09-WP02A.3-B1`.  
**Package Path:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/`  
**Review Archive:** [AW09_WP02A3_B0_REVIEW.zip](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_REVIEW.zip)

---

## 1. Deliverable Inventory (`wp02a3/b0/`)

1. [AW09_WP02A3_B0_GROUNDING_RUNTIME_AUDIT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_GROUNDING_RUNTIME_AUDIT.md)
2. [AW09_WP02A3_B0_TELEMETRY_COMPATIBILITY_MATRIX.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_TELEMETRY_COMPATIBILITY_MATRIX.md)
3. [AW09_WP02A3_B0_GROUNDING_FAILURE_ANALYSIS.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_GROUNDING_FAILURE_ANALYSIS.md)
4. [AW09_WP02A3_B0_GROUNDING_CORRECTION_DESIGN.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_GROUNDING_CORRECTION_DESIGN.md)
5. [AW09_WP02A3_B0_REVISION_AND_REPAIR_DESIGN.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_REVISION_AND_REPAIR_DESIGN.md)
6. [AW09_WP02A3_B0_RUNTIME_SAFE_GRAPH_PROJECTION_DESIGN.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_RUNTIME_SAFE_GRAPH_PROJECTION_DESIGN.md)
7. [AW09_WP02A3_B0_COMPILER_REPLAY_EVALUATION_BOUNDARIES.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_COMPILER_REPLAY_EVALUATION_BOUNDARIES.md)
8. [AW09_WP02A3_B0_B1_IMPLEMENTATION_PLAN.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_B1_IMPLEMENTATION_PLAN.md)
9. [AW09_WP02A3_B0_ACCEPTANCE_AND_INTEGRITY_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_ACCEPTANCE_AND_INTEGRITY_REPORT.md)
10. [AW09_WP02A3_B0_HANDOFF.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/AW09_WP02A3_B0_HANDOFF.md)
- **Machine-Readable JSON & Diagnostic Artifacts:**
  - `wp02a3_b0_capability_matrix.json`
  - `wp02a3_b0_grounding_failures.json`
  - `wp02a3_b0_kg_and_retrieval_leakage_audit.json`
  - `wp02a3_b0_proposed_b1_allowlist.json`
  - `wp02a3_b0_diagnostics.json` & `wp02a3_b0_diagnostics.log`
  - `wp02a3_b0_protected_before.json`, `wp02a3_b0_protected_after.json`, `wp02a3_b0_pre_git_status.txt`, `wp02a3_b0_post_git_status.txt`

---

## 2. Key Reviewer Decisions Requested Before `B1`

1. **Confirm `B0-T00` Hardening Scope:** Authorize removing `expected_invocation_id is None` bypass inside `DetectionSpecValidator.build_evidence_claim_attribution()` alongside passing pre-generated `repair_invocation_id` into `DetectionSpecificationService`.
2. **Confirm `C9` / `EXISTS` Policy Choice (`Section 3.3` of Correction Design):** Confirm whether `B1` should align `C9` strictly to the compiled Sigma operator subset (`{equals, contains, startswith, endswith, regex, in}`, recommended) or implement `Field|exists: true` emission in `DeterministicSigmaCompiler`.
3. **Confirm Offline `Stage 4` Runtime Projection Strategy (`Section 3.1` of Runtime-Safe Projection Design):** Confirm filtering `benchmark_ground_truth` (`218` records) and `39` canonical entity `bgt` refs **in memory upon load** in `RetrievalRuntimeLoader` and `RuntimeGraphLoader` so `outputs/retrieval_v1/` and `outputs/kg_v1_runtime/` stay byte-identical on disk.
4. **Authorize `B1` Implementation on `wp02a3_b0_proposed_b1_allowlist.json`** under strict `B1-R1` offline test isolation (`isolated_test_runner.py`), keeping zero historical DB writes and zero external LLM calls until `WP02A.4`.
