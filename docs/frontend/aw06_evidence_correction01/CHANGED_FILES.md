# CHANGED FILES LEDGER — AW-06 P0 CORRECTIONS

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Milestone:** `AW-06 P0 SCIENTIFIC EVIDENCE VALIDITY CORRECTION`  
**Date:** 2026-11-28  

This ledger records every source code, test harness, and schema file modified during the AW-06 P0 Scientific Evidence Validity Correction pass.

---

## Modified Production & Test Files

### 1. `backend/rule_validation/sigma_validation_models.py`
- Added `timing_breakdown_ms: Optional[Dict[str, Any]]` to `ExternalSigmaValidationResult` to store real measured nanosecond timings.
- Added `toolchain_versions: Optional[Dict[str, Any]]` to `ExternalSigmaValidationResult` to store verified installed package distribution versions from `importlib.metadata`.

### 2. `backend/rule_validation/external_sigma_validator.py`
- Implemented `resolve_verified_distribution_versions()` using `importlib.metadata.version()` for `pySigma`, `jsonschema`, `pySigma-backend-splunk`, `PyYAML`, and official schema SHA-256 digest.
- Implemented high-resolution monotonic nanosecond timers (`time.perf_counter_ns()`) wrapping:
  - `yaml_parse_ms`: `yaml.safe_load(yaml_str)`
  - `schema_validate_ms`: `jsonschema.validate(yaml_dict, schema)`
  - `pysigma_parse_ms`: `SigmaCollection.from_yaml(yaml_str)`
  - `semantic_preservation_ms`: `_check_semantic_preservation()`
- Removed duplicate return statements and resolved indentation defects.

### 3. `backend/application/services/generation_workflow_service.py`
- Removed artificial duration multipliers (`duration * 0.15`, `duration * 0.35`, `duration * 0.50`).
- Replaced with real measurements forwarded from `ExternalSigmaValidator.validate_yaml()`.
- Computed orchestration overhead: `orchestration_overhead_ms = max(0.0, round(float(duration_ms) - float(total_measured), 2))`.

### 4. `backend/detection_spec/detection_spec_validator.py`
- Replaced post-hoc string-matching heuristic checks with an invocation-local `criterion_traces` dictionary initialized to `NOT_EXECUTED`.
- Directly instrumented all 10 canonical constraints (C1–C10) during execution with evaluated component IDs and evidence IDs.
- Disaggregated C7 failure types into `MALFORMED_ID`, `UNSUPPORTED_ID`, `PARENT_HIERARCHY_MISMATCH`, and `NAME_MISMATCH`.
- Rebuilt confidence factor decomposition per formula branch:
  - `REJECTED`: `formula_branch="REJECTED"`, populated counts, unused scores `None`, final `0.0`.
  - `NEEDS_REVISION`: `formula_branch="NEEDS_REVISION"`, `sel_score` and `sel_ratio` computed, tech/log/ev scores `None`, raw/clamped/final computed.
  - `VERIFIED`: all factor counts, all factor scores, raw, clamped, and final scores computed.

### 5. `backend/application/services/phase4_evidence_service.py`
- Removed ungrounded assumptions (`tech_score = 1.0`, `log_score = 1.0 if spec.log_source else 0.5`) for historical runs where factors were not recorded; now explicitly returns `status = "NOT_RECORDED"`.
- Replaced naive substring matching in SPL alignment with structured regex AST matching, emitting `UNRESOLVED` (with `spl_token = None`) when no exact token mapping exists.
- Separated conformance dimension provenance into `PROSPECTIVELY_RECORDED`, `HISTORICALLY_RECORDED`, `DERIVED`, and `NOT_EXECUTED`.

### 6. `tests/experiments/test_aw06_wp3_experiments.py`
- Re-authored complete test suite across EXP-01 to EXP-06:
  - EXP-01: Positive control + 12 negative controls (with distinct C7 failure types).
  - EXP-02: 100 compiles per fixture, 0 hash variance, pySigma AST validation on each run, duration distributions.
  - EXP-03: Real event-level matching across 6 operators, positive/negative matching, missing field matching, and documented frozen NOT limitation.
  - EXP-04: Real `GenerationWorkflowService` execution in temporary SQLite databases testing Faults A, B, and C.
  - EXP-05: Artifact integrity, tampering mismatch, missing stored hash, traversal blocking.
  - EXP-06: Authoritative database immutability and zero backfilling.

### 7. `tests/api/test_api_phase4_evidence.py`
- Updated `test_stage9_diagnostics_run_b` to assert honest `NOT_RECORDED` status for historical factor decomposition.

### 8. `tests/integration/test_stage8_provenance_and_field_grounding.py`
- Updated stale baseline hash assertion from pre-AW-05 `10555ae76997e...` to authoritative `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`.
