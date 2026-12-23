# AW-06 Changed Files Audit

## 1. Newly Created Files

1. [`backend/api/schemas/phase4.py`](file:///C:/CT502H/thesis-cti/backend/api/schemas/phase4.py)
   - Pydantic v2 response models for Stage 9 diagnostics, transformation trace, 5D conformance evidence, and artifact integrity.
2. [`backend/application/services/phase4_evidence_service.py`](file:///C:/CT502H/thesis-cti/backend/application/services/phase4_evidence_service.py)
   - Read-only service implementing run-scoped diagnostic derivation, predicate alignments, 5D conformance breakdown, and secure path artifact integrity verification.
3. [`tests/api/test_api_phase4_evidence.py`](file:///C:/CT502H/thesis-cti/tests/api/test_api_phase4_evidence.py)
   - WP1 test suite with 13 unit tests covering all 7 newly introduced `/api/v1/` endpoints.
4. [`tests/test_wp2_instrumentation.py`](file:///C:/CT502H/thesis-cti/tests/test_wp2_instrumentation.py)
   - WP2 prospective instrumentation verification suite testing criterion-level traces, confidence decomposition, compiler manifests, and isolated lifecycle persistence.
5. [`tests/experiments/test_aw06_wp3_experiments.py`](file:///C:/CT502H/thesis-cti/tests/experiments/test_aw06_wp3_experiments.py)
   - WP3 controlled scientific experiments module implementing EXP-01 through EXP-06 and exporting machine-readable metrics.
6. Documentation files in [`docs/frontend/aw06_evidence_engineering/`](file:///C:/CT502H/thesis-cti/docs/frontend/aw06_evidence_engineering/):
   - `AW06_EVIDENCE_ENGINEERING_SUMMARY.md`
   - `WP1_API_IMPLEMENTATION_CONTRACT.md`
   - `WP1_API_VERIFICATION_RESULTS.md`
   - `WP2_INSTRUMENTATION_CONTRACT.md`
   - `WP2_PROSPECTIVE_TRACE_SAMPLES.json`
   - `WP3_EXPERIMENT_PROTOCOL.md`
   - `WP3_EXPERIMENT_RESULTS.json`
   - `WP3_SCIENTIFIC_RESULTS_AND_LIMITATIONS.md`
   - `HISTORICAL_SCENARIO_API_PAYLOADS.json`
   - `REGRESSION_TEST_RESULTS.md`
   - `INVARIANT_VERIFICATION.md`
   - `CHANGED_FILES.md`
   - `REMAINING_LIMITATIONS.md`
   - `AW06_V01_DATA_READINESS_CONTRACT.md`

---

## 2. Modified Backend Files

1. [`backend/api/routes/generation.py`](file:///C:/CT502H/thesis-cti/backend/api/routes/generation.py)
   - Registered 4 endpoints under `/api/v1/generation-runs/{generation_run_id}/`: `stage9-diagnostics`, `transformation-trace`, `conformance-evidence`, `rule-integrity`.
2. [`backend/api/routes/rules.py`](file:///C:/CT502H/thesis-cti/backend/api/routes/rules.py)
   - Registered 3 endpoints under `/api/v1/rules/{rule_id}/`: `transformation-trace`, `conformance-evidence`, `integrity-check`.
3. [`backend/api/routes/__init__.py`](file:///C:/CT502H/thesis-cti/backend/api/routes/__init__.py)
   - Router registration.
4. [`backend/detection_spec/detection_spec_validator.py`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py)
   - Added `self.last_applied_constraints` and `self.last_validation_telemetry` capturing `criterion_traces` (C1–C10) and `confidence_trace`.
5. [`backend/rule_generation/sigma_models.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_models.py)
   - Added optional prospective fields to `SigmaPredicateProvenance` (`spec_field`, `sigma_field`, `spec_operator`, `sigma_modifier`, `spec_value`, `sigma_value`) and `SigmaCompilationManifest` (`spec_sha256`, `yaml_sha256`, `condition_mapping`, `compiler_version`).
6. [`backend/rule_generation/sigma_compiler.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_compiler.py)
   - Populated granular predicate mappings, condition mappings, compiler version, and serialized YAML digests in manifest.
7. [`backend/application/services/generation_workflow_service.py`](file:///C:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py)
   - Updated Stage 9, Stage 10, Stage 11, and Stage 12 step metadata recording for prospective runs.

---

## 3. Untouched Files & Baselines (Frozen)

- **`data/app.db`**: SHA-256 strictly `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`.
- **`data/app44d_frozen/`**: All baseline files untouched.
- **`data/app44c_sup_baseline/`**: All policy and prompt freeze files untouched.
- **Frontend Codebase (`frontend/src/`)**: 100% untouched. No Phase 4 frontend components implemented in this milestone.
