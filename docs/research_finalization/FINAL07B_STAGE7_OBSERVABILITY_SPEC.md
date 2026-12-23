# FINAL07B — Stage 7 Diagnostic Observability Specification (P3)

## 1. Adapter Diagnostics (`e2_adapter.py`)
`adapt_application_to_e2_inputs()` returns `adapter_diagnostics`:
- `st1_extracted_count`: count of ST-1 `observables`
- `structured_telemetry_fields`: dict of key-value telemetry parsed from `raw_content`
- `authorized_observed_count`: count of authorized `observed_records` handed to E2
- `retained_observables`: list of promoted or deduplicated ST-1 observables with `evidence_id`, `source_ref`, `observable_type`, `value`, `role`, `mapped_fields`, `disposition`
- `non_authorized_observables`: list of rejected observables with `source_ref`, `observable_type`, `value`, `role`, `category`, `reason`
- `dropped_observables`: full list of non-promoted observables (including `ALREADY_COVERED`)
- `field_conflicts`: list of conflicts where structured telemetry or first authorized value was retained

## 2. Pipeline Stage 7 Diagnostics (`e2_pipeline.py`)
`run_retained_e2_pipeline(..., adapter_diagnostics=None)` builds `stage7_diagnostics`:
- `adapter_diagnostics`
- `observed_records_count`
- `reference_records_count`
- `reference_origin_counts` (keyed by `retrieval_origin`)
- `canonical_candidates_count`
- `requirements_count`
- `requirement_support_summary` (`requirement_id`, `role`, `support_classification`, `candidate_aliases`)
- `feasibility_status`
- `deterministic_feasible`
- `abstention_causes`

## 3. Persistence & Read-Only Exposure
- Persisted prospectively in `requirements.json`, `manifest.json`, and `GenerationStepRecord` (`CONTEXT_BUILT`, `step_order=7`) `step_metadata["stage7_diagnostics"]`.
- Exposed prospectively via `artifact_resolver.py` (`load_verified_e2_investigation_artifacts`) as `stage7_diagnostics`.
- Historical runs (`Run 001–003`, `Schtasks`, `Startup Folder`) remain unmodified; missing `stage7_diagnostics` on historical artifacts returns `None` without fabrication.
