# FINAL07B-R1 — Diagnostic Contract Verification (B-R1-F)

## 1. End-to-End Diagnostic Chain Verified
1. **Application Adapter** (`e2_adapter.py`): `adapt_application_to_e2_inputs()` returns `adapter_diagnostics` with `observable_decisions`, `retained_observables`, `non_authorized_observables`, `dropped_observables`, `field_conflicts`, `platform_grounding`, and `logsource_grounding`.
2. **E2 Pipeline** (`e2_pipeline.py`): `run_retained_e2_pipeline()` accepts `adapter_diagnostics` and serializes `stage7_diagnostics` into `requirements.json`, `manifest.json`, and `E2PipelineOutcome.stage7_diagnostics`.
3. **Workflow & Step Persistence** (`generation_workflow_service.py`): passes `adapted.get("adapter_diagnostics")` and persists `step7.step_metadata["stage7_diagnostics"]` on `CONTEXT_BUILT`.
4. **Artifact Resolver & API Route** (`artifact_resolver.py`, `backend/api/routes/generation.py`): `load_e2_investigation_bundle()` exposes `stage7_diagnostics` from `requirements.json` / `manifest.json`, and `get_e2_investigation()` returns it directly in the JSON payload (with `ctx_meta` fallback) without Pydantic stripping.

## 2. Integrity & Historical Separation
- `test_b_r1_f_requirements_sha256_and_api_stage7_diagnostics_contract` verified that the SHA-256 of serialized `requirements.json` matches `manifest.json["artifacts"]["requirements"]["sha256"]` and that `get_e2_investigation()` exposes `stage7_diagnostics`.
- Historical runs (`Run 001–003`, `Schtasks`, `Startup Folder`) remain unmodified; missing `stage7_diagnostics` yields `None` rather than fabricated zero counts.
