# Scientific Eligibility Boundary Review

## 1. Two Distinct Eligibility Layers Observed
1. **Provider Telemetry (`groq_provider.py` L1094, L1154; `provider_telemetry.py` L49, L1416, L1573–1578):**
   - Reports `scientific_eligibility = "ELIGIBLE_EXTERNAL_VERIFIED"` and `provider_telemetry_scientific_cohort_eligible = true` because the **single Groq invocation** satisfied direct TLS transport, official endpoint, and runtime model identity invariants.
2. **Diagnostic Runner Scope (`run_p01_strict_schema_v3.py`):**
   - Enforces `evidence_scope = "INTEGRATION_DIAGNOSTIC_ONLY"` and `scientific_cohort_eligible = false` unconditionally, regardless of provider-level telemetry.

## 2. Source Inspection of Consumers
- `backend/application/research_trace/trace_builder.py` (L393, L436, L497) and `trace_models.py` (L206) project `scientific_eligibility` onto `ResearchTrace` telemetry for auditability only.
- **Result:** No backend consumer or experiment runner automatically promotes an `INTEGRATION_DIAGNOSTIC_ONLY` run into a registered scientific cohort solely from `ELIGIBLE_EXTERNAL_VERIFIED`.
