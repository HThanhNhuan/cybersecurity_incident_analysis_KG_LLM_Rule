# AW09-WP02A.4-B1-R1 — Actual Transport Accounting Implementation Report

## 1. Boundary Milestones (`ProviderExecutionTelemetry` & `GroqProvider`)

1. **Prepared Invocation:** `invocation_id` (UUID4) and `request_fingerprint_sha256` computed before SDK entry.
2. **SDK Invocation (`sdk_invocation_count`):** Incremented when `sdk_client.chat.completions.create(...)` is called.
3. **Budget Reservation (`budget_reservation_count`):** `SharedPilotBudgetGuard.reserve_dispatch(...)` executes inside the `httpx.Client` `"request"` hook at the effective HTTP transport boundary.
4. **Actual Transport Dispatch (`transport_dispatch_count`):** Incremented only inside `_on_http_request` when `tx.genuine_transport_dispatched` is `True` (genuine `httpx.HTTPTransport` / `httpx2.HTTPTransport`, never `MockTransport` or `MagicMock`).
5. **Official Vendor Dispatch (`actual_external_dispatch_count`):** Incremented inside `_on_http_request` only when `tx.official_vendor_dispatch` is `True` (`https://api.groq.com/openai/v1` + `DIRECT_VENDOR_TLS`).
6. **HTTP Response Received (`http_response_received`, `transport_response_count`):** Recorded inside `_on_http_response`.
7. **Parsed Response (`parsed_response_ok`):** Set `True` only after `LLMDetectionSpecificationDraft.model_validate(...)` succeeds.
8. **Verified External Execution (`external_execution_verified`):** `True` only when ALL transport, endpoint, TLS, redirect, proxy, response corroboration, and parsing invariants hold.
9. **Scientific Cohort Eligibility (`scientific_cohort_eligible`):** `True` only when `external_execution_verified` is `True`, `runtime_model` is non-empty, and `model_mismatch is False`.
