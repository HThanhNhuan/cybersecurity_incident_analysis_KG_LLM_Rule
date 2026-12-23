# AW09-WP02A.4-B1 — Effective Transport & External Provenance Contract

**Module:** `backend/detection_spec/provider_telemetry.py` (`assess_groq_transport_origin`, `_inspect_httpx_effective_transport`, `_check_groq_response_provenance`, `ProviderExecutionTelemetry`)

## 1. Direct TLS Pilot Transport Defaults

`GroqProvider._build_clients()` constructs an explicit direct TLS `httpx.Client`:
- `trust_env=False` (prevents silent routing through `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`)
- `follow_redirects=False` (prevents silent cross-origin redirects)
- `verify=True` (enforces TLS certificate verification)
- `max_retries=0` on `openai.OpenAI(...)` (prevents hidden SDK retries)

## 2. Effective Transport Inspection (`_inspect_httpx_effective_transport`)

The provenance layer inspects the actual `httpx.Client` bound to the request URL rather than trusting `HTTPTransport` class identity, configured `base_url`, or response shapes alone:
- `effective_transport_mode`: `DIRECT_VENDOR_TLS` | `PROXY_ROUTED` | `CUSTOM_MOUNT` | `INSECURE_TLS` | `REDIRECTS_ENABLED` | `MOCKED_TRANSPORT` | `NONE_PRE_DISPATCH`.
- `proxy_detected`, `custom_mount_detected`, `redirects_enabled`, `tls_verify_enabled`, `trust_env_enabled` are all recorded on `ProviderExecutionTelemetry`.
- `ProviderExecutionTelemetry._enforce_verified_external_invariant()` fails closed (`external_execution_verified = False`) whenever any of `proxy_detected`, `custom_mount_detected`, `redirects_enabled`, `tls_verify_enabled == False`, or non-`DIRECT_VENDOR_TLS` mode is observed.

## 3. Model Separation & Cohort Eligibility

- `requested_model` and `runtime_model` are stored independently (never overwritten).
- `model_mismatch = (requested_model.strip() != runtime_model.strip())` when both are non-empty.
- `scientific_cohort_eligible = (scientific_eligibility == "ELIGIBLE_EXTERNAL_VERIFIED" and external_execution_verified is True and model_mismatch is False)`.
- All mocked, loopback, controlled, and synthetic offline executions retain `external_execution_verified = False`.
