# AW09-WP02A.4-B1-R1 — Response Provenance & Model Eligibility Report

- **Offline / Mocked Rejection:** Real `ChatCompletion` constructed offline without HTTP transport (`transport_dispatch_count=0`), `MagicMock` SDK responses, and `MockTransport` all remain `external_execution_verified=False`.
- **Transport Negative Controls:** `verify=False` (`INSECURE_TLS`), `follow_redirects=True` (`REDIRECTS_ENABLED`), `mounts` (`CUSTOM_MOUNT`), active proxy with `trust_env=True` (`PROXY_ROUTED`), mismatched `sdk_client._client` vs `http_client` (`MISMATCHED_CLIENT_TRANSPORT`), and `sdk_client.max_retries > 0` (`SDK_RETRIES_ENABLED`) all fail closed (`external_execution_verified=False`).
- **Model Eligibility Separation:** `requested_model` and `runtime_model` are stored separately; missing `runtime_model` or `model_mismatch=True` sets `scientific_cohort_eligible=False` even if transport was verified.
- **Stage 8 Persistence:** `GenerationWorkflowService` persists `tel.model_dump(mode="json")` into `GenerationStepRecord.step_metadata` without schema migrations or historical backfills.
