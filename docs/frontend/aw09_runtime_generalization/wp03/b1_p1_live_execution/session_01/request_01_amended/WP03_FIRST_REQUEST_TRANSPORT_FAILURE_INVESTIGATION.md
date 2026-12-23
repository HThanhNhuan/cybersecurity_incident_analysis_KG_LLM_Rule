# AW09-WP03-B1-P1 — Transport Failure Root-Cause Investigation

**Stop Gate:** `AW09_WP03_TRANSPORT_DIAGNOSTIC_READY_FOR_REVIEW`
**New External LLM Invocations:** `0` | **New Reserved Attempts:** `0`
**Cumulative Reserved Attempts:** `1` | **Remaining Campaign Budget:** `31`
**Credential Accesses:** `0` | **Provider Connectivity Tests:** `0`
**DEFAULT_RUNTIME_PROJECTION:** `KG_V1` | **Historical Continuation Budget:** `1/5 USED`
**P03–P06:** `DEFERRED_NOT_AUTHORIZED` | **Further WP03 Live Execution:** `NOT_AUTHORIZED`

---

## 1. Actual Observed Evidence (D01)

From `campaign_ledger_snapshot.jsonl`, `WP03_B1_P1_PROVIDER_TELEMETRY.json`, `WP03_B1_P1_EFFECTIVE_REQUEST_CONFIG.json`, and `campaign_run_summary.json`:

- **Planned Request:** `REQ-R1-02-M3` (`case_id: "TKT-8841"`, `arm: "M3"`, `effective_max_completion_tokens: 2176`)
- **Reservation Count:** `1` (`DISPATCH_RESERVED`) | **Provider Invocation Count:** `1` (`sdk_invocation_count: 1`, `actual_external_dispatch_count: 1`, `transport_dispatch_count: 1`)
- **External Response Count:** `0` (`external_response_count: 0`, `transport_response_count: 0`, `http_response_received: false`, `http_status: NOT_AVAILABLE`)
- **Error Classification:** `PROVIDER_FAILURE` (`status: "TRANSPORT_ERROR"`, `error_type: "GroqServerError"`, `sanitized_error_code: "GROQ_SERVER_ERROR"`, `error_message: "Connection error."`)
- **Attempt Count & Retries:** `attempt_count: 1`, `retry_reasons: []` (0 retries)
- **Endpoint & Model:** `effective_endpoint: "https://api.groq.com/openai/v1"`, `requested_model: "openai/gpt-oss-20b"`, `runtime_model: NOT_AVAILABLE`, `prompt_tokens / completion_tokens / total_tokens: NOT_AVAILABLE`
- **Timing:** `elapsed_ms: 289`, `latency_ms: 859`

### Scientific Outcome Reconciliation (D04)
- **Execution Outcome:** `PROVIDER_FAILURE` | **Operational Classification:** `TRANSPORT_ERROR`
- **Scientific Response:** `NOT_AVAILABLE` | **Level 1 Raw Proposal:** `NOT_EVALUATED` | **Level 2 Verified Output:** `NOT_EVALUATED` | **Replay Effectiveness:** `NOT_EVALUATED` | **Pair Completeness:** `INCOMPLETE`
- Zero scientific quality penalty assigned; consumed reservation (`REQ-R1-02-M3`) remains preserved (`31` remaining budget).

---

## 2. Exception Chain & Persistence Trace (D02)

- In `backend/detection_spec/groq_provider.py` (line 1801), `openai.APIConnectionError` (alongside `InternalServerError` / `APIStatusError`) is caught as `se`.
- Line 1805 sets `clean_msg = self._sanitize(str(se))` (`"Connection error."`), and lines 1826–1840 raise `GroqServerError(clean_msg, error_code="GROQ_SERVER_ERROR", telemetry=...) from se`.
- While `GroqServerError` preserves `se` via `__cause__` in memory, `scripts/run_wp03_live_campaign.py` only persists `exc.__class__.__name__` (`"GroqServerError"`) and `str(exc)` (`"Connection error."`) in `campaign_ledger.jsonl`, discarding `exc.__cause__` (`openai.APIConnectionError`) and `exc.__cause__.__cause__` (`httpx` / `httpcore` / socket/TLS exception).
- Therefore, the exact underlying socket/TLS/DNS exception from this `289 ms` attempt was **not persisted**: `ROOT_CAUSE_NOT_ESTABLISHED` from logs alone.

---

## 3. Offline Environment Inspection & Most Likely Cause (D03)

- **Python / SDK:** `C:\CT502H\thesis-cti\.venv\Scripts\python.exe` (`Python 3.11.9`), `openai 3.31.0`, `httpx 0.28.1`, `httpcore 1.0.9`.
- **TLS / CA Paths:** `certifi` (`C:\CT502H\thesis-cti\.venv\Lib\site-packages\certifi\cacert.pem`); `ssl.get_default_verify_paths().cafile` points to `C:\Users\Legion\AppData\Local\Temp\proxy_cert_1502676173.pem`.
- **Proxy / CA Environment Variables (boolean presence only):** `HTTP_PROXY=True`, `HTTPS_PROXY=True`, `http_proxy=True`, `https_proxy=True`, `SSL_CERT_FILE=True`, `REQUESTS_CA_BUNDLE=True`, `CURL_CA_BUNDLE=True` (`ALL_PROXY=False`, `NO_PROXY=False`).
- **Effective `GroqProvider` HTTP Client (`groq_provider.py` lines 820–834):** `httpx.HTTPTransport(verify=True)` wrapped in `httpx.Client(..., timeout=45.0, trust_env=False, follow_redirects=False)`, matching telemetry `trust_env_enabled: false`, `proxy_detected: false`, `effective_transport_mode: "DIRECT_VENDOR_TLS"`.
- **Most Likely Cause (High Confidence, ~85%):** The execution environment has an active outbound HTTPS proxy (`HTTPS_PROXY` + `proxy_cert_*.pem` CA bundle), while `GroqProvider` explicitly sets `trust_env=False`, bypassing `HTTPS_PROXY` and attempting a direct TCP/TLS connection to `api.groq.com:443` which fails within `289 ms` (egress blocked/refused in proxied/sandboxed environment).
- **Unresolved Uncertainties:** Without persisted `exc.__cause__`, a transient local DNS failure, local firewall block on `.venv\Scripts\python.exe`, or brief upstream edge refusal cannot be 100% ruled out.
- **Comparison with Historical `P01`:** `P01_END_TO_END_VERIFICATION.json` (`http_status: 200` on `https://api.groq.com/openai/v1`) ran before `trust_env_enabled` / `effective_transport_mode` telemetry was added (`None`) and in an environment without the current `proxy_cert_*.pem` / egress-proxy constraint.

---

## 4. Minimal Recommended Corrective Action & User Diagnostics

1. **User-Side Network Diagnostics (Required before any future live attempt):** Confirm on the host machine whether `api.groq.com:443` requires the configured `HTTPS_PROXY` (and its `SSL_CERT_FILE` CA) or whether direct egress is permitted outside the sandboxed/proxied shell.
2. **Minimal Diagnostic Logging Enhancement (If approved later):** In `scripts/run_wp03_live_campaign.py` (`PROVIDER_FAILURE` handler), log sanitized `cause_chain` (`[type(e).__name__, str(e)]` for `__cause__`) so any future transport error retains the exact `httpx`/`httpcore` cause without exposing headers or keys.
3. **Artifact & State Integrity Confirmation:** Read-only investigation only; zero scientific artifacts, manifests, authorizations, or canonical WAL ledger records were modified.
