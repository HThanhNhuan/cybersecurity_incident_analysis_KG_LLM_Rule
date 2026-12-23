# WP03 Local Paired Campaign — Final Integrity Report

**Campaign ID:** `WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1`  
**Manifest Canonical SHA-256:** `77492e6c2ac0be0f9e9413bbf62e41e231bbfce2cf4dd7b051d9b430da3bb6c8`  
**Manifest Raw SHA-256:** `467822ac725e66a3c5003be3946081eb23d2d62093bccb23fafd796a26b3b800`  
**Task 1 Acceptance Gate:** `PASS`

## 1. Ledger & Artifact Reconciliation

- **Total Requests / Incident Pairs:** `32` requests across `16` paired incidents (`M2` vs `M3`).
- **Canonical Ledger (`campaign_ledger.jsonl`):** `96` events total (`32` `DISPATCH_RESERVED`, `32` `RAW_RESPONSE_CAPTURED`, `32` `FINAL_OUTCOME`), `0` `PROVIDER_FAILURE`, `0` `POSTPROCESSING_FAILURE`, `0` uncertain interrupted attempts.
- **Authorization Fingerprints Verified:**
  - Session 01 (`authorization_record.local.granted.json`, cap `4`): `7153162d8b542555b583e4eebfb4e4eea6fd3f245da827dd577893fc58e176fe` — `4` requests (`LOC-01-M3`, `LOC-01-M2`, `LOC-02-M2`, `LOC-02-M3`).
  - Session 02 (`authorization_record.local.session02.granted.json`, cumulative cap `32`): `3a71cebca7ab255a4689ab949e5c459c38d6bcb6fac3b4a55b2ba19bd25462c2` — `28` requests (`LOC-03-*` through `LOC-16-*`).
- **Source & Raw Artifact Integrity:** All `32/32` source request canonical SHA-256 hashes match `WP03_LOCAL_CAMPAIGN_MANIFEST.json`, and all `32/32` request output directories contain `raw_ollama_http_response.json`, `raw_provider_response.json`, and `final_outcome.json`.
- **Groq & Frozen State Preservation:** `0` new Groq dispatches (`29` remaining Groq budget; `3` historical Groq reservations preserved unchanged); `0` modifications to frozen prompts, contexts, schema, KG, verifier, or scoring definitions.

## 2. Independently Reproduced Outcome Distribution

| Metric | Count (out of 32) | Notes |
| --- | --- | --- |
| HTTP 200 | 32 | All 32 dispatches succeeded at transport/HTTP layer |
| `done = true`, `done_reason = "stop"` | 32 | `0` token exhaustions (`length`) |
| `VERIFICATION_REJECTED` | 31 | Valid JSON draft candidates rejected by frozen A5.5 verifier |
| `MODEL_ABSTENTION` | 1 | `LOC-13-M3` (`TICKET-LIVE-E2E-003` M3) emitted `selection_conditions: []` |
| `identity_binding_ok = true` | 31 | `False` only on `LOC-13-M3` (verifier not invoked on abstention) |
| `condition_validation.valid = true` | 31 | `None` on `LOC-13-M3` |
| `compiler_invoked = true` | 0 | `0/32` compiled to Sigma YAML |
| `replay_effectiveness = "NOT_EVALUATED"` | 32 | Replay not executed |

## 3. Runtime Telemetry Summary (`gpt-oss:20b`, MXFP4, CPU)

| Telemetry Field | Min | Median | Mean | Max | Total |
| --- | --- | --- | --- | --- | --- |
| `prompt_tokens` | 2097 | 3925.5 | 3733.34 | 4756 | — |
| `generated_tokens` | 1432 | 2788.5 | 3022.25 | 5442 | — |
| `wall_clock_seconds` | 143.187 | 370.56 | 394.93 | 723.148 | 12637.76 (~3.51 h) |
| `generation_tokens_per_second` | 8.4324 | 8.97 | 9.03 | 10.2735 | — |

Per-request metrics are recorded in [WP03_LOCAL_REQUEST_METRICS.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_REQUEST_METRICS.csv).
