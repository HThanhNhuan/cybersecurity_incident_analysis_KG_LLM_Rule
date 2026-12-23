# AW09 — Local Paired Campaign Final Scientific Readiness Report: KG & LLM Contribution

**Stop Gate:** `AW09_LOCAL_KG_LLM_SCIENTIFIC_EXECUTION_READY`  
**Campaign ID:** `WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1`  
**Manifest Canonical SHA-256:** `77492e6c2ac0be0f9e9413bbf62e41e231bbfce2cf4dd7b051d9b430da3bb6c8`  
**Manifest Raw SHA-256:** `467822ac725e66a3c5003be3946081eb23d2d62093bccb23fafd796a26b3b800`

## 1. Execution & Budget State (Unchanged)

- **Existing local feasibility observations:** `1` (`REQ-R1-09-M3` / `TICKET-LLM-001`)
- **New local inference dispatches:** `0`
- **Campaign execution authorization:** `NOT_GRANTED` (`authorization_record.local.pending.json`)
- **New Groq dispatches:** `0`
- **Groq remaining budget:** `29`
- **Production provider integration:** `NOT_IMPLEMENTED`

## 2. KG & Grounding Readiness Audit (All 32 Frozen Requests)

Source artifacts:
- `docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_32_REQUEST_GROUNDING_AUDIT.json`
- `docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_16_PAIR_CONTEXT_AND_KG_SUMMARY.json`

Key verified findings:
- **Grounding scope (`required_fields` & `required_log_sources`):**
  - `all_32_requests_have_empty_required_fields: true`
  - `all_32_requests_have_empty_required_log_sources: true`
  - Verified against `backend/detection_spec/integrated_pipeline_a55.py` (`build_evidence_bundle`): `req_ls` and `req_fields` are populated only from `grounding_result["typed_support_records"]` (`LOGSOURCE`), `canonical_support_keys` (`DETECTION_FIELD`), and `predicate_validations` (`atomic_predicates`), which are empty for the MITRE/reference-chunk frozen `evidence_catalog_cache.json`.
- **16-pair context-difference stratification:**
  - **4 identical-context pairs** (`TKT-8838`, `TICKET-LIVE-NET-001`, `TICKET-LIVE-NEG-001`, `TICKET-LIVE-NEG-002`): all originate from `NO_GRAPH_EVIDENCE_OR_RELATIONS_DISCOVERED_BY_BEHAVIORAL_LINKER` (`kg_excl: 0`, `ser_kg_excl: 0`, `ser_rel: 0`, `m2_admitted == m3_admitted`).
  - **12 changed-context pairs:**
    - **5 pairs serialize KG-exclusive evidence + graph relations (`2`–`8`):** `TKT-8841` (`1`), `TKT-8840` (`1`), `TKT-8839` (`2`), `TICKET-ST2-002` (`1`), `TICKET-RC1-GEN-001` (`1`).
    - **7 pairs add graph relations only:** `TKT-8837` (`3`), `TICKET-LLM-001` (`4`), `TICKET-LIVE-E2E-001` (`3`), `TICKET-LIVE-E2E-002` (`7`), `TICKET-LIVE-E2E-003` (`7`), `TICKET-LIVE-E2E-004` (`4`), `TICKET-DEMO-FINAL-001` (`1`).
- **Exposure reconciliation:** Intervening WP03 exposure occurred on `TKT-8841` (Groq `TRANSPORT_ERROR` + `HTTP 400`), `TKT-8840` (Groq `HTTP 200` `length`), and `TICKET-LLM-001` (local feasibility `HTTP 200` `VERIFICATION_REJECTED`). Original partition labels (`5` Partition A, `11` Partition B) are preserved unchanged.

## 3. Runner Hardening & Offline Verification (`scripts/run_wp03_local_campaign.py`)

Applied and verified minimal corrections:
1. **Generation termination gate:** Enforces `http_status == 200`, `done is True`, and `done_reason != "length"` prior to A5.5 verification/compilation; on `done_reason == "length"` or `not done`, parses `raw_detection_spec_candidate` via `_try_parse_raw_candidate`, classifies `TOKEN_EXHAUSTION`, sets `verification_result: None`, `verified_system_output: None`, and `compiler_invoked: False`.
2. **Raw evidence preservation:** Persists `raw_ollama_http_response.json` before `json.loads`; separates provider failures (`TIMEOUT`, `TRANSPORT_ERROR`, `PROVIDER_HTTP_ERROR`, `MALFORMED_RESPONSE`) from postprocessing/artifact persistence errors (`POSTPROCESSING_ERROR`, `ARTIFACT_PERSISTENCE_ERROR`).
3. **Preflight integrity before `DISPATCH_RESERVED`:** Verifies loopback endpoint (`_verify_loopback_endpoint`), schema identity (`LLMDetectionSpecificationDraft.model_json_schema()`), source request canonical/prompt/input hashes, `FrozenRequestContextResolver.resolve_and_verify`, and pinned local model digest (`verify_local_model_digest` via `/api/tags`) before writing `DISPATCH_RESERVED`.
4. **Runtime telemetry:** Captures `prompt_tokens`, `generated_tokens`, `load_duration_ns`, `prompt_evaluation_duration_ns`, `generation_duration_ns`, `total_duration_ns`, `generation_tokens_per_second`, `observed_context_allocation`, `observed_vram_allocation`, `quantization`, `runner`, `model_digest`, and `effective_decoding_config` (`"NOT_AVAILABLE"` for unexposed `temperature`/`reasoning_effort`).

**Offline Test Suite Verification (`tests/unit/test_wp03_local_campaign.py`):**
- Command: `$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe -m pytest tests/unit/test_wp03_local_campaign.py -v`
- Result: **8 passed in 28.67s** (`0` failed, `0` skipped) covering dry-run CLI, pending-auth block, mocked accepted verification (`VERIFIED_AND_COMPILED`), real A5.5 `VERIFICATION_REJECTED`, `TOKEN_EXHAUSTION` (`done_reason="length"`), malformed HTTP & invalid model JSON preservation, `TIMEOUT` classification, source-hash & model-digest preflight blocks before reservation, resume without duplicate dispatch, raw artifact preservation, and `build_local_pair_evaluation_packet`.

## 4. Blinded Scoring & KG Diagnostic Separation (`scripts/score_wp03_blind_eval.py`)

`build_local_pair_evaluation_packet(case_id, m2_outcome, m3_outcome, *, kg_exclusive_evidence_ids=None, evidence_content=None, private_key_dir=None)` produces:
- `blinded_scoring_packet`: strips arm-identifying keys recursively via `create_blinded_scoring_packet` and writes unblinding keys only if `private_key_dir` is provided.
- `kg_diagnostic_metrics_separate_from_primary_score`: tracks `kg_exclusive_serialized_count`, `kg_exclusive_cited_by_raw_candidate`, `kg_exclusive_accepted_by_verification`, and `kg_exclusive_relevant_by_adjudication` (`"NOT_AVAILABLE"` pre-adjudication), using `"N/A"` when `kg_exclusive_evidence_ids` is empty.

## 5. Exact Manual PowerShell Command (First Two Complete Pairs, 4 Requests)

Once an authorized record file (with `"live_authorization": "GRANTED"`, `approved_request_ids` containing `["LOC-01-M3", "LOC-01-M2", "LOC-02-M2", "LOC-02-M3"]`, `total_authorized_cap: 4`, and a valid `authorization_timestamp`) is explicitly created by the researcher, execute:

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_local_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/live_run `
  --mode live `
  --authorize-local `
  --authorization-manifest-sha256 77492e6c2ac0be0f9e9413bbf62e41e231bbfce2cf4dd7b051d9b430da3bb6c8 `
  --authorization-file docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/authorization_record.local.granted.json `
  --session-max-dispatches 4
```

## 6. Documented Blockers & Scientific Limitations

1. **Level 2 A5.5 Verification Scope Limitation:** Because all 32 frozen requests have `required_fields: []` and `required_log_sources: []` in the frozen catalog/grounding bundle, valid local JSON drafts are expected to fail Level 2 semantic verification (`VERIFICATION_REJECTED`) under the frozen verifier unless structured telemetry predicates are present. Level 1 raw `DetectionSpecification` proposals, ATT&CK technique mappings, and KG-exclusive evidence citations remain observable.
2. **Manual Execution Authorization Gate:** `authorization_record.local.pending.json` remains `NOT_GRANTED`; live execution requires explicit researcher authorization.
