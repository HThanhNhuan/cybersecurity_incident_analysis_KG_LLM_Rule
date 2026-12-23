# AW09 — Local GPT-OSS 20B Feasibility Acceptance & Offline Paired Campaign Preparation

**Local Campaign ID:** `WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1`
**Local Authorization:** `NOT_GRANTED` (fail-closed pending; `dry-run` default)
**Groq WP03 State:** Unchanged (`3` consumed reservations, `29` remaining budget; low-reasoning amendment suspended)
**Default Runtime Projection:** `KG_V1` | **Historical Continuation Budget:** `1/5 USED` | **P03–P06:** `DEFERRED_NOT_AUTHORIZED`

---

## 1. Reconciled Local Feasibility Evidence (`REQ-R1-09-M3` / `TICKET-LLM-001` / `M3`)

- **Preserved Source Artifacts & SHA-256 Hashes (`docs/frontend/aw09_runtime_generalization/wp03/local_gptoss_feasibility/run_output/`):**
  - `local_feasibility_result.json` (`6,311` bytes): `76e005d333ce9df3b542815b4f601476427acb61f183a1a1b1adf2030b9b6c63`
  - `raw_model_content.json` (`1,232` bytes): `02e5e7bc73936e7fd656afb6b81d151f1c08e0688945f2fd25c29584a6f30bda`
  - `raw_ollama_http_response.json` (`13,077` bytes): `361e8667ae689644e4866df1ed94cf823228abd267a8ba76e2920232d601a298`
- **Observed Runtime Telemetry:** `http_status: 200`, `model: gpt-oss:20b`, `digest: f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `quantization_level: MXFP4`, `runner: llamacpp`, `size_vram: 0`, `context_length: 16384`, `num_predict: 8192`, `prompt_eval_count: 4314`, `eval_count: 3323`, `done: true`, `done_reason: "stop"`, `generation_tokens_per_second: 8.5757`, `total_duration: 491.1319229s`, `wall_clock_seconds: 491.346s`.

## 2. Scientific Outcome Classification (9 Dimensions)

- **Provider Execution:** `SUCCEEDED` (`HTTP 200`, `done_reason: "stop"`)
- **JSON Parsing:** `PASSED`
- **Full Draft-Schema Validation:** `PASSED` (`LLMDetectionSpecificationDraft`)
- **Raw Candidate Availability:** `AVAILABLE` (`DetectionSpecification` draft preserved)
- **Identity Binding:** `PASS`
- **Evidence Consistency:** `FAILED` (missing top-level `evidence_ids`: `90e61e9a-f240-53ad-82e7-21f7e5e12ebe`, `c396e495-5e0a-5d68-b1bb-80c318f758e0`)
- **Semantic Verification:** `REJECTED` (`VERIFICATION_REJECTED`, `condition_validation: valid=True`)
- **Compilation:** `NOT_INVOKED` (`compiler_invoked: false`)
- **Replay Effectiveness:** `NOT_EVALUATED`

### Observed Verification Violations (Distinguishing LLM vs Input Grounding)
- **LLM Output Deficiencies:** (1) Incompatible telemetry field `'command'` with category `'process'` (`INCOMPATIBLE_SCHEMA` on `sel_1`, `sel_2`); (2) missing top-level `evidence_ids` relative to component citations; (3) structured `attack_techniques` omitted (`[]`) despite `T1059.001` in `rationale`.
- **Insufficient Authoritative Input Grounding:** (4) Missing authoritative `required_fields` in `detection_context`; (5) missing authoritative log-source context in evidence bundle.

## 3. Separate Offline Local Paired Campaign (`WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1`)

- **Manifest (`WP03_LOCAL_CAMPAIGN_MANIFEST.json`):** Canonical SHA-256 `77492e6c2ac0be0f9e9413bbf62e41e231bbfce2cf4dd7b051d9b430da3bb6c8` (raw `467822ac725e66a3c5003be3946081eb23d2d62093bccb23fafd796a26b3b800`), `32` fresh local IDs (`LOC-01-M3`..`LOC-16-M2`) linked to the `32` frozen source requests, `16` complete pairs.
- **Context-Fit Limitation:** Under `tiktoken:cl100k_base` approximation (`max_combined_ctx = 14,309 <= 16,384`), all 32 requests fit `num_ctx=16384` with `num_predict=8192`; exact `gpt-oss:20b` tokenizer may differ slightly (`4,314` observed vs `4,209` `cl100k_base` on `REQ-R1-09-M3`).
- **Runner (`scripts/run_wp03_local_campaign.py`) & Focused Tests (`tests/unit/test_wp03_local_campaign.py`):** **`2 passed in 23.67s`** (CLI dry-run `32` requests/`0` dispatches, pending auth fail-closed, digest mismatch block, `TOKEN_EXHAUSTION` classification, and resume without duplicate dispatch).
