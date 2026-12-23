# LLM Generation Stability Experiment Summary

> **Scientific Statement:** The stability experiment evaluates the selected Gemini model under the fixed SigmaGen grounded context. Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration; variability was observed despite temperature=0.0.

## 1. Experimental Metadata & Setup

| Parameter | Value |
|---|---:|
| Experiment ID | `exp_stability_1794628452` |
| Execution Timestamp | `2026-11-14T04:02:07.755872+00:00` |
| Provider Mode | `EXTERNAL_LIVE_PROVIDER` |
| Provider Class | `GeminiProvider` |
| Model Identifier | `gemini-3.6-flash` |
| Sampling Setting | `temperature=0.0` |
| Structured Output Mode | `JSON-mode generation with local Pydantic schema validation` |
| Representative Tickets | 3 |
| Runs per Ticket | 5 |
| Total Attempted Calls | 15 |
| Successful Provider Calls | 9 |
| Failed API Calls | 6 |
| Schema-Valid Responses | 9 |
| Structured Output Failures | 0 |
| Successful Validator Executions | 9 |
| Validator Execution Failures | 0 |
| Provider Success Rate | 60.0% |
| Structured Output Success Rate | 100.0% |
| Validator Execution Success Rate | 100.0% |
| **Verification Pass Rate (Validator Evaluated)** | **11.1%** |

## 2. Stability Metrics by Ticket

| Ticket | Architecture | Runs | Verified | Pass Rate | Field Jaccard | ATT&CK Jaccard | Logsource Agreement | Condition Agreement |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `TICKET-LLM-001` | `KG_ASSISTED` | 5 | 0 | 0.0% | 1.000 | 1.000 | 40.0% | 30.0% |
| `TICKET-LIVE-E2E-002` | `KG_ASSISTED` | 5 | 1 | 25.0% | 1.000 | 1.000 | 50.0% | 100.0% |
| `TICKET-LIVE-E2E-003` | `KG_ASSISTED` | 5 | 0 | 0.0% | N/A | N/A | N/A | N/A |
| **Overall Mean (Evaluable Tickets)** | -- | **15** | **1** | **11.1%** | **1.000** | **1.000** | **45.0%** | **65.0%** |

*Note: Pairwise stability metrics (Field Jaccard, ATT&CK Jaccard, Log Source Agreement, Condition Agreement) are computed strictly across tickets with ≥ 2 successful generations (2 evaluable: `TICKET-LLM-001`, `TICKET-LIVE-E2E-002`; 1 excluded due to insufficient samples: `TICKET-LIVE-E2E-003`).*

## 3. Overall Status Distribution & Quality Gates

| Status | Count | Rate (%) | Description |
|---|---:|---:|---|
| `VERIFIED` | 1 | 6.7% | Passed DetectionSpecValidator grounding rules |
| `NEEDS_REVISION` | 8 | 53.3% | Requires revision according to validator rules |
| `REJECTED` | 0 | 0.0% | Rejected by DetectionSpecValidator |
| `VALIDATOR_EXECUTION_FAILED` | 0 | 0.0% | Schema-valid draft, but validator encountered unexpected execution exception |
| `STRUCTURED_OUTPUT_FAILED` | 0 | 0.0% | Malformed JSON or Pydantic draft schema validation failure |
| `GENERATION_FAILED` | 6 | 40.0% | Provider / network / timeout / HTTP API failure |

## 4. Validator Error Taxonomy Breakdown

| Category | Total Drafts Exhibiting Error | Description |
|---|---:|---|
| `LOG_SOURCE_GROUNDING` | 8 | Validator detected rule violation |
| `OPERATOR_VALIDITY` | 1 | Validator detected rule violation |

## 5. Latency and Token Usage Statistics

### Latency (ms)

- **all_attempt_latency** (All 15 attempts): {'mean': 31694.3, 'median': 29485.98, 'min': 610.28, 'max': 60852.78}
- **successful_generation_latency** (9 successful calls): {'mean': 28993.75, 'median': 21126.3, 'min': 12598.83, 'max': 58716.76}
- **failed_attempt_latency** (6 failed calls): {'mean': 35745.13, 'median': 45823.71, 'min': 610.28, 'max': 60852.78}

### Token Usage

- **input_tokens**: {'mean': 5980.33, 'median': 5783.0, 'min': 5783.0, 'max': 6227.0}
- **output_tokens**: {'mean': 877.78, 'median': 855.0, 'min': 732.0, 'max': 1098.0}
- **total_tokens**: {'mean': 9524.78, 'median': 9901.0, 'min': 8340.0, 'max': 10568.0}

## 6. Context Provenance & Architectures

- `TICKET-LLM-001` (KG_ASSISTED): `sha256:334b8e75380471836a052c231bc42e4c3ff47c632f418e7c00b3359cf02fe200`
- `TICKET-LIVE-E2E-002` (KG_ASSISTED): `sha256:5595a4c3b7ca72b13c93f9dde49cbd141f93e6123fc50dc80cf57bc2633c1e0e`
- `TICKET-LIVE-E2E-003` (KG_ASSISTED): `sha256:4b32f20b6d174030549d33d379d953dfcd462b3ee88d7674771b91c67d59a559`

## 7. Experimental Limitations

- Measures generation stability strictly under a fixed ticket and evidence context for the selected model and scope.
- Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration.
- Variability was observed despite temperature=0.0.
- Does not generalize to unconstrained prompting or arbitrary foundation models.
- A small sample size (e.g. 5 runs per ticket) provides an empirical snapshot of short-term variance but cannot guarantee absolute determinism.
- Validation pass rate measures conformance to DetectionSpecValidator rules; it does not measure arbitrary semantic truth outside authoritative telemetry.