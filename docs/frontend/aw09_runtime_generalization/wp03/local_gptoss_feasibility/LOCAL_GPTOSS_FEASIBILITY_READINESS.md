# AW09 — Local Ollama GPT-OSS 20B Full DetectionSpecification Feasibility Readiness

**Stop Gate:** `AW09_LOCAL_GPTOSS_FULL_SCHEMA_FEASIBILITY_READY`
**Local Inference Requests Executed by Antigravity:** `0`
**New Groq Dispatches:** `0` | **New Groq Reservations:** `0` | **Remaining Groq Budget:** `29`
**Scientific Architecture:** `FROZEN` | **Production Provider Configuration:** `UNCHANGED`
**Local Provider Integration:** `NOT_IMPLEMENTED`

---

## 1. Selected Previously Exposed Feasibility Request

- **Planned Request ID:** `REQ-R1-09-M3`
- **Incident ID:** `TICKET-LLM-001` (`Partition B — RETROSPECTIVE_REEVALUATION_ELIGIBLE`, previously exposed pilot incident; no untouched evaluation incident used)
- **Arm:** `M3`
- **Canonical Request SHA-256:** `a050497deb7717c62a2664912c0b8df4f20bac631601eb15f391bd20b4ad91f0`
- **Context SHA-256:** `efc09af9412d459ebe04592c54fa679731d90f65e8ff070d6ac0749a31a98ad2`
- **Prompt SHA-256:** `e02830d1bc6243321e51cc6d3a31d3a128a3ed79e38d2b075b53ec58b4bea4a1`
- **Response Schema (`LLMDetectionSpecificationDraft.schema.json`) SHA-256:** `a4779adedd4fcd024ef0b8732f466cfd94a5a5ce0699e412252f4b92f2c84ec6`

## 2. Context & Schema Compatibility Verification

- **Prompt Input Estimate (`tiktoken:cl100k_base`):** `4,209` tokens
- **Compact `LLMDetectionSpecificationDraft` Schema Tokens:** `1,445` tokens
- **Requested `num_predict`:** `8,192` tokens
- **Combined Maximum (`4,209 + 1,445 + 8,192`):** `13,846` tokens (`2,538` tokens headroom below `num_ctx: 16384`; no truncation required).
- **Ollama `/api/chat` Compatibility:** Native `/api/chat` supports `format` as a full JSON Schema object (including `$defs` and `$ref`) translated to GBNF grammar by `llama.cpp`.

## 3. Requested Local Runtime Configuration

- **Endpoint:** `http://127.0.0.1:11434/api/chat` (`trust_env=False`, loopback only)
- **Model:** `gpt-oss:20b`
- **Stream:** `false`
- **Format:** `LLMDetectionSpecificationDraft.model_json_schema()`
- **Options:** `{"num_gpu": 0, "num_ctx": 16384, "num_predict": 8192}`
- **Timeout:** `1800` seconds | **Retries:** `0` | **Fallback:** `false` | **Repair:** `false`

## 4. Exact One-Line Windows PowerShell Execution Command (Manual Researcher Execution Only)

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp03/local_gptoss_feasibility/run_local_gptoss_feasibility.py
```

## 5. Acceptance Criteria

- Local `gpt-oss:20b` inference completes without token exhaustion (`done_reason: "stop"`), input is not truncated, raw output is valid JSON, and raw output validates against `LLMDetectionSpecificationDraft` (`DetectionSpecification`). Verification rejection is recorded as a scientific observation; `replay_effectiveness` remains `NOT_EVALUATED`.
