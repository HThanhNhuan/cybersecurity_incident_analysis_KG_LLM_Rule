# SIGMAGEN — Gate 3 Single-Case Live LLM Authorization Checkpoint (`PUB05`)

**Status:** `GATE3_SINGLE_PAIR_LIVE_AUTHORIZATION_READY`  
**Live Inference Executed:** `0` requests (dry-run only; awaiting explicit researcher authorization)

---

## 1. Exact Model Configuration & Digest

- **Provider:** `ollama_local` (`http://127.0.0.1:11434/api/chat`)
- **Model:** `gpt-oss:20b` (`20.9B` parameters, `MXFP4` quantization, native context length `131072`)
- **Pinned Digest:** `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe` (`ollama list` short ID `f38aa0c53da5`)
- **Runtime Settings:** `num_gpu=0`, `num_ctx=16384`, `num_predict=8192`, `http_timeout_seconds=1800.0`, `max_planned_requests=2`, `retries=0`, `fallback=False`, `automatic_repair=False`, structured JSON schema `Gate3LLMSelectionOutput.model_json_schema()`.

---

## 2. Actual Serialized Prompts & Token Estimates (`tiktoken:cl100k_base`)

| Arm | Prompt File | Prompt SHA-256 | Input Tokens (Sys + User + Schema) | `num_ctx` / `num_predict` | Remaining for Gen | `budget_safe` |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: |
| **M2** (No KG) | [GATE3_M2_PROMPT.txt](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live/GATE3_M2_PROMPT.txt) | `823922b50d19110fa30ccf1d99e9b635bb67f3e0fb22aeda971000dd3dda91b8` | `7,763` (`84 + 7,193 + 486`) | `16,384 / 8,192` | `8,621` | `true` |
| **M3** (With KG) | [GATE3_M3_PROMPT.txt](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live/GATE3_M3_PROMPT.txt) | `9dc37c1d537e6d1d4cc25aa19f1c5033e7c776efc393f60935f659767f69e462` | `5,856` (`84 + 5,286 + 486`) | `16,384 / 8,192` | `10,528` | `true` |

---

## 3. Candidate Registry Summary ([GATE3_CANDIDATE_REGISTRY_SUMMARY.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live/GATE3_CANDIDATE_REGISTRY_SUMMARY.json))

- **M2:** `46` candidate records (`6` unique normalized predicates, `0` unverified semantic candidates).
- **M3:** `33` candidate records (`6` unique normalized predicates, `0` unverified semantic candidates), plus `1` native KG graph path (`strategy:DET0441 -> entity:attack_technique:T1053.005`).
- Zero candidate IDs preselected; zero Gate 2 deterministic rules supplied in prompts.

---

## 4. Configuration Manifest & Dry-Run Result

- **Manifest:** [GATE3_CONFIGURATION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_gate3_pub05_live/GATE3_CONFIGURATION_MANIFEST.json) (SHA-256: `2c65193863927f79eb121d253d6aaf5b26cc9e3233d4bc2e27d0ca93843a1a8c`)
- **Dry-Run Command:** `$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_gate3_pub05_live_pair.py --mode dry-run` -> `GATE3_DRY_RUN_OK` (exit code `0`, `0` live LLM calls).

---

## 5. Exact PowerShell Execution Command (Pending Explicit Researcher Authorization)

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_gate3_pub05_live_pair.py --mode execute --authorize-live-pair
```
