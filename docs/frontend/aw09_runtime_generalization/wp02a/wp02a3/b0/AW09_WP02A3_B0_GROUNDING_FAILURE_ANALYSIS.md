# AW09-WP02A.3-B0 — Empirical & Isolated Grounding Failure Analysis

**Companion Data:** [wp02a3_b0_grounding_failures.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_grounding_failures.json) · [wp02a3_b0_diagnostics.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_diagnostics.json)

---

## 1. Empirical Evidence from Historical Database & Live Pilot Runs

### 1.1 Read-Only Audit of `data/app.db` (`SHA-256: a2d15ee0...`)

- `draft_revision_attempts`: **`0` rows** (deterministic bounded revision was never triggered in persisted live DB runs).
- `generation_runs` failure distribution:
  - `7` `KG_ASSISTED` runs failed at `CONTEXT_BUILT` (`APPLICATION_INTEGRATION_BLOCKER`: zero schema contract from unintegrated/unsupported ticket).
  - `3` `FLAT_RETRIEVAL_NO_KG` runs failed at `RETRIEVAL_COMPLETED` (`APPLICATION_INTEGRATION_BLOCKER`).
  - `6` `KG_ASSISTED` runs failed at `DRAFT_GENERATED` (`LLM_GENERATION_DISABLED`).
  - `6` `KG_ASSISTED` + `1` `FLAT_RETRIEVAL_NO_KG` runs failed at `DRAFT_GENERATED` (`LLM_DRAFT_FAILED`).
  - `2` `KG_ASSISTED` runs reached `SPEC_VERIFIED` (`VERIFIED` blocked -> `DETECTION_SPEC_NOT_VERIFIED`): one rejected for process claim support mismatch (`efee2029...`), one rejected for `T1059.001` subtechnique/parent mismatch (`edeeab31...`).

### 1.2 Live Gemini Stability Pilot (`outputs/llm_stability_gemini_final/llm_stability_trials.csv`)

Across `15` Gemini attempts (`1 VERIFIED`, `8 NEEDS_REVISION`, `6 GENERATION_FAILED`):
- `6` operational transport failures (`3` read timeouts, `3` HTTP 429 rate-limits).
- Out of `9` parseable drafts produced by Gemini, **`8` (`88.9%`) failed Validator `C8` (`LOG_SOURCE_GROUNDING`)** specifically because the model emitted `"service": "sysmon"` or `"service": "powershell"` alongside `"category": "process_creation"`; **`1`** also triggered `OPERATOR_VALIDITY`.

### 1.3 Live `gpt-6-luna` Pilot (`outputs/live_llm_pilot/llm12b_live_pilot_report.md`)

- Attempt #1 failed HTTP 400 due to unsupported `temperature` parameter (resolved by omitting `temperature`).
- Attempt #2 emitted valid PowerShell criteria plus an extra unreferenced `ev_ip_002` at top-level `evidence_ids`, cleanly caught by `C4` (`NEEDS_REVISION`, confidence `0.40`).
- Attempt #3 passed (`VERIFIED`, confidence `0.95`) on a single controlled PowerShell+IP smoke case after adding the `EVIDENCE CONSISTENCY INVARIANT` to prompts.

---

## 2. Reproducible Failure Chain Demonstrated in Isolated Diagnostics (`B0-T03`)

All failures below were reproduced offline under `B1-R1` isolation (`self_test_passed=True`, `1,511/1,511` protected files unchanged):

| Diagnostic Case | Input Text Highlight | `ST-1` Extraction / Normalization Result | `Stage 7` `GroundingContractAdapter` Output | Impact on Downstream Generation |
|---|---|---|---|---|
| `rundll32_lolbin` | `rundll32.exe javascript:eval and mshta.exe via powershell.exe` | All 3 extracted as `domain`, all 3 **rejected** (`filename artifact, not a domain`) -> `valid_observables=[]`, `PASS_WITH_WARNINGS` | `required_log_sources=[]`, `required_fields=[]`, `platforms=[]` | Fails Stage 7 (`APPLICATION_INTEGRATION_BLOCKER`) |
| `rundll32_plus_domain` | `rundll32.exe contacted evil-c2.example on 198.51.100.25` | `rundll32.exe` rejected; `evil-c2.example` & `198.51.100.25` valid (`PASS_WITH_WARNINGS`) | `['network_connection']`, `['DestinationIp', 'DestinationPort']` | **Drops process-creation half** completely |
| `file_drop` | `Dropped payload.dll and startup.lnk inside C:\Users\Public\persist.hta` | `payload.dll` rejected; **`startup.lnk` and `persist.hta` accepted as `domain`** (`PASS_WITH_WARNINGS`) | `['network_connection']`, `['DestinationIp', 'DestinationPort']` | **False classification** as network traffic because `.lnk`/`.hta` are absent from `NON_TLD_FILE_EXTENSIONS` |
| `registry_run` | `Modified HKLM\...\CurrentVersion\Run key value Updater` | `0` candidates extracted (`PASS_WITH_WARNINGS`) | `['']` / `[]`, `[]` | Fails Stage 7 (`APPLICATION_INTEGRATION_BLOCKER`) |
| `dns_beaconing` | `Host resolved DNS query to c2-alpha.invalid and beacon.example` | Both extracted as `domain` (`PASS`) | `['network_connection']`, `['DestinationIp', 'DestinationPort']` | **Omits `dns_query` (`QueryName`)** entirely |
| `process_access_lsass` | `accessed C:\Windows\System32\lsass.exe with GrantedAccess 0x1010` | `lsass.exe` rejected as `domain` (`0` valid observables, `PASS_WITH_WARNINGS`) | `[]`, `[]` | Fails Stage 7 (`APPLICATION_INTEGRATION_BLOCKER`) |
| `multi_cat_ps_net` | `Executed powershell.exe -enc SQBFAFgA and connected to 198.51.100.99:4444` | `powershell.exe` rejected; `198.51.100.99` kept (`PASS_WITH_WARNINGS`) | `['network_connection']`, `['DestinationIp', 'DestinationPort']` | **Drops `process_creation`**, inverting multi-category intent |

---

## 3. Prompt-Validator-Compiler Mismatches (`C8` & `C9`)

1. **Prompt-Induced `C8` Service Rejection (`prompt_builder.py:75` vs. `detection_spec_validator.py:1168-1179`):**
   - Verified `DetectionPromptBuilder.build_prompt(ctx_ps)` literally outputs `"service": "<sysmon | powershell | ...>"`.
   - When an LLM obeys this schema hint on a `process_creation` task (`log_source={"category": "process_creation", "product": "windows", "service": "sysmon"}`), `DetectionSpecValidator` returns `NEEDS_REVISION`:
     `"Unsupported log source service 'sysmon': not grounded in required_log_sources ['process_creation']."`
   - Running `ControlledDeterministicRepairEngine.repair(...)` on this error returns **`reason="NO_GROUNDED_CORRECTION_AVAILABLE"`** because `T5` (`draft_revision.py:394-404`) inspects only `log_source.category`, never `log_source.service`.
2. **Dataset String Rejection under `C8`:**
   - Specifying `log_source.dataset="DeviceProcessEvents"` yields `"Unsupported log source dataset 'DeviceProcessEvents': not grounded in supported datasets []."`, because `supported_datasets` is never populated in `detection_context`.
3. **Validator `C9` vs. `DeterministicSigmaCompiler` `EXISTS` Operator Asymmetry:**
   - Verified in isolated run: `SelectionOperator.EXISTS` (`value=True`) passes `DetectionSpecValidator` (`VERIFIED`, `0` messages), yet fails `DeterministicSigmaCompiler.compile()` with `UNSUPPORTED` (`UNSUPPORTED_OPERATOR`: `"Supported operators: ['equals', 'contains', 'startswith', 'endswith', 'regex', 'in']"`).
4. **Prompt & Validator Precedence Gaps:**
   - `source_context` guard (`detection_spec_validator.py`) passes security review; however, multi-category and non-process fields (`TargetFilename`, `TargetObject`, `QueryName`, `SourceImage`, `TargetImage`, `GrantedAccess`) fail `C5`/`C10` whenever omitted from `GroundingContractAdapter` and lack field-specific `C10` semantic matchers.
