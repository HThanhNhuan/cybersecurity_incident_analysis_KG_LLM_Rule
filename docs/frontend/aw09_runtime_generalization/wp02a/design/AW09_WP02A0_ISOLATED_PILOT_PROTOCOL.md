# AW09-WP02A.0 — Isolated Actual LLM Pilot Protocol (`WP02A.4`)

**Document ID:** `AW09_WP02A0_ISOLATED_PILOT_PROTOCOL.md`  
**Execution Status:** **PROTOCOL ONLY — DO NOT EXECUTE IN `WP02A.0`**  
**Purpose:** Verify end-to-end integration readiness of `WP02A.1`–`WP02A.3` using a real external LLM API under strict isolation. **Strictly NOT classified as a held-out generalization benchmark.**  
**Date (UTC):** `2026-12-02`

---

## 1. Environment & Artifact Isolation Boundaries

| Boundary Dimension | Exact Protocol Specification |
|---|---|
| **Isolated Runtime Database** | `data/staging/wp02a4_pilot.db` initialized cleanly from schema (`init_db()`), strictly separate from production/demonstrator `data/app.db` (`1,445,888` bytes) and historical staging DBs. Authoritative SHA-256 of `data/app.db` verified before and after pilot (`a2d15ee0...`). |
| **Separate Artifact Directory** | `outputs/experiments/wp02a4_integration_pilot/` (stores raw trial logs, provider telemetry JSON, compiled Sigma rules, replay summaries). Zero writes inside `outputs/rule_generation/examples/`, `outputs/live_llm_pilot/`, `outputs/llm_stability_gemini_final/`, or `docs/research/app44d/`. |
| **Explicit External Provider Config** | `LLM_EXECUTION_POLICY="external_strict"`, `CONTROLLED_LLM_ENABLED="false"`, `RESEARCH_RUNTIME_ENABLED="true"`, `WEBHOOK_ENABLED="false"`. Primary target: `GeminiProvider` (`LLM_PROVIDER="gemini"`, explicit `GEMINI_MODEL`, `GEMINI_LIVE_ENABLED="true"`) or `OpenAIResponsesProvider` (`LLM_PROVIDER="openai"`, explicit `OPENAI_MODEL`, `OPENAI_LIVE_ENABLED="true"`). **Silent fallback to `ControlledDemoLLMProvider` MUST be impossible.** |
| **Maximum Request Budget** | Hard cap **`10` external API calls maximum** across all pilot incidents (covering initial `DRAFT_GENERATED` call + at most `1` bounded `SPEC_REPAIR` call per eligible `NEEDS_REVISION` draft + `1` paired contrast check). |
| **Timeout & Retry Limits** | Per-request timeout `45.0s` (clamped `[5.0, 120.0]s`), provider transient HTTP retries **`<= 1`** (on timeout / 5xx / non-quota 429; `0` retries on quota `RESOURCE_EXHAUSTED` / 401 / 403 / 404), spec repair attempts **`<= 1`**. |

---

## 2. Hard Stop Conditions

The pilot runner MUST halt immediately and persist partial outcomes if any of the following occur:
1. Total outbound HTTP requests reach hard cap (`10`).
2. `2` consecutive `QUOTA_EXHAUSTED` (HTTP 429 free-tier daily/minute exhaustion) or `1` HTTP 401/403 authentication failure occurs.
3. Unhandled anti-leakage check failure or secret-pattern detection in logs/step metadata.
4. Any unexpected mutation of `data/app.db` or frozen `APP-4.4D` manifests.

---

## 3. Incident Set (`4` Unseen Pilot Probes — Non-Held-Out Integration Readiness Only)

Distinct from `case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`, `case_04`, `TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`, `TICKET-LIVE-E2E-*`:

| Pilot ID | Category | Incident Design (Unseen Integration Probe) | Expected Pipeline Path | Eligibility Boundary |
|---|---|---|---|---|
| **PILOT-INT-01** | File Drop (`file_event` / `process_creation`) | Dropped payload `svchost_upd.dll` written to `%APPDATA%\Microsoft\Protect\` via script host (`T1105` / `T1059.005`) | Passes Stage 7 (`KG_ASSISTED`), calls external LLM, verifies (`0` or `1` bounded repair), compiles Sigma AST & Splunk SPL | Compiles/validates cleanly; replay against `devicefileevents.jsonl` once `WP02B` lands; **no GT eval** (`GROUND_TRUTH_UNAVAILABLE`) |
| **PILOT-INT-02** | DNS / C2 (`dns_query` / `network_connection`) | Periodic DNS TXT beacon to `beacon-sync.example-telemetry[.]invalid` (`T1071.004`), NO `.exe` CLI flags | Passes `GroundingContractAdapter` without falling back to `process_creation`; compiles valid DNS/network Sigma rule | Replay returns `TOOL_ERROR` (`TELEMETRY_MISSING`) honestly (no fallback to `deviceprocessevents.jsonl`); **no GT eval** |
| **PILOT-INT-03** | Registry Persistence (`registry_event`) | Modifying `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\UpdaterHost` (`T1547.001`) | Tests non-process category grounding, external LLM JSON schema, repair path if initial `log_source.service` triggers validator | Replay `TELEMETRY_MISSING`; verifies non-process Sigma compilation (`RULE-2`) & translation (`RULE-3`) |
| **PILOT-NEG-01** *(Negative Control)* | Insufficient-Evidence / Ambiguous | *"User reported minor browser slowdown around 09:30 AM; reboot cleared sluggishness; no malicious binary, IP, domain, hash, or ATT&CK behavior observed."* | **Must FAIL CLOSED** at Stage 2 (`QualityStatus.REJECT`) or Stage 7 (`GroundingContractAdapter` `APPLICATION_INTEGRATION_BLOCKER`) — **`0` external LLM API calls spent, `0` rules compiled** | Negative control proves system refuses to hallucinate rules on noise |

---

## 4. Required Cross-Module & Provenance Verification Checks

For every pilot run executed against `data/staging/wp02a4_pilot.db`:
1. Confirm `DRAFT_GENERATED.step_metadata` records `provider_mode == "EXTERNAL_LIVE_PROVIDER"`, real `provider_class`, `requested_model`, `runtime_model`, non-null `request_fingerprint_sha256`, `provider_request_id` (if returned), `attempt_count`, and exact `usage` tokens (`None` if omitted).
2. Confirm `KG_ASSISTED` runs record positive `DISCOVERED -> SELECTED -> INCLUDED -> SERIALIZED` KG exposure (`prompt_injected_evidence_ids` + `kg_triples_serialized_count > 0` when KG yields valid neighbors) verified on actual `persisted_user_prompt_text`.
3. Confirm failed attempts (if triggered via timeout/validator fail) remain visible across `/generation-runs`, `/generation-runs/:id` Stage 8/9 diagnostics, `draft_revision_attempts`, and `/activity`, while generated `ACTIVE` rules appear cleanly in `/rules` and replay workflow without mutating `AuthoritativeCasesView`.
