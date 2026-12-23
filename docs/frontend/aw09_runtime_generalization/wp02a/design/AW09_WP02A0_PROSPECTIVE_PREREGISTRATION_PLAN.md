# AW09-WP02A.0 — Prospective Experiment Preregistration Plan

**Document ID:** `AW09_WP02A0_PROSPECTIVE_PREREGISTRATION_PLAN.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.0`  
**Execution Status:** **PREREGISTRATION PROTOCOL ONLY — DO NOT EXECUTE PRIOR TO `WP02` COMPLETION**  
**Date (UTC):** `2026-12-02`

---

## 1. Strict Three-Tier Case Separation Policy

To eliminate benchmark contamination and developmental overfitting, prospective datasets MUST strictly partition into three disjoint registries (enforced via SHA-256 hashes of normalized narratives and `logical_rule_id` uniqueness checks):

| Tier | Registry Purpose | Exact Contents / Exclusion Rule | Mutable for Code/Prompt Tuning? |
|---|---|---|---|
| **Tier 1: Development & Historical Frozen Cases** | Unit tests, regression verification, and `APP-4.4D` / `TR-03A` historical baselines | `case_01..03`, `case_04`, `TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`, `TICKET-LIVE-E2E-*`, `EXP-PROSP-01/02`. | **Frozen** (`APP-4.4D` read-only) or closed development archive. |
| **Tier 2: Integration Readiness Pilot (`WP02A.4`)** | Smoke-verify real external LLM wiring, KG prompt serialization, UI visibility, and bounded repair | `PILOT-INT-01..03`, `PILOT-NEG-01`. | Permitted to verify wiring defects before Tier 3 lock. **Never reported as held-out evaluation accuracy.** |
| **Tier 3: Held-Out Prospective Evaluation Suite (`EXP-PROSP-GEN-01`)** | Unseen generalization & paired `FLAT_RETRIEVAL_NO_KG` vs `KG_ASSISTED` causal benchmark | Newly authored unseen suite (`>= 12` attack incidents + `>= 4` benign/insufficient negative controls = **`>= 16` cases**) authored cleanly from public threat procedures *not* copied into development fixtures. | **Strictly Locked Pre-Execution.** Held-out outcomes MUST NEVER be used to tune prompts, validator thresholds, or fusion weights. |

---

## 2. Overlap & Leakage Audit Gate (Pre-Execution Checklist)

Before running `EXP-PROSP-GEN-01`, an automated script MUST verify `0` disqualifying overlap across all Tier 3 incidents:
1. **Against Frozen Benchmark Cases (`case_01..03`) & Development Tickets:** Distinct technique-procedure combinations (not verbatim `powershell -enc` or `schtasks /create` clones), cosine/token Jaccard narrative similarity `< 0.35`, zero shared custom IOC strings.
2. **Against Controlled-Provider Regex Patterns:** Do not test Tier 3 solely on `"encoded"`/`"-enc"` or `"create"`/`"/create"` triggers recognized by `ControlledDemoLLMProvider`. Include multi-flag obfuscation, file/registry/network/DNS/credential-access behaviors.
3. **Against Prompt Examples & Expected Specifications:** Tier 3 incident texts must not appear in `DetectionPromptBuilder` system/user templates, few-shot examples, or retrieved catalog snippets verbatim; gold evaluation telemetry (`attack` + `benign` JSONL events) stays strictly quarantined inside `EvaluationLabelStore` outside all runtime directories.

---

## 3. Target Tier 3 Composition (`N >= 16` Cases) & Ground-Truth Annotation Rules

| Stratum | Planned Count | Target Logsource Categories | Telemetry & Labeling Standard |
|---|---:|---|---|
| **Windows Process Execution Variants** | `3` | `process_creation` | `>= 6` labeled events/case (`>= 3` diverse attack procedures + `>= 3` benign administrative decoys matching binary name without malicious flags) |
| **File & Script Drop** | `3` | `file_event` | MDE/Sysmon `file_event` JSONL schema (`>= 6` labeled events/case) |
| **Registry & Persistence** | `3` | `registry_event` | Sysmon Event ID 12/13/14 JSONL schema (`>= 6` labeled events/case) |
| **Network & DNS Beaconing** | `3` | `network_connection`, `dns_query` | Dedicated synthetic labeled network/DNS JSONL (`>= 6` labeled events/case) |
| **Benign / Insufficient-Evidence Controls** | `4` | Negative controls (`2` non-malicious admin alerts, `2` empty/noise/ambiguous reports) | Expected pass criterion: fail closed prior to rule compilation (`0` hallucinated Sigma rules) OR zero FP matches on benign telemetry |

**Ground-Truth Provenance Standard:** Each synthetic/procedure-derived Tier 3 event MUST record independent `label_provenance` (`procedure_variant_id`, `benign_confounder_rationale`) reviewed *before* running any LLM. Events lacking schema compatibility are flagged separately (`SKIPPED_INCOMPATIBLE_SCHEMA`), never coerced to `TN` or `TP`.

---

## 4. Paired Treatment Protocol (`Arm A0: FLAT` vs `Arm A1: KG_ASSISTED`)

- **Randomization / Pairing Unit:** Identical ticket input, retrieval top-`k` cache, context token budget (`max_context_chars=32000`), validator, repair budget (`<= 1`), model identifier (`temperature=0.0`), and Sigma compiler across `A0` (`FLAT_RETRIEVAL_NO_KG`) and `A1` (`KG_ASSISTED`).
- **Mandatory Pre-Flight Context Gate:** Pair is only valid if `A0` vs `A1` passes the serialized `user_prompt` diff assertion (`A1` contains verified non-zero `KG_DISCOVERED` evidence or grounded `graph_context` paths absent in `A0`).
- **Primary Endpoints & Exact Denominators:**
  1. **End-to-End Rule Readiness Rate:** `completed_verified_rules / total_attack_incidents` (`N = 12` attack cases) and Negative-Control Fail-Closed Rate (`blocked_non_incidents / 4`).
  2. **Stage 9 Grounding Verification Rate (Initial & Post-R1):** `initial_verified / attempted_drafts` and `final_verified / attempted_drafts`.
  3. **Behavioral Detection Performance (Per-Rule & Macro on Tier 3 Labeled Telemetry):** Macro Precision, Macro Recall, Macro F1, and Benign False-Positive Rate over evaluated events (separately reporting `skipped_event_count` when logsource diverges).
- **Secondary Endpoints:** Serialized KG exposure rate (`POSITIVE_GRAPH_EXPOSURE / KG_ASSISTED_attempts`), KG citation share (`cited_kg_eids / total_cited_eids`), repair invocation/rescue rate, provider API reliability (`api_success / api_attempts`), latency, and token overhead (`delta_tokens = A1 - A0`).
- **Failure Handling & Honest Reporting:** API timeouts, HTTP 429 quota limits, `STRUCTURED_OUTPUT_FAILED`, and `SPEC_VERIFIED` rejections MUST be counted in the intent-to-treat denominator (`N = 12` attack cases per arm) — never dropped silently from success denominators. Explicit limitations (`synthetic procedure-derived telemetry`, single external model family tested, non-production SIEM validation) remain mandatory in all thesis reporting.
