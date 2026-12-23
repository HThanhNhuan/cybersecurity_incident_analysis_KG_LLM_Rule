# SIGMAGEN — FINAL-04C-R4: Single-Ticket Live Generation Completion Report

**Stop Condition:** `FINAL04C_R4_LIVE_RULE_GENERATED`  
**Total Real Ollama `/api/chat` Dispatches:** `1` (maximum of `1` strictly preserved)  
**Retained Methodology:** `task03j_e2_brgdg_v1` (`RETAIN_E2_WITH_EXPLICIT_LIMITS`)

---

## 1. Execution Identity & Stage Summary
- **Ticket:** `TKT-FINAL04C-SMOKE-003` (`f7e0e306-c869-484b-81fa-3955f7c586ca`)
- **Run ID:** `4b388066-3ed8-4ed0-8f16-5f69cc3bb568`
- **Terminal Status:** `COMPLETED` · **Final Stage:** `RULE_READY` · **Rule ID:** `dba23720-bc8b-4679-bfb4-e5905f314087`
- **Model & Config:** `gpt-oss:20b` (`MXFP4`, digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `timeout=1800s`)
- **Stage-by-Stage Execution (12/12 `SUCCESS`):**
  1. `CREATED` (`None`)
  2. `TICKET_INGESTED` (`0 ms`)
  3. `ENRICHMENT_COMPLETED` (`731 ms`)
  4. `RETRIEVAL_COMPLETED` (`42 ms`, `50` candidates)
  5. `KG_COMPLETED` (`25 ms`, `2` KG-only candidates)
  6. `FUSION_COMPLETED` (`8 ms`, `10` supporting `FLAT` refs, `6` selected graph triples)
  7. `CONTEXT_BUILT` (`12 ms`)
  8. `DRAFT_GENERATED` (`227,993 ms`, `1` Ollama dispatch / `1` response)
  9. `SPEC_VERIFIED` (`305 ms`, `C0` accepted, `P43–P46` passed)
  10. `RULE_COMPILED` (`22 ms`)
  11. `RULE_VALIDATED` (`3,342 ms`, `pySigma` + `SigmaHQ-SchemaValidator` `PASS`)
  12. `RULE_READY` (`0 ms`)

---

## 2. Generated Detection Specification & Sigma Rule Analysis
- **Logsource & Required Fields:** `product: windows`, `category: process_creation`; `required_fields: ["CommandLine", "Image"]`.
- **Predicates & Mappings:**
  - `can_0015702332` (`C02`): `Image|endswith: \powershell.exe` ← `OBS-01` (`REQ_01`) + CTI ref `17b40ce1-c289-57b8-aeff-e7caf1090b2e` (`R02`)
  - `can_537c93bf6f` (`C01`): `CommandLine|contains: -WindowStyle` ← `OBS-01` (`REQ_02`) + CTI ref `17b40ce1-c289-57b8-aeff-e7caf1090b2e` (`R01`)
- **Boolean Condition:** `can_0015702332 and can_537c93bf6f`
- **Compiled Sigma YAML (`data/run_artifacts/4b388066-3ed8-4ed0-8f16-5f69cc3bb568/sigma_rule.yml`):**
```yaml
title: Suspicious PowerShell Hidden Window Execution
id: 1df7adf8-87f0-54c9-80e0-b89a00013cb6
status: experimental
description: Detect execution of powershell.exe with the -WindowStyle Hidden command-line
  switch.
author: CTI-Detection-Engineering-Pipeline
logsource:
  category: process_creation
  product: windows
detection:
  can_0015702332:
    Image|endswith: \powershell.exe
  can_537c93bf6f:
    CommandLine|contains: -WindowStyle
  condition: can_0015702332 and can_537c93bf6f
level: informational
```
- **External Validation (`validation.json`):** `overall_status=PASS`, `yaml_parse_status=PASS`, `pysigma_parse_status=PASS`, `schema_validation_status=PASS`, `condition_validation_status=PASS`, `semantic_preservation.all_preserved=true` (`3.27 ms`, `pySigma 1.5.1`).
- **Artifact Integrity:** `/rule-integrity` returned `VERIFIED_MATCH`.
- **Behavioral Scope Limitation:** Structural validity (`C0` + `P43–P46`) passed completely, while the compiled rule checks `CommandLine|contains: -WindowStyle` rather than `-WindowStyle Hidden` because `gsel_v2.py` / `task03j_e_brgdg.py` extract single CLI switch tokens rather than multi-token flag+argument pairs.

---

## 3. Comparison: Run 002 (`79dea520`) vs Run 003 (`4b388066`)
| Dimension | Run 002 (`TKT-FINAL04C-SMOKE-002`) | Run 003 (`TKT-FINAL04C-SMOKE-003`) |
|---|---|---|
| Observation ID | `OBS-TKT-TKT-FINAL04C-SMOKE-002` | `OBS-01` (reversibly mapped) |
| Retrieved / KG / Fusion | `50` flat, `2` KG-only, `10` supporting `FLAT`, `6` triples | Identical (`50` flat, `2` KG-only, `10` supporting `FLAT`, `6` triples) |
| Reference Origin | `retrieval_origin: null` in prompt | `retrieval_origin: "FLAT"` preserved |
| Graph in Prompt | `0` (`graph_evidence = []`) | `0` (`graph_evidence = []`) |
| Model Selection | `REQ_02` emitted typo `OBS-TKT-TGT-FINAL04C-SMOKE-002` | Both `REQ_01` and `REQ_02` emitted valid `OBS-01` |
| Verification | `C0` accepted; `P43–P46` rejected (`INVALID_MODEL_OBSERVATION_ID:REQ_02`) | `C0` accepted; `P43–P46` passed (`0` violations) |
| Compilation & Rule | Skipped (`rule_id = null`) | `COMPLETED` → `RULE_READY` (`rule_id = dba23720-...`) |
| Ollama Duration | `190,293 ms` | `227,993 ms` |

*(Note: While Run 003 succeeded with `OBS-01` under identical retrieval/fusion inputs, a single smoke run does not by itself establish statistical efficacy of alias shortening.)*

---

## 4. Application Data Continuity
- Verified `200 OK` on `/generation-runs/4b388066-...`, `/e2-investigation`, `/rules/dba23720-...`, `/rules/dba23720-.../evaluation-runs` (`[]`, zero `FINAL01` attachment), `/stage9-diagnostics`, `/transformation-trace`, `/conformance-evidence` (`CONFORMANCE_VERIFIED`), and `/rule-integrity` (`VERIFIED_MATCH`).
- Also fixed `SigmaRuleRecord` lookup in `backend/api/routes/generation.py` (`/e2-investigation`) so `rule_id` and `evaluation_status="NOT_EVALUATED"` are reported when a rule exists (requires FastAPI restart if inspecting `/e2-investigation` live).
