# SIGMAGEN — Gate 1 Targeted Knowledge Grounding Correction & Researcher Decision

**Gate 1 Status:** `SUCCEEDED_OFFLINE_DETERMINISTIC_LINEAGE` (M2 & M3 both reached `VERIFIED`, `COMPILED`, `pySigma`-valid, `TP=1, FP=0, TN=2, FN=0`)  
**Live V2 Authorization:** `NOT_GRANTED` (Zero Ollama/Groq inference executed)  
**Review Readiness:** `GATE_1_TARGETED_CORRECTION_REVIEW_READY`

---

## 1. Evidence Reconciliation

- **Original Generation Event (`PUB05_GEN_01` in [generation_events.jsonl](file:///c:/CT502H/thesis-cti/datasets/sigmagen_sied_v1/cases/pub_05_splunk_schtasks/generation_events.jsonl)):**
  - `Image`: `C:\Windows\System32\schtasks.exe`
  - `CommandLine`: `"C:\Windows\System32\schtasks.exe"  /Create /F /TN "Disk Diag" /TR "explorer.exe C:\Users\Public\Weber0.js" /SC Minute /MO 6`
- **Catalog Content Recovered:**
  1. Preserved `context` + `normalized_value` from `outputs/retrieval_v1/evidence_catalog_cache.json` (previously dropped when `canonical_text` was `None`).
  2. Included non-revoked, non-deprecated MITRE ATT&CK `relationship` (`uses`) procedure records (`attack_procedure`: `17,912`) from `datasets/attack-stix-data/enterprise-attack/enterprise-attack.json`.
  3. Deduplicated using source identity, record hash, and normalized content (`7,034` duplicates dropped; `26,007` unique records retained).
- **Token Hygiene:** `_sanitize_reference_text_for_tokens` in [gsel_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gsel_v2.py) strips URLs, STIX IDs, UUIDs, and `x_mitre_*` metadata before extracting behavioral tokens.

---

## 2. Researcher Decision Summary (PUB05)

1. **Knowledge Available:** `26,007` deduplicated shared corpus records (`17,912` `attack_procedure`, `4,842` `cti_reference`, `1,758` `analytic`, `697` `attack_technique`, `682` `detection_strategy`, `116` `telemetry_source`).
2. **Knowledge Retrieved (`top_k=10` BM25 + `all-MiniLM-L6-v2` Dense + RRF, equal across M2 & M3):** Top-10 retrieved 10 `attack_procedure` records (`relationship--5d972f64...` `[Lucifer]`, `relationship--b853cee3...` `[POWERSTATS]`, `relationship--43ae357d...` `[Tomiris]`, `relationship--7121357f...` `[Rancor]`, `relationship--71d82a00...` `[Earth Lusca]`, etc.). *Note:* M3 did not add extra KG-discovered records on PUB05 because ST-2 V2's lexical analytic scan only checked `runtime_nodes.jsonl` (not `attack_procedure` records) and `top_k=10` flat results were all `attack_procedure` records.
3. **Knowledge Contributing to Candidate Construction:** `38` `LITERAL_REFERENCE_SUPPORT` candidates grounded from `obs-pub05_gen_01`; deterministic selection picked:
   - `beh_e95b9789e8d8`: `Image|endswith: \schtasks.exe` (corroborated by `relationship--b853cee3-a145-407f-83fe-dd52c4efbe2f`)
   - `beh_80247adceb52`: `CommandLine|contains: /create` (corroborated by `relationship--5d972f64-4c81-43ce-ba08-2c791bd78287`)
4. **Unverified Hypotheses:** `0` `PENDING_REVIEW` candidates on PUB05 (all `38` had literal substantive support). By contract (`test_c0_v2_rejects_pending_review_semantic_candidate`), any `PENDING_REVIEW` hypothesis is rejected by `C0 V2`.
5. **Retrieval-to-Rule Lineage Outcome:** **Succeeded** for both M2 and M3: `C0 V2` accepted (`GROUNDED_LEXICAL_OVERLAP`) → `DetectionSpecValidator` returned `VERIFIED` (`validated_confidence = 1.0`) → `DeterministicSigmaCompiler` `COMPILED` ([PUB05_M2_RULE.yml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_pub05_acceptance_gate/PUB05_M2_RULE.yml), [PUB05_M3_RULE.yml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_pub05_acceptance_gate/PUB05_M3_RULE.yml)) → `pySigma` `is_valid = True` (`0` errors) → Diagnostic Replay `TP=1, FP=0, TN=2, FN=0`.
6. **Readiness to Expand to Three Cases:** **YES (Offline Gate 1 Passed)** for deterministic offline validation across 3 cases, noting that M3's KG-expansion differentiation from M2 still depends on seeding ST-2 V2 from `attack_procedure` / technique links when flat top-10 is dominated by `attack_procedure` records. Live LLM inference remains `NOT_GRANTED`.
