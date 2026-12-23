# SIED V1 Balanced Treatment Experiment Protocol

**Campaign ID:** `WP03_SIED_V1_BALANCED_PAIRED_KG_EVAL_V1`  
**Manifest SHA-256:** `55aed7051570aa40f0dedb1c6c42742f417b7feeadebe0bcaa78dd2202a7210f`  
**Authorization Status:** `NOT_GRANTED` (Zero Live Inference)  
**Ground-Truth Review Status:** `PENDING_RESEARCHER_REVIEW`

---

## 1. What the Balanced Experimental Treatment Measures

This experiment measures **technique-conditioned native KG neighborhood enrichment for grounded detection specification and Sigma rule generation**.

### Equalized Shared Baseline (`M2 == M3` on ALL non-KG Inputs)
For every positive case (`15/15`), both `M2` and `M3` receive:
- Identical `Security Ticket` (`title`, `description`, `platform`).
- Identical `FLAT_ONLY` generation observations (`E_gen`).
- Identical **scenario technique prior** (`detection_context["attack_techniques"] = [atk_id]` and `ref-prior-{atk_id}` in `FLAT_ONLY` evidence items).
- Identical `GroundedPredicateRegistry` (`2–4` selectable predicates per case across the `15` positive cases; `0` for `syn_08`).
- Identical verification/compilation/replay pipeline (`GroundedPredicateSelectionV1`, `deterministic_v1`, `C0`, `DetectionSpecValidator`, Sigma Compiler, `pySigma`, `app44d_pipeline`).

### M3-Only Treatment
- `M3` alone receives native KG neighborhood enrichment from `outputs/kg_v2_runtime/` (`kg-v2-*` `GRAPH_DISCOVERED` evidence item with node metadata + `graph_context` relations).
- `syn_08_insufficient_evidence_ctrl` has no telemetry and no ATT&CK prior, so `M2` and `M3` receive **identical contexts and identical prompts** (`context_sha256` and `prompt_sha256` match).

---

## 2. Scientific Interpretation Guardrails

1. **No Blind ATT&CK Discovery Claim:** Because `atk_id` is supplied to both arms as scenario-level metadata, reproduction of `atk_id` in generated outputs measures **technique attribution consistency**, NOT independent ATT&CK discovery accuracy.
2. **Cohort Separation:** Report **public within-capture held-out events** (`OTRF/Security-Datasets`, `splunk/attack_data` laboratory attack replays) separately from **synthetic unseen variants** (`syn_01`–`syn_07`) and distinguish both from independent real-world enterprise incidents (`0` in SIED V1).
3. **Metric Eligibility & Abstention Scope:**
   - Positive scope: `30` requests (`15` cases × `M2`/`M3`); selectable predicate range: **`2–4`**.
   - Abstention-control scope: `2` requests (`syn_08` × `M2`/`M3`, `allow_abstention_controls: true`).
   - Metrics are computed only where eligible per `SIED_V1_METRIC_ELIGIBILITY_MATRIX.csv`; `UNKNOWN` events never count as True Negatives.
