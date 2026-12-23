# AW09-WP02A.5-A5.3-R1 — Method Design & Complementary Scoring Specification

Implemented in [complementary_kg_fusion.py](file:///c:/CT502H/thesis-cti/backend/fusion/complementary_kg_fusion.py) (`ComplementaryKGFusionService`, `ComplementaryFusionConfig`, version `a53_r1_complementary_v1`).

## 1. Origin-Independent Common Relevance (`C2`)

Every eligible candidate across `FLAT_ONLY`, `KG_ONLY`, and `DUAL_ORIGIN` is scored by the same deterministic content function without assigning fake flat ranks:

$$\text{common\_relevance}(e) = \min\Big(1.0,\; \max\big(\text{lex\_sim}(q, e),\; 0.90 \cdot \mathbb{I}[\text{actionable\_obs\_hit}],\; 0.80 \cdot \mathbb{I}[\text{attack\_id\_hit}]\big)\Big)$$

- Tokenization (`tokenize_preserving_identifiers`) preserves internal dots/hyphens/underscores (`powershell.exe`, `192.0.2.10`, `t1059.001`) while stripping sentence-ending punctuation.
- Observable matching handles `NormalizedObservable` objects and dicts (`normalized_value`/`raw_value`/`value`), excludes `SOURCE_CONTEXT` and `ATTACK_REFERENCE`, and enforces boundary-aware regex matching.

## 2. Grounded Relational Support (`C3`)

Only when `enable_graph_contribution=True` (`M3`; `0.0` in `M2`) and `hop_count >= 1` with a verified actual path:

$$\text{relational\_support}(e) = \min\Big(1.0,\; \text{seed\_sup} \cdot \min_{r \in \text{edges}}(r.\text{confidence}) \cdot \min_{p \in \text{rels}}(\text{RELATION\_PRIORS}[p]) \cdot \frac{1}{1 + 0.25(\text{hop} - 1)}\Big)$$

where `seed_sup = 0.85` for `BEHAVIORAL_SEED`, `0.70` for `OBSERVABLE_SEED` (never `1.0` blindly).

## 3. Detection Knowledge Units & Marginal Utility (`C4`–`C5`)

Source-grounded units (`ATTACK_TECHNIQUE_REFERENCE`, `FIELD_GUIDANCE`, `LOGSOURCE_CATEGORY`, `DETECTION_STRATEGY`, `ANALYTIC`, `INCIDENT_OBSERVATION`, `RELEVANT_RELATIONSHIP`) are extracted with deterministic SHA-256 `unit_id`s. Greedy marginal utility applies identically across all origins:

$$\text{Utility}(e \mid S) = \text{clip}_{[0,1]}\big(0.45 \cdot \text{common\_relevance} + 0.20 \cdot \text{relational\_support} + 0.20 \cdot \text{marginal\_knowledge} + 0.15 \cdot \text{source\_quality} - 0.25 \cdot \text{redundancy} + 0.15 \cdot \mathbb{I}[\text{exact\_anchor}]\big)$$

where `marginal_knowledge = min(1.0, 0.35 * len(new_units))`, `min_common_relevance = 0.12`, `min_utility_threshold = 0.18`.
