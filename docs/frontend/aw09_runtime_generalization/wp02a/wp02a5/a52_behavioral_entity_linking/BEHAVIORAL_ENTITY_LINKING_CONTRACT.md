# AW09-WP02A.5-A5.2 — Behavioral Entity Linking Contract

- **Module:** `backend/tickets/enrichment/behavioral_entity_linker.py` (`LINKER_VERSION = "a52_behavioral_linker_v1"`)
- **Graph Source:** Explicitly isolated KG V2 (`RuntimeGraphLoader.load_v2_runtime_graph()`); default runtime remains `KG_V1`.

## 1. Candidate Channels
1. `EXPLICIT_ATTACK_ID`: Active `Txxxx` / `TAxxxx` IDs verified against KG V2.
2. `EXACT_NAME_OR_ALIAS`: Case-insensitive exact match against active `attack_technique`, `threat_actor`, `malware`, `tool`, `campaign` names/aliases (excluding generic platform terms & single-word tactic names).
3. `CONTEXT_AWARE_BEHAVIORAL`: Deterministic TF-IDF weighted overlap (>= 2 non-generic behavioral tokens) against active STIX names, descriptions, and linked V2 `DetectionStrategyNode` names.
4. `EXISTING_GROUNDED_IOC_ENTITY`: Deterministic IOC/canonical entities from `TicketEnrichmentService` present in KG V2.

## 2. Explicit Candidate Outcomes & Provenance
- Outcomes: `ACCEPTED_GROUNDED_LINK`, `AMBIGUOUS_CANDIDATE`, `INSUFFICIENT_BEHAVIORAL_SUPPORT`, `NEGATED_OR_HYPOTHETICAL`, `INACTIVE_OR_INVALID_IDENTITY`, `NO_CANDIDATE`.
- Only `ACCEPTED_GROUNDED_LINK` becomes a KG V2 seed (`accepted_seed_node_ids`).
- Score semantics: `DETERMINISTIC_HEURISTIC_RELEVANCE_NOT_PROBABILITY` (never calibrated probability).
- Provenance separation: `OBSERVED_BEHAVIOR` / `OBSERVED_EXPLICIT_ATTACK_REF` vs `INFERRED_ATTACK_HYPOTHESIS`.
