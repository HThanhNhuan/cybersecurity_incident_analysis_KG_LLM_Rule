# AW09-WP02A.5-A5.3-R2 — Adapter Contract for Future A5.4 (`NOT_AUTHORIZED`)

- **Status:** `A5.4_NOT_AUTHORIZED` (contract specification only; no A5.4 implementation included).
- **Input to Future A5.4 Context Construction:**
  - `selected_records`: ordered list of `SELECTED` evidence items with `evidence_id`, `origin` (`FLAT_ONLY` / `KG_ONLY` / `DUAL_ORIGIN`), `common_relevance`, `relational_support`, `utility`, `token_cost`, and `is_exact_anchor`.
  - `merged_knowledge_units`: deduplicated units with `qualification_status`, `grounding_status`, `supporting_evidence_ids`, and `source_provenance_list`.
  - `budget_consumption`: `evidence_count_used <= max_supporting_evidence`, `estimated_evidence_text_tokens <= max_context_tokens`, and `actual_serialized_context_tokens = null` (to be populated only by downstream context builder).
  - `evidence_lifecycle`: `included_in_context=False`, `serialized_to_llm=False`, `cited_in_output=False`, `verified_contribution=False`.
