# AW09-WP02A.4-B1-R1 — Grounding & Negation Correction Report (`B1-F06`)

- Preserved source-specific observable extraction (`B0-F01`) in `backend/tickets/observable_extractor.py`.
- Updated `backend/application/integration/grounding_contract_adapter.py` so `DestinationPort` (`:\d{1,5}`), `TargetObject` (`\b(?:run|runonce|currentversion\\run)\b`), `TargetImage` (`targetimage`), `GrantedAccess` (`grantedaccess`), and `platforms` (`Windows`/`Linux` keywords) only trigger from `_positive_narrative_clauses` (clauses without negation or hypothetical markers).
- Verified complete `required_log_sources`, `actually_grounded_fields`, and `platforms` sets on negative-only `file_event` (`T1105`) and mixed positive/negative `network_connection` (`198.51.100.77` positive, port `:4444` negated).
- Scope note: clause-local deterministic pattern guard only; no general natural-language negation understanding claimed.
