# FINAL07B-R1 — Evidence Coverage Reconciliation (B-R1-E)

## 1. Smoke-001 (`073637e9-2101-4f85-9e0c-ca8957be994c`) — Multi-Layer Separation
- **Selected-evidence support gap**: All 10 selected `FLAT_ONLY` references in `retrieved_evidence.json` lack `-EncodedCommand` / `-enc`.
- **Retrieval & Fusion exclusion**: Stage 4 persisted `20` items (`retrieved_count = 50`) and Stage 6 `excluded_candidates` (`42`) contained `0` matches for `encodedcommand`, `-enc `, `sqbfafga`, or `frombase64string`.
- **Runtime KG lexical coverage**: `outputs/kg_v2_runtime/runtime_nodes.jsonl` contains `0` nodes matching `encodedcommand` or ` -enc `.
- **Indexed flat CTI corpus (`outputs/retrieval_v1/evidence_catalog_cache.json`, `11,539` records)**: Full read-only scan found `enc_hits = 0` (`0` records containing `encodedcommand` or ` -enc `).
- **Conclusion**: The `-EncodedCommand` gap in `Smoke-001` is confirmed across **both** selected evidence, runtime KG, and the indexed flat catalog (`11,539` records), not merely fusion exclusion.

## 2. Schtasks (`79907452-a8be-428e-96c4-888bf68c2159`) — Multi-Layer Separation
- **Selected `KG_ONLY` item `054a9891-5ee4-5598-8701-1a2e6cea224e`**: Verified to describe the macOS `cron` utility (`T1053.003`), providing no Windows `schtasks.exe /Create` predicate support.
- **Indexed flat corpus (`outputs/retrieval_v1/evidence_catalog_cache.json`)**: `sch_hits = 3` (`451a3fa4...`, `c965d170...`, `16340c20...`), `sch_create_hits = 0` (`0` records pairing `schtasks` with `/create`).
- **Candidate support eligibility**: Even with `Image: schtasks.exe` authorized by P0, mandatory action `REQ_02` lacks both structured `CommandLine` and Windows `schtasks.exe /Create` reference support, keeping preflight fail-closed (`INSUFFICIENT_EVIDENCE`).
