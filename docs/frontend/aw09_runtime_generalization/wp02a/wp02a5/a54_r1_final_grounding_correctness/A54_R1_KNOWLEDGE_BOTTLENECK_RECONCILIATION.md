# A5.4-R1 Knowledge Bottleneck Reconciliation

**Artifact:** `A54_R1_M2_M3_SUPPORT_RECONCILIATION.json`

## 1. Reconciliation Findings (M2 vs. M3)

| Case | M2 Admitted | M3 Admitted | M2 Narrative | M3 Narrative | Added Canonical Support | KG Relational Contributions | Bottleneck Category |
|---|---:|---:|---:|---:|---:|---:|---|
| `DEV-EXPLICIT-01` | 10 | 10 | 10 | 10 | 0 | 4 | `H_ADDITIONAL_VALID_GRAPH_RELATIONSHIPS_ON_SHARED_EVIDENCE` |
| `DEV-NL-01` | 10 | 10 | 10 | 10 | 0 | 4 | `E_NARRATIVE_REFERENCE_WITHOUT_BOUNDED_REGEX_PREDICATE` |
| `DEV-NONSTIX-01` | 10 | 10 | 10 | 10 | 0 | 2 | `E_NARRATIVE_REFERENCE_WITHOUT_BOUNDED_REGEX_PREDICATE` |
| `P01` | 9 | 10 | 9 | 10 | 0 | 1 | `H_ADDITIONAL_VALID_GRAPH_RELATIONSHIPS_ON_SHARED_EVIDENCE` |
| `DEV-AMBIG-01` | 10 | 10 | 10 | 10 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |
| `DEV-GENERIC-01` | 10 | 10 | 10 | 10 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |
| `DEV-NEG-01` | 4 | 10 | 4 | 10 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |
| `DEV-HYP-01` | 2 | 2 | 2 | 2 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |
| `DEV-BENIGN-01` | 5 | 5 | 5 | 5 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |
| `DEV-INVALID-01` | 1 | 1 | 1 | 1 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |
| `P02` | 10 | 10 | 10 | 10 | 0 | 0 | `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` |

## 2. Scientific Interpretation

1. **Zero fabricated predicates:** `incident_verified_predicates_count == 0` on the narrative-only reference corpus, because MITRE ATT&CK / CTI reference texts do not contain bounded `Field Operator Value` tuples unless explicitly present.
2. **KG relational signal preserved:** Across the 4 positive/dev cases (`DEV-EXPLICIT-01`, `DEV-NL-01`, `DEV-NONSTIX-01`, `P01`), M3 contributes 11 verified KG relational paths (`4 + 4 + 2 + 1`) with full lineage validation.
3. **Diagnostic normalization note:** `HybridRetrievalService` serializes `RetrievalResult.source` as `"EvidenceSource.<NAME>"`; `run_a54_r1_diagnostics.py` normalizes that prefix and hydrates `evidence_role`/`source_record_id` from `evidence_catalog_cache.json` before `f_m2.fuse`/`f_m3.fuse` without modifying frozen `ComplementaryKGFusionServiceR2`.
4. **Scientific KG improvement status:** Remains `NOT_ESTABLISHED` in offline diagnostics; downstream detection improvement can only be evaluated once A5.5 is authorized.
