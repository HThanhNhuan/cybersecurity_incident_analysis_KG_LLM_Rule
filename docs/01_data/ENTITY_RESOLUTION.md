# Canonical Entity Resolution (v1.1 & v1.2.1)

This document details the entity resolution methodology, linkage tier classification, merge safety rationale, and manual adjudication metrics for canonical threat entity construction.

---

## 1. Resolution Methodology & Linkage Tiers

Implemented in `backend/services/entity_resolution_service.py` and `backend/services/cross_source_correlation_service.py`, entity resolution collapses fragmented mentions of threat actors, malware families, tools, vulnerabilities, and indicators into unified `CanonicalEntity` nodes.

Cross-source linkages are evaluated across four tiers:

| Tier | Matching Criteria | Examples | Pipeline Action |
|---|---|---|---|
| **`DETERMINISTIC`** | Exact primary key or universal external identifier match. | Exact MITRE ID (`T1059.001`), CVE ID (`CVE-2023-38831`), exact IoC value. | Automatically merged into `CanonicalEntity`. |
| **`STRONG_SEMANTIC`** | Exact alias or canonical name agreement. | Curated MITRE alias match, exact normalized actor name (`"TeamTNT"`). | Automatically merged with verified provenance. |
| **`CANDIDATE`** | Heuristic or contextual overlap. | Multiword token overlap, version variant overlap (`Industroyer` vs `Industroyer2`), wiper pattern overlap. | **Flagged as graph candidate edge; NEVER auto-merged**. |
| **`NONE`** | Disjoint or incompatible entities. | Disjoint types, distinct indicator types. | Preserved as separate entities. |

---

## 2. Why Candidate Relations Were Not Automatically Merged

A foundational architectural decision in the pipeline was the strict prohibition against automatically merging `CANDIDATE` relations. Three empirical failure modes motivated this policy:

1. **Malware Variant Explosion:** Successive generations of malware (e.g., `Industroyer` vs. `Industroyer2`) often share name tokens and targets, yet possess distinct capabilities, protocols, and detection signatures. Auto-merging collapses distinct threat behaviors into a blurry composite.
2. **Type Safety & Dual-Use Tools:** Legitimate administrative utilities (e.g., `curl`, `netcat`, `powershell`) frequently co-occur in attack narratives alongside malware. Merging dual-use tools into malware entities corrupts the threat taxonomy.
3. **Co-occurring Wiper Hazards:** Reports analyzing destructive wiper campaigns routinely co-mention multiple distinct wipers (`CaddyWiper`, `Awfulshred`, `HermeticWiper`). Token overlap heuristics would incorrectly merge these independent tools into a single entity.

Under Entity Resolution v1.1, 25,369 candidate relationships were flagged for knowledge graph edge creation, while **exactly 0 were auto-merged**.

---

## 3. Verified v1.1 Baseline Metrics

- **Ingested Records:** 11,581 Unified Evidence Records
- **Entity References Extracted:** 6,879
- **Resolved Canonical Entities:** 4,195
- **Total Merge Operations:** 2,684 (2,476 deterministic, 208 strong semantic)
- **Cross-Source Entity Agreement:** 202 canonical entities shared between CTI-REALM and MITRE ATT&CK (80 techniques/tactics, 122 threat actors/software); 0 overlap with DigitalSide.
- **Candidate Relations Flagged:** 25,369 across 343 unique entities (mean degree: 147.92, max: 230).
- **Unresolved Entities:** 2,320 entities retained as single-source nodes.

---

## 4. Manual Adjudication Metrics (N=50 Stratified Sample)

From adjudication metrics recorded in `outputs/entity_resolution_adjudication_metrics.json`:

| Metric | Measured Precision | Evaluation Sample & Result |
|---|---|---|
| **Deterministic Merge Precision** | **86.7%** ($13 / 15$) | Verified exact identifier joins; minor false positives in multi-part hashes. |
| **Strong Semantic Merge Precision** | **93.3%** ($14 / 15$) | Curated alias joins verified accurate across threat groups. |
| **Combined Auto-Merge Precision** | **90.0%** ($27 / 30$) | Overall high fidelity across automated entity clusters. |
| **Provenance Preservation Rate** | **100.0%** ($23 / 23$) | 100% of merged nodes preserved all upstream source references. |
| **Candidate Relation Should-Merge Rate** | **0.0%** ($0 / 10$) | 100% of inspected candidate relations were correctly kept separate. |
| **Unresolved Entity Correctness** | **100.0%** ($10 / 10$) | 100% of inspected single-source entities had no valid missing links. |

---

## 5. Transition to Evidence Quality v1.2.1

While auto-merge precision reached 90%, false-positive analysis of the 30 merge samples revealed spurious domain extractions (e.g. timestamps and payload filenames parsed as domains). This motivated the structural quality rules implemented in **Evidence Quality v1.2.1**, which refined canonical entity totals from 4,195 to **3,713 clean canonical entities**.

---

## 6. Cross-References

- External Sources: [DATA_SOURCES.md](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md)
- Evidence Quality & Cleaning: [EVIDENCE_QUALITY.md](file:///C:/CT502H/thesis-cti/docs/01_data/EVIDENCE_QUALITY.md)
- Knowledge Graph Construction: [KG_FOUNDATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md)

