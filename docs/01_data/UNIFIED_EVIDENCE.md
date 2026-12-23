# Unified Evidence Model & Extraction

This document describes the unified data representation used to integrate heterogeneous cyber threat intelligence into a standardized, provenance-tracked evidence store.

---

## 1. Unified Evidence Record Schema

Implemented in `backend/models/evidence.py`, the `UnifiedEvidenceRecord` unifies empirical indicators, narrative claims, reference knowledge, and benchmark definitions into a common schema.

### Core Fields & Invariants:
- **`evidence_id`**: Deterministic UUIDv5 generated from a fixed namespace and canonical hash basis.
- **`source`**: Enumeration of evidence origins (`DIGITALSIDE`, `CTI_REALM`, `MITRE_ATTACK`).
- **`source_record_id`**: Grounded upstream native identifier (e.g., STIX ID, MISP attribute UUID, report identifier).
- **`source_record_hash`**: SHA-256 digest computed over the canonical JSON representation of the raw record (`RecordHashBasis.CANONICAL_JSON`).
- **`source_revision`**: Exact git commit hash or version identifier of the upstream source dataset.
- **`char_span`**: Tuple `[start, end]` recording exact Unicode code point offsets within the source narrative (100% preserved for narrative claims).
- **`raw_value` & `normalized_value`**: Unedited source literal alongside RFC-compliant normalized representation (e.g., lowercased domain, defanged IP address).
- **`evidence_type`**: Technical observable or entity type (`INDICATOR`, `ENTITY`, `TECHNIQUE`, `TELEMETRY`, `DETECTION`).

---

## 2. Typed Evidence Roles

To prevent synthetic circularity and preserve scientific integrity, every record is explicitly categorized into one of five roles:

| Role | Definition | Source Examples | Downstream Usage |
|---|---|---|---|
| **`OBSERVATION`** | Raw empirical observables from live or historical threat feeds. | DigitalSide network IoCs, file sighting hashes. | Indicator matching, IOC grounding. |
| **`SOURCE_CLAIM`** | Assertions extracted from unstructured or semi-structured threat reports. | Extracted threat actor names, malware attributions, narrative IP mentions. | Knowledge graph construction, context expansion. |
| **`REFERENCE_KNOWLEDGE`** | Authoritative curated knowledge bases and taxonomies. | MITRE ATT&CK techniques, tactics, software objects. | Ground truth alignment, detection taxonomy mapping. |
| **`BENCHMARK_GROUND_TRUTH`** | Authoritative ground-truth evaluation definitions and target queries. | CTI-REALM simulation answers and scenarios. | **Evaluation only** (strictly isolated from runtime expansion). |
| **`DERIVED`** | Entities synthesized through entity resolution, correlation, or multi-hop inference. | Resolved canonical entities, fused multi-source clusters. | Query expansion and candidate scoring. |

---

## 3. Extraction & Corpus Statistics

As documented during initial corpus freezing (`outputs/evidence_extraction_report.txt`):

- **Total Unified Evidence Records:** 11,581
- **Total Structured Relationships:** 22,340
- **Total Discarded/Skipped Items:** 771
  - Invalid TLDs: 334
  - Ambiguous aliases: 264
  - Non-domain filenames: 150
  - Unregistered techniques: 13
  - Property tokens: 10

### Source Breakdown:
1. **DigitalSide OSINT:** 5,632 records (CSV: 2,254, MISP: 2,639, STIX: 739).
2. **MITRE ATT&CK:** 4,820 objects (+ 21,262 structural relationships).
3. **CTI-REALM Narrative Reports:** 737 claims extracted across 37 reports.
4. **CTI-REALM Benchmark:** 392 records across 50 benchmark tasks.

---

## 4. Cross-References

- External Datasets: [DATA_SOURCES.md](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md)
- Entity Resolution: [ENTITY_RESOLUTION.md](file:///C:/CT502H/thesis-cti/docs/01_data/ENTITY_RESOLUTION.md)
- Evidence Quality & Cleaning: [EVIDENCE_QUALITY.md](file:///C:/CT502H/thesis-cti/docs/01_data/EVIDENCE_QUALITY.md)
- Downstream Evidence Fusion: [EVIDENCE_FUSION.md](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md)

