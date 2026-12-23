# External Data Sources & Acquisition

This document details the external datasets, schemas, profiling results, and ingestion boundaries utilized across the `thesis-cti` research pipeline.

---

## 1. External Data Catalog

The project integrates three primary heterogeneous data sources representing benchmark challenges, authoritative threat taxonomies, and empirical open-source threat intelligence feeds:

| Collection | Dataset Path / Commit | Source Type & Format | Verified Object Counts | Role in Thesis |
|---|---|---|---|---|
| **CTI-REALM** | `datasets/inspect_evals/` | Simulation benchmark (JSONL) | 50 Stratified tasks (`aks_001` - `aks_050`), 37 Narrative reports, 392 Evidence items | Benchmark evaluation scenarios, narrative threat intelligence, and telemetry mappings. |
| **MITRE ATT&CK** | `datasets/mitre_attack/enterprise-attack.json` | STIX 2.1 JSON (Enterprise v19.2) | 26,086 STIX objects (858 techniques, 191 threat groups, 733 malware, 21,262 relationships) | Authoritative reference taxonomy for tactics, techniques, software, and structural threat links. |
| **DigitalSide Threat-Intel** | `datasets/Threat-Intel/` (`dddead2`) | OSINT IoC feeds (CSV, MISP JSON, STIX 2.1) | 1,062 CSV feeds (81,690 rows), 1,063 MISP events, 1,053 STIX bundles | Empirical real-world observable feed capturing ongoing malware campaigns, drop URLs, and network IoCs. |

---

## 2. In-Depth Source Profiling

### 2.1 CTI-REALM Benchmark Suite
- **Location:** `datasets/inspect_evals/src/inspect_evals/cti_realm/`
- **Core Files:**
  - `dataset_samples_stratified_50.jsonl`: 50 detection engineering scenario descriptions.
  - `dataset_answers_stratified_50.jsonl`: Corresponding ground-truth detection queries and answer logic.
  - `reports.jsonl`: 37 narrative threat intelligence reports.
  - `telemetry/`: Physical telemetry log streams in JSONL (e.g., `aksaudit.jsonl`).
- **Foreign Key Determinism:**
  - `sample.id` $\leftrightarrow$ `answer.id` is **strictly deterministic** (1-to-1 primary key join).
  - Telemetry source names map deterministically to table filenames.
  - **Critical Boundary:** Narrative reports (`reports.jsonl`) have **NO deterministic foreign keys** to the 50 detection engineering samples. Narrative claims must remain logically isolated from benchmark tasks to prevent synthetic circularity.

### 2.2 MITRE Enterprise ATT&CK v19.2
- **Location:** `datasets/mitre_attack/enterprise-attack.json`
- **Specification:** STIX 2.1 / ATT&CK spec 3.3.0.
- **Verified Taxonomy Breakdown:**
  - `attack-pattern`: 858 total (709 active: 233 root techniques, 476 sub-techniques; 149 revoked, 12 deprecated).
  - `intrusion-set`: 191 total (185 active, 6 revoked).
  - `malware`: 733 objects.
  - `tool`: 95 objects.
  - `campaign`: 56 objects.
  - `x-mitre-tactic`: 15 tactics.
  - `x-mitre-analytic`: 1,758 analytics.
  - `x-mitre-detection-strategy`: 699 strategies.
  - `relationship`: 21,262 structural links.

### 2.3 DigitalSide Threat-Intel OSINT
- **Location:** `datasets/Threat-Intel/`
- **Git Commit:** `dddead29ee40ec97cea4776f0c73ea13f4f5edc9`
- **Indicator Breakdown (CSV Feeds):**
  - IPv4: 23,316 records (21,650 unique).
  - Domains: 476 records (139 unique).
  - URLs: 36,965 records (36,962 unique).
  - MD5 / SHA1 / SHA256: 3,136 records each (2,648 unique MD5; 2,647 unique SHA1/SHA256).
- **Corpus Invariant:** Zero direct IoC overlap exists between DigitalSide feeds (real-world Internet observables) and CTI-REALM reports (private RFC 1918 addresses such as `10.130.8.242` and static lab binaries).

---

## 3. Discovered Incompatibilities & Pipeline Handling

1. **Tactic TA0005 Naming:** STIX object `x-mitre-tactic--2558fd61...` retains raw name `"Stealth"` in Enterprise STIX 2.1, while ATT&CK UI displays `"Defense Evasion"`. The pipeline preserves the source STIX name without ad-hoc rewriting.
2. **Mobile ATT&CK IDs:** CTI-REALM reports reference `T1453` and `T1453.002` (MITRE Mobile matrix, absent from `enterprise-attack.json`). Pipeline flags them as external/unverified without aborting extraction.
3. **Cross-Format Duplication:** DigitalSide CSV and MISP representations share internal UUIDs; STIX2 feeds assign independent UUIDs, linked transitively via normalized observable values.

---

## 4. Cross-References

- Unified Evidence Model: [UNIFIED_EVIDENCE.md](file:///C:/CT502H/thesis-cti/docs/01_data/UNIFIED_EVIDENCE.md)
- Evidence Quality & Cleaning: [EVIDENCE_QUALITY.md](file:///C:/CT502H/thesis-cti/docs/01_data/EVIDENCE_QUALITY.md)
- Canonical Entity Resolution: [ENTITY_RESOLUTION.md](file:///C:/CT502H/thesis-cti/docs/01_data/ENTITY_RESOLUTION.md)

