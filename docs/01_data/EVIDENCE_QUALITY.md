# Evidence Quality & Cleaning (v1.2 & v1.2.1)

This document details the quality engineering rules, false-positive elimination mechanisms, domain-removal audits, and corpus impact that produced the frozen `entity-evidence-v1.2.1` baseline.

---

## 1. Upstream Quality Rules Implemented

Following manual adjudication of Entity Resolution v1.1, five structural filtering rules were integrated into `NormalizationService` and upstream loaders:

1. **ISO Timestamps Are Not Indicators:**  
   DigitalSide MISP datetime strings (e.g., `2024-10-15T06:34:43`) were previously truncated at the first colon by generic parsers and ingested as spurious domains (`domain:2024-10-15t06`). Rule: Datetime attributes are routed exclusively to `SOURCE_CONTEXT`; ISO timestamp strings are strictly rejected from indicator extraction.
2. **Filenames Are Not Automatically Indicators:**  
   Binary payload filenames (e.g., `67065b4c84713_Javiles.exe`) were naively parsed as domain names due to dot-delimited extensions. Rule: File attributes are typed as `OBSERVATION` file artifacts; strings containing executable extensions (`.exe`, `.dll`, `.bin`, `.lnk`) or underscores are prohibited from the domain entity namespace.
3. **Kubernetes API Group Filtering:**  
   Kubernetes schema identifiers in CTI-REALM reports (`authorization.k8s.io`, `rbac.authorization.k8s.io`, `admissionregistration.k8s.io`) were erroneously treated as network IoC domains. Rule: Strings matching `.k8s.io` and `.kubernetes.io` schema patterns are routed away from network indicator extraction.
4. **Context-Aware Modern TLD Handling:**  
   Distinguishes legitimate modern TLD network domains (e.g., `.zip`, `.mov`, `.io`) from delivery files using semantic context rather than naive suffix blacklists. For example, valid network domains like `conn.masjesu.zip` are preserved, while delivery files like `chrome-upgrade.zip` (typed with payload context) are excluded.
5. **Cryptographic Hash Namespace Cleaning:**  
   26 import hash (`imphash`) values naively ingested into the MD5 namespace were identified and purged, preserving 100% of authentic file MD5 digests.

---

## 2. Corpus Impact: v1.1 vs. v1.2.1 Comparison

The structural quality rules eliminated 482 spurious canonical entities without losing any legitimate threat actors, techniques, or IP indicators:

| Entity Type | v1.1 Count | v1.2.1 Count | Delta | Diagnostic Note |
|---|---|---|---|---|
| **`domain`** | 459 | 85 | **-374** | Spurious floats, timestamps, filenames, and K8s API groups eliminated |
| **`md5`** | 414 | 388 | **-26** | 26 imphash values removed; zero authentic MD5 hashes lost |
| **`url`** | 362 | 280 | **-82** | Malformed URLs containing timestamp or float hostnames removed |
| **`ipv4`** | 94 | 94 | **0** | 100% authentic indicator preservation |
| **`attack_technique`** | 723 | 723 | **0** | 100% taxonomy preservation |
| **`attack_tactic`** | 15 | 15 | **0** | 100% taxonomy preservation |
| **`threat_actor`** | 459 | 459 | **0** | 100% threat group preservation |
| **`malware`** | 733 | 733 | **0** | 100% malware family preservation |
| **`tool`** | 95 | 95 | **0** | 100% tool preservation |
| **`campaign`** | 56 | 56 | **0** | 100% campaign preservation |
| **`cve`** | 3 | 3 | **0** | 100% CVE vulnerability preservation |
| **Total Canonical Entities** | **4,195** | **3,713** | **-482** | **Clean, validated threat ontology** |

---

## 3. Manual Domain-Removal Audit

To rigorously verify that no legitimate network indicators were erroneously discarded, an exhaustive audit was performed on all 374 excluded domains (`outputs/v1_2_comparison/domain_removal_audit_report.md`):

### 3.1 Exclusion Category Distribution (N=374)
- **`unsupported_indicator_type`**: 178 ($47.6\%$) — DigitalSide MISP float attributes (e.g. PE entropy metrics).
- **`filename_or_file_artifact`**: 118 ($31.6\%$) — Payload delivery filenames.
- **`iso_timestamp`**: 63 ($16.8\%$) — Truncated datetime attributes.
- **`kubernetes_api_group`**: 15 ($4.0\%$) — Kubernetes API schema tokens.

### 3.2 Stratified Human Spot-Check Audit (N=30, seed=502)
- **Sample Hash:** `AFE20E68A8C4040EEEAEBC4CBE12D0D853E92275C9CE90EB0A7D9032B0C9D92A`
- **Audit Findings:**
  - Removal Precision: **100.0% (30 / 30)** removals verified correct.
  - Valid Domain Loss: **0.0% (0 / 30)** valid domains lost.
- **Authoritative Tag:** `entity-evidence-v1.2.1` (Commit `7da261b`, 2026-10-08).

---

## 4. Cross-References

- External Datasets: [DATA_SOURCES.md](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md)
- Unified Evidence Records: [UNIFIED_EVIDENCE.md](file:///C:/CT502H/thesis-cti/docs/01_data/UNIFIED_EVIDENCE.md)
- Entity Resolution: [ENTITY_RESOLUTION.md](file:///C:/CT502H/thesis-cti/docs/01_data/ENTITY_RESOLUTION.md)
- Knowledge Graph Construction: [KG_FOUNDATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md)

