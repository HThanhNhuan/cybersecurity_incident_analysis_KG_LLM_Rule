# Domain Canonical Entities Removal Audit Report

**Generated:** 2026-10-08T08:38:56.545736+00:00  
**Comparison Scope:** Entity Resolution v1.1 Baseline vs. Entity/Evidence Quality v1.2.1  
**Catalog Scope:** DigitalSide Threat-Intel Feeds (100 files experiment limit), CTI-REALM Reports & Benchmark, MITRE ATT&CK STIX 2.1  

---

## 1. Executive Summary

This audit evaluates all domain canonical entities removed between Entity Resolution v1.1 and Entity/Evidence Quality v1.2.1 to verify that exclusions result from stricter typing and evidence routing rather than regression of legitimate domain indicators.

- **Total v1.1 Domain Canonical Entities:** 459
- **Total v1.2.1 Domain Canonical Entities:** 85
- **Exact Excluded Count:** 374 domain canonical entities were excluded after stricter typing/filtering.
- **Possible Valid Domains Flagged:** 0
- **Manual Review Sample Size:** 30 stratified samples (seed=502).

> **Important Evaluation Notice:**  
> The five known manual adjudication failure cases from the v1.1 evaluation are confirmed fixed. However, corpus-wide correctness across all excluded items is not claimed until spot-check manual review is completed.

---

## 2. Removal Reason Distribution

Every excluded canonical domain was traced to upstream source records and classified into exactly one primary removal reason:

| Removal Reason | Excluded Count | % of Excluded | Upstream Source & Metadata Details |
|---|---|---|---|
| `unsupported_indicator_type` | 178 | 47.6% | DigitalSide MISP attributes with `type: "float"` (PE section entropy scores, fuzzy similarity metrics). Naively accepted in v1.1 due to dot presence. |
| `filename_or_file_artifact` | 118 | 31.6% | DigitalSide attributes with `type: "filename"` or `type: "file"` (e.g. `.exe`, `.dll`, `.bin`, `.sh`, `.apk`, `.zip`, `.doc`). |
| `iso_timestamp` | 63 | 16.8% | DigitalSide attributes with `type: "datetime"`. In v1.1, colon truncation converted ISO timestamps (e.g. `2024-10-15T06:34:43...`) into `domain:2024-10-15t06`. |
| `kubernetes_api_group` | 15 | 4.0% | CTI-REALM narrative report schema identifiers (e.g. `authorization.k8s.io`, `rbac.authorization.k8s.io`). Routed away from network IOC domain extraction. |
| `invalid_hostname_structure` | 0 | 0.0% | Hostnames violating RFC syntax without explicit upstream indicator metadata. |
| `property_or_schema_token` | 0 | 0.0% | Generic data model/property schema tokens. |
| `other` | 0 | 0.0% | Uncategorized or ambiguous items. |
| **Total Excluded** | **374** | **100.0%** | **Unresolved or uncertain count: 0** |

---

## 3. Conservative Detector for Possible Valid Domains

A conservative detector was applied across all 374 excluded items using the following rules:
1. Valid FQDN syntax (alphanumeric labels, valid alpha TLD 2–24 characters).
2. Not timestamp-like (no ISO date pattern `YYYY-MM-DD` or datetime type).
3. Not a structural filename (no underscores, path separators, or non-TLD file extensions).
4. Not a known Kubernetes API namespace (does not end in `.k8s.io` or `.kubernetes.io`).
5. Not clearly marked filename, file, attachment, datetime, float, or imphash by upstream source metadata.

### Detector Findings
- **Total Flagged as `possible_valid_domain`:** 0
- **Audit Assessment:** All 374 excluded entities possessed explicit non-domain provenance. For example, while `chrome-upgrade.zip` syntactically uses a valid DNS TLD (`.zip`), its upstream DigitalSide MISP record is explicitly typed as `type: "filename"` with category `"Payload delivery"`. Consequently, it was appropriately excluded from network domain canonical entities without false-positive loss of legitimate network IOCs.

---

## 4. Verification of the 5 Known Adjudication Failure Cases

The five known failure cases identified during the 50-sample ER v1.1 manual adjudication are verified fixed:

| Sample ID | Canonical Value in v1.1 | v1.1 Root Cause | v1.2.1 Status | Primary Removal Reason |
|---|---|---|---|---|
| **det-sample-04** | `domain:2024-10-15t06` | ISO timestamp truncated at colon | **EXCLUDED** | `iso_timestamp` |
| **det-sample-15** | `domain:67065b4c84713_javiles.exe` | Binary payload filename parsed as domain | **EXCLUDED** | `filename_or_file_artifact` |
| **strong-sample-07** | `domain:authorization.k8s.io` | K8s API group parsed as network IOC | **EXCLUDED** | `kubernetes_api_group` |
| **strong-sample-11** | `domain:rbac.authorization.k8s.io` | K8s API group parsed as network IOC | **EXCLUDED** | `kubernetes_api_group` |
| **strong-sample-13** | `domain:admissionregistration.k8s.io` | K8s API group parsed as network IOC | **EXCLUDED** | `kubernetes_api_group` |

---

## 5. Stratified Manual Spot-Check Sample (N=30, seed=502)

To ensure empirical auditability without relying solely on automated classification, a stratified sample of 30 removed domains was generated with fixed random seed 502:

- `filename_or_file_artifact`: 10 samples (includes `.exe`, `.dll?ex=...`, `.zip`, `.mipsel`, `.apk`, `.pdf.lnk`)
- `unsupported_indicator_type`: 8 samples (diverse entropy and similarity floats)
- `iso_timestamp`: 7 samples (timestamps spanning 2018–2024)
- `kubernetes_api_group`: 5 samples (Kubernetes RBAC, admission, and ingress API namespaces)

The sample file has been written to:
`outputs/v1_2_comparison/domain_removal_review_sample.json`

All `manual_review` fields (`removal_correct`, `actually_valid_domain`, `notes`) are initialized to `null` for independent human adjudication.
