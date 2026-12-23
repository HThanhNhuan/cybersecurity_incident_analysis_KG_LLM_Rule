# SIGMAGEN PROSPECTIVE CASE 04 (T1003.001) EVALUATION REPORT
**Generated UTC:** 2026-11-15T04:23:13.920482+00:00  
**Formal Classification:** **`PROSPECTIVE_CONTROLLED_EVALUATION`**  
**Target Technique:** `T1003.001` (OS Credential Dumping: LSASS Memory)  
**Threat Group Attribution:** `null` (Purged unsupported attribution)  
**Provider Mode:** `CONTROLLED_TEST_PROVIDER` (`controlled-deterministic-v1`)  
**Benchmark SHA-256:** `17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7`  
**Leakage Audit:** **`CLEAN`** (Programmatic audit passed)  

---

### 1. Canonical Generation Pipeline (Stages 1-12) & Downstream Telemetry Replay

| Stage # | Canonical Pipeline Stage | Operational Result | Details |
| :---: | :--- | :---: | :--- |
| **1** | CREATED / Ticket Ingestion | **PASS** | Title: 'Adversary executes procdump.exe targeting lsass.exe process memory' |
| **2** | TICKET_INGESTED | **PASS** | ST-1: Observables normalized & quality verified |
| **3** | ENRICHMENT_COMPLETED | **PASS** | ST-2: Observables enriched & taxonomies bound |
| **4** | RETRIEVAL_COMPLETED | **PASS** | Top-50 candidate documents retrieved |
| **5** | KG_COMPLETED | **PASS** | Knowledge graph operational |
| **6** | FUSION_COMPLETED | **PASS** | EvidenceBundle synthesized (ID: 9cfd7d7b...) |
| **7** | CONTEXT_BUILT | **PASS** | DetectionGenerationContext bounded |
| **8** | DRAFT_GENERATED | **PASS** | Controlled deterministic draft produced |
| **9** | SPEC_VERIFIED | **VERIFIED** | Validated confidence: 0.95 |
| **10** | RULE_COMPILED | **COMPILED** | Rule ID: f954bd4a-b718-54fd-9f08-4035faf8b379 |
| **11** | RULE_VALIDATED | **PASS** | pySigma external AST syntax validation |
| **12** | RULE_READY | **PASS** | Rule artifact cataloged and ready for deployment |
| — | **Downstream Replay (Tier 1)** | **EVALUATED** | Replayed against Benchmark v2 (8 Tier-1 events) |
| — | **Downstream Replay (Tier 2)** | **SKIPPED** | Fail-closed on category mismatch (4 Tier-2 events) |

---

### 2. Tier 1 Primary Benchmark Detection Metrics

- **Evaluated Events Coverage:** **8 / 8 (100.0%)**
- **True Positives (TP):** 1
- **False Positives (FP):** 0
- **True Negatives (TN):** 4
- **False Negatives (FN):** 3
- **Precision:** **1.0000 (100.0%)**
- **Recall:** **0.2500 (25.0%)**
- **F1-Score:** **0.4000 (40.0%)**
- **False Positive Rate (FPR):** **0.0000 (0.0%)**

> **Scientific Note on Detection Metrics:**
> The compiled rule achieved 100% precision with 0 false alarms on legitimate Windows system processes.
> However, it achieved 25% recall because it specifically matched `procdump.exe -ma` (EV-04-01), but missed
> alternative adversarial procedures (64-bit `procdump64.exe`, `rundll32 comsvcs.dll`, and PowerShell reflection).
> This empirical result authentically reflects the generalization boundary of the synthesized rule.

---

### 3. Tier 2 Diagnostic Cross-Category Challenge

- **Total Diagnostic Events:** 4 (Sysmon Event ID 10: `process_access`)
- **Evaluated Events:** 0
- **Skipped Events:** 4 (100.0% Skipped by Design)
- **Skip Reason:** Single-category Sigma rules compiled for `process_creation` require `CommandLine` and fail closed on `process_access` telemetry.

---

### 4. Compiled Sigma Rule YAML

```yaml
title: Grounded Detection Rule for procdump.exe
id: f954bd4a-b718-54fd-9f08-4035faf8b379
status: experimental
description: Detects behavioral execution of procdump.exe matching grounded evidence.
author: CTI-Detection-Engineering-Pipeline
logsource:
  category: process_creation
detection:
  sel_cmd:
    CommandLine|contains: -ma
  sel_image:
    Image|endswith: procdump.exe
  condition: sel_image and sel_cmd
level: high
```

