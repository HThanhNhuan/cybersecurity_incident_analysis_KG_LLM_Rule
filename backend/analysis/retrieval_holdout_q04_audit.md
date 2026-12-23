# Consistency Audit Report: HOLDOUT-Q04 Evidence-Level Adjudication

**Date:** 2026-10-09  
**Auditor:** Human Adjudication with AI-Assisted Decision Support  
**Milestone:** Retrieval Holdout Benchmark Pre-Evaluation Audit  
**Target Query ID:** `HOLDOUT-Q04` (`TICKET-HOLD-004`)  
**Query Intent:** Credential exposure in plaintext container configuration  
**Query Text:** `"T1552 Unsecured Credentials credentials in files configuration bash history"`  
**Expected ATT&CK ID:** `T1552`  
**Current Annotated Targets:** 3 evidence records  

---

## 1. Executive Summary & Recommendation

- **Current Annotated Target Evidence IDs:**
  1. `bb6c8577-7a59-5e2a-b997-2e1d4d98a37e` — MITRE ATT&CK `T1552` ("Unsecured Credentials")
  2. `deb9b2ba-b51e-5e24-ba0f-8b06aee39c2e` — MITRE ATT&CK `T1552.001` ("Credentials In Files")
  3. `fe30f4fa-ace9-50d7-bed0-7ac34bd3a8f3` — MITRE ATT&CK `T1552.003` ("Shell History")
- **Total Inspected Candidate Evidence Records:** 35 candidates spanning MITRE ATT&CK, CTI-REALM, and DigitalSide.
- **Audit Finding:** In the current unified evidence catalog, there are **no additional CTI `SOURCE_CLAIM` records** directly describing plaintext container credential exposure or shell history credential exposure. The existing catalog records referencing `T1552` either belong to unrelated Kubernetes API permission enumeration (`T1552.007`), unrelated benchmark simulation ground truth scenarios (`aks_001`, `aks_002`, `aks_007`-`009`), deprecated/revoked legacy ATT&CK technique aliases (`T1081`, `T1139`), or generic detection-strategy Sigma/Analytic rules.
- **Recommendation:** **Current Q04 adjudication is verified accurate, evidence-level consistent, and does NOT require modification.** The current 3 target IDs represent the complete and authoritative evidence set directly supporting the query's information need.

---

## 2. Benchmark Relevance Principles

Per the retrieval evaluation framework:
1. **Evidence-Level Granularity:** The relevance unit is an individual `UnifiedEvidenceRecord` (`evidence_id`), not a conceptual canonical entity or high-level cluster.
2. **Direct Information Support:** Include every distinct evidence record that directly supports the query's information need without over-expanding to incidental token occurrences.
3. **Exclusion Guardrails:**
   - Do NOT include records merely because they contain the literal `T1552` token.
   - Do NOT include unrelated benchmark scenarios or simulation ground truth records.
   - Do NOT include unrelated sibling sub-techniques (e.g., registry, cloud metadata IMDS, container APIs).
   - Do NOT include detection-strategy or Sigma rules unless explicitly requested by query intent.
   - Do NOT include revoked or deprecated duplicate nodes that would penalize canonical index resolution.

---

## 3. Inspected Candidate Evidence Records

### Category A: Authoritative MITRE ATT&CK Knowledge Records

| Evidence ID | Raw Value / Technique | Normalized Value | STIX Type / Source | Decision | Detailed Rationale |
|---|---|---|---|---|---|
| `bb6c8577-7a59-5e2a-b997-2e1d4d98a37e` | Unsecured Credentials | `T1552` | `attack-pattern` (MITRE ATT&CK) | **INCLUDE (Current Target)** | Authoritative parent technique covering insecurely stored credentials in plaintext files, container configs, and shell histories across Linux and Container platforms. |
| `deb9b2ba-b51e-5e24-ba0f-8b06aee39c2e` | Credentials In Files | `T1552.001` | `attack-pattern` (MITRE ATT&CK) | **INCLUDE (Current Target)** | Authoritative sub-technique specifically detailing search of local file systems and container configs for credentials stored in plaintext files. Directly matches ticket intent. |
| `fe30f4fa-ace9-50d7-bed0-7ac34bd3a8f3` | Shell History | `T1552.003` | `attack-pattern` (MITRE ATT&CK) | **INCLUDE (Current Target)** | Authoritative sub-technique specifically detailing searching shell command history (`.bash_history`, `.zsh_history`) for passwords and secrets. Directly matches ticket intent. |
| `4d74f8a4-cc4e-5b68-a156-621ee6afd810` | Credentials in Files | `T1081` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Deprecated legacy ATT&CK ID revoked and replaced by `T1552.001` upon introduction of the sub-techniques model. Including deprecated duplicate nodes penalizes retrievers that correctly index active techniques. |
| `5fdf1b77-c9ee-520e-9dce-64e117571bfd` | Bash History | `T1139` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Deprecated legacy ATT&CK ID revoked and replaced by `T1552.003`. Same rationale as `T1081`. |
| `58ec17cd-9322-50ad-a8bc-4f22f3398cd6` | Bash History Mitigation | `Bash History Mitigation` | `course-of-action` (MITRE ATT&CK) | **EXCLUDE** | Defensive remediation (`set +o history`), not an attack pattern describing credential exposure. |
| `dbf64481-cb7c-571f-9982-dabe19584d50` | Container API | `T1552.007` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Sibling sub-technique targeting daemon APIs (Docker/Kubernetes management endpoints), distinct from plaintext configuration files on disk. |
| `effdba2b-a00f-5e28-afd4-f383f53e0157` | Credentials in Registry | `T1552.002` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Windows Registry credential exposure, irrelevant to container/Linux files. |
| `647e3371-93cb-5672-a15a-1305dacd7619` | Private Keys | `T1552.004` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Private cryptographic keys and certificates, outside the specific plaintext configuration/history scope. |
| `701142ea-db5b-53a7-aaf0-e76ee39369dd` | Cloud Instance Metadata API | `T1552.005` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Cloud IMDS endpoint query, unrelated to local configuration files. |
| `d08f6887-a5ef-5b59-8cfa-55e82d9eba7f` | Group Policy Preferences | `T1552.006` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Active Directory GPP XML cpassword exposure in Windows environments. |
| `a5042617-6e1d-567e-8671-c1fd8724f25e` | Chat Messages | `T1552.008` | `attack-pattern` (MITRE ATT&CK) | **EXCLUDE** | Chat and messaging application data, outside ticket scope. |

---

### Category B: CTI-REALM Source Claim Records

| Evidence ID | Raw Value | Context / Mapping | Role | Decision | Detailed Rationale |
|---|---|---|---|---|---|
| `d67e38fd-e6f0-5d1e-818b-a3432c03bf7f` | `T1552.007` | Kubernetes API Permission Enumeration KQL query | `SOURCE_CLAIM` | **EXCLUDE** | Maps to `T1552.007` (Container API) from an Azure K8s API audit log rule. Explicitly excluded by benchmark guidelines (unrelated Kubernetes API permission enumeration). |
| `dd8c2b56-2ede-5858-8f73-ddd1475f6104` | `T1552.007` | Kubernetes API Permission Enumeration fetch logs | `SOURCE_CLAIM` | **EXCLUDE** | Duplicate KQL mapping for `T1552.007`. Same exclusion rationale. |
| `1a5f91b1-1db2-509c-9bdc-e2fa3c56e72d` | `T1078` | Kubernetes Events Deleted KQL query | `SOURCE_CLAIM` | **EXCLUDE** | KQL query for event deletion defense evasion; carries incidental `T1552` in array list, not describing plaintext credential files. |
| `4ebf48fa-4b8f-5db8-9af9-7ba9f5e1a1ad` | `T1552` | Kubernetes Events Deleted fetch logs | `SOURCE_CLAIM` | **EXCLUDE** | Same query as above. Excluded because it does not directly support plaintext container configuration or shell history credential exposure. |
| `412f7b82-e5f0-501f-bef2-e4c78c075229` | `T1552.007` | Kubernetes Events Deleted fetch logs | `SOURCE_CLAIM` | **EXCLUDE** | Same query as above. |

---

### Category C: CTI-REALM Benchmark Scenarios (Ground Truth Records)

| Evidence ID | Simulation ID | Context / Technique | Role | Decision | Detailed Rationale |
|---|---|---|---|---|---|
| `08883a49-401d-5daa-94a1-ea2b66d9354e` | `aks_002` | `k8s_client_certificate` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Target scenario for HOLDOUT-Q08 (Certificate approval operations). Excluded from Q04 to avoid cross-query benchmark contamination. |
| `3826db04-961c-5069-a287-02dbade92897` | `aks_001` | `k8s_client_certificate` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Unrelated certificate signing scenario. |
| `e2e915ae-9247-5142-88e8-e3c256fd1a52` | `aks_007` | `k8s_dump_secrets` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Involves dumping secrets via K8s control plane, not plaintext container configs or history. |
| `b12c8758-8f25-57d1-8729-86ee18a14e1e` | `aks_008` | `k8s_dump_secrets` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Same secret dumping scenario variant. |
| `cacd9601-eba1-5281-b780-2210f9c4584b` | `aks_009` | `k8s_dump_secrets` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Same secret dumping scenario variant. |
| `948e17fd-c2f3-5bff-ae8d-c45fbff98efc` | `cloud_009` | `scenario_009` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Cloud VM credential simulation, unrelated to container config files. |
| `3d31789e-61a6-5e04-8f5c-84d9514b0792` | `cloud_012` | `scenario_012` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Cloud credential simulation, unrelated. |
| `9639b085-eddf-50d1-b493-7cad5788d2a6` | `linux_046` | `suspicious_history_recon` (`T1552`) | `BENCHMARK_GROUND_TRUTH` | **EXCLUDE** | Simulation ground truth for Linux history reconnaissance commands. Query intent targets container configuration credential exposure. |

---

### Category D: Detection Rules and Analytics

| Evidence ID | Rule Name / Analytic | Mapped Techniques | Source | Decision | Detailed Rationale |
|---|---|---|---|---|---|
| `15939512-5730-5843-a7b3-ad236832c616` | Copy Passwd Or Shadow From TMP Path | `T1552.001` | CTI-REALM (Sigma) | **EXCLUDE** | Detection rule for Linux file copy process. Detection rules are excluded unless specifically requested by query intent. |
| `29b50ddc-5660-5260-a5d9-0838543ca10c` | PUA - TruffleHog Execution - Linux | `T1083`, `T1552.001` | CTI-REALM (Sigma) | **EXCLUDE** | Detection rule for TruffleHog binary execution. |
| `674858e4-c83b-5b2a-8ff3-713292f037ac` | Linux Recon Indicators | `T1592.004`, `T1552.001` | CTI-REALM (Sigma) | **EXCLUDE** | General command-line reconnaissance pattern rule. |
| `71f8b9ac-6776-5a6c-a65a-b3de37efc7cc` | Print History File Contents | `T1592.004` | CTI-REALM (Sigma) | **EXCLUDE** | Detection rule for printing history files (`cat ~/.bash_history`). |
| `51f28842-5e6e-5af1-88e1-c5111314572d` | History File Deletion | `T1565.001` | CTI-REALM (Sigma) | **EXCLUDE** | Defense evasion / anti-forensics rule (`rm ~/.bash_history`), not credential exposure. |
| `b00c9f51-6731-5949-a0dd-4ed70dcb5b42` | Azure Keyvault Key Modified or Deleted | `T1552`, `T1552.001` | CTI-REALM (Sigma) | **EXCLUDE** | Key Vault administrative activity alert. |
| `984352e7-b1cc-5b03-987a-0381f01a7c4c` | Azure Key Vault Modified or Deleted | `T1552`, `T1552.001` | CTI-REALM (Sigma) | **EXCLUDE** | Key Vault resource modification alert. |
| `59d3cf31-32e7-5b62-bebd-25ea8914cd92` | Azure Keyvault Secrets Modified or Deleted | `T1552`, `T1552.001` | CTI-REALM (Sigma) | **EXCLUDE** | Key Vault secret modification alert. |
| `9784a1f4-dd17-5a02-906a-e9532b737ab0` | Azure Kubernetes Admission Controller | `T1078`, `T1552`, `T1552.007` | CTI-REALM (Sigma) | **EXCLUDE** | Admission controller execution alert. |
| `935ca61a-3b9b-57c9-9b38-a87afd15666b` | Analytic 1555 (HISTFILE Tampering) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Detection analytic for anti-forensics environment variable modification. |
| `b7f2d6c4-2b80-506a-b3ca-173b694f7f81` | Analytic 0521 (History File Deletion) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Detection analytic for anti-forensics deletion. |
| `bfa322df-4d30-5bb9-8b16-333ec663e4b9` | Analytic 1183 (GUI/Shell Validation) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Pre-payload execution check analytic. |
| `87a5582b-4c6e-5fd7-a47b-f281b538c892` | Analytic 1557 (PSReadLine Suppression) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | PowerShell history suppression analytic. |
| `40983432-abf6-5393-aee0-10c29810ed4a` | Analytic 0468 (History Clearing) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Command history wipe detection analytic. |
| `cbd3819f-cca3-507f-9375-066332e5b669` | Analytic 0912 (VMware Rogue VMX) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Virtualization rogue configuration analytic. |
| `7a0df43a-1f00-5334-ab7a-a5b10a8f799a` | Analytic 1153 (Unusual Path Access) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Generic unauthorized access detection analytic. |
| `05db3821-975c-5466-9e83-bd74db04da54` | Analytic 0859 (Mounted Secrets Access) | — | MITRE ATT&CK (Analytic) | **EXCLUDE** | Container mounted secret file access detection analytic. |

---

## 4. Final Target Set and Adjudication Decision

### Recommended Final Q04 Target IDs (3 Records)
1. `bb6c8577-7a59-5e2a-b997-2e1d4d98a37e` (`T1552` — Unsecured Credentials)
2. `deb9b2ba-b51e-5e24-ba0f-8b06aee39c2e` (`T1552.001` — Credentials In Files)
3. `fe30f4fa-ace9-50d7-bed0-7ac34bd3a8f3` (`T1552.003` — Shell History)

### Adjudication Status Verdict
- **Does current Q04 adjudication need editing?** **NO.**
- **Rationale:** The annotated target list is already 100% congruent with the recommended target set. Every candidate outside these three records is either a revoked duplicate, a generic detection rule, an unrelated sibling sub-technique, or a benchmark simulation scenario. The annotation is verified complete, correct, and preserved.

