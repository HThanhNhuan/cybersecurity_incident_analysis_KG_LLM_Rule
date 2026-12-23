# Phase ST-1: Security Ticket Ingestion, Observable Extraction, Normalization & Quality Gate Report

**Document ID:** `outputs/security_ticket_st1/st1_report.md`  
**Date of Execution:** October 14, 2026 (Updated October 15, 2026 for ST-2.3.1)  
**Pipeline Stage:** Runtime Ingestion Boundary (Phase ST-1)  
**Downstream Baselines:** Retrieval v1.1 (Hybrid RRF) + KG Method D (ADAPTIVE-KG-RERANK) + Evidence Fusion v1.1  
**Implementation Location:** `backend/tickets/`  
**Status:** Verification & Evaluation Complete — 100% Tests Passing (67 ST-1 tests, 60 ST-2 tests, 36 EF tests, 126 KG tests, 289 cumulative tests) — READY FOR FREEZE pending final review

---

## 1. Executive Summary & Scientific Goal

Phase ST-1 resolves the critical runtime input boundary that precedes hybrid evidence retrieval and knowledge graph expansion:

> **Research Question:** Can heterogeneous raw ticket input from a Browser Extension, analyst entry, or replayed alert be deterministically converted into a validated, normalized SecurityTicket suitable for downstream retrieval without relying on ungrounded LLM inference?

**Scientific Classification Notice:**  
ST-1 deterministically transforms heterogeneous raw security-ticket input into a validated and normalized runtime representation. ST-1 does **NOT** claim that the system "automatically understands cyber attacks", nor does it perform semantic CTI enrichment. Extraction of MITRE ATT&CK technique IDs (such as `T1059.001`) is strictly syntax-level based on literal pattern matching; semantic behavior-to-ATT&CK inference is outside ST-1/ST-2 scope and deferred to downstream components / future LLM stages.

---

## 2. Existing SecurityTicket Model Audit & Compatibility Map

The historical model at [`backend/models/security_ticket.py`](file:///C:/CT502H/thesis-cti/backend/models/security_ticket.py) was audited across all usages in `backend/` and `tests/`. It structurally combined early ingestion fields with later-stage retrieval, LLM reasoning, and detection engineering fields:

| Existing Field | Current Type | ST-1 Meaning & Handling | Pipeline Stage Ownership |
| :--- | :--- | :--- | :---: |
| `ticket_id` | `str` | Deterministic UUIDv5 identifier | **ST-1 (Owned)** |
| `ingestion_source` | `str` | Ingestion channel (e.g. browser_extension, analyst_manual) | **ST-1 (Owned)** |
| `created_at` | `datetime` | Ingestion timestamp | **ST-1 (Owned)** |
| `telemetry` | `BrowserTelemetry` | Kept for backward compatibility; synchronized from title, narrative, source URL/domain | **ST-1 (Synchronized)** |
| `iocs` | `List[IOCItem]` | Kept for backward compatibility; synchronized from ST-1 `observables` | **ST-1 (Synchronized)** |
| `severity` | `TicketSeverity` | Report or initial alert severity (INFO..CRITICAL) | **ST-1 (Owned)** |
| `title` | `str` | First-class sanitized headline on `NormalizedSecurityTicket` | **ST-1 (New/Owned)** |
| `description` | `str` | First-class sanitized narrative context | **ST-1 (New/Owned)** |
| `source_url` | `Optional[str]` | First-class normalized source URL | **ST-1 (New/Owned)** |
| `source_domain` | `Optional[str]` | Derived FQDN domain from source URL | **ST-1 (New/Owned)** |
| `analyst_note` | `Optional[str]` | First-class sanitized analyst annotation | **ST-1 (New/Owned)** |
| `observables` | `List[NormalizedObservable]` | Full ST-1 observable schema with occurrences, scope, actions | **ST-1 (New/Owned)** |
| `quality` | `TicketQualityReport` | Full diagnostic quality gate report | **ST-1 (New/Owned)** |
| `ingestion_provenance` | `IngestionProvenance` | Ingestion metadata, versions, and SHA-256 raw content hash | **ST-1 (New/Owned)** |
| `normalization_metadata`| `Dict[str, Any]` | Content trust tag (`untrusted_external_text`) and diagnostics | **ST-1 (New/Owned)** |
| `cti_matches` | `List[CTIMatch]` | Default `[]`; NOT populated in ST-1 | *Future Stage (Retrieval/ST-2)* |
| `mitre_mapping` | `List[MITREMapping]` | Default `[]`; NOT populated in ST-1 | *Future Stage (Downstream Semantic/LLM Stage)* |
| `evidence_scores` | `Dict[str, float]` | Default `{}`; NOT populated in ST-1 | *Future Stage (EF-1)* |
| `llm_claims` | `List[LLMClaim]` | Default `[]`; NOT populated in ST-1 | *Future Stage (LLM/Synthesis)* |
| `verification_results`| `List[VerificationResult]` | Default `[]`; NOT populated in ST-1 | *Future Stage (Verification)* |
| `graph_reasoning_score`| `Optional[float]` | Default `None`; NOT populated in ST-1 | *Future Stage (KG Method D)* |
| `reasoning_paths` | `List[GraphReasoningPath]` | Default `[]`; NOT populated in ST-1 | *Future Stage (KG Method D)* |
| `final_confidence` | `Optional[float]` | Default `None`; NOT populated in ST-1 | *Future Stage (Decision)* |
| `verdict` | `ThreatVerdict` | Default `UNKNOWN`; NOT populated in ST-1 | *Future Stage (Decision)* |
| `generated_rules` | `List[DetectionRule]` | Default `[]`; NOT populated in ST-1 | *Future Stage (Sigma/KQL)* |
| `recommendation` | `Optional[str]` | Default `None`; NOT populated in ST-1 | *Future Stage (Recommendation)* |

**Compatibility Boundary:** `NormalizedSecurityTicket` inherits directly from `SecurityTicket` and is backward-compatible with tested downstream interfaces (empirically verified against `ExactMatchRetriever`, `QueryRouterService`, and `EvidenceFusionService`).

---

## 3. Architecture & Data Flow Pipeline

The ST-1 pipeline consists of five deterministic processing stages:

```
+-----------------------------------------------------------------------------------------+
|                                  RAW SECURITY INPUT                                     |
|                               (RawSecurityTicketInput)                                  |
|   - source (browser_extension, analyst_manual, alert_replay, api)                       |
|   - source_url, page_title, raw_text, analyst_note                                      |
|   - submitted_observables[] (type, value, confidence, tags)                             |
+-----------------------------------------------------------------------------------------+
                                           │
                                           ▼
+-----------------------------------------------------------------------------------------+
|                               TICKET INGESTION SERVICE                                  |
|                                                                                         |
|   1. Text Sanitization & Security Boundary:                                             |
|      - Strips null bytes (\x00) and dangerous control characters                        |
|      - Strips HTML tags deterministically (DATA boundary: zero HTML execution)          |
|      - Normalizes whitespace, preserves command/regex/path punctuation                  |
|      - Assigns content_trust = "untrusted_external_text"                                |
|      - Computes SHA-256 raw_content_hash across all raw inputs                          |
|                                                                                         |
|   2. Candidate Observable Extraction & Budget Enforcement:                              |
|      - Text regex extraction across source_url, raw_text, analyst_note                  |
|      - Ingests submitted_observables (never trusted blindly)                            |
|      - Enforces max_observables_per_ticket candidate budget                             |
|      - Records observable_candidates_total, processed, and truncated                    |
|      - Generates non-silent quality warning if truncation occurs                        |
|      - Preserves character offsets (char_span) for text-extracted candidates            |
|      - Prevents duplicate extraction of domain spans inside URL spans                   |
|                                                                                         |
|   3. Normalization, Refanging & Validation (ObservableNormalizer):                      |
|      - Defanged CTI refanging: hxxp->http, [.]->., (.)->., [:]->:, strip brackets       |
|      - IPv4 & IPv6 validation via python ipaddress; annotates NetworkScope              |
|      - Domain validation with strict Evidence Quality v1.2.1 lessons:                    |
|        * Rejects ISO timestamps, numeric floats, filenames (*.exe, *.dll, *.bin, etc.)  |
|        * Rejects Kubernetes API groups (*.k8s.io, *.kubernetes.io)                      |
|      - URL canonicalization & domain derivation                                         |
|      - Hash hex validation (MD5=32, SHA1=40, SHA256=64); auto-reclassifies type         |
|      - CVE syntax validation (CVE-YYYY-NNNN...); ATT&CK technique ID syntax             |
|                                                                                         |
|   4. Deduplication & Provenance Merging:                                                |
|      - Deduplicates strictly by (type, normalized_value)                                |
|      - Merges all occurrence records, raw forms, spans, confidence, and tags union      |
|                                                                                         |
|   5. Diagnostic Quality Gate (TicketQualityGate):                                       |
|      - Rule-based decision: PASS, PASS_WITH_WARNINGS, or REJECT                         |
|      - Computes explainable scores: completeness, validity, content signal, provenance  |
|      - Generates diagnostic warnings, errors, and rejected candidate inventory          |
|                                                                                         |
|   6. Deterministic Identifier & Ticket Construction:                                    |
|      - ticket_id = UUIDv5(source + source_url + title + text[:500] + obs_keys)          |
|      - raw_content_hash maintained as separate verbatim SHA-256 provenance digest        |
+-----------------------------------------------------------------------------------------+
                                           │
                                           ▼
+-----------------------------------------------------------------------------------------+
|                              NORMALIZED SECURITY TICKET                                 |
|                             (NormalizedSecurityTicket)                                  |
|   - ticket_id (UUIDv5)                     - observables[] (NormalizedObservable)       |
|   - title, description, source_url/domain  - quality (TicketQualityReport)              |
|   - analyst_note, severity                 - ingestion_provenance (IngestionProvenance) |
|   - telemetry & iocs (backward compatible) - normalization_metadata                     |
+-----------------------------------------------------------------------------------------+
                                           │
                                           ▼
+-----------------------------------------------------------------------------------------+
|                        DOWNSTREAM RETRIEVAL & FUSION ADAPTER                            |
|   normalized_ticket_to_retrieval_input(ticket):                                         |
|   - query_text   = sanitized title + description + analyst_note                         |
|   - iocs         = [(type, normalized_value)...]                                        |
|   - attack_ids   = [T1059.001...] (syntax-extracted IDs only)                           |
|   - canonical_ids= [] (zero speculative canonical IDs)                                  |
+-----------------------------------------------------------------------------------------+
```

---

## 4. Supported Observable Types & Normalization Rules

| Observable Type | Syntax / Validation Rule | Refanging & Normalization Actions | Scope / Special Annotations |
| :--- | :--- | :--- | :--- |
| **`ipv4`** | `ipaddress.IPv4Address` validation | `refang_dot` (`[.]`, `(.)`), `strip_brackets` | `NetworkScope`: public, private, loopback, link_local, documentation, reserved |
| **`ipv6`** | `ipaddress.IPv6Address` validation | Lookaround boundaries for colons, canonical compression | `NetworkScope`: public, private, loopback, link_local, documentation, reserved |
| **`domain`** | FQDN regex `^[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,24}$` | `refang_dot`, lowercase, trailing dot stripped | Rejects timestamps, filenames (`.exe`, `.dll`, `.bin`, `.lnk`), K8s API schemas (`*.k8s.io`, `*.kubernetes.io`), numeric floats |
| **`url`** | Valid scheme (`http`, `https`, `ftp`) + host | `refang_scheme` (`hxxp`, `hxxps`, `fxp`), `refang_dot`, `refang_colon` | Drops fragment `#`; automatically derives separate `domain` observable if host is FQDN |
| **`md5`** | 32 hexadecimal characters | Lowercase, whitespace stripped | Reclassified deterministically if length mismatch |
| **`sha1`** | 40 hexadecimal characters | Lowercase, whitespace stripped | Reclassified deterministically if length mismatch |
| **`sha256`** | 64 hexadecimal characters | Lowercase, whitespace stripped | Reclassified deterministically if length mismatch |
| **`cve`** | `CVE-\d{4}-\d{4,}` format | Unicode hyphen normalization, uppercase | Syntax-level validation only |
| **`attack_technique_id`** | `^T\d{4}(?:\.\d{3})?$` | Uppercase | Strict literal syntax matching only; zero semantic inference |
| **`email`** | `^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$` | `refang_at` (`[@]`), `refang_dot`, lowercase | Standard RFC format |

---

## 5. Ticket Quality Gate & Deterministic Scoring Formula

### 5.1 Rule-Based Decision Logic
- **`REJECT`:**
  - Entire input is empty or whitespace only.
  - Non-empty text is below minimum reject length ($< 15$ characters) and 0 valid observables exist.
  - All submitted observables are malformed/rejected and no meaningful narrative exists.
  - Input contains only noise tokens (e.g. single ISO timestamp, filename, or K8s schema).
- **`PASS_WITH_WARNINGS`:**
  - Meaningful narrative exists ($\ge 30$ chars), but 0 valid technical observables were extracted.
  - Valid observables exist, but some submitted/extracted candidates were malformed and dropped.
  - Source URL was provided but failed URL validation.
  - Observable candidate budget limit was exceeded (`observable_candidates_truncated > 0`); warning recorded and metadata exposed.
- **`PASS`:**
  - Usable signal exists, valid technical observables exist, narrative context exists, and 0 critical errors or dropped candidates occurred.

### 5.2 Diagnostic Quality Score Formula
Diagnostic scores range strictly within $[0.0, 1.0]$:
$$Q_{\text{ticket}} = (0.25 \times S_{\text{completeness}}) + (0.35 \times S_{\text{observable\_validity}}) + (0.25 \times S_{\text{content\_signal}}) + (0.15 \times S_{\text{provenance}})$$
All weights are pre-declared engineering defaults; zero hyperparameter tuning was performed against retrieval benchmarks.

### 5.3 Quality Configuration Audit & Cleanup (ST-1.1)
- **Dead Configuration Pruning:** Audited `min_quality_score_pass` and `min_quality_score_warning`. Verified that gate decisions are strictly rule-based; removed these dead fields from `SecurityTicketConfig`.
- **Config Hash Reproducibility:** Updated frozen SHA-256 configuration hash to `5546a762e24dfc149d7b59e36ae67b7bd695353d65dd54317f930665f4e10737`.

---

## 6. Physical Test Suite Inventory (`tests/test_security_ticket_ingestion.py`)

All **67 tests** in [`tests/test_security_ticket_ingestion.py`](file:///C:/CT502H/thesis-cti/tests/test_security_ticket_ingestion.py) are physically implemented and passing (0.27s):

1. `test_empty_input_rejected`: Rejects empty or whitespace-only inputs.
2. `test_narrative_only_ticket_can_pass`: Meaningful narrative passes with `PASS_WITH_WARNINGS`.
3. `test_exact_ipv4_extracted`: Validates exact IPv4 extraction.
4. `test_ipv6_extracted`: Validates standard and compressed IPv6 extraction.
5. `test_defanged_ipv4_refanged`: Refangs bracketed and defanged IPv4 addresses.
6. `test_domain_extracted`: Validates standard domain extraction.
7. `test_defanged_domain_refanged`: Refangs `[.]` and `(.)` in domains.
8. `test_url_refanged_and_domain_derived`: Refangs defensive URLs and derives domain.
9. `test_md5_validation`: Validates 32-hex MD5 hashes.
10. `test_sha1_validation`: Validates 40-hex SHA1 hashes.
11. `test_sha256_validation`: Validates 64-hex SHA256 hashes.
12. `test_invalid_hash_rejected`: Rejects non-hex characters and invalid hash lengths.
13. `test_cve_normalized_uppercase`: Normalizes CVE syntax to uppercase `CVE-YYYY-NNNN`.
14. `test_explicit_attack_id_extracted`: Extracts literal MITRE ATT&CK technique IDs.
15. `test_attack_name_not_semantically_mapped_in_st1`: Enforces syntax-only ATT&CK extraction (no mapping from "PowerShell").
16. `test_filename_not_misclassified_as_domain`: Rejects `.exe`, `.dll`, `.bin` files as domains.
17. `test_iso_timestamp_not_misclassified_as_domain`: Rejects ISO timestamps as domains.
18. `test_kubernetes_schema_not_misclassified_as_domain`: Rejects Kubernetes API schemas as domains.
19. `test_duplicate_observables_collapsed`: Collapses duplicate observable representations.
20. `test_duplicate_provenance_preserved`: Merges occurrence sources, raw representations, and tags.
21. `test_invalid_submitted_observable_does_not_bypass_validation`: Enforces validation on submitted observables.
22. `test_private_ip_preserved_with_scope_annotation`: Annotates private and documentation IP addresses.
23. `test_raw_and_normalized_values_preserved`: Records both raw and canonical values.
24. `test_char_span_preserved_for_text_extraction`: Preserves character spans in narrative text.
25. `test_security_relevant_punctuation_preserved`: Preserves commands, pipes, quotes, and slashes.
26. `test_control_characters_sanitized`: Sanitizes null bytes and terminal control codes.
27. `test_quality_gate_pass`: Verifies `PASS` on complete ticket.
28. `test_quality_gate_pass_with_warnings`: Verifies `PASS_WITH_WARNINGS` on narrative-only ticket.
29. `test_quality_gate_reject`: Verifies `REJECT` on insufficient input.
30. `test_ticket_serialization_deterministic`: Verifies deterministic UUIDv5 ticket IDs and hashes.
31. `test_raw_content_hash_deterministic`: Verifies SHA-256 raw content hash reproducibility.
32. `test_no_llm_fields_populated`: Confirms LLM fields remain default empty.
33. `test_no_cti_matches_generated_in_st1`: Confirms retrieval match fields remain default empty.
34. `test_no_mitre_semantic_inference`: Confirms semantic MITRE mapping remains default empty.
35. `test_synthetic_case_a_defanged_cti_text`: Validates Synthetic Case A (Defanged CTI text).
36. `test_synthetic_case_b_behavioral_narrative_only`: Validates Synthetic Case B (Behavioral narrative).
37. `test_synthetic_case_c_explicit_attack_id`: Validates Synthetic Case C (Explicit ATT&CK ID).
38. `test_synthetic_case_d_noisy_input_tokens`: Validates Synthetic Case D (Noisy input tokens).
39. `test_synthetic_case_e_duplicate_defensive_notation`: Validates Synthetic Case E (Duplicate defensive notation).
40. `test_downstream_retrieval_adapter`: Verifies translation to `HybridRetrievalService` input contract.
41. `test_evidence_fusion_compatibility_with_normalized_ticket`: Verifies direct consumption by `EvidenceFusionService`.
42. `test_observable_candidate_budget_enforced`: Truncates candidates exceeding `max_observables_per_ticket`.
43. `test_observable_budget_truncation_is_deterministic`: Deterministically preserves leading candidates in order.
44. `test_observable_budget_warning_recorded`: Records quality warning and sets `PASS_WITH_WARNINGS` status.
45. `test_exact_match_retriever_with_normalized_ticket`: Direct integration test verifying `ExactMatchRetriever.retrieve_for_ticket(norm_ticket)`.
46. `test_query_router_service_with_normalized_ticket`: Direct integration test verifying `QueryRouterService.classify_ticket(norm_ticket)`.
47. `test_missing_captured_at_remains_none`: Verifies `captured_at` remains `None` when omitted by source.
48. `test_ingested_at_always_present`: Verifies `ingested_at` is always populated with UTC timestamp.
49. `test_explicit_captured_at_preserved`: Verifies source `captured_at` is preserved verbatim.
50. `test_refanged_observables_count_ignores_derived_from_url`: Verifies counter counts true refang actions only.
51. `test_ticket_telemetry_page_context_equals_description`: Verifies `telemetry.page_context` synchronizes with `description`.
52. `test_char_span_exact_substring_match_url`: Verifies `char_span` exact match for URLs.
53. `test_char_span_exact_substring_match_ipv4`: Verifies `char_span` exact match for IPv4.
54. `test_char_span_exact_substring_match_attack_id`: Verifies `char_span` exact match for ATT&CK IDs.
55. `test_edge_case_private_ipv4`: Verifies RFC1918 private IPv4 scoping.
56. `test_edge_case_loopback_ipv4`: Verifies loopback IPv4 scoping.
57. `test_edge_case_bracket_dot_defang`: Verifies `evil[.]com` refanging.
58. `test_edge_case_paren_dot_defang`: Verifies `evil(.)com` refanging.
59. `test_edge_case_bracket_dot_word_defang`: Verifies `evil[dot]com` refanging.
60. `test_adversarial_prompt_injection_remains_data`: Verifies prompt injection text is processed strictly as data.
61. `test_extractor_scans_only_bounded_raw_text_prefix`: Verifies regex extraction stops at `max_raw_text_length` boundary.
62. `test_bounded_prefix_preserves_char_span`: Verifies char_span offsets match verbatim source prefix.
63. `test_submitted_observables_bounded_before_extraction`: Verifies submitted observables bounded before iteration.
64. `test_pre_extraction_truncation_warning_recorded`: Verifies pre-extraction truncation raises quality warning.
65. `test_candidate_priority_prevents_raw_text_starvation`: Verifies candidate priority prevents raw_text flood starvation.
66. `test_raw_hash_preserves_full_verbatim_input`: Verifies `raw_content_hash` hashes full verbatim input.
67. `test_source_url_with_path_query_port_normalization`: Verifies source URL with port/path/query normalizes cleanly.

---

## 7. Realistic Smoke Test Execution Results (`outputs/security_ticket_st1/st1_sample_tickets.json`)

The pipeline was executed against five operational scenarios:

| Fixture ID | Ingestion Source | Title | Quality Status | Quality Score | Observables Retained | Diagnostic Summary |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `SMOKE-TICKET-001` | `threat_feed` | Active Cobalt Strike Beacons and Drop Zones | **`PASS`** | **1.0000** | 6 | URL, domain, IPv4 (public), SHA256; refanged `hxxps`, `[.]` |
| `SMOKE-TICKET-002` | `edr_alert` | Suspicious Sudoers Modification and Privilege Escalation | **`PASS_WITH_WARNINGS`** | **0.4750** | 0 | Behavioral narrative preserved; 0 technical IOCs; no invented entities |
| `SMOKE-TICKET-003` | `alert_replay` | PowerShell Encoded Script Execution Associated with T1059.001 | **`PASS`** | **1.0000** | 6 | ATT&CK IDs `T1059`, `T1059.001`, CVE `CVE-2024-38077`, IPv4, URL |
| `SMOKE-TICKET-004` | `browser_extension` | Analysis of Recent APT28 Espionage Campaign | **`PASS`** | **1.0000** | 6 | Domain, IPv4 (doc RFC), MD5, SHA1, URL; refanged `[.]` |
| `SMOKE-TICKET-005` | `analyst_manual` | Potentially Invalid Telemetry Report | **`PASS_WITH_WARNINGS`** | **0.4496** | 0 | Noise tokens rejected: timestamp, `.exe` filename, `authorization.k8s.io`, `999.999.999.999` |

---

## 8. Downstream & Evidence Fusion Interoperability

1. **Downstream Retrieval Adapter (`normalized_ticket_to_retrieval_input`):**
   Converts `NormalizedSecurityTicket` directly into the input parameters required by `HybridRetrievalService.retrieve()`:
   - `query_text`: Clean sanitized string combining title, description, and analyst note.
   - `iocs`: List of `(type, normalized_value)` tuples.
   - `attack_ids`: Literal syntax-extracted MITRE technique IDs only.
   - `canonical_ids`: Strictly `[]` (no speculative canonical entity IDs injected).
2. **Evidence Fusion Direct Consumption:**
   `EvidenceFusionService.fuse(ticket=norm_ticket)` consumes `NormalizedSecurityTicket` natively without type errors or field mapping issues, extracting `ticket_id`, `title`, `description`, `iocs`, `severity`, and `source` seamlessly.
3. **ExactMatchRetriever Direct Integration:**
   `ExactMatchRetriever.retrieve_for_ticket(norm_ticket)` consumes `norm_ticket.iocs` and `norm_ticket.telemetry` without conversion.
4. **QueryRouterService Direct Classification:**
   `QueryRouterService.classify_ticket(norm_ticket)` consumes `norm_ticket.telemetry` and `norm_ticket.iocs`, producing valid adaptive routing decisions.

---

## 9. Limitations & Epistemological Boundaries

1. **Syntax-Level Extraction Only:** ST-1 extracts only literal syntactic indicators and ATT&CK technique IDs matching regular expression patterns. It does not perform semantic reasoning or NLP entity extraction. Semantic behavior-to-ATT&CK inference is outside ST-1/ST-2 scope and deferred to downstream components / future LLM stages.
2. **Zero Automated Enrichment:** External threat feed lookups, WHOIS queries, passive DNS, and external API requests are strictly excluded from ST-1.
3. **Fixed Quality Weights:** Quality scoring weights ($0.25, 0.35, 0.25, 0.15$) are pre-declared engineering defaults and were not tuned against downstream retrieval benchmarks.

---

## 10. Authoritative Conclusion & Baseline Readiness

Phase ST-1 and ST-1.1 (with ST-2.3/ST-2.3.1 resource boundary and contract hardening) are **COMPLETE and FULLY VERIFIED**. All 67 targeted ST-1 tests pass, and zero regressions were introduced into ST-2 (60/60 passing), Evidence Fusion suite (36/36 passing), or Knowledge Graph regression suite (126/126 passing), yielding **289 cumulative tests passing**.

**Authoritative Status:** **READY FOR FREEZE pending final review.**

