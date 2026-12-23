# Security Ticket Ingestion & Quality Gate (Phase ST-1 & ST-1.1)

This document details the ingestion architecture, observable extraction, normalization rules, and quality gating implemented in Phase ST-1 and ST-1.1.

---

## 1. Ingestion Pipeline Overview

Implemented in `backend/security_ticket/`, the ingestion service ingests raw security alerts, CTI reports, and analyst submissions, normalizing them into structured, validated `NormalizedSecurityTicket` instances:

```mermaid
flowchart TD
    RawInput["Raw Security Input\n(RawSecurityTicketInput)"] --> Sanitize["Text Sanitization & Security Boundary\n- Strip null bytes & control chars\n- Strip HTML (DATA boundary)\n- Compute raw_content_hash"]
    Sanitize --> Extract["Observable Extraction & Budget\n- Regex extraction across text & fields\n- Enforce max_observables_per_ticket\n- Record char_span offsets"]
    Extract --> Normalizer["ObservableNormalizer\n- Defang: hxxp->http, [.]->.\n- IPv4/IPv6 validation\n- Evidence Quality v1.2.1 domain rules\n- Hash length validation (32, 40, 64)"]
    Normalizer --> Dedup["Deduplication & Provenance\n- Dedup by (type, normalized_value)\n- Merge raw forms & char_spans"]
    Dedup --> Gate{"TicketQualityGate\n- Completeness & signal scoring\n- PASS / PASS_WITH_WARNINGS / REJECT"}
    Gate -->|Reject| FailClosed["Rejected / Logged"]
    Gate -->|Pass| NormTicket["NormalizedSecurityTicket\n(Deterministic UUIDv5 ticket_id)"]
```

---

## 2. Supported Observable Types & Normalization Rules

The `ObservableNormalizer` applies strict validation, refanging, and normalization across 10 observable types:

| Observable Type | Validation Syntax | Refanging & Normalization Actions | Scope & Semantic Annotations |
|---|---|---|---|
| **`ipv4`** | Valid IPv4 format (`ipaddress`) | Strips brackets (`192[.]168[.]1[.]1` $\rightarrow$ `192.168.1.1`) | Annotates `NetworkScope` (`PUBLIC`, `PRIVATE`, `LOOPBACK`). |
| **`ipv6`** | Valid IPv6 format (`ipaddress`) | Normalizes RFC 5952 lowercase zero-compression | Annotates `NetworkScope`. |
| **`domain`** | FQDN syntax (Evidence Quality v1.2.1) | Lowercases; rejects timestamps, numeric floats, filenames, and K8s API groups | Modern TLD preservation; excludes non-TLD delivery filenames. |
| **`url`** | RFC 3986 URI syntax | Refangs `hxxp(s)` $\rightarrow$ `http(s)`; derives canonical host domain | Strips fragments; preserves query strings. |
| **`email`** | Standard email syntax (`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`) | Refangs bracketed at-signs (`[@]`, `(@)`); lowercases | Annotates `ObservableRole` (`INDICATOR` or `SOURCE_CONTEXT`). |
| **`md5`** | 32 hex characters | Lowercases; validates length 32 | Excludes `imphash` namespace collisions. |
| **`sha1`** | 40 hex characters | Lowercases; validates length 40 | Cryptographic hash typing. |
| **`sha256`** | 64 hex characters | Lowercases; validates length 64 | Cryptographic hash typing. |
| **`cve`** | `CVE-\d{4}-\d{4,7}` | Normalizes to uppercase `CVE-YYYY-NNNN` | Vulnerability reference. |
| **`attack_technique_id`** | `T\d{4}(?:\.\d{3})?` | Validates MITRE technique ID syntax (e.g. `T1059.001`) | Direct taxonomy anchor. |

---

## 3. Diagnostic Ticket Quality Gate (`TicketQualityGate`)

The quality gate evaluates incoming tickets across four explainable scoring dimensions before admitting them to downstream retrieval:
1. **Completeness Score:** Measures presence of required descriptive fields (title, description, observables).
2. **Validity Score:** Ratio of valid observables to malformed candidate strings.
3. **Signal Score:** Density of actionable network, host, or taxonomy indicators.
4. **Provenance Score:** Availability of source URL, analyst identity, or upstream revision metadata.

Tickets receive a decision of `PASS`, `PASS_WITH_WARNINGS`, or `REJECT` (failing closed on tickets with zero valid observables or malformed content).

---

## 4. Frozen Checkpoint

- **Head Commit:** [`695dc67`](file:///C:/CT502H/thesis-cti) (`feat(ticket): freeze ST-1.1 security ticket ingestion baseline`)
- **Branch:** `research/st-1-security-ticket`
- **Regression Suite:** 67 passed in `tests/test_security_ticket_ingestion.py` (229 cumulative tests across repository at freeze).

---

## 5. Cross-References

- Upstream Data Profiling: [DATA_SOURCES.md](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md)
- Evidence Quality Rules: [EVIDENCE_QUALITY.md](file:///C:/CT502H/thesis-cti/docs/01_data/EVIDENCE_QUALITY.md)
- Ticket Grounding & Enrichment: [ST2_ENRICHMENT.md](file:///C:/CT502H/thesis-cti/docs/05_security_ticket/ST2_ENRICHMENT.md)

