================================================================================
ENTITY RESOLUTION & CROSS-SOURCE CORRELATION REPORT v1.1 HARDENING
================================================================================

Generated At:    2026-10-04T18:22:26.321791+00:00
Milestone:       ENTITY_RESOLUTION_AND_CROSS_SOURCE_CORRELATION_V1.1_HARDENING
Evaluator:       EntityResolutionService & CrossSourceCorrelationService
Baseline Hash:   41d86c90387ca3a93ad730f09e3e056125e4edbcfd1d9727cc1505d3767e8601
Scope Limit:     DigitalSide file limit = 100 (Full corpus: False)

1. EXECUTIVE SUMMARY & CANONICAL ENTITY TOTALS
------------------------------------------------------------
  - Total Ingested Evidence Records:      11,581
  - Total Evidence Entity References:     6,879
  - Total Resolved Canonical Entities:    4,195
  - Total Merge Operations:               2,684
    * Deterministic Merge Operations:     2,476
    * Strong Semantic Merge Operations:   208
  - Correlated Canonical Entities:        1,875
  - Candidate Entity Relations (Flagged): 25,369
  - Unresolved Single-Source Entities:    2,320

2. REPRESENTATION DUPLICATES VS CROSS-SOURCE ENTITY AGREEMENT
------------------------------------------------------------
  - Cross-Source Entity Agreement:        202 canonical entities
    Disclaimer: Entity agreement across distinct dataset/source domains. This does not imply source independence.
  - DigitalSide Representation Duplicate Pairs:    1,614 pairs
  - DigitalSide Representation Duplicate Clusters: 1,500 clusters
    (CSV-MISP shared attribute UUID pairs coalesce into multi-attribute clusters)

3. CROSS-SOURCE OVERLAP MATRIX
------------------------------------------------------------
  - CTI-REALM <-> MITRE ATT&CK:           202 canonical entities
    * Shared ATT&CK Techniques/Tactics:   80 techniques/tactics
    * Shared Threat Entities (Actors/SW): 122 entities (including TeamTNT, APT28, APT29, Sandworm)
  - CTI-REALM <-> DigitalSide:            0 canonical entities
  - MITRE ATT&CK <-> DigitalSide:         0 canonical entities
  - CTI <-> MITRE <-> DigitalSide:        0 canonical entities

4. DIGITALSIDE MULTI-REPRESENTATION FEED ACCOUNTING
------------------------------------------------------------
  - CSV <-> MISP Deterministic Duplicates (UUID match): 1,614
  - MISP <-> STIX2 Strong Indicator Linkages:           63
  - CSV <-> STIX2 Strong Indicator Linkages:            63
  - 3-Way Direct Match Finding:                         No verified direct 3-way match found
    (STIX2 assigns independent SDO UUIDs; multi-representation linkage is transitive)

5. BREAKDOWN BY STRICT ENTITY TYPE (13 TYPES)
------------------------------------------------------------
  * malware                 : 733 entities
  * attack_technique        : 723 entities
  * domain                  : 459 entities
  * threat_actor            : 459 entities
  * md5                     : 414 entities
  * sha1                    : 393 entities
  * sha256                  : 389 entities
  * url                     : 362 entities
  * tool                    : 95 entities
  * ipv4                    : 94 entities
  * campaign                : 56 entities
  * attack_tactic           : 15 entities
  * cve                     : 3 entities

6. CANDIDATE RELATIONS EXPLOSION AUDIT
------------------------------------------------------------
  - Total Flagged Relations: 25,369
  - Involved Unique Entities: 343
  - Degree Stats: Min=1, Median=223, Mean=147.92, Max=230
  - Basis Breakdown:
    * multiword_token_overlap: 25,350
    * version_variant_overlap: 4
    * wiper_pattern: 15

7. EXEMPLARY RESOLUTION CASES
------------------------------------------------------------
A. Correct Merges (DETERMINISTIC / STRONG):
   * [STRONG] Sandworm MITRE Alias Strong Resolution: CTI entity 'Sandworm' resolved authoritatively to MITRE ATT&CK canonical entity 'Sandworm Team' (G0034) via STIX alias registry (basis: authoritative_mitre_alias)
   * [STRONG] TeamTNT Threat Actor Strong Resolution: Multiple CTI report occurrences of 'TeamTNT' resolved into a unified canonical threat actor entity (basis: exact_normalized_canonical_name)
   * [DETERMINISTIC] CVE-2021-25742 Deterministic Merge: Variant spellings and occurrences of CVE-2021-25742 merged deterministically (basis: exact_cve)
   * [DETERMINISTIC] ATT&CK Technique T1059.001 Deterministic Merge: Narrative CTI claims merged deterministically with authoritative MITRE reference knowledge (basis: exact_attack_external_id)
   * [DETERMINISTIC] DigitalSide CSV-MISP Deterministic Duplicate: CSV row and MISP attribute sharing attribute UUID merged deterministically without duplicate counting (basis: digitalside_csv_misp_shared_uuid)

B. Deliberately Not Merged (Type Collisions & Candidates):
   * Industroyer vs Industroyer2 Variant Separation: Separate malware generations kept as distinct CanonicalEntities; linked only as CANDIDATE (Reason: Different malware variants; auto-merge suppressed)
   * Administrative Tool vs Threat Malware Separation: Dual-use tool 'curl' kept strictly isolated from any malware references (Reason: Strict type safety: tool != malware)
   * CaddyWiper vs Awfulshred Wiper Separation: Related destructive wipers co-occurring in report 32 kept as distinct entities (Reason: Different malware families; flagged as candidate relationship only)

================================================================================
