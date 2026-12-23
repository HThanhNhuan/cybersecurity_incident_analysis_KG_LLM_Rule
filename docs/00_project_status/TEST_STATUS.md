# Test Suite Status & Historical Regression Counts

**Current Authoritative Test Status:** **398 passed, 0 failed**  
**Execution Environment:** Python 3.11.9, pytest-9.1.1, pluggy-1.6.0  
**Test Suite Root:** `tests/`  
**Execution Time:** ~133 seconds  

---

## 1. Current Authoritative Regression Breakdown

As of current authoritative checkpoint [`336d54e`](file:///C:/CT502H/thesis-cti) (`research/llm-1.2-live-pilot`), all 398 automated regression tests pass deterministically offline:

| Test Module | Test Suite Scope | Test Count | Status | Notes |
|---|---|---|---|---|
| [`tests/test_detection_specification.py`](file:///C:/CT502H/thesis-cti/tests/test_detection_specification.py) | Detection Spec Contract, Context Budget, Prompt Builder, Validator, Repair Flow | 89 | **PASS** | Tests model trust boundaries, grounding rules, repair loop, `source_context` guard, and operator semantic matrix. |
| [`tests/test_openai_llm_provider.py`](file:///C:/CT502H/thesis-cti/tests/test_openai_llm_provider.py) | OpenAI Responses API Provider, Structured Parsing, Secret Masking, Parameter Compatibility | 20 | **PASS** | 100% mocked offline tests for `OpenAIResponsesProvider`, secret redaction, and `gpt-6-luna` compatibility. |
| [`tests/test_security_ticket_enrichment.py`](file:///C:/CT502H/thesis-cti/tests/test_security_ticket_enrichment.py) | Security Ticket Grounding & Enrichment (ST-2) | 60 | **PASS** | Tests ticket grounding, anti-leakage invariants (`attack_ids=[]`), and contextual observables. |
| [`tests/test_security_ticket_ingestion.py`](file:///C:/CT502H/thesis-cti/tests/test_security_ticket_ingestion.py) | Security Ticket Ingestion & Quality Gate (ST-1) | 67 | **PASS** | Tests observable extraction, normalization (`NormalizedObservable`), role tagging, and `TicketQualityGate`. |
| [`tests/test_evidence_fusion.py`](file:///C:/CT502H/thesis-cti/tests/test_evidence_fusion.py) | Provenance-Aware Evidence Fusion (EF-1) | 36 | **PASS** | Tests `EvidenceBundle` schema, deterministic SHA-256 evidence hashing, and provenance integrity. |
| [`tests/test_kg_adaptive_reranking.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_adaptive_reranking.py) | Adaptive Tier-1 Expansion & Joint Candidate Reranking | 15 | **PASS** | Tests Method D adaptive reranking policies and candidate scoring. |
| [`tests/test_kg_strong_expansion.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_strong_expansion.py) | Tier-2 STRONG Entity Linkage & Semantic Expansion | 17 | **PASS** | Tests Tier-2 STRONG expansion ablation policies and trigger logic. |
| [`tests/test_kg_builder.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_builder.py) | Knowledge Graph Construction & Scoped Edges | 6 | **PASS** | Tests in-memory graph construction, node addition, and 4-tuple edge creation. |
| [`tests/test_kg_canonical_entity_loader.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_canonical_entity_loader.py) | Canonical Threat Entity Loader | 9 | **PASS** | Tests canonical threat entity resolution and schema validation. |
| [`tests/test_kg_cti_realm_loader.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_cti_realm_loader.py) | CTI-REALM Benchmark Loader | 16 | **PASS** | Tests exact-match deterministic loading of benchmark nodes and relationships. |
| [`tests/test_kg_expansion_service.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_expansion_service.py) | Graph Expansion Service Boundary | 15 | **PASS** | Tests bounded graph traversal and rejection of non-runtime graphs. |
| [`tests/test_kg_graph_validator.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_graph_validator.py) | Graph Validation & Integrity Rules | 15 | **PASS** | Tests graph invariant validation, node typing, and scoped edge integrity. |
| [`tests/test_kg_mitre_stix_loader.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_mitre_stix_loader.py) | MITRE ATT&CK STIX 2.1 Loader | 9 | **PASS** | Tests deterministic STIX parsing, technique mapping, and relation extraction. |
| [`tests/test_kg_physical_isolation.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_physical_isolation.py) | Physical Isolation & Anti-Poison Tests | 7 | **PASS** | Tests strict physical separation between `RuntimeKnowledgeGraph` and `EvaluationLabelStore`. |
| [`tests/test_kg_staged_evaluator.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_staged_evaluator.py) | Staged Comparative Evaluator | 10 | **PASS** | Tests leak-free evaluation candidate assembly and metric calculation. |
| [`tests/test_kg_topology_audit.py`](file:///C:/CT502H/thesis-cti/tests/test_kg_topology_audit.py) | Knowledge Graph Topology Audit | 7 | **PASS** | Tests degree distributions, connectivity, and structural invariants. |
| **Total Cumulative Regression** | **All Modules Under `tests/`** | **398** | **PASS** | **100% deterministic offline pass rate** |

---

## 2. Historical Milestone Regression Counts

The table below preserves the historical test counts recorded at each phase's freeze checkpoint. These counts reflect the test suite size at the time of each respective freeze and must not be confused with the current cumulative regression count (398 tests).

| Historical Phase / Milestone | Freeze Checkpoint | Total Tests at Phase Freeze | Phase-Specific Tests Added | Description at Time of Record |
|---|---|---|---|---|
| **KG-1 / KG-1.1** | Historical | 16 | +16 | CTI-REALM typed schema and graph foundation. |
| **KG-2 / KG-2.1** | Historical | 46 | +30 | Canonical threat entities and MITRE STIX integration. |
| **KG-3** | Historical | 65 | +19 | KnowledgeGraphBuilder and GraphExpansionService. |
| **KG-3.1** | Historical | 70 | +5 | Scoped edge identity and non-volatile serialization. |
| **KG-EVAL-1.1** | Historical | 80 | +10 | Staged comparative evaluation; anti-leakage repairs. |
| **KG-3.2** | Historical | 87 | +7 | Physical isolation between runtime graph and eval labels. |
| **KG-4A / KG-4A.1** | [`26ca441`](file:///C:/CT502H/thesis-cti) | 109 | +22 | Adaptive Tier-1 expansion & joint reranking (Method D). |
| **KG-4B / KG-4B.1** | [`aa35137`](file:///C:/CT502H/thesis-cti) | 126 | +17 | Tier-2 STRONG semantic linkage ablation and fair-trigger tests. |
| **EF-1.1** | [`468c8b7`](file:///C:/CT502H/thesis-cti) | 162 | +36 | Evidence fusion, `EvidenceBundle` schema, provenance hashing. |
| **ST-1.1** | [`695dc67`](file:///C:/CT502H/thesis-cti) | 229 | +67 | Security ticket ingestion, observables, `TicketQualityGate`. |
| **ST-2.1** | [`c5eda37`](file:///C:/CT502H/thesis-cti) | 258 | +29 | Initial ticket enrichment and anti-leakage invariants. |
| **ST-2.3.1** | [`0e4cfac`](file:///C:/CT502H/thesis-cti) | 289 | +31 | Final pre-LLM security ticket baseline freeze (60 ST-2 tests). |
| **LLM-1** | Historical | 318 | +29 | Grounded detection specification draft contract & validator. |
| **LLM-1.1** | Historical | 337 | +19 | Trust boundary hardening: model draft separated from validated spec. |
| **LLM-1.1.1** | Historical | 349 | +12 | Pre-freeze consistency patch and context budget validation. |
| **LLM-1.1.2** | Historical | 355 | +6 | Fail-closed context budget invariant and serialized length checks. |
| **LLM-1.x Baseline** | [`62371b6`](file:///C:/CT502H/thesis-cti) | 355 | 0 | Frozen grounded detection specification baseline. |
| **LLM-1.2B Baseline** | [`336d54e`](file:///C:/CT502H/thesis-cti) | **398** | +43 | Live OpenAI provider (20 tests), live grounding hardening, repair flow, ticket identity guard, and indicator semantics (23 tests). |

---

## 3. Test Invariants & Execution Rules

1. **Deterministic Execution:** All 398 tests run offline without network access.
2. **Provider Mocking:** `tests/test_openai_llm_provider.py` utilizes offline mocks; zero live API calls are permitted during test execution.
3. **Execution Command:** The authoritative command to execute the full regression suite is:
   ```powershell
   .\.venv\Scripts\pytest tests/
   ```
   *(Running `pytest` without specifying `tests/` attempts collection in non-test repository datasets, triggering deprecation or import mismatch errors).*

---

## 4. Cross-References

- Current Repository Status: [CURRENT_STATUS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/CURRENT_STATUS.md)
- Checkpoint History: [CHECKPOINTS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/CHECKPOINTS.md)
- Historical Full Archive: [THESIS_IMPLEMENTATION_LOG_LEGACY.md](file:///C:/CT502H/thesis-cti/docs/archive/THESIS_IMPLEMENTATION_LOG_LEGACY.md)

