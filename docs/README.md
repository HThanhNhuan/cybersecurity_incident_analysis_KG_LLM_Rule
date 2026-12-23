# Thesis Documentation Portal (`thesis-cti`)

Welcome to the modular documentation directory for the master's thesis research project:  
**Automated Cyber Threat Intelligence Extraction, Entity Resolution, and Hybrid Evidence Retrieval for Detection Engineering** (`thesis-cti`).

**Authoritative Frozen Baseline Checkpoint:** [`336d54e`](file:///C:/CT502H/thesis-cti) (`feat(llm): freeze live grounded detection specification baseline`)  
**Active Research Branch:** `research/llm-1.2-live-pilot`  
**Current Full Regression:** **398 passed, 0 failed**  
**Live Provider Safety Switch:** `OPENAI_LIVE_ENABLED=false`  

---

## 1. Documentation Modules Directory

| Module Directory | Primary Focus & Topic | Implementation Status | Authoritative Checkpoint | Link |
|---|---|:---:|:---:|---|
| **`00_project_status/`** | Current status, pipeline architecture, checkpoint lineage, and test counts. | **ACTIVE** | [`336d54e`](file:///C:/CT502H/thesis-cti) | [Overview](file:///C:/CT502H/thesis-cti/docs/00_project_status/CURRENT_STATUS.md) |
| **`01_data/`** | External data sources, unified evidence model, canonical entity resolution, evidence quality. | **FROZEN** | `entity-evidence-v1.2.1` | [Overview](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md) |
| **`02_retrieval/`** | Hybrid BM25/dense retrieval, staged comparative evaluation, and scientific methodology notes. | **FROZEN** | Historical v1.1 | [Overview](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_BASELINE.md) |
| **`03_knowledge_graph/`** | Runtime Knowledge Graph, physical isolation, topology audit, adaptive reranking, strong ablation. | **FROZEN** | [`26ca441`](file:///C:/CT502H/thesis-cti) (KG-4A)<br>[`aa35137`](file:///C:/CT502H/thesis-cti) (KG-4B) | [Overview](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md) |
| **`04_evidence_fusion/`** | Provenance-aware evidence fusion, canonical `EvidenceBundle` container, context integrity. | **FROZEN** | [`468c8b7`](file:///C:/CT502H/thesis-cti) (EF-1.1) | [Overview](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md) |
| **`05_security_ticket/`** | Security ticket ingestion (ST-1) and runtime-safe enrichment / grounding (ST-2). | **FROZEN** | [`695dc67`](file:///C:/CT502H/thesis-cti) (ST-1.1)<br>[`0e4cfac`](file:///C:/CT502H/thesis-cti) (ST-2.3.1) | [Overview](file:///C:/CT502H/thesis-cti/docs/05_security_ticket/ST1_INGESTION.md) |
| **`06_llm/`** | Detection spec contract, context budget hardening, live OpenAI provider, and live pilot results. | **FROZEN** | [`62371b6`](file:///C:/CT502H/thesis-cti) (LLM-1.x)<br>[`336d54e`](file:///C:/CT502H/thesis-cti) (LLM-1.2B) | [Overview](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md) |
| **`07_rule_generation/`** | Deterministic Sigma compiler (RULE-1), pySigma validation (RULE-2), backend translation (RULE-3), telemetry replay (RULE-4). | **FROZEN** | [`dc66755`](file:///C:/CT502H/thesis-cti) (RULE-1)<br>[`f617725`](file:///C:/CT502H/thesis-cti) (RULE-2)<br>[`9d379b8`](file:///C:/CT502H/thesis-cti) (RULE-3)<br>[`713cae2`](file:///C:/CT502H/thesis-cti) (RULE-4) | [Overview](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/README.md) |
| **`08_evaluation/`** | Experimental detection evaluation (RULE-5), ground-truth benchmark, baselines, ablations, evidence cards. | **COMPLETED** | Phase RULE-5 | [Evaluation Report](file:///C:/CT502H/thesis-cti/docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md) |
| **`archive/`** | Monolithic historical implementation log preserved for complete experimental provenance. | **ARCHIVED** | Historical | [Archive Log](file:///C:/CT502H/thesis-cti/docs/archive/THESIS_IMPLEMENTATION_LOG_LEGACY.md) |

---

## 2. Quick Navigation by Topic

### Project Status & Governance
- [Current Repository Status](file:///C:/CT502H/thesis-cti/docs/00_project_status/CURRENT_STATUS.md) — Authoritative status, frozen checkpoints, test counts.
- [System Architecture](file:///C:/CT502H/thesis-cti/docs/00_project_status/ARCHITECTURE.md) — Complete end-to-end pipeline and data flows.
- [Git Checkpoint Lineage](file:///C:/CT502H/thesis-cti/docs/00_project_status/CHECKPOINTS.md) — Authoritative git commit chain.
- [Test Suite Breakdown](file:///C:/CT502H/thesis-cti/docs/00_project_status/TEST_STATUS.md) — Full regression suite passing counts.

### Data & Retrieval
- [Data Sources & Profiling](file:///C:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md) — CTI-REALM, MITRE ATT&CK, DigitalSide IoCs.
- [Unified Evidence Model](file:///C:/CT502H/thesis-cti/docs/01_data/UNIFIED_EVIDENCE.md) — Normalized evidence schemas and roles.
- [Entity Resolution](file:///C:/CT502H/thesis-cti/docs/01_data/ENTITY_RESOLUTION.md) — Canonical threat entity construction.
- [Evidence Quality](file:///C:/CT502H/thesis-cti/docs/01_data/EVIDENCE_QUALITY.md) — Upstream cleaning rules and domain removal audits.
- [Retrieval Baseline](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_BASELINE.md) — BM25, dense embeddings, exact matching.
- [Retrieval Staged Evaluation](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_EVALUATION.md) — Comparative metrics on reference queries.
- [Retrieval Methodology Notes](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_METHODOLOGY_NOTES.md) — Scientific caveats and terminology cleanup.

### Knowledge Graph & Evidence Fusion
- [Knowledge Graph Foundation](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md) — Typed property graph schema and loaders.
- [Physical Graph Isolation](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_PHYSICAL_ISOLATION.md) — Separation of runtime graph from evaluation store.
- [Graph Topology Audit](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_TOPOLOGY_AUDIT.md) — Degree distributions and structural validation.
- [Adaptive Reranking (Method D)](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md) — Candidate displacement resolution.
- [Strong Linkage Ablation](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_STRONG_ABLATION.md) — Tier-2 semantic expansion ablation.
- [Evidence Fusion Engine](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md) — Provenance-aware evidence bundles.

### Security Ticket & LLM Detection Specification
- [Ticket Ingestion & Quality Gate](file:///C:/CT502H/thesis-cti/docs/05_security_ticket/ST1_INGESTION.md) — Observable extraction and normalization.
- [Ticket Grounding & Enrichment](file:///C:/CT502H/thesis-cti/docs/05_security_ticket/ST2_ENRICHMENT.md) — Runtime grounding and anti-leakage invariants.
- [Detection Specification Contract](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md) — Model draft vs system-validated specification.
- [Context Budget Hardening](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_CONTEXT_HARDENING.md) — Fail-closed context size invariant.
- [Live OpenAI Provider](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PROVIDER.md) — Responses API structured output integration.
- [Live Pilot Findings](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PILOT.md) — Empirical smoke results, Attempt #3, grounding invariants.
- [Planned Sigma Rule Compiler](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/README.md) — RULE-1 through RULE-4 documentation portal.

### Evaluation & Experimental Design
- [Phase RULE-5 Experimental Rule Evaluation](file:///C:/CT502H/thesis-cti/docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md) — Empirical detection benchmark, baselines, ablations, evidence cards.
- [Experiment Design](file:///C:/CT502H/thesis-cti/docs/08_evaluation/EXPERIMENT_DESIGN.md) — Multi-stage evaluation framework.
- [Data Split Policy](file:///C:/CT502H/thesis-cti/docs/08_evaluation/DATA_SPLIT_POLICY.md) — Staged reference set vs blind test set.
- [Baselines & Ablations Summary](file:///C:/CT502H/thesis-cti/docs/08_evaluation/BASELINES_ABLATIONS.md) — Synthesis of empirical findings.
- [Documentation Migration Audit](file:///C:/CT502H/thesis-cti/docs/DOCUMENTATION_MIGRATION_AUDIT.md) — Completeness audit of modular docs.

---

## 3. Historical Provenance Archive

The complete original monolithic implementation log is preserved unmodified for full chronological provenance at:  
[THESIS_IMPLEMENTATION_LOG_LEGACY.md](file:///C:/CT502H/thesis-cti/docs/archive/THESIS_IMPLEMENTATION_LOG_LEGACY.md).

