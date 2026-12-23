# AW09-WP02A.5-A0 — Coherent Implementation Roadmap (Design Only)

**Recommended Minimal Sequence:** `A5.1 (KG Projection v2)` -> `A5.2 (Behavioral Linking)` -> `A5.3 (Quality-Gated Fusion)` -> `A5.4 (Typed Value Grounding + Telemetry v2)` -> `A5.5 (Offline Dev Evaluation)` -> *(Human decision before any WP02B / WP03 live work)*.

---

## WP `AW09-WP02A.5-A5.1` — Versioned KG Projection (`kg_v2_runtime`)
- **Objective:** Build `outputs/kg_v2_runtime/` (preserving `kg_v1_runtime` untouched) with authoritative STIX techniques/tactics and deterministic `EVIDENCE_REFERS_TO` links from `mitre_attack` `detection`/`telemetry` evidence to `DetectionStrategyNode`/`AnalyticNode`/`TelemetrySourceNode`.
- **Input:** `datasets/attack-stix-data/enterprise-attack/enterprise-attack.json`, `outputs/retrieval_v1/evidence_catalog_cache.json`, `outputs/v1_2_comparison/canonical_entities_v1_2.json`.
- **Output:** `outputs/kg_v2_runtime/{runtime_nodes.jsonl, runtime_edges.jsonl, runtime_manifest.json}` + offline connectivity test report.
- **Authorized File Scope:** `backend/graph/loaders/mitre_stix_loader.py`, `backend/graph/knowledge_graph_builder.py`, `backend/application/integration/runtime_graph_loader.py`, new unit tests, new `outputs/kg_v2_runtime/` directory.
- **Acceptance Criteria:** `mitre_attack` `detection` isolation drops from `100%` (`2,457/2,457`) to `< 5%`; `T1041`, `T1665`, `T1071`, `TA0011`, `T1001`, `T1090.002` present with authoritative STIX edges; `0` `benchmark_ground_truth` or `EVALUATION_ONLY` leakage; `kg_v1_runtime` unchanged.
- **Definition of Done:** All graph connectivity & anti-leakage unit tests pass offline.
- **Dependencies:** `A0` approval.
- **Regression Risks:** Unintended node-ID changes breaking existing v1 tests (mitigated by keeping `kg_v1_runtime` default until `A5.5` sign-off).
- **Scientific Limitations:** Graph connectivity alone does not prove downstream LLM rule quality.
- **Stop Gate:** `AW09_WP02A5_A51_KG_V2_PROJECTION_READY_FOR_REVIEW`.

## WP `AW09-WP02A.5-A5.2` — Behavioral Semantic Entity Linking
- **Objective:** Add controlled `BEHAVIORAL_INFERRED` / `CANDIDATE_ATTACK_CONCEPT` linking in `TicketEnrichmentService` for narrative tickets without IOCs, plus passing `seed_node_ids` into `GraphExpansionService.expand(...)`.
- **Input:** `NormalizedSecurityTicket`, `HybridRetrievalService`, `RuntimeKnowledgeGraph` (`kg_v2_runtime`).
- **Output:** Extended `EnrichedSecurityTicket` with separate `inferred_concepts` (text spans, confidence, abstention status) and `seed_node_ids` passed to Stage 5.
- **Authorized File Scope:** `backend/tickets/enrichment/`, `backend/application/services/generation_workflow_service.py` (Stage 3 & 5 seed wiring), unit tests.
- **Acceptance Criteria:** `TICKET-DS-003` links to C2/behavioral candidates without creating synthetic IOCs; benign/vague tickets abstain (`ABSTAINED_INSUFFICIENT_SIGNAL`).
- **Definition of Done:** Offline unit tests pass for correct, ambiguous, unrelated, and abstained cases.
- **Dependencies:** `A5.1`.
- **Regression Risks:** Over-seeding unrelated techniques on noisy narratives (mitigated by confidence threshold $\tau_{\text{link}}$ and margin check $\Delta$).
- **Scientific Limitations:** Lexical/embedding similarity may still miss implicit multi-step attack patterns.
- **Stop Gate:** `AW09_WP02A5_A52_BEHAVIORAL_LINKING_READY_FOR_REVIEW`.

## WP `AW09-WP02A.5-A5.3` — Quality-Gated KG-Aware Evidence Fusion (Alternative C)
- **Objective:** Implement Alternative C quality-gated graph admission ($Q_{\text{graph}} \ge \tau_{\text{gate}}$, $S_{\text{tkt\_sem}} \ge 0.35$, $K_{\text{graph}} \le 3$, equal total budget $B = 10$, `0` mandatory KG quota).
- **Input:** Flat retrieval results + `kg_v2_runtime` expansion candidates.
- **Output:** Updated `EvidenceFusionService` + `ScoreNormalizer` + deterministic fusion tests.
- **Authorized File Scope:** `backend/fusion/`, unit tests.
- **Acceptance Criteria:** `P01`-like relevant `GRAPH_DISCOVERED` candidates are no longer penalized by `40%` for `retrieval_rank = None`; irrelevant graph candidates (like `T1070.005` on `P02`) are rejected (`0` admitted KG items).
- **Definition of Done:** Unit & determinism tests pass under equal $B = 10$ budget.
- **Dependencies:** `A5.1`, `A5.2`.
- **Regression Risks:** Latency or determinism drift if tie-breaking changes (mitigated by explicit `(-score, origin_priority, evidence_id)` sort).
- **Scientific Limitations:** Offline relevance thresholds require dev-suite calibration without overfitting to `P01`/`P02`.
- **Stop Gate:** `AW09_WP02A5_A53_QUALITY_GATED_FUSION_READY_FOR_REVIEW`.

## WP `AW09-WP02A.5-A5.4` — Typed Predicate Value Grounding & `kg_telemetry_v2`
- **Objective:** Replace coarse keyword matching on IP/network fields in `detection_spec_validator.py:500-539` with typed value grounding (`OBSERVED_VALUE`, `REFERENCE_VALUE`, `DERIVED_VALUE`, `BEHAVIORAL_PREDICATE`, `UNSUPPORTED_VALUE`), and emit `kg_telemetry_v2` fields alongside legacy fields.
- **Input:** `DetectionSpecification` draft + `EvidenceBundle` + ticket observables.
- **Output:** Updated `detection_spec_validator.py`, `generation_workflow_service.py` telemetry, unit tests.
- **Authorized File Scope:** `backend/detection_spec/detection_spec_validator.py`, `backend/application/services/generation_workflow_service.py`, unit tests.
- **Acceptance Criteria:** `DestinationIp|contains: '10.'` without `'10.'` in ticket/evidence is rejected (`UNSUPPORTED_LITERAL_VALUE` / `OVERBROAD_IP_SUBSTRING`); `kg_telemetry_v2` separates execution from exposure and verified contribution.
- **Definition of Done:** Offline validator & telemetry tests pass; historical APP-4.4D / P02 artifacts untouched.
- **Dependencies:** `A5.3` (can also run in parallel with `A5.3` after `A0`).
- **Regression Risks:** Stricter C10 may increase rejection rate on weak drafts (intended; prevents ungrounded rules).
- **Scientific Limitations:** Grounded predicates can still have low empirical precision/recall without telemetry replay.
- **Stop Gate:** `AW09_WP02A5_A54_TYPED_GROUNDING_TELEMETRY_READY_FOR_REVIEW`.

## WP `AW09-WP02A.5-A5.5` — Offline Development Evaluation
- **Objective:** Run offline dev evaluation (`DEVELOPMENT_EVALUATION_PROTOCOL.md`) across behavioral, explicit IOC, ambiguous, benign, and insufficient-evidence cases (0 live LLM calls).
- **Input:** `A5.1`–`A5.4` integrated offline + dev test suite.
- **Output:** Offline dev benchmark report feeding WP03 readiness review.
- **Authorized File Scope:** Offline evaluation scripts/artifacts under `docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/`.
- **Acceptance Criteria:** All 8 protocol metrics measured with `0` benchmark leakage and `0` live LLM calls.
- **Definition of Done:** Report & integrity manifest verified.
- **Dependencies:** `A5.1`–`A5.4`.
- **Regression Risks:** Overfitting thresholds to dev cases (mitigated by holding out WP03 evaluation set).
- **Scientific Limitations:** Does not measure live LLM generation quality until separate live/WP03 authorization.
- **Stop Gate:** `AW09_WP02A5_A55_OFFLINE_DEV_EVAL_READY_FOR_REVIEW`.
