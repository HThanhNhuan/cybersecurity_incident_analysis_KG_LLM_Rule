# AW09-WP02A.5-A0 — Investigation A: KG Construction and Structural Connectivity Audit

## 1. Verified Quantitative Baseline (`outputs/kg_v1_runtime/` & `RuntimeKnowledgeGraph`)

Computed directly from unique node IDs and adjacency records:

- **On-disk (`outputs/kg_v1_runtime/runtime_nodes.jsonl`, `runtime_edges.jsonl`, `runtime_manifest.json`):**
  - Unique nodes: `15,418`; Unique edges: `6,640` (`2,841` operational, `3,799` reference, `0` evaluation-only).
- **In-memory runtime (`RuntimeGraphLoader.load_runtime_graph()`, `backend/application/integration/runtime_graph_loader.py:127-315`):**
  - Unique nodes after `benchmark_ground_truth` isolation (`218` nodes excluded): **`15,200`**
  - Unique edges: **`6,640`** (`EVIDENCE_REFERS_TO`: `3,304`, `HAS_ANALYTIC`: `1,758`, `USES`: `1,216`, `BELONGS_TO`: `177`, `DETECTS`: `140`, `SUBTECHNIQUE_OF`: `45`)
  - Node distribution: `EVIDENCE`: `11,321`; `ANALYTIC`: `1,758`; `CANONICAL_ENTITY`: `1,412` (`293` sha256, `292` sha1, `292` md5, `200` attack_technique, `119` url, `103` threat_actor, `64` ipv4, `23` domain, `11` tool, `8` malware, `6` attack_tactic, `1` cve); `DETECTION_STRATEGY`: `699`; `TELEMETRY_SOURCE`: `10`.
- **Evidence Isolation & Connected Components:**
  - Connected `EVIDENCE` nodes (>= 1 edge): **`3,304`** (`29.2%`) — `digitalside`: `2,330`, `cti_realm`: `511`, `mitre_attack`: `463`.
  - Isolated `EVIDENCE` nodes (`0` edges): **`8,017`** (`70.8%`) — `mitre_attack`: `4,357`, `digitalside`: `3,302`, `cti_realm`: `358`.
  - MITRE ATT&CK evidence (`4,820` total): **`4,357` isolated (`90.4%`)**, `463` connected (`335` `attack_mapping`, `128` `entity`, **`0` `detection`**, **`0` `telemetry`**). All **`2,457`** MITRE `detection` evidence documents are isolated.
  - Connected components across `15,200` runtime nodes: `9,691` total (`8,027` singleton components; largest component size `1,663`).
  - **P02 (`TICKET-DS-003`) `10/10` selected evidence nodes:** All `10` exist in `rt_graph.nodes`, and **`10/10` have `out_edges = []`, `in_edges = []`**.

## 2. Root Causes of Structural Disconnection

1. **Detection-strategy / analytic evidence disconnected from operational nodes:**
   - `CanonicalEntityLoader` (`backend/graph/loaders/canonical_entity_loader.py:4-5`) only links `EvidenceNode -> CanonicalEntityNode` (`EVIDENCE_REFERS_TO`).
   - `MITREAttackSTIXLoader` (`backend/graph/loaders/mitre_stix_loader.py:217-260`) creates `DetectionStrategyNode` (`strategy:DET*`) and `AnalyticNode` (`analytic:AN*`) from STIX, but **neither loader** creates `EVIDENCE_REFERS_TO` edges from `mitre_attack` `detection` `EvidenceNode`s (`DET0053`, `AN0922`, `DET0325`, `DET0103`) to their `DetectionStrategyNode` / `AnalyticNode`.
2. **Missing C2 techniques and tactics (`T1041`, `T1665`, `T1071`, `TA0011`) caused by Tier-1 canonical filtering + STIX edge dropping:**
   - Authoritative STIX (`datasets/attack-stix-data/enterprise-attack/enterprise-attack.json`) contains all target objects (`T1041`, `T1665`, `T1071`, `TA0011`, `DET0053`, `AN0922`, `DET0325`, `DET0103`, `T1070.005`) and `249` relationships for those targets (`DET0053 -> T1001`, `DET0325 -> T1090.002`, `DET0103 -> T1070.005`).
   - `outputs/v1_2_comparison/canonical_entities_v1_2.json` contains `3,713` records (including `"Exfiltration Over C2 Channel"`, `"Hide Infrastructure"`, `"Application Layer Protocol"`, plus a misclassified `threat_actor` entry `"t1041"`).
   - However, `CanonicalEntityLoader(include_strong=False)` (`canonical_entity_loader.py:73`) loads only `1,412` deterministic Tier-1 entities (`35` strong skipped, `2,266` none skipped).
   - `MITREAttackSTIXLoader` (`mitre_stix_loader.py:490-498`) drops every `DETECTS`, `BELONGS_TO`, `SUBTECHNIQUE_OF`, and `USES` edge whose target is not in `known_canonical_keys` into `unresolved_references`. Thus `T1041`, `T1665`, `T1071`, `TA0011`, `T1001`, `T1090.002` and all their `DETECTS`/`BELONGS_TO` edges were dropped.
3. **Seed selection ignores enrichment canonical entities:**
   - `GenerationWorkflowService` (`backend/application/services/generation_workflow_service.py:721-752`) passes only `seed_evidence_ids` (50 flat retrieval IDs) to `graph_service.expand(...)`, ignoring `canonical_entity_ids` / `attack_technique_ids` from Stage 3 (`ENRICHMENT_COMPLETED`).

## 3. Concrete Example Trace & Semantics

- **`DET0053` (`850021ee...`):** Evidence node isolated (`0` edges). `strategy:DET0053` has `3` `HAS_ANALYTIC` edges (`AN0144`–`AN0146`), `0` `DETECTS` edges (`DET0053 -> T1001` was dropped because `T1001` was absent from `known_canonical_keys`).
- **`AN0922` (`2a88917f...`):** Evidence node isolated (`0` edges). `analytic:AN0922` links only to `strategy:DET0325`; `DET0325 -> T1090.002` (External Proxy, C2) was dropped.
- **`T1070.005` (`9ca6c853...`) & `DET0103` (`fa1fb7d5...`):** `T1070.005` (Network Share Connection Removal — **Defense Evasion `TA0005`**, *not* C2 or Exfiltration) happened to be in the `200` Tier-1 techniques, so its `5` edges survived (`27b73788...` & `9ca6c853...` -> `T1070.005` -> `T1070`/`TA0005`/`DET0103`), yet it is semantically irrelevant to `P02` C2.
- **`T1041` (Exfiltration), `T1665` (Defense Evasion/Hide Infrastructure), `T1071` (C2), `TA0011` (C2 Tactic):** Absent as canonical nodes in `RuntimeKnowledgeGraph`.

## 4. Proposed Versioned Graph Projection Improvement (`kg_v2_runtime`, Do Not Overwrite `kg_v1_runtime`)

1. Materialize authoritative MITRE STIX `attack-pattern` (`attack_technique`) and `x-mitre-tactic` (`attack_tactic`) canonical nodes directly from `enterprise-attack.json` with deterministic STIX IDs (preserving `GraphScope.REFERENCE`).
2. Emit deterministic `EVIDENCE_REFERS_TO` edges from `mitre_attack` `detection` / `telemetry` `EvidenceNode`s to their exact matching `DetectionStrategyNode` (`DETxxxx`), `AnalyticNode` (`ANxxxx`), or `TelemetrySourceNode` via exact `normalized_value` / `external_id` / `stix_id` lookup (never textual similarity).
3. Clean duplicate/misclassified entries (`threat_actor:t1041`) via explicit `external_id` validation during projection.
4. Pass validated `seed_node_ids` (from enrichment) alongside `seed_evidence_ids` into `GraphExpansionService.expand(...)`.
