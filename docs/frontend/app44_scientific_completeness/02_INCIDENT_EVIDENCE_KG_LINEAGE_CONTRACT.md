# SIGMAGEN APP-4.4A — INCIDENT, EVIDENCE & KG LINEAGE CONTRACT
## Scientific Contract: Incident Traceability, Hybrid Retrieval Ledger, KG Contribution & Ablation

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Deliverable ID:** `APP44A-DELIV-02`  
**Evaluation Standard:** Zero fabricated metrics, mathematical transparency, rigorous ablation contract.  
**Database Invariant:** `data/app.db` SHA-256 = `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`

---

## 1. Task A2: Incident Profile & Observable Trace

### 1.1 Ingestion Lineage (ST-1)
The incident profile originates from raw cyber threat intelligence (CTI) reports, CERT bulletins, or SIEM alerts.
- **Input:** Unstructured narrative $T_{\text{raw}}$ and metadata (severity, page title).
- **Processing:** `TicketIngestionService` computes the cryptographic SHA-256 hash $H(T_{\text{raw}})$:
  $$H(T_{\text{raw}}) = \text{SHA-256}(\text{encode}_{\text{utf-8}}(T_{\text{raw}}))$$
- **Observable Extraction:** Deterministic pattern recognition and NER extract observables $O = \{o_1, o_2, \dots, o_n\}$. Each observable record contains:
  - `type`: Category (`process`, `command_line`, `file_name`, `ip_address`, `registry_key`).
  - `value`: Raw extracted literal string.
  - `normalized_value`: Standardized string format (e.g. lowercase paths, trimmed arguments).
  - `role`: Functional role (`actor`, `tool`, `target`, `artifact`).
- **Quality Gate:** `TicketQualityGate` executes pre-generation validation. It evaluates:
  1. Minimum text length $\ge 20$ characters.
  2. Non-empty title.
  3. Minimum observable count $\ge 1$.
  Output is stored in `security_tickets.quality_gate_result` as `{"passed": true, "status": "PASSED", ...}`.

### 1.2 Enrichment & Grounding (ST-2)
- **Service:** `TicketEnrichmentService` executes observable-to-entity resolution.
- **Canonical Entity IDs:** Maps normalized observables to standardized taxonomy entities (e.g. `technique:T1059.001`, `tool:certutil`, `process:powershell.exe`).
- **ATT&CK Technique Grounding:** Resolves MITRE ATT&CK technique IDs associated with observed behaviors.
- **Character Span Offset Scientific Limitation:**
  > [!IMPORTANT]
  > Character span start/end offsets (e.g., `span: [45, 62]`) are extracted transiently in some NLP models but are **NOT** persisted in the relational `security_tickets` table or DTO. The UI explicitly acknowledges this limitation with an explanatory badge, preventing fabricated visual highlighting.

---

## 2. Task A3: Evidence Retrieval & Fusion Ledger

### 2.1 Hybrid CTI Retrieval (Stage 4)
- **Input:** Query text derived from enriched incident observables and ATT&CK techniques.
- **Hybrid Retrieval Architecture:**
  1. **Lexical (BM25):** Evaluates term-frequency inverse-document-frequency across indexed CTI documents.
  2. **Dense Vector Embeddings:** Computes cosine similarity between query embedding and CTI chunk embeddings.
  3. **Reciprocal Rank Fusion (RRF):** Merges disparate rankings deterministically:
     $$\text{RRF}(d) = \sum_{m \in \{\text{BM25}, \text{Dense}\}} \frac{1}{k + r_m(d)}$$
     where $k=60$ is the standard smoothing constant, and $r_m(d)$ is the 1-based rank under model $m$.
- **Persisted Attributes:** Each candidate $e_i \in E_{\text{retrieved}}$ stores:
  - `evidence_id`: Canonical asset identifier.
  - `rank`: Final combined candidate rank.
  - `bm25_score`: Raw or normalized BM25 score.
  - `dense_score`: Dense cosine similarity score.
  - `rrf_score`: Combined reciprocal rank score.
  - `source_dataset` and `source_uri`: Provenance location of CTI artifact.

### 2.2 Dual-Channel Evidence Fusion (Stage 6)
- **Input:** Flat retrieval candidates $E_{\text{retrieved}}$, enriched ticket $T_{\text{enriched}}$, and Knowledge Graph traversal results $KG_{\text{result}}$.
- **Service:** `EvidenceFusionService.fuse()`.
- **Output:** `EvidenceBundle` uniquely identified by `bundle_id` (UUID).
- **Partitioning:**
  - `supporting_evidence`: Core high-confidence evidence candidates selected for rule synthesis.
  - `secondary_evidence`: Contextual corroborating evidence retained for audit trail but excluded from primary synthesis.
- **Evidence Snapshot Record:** Relational record `evidence_snapshots` persists:
  - `bundle_id`: Unique identifier linking fusion to generation run.
  - `summary_json`: JSON summary containing `retrieved_count`, `fusion_supporting_evidence_count`, `top_evidence_ids`, and `kg_mode`.

### 2.3 Context Assembly & Budgeting (Stage 7 vs Stage 8)
- **Service:** `DetectionContextAssembler.assemble(ticket, bundle)`.
- **Context Budget Guard:** Strictly enforces an intentional top-10 slot allocation limit:
  $$|S_{\text{context}}| \le 10$$
  Pruning lower-ranked or unverified graph nodes prevents prompt pollution and token blowout.
- **Context Selection vs Prompt Injection Distinction:**
  - `SELECTED_FOR_CONTEXT` (Stage 7): Items allocated to the top-10 context budget slots (`context_selected_evidence_ids`).
  - `EVIDENCE_ID_CONFIRMED_IN_PROMPT` (Stage 8): Items whose literal identifier string was explicitly verified inside `user_prompt_text`.
  - The UI strictly never conflates context selection with prompt injection; if Stage 8 provenance is missing (e.g. historical runs), status is recorded as `PROMPT_PRESENCE_NOT_RECORDED`.
- **Cryptographic Fingerprint:** Canonical JSON serialization of the context is hashed:
  $$\text{context\_fingerprint} = \text{SHA-256}(\text{CanonicalJSON}(C))$$
- **Telemetry Estimate:** Bounded token estimate computed as $\approx \lfloor \text{len}(\text{CanonicalJSON}(C)) / 4 \rfloor$ tokens.

---

## 3. Task A4: Knowledge Graph Contribution Trace

To guarantee scientific truthfulness, SigmaGen tracks **seven distinct operational facts** for every generation run:

```mermaid
flowchart TD
    F1["Fact 1: Did KG expansion execute?"] -->|Yes| F2["Fact 2: Seed nodes evaluated"]
    F2 --> F3["Fact 3: Graph topology traversed<br/>(traversed_edges, candidate_node_ids)"]
    F3 --> F4["Fact 4: Candidate evidence discovered<br/>(discovered_evidence_ids)"]
    F4 --> F5["Fact 5: Did discovered evidence pass into fusion?"]
    F5 --> F6["Fact 6: Did any graph evidence survive into context slots?"]
    F6 --> F7["Fact 7: Did graph traversal influence the final Sigma rule?"]
```

### The 7 Authoritative Graph Facts
1. **Execution Status:** `kg_expanded: true`, `kg_mode: "EXECUTED"` (or `"NOT_AVAILABLE_FLAT_RETRIEVAL"` when graph expansion is disabled).
2. **Seed Evaluation:** `seed_ids: [evidence_id_1, evidence_id_2, ...]`. Seed nodes chosen from top retrieval candidates.
3. **Graph Topology Traversal:** Bounded 2-hop traversal discovering $N$ candidate nodes and $M$ operational edges.
   - Every traversed edge is recorded as a tuple: `(source_node, relation, target_node)`.
   - **Operational Isolation Guard:** Traversal asserts zero `EVALUATION_ONLY` graph scopes.
4. **Discovered Evidence:** `discovered_evidence_ids: [ev_kg_01, ev_kg_02, ...]`. Structural nodes mapped to CTI evidence entries.
5. **Passage to Fusion:** Factual boolean `kg_contributed_to_fusion`. Discovered candidates, traversed edges, and path explanations passed into `EvidenceFusionService`.
6. **Survival into Context Slots:** Whether any graph-discovered candidate was selected in the top-10 budgeted context slots:
   $$S_{\text{context}} \cap E_{\text{kg}} \neq \emptyset$$
7. **Rule Influence:** Whether the compiled Sigma rule conditions reflect observables or relationships derived through graph expansion is an empirical hypothesis to be evaluated in APP-4.4B / Batch 3; graph traversal alone does not constitute proof of rule predicate influence.

### Graph Traversal Topology vs. Prompt-Injected Triples vs. Rule Contribution
> [!IMPORTANT]
> **Critical Architectural Distinction:**
> - **Graph Traversal Exploration:** The Knowledge Graph executes 2-hop neighborhood expansion to discover, score, and rank candidate evidence items. This produces `traversed_edges` (e.g. 10 edges) and `candidate_node_ids` (e.g. 5 nodes).
> - **Prompt-Injected Triples (`kg_triples_injected_count`):** In baseline generation runs, Knowledge Graph results influence candidate selection through fusion rather than direct serialization as raw RDF subject-predicate-object triples in the LLM prompt. Therefore, `kg_triples_injected_count` is factually recorded as `0`. When missing on historical runs, it displays `KG_PROMPT_INJECTION_NOT_RECORDED`.
> - **Rule Contribution:** Whether the compiled Sigma rule conditions reflect observables or relationships derived through graph expansion is evaluated downstream; graph exploration alone does not automatically prove rule contribution, and KG influence on rule predicates is not yet empirically established.
> - **Scientific Boundary:** The system does NOT falsely claim raw triples were injected when only graph-ranked evidence items entered the prompt.

---

## 4. Task A5: No-KG vs KG Ablation Evidence Contract

The thesis investigates the formal impact of Knowledge Graph assistance on detection rule generation:
$$\text{Generation Run } R_A \ (\text{FLAT\_RETRIEVAL\_NO\_KG}) \quad \text{vs.} \quad R_B \ (\text{KG\_ASSISTED})$$

> [!NOTE]
> **Scientific Milestone Clarification:**
> The paired ablation dimensions below establish the formal mathematical contract and measurement criteria. Empirical measurement of KG effectiveness across full multi-incident benchmark corpora is scheduled for subsequent experimental phases (Batch 3). No premature claims of empirically proven KG superiority are asserted in this baseline acceptance report.

### 4.1 Paired Ablation Comparison Dimensions
For any paired ablation experiment across identical security tickets, the system records:

| Evaluation Metric | Mathematical Definition / Meaning | Baseline (No-KG) | KG-Assisted | Delta ($\Delta$) | Provenance Record |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Candidate Count** | Total evidence candidates evaluated prior to fusion | $|E_{\text{retrieved}}|$ | $|E_{\text{retrieved}} \cup E_{\text{kg}}|$ | $\Delta \ge 0$ | `step_metadata['candidate_count']` |
| **Evidence Coverage** | Fraction of required attack observables corroborated by evidence | $\frac{\|O_{\text{corroborated}}\|}{\|O_{\text{required}}\|}$ | $\frac{\|O_{\text{corroborated, kg}}\|}{\|O_{\text{required}}\|}$ | $\Delta_{\text{cov}}$ | `DetectionContext.evidence_items` |
| **Verified Spec Rate** | Proportion of runs achieving Stage 9 `SPEC_VERIFIED` | $P(\text{VERIFIED} \mid \text{No-KG})$ | $P(\text{VERIFIED} \mid \text{KG})$ | $\Delta_{\text{spec}}$ | `detection_specifications.validation_status` |
| **Unsupported Citation Rate** | Fraction of draft evidence citations not present in prompt context | $\frac{\|E_{\text{cited}} \setminus E_{\text{prompt}}\|}{\|E_{\text{cited}}\|}$ | $\frac{\|E_{\text{cited, kg}} \setminus E_{\text{prompt, kg}}\|}{\|E_{\text{cited, kg}}\|}$ | $\Delta_{\text{halluc}}$ | `LLMDraftTrace.draft_evidence_ids` vs `prompt_injected_evidence_ids` |
| **Rule Success Rate** | Proportion of runs reaching Stage 12 `RULE_READY` | $P(\text{RULE\_READY} \mid \text{No-KG})$ | $P(\text{RULE\_READY} \mid \text{KG})$ | $\Delta_{\text{rule}}$ | `generation_runs.status == 'COMPLETED'` |
| **Detection Precision** | Positive Predictive Value on labelled telemetry benchmark | $\frac{TP}{TP + FP}$ | $\frac{TP_{\text{kg}}}{TP_{\text{kg}} + FP_{\text{kg}}}$ | $\Delta_P$ | `evaluation_runs.metrics_json['precision']` |
| **Detection Recall** | True Positive Rate (Sensitivity) on labelled telemetry benchmark | $\frac{TP}{TP + FN}$ | $\frac{TP_{\text{kg}}}{TP_{\text{kg}} + FN_{\text{kg}}}$ | $\Delta_R$ | `evaluation_runs.metrics_json['recall']` |

### 4.2 Known Scientific Limitations
1. **Unlabelled Replay Datasets:** When replaying against unlabelled enterprise telemetry (e.g. `deviceprocessevents.jsonl`), zero observed matches proves only that no events matched the rule. It does **not** prove a 0% false positive rate because the underlying data is unlabelled.
2. **Deterministic Provider Behavior:** Under `ControlledDemoLLMProvider`, draft generation is deterministic for demo acceptance. Real LLM variance is only measured when live external providers (`EXTERNAL_LIVE_PROVIDER`) are activated with explicit API credentials.
3. **Graph Horizon:** Traversal is bounded to 2 hops to guarantee low latency ($<500$ ms) and prevent semantic drift across distant ontology nodes.

---

## 5. Task A7: LLM & Validator Readiness Contract (Phase 3 & 4)

The transition from Phase 2 (Intelligence) to Phase 3 (Proposal) and Phase 4 (Verification) follows an uncompromised chain of custody:

$$\begin{aligned}
\text{Grounded Context } C &\xrightarrow{\text{hashlib}} \text{context\_fingerprint} \\
&\xrightarrow{\text{LLM Call}} \text{Parsed/Normalized Draft Spec } D_{\text{parsed}} \\
&\xrightarrow{\text{hashlib}} \text{draft\_sha256} \\
&\xrightarrow{\text{Stage 9 Validator}} \text{Field Decisions } \{\text{ACCEPT}, \text{REJECT}, \text{MODIFY}\} \\
&\xrightarrow{\text{Verification Gate}} \text{Verified Specification Record } S_{\text{verified}} \\
&\xrightarrow{\text{Sigma Compiler}} \text{Sigma Rule YAML } Y_{\text{sigma}} \xrightarrow{\text{hashlib}} \text{artifact\_sha256} \\
&\xrightarrow{\text{pySigma Validator}} \text{Validation Run Record (pySigma valid, schema valid)}
\end{aligned}$$

- **Draft Storage Semantics:** Stage 8 stores the parsed and normalized specification draft (`PARSED_NORMALIZED_SPECIFICATION_DRAFT`), not necessarily the raw wire-level provider response (`raw_provider_response_captured` records whether provider text was retained).
- **No Fabricated Field Decisions:** If Stage 9 validator decisions were not recorded in step metadata, the UI displays `FIELD_DECISIONS_NOT_RECORDED`. The platform records only authentic outcomes emitted by actual validator rules (`ACCEPTED`, `REJECTED`, `MODIFIED`) and never manufactures synthetic `MODIFY` or `ACCEPTED` decisions.
- **Exact YAML Hash:** `artifact_sha256` represents the digest of the real, non-empty compiled YAML string.

---
*Signed: SigmaGen Scientific Audit Team — Deliverable APP44A-DELIV-02 Completed.*
