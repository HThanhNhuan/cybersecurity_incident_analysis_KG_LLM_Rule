# Research Checkpoints & Git Lineage

This document records the authoritative checkpoint chain across the evolution of the `thesis-cti` codebase.

---

## 1. Authoritative Lineage Table

| Checkpoint | Phase | Branch | Commit Date | Classification | Description & Scope |
|---|---|---|---|---|---|
| [`26ca441`](file:///C:/CT502H/thesis-cti) | **KG-4A / KG-4A.1** | `research/kg-4a-frozen-baseline` | 2026-10-13 | **Historical Frozen Baseline** | `feat(kg): freeze KG-4A adaptive reranking baseline`<br>Freezes runtime knowledge graph foundation, physical isolation (KG-3.2), topology audit (KG-3.3), and Method D adaptive reranking. |
| [`aa35137`](file:///C:/CT502H/thesis-cti) | **KG-4B / KG-4B.1** | `research/kg-4b-strong-ablation` | 2026-10-13 | **Historical Ablation Checkpoint** | `test(kg): freeze KG-4B.1 fair-trigger comparison baseline`<br>Freezes Tier-2 STRONG semantic linkage ablation and fair-trigger evaluation; confirmed Method D as optimal runtime graph. |
| [`468c8b7`](file:///C:/CT502H/thesis-cti) | **EF-1.1** | `research/ef-1-evidence-fusion` | 2026-10-14 | **Historical Frozen Baseline** | `feat(ef): freeze EF-1.1 evidence grounding and context integrity baseline`<br>Freezes provenance-aware evidence fusion, canonical `EvidenceBundle` schema, deterministic SHA-256 evidence hashing, and integrity checks. |
| [`695dc67`](file:///C:/CT502H/thesis-cti) | **ST-1.1** | `research/st-1-security-ticket` | 2026-10-14 | **Historical Frozen Baseline** | `feat(ticket): freeze ST-1.1 security ticket ingestion baseline`<br>Freezes security ticket ingestion, observable extraction, canonical normalization (`NormalizedObservable`), and fail-closed `TicketQualityGate`. |
| [`c5eda37`](file:///C:/CT502H/thesis-cti) | **ST-2.1** | `research/st-2-ticket-enrichment` | 2026-10-14 | **Historical Intermediate Checkpoint** | `feat(ticket): freeze ST-2.1 runtime-safe ticket enrichment baseline`<br>Introduces runtime-safe ticket grounding, anti-leakage guards, and initial enrichment schemas. |
| [`0e4cfac`](file:///C:/CT502H/thesis-cti) | **ST-2.3.1** | `research/st-2.3-ticket-enrichment` | 2026-10-14 | **Historical Frozen Baseline** | `feat(ticket): freeze ST-2.3.1 pre-LLM security ticket baseline`<br>Freezes pre-LLM security ticket grounding contract (`EnrichedSecurityTicket`) with full anti-leakage invariants (`attack_ids=[]`, `canonical_ids=[]`). |
| [`62371b6`](file:///C:/CT502H/thesis-cti) | **LLM-1.x** | `research/llm-1-detection-spec` | 2026-10-15 | **Historical Frozen Baseline** | `feat(llm): freeze grounded detection specification baseline`<br>Freezes offline deterministic contract: `LLMDetectionSpecificationDraft`, `DetectionSpecValidator`, `DetectionContextBudget`, and `FakeLLMProvider`. |
| [`336d54e`](file:///C:/CT502H/thesis-cti) | **LLM-1.2B** | `research/llm-1.2-live-pilot` | 2026-10-16 | **CURRENT AUTHORITATIVE BASELINE** | `feat(llm): freeze live grounded detection specification baseline`<br>Current authoritative head. Integrates live OpenAI Responses API provider (`OpenAIResponsesProvider`, `gpt-6-luna`), single-repair flow, ticket-bundle identity guard, and indicator semantic guards. |

---

## 2. Checkpoint Details & Branch Hierarchy

```
* 336d54e (HEAD -> research/llm-1.2-live-pilot, origin/research/llm-1.2-live-pilot)
|   feat(llm): freeze live grounded detection specification baseline [CURRENT AUTHORITATIVE]
* 62371b6 (origin/research/llm-1-detection-spec, research/llm-1-detection-spec)
|   feat(llm): freeze grounded detection specification baseline
* 0e4cfac (origin/research/st-2.3-ticket-enrichment, research/st-2.3-ticket-enrichment)
|   feat(ticket): freeze ST-2.3.1 pre-LLM security ticket baseline
* c5eda37 (origin/research/st-2-ticket-enrichment, research/st-2-ticket-enrichment)
|   feat(ticket): freeze ST-2.1 runtime-safe ticket enrichment baseline
* 695dc67 (origin/research/st-1-security-ticket, research/st-1-security-ticket)
|   feat(ticket): freeze ST-1.1 security ticket ingestion baseline
* 468c8b7 (origin/research/ef-1-evidence-fusion, research/ef-1-evidence-fusion)
|   feat(ef): freeze EF-1.1 evidence grounding and context integrity baseline
* aa35137 (origin/research/kg-4b-strong-ablation, research/kg-4b-strong-ablation)
|   test(kg): freeze KG-4B.1 fair-trigger comparison baseline
* 26ca441 (origin/research/kg-4a-frozen-baseline, research/kg-4a-frozen-baseline)
    feat(kg): freeze KG-4A adaptive reranking baseline
```

---

## 3. Governance Policy for Historical Checkpoints

1. **Immutability Invariant:** Once a checkpoint is frozen and tagged as a baseline, its core algorithms, schemas, and regression tests are immutable.
2. **Successor Extensions:** Successor phases build on the frozen parent without amending prior commits or altering upstream behavior.
3. **Safety Defaults:** Across all checkpoints, production safety switches (e.g., `OPENAI_LIVE_ENABLED=false`) default to fail-closed offline execution.

---

## 4. Cross-References

- Current Repository Status: [CURRENT_STATUS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/CURRENT_STATUS.md)
- Test Regression at Each Checkpoint: [TEST_STATUS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/TEST_STATUS.md)
- Live Pilot Details: [LLM12_LIVE_PILOT.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PILOT.md)

