# AW09-WP02A.5-A0 — Investigation C: KG-Aware Evidence Fusion Analysis

## 1. Exact Reproduction of P01 (`0acadc98-adb2-5cfb-a2f1-358a9b2b4b58`) Score = `0.295`

From `backend/fusion/fusion_config.py:52-58` and `backend/fusion/score_normalizer.py:70-267`:

$$\text{Final} = w_{\text{ret}} S_{\text{ret}} + w_{\text{graph}} S_{\text{graph}} + w_{\text{src}} S_{\text{src}} + w_{\text{tkt}} S_{\text{tkt}}$$

With default weights `w_retrieval = 0.40`, `w_graph = 0.25`, `w_source = 0.20`, `w_ticket = 0.15` and `max_supporting_evidence = 10`:

| Component | Formula / Inputs for `0acadc98...` (`T1059.001`, `cti_realm:source_claim`) | Normalized Score | Weighted Contribution |
| :--- | :--- | :---: | :---: |
| Retrieval (`w=0.40`) | `retrieval_rank = None`, `raw_retrieval_score = None` | `0.0000` | `0.0000` |
| Graph (`w=0.25`) | `graph_hops = 2`, `raw_graph_score = 1 / 2 = 0.50` | `0.5000` | `0.1250` |
| Source (`w=0.20`) | `cti_realm:source_claim` policy | `0.8500` | `0.1700` |
| Ticket (`w=0.15`) | No observable/lexical token overlap | `0.0000` | `0.0000` |
| **Total** | **Excluded at rank > 10 (`BELOW_FUSION_BUDGET_CUTOFF`)** | — | **`0.2950`** |

**Structural Finding:** Any `GRAPH_DISCOVERED` candidate has `retrieval_rank = None`, forfeiting up to `0.40` of the score budget automatically against top-10 `FLAT` items.

## 2. P02 Low-Ranked Graph-Connected Seeds & Excluded Edges

- Flat seeds `27b73788...` (#41) and `9ca6c853...` (#43) fell `BELOW_FUSION_BUDGET_CUTOFF` (outside top-10 `SELECTED`).
- In `backend/fusion/evidence_fusion_service.py:775-788`, `is_connected_edge` requires `edge_id in connected_path_edge_ids` or endpoint in `selected_ev_node_ids`. Because neither #41 nor #43 was in `selected_ev_node_ids`, all `5` traversed edges (`T1070.005`, `T1070`, `TA0005`, `DET0103`) were excluded with `DISCONNECTED_OR_INCOMPLETE_PATH`.

## 3. Comparison of Three Fusion Design Alternatives (Equal Total Budget $B = 10$)

| Property | Alt A: Existing Shared-Score Baseline | Alt B: Missing-Modality-Aware Scoring | Alt C: Quality-Gated Bounded Admission |
| :--- | :--- | :--- | :--- |
| **Exact Formula** | $0.40 S_{\text{ret}} + 0.25 S_{\text{graph}} + 0.20 S_{\text{src}} + 0.15 S_{\text{tkt}}$ | When $S_{\text{ret}}$ missing (`GRAPH_DISCOVERED`): renormalize over available weights $\frac{0.25 S_{\text{graph}} + 0.20 S_{\text{src}} + 0.15 S_{\text{tkt}}}{0.60}$ where $S_{\text{tkt}}$ uses dense/BM25 similarity to ticket | Keep Alt A for `FLAT`/`DUAL`; evaluate `GRAPH_DISCOVERED` via independent gate $Q_{\text{graph}} = 0.50 S_{\text{graph}} + 0.30 S_{\text{tkt\_sem}} + 0.20 S_{\text{src}}$ |
| **Missing Retrieval Score** | Treated as `0.0` (40% penalty) | Excluded from denominator (weight redistribution) | Separated from `FLAT` retrieval rank; uses semantic ticket relevance $S_{\text{tkt\_sem}}$ |
| **Relevance Threshold** | None (rank top-10 only) | $S_{\text{tkt\_sem}} \ge \tau_{\text{rel}}$ (e.g., `0.35`) | $Q_{\text{graph}} \ge \tau_{\text{gate}}$ (`0.55`) AND $S_{\text{tkt\_sem}} \ge 0.35$ |
| **Connectivity Requirement** | Edge endpoint in `selected_ev_node_ids` | Verified path from ticket seed (`OBSERVED_IOC` or `BEHAVIORAL_INFERRED`) | Verified path from ticket seed (`<= 2` hops) + provenance intact |
| **Duplicate Handling** | Merged into `DUAL` before scoring | Merged into `DUAL` before scoring | Merged into `DUAL`; `DUAL` counts toward flat/shared pool |
| **Max Graph Allocation** | Unbounded within top-10 (practically `0`) | Unbounded within top-10 | Bounded cap $K_{\text{graph}} \le 3$ slots out of $B = 10$ (minimum `0`) |
| **Context Budget** | $B = 10$ items | $B = 10$ items | $B = 10$ items total (equal total budget; no nonzero KG quota) |
| **Deterministic Tie-Break** | `(-final_score, evidence_id)` | `(-final_score, -S_tkt_sem, evidence_id)` | `(-score, origin_priority, evidence_id)` |
| **Failure / Abstention** | Drops KG silently to `0` | Admits `0` KG if $S_{\text{tkt\_sem}} < \tau_{\text{rel}}$ | Admits `0` KG if no candidate passes $Q_{\text{graph}} \ge \tau_{\text{gate}}$ (valid result) |

**Recommendation:** **Alternative C (Quality-Gated Bounded Admission)** is safest scientifically: it prevents both the 40% missing-retrieval penalty of Alt A and potential score-inflation of Alt B, enforces $S_{\text{tkt\_sem}} \ge 0.35$, keeps total budget equal ($B = 10$), and guarantees `0` admitted KG evidence when graph evidence is irrelevant.
