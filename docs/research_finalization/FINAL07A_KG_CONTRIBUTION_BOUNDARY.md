# FINAL07A — Knowledge Graph Contribution Boundary (Checkpoint A5)

| Metric / Stage | Schtasks Live (`79907452...`) | Startup Live (`2ba17182...`) | Run 003 (`4b388066...`) | Frozen E2 M3 Cohort (Reference) |
|---|---|---|---|---|
| **KG Candidate Nodes (Stage 5)** | 20 | 20 (from fusion pool) | 2 | Reconciled in E2 summary |
| **Traversed Edges / Paths (Stage 5)** | 68 edges / 36 paths | Executed | 20 edges / 13 paths | Reconciled in E2 summary |
| **Fusion-Selected `KG_ONLY` Evidence** | 1 (`054a9891...`) | ≥1 (`GRAPH_DISCOVERED`) | 0 (`10 FLAT_ONLY`) | Mixed |
| **Adapted `GRAPH_DISCOVERED` Refs** | 1 / 10 | ≥1 / 10 | 0 / 10 | Present in M3 |
| **Effective Model Request Graph Entries** | 0 (`MODEL_REQUEST_NOT_CONSTRUCTED`) | 0 (`MODEL_REQUEST_NOT_CONSTRUCTED`) | 0 (`graph_alias_to_item={}`) | Included where selected |
| **Model-Cited Graph Evidence** | 0 | 0 | 0 | — |
| **Compiled Predicates (`GRAPH_ONLY`)** | 0 (no rule) | 0 (no rule) | 0 (no graph support) | 0 (`23 FLAT_ONLY, 12 BOTH, 0 GRAPH_ONLY`) |

- **Boundary Conclusion:** KG traversal (`68` edges, `36` paths) and fusion selection (`1 KG_ONLY` item in Schtasks live) operated as designed in Stages 5–6, but KG traversal counts never establish model utilization when Stage 7 abstains (`0` requests) or when Stage 6 selects `10 FLAT_ONLY` items (`Run 003`). Consistent with qualified RQ2 conclusions (`RETAIN_E2_WITH_EXPLICIT_LIMITS`), zero `GRAPH_ONLY` compiled predicates do not negate potential KG utility in evidence discovery/ranking (`BOTH` provenance).
