# FINAL06B KG & Paired Comparison Report

## Compiled Predicate Provenance (`FINAL01_PREDICATE_LINEAGE_AUDIT.csv`)

- `M3` compiled predicate occurrences (`35` total): `23 FLAT_ONLY`, `12 BOTH`, `0 GRAPH_ONLY`.
- No exclusive `GRAPH_ONLY` predicate compiled in any configuration.

## Paired KG Comparisons (`FINAL01_KG_CONTRIBUTION_PAIRED_ANALYSIS.csv`)

| Pair | Cases Compared | Both Succeeded | Identical Normalized DNF | TP Diff (A - B) | FP Diff (A - B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `D-G_vs_D-A` | 16 | 12 | 12 | 0 | 0 |
| `M3_vs_M2_A` | 16 | 10 | 10 | +2 | +1 |
| `M3_vs_M2_B` | 16 | 10 | 10 | +4 | 0 |

## Paired LLM vs Deterministic Comparisons (`FINAL01_LLM_CONTRIBUTION_PAIRED_ANALYSIS.csv`)

| Pair | Cases Compared | Both Succeeded | Identical Detection Logic | TP Diff (LLM - Det) | FP Diff (LLM - Det) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `D-A_vs_M2_A` | 16 | 9 | 8 | -2 | -1 |
| `D-G_vs_M3` | 16 | 12 | 10 | 0 | 0 |

Notes from `FINAL02_PAIRED_LOGIC_RECONCILIATION.csv` are exposed verbatim under `kg_contribution.paired_logic_reconciliation_notes`.
