# AW09-WP02A.5-A5.3-R1 — Checkpoint C0: Root Cause & Structural Score Asymmetry Audit

## 1. Reproduced M1 Scoring Formula & Theoretical Maxima

M1 ([quality_gated_kg_fusion.py](file:///c:/CT502H/thesis-cti/backend/fusion/quality_gated_kg_fusion.py)) computes:

$$S = 0.40 R + 0.25 G + 0.20 A + 0.15 T$$

- `FLAT_ONLY` theoretical maximum: **0.75** (`R=1.0, G=0.0, A=1.0, T=1.0`)
- `KG_ONLY` theoretical maximum: **0.60** (`R=0.0, G=1.0, A=1.0, T=1.0`)
- `DUAL_ORIGIN` theoretical maximum: **1.00** (`R=1.0, G=1.0, A=1.0, T=1.0`)

Because `KG_ONLY` candidates have no flat retrieval rank (`R = 0.0`), they suffer an immediate `0.40` structural deficit relative to `FLAT_ONLY` and `DUAL_ORIGIN` items.

## 2. Empirical Reproduction on Development Cases

From [A53_R1_ORIGINAL_CANDIDATE_TRACES.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a53_r1_complementary_fusion/A53_R1_ORIGINAL_CANDIDATE_TRACES.json):

| Case | Lowest Selected Score | Max `KG_ONLY` Score | Max `FLAT_ONLY` Score | `KG_ONLY` Count | Outcome |
|---|---:|---:|---:|---:|---|
| `DEV-EXPLICIT-01` | `0.4514` | `0.3252` | `0.5491` | 5 | All `KG_ONLY` below cutoff |
| `DEV-NL-01` | `0.4277` | `0.3495` | `0.6429` | 4 | All `KG_ONLY` below cutoff |
| `DEV-NONSTIX-01` | `0.4696` | `0.3327` | `0.6343` | 10 | All `KG_ONLY` below cutoff |
| `P01` | `0.4500` | `0.3312` | `0.6400` | 7 | All `KG_ONLY` below cutoff |
| `P02` | `0.4522` | `None` | `0.6900` | 0 | Abstained (no KG seeds) |

Even when `KG_ONLY` candidates had `A = 1.0` (`0.20`) and `G = 0.50` (`0.125`), their scores (`0.3252`–`0.3495`) could not reach the lowest selected `FLAT_ONLY`/`DUAL_ORIGIN` scores (`0.4277`–`0.4696`).
