# FINAL-02 Source-Grounded Semantic Review Protocol

## 1. Purpose & Retrospective Stance
This protocol governs the independent semantic evaluation of all **57 compiled Sigma rule instances** (`D-A`: 12, `D-G`: 12, `M2_A`: 10, `M3`: 13, `M2_B`: 10) across the 80 frozen experimental cells of SigmaGen (`task03j_e2_brgdg_v1` and `task04a_deterministic_v1`).
- **Retrospective Review:** Because benchmark replay outcomes were previously observed during development/FINAL-01, this review is explicitly classified as a **retrospective source-grounded semantic review**, not prospectively blinded.
- **Zero Modification & Zero Inference:** `Additional LLM inference executed = 0`. No frozen E2, Task 04A–04B, or ground-truth artifacts were modified.

## 2. Semantic Review Grouping & Two-Axis Classification
- Compiled rules are grouped strictly by `(case_id, logsource_category, normalized_dnf)`, yielding **15 distinct semantic review groups (`G01`–`G15`)** across 13 compiled tickets.
- **Independent Dimensions Assessed:** Actor, Action, Target, Context, Telemetry, Boolean logic, Evidence grounding, and Objective consistency (`SATISFIED`, `PARTIALLY_SATISFIED`, `NOT_SATISFIED`, `NOT_APPLICABLE`, `UNRESOLVED`).
- **Independent Axes:**
  - Behavioral alignment (`FULL`, `PARTIAL`, `UNSUPPORTED`, `UNRESOLVED`)
  - Detection scope (`APPROPRIATE`, `OVERLY_BROAD`, `OVERLY_NARROW`, `MIXED_SCOPE`, `UNRESOLVED`)
- Replay cross-checking ([FINAL02_SEMANTIC_REPLAY_CROSSCHECK.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_SEMANTIC_REPLAY_CROSSCHECK.csv)) is kept strictly separate from source-grounded semantic judgment. All classifications remain **`PENDING_RESEARCHER_REVIEW`** until explicit researcher approval.
