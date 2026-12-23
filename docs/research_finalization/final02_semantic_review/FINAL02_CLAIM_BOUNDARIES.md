# FINAL-02 Claim Boundaries & Information-Loss Attribution

## 1. Instance-Level Grounding & Objective Verification ([FINAL02_INSTANCE_GROUNDING_AND_OBJECTIVE_REVIEW.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_INSTANCE_GROUNDING_AND_OBJECTIVE_REVIEW.csv))
- Independently inspected all **57 compiled rule instances** (without copying representative judgments): `57 / 57` passed `c0_accepted = True`, `generated_objective_consistency = CONSISTENT`, `ungrounded_evidence_ids = NONE`, and `observed_evidence_citations > 0`.

## 2. Earliest Stage of Behavioral Information Loss ([FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_BEHAVIORAL_INFORMATION_LOSS_MATRIX.csv))
Across `50` missing-qualifier × configuration pairs (`10` qualifiers × `5` configs):
- **`23 / 50`:** Lost at `DETERMINISTIC_REQUIREMENT_EXTRACTION_AND_CANDIDATE_CONSTRUCTION` (present in ticket/observations, neither extracted into `req_bundle` nor constructed in `GselV2`).
- **`12 / 50`:** Lost at `DETERMINISTIC_REQUIREMENT_EXTRACTION` (candidate existed in `GselV2`, omitted by deterministic requirement extraction).
- **`5 / 50`:** Lost at `CANDIDATE_CONSTRUCTION` (extracted into `req_bundle`, e.g. `\Updater`, but no candidate constructed).
- **`7 / 50`:** `NOT_COMPILED_REJECTED_OR_ABSTAINED`.
- **`3 / 50`:** `NOT_LOST`.

> [!IMPORTANT]
> Semantic omissions in SigmaGen are predominantly **upstream deterministic extraction and candidate-construction limitations**, not solely LLM selection errors.

## 3. Governance Boundaries
- `Additional LLM inference executed = 0`.
- All 15 semantic groups and 57 instance assessments remain **`PENDING_RESEARCHER_REVIEW`** in [FINAL02_RESEARCHER_DECISION_SHEET.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final02_semantic_review/FINAL02_RESEARCHER_DECISION_SHEET.csv).
- Original E2, Task 04A–04B, FINAL-01, and prior FINAL-02 reports remain unmodified.
