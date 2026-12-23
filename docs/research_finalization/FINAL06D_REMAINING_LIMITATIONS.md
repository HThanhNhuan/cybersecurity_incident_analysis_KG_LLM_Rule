# FINAL06D Remaining Limitations

1. **`ISS-009` (`APP-4.4D` Official Build Gate):** `backend/rule_execution/app44d_mde_mapping.py` operational SHA-256 (`b1994827...`) differs from the frozen manifest (`fcbff100...`), blocking `npm run build` at prebuild. Untouched per constraint.
2. **Manuscript Reconciliation:** `PENDING_UPDATED_MANUSCRIPT` for E2 (`ThesisTemplate (2).docx` Rev 292 covers historical C01/AW-08 only).
3. **Provisional Semantic Review:** E2 semantic alignment (`3/13` FULL, `10/13` PARTIAL) and scope (`3/13` APPROPRIATE, `8/13` OVERLY_BROAD, `2/13` OVERLY_NARROW) remain `PENDING_RESEARCHER_REVIEW`.
4. **Development-Exposed Cohort:** The 16-case E2 cohort was exposed during methodology development; do not claim independent held-out generalization.
5. **Supplementary & Deferred Scope:** `BP-EGDG v1.2` (`TASK05B_MIXED_RESULTS`) remains supplementary; `Task05C` remains `DEFERRED`.
6. **Artifact Digests:** Only `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` and `TASK05B_FROZEN_INPUT_MANIFEST.json` carry independent expected SHA-256 digests (`VERIFIED_SHA256`); derived CSV/JSON ledgers are `DIGEST_COMPUTED_ONLY`.
7. **Live Browser Interaction Check:** Automated Vitest + `vue-tsc` + `vite build` passed; live browser click-through after FastAPI restart remains pending researcher inspection.
