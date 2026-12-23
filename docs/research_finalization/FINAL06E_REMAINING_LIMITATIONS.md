# FINAL06E Remaining Limitations

1. **`ISS-009` (`APP-4.4D` Official Build Gate):** Untouched; blocks `npm run build` at prebuild.
2. **Legacy Operational Unit Test Expectations:** Existing test specs (`tickets.spec.ts`, `dashboard.spec.ts`, `generationRuns.spec.ts`, `evaluationWorkbench.spec.ts`, `rules.spec.ts`) still assert pre-FINAL06E `PageHero` / non-Teleported markup and old label strings (`7 completed · 1 failed`, `100% Conformance (Controlled Scope)`).
3. **Live Browser Screenshots:** Automated Vitest + `vue-tsc` + `vite build` passed; live browser visual inspection across `1920/1440/1280/768px` after FastAPI restart remains pending researcher verification.
4. **Research & Evaluation Gates:** `PENDING_UPDATED_MANUSCRIPT`, provisional E2 semantic review, `DEFERRED Task05C`, and `SUPPLEMENTARY BP-EGDG v1.2` remain unchanged.
