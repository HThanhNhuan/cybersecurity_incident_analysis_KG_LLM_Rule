# FINAL06 — Residual Correctness & Test Coverage Limitations

1. **Official Production Build Gate (`ISS-009`):** Preserved untouched; `npm run build` remains gated on `APP-4.4D` integrity reconciliation (`npx vue-tsc --noEmit` and `npx vite build` were used directly).
2. **Live Browser Visual & Responsive Verification:** Remains `PENDING` across 1920, 1440, 1280, and 768 px viewports.
3. **Test Suite Scope:** Reported `324/324` Vitest results apply to the 15 selected suites, not every test file in the repository.
4. **Scientific Manuscript Reconciliation:** Updated manuscript reconciliation remains pending (`PENDING_UPDATED_MANUSCRIPT`).
5. **E2 Semantic Assessments:** Remain provisional (`FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv`).
6. **Development Cohort Exposure:** The 16-case E2 benchmark cohort was exposed during development.
7. **Derived Artifact Integrity:** Artifacts marked `DIGEST_COMPUTED_ONLY` do not constitute independently verified original evidence.
8. **Residual `generationRuns.spec.ts` Coverage Limitations:**
   - **Test 14:** `NOT_EXECUTED` vs `NOT_RECORDED` semantics on `GenerationRunDetailView` vs `RunDetailTabsPanel`.
   - **Tests 38–39:** Reduced assertions for verbatim `validation_messages` and Stage 7 grounding metadata in the migrated detail tabs.
   - **Test 44:** Partial clipboard content assertions (`toHaveBeenCalledWith(expect.stringContaining(...))`) rather than exact JSON equality.
   - **Tests 46, 47, 50, 51:** Reduced positive assertions for Stage 8 provider provenance and identity invariance across stage tabs.
9. **Residual `E2MechanismWalkthroughCard.vue` Semantics:**
   - Still permits `COMPILATION_SUCCESS` based on `rule_id` alone when Stage 10 step status is absent, and retains residual execution-state contradiction edge cases.
