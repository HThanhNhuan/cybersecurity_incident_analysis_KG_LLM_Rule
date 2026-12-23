# FINAL-05D-R2 Benchmark Library Redesign

## 1. Modified Files
- `frontend/src/views/AuthoritativeCasesView.vue` (complete scoped UI/UX redesign)
- `frontend/src/__tests__/final05dR2BenchmarkLibrary.spec.ts` (new mounted component regression tests)
- `frontend/src/__tests__/visualStructure.spec.ts` (updated Section 4 `/cases` assertions to match redesigned Benchmark Library header & table)

## 2. Before / After Table Structure
- **Before:** `<table class="w-full text-left font-mono text-xs e2-cohort-table">` relied on unconfigured Tailwind-like utility classes (`py-2.5 pr-4 whitespace-nowrap`) with no dedicated scoped CSS, causing adjacent columns to touch/overlap, forcing monospace across all prose, and compressing Provisional Alignment and Scope into one field.
- **After:** `.e2-table-wrap` (`overflow-x: auto`, `border: 1px solid #DCE3F5`, `border-radius: 10px`) wrapping `.e2-cohort-table` (`width: 100%`, `min-width: 980px`, `border-collapse: separate`, explicit `<colgroup>` widths, `thead th { padding: 12px 16px; background: #F5F7FD }`, `tbody td { padding: 16px; line-height: 1.5; vertical-align: top }`, hover & `#E3E9FF` selected-row states, wrapping case titles, `whitespace-nowrap` reserved for outcome/action cells), plus a Table/Cards view toggle.

## 3. Actual Data Sources & Semantics
- **E2 Research Replay Tab:** `caseService.listFrozenE2()` (`GET /api/v1/cases/e2-research`). Summary cards (`Total Research Cases`, `Positive Cases`, `Compiled Rules`, `Abstained Cases`) and compact visualizations (`Generation Outcomes`, `Cohort Composition`) derive counts dynamically from `FrozenE2CaseSummary[]`. Abstentions are counted from explicit abstention status/alignment semantics rather than `!compiled`.
- **SIED Evidence:** `sied_tp_fp_tn_fn` is validated against `^(\d+)/(\d+)/(\d+)/(\d+)$` before rendering `TP/FP/TN/FN` chips; `NON_DETERMINATE_ONLY` renders `No determinate event outcomes` (never `0/0/0/0`).
- **Selected Case Inspector:** Read-only inspection via `selectE2Case(caseId)` without invoking `caseService.openFrozenE2(caseId)`. Explicit `Open in Analysis Workspace` triggers `openE2InWorkspace(caseId)` with duplicate-request protection.
- **Legacy Frozen Demo Tab:** `casesStore` (`GET /api/v1/cases/authoritative`) kept strictly separate and labeled as historical APP-4.4D demonstration data (`f38dd00`).
- **Research Provenance & Limitations:** Preserves `RETAIN_E2_WITH_EXPLICIT_LIMITS`, `task03j_e2_brgdg_v1`, `FROZEN_E2_RESEARCH_REPLAY`, full `manifest_sha256`, and authoritative cohort interpretation without implying manifest verification merely from digest presence.
