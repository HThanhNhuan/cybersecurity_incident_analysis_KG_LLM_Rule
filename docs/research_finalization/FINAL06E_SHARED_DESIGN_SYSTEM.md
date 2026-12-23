# FINAL06E Shared Design System

## 1. Authoritative Azure Lavender Palette

- Primary: `#4F67D8` (hover `#4057C5`, active `#364BB3`)
- Secondary lavender: `#8B7DD8`
- Canvas: `#F0F3FC`
- Surface: `#FFFFFF`
- Subtle surface: `#F5F7FD`
- Selected surface: `#E3E9FF`
- Border: `#DCE3F5` (strong `#B4C4F0`)
- Heading text: `#303F69`
- Body / muted text: `#475569` / `#64748B`
- Semantic badges: Green (`COMPLETED` / `SUCCEEDED` / `VERIFIED`), Amber (`ABSTAINED` / `PARTIAL` / `PENDING`), Red (`FAILED` / `REJECTED`), Neutral Slate (`UNKNOWN` / `NOT_RECORDED`).

## 2. Layout & Typography Rules

- Compact module headers (no oversized decorative wave heroes or glassmorphism).
- Light-theme surfaces and light-theme `CodeViewer` only (no dark code blocks or dark inputs).
- Centered near-full-screen detail modals (`CenteredDetailModal`) modeled on `BenchmarkCaseDetailModal.vue` with Escape-to-close, focus restoration, body scroll locking, and horizontal `AppTabs`.
- Explicit separation of `LIVE_GENERATION`, `FROZEN_DEMO`, `FROZEN_E2_RESEARCH_REPLAY`, and `UNKNOWN` origins.
