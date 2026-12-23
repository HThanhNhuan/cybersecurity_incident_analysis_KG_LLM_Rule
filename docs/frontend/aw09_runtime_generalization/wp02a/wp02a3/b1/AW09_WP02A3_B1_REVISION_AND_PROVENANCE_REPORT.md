# AW09-WP02A.3-B1 — Revision and Provenance Report

**Document ID:** `AW09_WP02A3_B1_REVISION_AND_PROVENANCE_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Invocation Attribution Closure (`B0-T00`)

- [`DetectionSpecValidator.build_evidence_claim_attribution`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) requires non-blank, exact `serialized_invocation_id.strip() == expected_invocation_id.strip()`. Missing (`None`), blank (`""`, `"   "`), stale, forged, or mismatched IDs remain `UNTRACEABLE` with zero promoted evidence.
- [`GenerationWorkflowService`](file:///C:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) pre-generates `expected_repair_inv_id = new_invocation_id()` prior to dispatch and never derives expected IDs from returned provider telemetry.

---

## 2. Single-Turn Repair Policy & Provenance Separation

- `enable_single_turn_llm_repair` defaults to `False` (`max_repair_attempts=0`).
- When explicitly enabled, [`DetectionSpecificationService.generate_specification`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py) allows at most 1 repair attempt and **only** on `NEEDS_REVISION` (`REJECTED` never triggers repair).
- When repair throws, fails parse, or produces `REJECTED`, the primary draft and primary telemetry remain preserved intact, with `repair_outcome` and `correction_mechanism_taxonomy` recorded independently.

---

## 3. Repair Prompt Trust Boundary (`B1-F02`)

[`RepairPromptBuilder.build_repair_prompt`](file:///C:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py):
- Wraps both `validation_feedback` and `previous_draft_json` inside `<UNTRUSTED_SECURITY_DATA>` tags alongside `context_json` (3 inert data blocks total).
- Escapes `<UNTRUSTED_SECURITY_DATA>` and `</UNTRUSTED_SECURITY_DATA>` inside both `validation_feedback` and `previous_draft_json`.
- Audits serialized `previous_draft_json` against `FORBIDDEN_REPAIR_LEAKAGE_KEYS` (raising `ValueError` on evaluation-only metadata leakage).

---

## 4. Bounded Deterministic Revision (`T8` / `T9` & Scope Preservation)

[`draft_revision.py`](file:///C:/CT502H/thesis-cti/backend/detection_spec/draft_revision.py) implements bounded `T8` (clear/align unsupported `service`) and `T9` (clear/align unsupported `dataset`) only when category + fields are intact and compatibility metadata is explicit. `RevisionOrchestrator.run()` integrates `telemetry_scope_preservation()`, failing closed with `TELEMETRY_SCOPE_CHANGE_REVIEW_REQUIRED` on ungrounded category shifts, product changes, or unknown-compatibility clearing.
