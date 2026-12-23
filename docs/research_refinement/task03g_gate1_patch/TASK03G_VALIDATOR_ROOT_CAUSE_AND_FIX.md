# SIGMAGEN — TASK 03G VALIDATOR ROOT CAUSE AND FIX

## 1. Root Cause (`backend/detection_spec/detection_spec_validator.py` lines 1557–1583)

In `DetectionSpecValidator.validate_detailed`, selectors with `sel.field.lower() in ("commandline", "image", "parentimage", "processname")` triggered a `has_process_support` check inspecting only `ev.evidence_type.lower()` (`"analytic"`, `"behavior"`, `"procedure"`) and `ev.context.lower()` (`"process"`, `"command"`, `"powershell"`, `"image"`, `"exec"`, `"script"`, `"binary"`, `"schtasks.exe"`).

- Because `DetectionGenerationContext` sets `ev.evidence_type = "attack_procedure"` / `"attack_technique"` / `"observation"` and `ev.context = "logsource=registry_event"` / `"logsource=file_event"` / `"origin=FLAT"`, `has_process_support` evaluated to `False` on `PUB06` (`registry_event`) and `SYN07` (`file_event`) **even when `evaluate_condition_evidence_grounding` returned `grounding_status = "SUPPORTED"`**.
- Original validation message: `"Claim support mismatch: selector '...' for process field 'Image' cites evidence [...] lacking process or command execution claim support."` (`ValidationStatus.NEEDS_REVISION`).

## 2. Separately Versioned Fix ([task03g_validator.py](file:///c:/CT502H/thesis-cti/backend/services/task03g_validator.py))

`Task03GDetectionSpecValidator(DetectionSpecValidator)` leaves `DetectionSpecValidator` untouched for production defaults and re-evaluates `Image`/`ParentImage` ONLY on `registry_event` (`registry_operation_actor`) and `file_event` (`file_operation_actor`) when:
1. `evaluate_condition_evidence_grounding` returned `SUPPORTED` (`all_ev_support=True`),
2. `Image` is in `required_fields` (`in_authoritative_schema=True`), and
3. Zero other rejected fields or findings exist.

All missing-provenance, ungrounded, disallowed-field, and `process_creation` checks remain strictly fail-closed.
