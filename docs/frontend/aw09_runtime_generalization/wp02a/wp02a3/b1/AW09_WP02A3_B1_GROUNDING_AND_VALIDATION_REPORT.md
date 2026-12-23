# AW09-WP02A.3-B1 — Grounding and Validation Report

**Document ID:** `AW09_WP02A3_B1_GROUNDING_AND_VALIDATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Observable Classification & Disambiguation (`B1-F05`)

- [`NormalizationService`](file:///C:/CT502H/thesis-cti/backend/services/normalization_service.py): Separated `NON_TLD_FILE_EXTENSIONS` (`.exe`, `.dll`, `.ps1`, `.hta`, `.vbe`, `.jse`, `.wsf`, `.wsh`, `.scr`, `.cpl`, `.lnk`, `.reg`, etc.) from `DUAL_USE_TLD_EXTENSIONS` (`.sh`, `.zip`, `.mov`, `.py`, `.rs`, `.pl`). Real ICANN TLDs like `mirror.sh` and `cdn.zip` are no longer blindly rejected.
- [`ObservableExtractor`](file:///C:/CT502H/thesis-cti/backend/tickets/observable_extractor.py): Added extractors for `registry_key`, `file_path` (Windows/Unix), `command_line`, and `process_access_hint`, with clause-bounded context disambiguation (splitting at `,`, `;`, `\n` so adjacent clauses do not bleed across mixed narratives such as `"unzip archive.zip, then DNS lookup beacon.sh"`) and exact `char_span` alignment (`text[span[0]:span[1]] == raw_value`).
- [`ObservableNormalizer`](file:///C:/CT502H/thesis-cti/backend/tickets/observable_normalizer.py): Normalizes typed file/process/registry observables without inflating `invalid_observable_count`, while rejecting malformed domains (`bad..domain`).

---

## 2. Six-Category Grounding Contract

[`GroundingContractAdapter`](file:///C:/CT502H/thesis-cti/backend/application/integration/grounding_contract_adapter.py) derives schema contracts across all 6 authorized categories (`process_creation`, `process_access`, `registry_event`, `file_event`, `dns_query`, `network_connection`):
- Mixed process + network tickets derive both `process_creation` and `network_connection` without mutual shadowing.
- Mandatory fields remain uninflated (`{"Image", "CommandLine"}` for `process_creation`).
- Conservative triggers prevent false grounding (bare `lsass.exe` without access mask does not trigger `process_access`; bare ATT&CK ID alone does not fabricate `registry_event`/`dns_query`/`file_event`).

---

## 3. Prompt & Validator Hardening (`B1-F01`, `C5`, `C8`, `C9`, `C10`, `B1-F08`)

- **`B1-F01`:** `USER_PROMPT_TEMPLATE` in [`prompt_builder.py`](file:///C:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py) replaces the hardcoded `["Image", "CommandLine"]` example with `"<Grounded Field Name from chosen category>"`.
- **`C5`:** Enforces single-category field scoping against `category_allowed_fields[category]` when present (blocking `DestinationIp` inside `process_creation`).
- **`C8`:** Distinguishes explicit empty `compatible_services=[]`/`compatible_datasets=[]` from absent `UNKNOWN` metadata, and enforces `product == "windows"` for `registry_event`.
- **`C9`:** Rejects `SelectionOperator.EXISTS` cleanly (`NEEDS_REVISION`).
- **`C10`:** Enforces category-specific evidence-to-field grounding (blocking hash-only evidence for `TargetFilename`, key-only evidence for arbitrary registry `Details`, bare domain for `QueryResults`/`QueryStatus`, and requiring literal access masks for `GrantedAccess`).
- **`B1-F08` Reconciliation:** Legacy synthetic lineage test `test_b0_f01_mixed_citation_negative_control_and_six_stage_lineage` uses `_TestGroundingAdapter` without `category_allowed_fields` as an isolated 6-stage citation lineage control; `C5` single-category enforcement remains unweakened and independently verified in `test_validator_c5_c8_c9_c10_and_revision_t8_t9_guards`.
