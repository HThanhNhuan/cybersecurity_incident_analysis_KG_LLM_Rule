# AW09-WP02A.4-B2 — Production Change Report

## 1. Modified Production Files (4 files, all `protected=None`)

| File | Before Bytes / SHA-256 | After Bytes / SHA-256 | Summary of Change |
|---|---|---|---|
| `backend/rule_generation/sigma_compiler.py` | `28203` / `160fa084d8c45d37525c65a20b2da2561db515f2d3c180b6c792fc762f25a131` | `28205` / `3d57484ff9154093ab384445fa34af0af6e12ecd061ce14bce0c6b05f7d568a7` | Extracted shared `validate_condition_expression_contract(cond_str, declared_selection_ids, declared_filter_ids)` and delegated compiler condition checks to it. |
| `backend/detection_spec/detection_spec_validator.py` | `117720` / `e911de81faf431f3a5a3dddf43b464474e80be9bb16edf32a930c7e502cea8bd` | `117067` / `f96f98facc9fa224a07b79d3ff719ac355425a63213722465184f6c03ace9500` | Updated `C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION` to call `validate_condition_expression_contract(...)`, removing the unconditional `"selection"`/`"filter"`/`"filters"`/`"selections"` whitelist. |
| `backend/detection_spec/prompt_builder.py` | `13495` / `ad85b1ab12be73525a5f243ad5349af7330508e8044ff95c3cbd2aadc4826dc5` | `13900` / `c3a339d90278b8cb10d283fd795822877a898c6f5e4883d9015153dfd0cf9e3f` | Added Rule `7. Condition Expression Contract` in `SYSTEM_PROMPT_TEMPLATE` and updated `"condition"` placeholder in `USER_PROMPT_TEMPLATE`. |
| `backend/detection_spec/draft_revision.py` | `40488` / `6286775419793683f292a7a032d5c69cf2546ba2753383fde552ad82932e7514` | `41503` / `56b1dce91523bb8448a877dbe4ea85ce8adafdc4d525e5a15905d805249467c8` | Expanded `_CODE_RULES` for `E_CONDITION_SYNTAX` and added unambiguous-only `ALIGN_SINGLE_SELECTION_ALIAS` vs. fail-closed `CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`. |

Patch file: `PRODUCTION_SOURCE_DIFF.patch`.

## 2. Windows PowerShell Note

In PowerShell operator diagnostics, `-nop` (`-NoProfile`) is not equivalent to `-ExecutionPolicy Bypass`; `-NoProfile` only skips profile initialization and does not bypass execution policy.
