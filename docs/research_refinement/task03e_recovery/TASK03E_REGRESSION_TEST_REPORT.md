# SIGMAGEN — TASK 03E REGRESSION TEST REPORT

- **Command:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task02_kg_refinement.py tests/unit/test_task03_pipeline.py tests/unit/test_task03_claim_reconciliation.py tests/unit/test_task03c_full_benchmark.py tests/unit/test_task03e_recovery.py -v`
- **Outcome:** **24 passed in 1.18s** (`0` failed, `0` skipped).
- **Task 03E Coverage ([test_task03e_recovery.py](file:///c:/CT502H/thesis-cti/tests/unit/test_task03e_recovery.py)):**
  1. `test_task03e_token_extraction_flags_extensions_urls_and_2grams`: verifies `/s`, `/u`, `/i`, `.sct`, `.hta`, `https://`, `scrobj.dll`, `advfirewall firewall`.
  2. `test_canonical_registry_deduplicates_and_preserves_graph_attribution`: verifies deduplication (`6` support records -> `2` unique/canonical predicates) and preservation of `analytic:AN0274` graph provenance.
  3. `test_task03e_c0_normalized_stem_and_unrelated_exe_rejection`: verifies `PUB07` (`PowerShell` vs `\powershell.exe`) passes `verify_task03e_c0`, while unrelated `cmd.exe` objective fails.
  4. `test_task03e_typed_claim_reconciliation_and_syn08_and_frozen_integrity`: verifies `CommandLine contains 'Shadowcopy Delete'`, `SYN08` `EMPTY_REGISTRY`, and Gate 5 `SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip` SHA-256 (`cd71857ca67bd15e21cf51092f4fda51f5d5c7e8e8a9885be96b98d708b203f7`).
