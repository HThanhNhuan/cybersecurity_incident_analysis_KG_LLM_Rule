# SIGMAGEN — TASK 03F REGRESSION TEST REPORT

- **Command:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task02_kg_refinement.py tests/unit/test_task03_pipeline.py tests/unit/test_task03_claim_reconciliation.py tests/unit/test_task03c_full_benchmark.py tests/unit/test_task03e_recovery.py tests/unit/test_task03f_recovery.py -v`
- **Outcome:** **27 passed in 1.21s** (`0` failed, `0` skipped).
- **Raw Output:** [raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03f_acceptance/raw_pytest_output.txt).
- **Task 03F Coverage ([test_task03f_recovery.py](file:///c:/CT502H/thesis-cti/tests/unit/test_task03f_recovery.py)):** Utility reranker without labels, constraint-aware selection payload without witness leakage, and all 8 fail-closed checks (unsupported claims, cross-observation pairing, incorrect exe/path, overly broad 1-char flag boundary, invalid typed claims, missing provenance, unsupported DNS semantics, `SYN08` control, Gate 5 integrity).
