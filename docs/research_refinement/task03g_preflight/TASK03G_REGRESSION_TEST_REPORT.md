# SIGMAGEN — TASK 03G REGRESSION TEST REPORT

- **Command:** `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task02_kg_refinement.py tests/unit/test_task03_pipeline.py tests/unit/test_task03_claim_reconciliation.py tests/unit/test_task03c_full_benchmark.py tests/unit/test_task03e_recovery.py tests/unit/test_task03f_recovery.py tests/unit/test_task03g_gate1.py -v`
- **Outcome:** **31 passed in 1.89s** (`0` failed, `0` skipped).
- **Raw Output:** [raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_preflight/raw_pytest_output.txt).
- **Gate 1H Coverage ([test_task03g_gate1.py](file:///c:/CT502H/thesis-cti/tests/unit/test_task03g_gate1.py)):** Legacy vs recovered canonicalization (`PUB07`), pre/post-canonicalization C0 revalidation, boundary substring collisions (`Run` vs `running`), unknown verification requirements failing closed, unused selections in condition failing closed, shared downstream evaluator on synthetic fixture with early-return graph accounting, `BinaryMetrics` schema (`f1_score`, `false_positive_rate`), and unauthorized `--mode execute` blocking.
