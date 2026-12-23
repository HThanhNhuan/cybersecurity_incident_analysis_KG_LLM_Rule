============================= test session starts =============================

platform win32 -- Python 3.11.9, pytest-9.1.1, pluggy-1.6.0 -- C:\CT502H\thesis-cti\.venv\Scripts\python.exe

cachedir: .pytest_cache

rootdir: C:\CT502H\thesis-cti

configfile: pytest.ini

plugins: anyio-4.15.1

collecting ... collected 11 items



tests/unit/test_task03j_e2_closure.py::test_p43_boolean_aware_objective_positive_and_negative PASSED [  9%]

tests/unit/test_task03j_e2_closure.py::test_p44_unified_support_registry_parent_vs_exact PASSED [ 18%]

tests/unit/test_task03j_e2_closure.py::test_p45_backslash_canonicalization_and_unc_preservation PASSED [ 27%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[process_creation-Detect certutil.exe -decode execution-sel_conds0-True] PASSED [ 36%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[registry_event-Detect PowerShell writing to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run-sel_conds1-True] PASSED [ 45%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[file_event-Detect file drop into Windows Startup folder-sel_conds2-True] PASSED [ 54%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[network_connection-Detect connection to 198.51.100.10 on port 443-sel_conds3-True] PASSED [ 63%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[dns_query-Detect DNS query for evil.example.com-sel_conds4-True] PASSED [ 72%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[file_event-Detect suspicious activity-sel_conds5-False] PASSED [ 81%]

tests/unit/test_task03j_e2_closure.py::test_p46_telemetry_aware_objective_all_5_categories[network_connection-Detect connection to 203.0.113.5-sel_conds6-False] PASSED [ 90%]

tests/unit/test_task03j_e2_closure.py::test_section11_resume_and_acceptance_safeguards PASSED [100%]



============================= 11 passed in 0.59s ==============================

