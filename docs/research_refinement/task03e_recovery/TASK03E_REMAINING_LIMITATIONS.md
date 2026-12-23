# SIGMAGEN — TASK 03E REMAINING LIMITATIONS

## 1. Remaining Infeasible Positive Cases (4/15 in `M3` / `M2_B`; 5/15 in `M2_A`)

1. **`pub_03_otrf_esentutl_sam_copy` (`STRUCTURALLY_INFEASIBLE`):** `Image|endswith|\esentutl.exe` is extracted, but `/y`, `/vss`, `/d` are absent from the retrieved CTI references (`REFERENCE_RETRIEVAL_GAP` / `REFERENCE_LACKS_EXECUTABLE_DETAIL`).
2. **`pub_04_otrf_psh_httplistener` (`STRUCTURALLY_INFEASIBLE` / `UNSUPPORTED_SEMANTICS`):** `dns_query` observation (`Image=powershell.exe`, `QueryName=WORKSTATION5`); internal hostname `WORKSTATION5` has no CTI reference support and `HttpListener` behavior is not captured in `dns_query` alone.
3. **`syn_04_lsass_procdump` (`STRUCTURALLY_INFEASIBLE`):** `CommandLine|contains|lsass.exe` is extracted, but `procdump.exe` / `procdump64.exe` / `-ma` are not matched in the retrieved `T1003.001` references (`REFERENCE_LACKS_EXECUTABLE_DETAIL`).
4. **`syn_06_dns_dga_beacon` (`UNSUPPORTED_SEMANTICS`):** DGA entropy/length heuristics cannot be expressed in static Sigma `QueryName` `contains`/`endswith` predicates (`0` candidates, abstains as designed).
5. **`syn_07_startup_folder_drop` (`M2_A` only):** `STRUCTURALLY_INFEASIBLE` in `M2_A` because flat references lack `powershell.exe`; **resolved in `M3` (`analytic:AN0430`) and `M2_B`**.

## 2. Robustness & Scope Caveats

- Command-line evidence alone cannot always distinguish legitimate administrative dual-use invocations (`schtasks.exe /Create`, `certutil.exe -decode`) from malicious ones (as demonstrated in Task 03 benign robustness evaluation).
- All 16 SIED V1 cases remain **broader benchmark evaluation** (prior exposure documented in Task 03).
- [TASK03E_NEXT_BENCHMARK_MANIFEST_DRAFT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03e_recovery/TASK03E_NEXT_BENCHMARK_MANIFEST_DRAFT.json) (`40` unique live requests across `48` cells) is prepared as a draft only; no live inference was executed.
