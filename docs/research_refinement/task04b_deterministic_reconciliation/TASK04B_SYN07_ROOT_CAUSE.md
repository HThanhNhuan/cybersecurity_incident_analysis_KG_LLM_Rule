# Task 04B Root-Cause Analysis: `syn_07_startup_folder_drop` Rejection (P54)

## 1. Observed Frozen Failure
Both `D-A__syn_07_startup_folder_drop.json` and `D-G__syn_07_startup_folder_drop.json` passed C0 (`c0_accepted = True`) with valid selected predicates:
- `C04`: `TargetFilename contains '\Start Menu\Programs\Startup\'`
- `C02`: `Image endswith '\powershell.exe'`

However, `evaluate_task03j_e2_downstream` rejected both with `BEHAVIORAL_VERIFICATION_REJECTED`:
- `violations`: `["OBJECTIVE_OVERCLAIM:['\\\\Start Menu\\\\Programs\\\\Startup\\\\ and powershell.exe']"]`

## 2. Exact Root Cause
- **NOT** invalid selected predicates (`c0_accepted = True`).
- **NOT** unsupported behavioral claims.
- **Confirmed Cause:** **Lexical token boundary collision during objective tokenization** triggered by `_synthesize_deterministic_objective`'s formatting order (`Detect file_event activity matching \Start Menu\Programs\Startup\ and powershell.exe.`).
- Because Windows path matching in `extract_indicator_tokens_v4` permits spaces inside directory names (`Start Menu`), a path ending in a trailing backslash (`\Start Menu\Programs\Startup\`) immediately followed by ` and powershell.exe` is greedily consumed as **one single path token**: `'\Start Menu\Programs\Startup\ and powershell.exe'`.
- `audit_objective_predicate_consistency_v4` then fails to match that merged string against `TargetFilename contains '\Start Menu\Programs\Startup\'`.

## 3. Minimal Independent Reproducer
```python
from backend.services.task03j_e2_brgdg import audit_objective_predicate_consistency_v4, extract_indicator_tokens_v4

obj = r"Detect file_event activity matching \Start Menu\Programs\Startup\ and powershell.exe."
print(extract_indicator_tokens_v4(obj, "file_event"))
# -> ['\\Start Menu\\Programs\\Startup\\ and powershell.exe', 'powershell.exe']

sel = [
    {"selection_id": "C04", "field": "TargetFilename", "operator": "contains", "value": r"\Start Menu\Programs\Startup\\"},
    {"selection_id": "C02", "field": "Image", "operator": "endswith", "value": r"\powershell.exe"},
]
res = audit_objective_predicate_consistency_v4(
    detection_objective=obj, selection_conditions=sel, condition="C04 and C02", logsource_category="file_event"
)
assert res["objective_logic_consistent"] is False
```

## 4. Isolated Offline Representation-Only Diagnostic
Reordering or delimiting the synthesized objective without changing selected predicates or Boolean semantics (e.g., `"Detect file_event activity matching powershell.exe and \\Start Menu\\Programs\\Startup\\."` or separating clauses with `; `) prevents greedy path merging so `extract_indicator_tokens_v4` yields `['powershell.exe', '\\Start Menu\\Programs\\Startup\\']` and `audit_objective_predicate_consistency_v4` passes (`objective_logic_consistent = True`). Original Task 04A files and the frozen E2 verifier remain unmodified.
