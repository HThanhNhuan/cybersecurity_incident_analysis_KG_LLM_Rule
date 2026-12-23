# APP-4.4D ? D2 Sigma Correctness Audit

## 1. Scope

Historical SigmaGen artifacts for three representative cases.
Results distinguish structural validation, backend conversion,
telemetry compatibility, and actual SIEM execution.

## 2. Validation results

| Case | Sigma validation | Splunk conversion | Raw compatibility | CIM compatibility |
|---|---|---|---|---|
| PowerShell | PASS | PASS | FAIL | FAIL |
| Scheduled Task | PASS | PASS | FAIL | FAIL |
| C2 Network | PASS | PASS | FAIL | NOT_EVALUATED |

## 3. Converted queries

- **PowerShell:** `EventID=1 Image="*powershell.exe" CommandLine="*-enc*"`
- **Scheduled Task:** `Image="*schtasks.exe" CommandLine="*/create*"`
- **C2 Network:** `DestinationIp="198.51.100.25" DestinationPort=443`

## 4. MDE mapping audit

- Source: DeviceProcessEvents, first 5,000 inspected records.
- COMPLETE: 4,821/5,000 (96.42%).
- PARTIAL: 179/5,000 (3.58%).
- Image mapped: 4,983/5,000 (99.66%).
- CommandLine mapped: 4,838/5,000 (96.76%).
- FolderPath/FileName mismatch: 17 records.
- The configured DeviceNetworkEvents JSONL source was unavailable.

## 5. Unlabeled replay

- PowerShell: 0 MATCH, 5,000 NO_MATCH.
- Scheduled Task: 17 MATCH, 4,983 NO_MATCH.
- All 17 Scheduled Task matches had ActionType=ProcessCreated.
- All 179 partially mapped events were NO_MATCH for both rules.
- No trustworthy event-level ATTACK/BENIGN labels were available.
- No Precision, Recall, or F1 is reported for this dataset.

## 6. Controlled benchmark (separate experiment)

- 15 synthetic controlled fixtures.
- TP=7, FP=1, TN=7, FN=0.
- Precision=0.875; Recall=1.0; F1=0.9333.
- Status: DIAGNOSTIC_ONLY.
- This result must not be conflated with MDE replay or SIEM execution.

## 7. Semantic and deployment limitations

1. The saved validation reports show successful Sigma parsing,
   schema validation, and semantic preservation checks.
2. The Splunk conversion reports mark individual predicate mappings
   as PROVEN. This is not a full execution-equivalence proof.
3. The PowerShell SPL query adds EventID=1, which is absent from
   the specification-level replay condition.
4. MDE DeviceProcessEvents and Sysmon are different telemetry
   sources. The normalization adapter does not establish general
   equivalence between them.
5. Historical field compatibility remains FAIL for all three cases.
6. C2 Splunk CIM compatibility is NOT_EVALUATED because the
   processing pipeline reports that rule type unsupported.
7. Actual SPL execution and detection effectiveness on independently
   labeled production telemetry have not been established.

## 8. Research conclusion

APP-4.4D provides evidence for specification-to-Sigma consistency,
successful Splunk conversion, controlled specification-level replay,
and limited MDE schema normalization.

Deployment correctness and complete SIEM semantic equivalence
remain outside the verified scope.
