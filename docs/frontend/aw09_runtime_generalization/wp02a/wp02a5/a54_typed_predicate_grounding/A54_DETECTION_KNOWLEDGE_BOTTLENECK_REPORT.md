# AW09-WP02A.5-A5.4 — Detection Knowledge Bottleneck Report (`D7` & `D10`)

## Development Diagnostic Findings

- `DEV-NL-01` & `DEV-NONSTIX-01`: `1` verified KG-only relational contribution each (`kg_contrib=1`), `0` typed Sigma predicates in M2 and M3 (`m2_sup=0`, `m3_sup=0`).
- `DEV-EXPLICIT-01` & `P01`: `0` typed Sigma predicates in M2 and M3 (`m2_sup=0`, `m3_sup=0`), `0` KG-exclusive selection under equal-policy R2 fusion.
- `P02` & 6 negative controls (`DEV-AMBIG-01`..`DEV-INVALID-01`): `B_ABSENT_FROM_KG_TRAVERSAL_OR_ABSTAINED` (`0` KG discovery, clean abstention).

## Root Cause Classification

The primary bottleneck on the current development cases is **A/E (Structured Sigma field/operator/value knowledge is absent from the prose-oriented MITRE/CTI-REALM evidence records in the current runtime catalog and KG V2)**: selected evidence contains high-level narrative/taxonomy descriptions rather than structured `logsource + field + operator + value` rules, so A5.4 conservatively abstains instead of fabricating unsupported Sigma predicates. In controlled positive fixture `test_17_to_26` (where KG provides a schema-compatible `process_creation` + `CommandLine contains -EncodedCommand` analytic), A5.4 grounds `fully_supported_predicates_count=1` and attributes `genuinely_additional=True`.
