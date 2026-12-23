# Behavior-Level Grounding Feasibility Assessment

**Status:** Root-Cause Investigation Only (No implementation before researcher approval)

---

## 1. Epistemic Stratification

To support behavior-level detection without fabricating incident facts or weakening verification, a separately versioned methodology must separate four epistemic tiers:

1. **Directly Observed Incident Facts (`OBSERVED_INCIDENT`):** Exact `Field = Value` tuples extracted from `E_gen` (`Image`, `CommandLine`, `TargetObject`, `QueryName`, `TargetFilename`).
2. **Authoritative Telemetry Schema Information (`SCHEMA_CONSTRAINED`):** Allowed Sysmon/Sigma field names, logsource categories, and valid Sigma modifiers (`contains`, `endswith`, `startswith`, `all`) from `backend/detection_spec/typed_predicate_grounding.py`.
3. **Reference-Based Behavioral Knowledge (`REFERENCE_GUIDANCE`):** Native KG `analytic` (`1,758` nodes), `detection_strategy` (`697` nodes), and `telemetry_source` (`116` nodes) in `outputs/kg_v2_runtime/`, plus MITRE ATT&CK / Sigma behavioral patterns (e.g., `schtasks.exe` + `/Create`, `rundll32.exe` + `AppData\Local\Temp` + `.dll`).
4. **Independently Supported Detection Hypotheses (`BEHAVIORAL_HYPOTHESIS`):** Source-backed abstractions (e.g., `CommandLine contains "/Create"`) that are **entailed by an observed incident fact** (`"schtasks.exe /Create /F /TN ..."` contains `"/Create"`) **AND** corroborated by reference behavioral knowledge (`analytic` / `detection_strategy` / CTI procedure) **AND** bounded against over-broad matching (e.g., requiring `Image` or multiple behavioral tokens rather than `Image` alone).

---

## 2. Legitimate Role of CTI and KG

- Under `GroundedPredicateSelectionV1`, KG (`outputs/kg_v2_runtime/`) only supplied `canonical_entity` nodes and `USES` edges (`+427` prompt tokens), while `1,758` `analytic` and `697` `detection_strategy` nodes in `outputs/kg_v2_runtime/` were **never retrieved**, and `reference_only_predicates` / `kg_only_predicates` were **excluded from `selectable_predicate_ids`**.
- **Legitimate KG Role:** Retrieve `analytic` and `detection_strategy` nodes linked to the scenario's ATT&CK technique to identify *which* behavioral indicators (e.g., CLI flags `/Create`, `-decode`, `scrobj.dll`, `shadowcopy delete`, or path prefixes `\Start Menu\Programs\Startup\`) are diagnostically relevant—and allow the LLM to select **behavioral predicates (`contains`/`endswith`)** ONLY when **both** (a) an observed `E_gen` field contains that exact substring/suffix and (b) `C0`/Validator verify non-trivial specificity!

---

## 3. Development Exposure Disclosure (SIED V1)

- **Important Scientific Disclosure:** During this root-cause investigation, the researcher and agent inspected `SIED V1` evaluation failures (`PUB05_EVAL_01` `SoundIentifier` vs `Disk Diag`, `PUB08_EVAL_01` omitted `,MessageBoxThread`, and synthetic unseen variants).
- **Guardrail:** Therefore, **SIED V1 (`pub_01`–`pub_08`, `syn_01`–`syn_08`) must be treated as a diagnostic development set** for any future behavior-level grounding method (`SIED_V2` / `GSEL_V2`), and generalization claims for a new method MUST be evaluated on **held-out / newly acquired unseen cases** not used during rule-abstraction design.
