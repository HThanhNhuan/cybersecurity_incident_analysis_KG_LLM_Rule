# Grounding Quality Evaluation Results

> [!WARNING]
> **CONTROLLED TEST DATA – NOT VALID FOR LIVE LLM PERFORMANCE CLAIMS**  
> This evaluation was computed exclusively on deterministic, controlled test provider runs (`CONTROLLED_TEST_PROVIDER`). It measures the pipeline's verification coverage and regression stability across formal contract rules, not the intelligence, accuracy, or reasoning of external live LLMs.

---

## 1. Experimental Scope & Denominator Audit

The Grounding Quality Evaluation assesses the pipeline's deterministic validation stage ([`DetectionSpecValidator`](../../backend/rule_generation/detection_spec_validator.py)) across a controlled cohort of security tickets.

| Scope Parameter | Audited Value | Methodological Provenance |
|---|---:|---|
| **Provider Mode** | `CONTROLLED_TEST_PROVIDER` | Local deterministic test harness |
| **Model Identifier** | `controlled-deterministic-v1` | Seeded deterministic rule generator |
| **Eligible for Live LLM Analysis** | `False` | Explicitly isolated from live LLM evaluation |
| **Unique Tickets in Cohort** | **19** | Representative threat and telemetry scenarios |
| **Total Generation Runs** | **31** | Execution traces across pipeline stages |
| **Excluded Runs (Prior to Stage 8)** | **3** | Excluded prior to structured draft generation |
| **Total Structured Drafts Evaluated (Denominator)** | **28** | Validated drafts entering `DetectionSpecValidator` |

---

## 2. Validation Outcomes & Gate Status

Every draft reaching Stage 8 is evaluated against the multi-rule contract enforced by `DetectionSpecValidator`:

| Validation Gate Status | Count | Rate (%) | Description |
|---|---:|---:|---|
| **`VERIFIED`** | **26** | **92.9%** | Passed all deterministic grounding, citation, and anti-leakage checks |
| **`NEEDS_REVISION`** | **2** | **7.1%** | Contract violation detected; requires revision before rule compilation |
| **`REJECTED`** | **0** | **0.0%** | Critical schema or foundational policy failure |
| **`UNKNOWN`** | **0** | **0.0%** | Unclassified outcome |
| **Total Validation Failures** | **2** | **7.1%** | Sum of `NEEDS_REVISION` + `REJECTED` |

$$\text{Verification Pass Rate} = \frac{26}{28} = 92.86\% \approx 92.9\%$$
$$\text{Validation Failure Rate} = \frac{2}{28} = 7.14\% \approx 7.1\%$$

---

## 3. Grounding Error Taxonomy Breakdown

The validator inspects 8 distinct grounding and contract dimensions across the 28 evaluated drafts:

| Error Category | Drafts Affected | Draft Failure Rate (%) | Operational Definition & Scope |
|---|---:|---:|---|
| `ATTACK_GROUNDING` | **1** | **3.6%** | ATT&CK technique ID invalid, deprecated, or ungrounded in ticket CTI |
| `UNSUPPORTED_CLAIM` | **1** | **3.6%** | Explicit observable claim mismatch or indicator support gap |
| `EVIDENCE_CITATION` | 0 | 0.0% | Evidence ID missing, unknown, or top-level inconsistency |
| `FIELD_GROUNDING` | 0 | 0.0% | Required field or telemetry field not grounded in authoritative context |
| `LOG_SOURCE_GROUNDING` | 0 | 0.0% | Log source product, service, or category ungrounded in evidence context |
| `CONDITION_OPERATOR` | 0 | 0.0% | Invalid condition identifier, logic syntax, or operator semantics |
| `INDICATOR_ACTIONABILITY` | 0 | 0.0% | Reporting source context (URL/domain) misused as direct IOC selector |
| `ANTI_LEAKAGE` | 0 | 0.0% | Forbidden evaluation metadata or cross-ticket identity mismatch |

*Note on Error Distribution:* The two non-compliant drafts each exhibited exactly one distinct error category (Draft A: `ATTACK_GROUNDING`; Draft B: `UNSUPPORTED_CLAIM`), yielding an aggregate of 2 failed drafts and 2 error category instances with zero category overlap.

---

## 4. Scientific Measurement Scope & Non-Measurable Dimensions

### What This Evaluation Demonstrates
- Demonstrates the **enforcement capability of the deterministic validator** to detect specific, formalized grounding violations defined in the grounding contract.
- Demonstrates that the deterministic validator reliably intercepts invalid technique mappings (`ATTACK_GROUNDING`) and observable claim discrepancies (`UNSUPPORTED_CLAIM`) in the controlled cohort before draft compilation into Sigma rules.

### Prohibited Claims & Non-Measurable Dimensions
- **NOT an LLM Hallucination Rate:** The 7.1% validation failure rate **cannot** be cited as an "LLM hallucination rate". The provider is a controlled deterministic mock generator designed for unit and integration testing.
- **Not a Measure of Classification Precision/Recall:** The Grounding Quality experiment measures the deterministic validator's pass rate (92.9%) and contract violation interception rate (7.1%) on generated drafts; it does not compute classification precision or recall, as drafts are not annotated against independent empirical binary ground-truth labels.
- **Arbitrary Semantic Claim Grounding:** The validator implements four explicit claim rules (ATT&CK technique mismatch, indicator value mismatch, indicator observation metadata gap, and process telemetry mismatch). General ungrounded natural language claims outside these rules cannot be detected by string or schema matching alone.
- **Absence of Universal Anti-Hallucination Guarantees:** The validator enforces deterministic boundary gates against tested contract schemas, but cannot prevent ungrounded claims in unconstrained environments outside these rules.

---

## 5. Experimental Limitations

1. **Controlled Provider Limitation:** Results reflect deterministic regression testing. They cannot be extrapolated to predict how Claude, GPT-4, or Gemini would perform on the same ticket cohort without external live execution.
2. **Bounded Rule Taxonomy:** Validation is strictly limited to the 8 predefined error categories. Subtle logical fallacies in detection rationale that do not violate syntax or citation rules are outside the validator's detection envelope.
3. **Absence of Semantic Ground Truth:** The validator checks provenance references against ticket context fields, not the empirical truth of whether an observable is actually associated with an APT in real-world telemetry.

---

## Source Artifacts

The metrics in this report were verified directly from the following raw artifacts:

- [`outputs/grounding_evaluation/grounding_quality_summary_controlled_test_provider.md`](../../outputs/grounding_evaluation/grounding_quality_summary_controlled_test_provider.md)
- [`outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json`](../../outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json)
- [`outputs/grounding_evaluation/grounding_quality_runs_controlled_test_provider.csv`](../../outputs/grounding_evaluation/grounding_quality_runs_controlled_test_provider.csv)
- [`outputs/grounding_evaluation/grounding_quality_report_all.json`](../../outputs/grounding_evaluation/grounding_quality_report_all.json)
