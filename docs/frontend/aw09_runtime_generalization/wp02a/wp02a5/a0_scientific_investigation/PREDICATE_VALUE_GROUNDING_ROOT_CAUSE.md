# AW09-WP02A.5-A0 — Investigation D: Predicate Value Grounding Root Cause (`GAP-SEM-01`)

## 1. End-to-End Trace of `DestinationIp|contains: '10.'` in `P02`

1. **LLM Draft (`DRAFT_GENERATED`):** Generated `sel_1` with `field="DestinationIp"`, `operator="contains"`, `value="10."`, citing `evidence_ids=["850021ee-995f-553b-ba1f-f9743381e122"]` (`DET0053`, `source="mitre_attack"`, `evidence_type="detection"`, `raw_value="Detect Obfuscated C2 via Network Traffic Analysis"`, `context=""`).
2. **Schema & Evidence References:** `DestinationIp` is in `network_connection` allowed fields; `850021ee...` is in `context_evidence_items` (`C1`–`C8` pass).
3. **C9 Operator/Value Semantics (`detection_spec_validator.py:1478, 1782-1784`):** `contains` with scalar string `'10.'` is syntactically valid (`C9 PASS`).
4. **C10 Semantic Support & `evaluate_condition_evidence_grounding()` (`detection_spec_validator.py:500-539, 1538-1615`):**
   - `field_lower == "destinationip"` enters the branch at `detection_spec_validator.py:500`.
   - Line `501-504`: `has_net_kw = any(kw in combined_text for kw in ("ip", "network", "c2", "traffic", ...))` evaluates to **`True`** because `850021ee...` contains `"c2"`, `"network"`, `"traffic"`.
   - Lines `507-520`: `exact_ip_mismatch` and `ev_type == "indicator"` mismatch checks are **skipped** because `ev_type == "detection"` (not `"indicator"`).
   - Line `527`: `elif not has_net_kw and not token_hit:` is `False`.
   - Lines `534-539`: Falls into `else:`, returning **`SUPPORTS_CLAIM`** with `"Evidence '850021ee-995f-553b-ba1f-f9743381e122' network/IP content supports predicate 'DestinationIp contains 10.'."`
5. **Deterministic Revision, Specification, Compilation & Conformance:** Because C1–C10 all passed, deterministic revision was not triggered (`revision_attempts = 0`), `DetectionSpecification` became `VERIFIED`, pySigma compiled `P02_GENERATED_SIGMA_RULE.yml`, and `ValidationRun` recorded `CONFORMANCE_VERIFIED`.

## 2. Seven-Way Semantic Distinction

| Dimension | P02 Status | Explanation |
| :--- | :--- | :--- |
| Field validity | `PASS` | `DestinationIp` is valid for `network_connection` |
| Operator validity | `PASS` | `contains` is valid for string IP field |
| Value type validity | `PASS` | `'10.'` is a non-empty string |
| **Value grounding** | **`FAIL / UNGROUNDED`** | `'10.'` appears in neither `TICKET-DS-003` (`observables_count = 0`) nor `850021ee...` (`context = ""`) |
| Behavioral semantic support | `PASS (COARSE)` | `DET0053` discusses C2 network traffic generally, not `'10.'` |
| Detection specificity | `OVERBROAD / LOW` | Matches all `10.0.0.0/8` private traffic and any IP containing `'10.'` |
| Empirical effectiveness | `NOT_EVALUATED` | No telemetry replay executed |

## 3. Proposed Typed Grounding Policy (Design Only)

1. **Incident-observed values (`OBSERVED_VALUE`):** Literal or normalized value present in `ticket.observables` -> eligible for concrete `equals`/`contains`/`cidr` predicates.
2. **Explicitly supported reference values (`REFERENCE_VALUE`):** Literal indicator/port/registry/path explicitly documented in cited `mitre_attack` / `cti_realm` evidence (never misrepresented as an incident-observed IOC).
3. **Approved deterministic transformations (`DERIVED_VALUE`):** Canonical normalization (e.g., lowercase, basename, CIDR prefix of an observed IP) with explicit transformation trace.
4. **General behavioral predicates (`BEHAVIORAL_PREDICATE`):** Structural/field-presence/protocol patterns justified by behavioral evidence without invented concrete IPs/domains/hashes.
5. **Unsupported or invented values (`UNSUPPORTED_VALUE`):** Concrete literal values (`'10.'`, IPs, domains, hashes, paths) absent from both incident observables and cited evidence -> **must fail C10 value grounding** (`UNSUPPORTED_LITERAL_VALUE`).

- **Edge Cases:** Overbroad substring predicates on IP fields (`len <= 4` or trailing dot `'10.'`) -> flag `OVERBROAD_IP_SUBSTRING`; negation (`filters`) -> require grounded value or explicit behavioral rationale; contradictory evidence -> fail closed (`CONFLICTING_EVIDENCE`); insufficient incident detail -> abstain or emit behavioral-only specification without concrete IOCs.
