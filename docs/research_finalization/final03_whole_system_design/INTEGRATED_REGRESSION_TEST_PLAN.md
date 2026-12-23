# Integrated Regression Test Plan (Pre-Implementation Contracts)

- **Status:** Design specification only (`0` new tests executed or added to production code).
- **Principle:** Tests validate actual DNF outputs, claim-to-predicate bindings, provenance, and accounting invariants—never merely status flags.

---

## 1. Neutral Multi-Stage Integrated Fixtures

1. **Fixture `INT_01_ADDITIVE_PRESERVATION` (Non-Destructive E2 Preservation):**
   - *Input:* Process-creation ticket with actor, action, and directory target (`helperapp.exe -sync C:\Users\Public\stage\a.bin`).
   - *Assertions:* Every `REQ_*` from `extract_behavioral_requirements_v2` survives in `TypedClaimBundle`; compiled YAML normalized DNF includes actor, action, and directory without dropping any E2 requirement.
2. **Fixture `INT_02_MULTI_OBS_ALTERNATIVE` (Observation-Consistent OR Synthesis):**
   - *Input:* Ticket describing `toolA.exe or toolB.exe` with `obs_1` (`toolA.exe -flag`) and `obs_2` (`toolB.exe -flag`).
   - *Assertions:* Spec DNF contains two branches `(toolA & -flag) OR (toolB & -flag)`; neither branch mixes `toolA` with `obs_2`-only fields; single-branch omission triggers `PARTIAL` or `REJECTED`.
3. **Fixture `INT_03_DNS_ACTOR_ONLY_ADVERSARIAL` (Preventing Task 05B `PUB04`/`SYN06` Regression):**
   - *Input:* `dns_query` ticket with `Image: \powershell.exe` and `QueryName: host1.local`.
   - *Assertions:* `C0-V4.1` rejects `Image`-only `dns_query` branch (`EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED:IMAGE_ONLY_BRANCH`), producing `DETERMINISTIC_PREFLIGHT_ABSTENTION` rather than compiling an actor-only rule.
4. **Fixture `INT_04_LEXICAL_ABSTRACTION_VERIFICATION` (Preventing `PUB06` Regression):**
   - *Input:* `registry_event` ticket with `HKLM\...\CurrentVersion\Run\MyVal` where candidate generalizes to `\CurrentVersion\Run\`.
   - *Assertions:* Typed semantic abstraction check recognizes `\CurrentVersion\Run\` as a valid parent-key abstraction of `REQ_02` while flagging reduced scope rather than rejecting via naive substring mismatch.
5. **Fixture `INT_05_REF_ONLY_CONFLATION` (Reference-to-Observation Isolation):**
   - *Input:* Candidate with `reference_knowledge_id` only (`observed_source_ref = None`).
   - *Assertions:* Rejected at candidate admission and `C0` grounding (`UNGROUNDED_REFERENCE_ONLY_PREDICATE`).
6. **Fixture `INT_06_YAML_TAMPER_5CE` (Spec-to-YAML Equivalence):**
   - *Input:* Valid compiled spec + 5 tampered YAMLs (changed value, changed operator, dropped conjunction, changed logsource, `Image -> ParentImage`).
   - *Assertions:* All 5 rejected by `reconcile_spec_and_yaml_v32`.
7. **Fixture `INT_07_EVAL_ACCOUNTING` (Ledger Integrity):**
   - *Input:* Mixed SIED trace (`TP`, `FP`, `SKIPPED`, `UNKNOWN_LABEL`, `NO_RULE_AVAILABLE`, `NEGATIVE_CONTROL`).
   - *Assertions:* `NO_RULE_AVAILABLE`, `SKIPPED`, `UNKNOWN_LABEL`, and `NEGATIVE_CONTROL` are excluded from `TN` and conditional denominators.
8. **Fixture `INT_08_RUNTIME_PARITY_AND_FAIL_CLOSED` (FINAL-04 Contract):**
   - *Input:* `syn_08` abstention + `case_01` `FROZEN_DEMO` + `LIVE_GENERATION` with disabled provider.
   - *Assertions:* `FROZEN_DEMO` hashes unchanged; `syn_08` maps to explicit abstention state; disabled provider fails closed (`LLM_GENERATION_DISABLED`).
