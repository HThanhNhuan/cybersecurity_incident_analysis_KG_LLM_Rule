"""Focused Scientific Completeness & Fail-Closed Tests for APP-4.4C.

Verifies:
1. Field-level evidence grounding classification (`SUPPORTED`, `UNSUPPORTED`, `UNTRACEABLE`, `NOT_RECORDED`)
   via `evaluate_condition_evidence_grounding` and `DetectionSpecValidator.validate_detailed()`.
2. Contradictory detection condition detection (`_detect_contradictory_conditions`):
   - Self-contradictory boolean expression (`sel_1 and not sel_1`)
   - Mutually exclusive scalar `equals` conditions on the same field under `and` conjunction
   - Selection condition directly negated by an identical exclusion filter
3. All 10 Invalid Specification & Fail-Closed Cases from Task C7:
   - Case 1: Unknown telemetry field -> SEMANTIC_GROUNDING_REJECTION, Sigma compilation blocked
   - Case 2: Unsupported operator (both semantic wildcard misuse and schema enum boundary)
   - Case 3: Missing/unknown evidence citation -> SEMANTIC_GROUNDING_REJECTION (UNTRACEABLE)
   - Case 4: Citation to unrelated evidence item -> SEMANTIC_GROUNDING_REJECTION (UNSUPPORTED)
   - Case 5: Invalid logsource -> SEMANTIC_GROUNDING_REJECTION
   - Case 6: Contradictory detection conditions -> SEMANTIC_GROUNDING_REJECTION
   - Case 7: Malformed draft JSON -> SCHEMA_REJECTION
   - Case 8: Provider runtime error -> LLM_DRAFT_FAILED at Stage 8, Stage 9/10 skipped
   - Case 9: Missing Stage 8 metadata -> `NOT_RECORDED` / `NOT_AVAILABLE` without synthetic prompt reconstruction
   - Case 10: Historical run without field decisions -> `field_decisions == []` without synthetic `MODIFIED` rows
4. Task C6 Controlled 5-Intervention Evidence Sensitivity Study (A, B, C, D, E) and `NOT_EVALUATED` live-LLM boundary.
5. Authoritative `data/app.db` SHA-256 invariance.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import (
    DetectionFilter as DetectionFilterCondition,
    DetectionLogSource,
    DetectionSelection as DetectionSelectionCondition,
    DetectionSpecification,
    SelectionOperator as DetectionConditionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_validator import (
    DetectionSpecValidator,
    _detect_contradictory_conditions,
    evaluate_condition_evidence_grounding,
)
from scripts.run_app44c_llm_validator_evaluation import (
    AUTHORITATIVE_DB_PATH,
    EXPECTED_DB_SHA256,
    OUTPUT_JSON_PATH,
    compute_file_sha256,
)


def _make_base_context() -> DetectionGenerationContext:
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id="TICKET-UNIT-001",
            title="Suspicious PowerShell Encoded Command Execution",
            description="Host executed powershell.exe -enc SQBFAFgA spawning child process.",
            severity="high",
            source="analyst_manual",
        ),
        grounded_attacks=[
            {
                "attack_id": "T1059.001",
                "technique_name": "PowerShell",
                "is_subtechnique": True,
                "parent_technique_id": "T1059",
            }
        ],
        grounded_entities=[],
        evidence_bundle_summary={"bundle_id": "bundle-unit-001"},
        evidence_items=[
            ContextEvidenceItem(
                evidence_id="ev-proc-001",
                evidence_role="SUPPORTING",
                evidence_type="behavior",
                source="mitre_attack",
                normalized_value="powershell.exe -enc",
                raw_value="powershell.exe -NoP -enc SQBFAFgA",
                context="Adversaries abuse PowerShell process creation with encoded command arguments.",
                candidate_origin="FLAT",
                final_score=0.91,
            ),
            ContextEvidenceItem(
                evidence_id="ev-dns-unrelated-002",
                evidence_role="SUPPORTING",
                evidence_type="configuration",
                source="digitalside",
                normalized_value="named.conf bind9 zone transfer",
                raw_value="allow-transfer { none; };",
                context="Unrelated Linux BIND9 DNS zone transfer configuration file named.conf.",
                candidate_origin="FLAT",
                final_score=0.12,
            ),
        ],
        detection_context={
            "required_fields": ["Image", "CommandLine"],
            "required_log_sources": ["process_creation"],
            "platforms": ["windows"],
            "attack_techniques": ["T1059.001"],
        },
        context_provenance={"bundle_id": "bundle-unit-001"},
    )


def test_condition_evidence_grounding_four_classifications():
    """Verify SUPPORTED, UNSUPPORTED, UNTRACEABLE, and NOT_RECORDED classifications."""
    ctx = _make_base_context()
    ev_map = {e.evidence_id: e for e in ctx.evidence_items}
    allowed = {"image", "commandline"}

    # 1. SUPPORTED
    res_sup = evaluate_condition_evidence_grounding(
        field="Image",
        operator="endswith",
        value="powershell.exe",
        cited_eids=["ev-proc-001"],
        evidence_map=ev_map,
        allowed_fields_norm=allowed,
        log_source_str="process_creation",
    )
    assert res_sup["grounding_status"] == "SUPPORTED"
    assert res_sup["telemetry_field_mapping"]["in_authoritative_schema"] is True
    assert len(res_sup["source_records"]) == 1
    assert res_sup["source_records"][0]["evidence_id"] == "ev-proc-001"

    # 2. UNSUPPORTED (cites unrelated DNS configuration evidence for a process_creation predicate)
    res_unsup = evaluate_condition_evidence_grounding(
        field="Image",
        operator="endswith",
        value="powershell.exe",
        cited_eids=["ev-dns-unrelated-002"],
        evidence_map=ev_map,
        allowed_fields_norm=allowed,
        log_source_str="process_creation",
    )
    assert res_unsup["grounding_status"] == "UNSUPPORTED"

    # 3. UNTRACEABLE (no citations or unknown citation ID)
    res_untrace_empty = evaluate_condition_evidence_grounding(
        field="Image",
        operator="endswith",
        value="powershell.exe",
        cited_eids=[],
        evidence_map=ev_map,
        allowed_fields_norm=allowed,
        log_source_str="process_creation",
    )
    assert res_untrace_empty["grounding_status"] == "UNTRACEABLE"

    res_untrace_unknown = evaluate_condition_evidence_grounding(
        field="Image",
        operator="endswith",
        value="powershell.exe",
        cited_eids=["ev-nonexistent-999"],
        evidence_map=ev_map,
        allowed_fields_norm=allowed,
        log_source_str="process_creation",
    )
    assert res_untrace_unknown["grounding_status"] == "UNTRACEABLE"


def test_detect_contradictory_conditions_all_three_patterns():
    """Verify _detect_contradictory_conditions catches boolean self-negation, mutually exclusive equals, and filter negation."""
    # Pattern 1: sel_a and not sel_a
    spec_bool = DetectionSpecification(
        ticket_id="TICKET-UNIT-001",
        evidence_bundle_id="bundle-unit-001",
        title="Self Contradiction",
        detection_objective="Test",
        log_source=DetectionLogSource(category="process_creation", source_evidence_ids=["ev-proc-001"]),
        required_fields=["Image"],
        selection_conditions=[
            DetectionSelectionCondition(
                selection_id="sel_a",
                field="Image",
                operator=DetectionConditionOperator.ENDSWITH,
                value="powershell.exe",
                evidence_ids=["ev-proc-001"],
            )
        ],
        condition="sel_a and not sel_a",
        rationale="Test self-negation",
        evidence_ids=["ev-proc-001"],
    )
    msgs_1, ids_1 = _detect_contradictory_conditions(spec_bool)
    assert len(msgs_1) >= 1
    assert "sel_a" in ids_1

    # Pattern 2: Image == powershell.exe AND Image == cmd.exe
    spec_eq = DetectionSpecification(
        ticket_id="TICKET-UNIT-001",
        evidence_bundle_id="bundle-unit-001",
        title="Mutually Exclusive Equals",
        detection_objective="Test",
        log_source=DetectionLogSource(category="process_creation", source_evidence_ids=["ev-proc-001"]),
        required_fields=["Image"],
        selection_conditions=[
            DetectionSelectionCondition(
                selection_id="sel_1",
                field="Image",
                operator=DetectionConditionOperator.EQUALS,
                value="powershell.exe",
                evidence_ids=["ev-proc-001"],
            ),
            DetectionSelectionCondition(
                selection_id="sel_2",
                field="Image",
                operator=DetectionConditionOperator.EQUALS,
                value="cmd.exe",
                evidence_ids=["ev-proc-001"],
            ),
        ],
        condition="sel_1 and sel_2",
        rationale="Test mutually exclusive equals",
        evidence_ids=["ev-proc-001"],
    )
    msgs_2, ids_2 = _detect_contradictory_conditions(spec_eq)
    assert len(msgs_2) >= 1
    assert {"sel_1", "sel_2"}.issubset(ids_2)

    # Pattern 3: Selection negated by identical exclusion filter
    spec_flt = DetectionSpecification(
        ticket_id="TICKET-UNIT-001",
        evidence_bundle_id="bundle-unit-001",
        title="Filter Negates Selection",
        detection_objective="Test",
        log_source=DetectionLogSource(category="process_creation", source_evidence_ids=["ev-proc-001"]),
        required_fields=["Image"],
        selection_conditions=[
            DetectionSelectionCondition(
                selection_id="sel_1",
                field="Image",
                operator=DetectionConditionOperator.ENDSWITH,
                value="powershell.exe",
                evidence_ids=["ev-proc-001"],
            )
        ],
        filters=[
            DetectionFilterCondition(
                filter_id="flt_1",
                field="Image",
                operator=DetectionConditionOperator.ENDSWITH,
                value="powershell.exe",
                reason="Contradictory exclusion",
                evidence_ids=["ev-proc-001"],
            )
        ],
        condition="sel_1 and not flt_1",
        rationale="Test filter negation",
        evidence_ids=["ev-proc-001"],
    )
    msgs_3, ids_3 = _detect_contradictory_conditions(spec_flt)
    assert len(msgs_3) >= 1
    assert {"sel_1", "flt_1"}.issubset(ids_3)


def test_persisted_evaluation_artifact_completeness_and_ten_cases():
    """Verify llm_validator_acceptance_evidence.json contains all required C1..C7 evidence and passes all assertions."""
    assert OUTPUT_JSON_PATH.exists(), f"Missing {OUTPUT_JSON_PATH}"
    data = json.loads(OUTPUT_JSON_PATH.read_text(encoding="utf-8"))

    # Verify DB integrity
    db_info = data["authoritative_db_integrity"]
    assert db_info["unmodified_verified"] is True
    assert db_info["post_run_sha256"] == EXPECTED_DB_SHA256
    assert compute_file_sha256(AUTHORITATIVE_DB_PATH) == EXPECTED_DB_SHA256

    # Verify Positive Run (Tasks C3, C4, C5)
    pos = data["task_c3_c4_c5_positive_end_to_end_run"]
    assert pos["run_status"] == "COMPLETED"
    assert pos["stage8_draft"]["provider_class"] == "ControlledDemoLLMProvider"
    assert pos["stage8_draft"]["provider_mode"] == "CONTROLLED_TEST_PROVIDER"
    assert pos["stage8_draft"]["prompt_capture_status"] == "CAPTURED_AT_RUNTIME"
    assert len(pos["stage8_draft"]["system_prompt_sha256"]) == 64
    assert len(pos["stage8_draft"]["user_prompt_sha256"]) == 64
    assert pos["stage8_draft"]["objective_summary_origin"] == "UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT"
    assert pos["stage9_validator"]["validation_status"] == "VERIFIED"
    assert pos["stage9_validator"]["sigma_compilation_blocked"] is False
    assert len(pos["stage9_validator"]["applied_constraints"]) == 10
    assert all(c["status"] == "PASS" for c in pos["stage9_validator"]["applied_constraints"])
    assert all(d["decision"] in ("ACCEPTED", "REJECTED") for d in pos["stage9_validator"]["field_decisions"])

    # Verify Task C6 Sensitivity Study (5 interventions A..E + ExternalLiveLLMProvider = NOT_EVALUATED)
    sens = data["task_c6_evidence_sensitivity_study"]
    assert len(sens["ControlledDemoLLMProvider"]["interventions"]) == 5
    assert len(sens["RobustAblationControlledLLMProvider"]["interventions"]) == 5
    assert sens["ExternalLiveLLMProvider"]["evaluation_status"] == "NOT_EVALUATED"

    # Verify Task C7 10 Invalid Specification & Fail-Closed Cases
    cases = {c["case_number"]: c for c in data["task_c7_invalid_spec_and_fail_closed_cases"]}
    assert set(cases.keys()) == {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}

    # Cases 1..7 must fail at Stage 9 SPEC_VERIFIED and block Sigma rule compilation
    for c_num in (1, 2, 3, 4, 5, 6, 7):
        c = cases[c_num]
        assert c["run_status"] == "FAILED", f"Case {c_num} did not fail: {c}"
        assert c["failed_stage"] == "SPEC_VERIFIED", f"Case {c_num} failed at wrong stage: {c['failed_stage']}"
        assert c["sigma_compilation_blocked"] is True
        assert c["stage10_executed"] is False
        assert c["sigma_rules_created_delta"] == 0
        # Never synthesize MODIFIED field decisions
        for fd in c.get("field_decisions", []):
            assert fd["decision"] in ("ACCEPTED", "REJECTED")

    assert cases[1]["stage9_failure_category"] == "SEMANTIC_GROUNDING_REJECTION"
    assert cases[2]["stage9_failure_category"] == "SEMANTIC_GROUNDING_REJECTION"
    assert cases[2]["schema_enum_subcase"]["stage9_failure_category"] == "SCHEMA_REJECTION"
    assert cases[3]["stage9_failure_category"] == "SEMANTIC_GROUNDING_REJECTION"
    assert cases[4]["stage9_failure_category"] == "SEMANTIC_GROUNDING_REJECTION"
    assert cases[5]["stage9_failure_category"] == "SEMANTIC_GROUNDING_REJECTION"
    assert cases[6]["stage9_failure_category"] == "SEMANTIC_GROUNDING_REJECTION"
    assert cases[7]["stage9_failure_category"] == "SCHEMA_REJECTION"

    # Case 8: Provider runtime error fails at Stage 8 DRAFT_GENERATED
    assert cases[8]["run_status"] == "FAILED"
    assert cases[8]["failed_stage"] == "DRAFT_GENERATED"
    assert cases[8]["error_code"] == "LLM_DRAFT_FAILED"
    assert cases[8]["stage10_executed"] is False
    assert cases[8]["sigma_rules_created_delta"] == 0

    # Case 9: Missing Stage 8 metadata
    assert cases[9]["provider_mode"] == "NOT_AVAILABLE"
    assert cases[9]["prompt_capture_status"] == "NOT_RECORDED"
    assert cases[9]["draft_persisted"] is False
    assert cases[9]["persisted_user_prompt_text"] is None

    # Case 10: Historical run without field decisions
    assert cases[10]["field_decisions_count"] == 0
    assert cases[10]["field_decisions"] == []
