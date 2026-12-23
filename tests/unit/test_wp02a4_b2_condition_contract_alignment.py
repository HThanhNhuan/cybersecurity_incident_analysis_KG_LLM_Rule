"""AW09-WP02A.4-B2 — 14-Case Multi-Category Offline Regression Suite for Condition Contract Alignment."""

from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.detection_spec.context_models import (
    ContextEvidenceItem,
    ContextTicketSummary,
    DetectionGenerationContext,
)
from backend.detection_spec.detection_spec_models import (
    AttackTechniqueReference,
    DetectionFilter,
    DetectionLogSource,
    DetectionSelection,
    DetectionSpecification,
    SelectionOperator,
    ValidationStatus,
)
from backend.detection_spec.detection_spec_validator import DetectionSpecValidator
from backend.detection_spec.draft_revision import (
    ControlledDeterministicRepairEngine,
    RevisionOrchestrator,
)
from backend.detection_spec.prompt_builder import DetectionPromptBuilder
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler

B2_DIR = REPO_ROOT / "docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_condition_contract_alignment"
MULTI_CASE_RESULTS_PATH = B2_DIR / "MULTI_CASE_OFFLINE_REGRESSION_RESULTS.json"


def _make_ctx(
    *,
    category: str = "process_creation",
    product: str = "windows",
    required_fields: Optional[List[str]] = None,
    attack_id: str = "T1059",
    attack_name: str = "Command and Scripting Interpreter",
    indicator_val: str = "powershell.exe",
    indicator_val_2: str = "-nop",
    filter_val: str = "C:\\Windows\\System32\\svchost.exe",
) -> DetectionGenerationContext:
    req_fields = required_fields or ["Image", "CommandLine"]
    return DetectionGenerationContext(
        ticket=ContextTicketSummary(
            ticket_id=f"TICKET-ALIGN-{category.upper()}",
            title=f"Grounded {category} detection",
            description=f"Detect {indicator_val} and {indicator_val_2} excluding {filter_val}",
            source="unit_test",
        ),
        grounded_attacks=[
            {
                "attack_id": attack_id,
                "technique_name": attack_name,
                "subtechnique": "." in attack_id,
                "parent_technique_id": attack_id.split(".")[0] if "." in attack_id else None,
            }
        ],
        grounded_entities=[],
        evidence_bundle_summary={"bundle_id": f"bundle-{category}", "retrieved_count": 3},
        evidence_items=[
            ContextEvidenceItem(
                evidence_id="ev-atk",
                evidence_role="technique_reference",
                evidence_type="attack_technique",
                source="mitre_attack",
                normalized_value=attack_id,
                raw_value=f"{attack_id} {attack_name}",
                context=f"Grounded ATT&CK {attack_id} for {category}",
                candidate_origin="FLAT",
            ),
            ContextEvidenceItem(
                evidence_id="ev-1",
                evidence_role="primary_indicator",
                evidence_type="indicator",
                source="cti_ticket",
                normalized_value=indicator_val,
                raw_value=indicator_val,
                context=f"Observed {indicator_val} in {category}",
                candidate_origin="FLAT",
            ),
            ContextEvidenceItem(
                evidence_id="ev-2",
                evidence_role="secondary_indicator",
                evidence_type="indicator",
                source="cti_ticket",
                normalized_value=indicator_val_2,
                raw_value=indicator_val_2,
                context=f"Observed {indicator_val_2} in {category}",
                candidate_origin="FLAT",
            ),
            ContextEvidenceItem(
                evidence_id="ev-3",
                evidence_role="benign_exclusion",
                evidence_type="indicator",
                source="cti_ticket",
                normalized_value=filter_val,
                raw_value=filter_val,
                context=f"Benign baseline {filter_val}",
                candidate_origin="FLAT",
            ),
        ],
        detection_context={
            "required_log_sources": [category],
            "required_fields": req_fields,
            "allowed_fields": req_fields,
            "compatible_products": [product],
            "compatible_categories": [category],
            "platforms": [product.capitalize()],
        },
        generation_constraints=["Use only declared selection_id and filter_id values in condition."],
        context_provenance={"source": "unit_test_synthetic"},
    )


def _make_spec(
    *,
    selections: List[DetectionSelection],
    filters: Optional[List[DetectionFilter]] = None,
    condition: str = "sel_1",
    category: str = "process_creation",
    product: str = "windows",
    attack_id: str = "T1059",
    attack_name: str = "Command and Scripting Interpreter",
) -> DetectionSpecification:
    flt_list = filters or []
    ev_union = sorted(
        {"ev-atk"}
        | {eid for s in selections for eid in s.evidence_ids}
        | {eid for f in flt_list for eid in f.evidence_ids}
    )
    req_fields = sorted({s.field for s in selections} | {f.field for f in flt_list})
    return DetectionSpecification(
        ticket_id=f"TICKET-ALIGN-{category.upper()}",
        evidence_bundle_id=f"bundle-{category}",
        spec_version="1.0",
        title=f"Test {category} rule",
        detection_objective=f"Detect suspicious activity in {category}",
        rationale=f"Grounded detection logic for {category}.",
        attack_techniques=[
            AttackTechniqueReference(
                attack_id=attack_id,
                technique_name=attack_name,
                subtechnique="." in attack_id,
                parent_technique_id=attack_id.split(".")[0] if "." in attack_id else None,
                evidence_ids=["ev-atk"],
            )
        ],
        log_source=DetectionLogSource(
            category=category,
            product=product,
            source_evidence_ids=["ev-atk"],
        ),
        required_fields=req_fields,
        selection_conditions=selections,
        filters=flt_list,
        condition=condition,
        evidence_ids=ev_union,
        validation_status=ValidationStatus.DRAFT,
    )


def _c6_status(validator: DetectionSpecValidator) -> str:
    for c in getattr(validator, "last_applied_constraints", []):
        if str(c.get("constraint_id", "")).startswith("C6"):
            return str(c.get("status"))
    return "NOT_RECORDED"


def _run_r1(spec: DetectionSpecification, ctx: DetectionGenerationContext, validator: DetectionSpecValidator) -> Dict[str, Any]:
    status, messages, conf = validator.validate(deepcopy(spec), ctx)
    initial_validation = {
        "status": status.value,
        "messages": list(messages),
        "confidence": conf,
        "field_decisions": list(getattr(validator, "last_field_decisions", [])),
        "applied_constraints": list(getattr(validator, "last_applied_constraints", [])),
    }
    orch = RevisionOrchestrator("R1_SINGLE_REVISION", ControlledDeterministicRepairEngine())
    return orch.run(deepcopy(spec), ctx, initial_validation, run_id="unit-test-r1", ticket_ref=spec.ticket_id)


def test_01_single_selection_valid_compiles():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        condition="sel_1",
    )
    val = DetectionSpecValidator()
    status, msgs, conf = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.VERIFIED, msgs
    assert _c6_status(val) == "PASS"

    verified = spec.model_copy(update={"validation_status": status, "validated_confidence": conf})
    comp = DeterministicSigmaCompiler().compile(verified, context=ctx)
    assert comp.status.value == "COMPILED", comp.issues
    assert comp.yaml_rule is not None


def test_02_single_selection_alias_repaired_deterministically():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        condition="selection",
    )
    val = DetectionSpecValidator()
    status, msgs, conf = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.VERIFIED, msgs
    assert _c6_status(val) == "PASS"

    # Compiler deterministically normalizes unambiguous single-selection alias -> sel_1
    comp_ok = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": status, "validated_confidence": conf}), context=ctx
    )
    assert comp_ok.status.value == "COMPILED", comp_ok.issues
    assert comp_ok.rule is not None and "sel_1" in comp_ok.rule.detection.condition

    # ControlledDeterministicRepairEngine also deterministically repairs E_CONDITION_SYNTAX -> sel_1
    engine = ControlledDeterministicRepairEngine()
    repair_res = engine.repair(
        deepcopy(spec),
        ctx,
        {"items": [{"error_code": "E_CONDITION_SYNTAX", "reason": "unknown identifier 'selection'"}]},
    )
    assert any(t["type"] == "ALIGN_SINGLE_SELECTION_ALIAS" for t in repair_res["transformations"])
    assert not repair_res["unrepairable"]
    assert repair_res["spec"].condition == "sel_1"


def test_03_single_selection_alias_with_filters_refuses_repair():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        filters=[
            DetectionFilter(
                filter_id="flt_1",
                field="Image",
                operator=SelectionOperator.EQUALS,
                value="C:\\Windows\\System32\\svchost.exe",
                evidence_ids=["ev-3"],
                reason="Exclude benign baseline process.",
            )
        ],
        condition="selection and not flt_1",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    rev = _run_r1(spec, ctx, val)
    assert rev["final_status"] == "NEEDS_REVISION"
    assert "CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE" in rev["attempts"][0]["unrepairable"]


def test_04_multi_selection_ambiguous_selection_alias_refuses_repair():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            ),
            DetectionSelection(
                selection_id="sel_2",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-nop",
                evidence_ids=["ev-2"],
            ),
        ],
        condition="selection",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED")
    assert any(i.code in ("DROPPED_PREDICATE", "UNKNOWN_CONDITION_IDENTIFIER", "MALFORMED_CONDITION") for i in comp.issues)

    rev = _run_r1(spec, ctx, val)
    assert rev["final_status"] == "NEEDS_REVISION"
    assert "CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE" in rev["attempts"][0]["unrepairable"]


def test_05_valid_multi_selection_and_filter_expression():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            ),
            DetectionSelection(
                selection_id="sel_2",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-nop",
                evidence_ids=["ev-2"],
            ),
        ],
        filters=[
            DetectionFilter(
                filter_id="flt_1",
                field="Image",
                operator=SelectionOperator.EQUALS,
                value="C:\\Windows\\System32\\svchost.exe",
                evidence_ids=["ev-3"],
                reason="Exclude benign baseline process.",
            )
        ],
        condition="(sel_1 or sel_2) and not flt_1",
    )
    val = DetectionSpecValidator()
    status, msgs, conf = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.VERIFIED, msgs
    assert _c6_status(val) == "PASS"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": status, "validated_confidence": conf}), context=ctx
    )
    assert comp.status.value == "COMPILED", comp.issues


def test_06_dropped_selection_rejected_by_validator_and_compiler():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            ),
            DetectionSelection(
                selection_id="sel_2",
                field="CommandLine",
                operator=SelectionOperator.CONTAINS,
                value="-nop",
                evidence_ids=["ev-2"],
            ),
        ],
        condition="sel_1",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED")
    assert any(i.code in ("DROPPED_PREDICATE", "UNKNOWN_CONDITION_IDENTIFIER", "MALFORMED_CONDITION") for i in comp.issues)


def test_07_dropped_filter_rejected_by_validator_and_compiler():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        filters=[
            DetectionFilter(
                filter_id="flt_1",
                field="Image",
                operator=SelectionOperator.EQUALS,
                value="C:\\Windows\\System32\\svchost.exe",
                evidence_ids=["ev-3"],
                reason="Exclude benign baseline process.",
            )
        ],
        condition="sel_1",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED")
    assert any(i.code in ("DROPPED_PREDICATE", "UNKNOWN_CONDITION_IDENTIFIER", "MALFORMED_CONDITION") for i in comp.issues)


def test_08_unknown_identifier_rejected_by_validator_and_compiler():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        condition="sel_1 and unknown_sel",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED")
    assert any(i.code in ("DROPPED_PREDICATE", "UNKNOWN_CONDITION_IDENTIFIER", "MALFORMED_CONDITION") for i in comp.issues)


def test_09_unbalanced_parentheses_rejected_by_validator_and_compiler():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        condition="(sel_1",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED")
    assert any(i.code in ("DROPPED_PREDICATE", "UNKNOWN_CONDITION_IDENTIFIER", "MALFORMED_CONDITION") for i in comp.issues)


def test_10_dangling_and_consecutive_operators_rejected():
    ctx = _make_ctx()
    for bad_cond in ("sel_1 and", "sel_1 and or sel_2"):
        sels = [
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ]
        if "sel_2" in bad_cond:
            sels.append(
                DetectionSelection(
                    selection_id="sel_2",
                    field="CommandLine",
                    operator=SelectionOperator.CONTAINS,
                    value="-nop",
                    evidence_ids=["ev-2"],
                )
            )
        spec = _make_spec(selections=sels, condition=bad_cond)
        val = DetectionSpecValidator()
        status, _, _ = val.validate(deepcopy(spec), ctx)
        assert status == ValidationStatus.NEEDS_REVISION
        assert _c6_status(val) == "FAIL"

        comp = DeterministicSigmaCompiler().compile(
            spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
        )
        assert comp.status.value == "INVALID_SPECIFICATION"


def test_11_wildcard_of_expression_rejected_by_validator_and_compiler():
    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field="Image",
                operator=SelectionOperator.CONTAINS,
                value="powershell.exe",
                evidence_ids=["ev-1"],
            )
        ],
        condition="1 of bogus_*",
    )
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED")
    assert any(i.code in ("DROPPED_PREDICATE", "UNKNOWN_CONDITION_IDENTIFIER", "MALFORMED_CONDITION") for i in comp.issues)


def test_12_prompt_builder_enforces_condition_expression_contract():
    ctx = _make_ctx()
    sys_msg, user_msg = DetectionPromptBuilder.build_prompt(ctx)
    assert "Condition Expression Contract" in sys_msg
    assert "<boolean expression over declared selection_id / filter_id values, e.g. sel_1 or (sel_1 and not flt_1)>" in user_msg
    assert "Never emit the generic placeholder 'selection' unless a selection_condition actually has selection_id='selection'." in sys_msg


def test_13_p01_v3_external_draft_offline_replay_regression(tmp_path: Path):
    from docs.frontend.aw09_runtime_generalization.wp02a.wp02a4.b2_condition_contract_alignment.run_condition_contract_alignment import (
        run_p01_alignment_replay,
    )

    res = run_p01_alignment_replay(staging_db_dir=tmp_path, write_result=False)
    assert res["offline_network_isolation"]["allow_groq_https"] is False
    assert res["offline_network_isolation"]["external_llm_calls"] == 0
    assert res["scientific_cohort_eligible"] is False
    assert res["context_reconstruction"]["exact_bundle_equivalence"] is False

    base = res["baseline_under_aligned_contract"]
    assert base["validation_status"] == "NEEDS_REVISION"
    assert base["constraints_c1_to_c10"]["C6"]["status"] == "FAIL"
    assert base["constraints_c1_to_c10"]["C7"]["status"] == "FAIL"

    post = res["post_revision_under_aligned_contract"]
    assert post["validation_status"] == "NEEDS_REVISION"
    assert post["constraints_c1_to_c10"]["C7"]["status"] == "PASS"
    assert post["constraints_c1_to_c10"]["C6"]["status"] == "FAIL"
    assert "CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE" in res["bounded_revision_r1"]["attempts"][0]["unrepairable"]
    assert res["compiler_contract_agreement"]["validator_compiler_agreed_reject"] is True


TELEMETRY_CATEGORIES = [
    ("process_creation", "windows", ["Image", "CommandLine"], "powershell.exe", "-nop", "svchost.exe"),
    ("network_connection", "windows", ["DestinationIp", "DestinationPort"], "198.51.100.42", "443", "10.0.0.1"),
    ("file_event", "linux", ["TargetFilename", "Image"], "/tmp/.hidden_payload", "/usr/bin/curl", "/var/log/syslog"),
    ("registry_event", "windows", ["TargetObject", "Details"], "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "payload.exe", "OneDrive"),
    ("dns_query", "windows", ["QueryName", "QueryType"], "c2.example.invalid", "TXT", "localhost"),
    ("process_access", "windows", ["SourceImage", "TargetImage"], "mimikatz.exe", "lsass.exe", "csrss.exe"),
]


@pytest.mark.parametrize("category,product,fields,val1,val2,flt_val", TELEMETRY_CATEGORIES)
def test_14_multi_category_telemetry_condition_contract(
    category: str,
    product: str,
    fields: List[str],
    val1: str,
    val2: str,
    flt_val: str,
):
    ctx = _make_ctx(
        category=category,
        product=product,
        required_fields=fields,
        indicator_val=val1,
        indicator_val_2=val2,
        filter_val=flt_val,
    )
    # Valid multi-clause expression compiles across every category
    valid_spec = _make_spec(
        category=category,
        product=product,
        selections=[
            DetectionSelection(
                selection_id="sel_1",
                field=fields[0],
                operator=SelectionOperator.CONTAINS,
                value=val1,
                evidence_ids=["ev-1"],
            ),
            DetectionSelection(
                selection_id="sel_2",
                field=fields[1],
                operator=SelectionOperator.CONTAINS,
                value=val2,
                evidence_ids=["ev-2"],
            ),
        ],
        filters=[
            DetectionFilter(
                filter_id="flt_1",
                field=fields[0],
                operator=SelectionOperator.EQUALS,
                value=flt_val,
                evidence_ids=["ev-3"],
                reason="Exclude benign baseline process.",
            )
        ],
        condition="(sel_1 and sel_2) and not flt_1",
    )
    val = DetectionSpecValidator()
    status, msgs, conf = val.validate(deepcopy(valid_spec), ctx)
    assert status == ValidationStatus.VERIFIED, f"{category} failed: {msgs}"
    assert _c6_status(val) == "PASS"
    comp_ok = DeterministicSigmaCompiler().compile(
        valid_spec.model_copy(update={"validation_status": status, "validated_confidence": conf}), context=ctx
    )
    assert comp_ok.status.value == "COMPILED", comp_ok.issues

    # Bare 'selection' alias fails both C6 and compiler consistently across every category
    bad_spec = valid_spec.model_copy(update={"condition": "selection"})
    bad_status, _, _ = val.validate(deepcopy(bad_spec), ctx)
    assert bad_status == ValidationStatus.NEEDS_REVISION
    assert _c6_status(val) == "FAIL"
    comp_bad = DeterministicSigmaCompiler().compile(
        bad_spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp_bad.status.value == "INVALID_SPECIFICATION"


def test_14b_supplementary_authentication_category():
    """Supplementary category test (authentication does not replace any of the 6 authoritative categories)."""
    ctx = _make_ctx(
        category="authentication",
        product="linux",
        required_fields=["User", "LogonType"],
        indicator_val="admin_svc",
        indicator_val_2="ssh",
        filter_val="healthcheck",
    )
    spec = _make_spec(
        category="authentication",
        product="linux",
        selections=[
            DetectionSelection(selection_id="sel_1", field="User", operator=SelectionOperator.CONTAINS, value="admin_svc", evidence_ids=["ev-1"]),
            DetectionSelection(selection_id="sel_2", field="LogonType", operator=SelectionOperator.CONTAINS, value="ssh", evidence_ids=["ev-2"]),
        ],
        condition="sel_1 and sel_2",
    )
    val = DetectionSpecValidator()
    status, msgs, conf = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.VERIFIED, msgs
    comp = DeterministicSigmaCompiler().compile(spec.model_copy(update={"validation_status": status, "validated_confidence": conf}), context=ctx)
    assert comp.status.value == "COMPILED"


@pytest.mark.parametrize(
    "gap_name,sels,flts,condition",
    [
        ("adjacent_identifiers", ["sel_1", "sel_2"], [], "sel_1 sel_2"),
        ("reversed_parentheses", ["sel_1"], [], ")sel_1("),
        ("binary_op_after_lparen", ["sel_1"], [], "(and sel_1)"),
        ("binary_op_before_rparen", ["sel_1"], [], "(sel_1 and)"),
        ("unsupported_punctuation", ["sel_1", "sel_2"], [], "sel_1; sel_2 &"),
        ("invalid_quantified_expr", ["sel_1"], [], "0 of sel_*"),
        ("quantifier_exceeds_matches", ["sel_1"], [], "2 of sel_*"),
        ("duplicate_declared_ids", ["sel_1", "sel_1"], [], "sel_1"),
        ("reserved_keyword_collision", ["and"], [], "and"),
        ("unmatched_wildcard", ["sel_1"], [], "1 of bogus_*"),
        ("omitted_predicate", ["sel_1", "sel_2"], [], "sel_1"),
    ],
)
def test_15_condition_grammar_closure_all_11_gaps(
    gap_name: str,
    sels: List[str],
    flts: List[str],
    condition: str,
):
    from backend.rule_generation.sigma_compiler import validate_condition_expression_contract

    _, issues = validate_condition_expression_contract(condition, sels, flts)
    assert issues, f"Grammar gap '{gap_name}' was unexpectedly accepted!"

    ctx = _make_ctx()
    sel_objs = [
        DetectionSelection(
            selection_id=sid,
            field="Image" if idx % 2 == 0 else "CommandLine",
            operator=SelectionOperator.CONTAINS,
            value="powershell.exe" if idx % 2 == 0 else "-nop",
            evidence_ids=["ev-1" if idx % 2 == 0 else "ev-2"],
        )
        for idx, sid in enumerate(sels)
    ]
    spec = _make_spec(selections=sel_objs, condition=condition)
    val = DetectionSpecValidator()
    status, _, _ = val.validate(deepcopy(spec), ctx)
    assert status == ValidationStatus.NEEDS_REVISION, f"{gap_name} passed validator"
    assert _c6_status(val) == "FAIL", f"{gap_name} passed C6"

    comp = DeterministicSigmaCompiler().compile(
        spec.model_copy(update={"validation_status": ValidationStatus.VERIFIED}), context=ctx
    )
    assert comp.status.value in ("INVALID_SPECIFICATION", "UNSUPPORTED"), f"{gap_name} compiled unexpectedly"


def test_16_wildcard_classified_as_c6_and_orchestrator_end_to_end():
    from backend.detection_spec.draft_revision import classify_message

    c6_cls = classify_message("Condition wildcard 'bogus_*' does not match any declared selection.")
    assert c6_cls["error_code"] == "E_CONDITION_SYNTAX"
    assert c6_cls["constraint"] == "C6"

    c9_cls = classify_message("Criterion 'sel_1' with operator 'equals' contains wildcard syntax ('*' or '?') in value 'foo*'.")
    assert c9_cls["error_code"] == "E_OPERATOR_VALUE_SEMANTICS"
    assert c9_cls["constraint"] == "C9"

    ctx = _make_ctx()
    spec = _make_spec(
        selections=[
            DetectionSelection(selection_id="sel_1", field="Image", operator=SelectionOperator.CONTAINS, value="powershell.exe", evidence_ids=["ev-1"]),
        ],
        condition="1 of bogus_*",
    )
    val = DetectionSpecValidator()
    rev = _run_r1(spec, ctx, val)
    assert rev["final_status"] == "NEEDS_REVISION"
    assert rev["attempts"][0]["feedback"]["items"][0]["constraint"] == "C6"
    assert rev["attempts"][0]["feedback"]["items"][0]["error_code"] == "E_CONDITION_SYNTAX"
    assert "CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE" in rev["attempts"][0]["unrepairable"]


def test_17_prompt_and_contract_versions_fail_closed():
    import hashlib
    from backend.detection_spec.detection_spec_service import DetectionSpecificationService
    from backend.detection_spec.groq_provider import GroqProvider

    ctx = _make_ctx()
    sys_hist, _ = DetectionPromptBuilder.build_prompt(ctx, prompt_version="historical_v1_v2_v3")
    sys_curr, _ = DetectionPromptBuilder.build_prompt(ctx, prompt_version="condition_aligned_v1")
    assert hashlib.sha256(sys_hist.encode("utf-8")).hexdigest() == "53fb3406984473be9c0949ab490851bbac1e47e3c41cad2d81a7026578db0c9c"
    assert sys_hist != sys_curr

    with pytest.raises(ValueError, match="Unsupported prompt_version"):
        DetectionPromptBuilder.build_prompt(ctx, prompt_version="unknown_v99")

    with pytest.raises(ValueError, match="Unsupported prompt_version"):
        DetectionSpecificationService(prompt_version="unknown_v99")

    with pytest.raises(ValueError, match="Unsupported prompt_version"):
        GroqProvider(model="openai/gpt-oss-20b", live_enabled=False, prompt_version="unknown_v99")

    with pytest.raises(ValueError, match="Unsupported condition_contract_version"):
        DetectionSpecValidator(condition_contract_version="unknown_contract")
