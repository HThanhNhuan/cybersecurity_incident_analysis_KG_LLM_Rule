"""E3-04C Offline Verification Suite for MECH-01 (OFF-01..OFF-08, 0 LLM calls)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from backend.research_extension.e3_mech01.contracts import (
    ClauseKind,
    CompatibilityLevel,
    CoreTier,
    Mech01RequirementNode,
    Modality,
    RepresentationType,
)
from backend.research_extension.e3_mech01.preservation_engine import (
    evaluate_representation_compatibility,
    extract_mech01_requirements,
    synthesize_mech01_composite_candidates,
    verify_and_compile_mech01_offline,
)
from backend.research_extension.e3_mech01.source_inventory import build_source_clause_inventory
from backend.rule_execution.app44d_replay_adapter import evaluate_event_tristate
from backend.rule_execution.execution_models import (
    ExecutableCondition,
    ExecutablePredicate,
    ExecutableRule,
    PredicateOperator,
)
from backend.rule_execution.predicate_evaluator import parse_condition


def test_off01_omitted_source_requirement_detected_and_incomplete_inventory_flagged():
    t_dict = {
        "case_id": "SYN-OFF01",
        "title": "Multi-clause test",
        "description": (
            "Observed powershell.exe -WindowStyle Hidden.\n"
            "No schtasks.exe execution was observed.\n"
            "Analysts noticed suspicious context."
        ),
        "platform": "windows",
        "logsource_category": "process_creation",
    }
    obs = [{
        "evidence_id": "OBS-01",
        "normalized_fields": {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Hidden"},
        "source_kind": "STRUCTURED_TELEMETRY",
        "origin": "ST1_RAW_TELEMETRY",
    }]
    inv = build_source_clause_inventory(ticket_dict=t_dict, observed_records=obs)
    assert inv.inventory_completeness_status == "INCOMPLETE_OR_AMBIGUOUS"
    assert any(c.clause_kind == ClauseKind.NEGATED_OR_UNCERTAIN for c in inv.clauses)
    assert any(c.clause_kind == ClauseKind.NON_OBSERVABLE_CONTEXT for c in inv.clauses)

    # Simulate extraction omission: if SC-01 were omitted by base extractor, verify_and_compile_mech01_offline fails closed
    omitted_node = Mech01RequirementNode(
        requirement_id="REQ_LOST_SC-01",
        source_clause_id="SC-01",
        role="ACTION",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ORDERED_PHRASE,
        source_span="-WindowStyle Hidden",
        extraction_status="LOST_AT_EXTRACTION",
    )
    res = verify_and_compile_mech01_offline(
        case_id="SYN-OFF01",
        title="Multi-clause test",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        mech01_reqs=[omitted_node],
        candidates=[],
        selected_candidate_ids=[],
    )
    assert res["status"] == "ABSTAINED_OR_REJECTED"
    assert any("CORE_REQUIREMENT_LOST_AT_EXTRACTION" in r for r in res["blocking_reasons"])


def test_off02_composite_semantic_correctness_c1_no_unordered_or_bound_conflation():
    # Condition C1: ORDERED_PHRASE is NOT exact equivalence for BOUND_QUALIFIER_PAIR
    assert (
        evaluate_representation_compatibility(
            required_type=RepresentationType.BOUND_QUALIFIER_PAIR,
            candidate_type=RepresentationType.ORDERED_PHRASE,
        )
        == CompatibilityLevel.CONSERVATIVE_APPROXIMATION
    )
    # UNORDERED_CONJUNCTION (contains|all) never satisfies ORDERED_PHRASE or BOUND_QUALIFIER_PAIR
    assert (
        evaluate_representation_compatibility(
            required_type=RepresentationType.ORDERED_PHRASE,
            candidate_type=RepresentationType.UNORDERED_CONJUNCTION,
        )
        == CompatibilityLevel.REPRESENTATION_TOO_WEAK
    )
    assert (
        evaluate_representation_compatibility(
            required_type=RepresentationType.BOUND_QUALIFIER_PAIR,
            candidate_type=RepresentationType.UNORDERED_CONJUNCTION,
        )
        == CompatibilityLevel.REPRESENTATION_TOO_WEAK
    )
    assert (
        evaluate_representation_compatibility(
            required_type=RepresentationType.ORDERED_PHRASE,
            candidate_type=RepresentationType.ATOMIC_PREDICATE,
        )
        == CompatibilityLevel.REPRESENTATION_TOO_WEAK
    )


def test_off03_boolean_branch_preservation_rejects_incomplete_or_branch():
    obs = [{
        "evidence_id": "OBS-01",
        "normalized_fields": {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Hidden"},
        "source_kind": "STRUCTURED_TELEMETRY",
        "origin": "ST1_RAW_TELEMETRY",
    }]
    refs = [{"evidence_id": "R01", "canonical_text": "powershell.exe -WindowStyle Hidden", "retrieval_origin": "FLAT"}]
    t_dict = {"case_id": "SYN-OFF03", "title": "Branch test", "description": "powershell.exe -WindowStyle Hidden", "platform": "windows", "logsource_category": "process_creation"}
    gsel = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective="Branch test", observed_records=obs, reference_records=refs)
    _, reqs = extract_mech01_requirements(ticket_dict=t_dict, observed_records=obs, reference_records=refs, gsel_bundle=gsel)
    cands = synthesize_mech01_composite_candidates(observed_records=obs, reference_records=refs, gsel_bundle=gsel, mech01_reqs=reqs)

    img_c = [c for c in cands if c.field == "Image"][0].candidate_id
    ord_c = [c for c in cands if c.representation_type == RepresentationType.ORDERED_PHRASE][0].candidate_id

    # Branch 2 misses img_c (GLOBAL_REQUIRED ACTOR) -> must reject!
    res_bad = verify_and_compile_mech01_offline(
        case_id="SYN-OFF03",
        title="Branch test",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        mech01_reqs=reqs,
        candidates=cands,
        selected_candidate_ids=[img_c, ord_c],
        branch_groups=[[img_c, ord_c], [ord_c]],
    )
    assert res_bad["status"] == "ABSTAINED_OR_REJECTED"


def test_off04_no_silent_weakening_for_unsupported_or_weak_atomic():
    obs = [{
        "evidence_id": "OBS-01",
        "normalized_fields": {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Hidden"},
        "source_kind": "STRUCTURED_TELEMETRY",
        "origin": "ST1_RAW_TELEMETRY",
    }]
    refs = [{"evidence_id": "R01", "canonical_text": "powershell.exe -WindowStyle Hidden", "retrieval_origin": "FLAT"}]
    t_dict = {"case_id": "SYN-OFF04", "title": "No weakening", "description": "powershell.exe -WindowStyle Hidden", "platform": "windows", "logsource_category": "process_creation"}
    gsel = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective="No weakening", observed_records=obs, reference_records=refs)
    _, reqs = extract_mech01_requirements(ticket_dict=t_dict, observed_records=obs, reference_records=refs, gsel_bundle=gsel)
    cands = synthesize_mech01_composite_candidates(observed_records=obs, reference_records=refs, gsel_bundle=gsel, mech01_reqs=reqs)

    img_c = [c for c in cands if c.field == "Image"][0].candidate_id
    weak_atom = [c for c in cands if c.field == "CommandLine" and c.representation_type == RepresentationType.ATOMIC_PREDICATE][0].candidate_id

    # Selecting single-token ATOMIC_PREDICATE (-WindowStyle) for an ORDERED_PHRASE requirement MUST fail closed!
    res = verify_and_compile_mech01_offline(
        case_id="SYN-OFF04",
        title="No weakening",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        mech01_reqs=reqs,
        candidates=cands,
        selected_candidate_ids=[img_c, weak_atom],
    )
    assert res["status"] == "ABSTAINED_OR_REJECTED"
    assert any("REPRESENTATION_TOO_WEAK" in r for r in res["blocking_reasons"])


def test_off06_composite_rule_compiles_and_discriminates_near_neighbor_benign():
    obs = [{
        "evidence_id": "OBS-01",
        "normalized_fields": {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Hidden"},
        "source_kind": "STRUCTURED_TELEMETRY",
        "origin": "ST1_RAW_TELEMETRY",
    }]
    refs = [{"evidence_id": "R01", "canonical_text": "Detects powershell.exe -WindowStyle Hidden execution.", "retrieval_origin": "FLAT"}]
    t_dict = {"case_id": "SYN-OFF06", "title": "PowerShell Hidden Window", "description": "powershell.exe -WindowStyle Hidden", "platform": "windows", "logsource_category": "process_creation"}
    gsel = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective="PowerShell Hidden Window", observed_records=obs, reference_records=refs)
    _, reqs = extract_mech01_requirements(ticket_dict=t_dict, observed_records=obs, reference_records=refs, gsel_bundle=gsel)
    cands = synthesize_mech01_composite_candidates(observed_records=obs, reference_records=refs, gsel_bundle=gsel, mech01_reqs=reqs)

    img_c = [c for c in cands if c.field == "Image"][0].candidate_id
    ord_c = [c for c in cands if c.representation_type == RepresentationType.ORDERED_PHRASE][0].candidate_id
    res = verify_and_compile_mech01_offline(
        case_id="SYN-OFF06",
        title="PowerShell Hidden Window",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        mech01_reqs=reqs,
        candidates=cands,
        selected_candidate_ids=[img_c, ord_c],
    )
    assert res["status"] == "COMPILED"
    assert res["validation_status"] == "PASS"
    assert "-WindowStyle Hidden" in res["sigma_yaml"]

    # Truth-table discrimination check via Sigma execution engine
    spec = res["detection_spec"]
    preds = [
        ExecutablePredicate(
            selection_id=s["selection_id"],
            field=s["field"],
            operator=PredicateOperator(s["operator"]),
            expected_value=s["value"],
            evidence_ids=list(s["evidence_ids"]),
        )
        for s in spec["selection_conditions"]
    ]
    exec_rule = ExecutableRule(
        rule_id="off06-r",
        case_id="SYN-OFF06",
        title=spec["title"],
        logsource=spec["log_source"],
        predicates=preds,
        condition=ExecutableCondition(
            condition_raw=spec["condition"],
            ast_node=parse_condition(spec["condition"]),
            required_selection_ids=[p.selection_id for p in preds],
        ),
    )
    t_pos = evaluate_event_tristate(exec_rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoP -WindowStyle Hidden"})
    t_near_norm = evaluate_event_tristate(exec_rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Normal"})
    t_near_trap = evaluate_event_tristate(exec_rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Normal -File C:\\Temp\\Hidden.ps1"})
    assert t_pos.status == "MATCH"
    assert t_near_norm.status == "NO_MATCH"
    assert t_near_trap.status == "NO_MATCH"


def test_off07_negative_and_unsupported_controls_fail_closed():
    res = verify_and_compile_mech01_offline(
        case_id="NEG-01",
        title="Benign Admin",
        logsource_category="process_creation",
        platform="windows",
        observed_records=[],
        mech01_reqs=[],
        candidates=[],
        selected_candidate_ids=[],
    )
    assert res["status"] == "ABSTAINED_OR_REJECTED"
    assert res["sigma_yaml"] is None


def test_off08_protected_e2_sources_and_dbs_remain_unmodified():
    expected = {
        "backend/detection_spec/gsel_v2.py": "23e3c993d071ffd6ac8969a142d9ccfe10436cc167b01f38396a988205dd6b30",
        "backend/services/task03j_e_brgdg.py": "ad092e010fdb74539a50f8a74d7371997d08e5a9385707de14c04f0ebd0a907a",
        "backend/services/task03e_recovery.py": "43c0f07063bae1ee0e095726fe1b0ecb675e6532cdd2a58ed58d59cf0b238155",
        "backend/services/task03j_e2_brgdg.py": "9f2049ed79a2e0bda69bba20311569f1133c6315f6dced0fbe6417e5f75dfd83",
        "backend/rule_generation/sigma_compiler.py": "15299650c8e4daf7dd0042ea53fbc3b319039111c016d84aa0c353d865b187ab",
        "data/app_ollama_smoke.db": "b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5",
    }
    for rel, exp in expected.items():
        actual = hashlib.sha256(Path(rel).read_bytes()).hexdigest()
        assert actual == exp, f"Protected artifact modified: {rel}"
