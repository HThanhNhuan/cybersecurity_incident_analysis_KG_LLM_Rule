"""E3-04-R1 Offline Semantic Counterexample & Verification Suite (0 LLM calls)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.detection_spec.gsel_v2 import build_gsel_v2_behavioral_bundle
from backend.research_extension.e3_mech01.contracts import (
    ClauseKind,
    CompatibilityLevel,
    CompositeCandidateRecord,
    CoreTier,
    Mech01RequirementNode,
    Modality,
    RepresentationType,
)
from backend.research_extension.e3_mech01.preservation_engine import (
    evaluate_representation_compatibility,
    evaluate_semantic_satisfaction,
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


def _obs_ps():
    return [{
        "evidence_id": "OBS-01",
        "normalized_fields": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA",
        },
        "source_kind": "STRUCTURED_TELEMETRY",
        "origin": "ST1_RAW_TELEMETRY",
    }]


def _refs_ps():
    return [{"evidence_id": "R01", "canonical_text": "Detects powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA execution."}]


def test_imp01_same_rep_type_different_value_rejected():
    obs = _obs_ps()
    refs = _refs_ps()
    req = Mech01RequirementNode(
        requirement_id="REQ_01",
        source_clause_id="SC-01",
        role="ACTION",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ORDERED_PHRASE,
        semantic_target_field="CommandLine",
        source_span="-WindowStyle Hidden",
        expected_tokens=["-WindowStyle", "Hidden"],
        expected_phrase="-WindowStyle Hidden",
        observation_bindings=["OBS-01"],
    )
    wrong_cand = CompositeCandidateRecord(
        candidate_id="cand_wrong_phrase",
        field="CommandLine",
        operator="contains",
        value="-EncodedCommand SQBFAFgA",
        representation_type=RepresentationType.ORDERED_PHRASE,
        constituent_tokens=["-EncodedCommand", "SQBFAFgA"],
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    ok, _, reason = evaluate_semantic_satisfaction(
        req=req, cand=wrong_cand, observed_by_id={"OBS-01": obs[0]}, valid_reference_ids={"R01"}
    )
    assert not ok and "PHRASE_VALUE_MISMATCH" in reason


def test_imp01_different_actor_and_different_target_rejected():
    obs = [{
        "evidence_id": "OBS-01",
        "normalized_fields": {"Image": "C:\\Windows\\System32\\cmd.exe", "TargetFilename": "C:\\Temp\\benign.dll"},
        "source_kind": "STRUCTURED_TELEMETRY",
        "origin": "ST1_RAW_TELEMETRY",
    }]
    req_actor = Mech01RequirementNode(
        requirement_id="REQ_ACTOR",
        source_clause_id="SC-01",
        role="ACTOR",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ATOMIC_PREDICATE,
        semantic_target_field="Image",
        source_span="powershell.exe",
        expected_tokens=["powershell.exe"],
        observation_bindings=["OBS-01"],
    )
    cand_cmd = CompositeCandidateRecord(
        candidate_id="cand_cmd",
        field="Image",
        operator="endswith",
        value="cmd.exe",
        representation_type=RepresentationType.ATOMIC_PREDICATE,
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    ok_a, _, r_a = evaluate_semantic_satisfaction(req=req_actor, cand=cand_cmd, observed_by_id={"OBS-01": obs[0]}, valid_reference_ids={"R01"})
    assert not ok_a and "SEMANTIC_VALUE_MISMATCH" in r_a

    req_target = Mech01RequirementNode(
        requirement_id="REQ_TARGET",
        source_clause_id="SC-01",
        role="TARGET",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ATOMIC_PREDICATE,
        semantic_target_field="TargetFilename",
        source_span="evil.dll",
        expected_tokens=["evil.dll"],
        observation_bindings=["OBS-01"],
    )
    cand_benign = CompositeCandidateRecord(
        candidate_id="cand_benign",
        field="TargetFilename",
        operator="endswith",
        value="benign.dll",
        representation_type=RepresentationType.ATOMIC_PREDICATE,
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    ok_t, _, r_t = evaluate_semantic_satisfaction(req=req_target, cand=cand_benign, observed_by_id={"OBS-01": obs[0]}, valid_reference_ids={"R01"})
    assert not ok_t and "SEMANTIC_VALUE_MISMATCH" in r_t


def test_imp01_distinct_actions_not_satisfied_by_single_unrelated_predicate():
    obs = _obs_ps()
    refs = _refs_ps()
    req1 = Mech01RequirementNode(
        requirement_id="REQ_ACT1",
        source_clause_id="SC-01",
        role="ACTION",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ORDERED_PHRASE,
        semantic_target_field="CommandLine",
        source_span="-WindowStyle Hidden",
        expected_tokens=["-WindowStyle", "Hidden"],
        expected_phrase="-WindowStyle Hidden",
        observation_bindings=["OBS-01"],
    )
    req2 = Mech01RequirementNode(
        requirement_id="REQ_ACT2",
        source_clause_id="SC-01",
        role="ACTION",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ORDERED_PHRASE,
        semantic_target_field="CommandLine",
        source_span="-EncodedCommand SQBFAFgA",
        expected_tokens=["-EncodedCommand", "SQBFAFgA"],
        expected_phrase="-EncodedCommand SQBFAFgA",
        observation_bindings=["OBS-01"],
    )
    c1 = CompositeCandidateRecord(
        candidate_id="c_win",
        field="CommandLine",
        operator="contains",
        value="-WindowStyle Hidden",
        representation_type=RepresentationType.ORDERED_PHRASE,
        constituent_tokens=["-WindowStyle", "Hidden"],
        bound_requirement_ids=["REQ_ACT1"],
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    res = verify_and_compile_mech01_offline(
        case_id="SYN-IMP01-TWO-ACT",
        title="Two Actions",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        reference_records=refs,
        mech01_reqs=[req1, req2],
        candidates=[c1],
        selected_candidate_ids=["c_win"],
    )
    assert res["status"] == "ABSTAINED_OR_REJECTED"
    assert any("REQ_ACT2" in b for b in res["blocking_reasons"])


def test_imp02_bound_qualifier_pair_not_weakened_to_ordered_phrase():
    assert (
        evaluate_representation_compatibility(
            required_type=RepresentationType.BOUND_QUALIFIER_PAIR,
            candidate_type=RepresentationType.ORDERED_PHRASE,
        )
        == CompatibilityLevel.CONSERVATIVE_APPROXIMATION
    )
    obs = _obs_ps()
    refs = _refs_ps()
    req_bound = Mech01RequirementNode(
        requirement_id="REQ_BOUND",
        source_clause_id="SC-01",
        role="ACTION",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.BOUND_QUALIFIER_PAIR,
        semantic_target_field="CommandLine",
        source_span="-WindowStyle Hidden",
        expected_tokens=["-WindowStyle", "Hidden"],
        expected_phrase="-WindowStyle Hidden",
        observation_bindings=["OBS-01"],
    )
    cand_ord = CompositeCandidateRecord(
        candidate_id="c_ord",
        field="CommandLine",
        operator="contains",
        value="-WindowStyle Hidden",
        representation_type=RepresentationType.ORDERED_PHRASE,
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    res = verify_and_compile_mech01_offline(
        case_id="SYN-IMP02-BOUND",
        title="Bound Qualifier",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        reference_records=refs,
        mech01_reqs=[req_bound],
        candidates=[cand_ord],
        selected_candidate_ids=["c_ord"],
    )
    assert res["status"] == "ABSTAINED_OR_REJECTED"
    assert any("CONSERVATIVE_APPROXIMATION" in b for b in res["blocking_reasons"])


def test_imp03_multi_behavior_inventory_and_observation_specific_linkage():
    t_dict = {
        "case_id": "SYN-IMP03",
        "title": "Multi-clause",
        "description": "Executed powershell.exe -WindowStyle Hidden; Executed certutil.exe -decode payload.b64",
    }
    obs = [
        {"evidence_id": "OBS-01", "normalized_fields": {"Image": "powershell.exe", "CommandLine": "powershell.exe -WindowStyle Hidden"}, "source_kind": "STRUCTURED_TELEMETRY", "origin": "ST1_RAW_TELEMETRY"},
        {"evidence_id": "OBS-02", "normalized_fields": {"Image": "cmd.exe", "CommandLine": "cmd.exe /c whoami"}, "source_kind": "STRUCTURED_TELEMETRY", "origin": "ST1_RAW_TELEMETRY"},
    ]
    inv = build_source_clause_inventory(ticket_dict=t_dict, observed_records=obs)
    assert len(inv.clauses) == 2
    assert inv.clauses[0].observation_ids == ["OBS-01"]
    assert inv.clauses[1].observation_ids == []
    assert inv.clauses[1].authorization_status == "UNBOUND"
    assert inv.inventory_completeness_status == "INCOMPLETE_OR_AMBIGUOUS"


def test_imp04_unauthorized_narrative_fabricated_ref_and_bad_defaults_rejected():
    # Missing provenance -> rejected
    obs_no_prov = [{"evidence_id": "OBS-NP", "normalized_fields": {"Image": "powershell.exe"}}]
    refs = [{"evidence_id": "R01", "canonical_text": "powershell.exe"}]
    req = Mech01RequirementNode(
        requirement_id="REQ_A",
        source_clause_id="SC-01",
        role="ACTOR",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ATOMIC_PREDICATE,
        semantic_target_field="Image",
        source_span="powershell.exe",
        expected_tokens=["powershell.exe"],
        observation_bindings=["OBS-NP"],
    )
    cand = CompositeCandidateRecord(
        candidate_id="c_np",
        field="Image",
        operator="endswith",
        value="powershell.exe",
        representation_type=RepresentationType.ATOMIC_PREDICATE,
        authorized_observation_ids=["OBS-NP"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    res_np = verify_and_compile_mech01_offline(
        case_id="SYN-NP", title="No Prov", logsource_category="process_creation", platform="windows",
        observed_records=obs_no_prov, reference_records=refs, mech01_reqs=[req], candidates=[cand], selected_candidate_ids=["c_np"],
    )
    assert res_np["status"] == "ABSTAINED_OR_REJECTED"

    # Fabricated reference ID rejected even when evidence_supported=True
    obs_ok = _obs_ps()
    cand_fab = cand.model_copy(update={"authorized_observation_ids": ["OBS-01"], "supporting_reference_ids": ["R_FAKE"], "evidence_supported": True})
    req_ok = req.model_copy(update={"observation_bindings": ["OBS-01"]})
    res_fab = verify_and_compile_mech01_offline(
        case_id="SYN-FAB", title="Fab Ref", logsource_category="process_creation", platform="windows",
        observed_records=obs_ok, reference_records=refs, mech01_reqs=[req_ok], candidates=[cand_fab], selected_candidate_ids=["c_np"],
    )
    assert res_fab["status"] == "ABSTAINED_OR_REJECTED"
    assert any("INVALID_OR_MISSING_REFERENCE_ID" in b for b in res_fab["blocking_reasons"])

    # Unknown platform rejected
    res_plat = verify_and_compile_mech01_offline(
        case_id="SYN-PLAT", title="Unknown Plat", logsource_category="process_creation", platform="unknown",
        observed_records=obs_ok, reference_records=refs, mech01_reqs=[req_ok], candidates=[cand.model_copy(update={"authorized_observation_ids": ["OBS-01"]})], selected_candidate_ids=["c_np"],
    )
    assert res_plat["status"] == "ABSTAINED_OR_REJECTED"
    assert "UNKNOWN_OR_MISSING_PLATFORM" in res_plat["blocking_reasons"]


def test_imp05_per_branch_verification_rejects_weak_second_branch():
    obs = _obs_ps()
    refs = _refs_ps()
    req_act = Mech01RequirementNode(
        requirement_id="REQ_ACT",
        source_clause_id="SC-01",
        role="ACTION",
        modality=Modality.GLOBAL_REQUIRED,
        core_vs_optional_tier=CoreTier.CORE_MANDATORY,
        required_representation_type=RepresentationType.ORDERED_PHRASE,
        semantic_target_field="CommandLine",
        source_span="-WindowStyle Hidden",
        expected_tokens=["-WindowStyle", "Hidden"],
        expected_phrase="-WindowStyle Hidden",
        observation_bindings=["OBS-01"],
    )
    c_strong = CompositeCandidateRecord(
        candidate_id="c_strong",
        field="CommandLine",
        operator="contains",
        value="-WindowStyle Hidden",
        representation_type=RepresentationType.ORDERED_PHRASE,
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    c_weak = CompositeCandidateRecord(
        candidate_id="c_weak",
        field="CommandLine",
        operator="contains",
        value="-WindowStyle",
        representation_type=RepresentationType.ATOMIC_PREDICATE,
        authorized_observation_ids=["OBS-01"],
        supporting_reference_ids=["R01"],
        evidence_supported=True,
    )
    # Branch 0 has c_strong, Branch 1 only has c_weak -> MUST REJECT!
    res = verify_and_compile_mech01_offline(
        case_id="SYN-BR-WEAK",
        title="Weak Branch",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        reference_records=refs,
        mech01_reqs=[req_act],
        candidates=[c_strong, c_weak],
        selected_candidate_ids=["c_strong", "c_weak"],
        branch_groups=[["c_strong"], ["c_weak"]],
    )
    assert res["status"] == "ABSTAINED_OR_REJECTED"
    assert any("branches=[1]" in b for b in res["blocking_reasons"])


def test_positive_e2e_r1_compiles_and_discriminates():
    obs = _obs_ps()
    refs = _refs_ps()
    t_dict = {"case_id": "SYN-R1-POS", "title": "PowerShell Hidden Window", "description": "powershell.exe -WindowStyle Hidden", "platform": "windows", "logsource_category": "process_creation"}
    gsel = build_gsel_v2_behavioral_bundle(logsource_category="process_creation", detection_objective="PowerShell Hidden Window", observed_records=obs, reference_records=refs)
    _, reqs = extract_mech01_requirements(ticket_dict=t_dict, observed_records=obs, reference_records=refs, gsel_bundle=gsel)
    cands = synthesize_mech01_composite_candidates(observed_records=obs, reference_records=refs, gsel_bundle=gsel, mech01_reqs=reqs)

    img_c = [c for c in cands if c.field == "Image"][0].candidate_id
    ord_c = [c for c in cands if c.representation_type == RepresentationType.ORDERED_PHRASE][0].candidate_id
    res = verify_and_compile_mech01_offline(
        case_id="SYN-R1-POS",
        title="PowerShell Hidden Window",
        logsource_category="process_creation",
        platform="windows",
        observed_records=obs,
        reference_records=refs,
        mech01_reqs=reqs,
        candidates=cands,
        selected_candidate_ids=[img_c, ord_c],
    )
    assert res["status"] == "COMPILED"
    assert res["validation_status"] == "PASS"
    assert "DETERMINISTIC_SIGMA_COMPILER" in res["executed_contracts"]

    spec = res["detection_spec"]
    preds = [
        ExecutablePredicate(selection_id=s["selection_id"], field=s["field"], operator=PredicateOperator(s["operator"]), expected_value=s["value"], evidence_ids=list(s["evidence_ids"]))
        for s in spec["selection_conditions"]
    ]
    exec_rule = ExecutableRule(
        rule_id="r1-pos", case_id="SYN-R1-POS", title=spec["title"], logsource=spec["log_source"], predicates=preds,
        condition=ExecutableCondition(condition_raw=spec["condition"], ast_node=parse_condition(spec["condition"]), required_selection_ids=[p.selection_id for p in preds]),
    )
    assert evaluate_event_tristate(exec_rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoP -WindowStyle Hidden"}).status == "MATCH"
    assert evaluate_event_tristate(exec_rule, {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -WindowStyle Normal -File Hidden.ps1"}).status == "NO_MATCH"


def test_r1_protected_e2_artifacts_unchanged():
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
