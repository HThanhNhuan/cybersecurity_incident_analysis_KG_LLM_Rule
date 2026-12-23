"""Task 03J-D: Isolated Offline Diagnostic Re-Verification for Task 03J-C Rejected Cells.

Zero LLM inference. Does not modify frozen Task 03J-C artifacts, weaken C0,
introduce new predicates, or alter DNF/Boolean semantics. Resolves ONLY:
1. Observation-aware selection_id mapping (preventing multi-observation overwrite).
2. Explicit empty candidate_aliases: [] for requirements declared in unsupported_or_unresolved_requirements.
3. Exposed 1-based reference_guidance rank IDs ("1".."K") alongside evidence_id.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.detection_spec.gsel_v2 import GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.task03g_evaluator import _build_val_ctx, canonicalize_task03g_spec, verify_task03g_c0
from backend.services.task03j_a_brgdg import (
    TASK03J_A_VERSION,
    BehavioralRequirementBundle,
    BrgdgSelectionDecision,
    _ACTION_FIELDS,
    _TARGET_FIELDS,
    _token_boundary_in_text,
)
from scripts.run_task03j_final_benchmark import validate_and_resolve_task03j_decision


def diagnostic_reverify_task03j_cell(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    req_bundle: BehavioralRequirementBundle,
    req_mapping: Dict[str, Any],
    decision_content_str: str,
) -> Dict[str, Any]:
    """Offline diagnostic re-verification preserving original selections, C0, and requirements."""
    dec = validate_and_resolve_task03j_decision(content_str=decision_content_str, alias_maps=alias_maps)
    if not dec["ok"]:
        return {"recoverable": False, "status": dec["failure_category"], "violations": dec["errors"]}

    parsed: BrgdgSelectionDecision = dec["parsed"]
    if parsed.abstain:
        return {"recoverable": False, "status": "ABSTAINED", "violations": []}

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03jd_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ticket["logsource_category"],
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gsel_bundle,
    )
    if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
        return {"recoverable": False, "status": "MATERIALIZATION_FAILED", "violations": mat.get("errors") or []}

    spec_dict = mat["spec_dict"]
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_res.get("c0_accepted"):
        return {"recoverable": False, "status": "C0_REJECTED", "violations": [str(v) for v in (c0_res.get("c0_violations") or [])]}

    auth_aliases = set((alias_maps.get("candidate_alias_to_id") or {}).keys())
    sel_conds = list(spec_dict.get("selection_conditions") or [])
    cond_str = str(spec_dict.get("condition") or "")
    dnf_branches = _ast_to_dnf(parse_condition(cond_str)) if cond_str else []

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    alias_to_cid = dict(alias_maps.get("candidate_alias_to_id") or {})

    # Observation-aware mapping: match (field, operator, value, observed_source_ref) so multi-obs aliases never collide
    alias_to_sel: Dict[str, str] = {}
    for al, cid in alias_to_cid.items():
        h = cand_by_id.get(cid)
        if not h:
            continue
        for sc in sel_conds:
            sc_sid = str(sc.get("selection_id") or "")
            sc_eids = {str(x) for x in (sc.get("evidence_ids") or [])}
            if (
                sc_sid == cid
                or (
                    str(sc.get("field") or "") == h.field
                    and str(sc.get("operator") or "") == h.operator
                    and str(sc.get("value") or "").lower() == h.value.lower()
                    and str(h.observed_source_ref or "") in sc_eids
                )
            ):
                alias_to_sel[al] = sc_sid
                break

    violations: List[str] = []
    if any(a not in alias_to_sel for a in parsed.selected_aliases):
        violations.append("EXTRANEOUS_OR_UNMATERIALIZED_SELECTED_ALIASES")
    if {alias_to_sel[a] for a in parsed.selected_aliases if a in alias_to_sel} != {str(sc.get("selection_id") or "") for sc in sel_conds}:
        violations.append("SELECTED_MATERIALIZED_PREDICATE_MISMATCH")

    # Authorized refs include evidence_id AND exposed 1-based rank strings ("1".."K")
    auth_obs_ids = {str(o.get("evidence_id") or "") for o in fus["observed_facts"]}
    auth_ref_ids = {str(r.get("evidence_id") or "") for r in fus["reference_guidance"]}
    auth_ref_ranks = {str(r.get("rank")) for r in fus["reference_guidance"] if r.get("rank") is not None}
    auth_ref_all = auth_ref_ids | auth_ref_ranks
    ticket_text_low = f"{ticket.get('title') or ''} {ticket.get('description') or ''}".lower()

    model_req_by_id: Dict[str, Dict[str, Any]] = {}
    for ir in parsed.identified_requirements:
        ird = ir.model_dump()
        if not ird["source_span"].strip() or ird["source_span"].lower() not in ticket_text_low:
            violations.append(f"INVALID_MODEL_REQUIREMENT_SOURCE_SPAN:{ird['requirement_id']}")
            continue
        if any(oid not in auth_obs_ids for oid in ird["observed_refs"]):
            violations.append(f"INVALID_MODEL_OBSERVATION_ID:{ird['requirement_id']}")
            continue
        if any(rfid not in auth_ref_all for rfid in ird["reference_ids"]):
            violations.append(f"INVALID_MODEL_REFERENCE_ID:{ird['requirement_id']}")
            continue
        model_req_by_id[ird["requirement_id"]] = ird

    model_mapped_allowed: Dict[str, Set[str]] = {}
    for mpd in parsed.requirement_to_candidate_mappings:
        rid = mpd.requirement_id
        if rid not in model_req_by_id and rid not in {r.requirement_id for r in req_bundle.requirements}:
            violations.append(f"INVALID_MODEL_MAPPING_REQUIREMENT_ID:{rid}")
            continue
        if any(a not in auth_aliases for a in mpd.candidate_aliases):
            violations.append(f"UNAUTHORIZED_MODEL_MAPPING_ALIAS:{rid}:{mpd.candidate_aliases}")
            continue
        if rid in model_req_by_id:
            ird = model_req_by_id[rid]
            span_low = ird["source_span"].lower().strip("\\")
            role = ird["role"]
            obs_set = set(ird["observed_refs"])
            verified_als: Set[str] = set()
            for al in mpd.candidate_aliases:
                h = cand_by_id.get(alias_to_cid.get(al, ""))
                if not h:
                    continue
                fld = h.field.lower()
                role_ok = (
                    (role == "ACTOR" and fld == "image")
                    or (role == "TARGET" and fld in _TARGET_FIELDS)
                    or (role == "ACTION" and fld in _ACTION_FIELDS)
                    or (role == "CONTEXT" and (fld == "parentimage" or fld in _TARGET_FIELDS))
                )
                tok_ok = _token_boundary_in_text(span_low, h.value.lower()) or h.value.lower().strip("\\") == span_low
                obs_ok = (not obs_set) or (str(h.observed_source_ref or "") in obs_set)
                if role_ok and tok_ok and obs_ok:
                    verified_als.add(al)
            model_mapped_allowed[rid] = verified_als

    for ga in parsed.global_required_claims:
        if ga not in parsed.selected_aliases or ga not in alias_to_sel or any(alias_to_sel[ga] not in br for br in dnf_branches):
            violations.append(f"DECLARED_GLOBAL_CLAIM_OMITTED_IN_BRANCH:{ga}")

    for bl in parsed.branch_local_required_claims:
        if bl.alias not in parsed.selected_aliases or bl.alias not in alias_to_sel or bl.branch_index < 0 or bl.branch_index >= len(dnf_branches) or alias_to_sel[bl.alias] not in dnf_branches[bl.branch_index]:
            violations.append(f"BRANCH_LOCAL_CLAIM_WRONG_BRANCH:{bl.alias}@branch_{bl.branch_index}")

    valid_req_ids = {r.requirement_id for r in req_bundle.requirements} | set(model_req_by_id.keys())
    map_by_rid = {m["requirement_id"]: m for m in req_mapping["mappings"]}
    unsup_set = set(parsed.unsupported_or_unresolved_requirements)
    for rc in parsed.requirement_coverage_claims:
        if rc.requirement_id not in valid_req_ids:
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ID:{rc.requirement_id}")
            continue
        if not rc.candidate_aliases:
            if rc.requirement_id in unsup_set:
                continue
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ALIASES:{rc.requirement_id}:[]")
            continue
        if any(a not in parsed.selected_aliases or a not in alias_to_sel for a in rc.candidate_aliases):
            violations.append(f"INVALID_REQUIREMENT_COVERAGE_ALIASES:{rc.requirement_id}:{rc.candidate_aliases}")
            continue
        allowed = {mc["alias"] for mc in (map_by_rid.get(rc.requirement_id) or {}).get("matched_candidates") or []} | model_mapped_allowed.get(rc.requirement_id, set())
        if not set(rc.candidate_aliases).issubset(allowed):
            violations.append(f"REQUIREMENT_COVERAGE_SEMANTIC_MISMATCH:{rc.requirement_id}:{rc.candidate_aliases}")

    obj_audit = audit_objective_predicate_consistency(
        detection_objective=parsed.detection_objective,
        selection_conditions=sel_conds,
        condition=cond_str,
        structured_claims=None,
    )
    if obj_audit.get("unsupported_required_claims") or obj_audit.get("partial_branch_claims"):
        violations.append(f"OBJECTIVE_OVERCLAIM:{obj_audit.get('unsupported_required_claims') or obj_audit.get('partial_branch_claims')}")

    for req in req_bundle.requirements:
        mp = map_by_rid.get(req.requirement_id) or {}
        req_sels = {alias_to_sel[mc["alias"]] for mc in (mp.get("matched_candidates") or []) if mc["alias"] in alias_to_sel}
        if req.modality == "GLOBAL_REQUIRED":
            if not req_sels:
                violations.append(f"MISSING_GLOBAL_REQUIREMENT:{req.requirement_id}:{req.source_text_span}")
            elif any(not (set(br) & req_sels) for br in dnf_branches):
                violations.append(f"GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH:{req.requirement_id}:{req.source_text_span}")

    if violations:
        return {"recoverable": False, "status": "DIAGNOSTIC_REJECTED", "violations": violations}

    val_ctx = _build_val_ctx(ticket, fus, "task03jd")
    canon_res = canonicalize_task03g_spec(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle, validator_context=val_ctx)
    final_spec = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec:
        return {"recoverable": False, "status": "CANONICALIZATION_FAILED", "violations": [canon_res.get("status", "FAILED")]}

    comp_res = DeterministicSigmaCompiler().compile(DetectionSpecification.model_validate(final_spec), val_ctx)
    if comp_res.status != SigmaCompilationStatus.COMPILED or not comp_res.yaml_rule:
        return {"recoverable": False, "status": "SIGMA_COMPILATION_FAILED", "violations": [e.message for e in comp_res.errors]}
    pysig = PySigmaAdapter().analyze_yaml(comp_res.yaml_rule)
    if pysig.errors:
        return {"recoverable": False, "status": "PYSIGMA_FAILED", "violations": list(pysig.errors)}

    return {
        "recoverable": True,
        "status": "OFFLINE_DIAGNOSTIC_RECOVERABLE",
        "violations": [],
        "final_spec_dict": final_spec,
        "sigma_yaml": comp_res.yaml_rule,
    }
