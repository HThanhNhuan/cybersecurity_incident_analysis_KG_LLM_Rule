"""Task 03I-A P15-R: Constraint-Aware Requirement Closure & Compatibility Representation.

Fixes all Task 03H-D POC defects:
- Non-self companion satisfaction (a candidate cannot satisfy its own requirement).
- Recursive/mutual requirement closure (companion candidates' own requirements must also be satisfied).
- Unknown verification requirements are rejected fail-closed (never silently ignored).
- Joint satisfiability within the same (observed_source_ref, logsource_category).
- Explicit 6-level distinction: local_role_availability, candidate_compatibility,
  requirement_closure, structural_feasibility, complete_c0_feasibility, semantic_sufficiency.
- Never exposes offline witnesses as recommended LLM answers.
"""

from __future__ import annotations

from itertools import combinations
from typing import Any, Dict, List, Set

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.services.task03g_evaluator import KNOWN_VERIFICATION_REQUIREMENTS, verify_task03g_c0

TASK03I_CONSTRAINT_VERSION = "task03i_constraint_closure_v1"
_COMMAND_OR_TARGET_FIELDS = {"commandline", "targetobject", "targetfilename", "queryname", "destinationip"}

OPERATOR_CASE_SEMANTICS = {
    "contains": "CASE_INSENSITIVE_WINDOWS_STRING",
    "equals": "CASE_INSENSITIVE_WINDOWS_STRING",
    "startswith": "CASE_INSENSITIVE_WINDOWS_STRING",
    "endswith": "CASE_INSENSITIVE_WINDOWS_STRING",
    "re": "CASE_SENSITIVE_REGEX_UNLESS_INLINE_FLAG",
}


def _requirements_satisfied_by_subset(subset: List[Any]) -> Dict[str, Any]:
    """Check mutual requirement closure for a subset of candidates in one observation & logsource."""
    if not subset:
        return {"closed": False, "unknown_requirements": [], "unsatisfied": ["EMPTY_SUBSET"]}

    obs_refs = {h.observed_source_ref for h in subset}
    ls_cats = {h.logsource_category for h in subset}
    if len(obs_refs) != 1 or len(ls_cats) != 1:
        return {"closed": False, "unknown_requirements": [], "unsatisfied": ["CROSS_OBSERVATION_OR_LOGSOURCE"]}

    unknown_reqs: Set[str] = set()
    unsatisfied: List[str] = []

    for idx, h in enumerate(subset):
        reqs = list(getattr(h, "verification_requirements", None) or [])
        for r in reqs:
            if r not in KNOWN_VERIFICATION_REQUIREMENTS:
                unknown_reqs.add(r)
                continue
            # Strictly exclude self (j != idx) when checking companion satisfaction
            companions = [subset[j] for j in range(len(subset)) if j != idx]
            comp_fields = {c.field.lower() for c in companions}
            if r == "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" and "image" not in comp_fields:
                unsatisfied.append(f"{h.candidate_id}:{r}")
            elif r == "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" and not (comp_fields & _COMMAND_OR_TARGET_FIELDS):
                unsatisfied.append(f"{h.candidate_id}:{r}")

    return {
        "closed": len(unknown_reqs) == 0 and len(unsatisfied) == 0,
        "unknown_requirements": sorted(unknown_reqs),
        "unsatisfied": sorted(set(unsatisfied)),
    }


def analyze_constraint_closure(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    max_closure_size: int = 3,
) -> Dict[str, Any]:
    """Evaluate 6-level constraint closure and compatibility without exposing witness answers."""
    id_to_alias = alias_maps.get("candidate_id_to_alias") or {}
    ls_cat = str(ticket.get("logsource_category") or gsel_bundle.logsource_category or "")

    # Group candidates strictly by (observed_source_ref, logsource_category) matching ticket logsource
    by_obs: Dict[str, List[Any]] = {}
    rejected_unknown_req_cands: List[str] = []
    rejected_logsource_cands: List[str] = []

    for h in gsel_bundle.behavioral_hypotheses:
        if h.logsource_category != ls_cat:
            rejected_logsource_cands.append(h.candidate_id)
            continue
        unknown = sorted(set(h.verification_requirements or []) - KNOWN_VERIFICATION_REQUIREMENTS)
        if unknown:
            rejected_unknown_req_cands.append(h.candidate_id)
        by_obs.setdefault(h.observed_source_ref, []).append(h)

    observation_reports: List[Dict[str, Any]] = []
    any_local_role = False
    any_compatible_pair = False
    any_req_closure = False
    any_structural = False
    any_complete_c0 = False

    for obs_id, cands in sorted(by_obs.items()):
        # 1. Local role availability (non-self)
        has_img = any(h.field.lower() == "image" for h in cands)
        has_cmd_tgt = any(h.field.lower() in _COMMAND_OR_TARGET_FIELDS for h in cands)
        if has_img or has_cmd_tgt:
            any_local_role = True

        # 2. Candidate-level compatibility (mutual check with non-self candidates in same obs)
        cand_compat: List[Dict[str, Any]] = []
        for idx, h in enumerate(cands):
            reqs = list(h.verification_requirements or [])
            unknown = sorted(set(reqs) - KNOWN_VERIFICATION_REQUIREMENTS)
            companions = [cands[j] for j in range(len(cands)) if j != idx]
            valid_partner_aliases: List[str] = []
            for comp in companions:
                pair_check = _requirements_satisfied_by_subset([h, comp])
                if pair_check["closed"]:
                    al = id_to_alias.get(comp.candidate_id, comp.candidate_id)
                    valid_partner_aliases.append(al)
            if valid_partner_aliases:
                any_compatible_pair = True
            cand_compat.append({
                "alias": id_to_alias.get(h.candidate_id, h.candidate_id),
                "candidate_id": h.candidate_id,
                "field": h.field,
                "operator": h.operator,
                "operator_case_semantics": OPERATOR_CASE_SEMANTICS.get(h.operator.lower(), "EXACT"),
                "unknown_requirements": unknown,
                "mutually_compatible_partner_aliases": sorted(set(valid_partner_aliases)),
                "has_mutually_compatible_partner": len(valid_partner_aliases) > 0,
            })

        # 3 & 4 & 5. Bounded requirement closure + structural + independent C0 verification
        obs_closure = False
        obs_structural = False
        obs_c0 = False
        for r in range(1, min(max_closure_size, len(cands)) + 1):
            for comb in combinations(cands, r):
                cl = _requirements_satisfied_by_subset(list(comb))
                if not cl["closed"]:
                    continue
                obs_closure = True
                any_req_closure = True
                cids = [x.candidate_id for x in comb]
                mat = materialize_gsel_v2_candidates(
                    ticket_id=ticket["case_id"],
                    evidence_bundle_id=f"p15r_{ticket['case_id']}",
                    title=ticket["title"],
                    detection_objective=ticket["description"],
                    logsource_category=ls_cat,
                    selected_candidate_ids=cids,
                    condition=" and ".join(cids),
                    gsel_bundle=gsel_bundle,
                )
                if mat["status"] == "MATERIALIZED" and mat.get("spec_dict"):
                    c0 = verify_task03g_c0(ticket=ticket, spec_dict=mat["spec_dict"], gsel_bundle=gsel_bundle)
                    if c0.get("branch_support"):
                        obs_structural = True
                        any_structural = True
                    if c0.get("c0_accepted"):
                        obs_c0 = True
                        any_complete_c0 = True
                        break
            if obs_c0:
                break

        observation_reports.append({
            "observation_id": obs_id,
            "local_role_availability": {"has_image": has_img, "has_command_or_target": has_cmd_tgt},
            "requirement_closure_feasible": obs_closure,
            "structural_feasible": obs_structural,
            "complete_c0_feasible": obs_c0,
            "candidates": cand_compat,
        })

    return {
        "module_version": TASK03I_CONSTRAINT_VERSION,
        "case_id": ticket["case_id"],
        "logsource_category": ls_cat,
        "local_role_availability": any_local_role,
        "candidate_compatibility": any_compatible_pair,
        "requirement_closure": any_req_closure,
        "structural_feasibility": any_structural,
        "complete_c0_feasibility": any_complete_c0,
        "semantic_sufficiency": "NOT_ESTABLISHED_BY_STRUCTURE",
        "rejected_unknown_requirement_candidates": rejected_unknown_req_cands,
        "rejected_logsource_candidates": rejected_logsource_cands,
        "observation_reports": observation_reports,
        "operator_case_semantics": OPERATOR_CASE_SEMANTICS,
    }
