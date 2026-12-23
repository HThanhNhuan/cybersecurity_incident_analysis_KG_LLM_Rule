"""Task 05A.1 Final Correctness Patch (P70-P73) — task05_behavior_preserving_v1_2.

Additive, isolated module preserving all frozen E2, Task 04A-04B, Task 05A,
Task 05A.1 v1.1, and legacy C0 artifacts completely unmodified.
Zero LLM inference. Zero benchmark-specific rules or case IDs.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

import yaml

from backend.detection_spec.detection_spec_models import DetectionSpecification
from backend.detection_spec.gsel_v2 import ALLOWED_LOGSOURCE_FIELDS, GselV2GroundingBundle
from backend.detection_spec.task01_semantic_refinement import _canonical_predicate_key
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf, parse_condition
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter
from backend.services.task03g_evaluator import _build_val_ctx, verify_task03g_c0
from backend.services.task03j_e_brgdg import extract_behavioral_requirements_v2
from backend.services.task05a_bpegdg import evaluate_operator_semantics_p60
from backend.services.task05a1_bpegdg import (
    ROLE_ALLOWED_FIELDS,
    AlternativeGroupV31,
    BehavioralRepresentationV31,
    BranchWitnessV31,
    CandidateV31,
    TypedClaimMappingV31,
    TypedClaimV31,
    admit_evidence_grounded_candidates_v31,
    extract_typed_behavioral_claims_v31,
    verify_branch_satisfiability_p66,
)

TASK05A1_FINAL_VERSION = "task05_behavior_preserving_v1_2"


def verify_task05_c0_v41(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    rep: BehavioralRepresentationV31,
    candidates: List[CandidateV31],
    observed_facts: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """P70: Strict specification-to-candidate & condition-to-selection C0-V4.1 verifier."""
    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "").strip()
    allowed_fields = ALLOWED_LOGSOURCE_FIELDS.get(ls_cat, set())
    obs_by_id = {str(o.get("evidence_id") or ""): o for o in observed_facts if o.get("evidence_id")}
    ref_ids = {str(r.get("evidence_id") or "") for r in reference_records if r.get("evidence_id")}
    claim_by_id = {c.claim_id: c for c in rep.claims}

    violations: List[str] = []

    # 1. Enforce unique candidate IDs
    cand_by_id: Dict[str, CandidateV31] = {}
    for c in candidates:
        if c.candidate_id in cand_by_id:
            violations.append(f"DUPLICATE_CANDIDATE_ID:{c.candidate_id}")
        else:
            cand_by_id[c.candidate_id] = c

    # 2. Enforce unique selection IDs & exact specification-to-candidate equality
    sel_by_id: Dict[str, Dict[str, Any]] = {}
    for sel in (spec_dict.get("selection_conditions") or []):
        sid = str(sel.get("selection_id") or "")
        if not sid:
            violations.append("EMPTY_SELECTION_ID")
            continue
        if sid in sel_by_id:
            violations.append(f"DUPLICATE_SELECTION_ID:{sid}")
            continue
        sel_by_id[sid] = sel

        cand = cand_by_id.get(sid)
        if cand is None:
            violations.append(f"UNKNOWN_CANDIDATE:{sid}")
            continue
        if not cand.admitted or cand.provenance_class in ("REFERENCE_GUIDANCE_SUPPORTED", "UNRESOLVED_OR_UNSUPPORTED"):
            violations.append(f"UNSUPPORTED_PROVENANCE_ADMISSION:{sid}:{cand.provenance_class}")
            continue

        # Spec-to-candidate field, operator, value, logsource equality
        s_fld = str(sel.get("field") or "")
        s_op = str(sel.get("operator") or "").lower()
        s_val = str(sel.get("value") or "")
        if cand.logsource_category != ls_cat or s_fld != cand.field or s_op != cand.operator or s_val.lower() != cand.value.lower():
            violations.append(f"SPEC_CANDIDATE_MISMATCH:{sid}")
            continue
        if s_fld not in allowed_fields:
            violations.append(f"DISALLOWED_FIELD:{sid}:{s_fld}")
            continue

        # Spec evidence_ids verification
        s_eids = [str(e) for e in (sel.get("evidence_ids") or []) if e]
        expected_eids = {e for e in (cand.observed_source_ref, cand.reference_knowledge_id) if e}
        if not s_eids or any(e not in expected_eids for e in s_eids):
            violations.append(f"FABRICATED_SPEC_EVIDENCE_ID:{sid}:{s_eids}")
            continue
        if not cand.observed_source_ref or cand.observed_source_ref not in s_eids or cand.observed_source_ref not in obs_by_id:
            violations.append(f"MISSING_OR_INVALID_OBSERVED_REF:{sid}:{cand.observed_source_ref}")
            continue

        obs_nf = obs_by_id[cand.observed_source_ref].get("normalized_fields") or {}
        if s_fld not in obs_nf:
            violations.append(f"OBSERVED_FIELD_ABSENT:{sid}:{s_fld}")
            continue
        obs_val = str(obs_nf[s_fld])
        if not evaluate_operator_semantics_p60(observed_value=obs_val, operator=s_op, expected_value=s_val):
            violations.append(f"OPERATOR_SEMANTICS_FAILED:{sid}:{s_op}:{s_val}")
            continue

        # Independent claim support check (role, field, obs, token)
        consistent_claims = []
        for cid in cand.claim_ids:
            cl = claim_by_id.get(cid)
            if not cl or cl.requirement_type in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM"):
                continue
            allowed_for_role = ROLE_ALLOWED_FIELDS.get(cl.requirement_type, set())
            if s_fld not in allowed_for_role:
                continue
            if cl.normalized_field and cl.normalized_field != s_fld:
                continue
            if cl.authorized_evidence_id and cl.authorized_evidence_id != cand.observed_source_ref:
                continue
            if cl.source_span.lower() not in s_val.lower():
                continue
            consistent_claims.append(cid)
        if not consistent_claims:
            violations.append(f"UNRELATED_OR_MISSING_CLAIM_BINDING:{sid}")
            continue

        if cand.provenance_class == "JOINTLY_SUPPORTED":
            if not cand.reference_knowledge_id or cand.reference_knowledge_id not in ref_ids:
                violations.append(f"INVALID_REFERENCE_REF:{sid}:{cand.reference_knowledge_id}")

    # 3. Every condition reference must resolve to an actual verified specification selection
    cond_str = str(spec_dict.get("condition") or "").strip()
    try:
        dnf = _ast_to_dnf(parse_condition(cond_str))
    except Exception:
        dnf = []
        violations.append("INVALID_CONDITION_SYNTAX")

    for br in dnf:
        for sid in br:
            if sid not in sel_by_id:
                violations.append(f"UNKNOWN_CONDITION_SELECTION_REF:{sid}")
        bcands = [cand_by_id[s] for s in br if s in sel_by_id and s in cand_by_id]
        if len(bcands) == len(br) and bcands:
            sat, berrs = verify_branch_satisfiability_p66(branch_candidates=bcands, declared_logsource=ls_cat)
            if not sat:
                violations.extend(berrs)
            if ls_cat in ("process_creation", "registry_event", "file_event"):
                flds = {c.field for c in bcands}
                if flds <= {"Image", "ParentImage"}:
                    violations.append("EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED:IMAGE_ONLY_BRANCH")

    return {
        "verifier_version": f"{TASK05A1_FINAL_VERSION}_c0_v41",
        "c0_v41_accepted": len(violations) == 0 and len(dnf) > 0,
        "violations": sorted(set(violations)),
        "dnf_branch_count": len(dnf),
        "reference_corroboration_checked": False,
    }


def assess_task05a1_feasibility_v32(
    *,
    rep: BehavioralRepresentationV31,
    candidates: List[CandidateV31],
    mappings: List[TypedClaimMappingV31],
    observed_facts: List[Dict[str, Any]],
    max_search_branches: int = 16,
) -> Dict[str, Any]:
    """P71 & P72: Observation-consistent branching & surviving-branch coverage recomputation."""
    if not ALLOWED_LOGSOURCE_FIELDS.get(rep.logsource_category):
        return {"feasibility_status": "UNSUPPORTED_TELEMETRY", "witnesses": []}

    admitted = [c for c in candidates if c.admitted]
    cand_by_id = {c.candidate_id: c for c in admitted}
    essential = [c for c in rep.claims if c.requirement_type != "UNOBSERVABLE_INTENT"]
    if not essential or not admitted:
        return {"feasibility_status": "INSUFFICIENT_EVIDENCE", "witnesses": []}

    map_by_cid = {m.claim_id: m for m in mappings}

    # Verify mapping candidate IDs exist in admitted candidates (P72)
    invalid_mapping_refs: List[str] = []
    for m in mappings:
        for cid in m.candidate_ids:
            if cid not in cand_by_id:
                invalid_mapping_refs.append(f"{m.claim_id}:{cid}")
    if invalid_mapping_refs:
        return {
            "feasibility_status": "UNRESOLVED",
            "witnesses": [],
            "invalid_mapping_refs": invalid_mapping_refs,
        }

    global_claims = [c for c in essential if c.boolean_modality == "GLOBAL_REQUIRED"]
    branch_local_claims = [c for c in essential if c.boolean_modality == "BRANCH_LOCAL_REQUIRED"]
    unresolved_claims = [c for c in essential if c.boolean_modality == "UNRESOLVED"]

    global_cids: List[str] = []
    missing_global: List[str] = []
    for gc in global_claims:
        m = map_by_cid.get(gc.claim_id)
        if m and m.candidate_ids:
            if m.candidate_ids[0] not in global_cids:
                global_cids.append(m.candidate_ids[0])
        else:
            missing_global.append(gc.claim_id)

    # Group branch-local claims by observation identity (P71)
    bl_by_obs: Dict[str, List[Tuple[str, str]]] = {}
    missing_bl_by_obs: Dict[str, List[str]] = {}
    for bl in branch_local_claims:
        ev = bl.authorized_evidence_id or "OBS_UNKNOWN"
        m = map_by_cid.get(bl.claim_id)
        if m and m.candidate_ids:
            bl_by_obs.setdefault(ev, []).append((bl.claim_id, m.candidate_ids[0]))
        else:
            missing_bl_by_obs.setdefault(ev, []).append(bl.claim_id)

    # Group alternative members by observation identity so unrelated observations are never cross-multiplied (P71)
    claim_by_id = {c.claim_id: c for c in rep.claims}
    obs_ids_order = [str(o.get("evidence_id") or "") for o in observed_facts if o.get("evidence_id")]
    if not obs_ids_order:
        obs_ids_order = sorted({c.observed_source_ref for c in admitted if c.observed_source_ref})

    raw_branches: List[Tuple[str, List[str], List[str], List[str]]] = []
    if rep.alternative_groups or bl_by_obs or len(obs_ids_order) > 1:
        # Build per-observation consistent branches
        for ev_id in (obs_ids_order or ["OBS_DEFAULT"]):
            bcids = list(global_cids)
            alt_mids: List[str] = []
            bl_mids: List[str] = []

            # Pick alternative members belonging to THIS observation
            for gid, grp in rep.alternative_groups.items():
                obs_members = [
                    mid for mid in grp.member_claim_ids
                    if (claim_by_id[mid].authorized_evidence_id in (None, ev_id))
                    and map_by_cid.get(mid)
                    and map_by_cid[mid].candidate_ids
                ]
                for mid in obs_members:
                    cid = map_by_cid[mid].candidate_ids[0]
                    if cand_by_id[cid].observed_source_ref in (None, ev_id):
                        alt_mids.append(mid)
                        if cid not in bcids:
                            bcids.append(cid)

            for bl_mid, bl_cid in bl_by_obs.get(ev_id, []):
                bl_mids.append(bl_mid)
                if bl_cid not in bcids:
                    bcids.append(bl_cid)

            if bcids:
                raw_branches.append((ev_id, bcids, bl_mids, alt_mids))
    elif global_cids:
        raw_branches.append((obs_ids_order[0] if obs_ids_order else "OBS_DEFAULT", list(global_cids), [], []))

    if len(raw_branches) > max_search_branches:
        return {
            "feasibility_status": "SEARCH_LIMIT_REACHED",
            "witnesses": [],
            "total_branches": len(raw_branches),
            "max_search_branches": max_search_branches,
        }

    witnesses: List[BranchWitnessV31] = []
    infeasible_errors: List[str] = []
    for i, (ev_id, bcids, bl_mids, alt_mids) in enumerate(raw_branches, start=1):
        bcands = [cand_by_id[cid] for cid in bcids if cid in cand_by_id]
        sat, errs = verify_branch_satisfiability_p66(
            branch_candidates=bcands, declared_logsource=rep.logsource_category
        )
        if not sat:
            infeasible_errors.extend(errs)
        witnesses.append(
            BranchWitnessV31(
                branch_id=f"BR_{i:02d}",
                evidence_ids=sorted({c.observed_source_ref for c in bcands if c.observed_source_ref}),
                candidate_ids=bcids,
                global_claim_ids=[c.claim_id for c in global_claims if c.claim_id not in missing_global],
                branch_local_claim_ids=bl_mids,
                alt_member_claim_ids=alt_mids,
                satisfiable=sat,
                satisfiability_errors=errs,
            )
        )

    surviving = [w for w in witnesses if w.satisfiable]
    if not surviving:
        return {
            "feasibility_status": "LOGICALLY_INFEASIBLE",
            "witnesses": [w.model_dump() for w in witnesses],
            "satisfiability_errors": sorted(set(infeasible_errors)),
        }

    # P72: Recompute required coverage STRICTLY from surviving branches!
    surviving_alt_mids = {mid for w in surviving for mid in w.alt_member_claim_ids}
    surviving_bl_mids = {mid for w in surviving for mid in w.branch_local_claim_ids}
    missing_alt_after_filter: List[str] = []
    unresolved_alt_groups: List[str] = []

    for gid, grp in rep.alternative_groups.items():
        if grp.coverage_policy == "UNRESOLVED":
            unresolved_alt_groups.append(gid)
        elif grp.coverage_policy == "ALL_MEMBERS_REQUIRED":
            for mid in grp.member_claim_ids:
                if mid not in surviving_alt_mids:
                    missing_alt_after_filter.append(mid)
        elif grp.coverage_policy == "AT_LEAST_ONE_REQUIRED":
            if not any(mid in surviving_alt_mids for mid in grp.member_claim_ids):
                missing_alt_after_filter.extend(grp.member_claim_ids)

    missing_bl_after_filter = [c.claim_id for c in branch_local_claims if c.claim_id not in surviving_bl_mids]

    if missing_global or missing_alt_after_filter or missing_bl_after_filter or unresolved_claims or unresolved_alt_groups:
        return {
            "feasibility_status": "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
            "witnesses": [w.model_dump() for w in surviving],
            "missing_global_claims": missing_global,
            "missing_alt_members": missing_alt_after_filter,
            "missing_branch_local_claims": missing_bl_after_filter,
            "unresolved_claims": [c.claim_id for c in unresolved_claims],
            "unresolved_alt_groups": unresolved_alt_groups,
        }

    return {
        "feasibility_status": "FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE",
        "witnesses": [w.model_dump() for w in surviving],
        "missing_global_claims": [],
        "missing_alt_members": [],
        "missing_branch_local_claims": [],
        "unresolved_claims": [],
        "unresolved_alt_groups": [],
    }


def verify_task05_final_behavioral_v32(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    rep: BehavioralRepresentationV31,
    candidates: List[CandidateV31],
    observed_facts: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """P73: Independent final specification behavioral verification over condition-referenced DNF."""
    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}
    cand_by_id = {c.candidate_id: c for c in candidates if c.admitted}
    claim_by_id = {c.claim_id: c for c in rep.claims}

    try:
        dnf = _ast_to_dnf(parse_condition(str(spec_dict.get("condition") or "")))
    except Exception:
        dnf = []

    if not dnf or any(sid not in sel_by_id for br in dnf for sid in br):
        return {
            "final_behavioral_status": "BEHAVIORAL_VERIFICATION_REJECTED",
            "covered_claim_ids": [],
            "missing_essential_claims": [c.claim_id for c in rep.claims if c.requirement_type != "UNOBSERVABLE_INTENT"],
            "unresolved_essential_claims": [],
            "omitted_v2_requirements": ["INVALID_OR_UNRESOLVED_CONDITION"],
            "extraction_completeness_established": False,
        }

    def _claims_covered_by_sel(sid: str) -> Set[str]:
        sel = sel_by_id[sid]
        cand = cand_by_id.get(sid)
        if not cand:
            return set()
        s_fld = str(sel.get("field") or "")
        s_val = str(sel.get("value") or "").lower()
        hits: Set[str] = set()
        for cid in cand.claim_ids:
            cl = claim_by_id.get(cid)
            if not cl or cl.requirement_type in ("UNOBSERVABLE_INTENT", "UNSUPPORTED_CLAIM"):
                continue
            if s_fld not in ROLE_ALLOWED_FIELDS.get(cl.requirement_type, set()):
                continue
            if cl.normalized_field and cl.normalized_field != s_fld:
                continue
            if cl.authorized_evidence_id and cl.authorized_evidence_id != cand.observed_source_ref:
                continue
            if cl.source_span.lower() in s_val:
                hits.add(cid)
        return hits

    branch_covered_claims: List[Set[str]] = [
        set().union(*(_claims_covered_by_sel(sid) for sid in br))
        for br in dnf
    ]
    all_covered_claims = set().union(*branch_covered_claims) if branch_covered_claims else set()

    missing_essential: List[str] = []
    unresolved_essential: List[str] = []
    for cl in rep.claims:
        if cl.requirement_type == "UNOBSERVABLE_INTENT":
            continue
        if cl.boolean_modality == "UNRESOLVED" or cl.evidence_support_status == "UNOBSERVED_OR_UNSUPPORTED":
            unresolved_essential.append(cl.claim_id)
        elif cl.boolean_modality == "GLOBAL_REQUIRED":
            if not all(cl.claim_id in bcov for bcov in branch_covered_claims):
                missing_essential.append(cl.claim_id)
        elif cl.boolean_modality == "BRANCH_LOCAL_REQUIRED":
            if cl.claim_id not in all_covered_claims:
                missing_essential.append(cl.claim_id)

    for gid, grp in rep.alternative_groups.items():
        if grp.coverage_policy == "UNRESOLVED":
            unresolved_essential.extend(grp.member_claim_ids)
        elif grp.coverage_policy == "ALL_MEMBERS_REQUIRED":
            for mid in grp.member_claim_ids:
                if mid not in all_covered_claims and mid not in missing_essential:
                    missing_essential.append(mid)
        elif grp.coverage_policy == "AT_LEAST_ONE_REQUIRED":
            if not any(mid in all_covered_claims for mid in grp.member_claim_ids):
                missing_essential.extend(grp.member_claim_ids)

    used_sids = {sid for br in dnf for sid in br}
    v2_bundle = extract_behavioral_requirements_v2(
        ticket=ticket,
        gsel_bundle=GselV2GroundingBundle(
            logsource_category=ls_cat,
            observed_facts=observed_facts,
            reference_guidance=[],
            behavioral_hypotheses=[],
        ),
    )
    omitted_v2_reqs: List[str] = []
    used_vals_low = " ".join(str(sel_by_id[sid].get("value") or "").lower() for sid in used_sids)
    for vr in v2_bundle.requirements:
        if vr.modality == "GLOBAL_REQUIRED":
            if vr.source_text_span.lower() not in used_vals_low:
                omitted_v2_reqs.append(f"{vr.requirement_id}:{vr.source_text_span}")

    if omitted_v2_reqs:
        status = "BEHAVIORAL_VERIFICATION_REJECTED"
    elif missing_essential or unresolved_essential:
        status = "PARTIAL_REPRESENTED_CLAIM_COVERAGE"
    else:
        status = "FULL_REPRESENTED_CLAIM_COVERAGE"

    return {
        "final_behavioral_status": status,
        "covered_claim_ids": sorted(all_covered_claims),
        "missing_essential_claims": sorted(set(missing_essential)),
        "unresolved_essential_claims": sorted(set(unresolved_essential)),
        "omitted_v2_requirements": omitted_v2_reqs,
        "extraction_completeness_established": False,
    }


def reconcile_spec_and_yaml_v32(*, spec_dict: Dict[str, Any], sigma_yaml: str) -> Tuple[bool, List[str]]:
    """P73: Exact branch-level, logsource, field, operator, and value reconciliation of Sigma YAML vs spec_dict."""
    errors: List[str] = []
    parsed = yaml.safe_load(sigma_yaml) or {}
    y_ls = parsed.get("logsource") or {}
    s_ls = spec_dict.get("log_source") or {}
    if str(y_ls.get("category") or "").lower() != str(s_ls.get("category") or "").lower():
        errors.append(f"LOGSOURCE_CATEGORY_MISMATCH:spec={s_ls.get('category')}!=yaml={y_ls.get('category')}")
    if str(y_ls.get("product") or "").lower() != str(s_ls.get("product") or "windows").lower():
        errors.append(f"LOGSOURCE_PRODUCT_MISMATCH:spec={s_ls.get('product')}!=yaml={y_ls.get('product')}")

    det = parsed.get("detection") or {}
    y_cond = str(det.get("condition") or "").strip()
    s_cond = str(spec_dict.get("condition") or "").strip()
    s_sel_by_id = {str(s["selection_id"]): s for s in (spec_dict.get("selection_conditions") or [])}

    try:
        s_dnf = _ast_to_dnf(parse_condition(s_cond))
        y_dnf = _ast_to_dnf(parse_condition(y_cond))
    except Exception as exc:
        return False, [f"CONDITION_PARSE_ERROR:{exc}"]

    def _parse_yaml_sel(sid: str) -> Optional[Tuple[str, str, str]]:
        block = det.get(sid)
        if not isinstance(block, dict) or len(block) != 1:
            errors.append(f"UNSUPPORTED_YAML_SELECTION:{sid}")
            return None
        raw_k, raw_v = next(iter(block.items()))
        if isinstance(raw_v, (list, dict)):
            errors.append(f"UNSUPPORTED_YAML_VALUE_TYPE:{sid}")
            return None
        if "|" in str(raw_k):
            fld, mod = str(raw_k).split("|", 1)
            op = mod.lower().strip()
        else:
            fld, op = str(raw_k), "equals"
        if op not in ("equals", "contains", "startswith", "endswith"):
            errors.append(f"UNSUPPORTED_YAML_OPERATOR:{sid}:{op}")
            return None
        return (fld.lower().strip(), op, str(raw_v).lower())

    def _norm_spec_branch(br: Tuple[str, ...]) -> Optional[Tuple[Tuple[str, str, str], ...]]:
        items: List[Tuple[str, str, str]] = []
        for sid in br:
            s = s_sel_by_id.get(sid)
            if not s:
                errors.append(f"UNKNOWN_SPEC_CONDITION_REF:{sid}")
                return None
            items.append((str(s["field"]).lower().strip(), str(s["operator"]).lower().strip(), str(s["value"]).lower()))
        return tuple(sorted(set(items)))

    def _norm_yaml_branch(br: Tuple[str, ...]) -> Optional[Tuple[Tuple[str, str, str], ...]]:
        items: List[Tuple[str, str, str]] = []
        for sid in br:
            yv = _parse_yaml_sel(sid)
            if yv is None:
                return None
            items.append(yv)
        return tuple(sorted(set(items)))

    s_norm = sorted({nb for br in s_dnf if (nb := _norm_spec_branch(br)) is not None})
    y_norm = sorted({nb for br in y_dnf if (nb := _norm_yaml_branch(br)) is not None})

    if s_norm != y_norm:
        errors.append(f"NORMALIZED_DNF_MISMATCH:spec={s_norm}!=yaml={y_norm}")

    return len(errors) == 0, sorted(set(errors))


def run_task05a1_final_verified_generation(
    *,
    ticket: Dict[str, Any],
    observed_facts: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
    branch_local_specs: Optional[List[Dict[str, Any]]] = None,
    max_search_branches: int = 16,
) -> Dict[str, Any]:
    """Complete P70-P73 offline verified generation path (0 LLM calls)."""
    rep = extract_typed_behavioral_claims_v31(
        ticket=ticket, observed_facts=observed_facts, branch_local_specs=branch_local_specs
    )
    cands = admit_evidence_grounded_candidates_v31(
        ticket=ticket, rep=rep, observed_facts=observed_facts, reference_records=reference_records
    )
    # Build strict typed mapping from surviving v3.1 rules
    from backend.services.task05a1_bpegdg import map_claims_to_predicates_v31
    maps = map_claims_to_predicates_v31(rep=rep, candidates=cands)
    feas = assess_task05a1_feasibility_v32(
        rep=rep, candidates=cands, mappings=maps, observed_facts=observed_facts, max_search_branches=max_search_branches
    )

    out: Dict[str, Any] = {
        "version": TASK05A1_FINAL_VERSION,
        "case_id": ticket.get("case_id"),
        "representation": rep.model_dump(),
        "candidates": [c.model_dump() for c in cands],
        "mappings": [m.model_dump() for m in maps],
        "feasibility": feas,
        "legacy_c0_compatible": "NOT_EVALUATED",
        "c0_v41_accepted": False,
        "final_behavioral_status": "INSUFFICIENT_EVIDENCE",
        "yaml_reconciled": False,
        "overall_status": "ABSTAINED",
        "sigma_yaml": None,
        "final_spec_dict": None,
        "normalized_dnf": None,
    }

    fst = feas["feasibility_status"]
    witnesses = feas.get("witnesses") or []
    if fst not in ("FULL_BEHAVIORAL_REPRESENTATION_FEASIBLE", "PARTIAL_BEHAVIORAL_REPRESENTATION_FEASIBLE") or not witnesses:
        out["overall_status"] = "ABSTAINED"
        return out

    cand_by_id = {c.candidate_id: c for c in cands if c.admitted}
    sel_ids: List[str] = []
    branch_exprs: List[str] = []
    for w in witnesses:
        cids = list(w["candidate_ids"])
        for cid in cids:
            if cid not in sel_ids:
                sel_ids.append(cid)
        branch_exprs.append("(" + " and ".join(cids) + ")" if len(witnesses) > 1 and len(cids) > 1 else " and ".join(cids))
    cond_str = " or ".join(branch_exprs)

    ls_cat = str(ticket.get("logsource_category") or "")
    sel_conds = [
        {
            "selection_id": cid,
            "field": cand_by_id[cid].field,
            "operator": cand_by_id[cid].operator,
            "value": cand_by_id[cid].value,
            "evidence_ids": [e for e in (cand_by_id[cid].observed_source_ref, cand_by_id[cid].reference_knowledge_id) if e],
        }
        for cid in sel_ids
        if cid in cand_by_id
    ]
    spec_dict: Dict[str, Any] = {
        "ticket_id": str(ticket.get("case_id") or "neutral"),
        "evidence_bundle_id": f"task05a1f_{ticket.get('case_id') or 'neutral'}",
        "title": str(ticket.get("title") or "Task 05A.1 Final Rule"),
        "detection_objective": f"Detect {ls_cat} claims ({len(sel_conds)} predicates, {len(witnesses)} branch(es)).",
        "rationale": f"Verified observation-consistent branches ({len(witnesses)}).",
        "log_source": {"category": ls_cat, "product": str(ticket.get("platform") or "windows")},
        "selection_conditions": sel_conds,
        "condition": cond_str,
        "validation_status": "VERIFIED",
    }

    c0_v41 = verify_task05_c0_v41(
        ticket=ticket, spec_dict=spec_dict, rep=rep, candidates=cands, observed_facts=observed_facts, reference_records=reference_records
    )
    out["c0_v41"] = c0_v41
    out["c0_v41_accepted"] = bool(c0_v41["c0_v41_accepted"])
    if not c0_v41["c0_v41_accepted"]:
        out["overall_status"] = "C0_V41_REJECTED"
        return out

    beh_ver = verify_task05_final_behavioral_v32(
        ticket=ticket, spec_dict=spec_dict, rep=rep, candidates=cands, observed_facts=observed_facts
    )
    out["final_behavioral_verification"] = beh_ver
    out["final_behavioral_status"] = beh_ver["final_behavioral_status"]
    if beh_ver["final_behavioral_status"] == "BEHAVIORAL_VERIFICATION_REJECTED":
        out["overall_status"] = "BEHAVIORAL_VERIFICATION_REJECTED"
        return out

    dnf = _ast_to_dnf(parse_condition(cond_str))
    norm_branches = []
    for br in dnf:
        preds = []
        for sid in br:
            s = next((x for x in sel_conds if x["selection_id"] == sid), None)
            if s:
                ck = _canonical_predicate_key(s, platform="windows", logsource_category=ls_cat)
                preds.append("|".join(ck) if ck is not None else f"{s['field']}|{s['operator']}|{s['value']}".lower())
        norm_branches.append(" & ".join(sorted(set(preds))))
    out["normalized_dnf"] = " OR ".join(sorted(set(norm_branches)))
    out["final_spec_dict"] = spec_dict

    val_ctx = _build_val_ctx(ticket, {"observed_facts": observed_facts, "reference_guidance": reference_records}, "task05a1f")
    spec_model = DetectionSpecification.model_validate(spec_dict)
    comp = DeterministicSigmaCompiler().compile(spec_model, val_ctx)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        out["overall_status"] = "SIGMA_COMPILATION_FAILED"
        return out

    pys = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    if len(pys.errors) > 0:
        out["overall_status"] = "PYSIGMA_VALIDATION_FAILED"
        return out

    y_ok, y_errs = reconcile_spec_and_yaml_v32(spec_dict=spec_dict, sigma_yaml=comp.yaml_rule)
    out["yaml_reconciled"] = y_ok
    if not y_ok:
        out["overall_status"] = "YAML_RECONCILIATION_FAILED"
        out["yaml_reconciliation_errors"] = y_errs
        return out

    out["sigma_yaml"] = comp.yaml_rule
    out["overall_status"] = (
        "SUCCEEDED_FULL_REPRESENTED"
        if beh_ver["final_behavioral_status"] == "FULL_REPRESENTED_CLAIM_COVERAGE"
        else "SUCCEEDED_PARTIAL_REPRESENTED"
    )
    return out
