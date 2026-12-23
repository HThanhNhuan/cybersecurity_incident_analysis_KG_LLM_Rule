"""Task 03H-A Versioned Normalization & Verification-Guided Feedback Module.

Zero LLM inference. Zero modifications to frozen Task 03G, Task 03F, Task 03E,
or Task 03 modules.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.task03_claim_reconciliation import reconcile_structured_required_claims
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03g_evaluator import (
    _build_val_ctx,
    canonicalize_task03g_spec,
    verify_task03g_c0,
)
from backend.services.task03g_validator import Task03GDetectionSpecValidator
from backend.detection_spec.detection_spec_models import DetectionSpecification, ValidationStatus
from backend.detection_spec.gsel_v2 import materialize_gsel_v2_candidates
from backend.detection_spec.task01_semantic_refinement import audit_narrative_claims
from backend.detection_spec.task03_claim_reconciliation import verify_selected_graph_provenance
from backend.rule_generation.sigma_compiler import DeterministicSigmaCompiler
from backend.rule_generation.sigma_models import SigmaCompilationStatus
from backend.rule_validation.pysigma_adapter import PySigmaAdapter

TASK03H_VERSION = "task03h_recovery_v1"
_FIELD_OP_CLAIM_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+(equals|contains|startswith|endswith|re)\s+(.+?)\s*$",
    re.IGNORECASE,
)


_LONE_BACKSLASH_RE = re.compile(r"(?<!\\)\\(?!\\)")


def normalize_structured_claim_value(raw_val: str, *, operator: str = "") -> Tuple[str, bool]:
    """Strip a single outer syntactic quote delimiter pair and unescape \\\\ -> \\ only when unambiguous.

    Returns (normalized_value, was_delimited).
    Preserves literal inner quotes, ordinary Windows paths, UNC prefixes,
    ambiguous mixed-backslash strings, and regex backslashes (never collapses
    backslashes when operator == 're').
    """
    s = str(raw_val or "").strip()
    if len(s) >= 2 and ((s[0] == "'" and s[-1] == "'") or (s[0] == '"' and s[-1] == '"')):
        inner = s[1:-1]
        # Only collapse doubled backslashes if operator != 're' AND there are no lone unescaped backslashes
        # (prevents corrupting UNC prefixes like '\\server\share' or mixed-backslash strings).
        if operator.lower() != "re" and not _LONE_BACKSLASH_RE.search(inner):
            inner = inner.replace("\\\\", "\\")
        return inner, True
    return s, False


def reconcile_task03h_claims(
    *,
    detection_objective: str,
    required_detection_claims: List[str],
    contextual_notes: List[str],
    alias_maps: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    selection_conditions: List[Dict[str, Any]],
    condition: str,
    logsource_category: str,
) -> Dict[str, Any]:
    """Task 03H claim reconciliation with semantics-preserving outer-quote normalization."""
    sel_by_id = {str(s.get("selection_id") or ""): s for s in (selection_conditions or [])}
    try:
        dnf_branches = _ast_to_dnf(parse_condition(condition or ""))
    except Exception:
        dnf_branches = []

    typed_resolved: List[Dict[str, Any]] = []
    remaining_claims: List[str] = []
    normalization_events: List[Dict[str, Any]] = []

    for raw_c in (required_detection_claims or []):
        c = str(raw_c or "").strip()
        if not c:
            continue
        m = _FIELD_OP_CLAIM_RE.match(c)
        if m and dnf_branches:
            cfld, cop, raw_cval = m.group(1).lower(), m.group(2).lower(), m.group(3).strip()
            norm_cval, was_delim = normalize_structured_claim_value(raw_cval, operator=cop)

            def _covered_in_all_branches(target_val: str) -> bool:
                case_sensitive = (cop == "re")
                tgt = target_val if case_sensitive else target_val.lower()
                return all(
                    any(
                        sid in sel_by_id
                        and str(sel_by_id[sid].get("field") or "").lower() == cfld
                        and str(sel_by_id[sid].get("operator") or "").lower() == cop
                        and ((str(sel_by_id[sid].get("value") or "")) if case_sensitive else str(sel_by_id[sid].get("value") or "").lower()) == tgt
                        for sid in branch
                    )
                    for branch in dnf_branches
                )

            if _covered_in_all_branches(raw_cval):
                typed_resolved.append({
                    "claim": c,
                    "field": cfld,
                    "operator": cop,
                    "value": raw_cval if cop == "re" else raw_cval.lower(),
                    "normalization_applied": False,
                })
                continue
            if was_delim and _covered_in_all_branches(norm_cval):
                typed_resolved.append({
                    "claim": c,
                    "field": cfld,
                    "operator": cop,
                    "value": norm_cval if cop == "re" else norm_cval.lower(),
                    "raw_value": raw_cval,
                    "normalization_applied": True,
                })
                normalization_events.append({
                    "original_claim": c,
                    "raw_value": raw_cval,
                    "normalized_value": norm_cval,
                    "field": cfld,
                    "operator": cop,
                    "semantics_preserved": True,
                })
                continue
        remaining_claims.append(c)

    if typed_resolved and not remaining_claims:
        obj_audit = audit_objective_predicate_consistency(
            detection_objective=detection_objective,
            selection_conditions=selection_conditions,
            condition=condition,
            structured_claims=None,
        )
        explicit_overclaims = (
            list(obj_audit.get("unsupported_required_claims") or [])
            + list(obj_audit.get("partial_branch_claims") or [])
        )
        status = "PENDING_REVIEW" if explicit_overclaims else "CONSISTENT"
        return {
            "adapter_version": TASK03H_VERSION,
            "status": status,
            "typed_resolved_claims": typed_resolved,
            "normalization_events": normalization_events,
            "resolved_alias_claims": [],
            "unresolved_required_claims": explicit_overclaims,
        }

    base_res = reconcile_structured_required_claims(
        detection_objective=detection_objective,
        required_detection_claims=remaining_claims if typed_resolved else required_detection_claims,
        contextual_notes=contextual_notes,
        alias_maps=alias_maps,
        gsel_bundle=gsel_bundle,
        selection_conditions=selection_conditions,
        condition=condition,
        logsource_category=logsource_category,
    )
    if base_res.get("status") == "PENDING_REVIEW":
        rejected_aliases = list(base_res.get("rejected_alias_claims") or [])
        free_audit = base_res.get("free_text_and_contextual_audit") or {}
        free_claims = list(base_res.get("free_text_claims") or [])
        unresolved_free: List[str] = []
        if free_claims:
            unresolved_free = (
                list(free_audit.get("unresolved_required_claims") or [])
                + list(free_audit.get("unsupported_required_claims") or [])
                + list(free_audit.get("partial_branch_claims") or [])
            )
            if free_audit.get("status") == "PENDING_REVIEW" and not unresolved_free:
                unresolved_free = ["FREE_TEXT_CLAIM_PENDING_REVIEW"]
        obj_audit = base_res.get("detection_objective_audit") or {}
        explicit_obj = (
            list(obj_audit.get("unsupported_required_claims") or [])
            + list(obj_audit.get("partial_branch_claims") or [])
        )
        unresolved_all = [f"{r['alias']}:{r['reason']}" for r in rejected_aliases] + unresolved_free + explicit_obj
        base_res = dict(base_res)
        base_res["adapter_version"] = TASK03H_VERSION
        base_res["typed_resolved_claims"] = typed_resolved
        base_res["normalization_events"] = normalization_events
        base_res["unresolved_required_claims"] = unresolved_all
        base_res["status"] = "PENDING_REVIEW" if unresolved_all else "CONSISTENT"
    else:
        base_res = dict(base_res)
        base_res["adapter_version"] = TASK03H_VERSION
        base_res["typed_resolved_claims"] = typed_resolved
        base_res["normalization_events"] = normalization_events
    return base_res


def evaluate_task03h_downstream(
    *,
    ticket: Dict[str, Any],
    fus: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    decision_content_str: str,
    validate_and_resolve_fn: Any,
    attrs: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Task 03H-A offline reprocessing evaluator using reconcile_task03h_claims (zero LLM calls)."""
    res: Dict[str, Any] = {
        "methodology_version": TASK03H_VERSION,
        "overall_status": "FAILED",
        "failure_category": None,
        "decision_valid": False,
        "abstained": False,
        "materialization_status": "NOT_RUN",
        "c0_accepted": False,
        "objective_screening_status": "NOT_RUN",
        "normalization_events": [],
        "narrative_audit_status": "NOT_RUN",
        "canonicalization_status": "NOT_RUN",
        "validator_status": "NOT_RUN",
        "compilation_status": "NOT_RUN",
        "pysigma_status": "NOT_RUN",
        "selected_predicates": [],
        "graph_provenance": {"graph_supported_selected_count": 0, "graph_supported_compiled_count": 0},
        "sigma_yaml": None,
        "final_spec_dict": None,
        "errors": [],
    }

    dec = validate_and_resolve_fn(content_str=decision_content_str, alias_maps=alias_maps)
    parsed_or_raw = dec["parsed"].model_dump() if dec.get("parsed") else dec.get("raw_obj")
    if isinstance(parsed_or_raw, dict):
        res["narrative_audit"] = audit_narrative_claims(
            llm_decision=parsed_or_raw,
            observed_records=fus["observed_facts"],
            reference_records=fus["reference_guidance"],
        )
        res["narrative_audit_status"] = "AUDITED"

    if not dec["ok"]:
        res["failure_category"] = str(dec["failure_category"] or "SCHEMA_VALIDATION_FAILED")
        res["overall_status"] = res["failure_category"]
        res["errors"] = dec["errors"]
        return res

    res["decision_valid"] = True
    parsed = dec["parsed"]
    res["original_incident_objective"] = str(ticket.get("description") or "")
    res["generated_objective"] = str(parsed.detection_objective or "")
    if parsed.abstain:
        res["abstained"] = True
        res["overall_status"] = "ABSTAINED"
        res["materialization_status"] = "ABSTAINED"
        res["compilation_status"] = "ABSTAINED"
        return res

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    origin_by_ref = {str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT") for r in fus["reference_guidance"]}
    attr_by_canon = {a["canonical_predicate_identity"]: a["attribution_class"] for a in (attrs or [])}
    sel_preds = []
    for cid_sel in dec["resolved_candidate_ids"]:
        h = cand_by_id[cid_sel]
        ckey = f"{h.logsource_category}:{h.field}:{h.operator}:{h.value.lower()}"
        sel_preds.append({
            "candidate_id": cid_sel,
            "observation_id": h.observed_source_ref,
            "field": h.field,
            "operator": h.operator,
            "value": h.value,
            "reference_knowledge_id": h.reference_knowledge_id,
            "retrieval_origin": origin_by_ref.get(h.reference_knowledge_id, "FLAT"),
            "support_strength": h.support_strength,
            "attribution_class": attr_by_canon.get(ckey, "FLAT_ONLY"),
        })
    res["selected_predicates"] = sel_preds
    res["graph_provenance"] = verify_selected_graph_provenance(
        selected_predicates=sel_preds,
        compiled_selection_conditions=[],
        reference_records=fus["reference_guidance"],
    )

    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03h_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ticket["logsource_category"],
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gsel_bundle,
    )
    res["materialization_status"] = mat["status"]
    if mat["status"] != "MATERIALIZED" or not mat.get("spec_dict"):
        res["failure_category"] = "MATERIALIZATION_FAILED"
        res["overall_status"] = "MATERIALIZATION_FAILED"
        res["errors"] = mat.get("errors") or ["Materialization failed."]
        return res

    spec_dict = mat["spec_dict"]
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    res["c0_accepted"] = bool(c0_res.get("c0_accepted"))
    res["c0_result"] = c0_res
    if not res["c0_accepted"]:
        res["failure_category"] = "C0_REJECTED"
        res["overall_status"] = "C0_REJECTED"
        res["errors"] = [str(v) for v in (c0_res.get("c0_violations") or [])]
        return res

    recon = reconcile_task03h_claims(
        detection_objective=parsed.detection_objective,
        required_detection_claims=parsed.required_detection_claims,
        contextual_notes=parsed.contextual_notes,
        alias_maps=alias_maps,
        gsel_bundle=gsel_bundle,
        selection_conditions=spec_dict.get("selection_conditions") or [],
        condition=spec_dict.get("condition") or "",
        logsource_category=ticket["logsource_category"],
    )
    res["objective_screening_status"] = recon["status"]
    res["normalization_events"] = recon.get("normalization_events") or []
    if recon["status"] == "PENDING_REVIEW":
        res["failure_category"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        res["overall_status"] = "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
        res["errors"] = recon["unresolved_required_claims"]
        return res

    val_ctx = _build_val_ctx(ticket, fus, "task03h")
    canon_res = canonicalize_task03g_spec(
        ticket=ticket,
        spec_dict=spec_dict,
        gsel_bundle=gsel_bundle,
        validator_context=val_ctx,
    )
    res["canonicalization_status"] = canon_res["status"]
    final_spec_dict = canon_res.get("canonical_spec_dict")
    if not canon_res.get("equivalence_verified") or not canon_res.get("revalidated") or not final_spec_dict:
        res["failure_category"] = "CANONICALIZATION_FAILED"
        res["overall_status"] = "CANONICALIZATION_FAILED"
        res["errors"] = list(canon_res.get("validator_messages") or [canon_res["status"]])
        return res

    spec_obj = DetectionSpecification.model_validate(final_spec_dict)
    v_st, val_msgs, val_conf, _ = Task03GDetectionSpecValidator().validate_detailed(spec_obj, val_ctx)
    res["validator_status"] = str(v_st.value)
    if v_st != ValidationStatus.VERIFIED:
        res["failure_category"] = "VALIDATOR_NOT_VERIFIED"
        res["overall_status"] = "VALIDATOR_NOT_VERIFIED"
        res["errors"] = list(val_msgs)
        return res

    comp = DeterministicSigmaCompiler().compile(spec_obj, val_ctx)
    res["compilation_status"] = str(comp.status.value)
    if comp.status != SigmaCompilationStatus.COMPILED or not comp.yaml_rule:
        res["failure_category"] = "SIGMA_COMPILATION_FAILED"
        res["overall_status"] = "SIGMA_COMPILATION_FAILED"
        res["errors"] = [e.message for e in comp.errors]
        return res

    pysig = PySigmaAdapter().analyze_yaml(comp.yaml_rule)
    if len(pysig.errors) > 0:
        res["pysigma_status"] = "INVALID"
        res["failure_category"] = "PYSIGMA_INVALID"
        res["overall_status"] = "PYSIGMA_INVALID"
        res["errors"] = list(pysig.errors)
        return res

    res["pysigma_status"] = "VALID"
    res["sigma_yaml"] = comp.yaml_rule
    res["final_spec_dict"] = final_spec_dict
    res["graph_provenance"] = verify_selected_graph_provenance(
        selected_predicates=sel_preds,
        compiled_selection_conditions=final_spec_dict.get("selection_conditions") or [],
        reference_records=fus["reference_guidance"],
    )
    res["overall_status"] = "SUCCEEDED"
    return res


def build_task03h_verification_feedback(
    *,
    case_id: str,
    config: str,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    feasibility: Dict[str, Any],
    downstream_result: Dict[str, Any],
    raw_decision: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """P12: Build branch-specific, observation-restricted verification feedback (never substitutes witnesses)."""
    status = str(downstream_result.get("overall_status") or "UNKNOWN")
    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    id_to_alias = alias_maps.get("candidate_id_to_alias") or {}
    alias_to_id = alias_maps.get("candidate_alias_to_id") or {}
    orig_obj = str(ticket.get("description") or "")

    if status == "DETERMINISTIC_PREFLIGHT_ABSTENTION" or feasibility.get("feasibility_class") in ("EMPTY_REGISTRY", "UNSUPPORTED_SEMANTICS"):
        return {
            "feedback_version": "task03h_branch_feedback_v1",
            "case_id": case_id,
            "config": config,
            "original_status": status,
            "immutable_original_incident_objective": orig_obj,
            "substantive_revision_required": False,
            "revision_eligible": False,
            "eligibility_reason": "INELIGIBLE_EMPTY_OR_UNSUPPORTED_REGISTRY",
            "invalid_branches": [],
            "unresolved_objective_claims": [],
            "compatible_grounded_options": [],
        }

    if not feasibility.get("downstream_compilation_eligible", False):
        return {
            "feedback_version": "task03h_branch_feedback_v1",
            "case_id": case_id,
            "config": config,
            "original_status": status,
            "immutable_original_incident_objective": orig_obj,
            "substantive_revision_required": False,
            "revision_eligible": False,
            "eligibility_reason": "INELIGIBLE_NO_DIRECT_DOWNSTREAM_WITNESS_IN_REGISTRY",
            "invalid_branches": [],
            "unresolved_objective_claims": [],
            "compatible_grounded_options": [],
        }

    invalid_branches: List[Dict[str, Any]] = []
    compatible_options: List[Dict[str, Any]] = []
    seen_opts = set()

    c0_res = downstream_result.get("c0_result") or {}
    sel_preds = downstream_result.get("selected_predicates") or []
    pred_groups = (raw_decision or {}).get("predicate_groups") or []

    if status == "C0_REJECTED":
        failed_obs_by_branch: Dict[int, str] = {}
        req_roles_by_branch: Dict[int, List[str]] = {}
        for v in (c0_res.get("c0_violations") or []):
            b_idx = int(v.get("branch_index", 0))
            reqs = list(v.get("unsatisfied_requirements") or [])
            b_aliases = list(pred_groups[b_idx]) if b_idx < len(pred_groups) else [
                id_to_alias[p["candidate_id"]] for p in sel_preds if p.get("candidate_id") in id_to_alias
            ]
            b_preds = []
            b_obs_refs = set()
            for al in b_aliases:
                cid = alias_to_id.get(al)
                h = cand_by_id.get(cid) if cid else None
                if h:
                    b_obs_refs.add(h.observed_source_ref)
                    b_preds.append(f"{h.field} {h.operator} {h.value}")
            if not b_obs_refs:
                b_obs_refs = {p.get("observation_id") for p in sel_preds if p.get("observation_id")}

            if len(b_obs_refs) != 1:
                obs_ref = ",".join(sorted(b_obs_refs)) or "UNKNOWN"
                branch_companion_status = "AMBIGUOUS_BRANCH_OBSERVATION"
                branch_guidance = (
                    "Branch spans multiple or unknown observations. Reconsider the branch structure using "
                    "authorized single-observation evidence, preserve the core incident objective, and abstain "
                    "if a valid revision cannot be formed."
                )
            else:
                obs_ref = sorted(b_obs_refs)[0]
                failed_obs_by_branch[b_idx] = obs_ref
                req_roles_by_branch[b_idx] = reqs
                # Check if at least one candidate in the SAME observation satisfies the required companion role
                has_role_companion = False
                for cid, al in id_to_alias.items():
                    if al in b_aliases:
                        continue
                    h = cand_by_id.get(cid)
                    if not h or h.observed_source_ref != obs_ref:
                        continue
                    fld_l = h.field.lower()
                    if "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" in reqs and fld_l == "image":
                        has_role_companion = True
                        break
                    if "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" in reqs and fld_l in {
                        "commandline", "targetobject", "targetfilename", "queryname", "destinationip"
                    }:
                        has_role_companion = True
                        break
                if has_role_companion:
                    branch_companion_status = "AVAILABLE_COMPATIBLE_COMPANION"
                    branch_guidance = "Add a compatible companion predicate from the same observation."
                else:
                    branch_companion_status = "NO_COMPATIBLE_COMPANION_IN_OBSERVATION"
                    branch_guidance = (
                        "No compatible companion predicate exists in this observation. Reconsider the branch "
                        "structure using authorized evidence, preserve the core incident objective, and abstain "
                        "if a valid revision cannot be formed."
                    )

            invalid_branches.append({
                "branch_index": b_idx,
                "original_candidate_aliases": b_aliases,
                "relevant_observation_id": obs_ref,
                "code": v.get("code"),
                "unsatisfied_requirements": reqs,
                "original_selected_predicates": b_preds,
                "branch_companion_status": branch_companion_status,
                "branch_guidance": branch_guidance,
                "required_companion_role": (
                    "IMAGE_IN_SAME_OBSERVATION" if "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" in reqs
                    else ("COMMAND_OR_TARGET_IN_SAME_OBSERVATION" if "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" in reqs else "COMPATIBLE_COMPANION")
                ),
            })

        # Strictly restrict companion options to candidates matching BOTH same observation AND required predicate role
        for cid, al in id_to_alias.items():
            h = cand_by_id.get(cid)
            if not h:
                continue
            fld_l = h.field.lower()
            matching_branches = []
            for b, oref in failed_obs_by_branch.items():
                if h.observed_source_ref != oref:
                    continue
                reqs_b = req_roles_by_branch.get(b) or []
                role_ok = (
                    ("MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" in reqs_b and fld_l == "image")
                    or ("MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" in reqs_b and fld_l in {"commandline", "targetobject", "targetfilename", "queryname", "destinationip"})
                )
                if role_ok:
                    matching_branches.append(b)
            if not matching_branches:
                continue
            if al not in seen_opts:
                seen_opts.add(al)
                compatible_options.append({
                    "alias": al,
                    "candidate_id": cid,
                    "observation_id": h.observed_source_ref,
                    "field": h.field,
                    "operator": h.operator,
                    "value": h.value,
                    "compatibility_trace": {
                        "same_observation_verified": True,
                        "required_role_verified": True,
                        "target_branch_indices": matching_branches,
                    },
                })
        return {
            "feedback_version": "task03h_branch_feedback_v1",
            "case_id": case_id,
            "config": config,
            "original_status": status,
            "immutable_original_incident_objective": orig_obj,
            "substantive_revision_required": True,
            "revision_eligible": True,
            "eligibility_reason": "MISSING_COMPANION_OR_INVALID_BRANCH_WITH_FEASIBLE_REGISTRY",
            "invalid_branches": invalid_branches,
            "unresolved_objective_claims": [],
            "compatible_grounded_options": compatible_options,
        }

    if status in ("OBJECTIVE_CONSISTENCY_PENDING_REVIEW", "ABSTAINED"):
        for cid, al in id_to_alias.items():
            h = cand_by_id.get(cid)
            if not h:
                continue
            if al not in seen_opts:
                seen_opts.add(al)
                compatible_options.append({
                    "alias": al,
                    "candidate_id": cid,
                    "observation_id": h.observed_source_ref,
                    "field": h.field,
                    "operator": h.operator,
                    "value": h.value,
                    "compatibility_trace": {
                        "same_observation_verified": False,
                        "in_authorized_registry": True,
                    },
                })
        return {
            "feedback_version": "task03h_branch_feedback_v1",
            "case_id": case_id,
            "config": config,
            "original_status": status,
            "immutable_original_incident_objective": orig_obj,
            "substantive_revision_required": True,
            "revision_eligible": True,
            "eligibility_reason": (
                "UNRESOLVED_OBJECTIVE_CLAIM_WITH_FEASIBLE_REGISTRY"
                if status == "OBJECTIVE_CONSISTENCY_PENDING_REVIEW"
                else "ABSTAINED_DESPITE_FEASIBLE_REGISTRY"
            ),
            "invalid_branches": [],
            "unresolved_objective_claims": list(downstream_result.get("errors") or []),
            "compatible_grounded_options": compatible_options,
        }

    return {
        "feedback_version": "task03h_branch_feedback_v1",
        "case_id": case_id,
        "config": config,
        "original_status": status,
        "immutable_original_incident_objective": orig_obj,
        "substantive_revision_required": False,
        "revision_eligible": False,
        "eligibility_reason": "ALREADY_SUCCEEDED_OR_NOT_ELIGIBLE",
        "invalid_branches": [],
        "unresolved_objective_claims": [],
        "compatible_grounded_options": [],
    }
