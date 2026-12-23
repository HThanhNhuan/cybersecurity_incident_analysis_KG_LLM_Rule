"""Task 03I-D isolated offline claim-scope reconciliation diagnostic adapter.

Zero LLM inference. Does not modify frozen first-pass results or weaken C0 /
reconcile_task03h_claims. Distinguishes:
- Global mandatory claims (present in all DNF branches),
- Alternative branch-local same-field behavioral claims (disjunctive sibling partition),
- Unsupported narrative / omitted mandatory claims (retained as PENDING_REVIEW).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle, materialize_gsel_v2_candidates
from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition
from backend.services.task03g_evaluator import verify_task03g_c0


def reconcile_claim_scope_offline(
    *,
    ticket: Dict[str, Any],
    gsel_bundle: GselV2GroundingBundle,
    alias_maps: Dict[str, Any],
    decision_content_str: str,
    validate_and_resolve_fn: Any,
    prior_result: Dict[str, Any],
) -> Dict[str, Any]:
    """Evaluate whether a PENDING_REVIEW cell admits semantics-preserving claim-scope reconciliation."""
    if prior_result.get("overall_status") != "OBJECTIVE_CONSISTENCY_PENDING_REVIEW":
        return {
            "reconciled": False,
            "reconciliation_status": "NOT_APPLICABLE",
            "reason": f"prior_status={prior_result.get('overall_status')}",
        }
    if not prior_result.get("c0_accepted") or prior_result.get("materialization_status") != "MATERIALIZED":
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "C0_NOT_ACCEPTED_OR_NOT_MATERIALIZED",
        }

    errors = [str(e) for e in (prior_result.get("errors") or [])]
    if not errors or not all(e.endswith(":PARTIAL_DNF_BRANCH_ONLY") for e in errors):
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "NON_BRANCH_SCOPE_ERRORS_PRESENT",
            "errors": errors,
        }

    dec = validate_and_resolve_fn(content_str=decision_content_str, alias_maps=alias_maps)
    if not dec.get("ok") or not dec.get("parsed") or dec["parsed"].abstain:
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "INVALID_OR_ABSTAINED_DECISION",
        }

    parsed = dec["parsed"]
    mat = materialize_gsel_v2_candidates(
        ticket_id=ticket["case_id"],
        evidence_bundle_id=f"task03i_d_{ticket['case_id']}",
        title=ticket["title"],
        detection_objective=parsed.detection_objective,
        logsource_category=ticket["logsource_category"],
        selected_candidate_ids=dec["resolved_candidate_ids"],
        condition=dec["serialized_condition"],
        gsel_bundle=gsel_bundle,
    )
    if mat.get("status") != "MATERIALIZED" or not mat.get("spec_dict"):
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "MATERIALIZATION_FAILED",
        }
    spec_dict = mat["spec_dict"]
    c0_res = verify_task03g_c0(ticket=ticket, spec_dict=spec_dict, gsel_bundle=gsel_bundle)
    if not c0_res.get("c0_accepted"):
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "C0_REJECTED",
        }

    # Ensure detection_objective itself does not globally mandate an omitted flag/predicate
    obj_audit = audit_objective_predicate_consistency(
        detection_objective=parsed.detection_objective,
        selection_conditions=list(spec_dict.get("selection_conditions") or []),
        condition=str(spec_dict.get("condition") or ""),
        structured_claims=None,
    )
    if (
        obj_audit.get("status") != "CONSISTENT"
        or obj_audit.get("unsupported_required_claims")
        or obj_audit.get("partial_branch_claims")
    ):
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "OBJECTIVE_GLOBAL_MANDATE_VIOLATION",
            "objective_audit": obj_audit,
        }

    # Map candidate aliases -> candidate_id -> selection_id -> field
    alias_to_cid = alias_maps["candidate_alias_to_id"]
    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    sel_by_pred: Dict[Tuple[str, str, str], str] = {}
    field_by_sel: Dict[str, str] = {}
    for sc in spec_dict.get("selection_conditions") or []:
        sid = str(sc.get("selection_id") or "")
        fld = str(sc.get("field") or "")
        op = str(sc.get("operator") or "")
        val = str(sc.get("value") or "").lower()
        field_by_sel[sid] = fld
        sel_by_pred[(fld, op, val)] = sid
    sel_by_cid: Dict[str, str] = {}
    for cid_k, h in cand_by_id.items():
        sid = sel_by_pred.get((h.field, h.operator, h.value.lower()))
        if sid:
            sel_by_cid[cid_k] = sid

    dnf_branches: List[List[str]] = _ast_to_dnf(parse_condition(str(spec_dict.get("condition") or "")))
    if len(dnf_branches) < 2:
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "NOT_MULTI_BRANCH_DNF",
        }

    # Verify every claim in required_detection_claims is a resolved selected alias
    claim_aliases = [str(c).strip() for c in (parsed.required_detection_claims or []) if str(c).strip()]
    if not claim_aliases or any(ca not in alias_to_cid for ca in claim_aliases):
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "NON_ALIAS_OR_UNRESOLVED_CLAIM",
        }

    claim_sels: Dict[str, Tuple[str, str]] = {}
    for ca in claim_aliases:
        cid = alias_to_cid[ca]
        sid = sel_by_cid.get(cid)
        if not sid:
            return {
                "reconciled": False,
                "reconciliation_status": "PENDING_REVIEW_RETAINED",
                "reason": f"CLAIM_NOT_IN_COMPILED_SELECTIONS:{ca}",
            }
        claim_sels[ca] = (sid, field_by_sel[sid])

    # Classify each claim as GLOBAL_MANDATORY vs ALTERNATIVE_BRANCH_LOCAL
    global_claims: List[str] = []
    alt_claims: List[str] = []
    for ca, (sid, fld) in claim_sels.items():
        branches_with = [i for i, br in enumerate(dnf_branches) if sid in br]
        branches_without = [i for i, br in enumerate(dnf_branches) if sid not in br]
        if not branches_with:
            return {
                "reconciled": False,
                "reconciliation_status": "PENDING_REVIEW_RETAINED",
                "reason": f"CLAIM_ABSENT_FROM_ALL_BRANCHES:{ca}",
            }
        if not branches_without:
            global_claims.append(ca)
            continue

        # Every branch without this claim MUST contain an alternative selected claim on the SAME field
        for bi in branches_without:
            br_sids = set(dnf_branches[bi])
            has_same_field_sibling = any(
                other_ca != ca and other_sid in br_sids and other_fld == fld
                for other_ca, (other_sid, other_fld) in claim_sels.items()
            )
            if not has_same_field_sibling:
                return {
                    "reconciled": False,
                    "reconciliation_status": "PENDING_REVIEW_RETAINED",
                    "reason": f"BRANCH_OMITS_CLAIM_WITHOUT_SAME_FIELD_ALTERNATIVE:{ca}:branch_{bi}",
                }
        alt_claims.append(ca)

    if not global_claims:
        return {
            "reconciled": False,
            "reconciliation_status": "PENDING_REVIEW_RETAINED",
            "reason": "NO_GLOBAL_MANDATORY_ANCHOR_CLAIM",
        }

    return {
        "reconciled": True,
        "reconciliation_status": "OFFLINE_RECONCILIATION_ALIGNED",
        "global_mandatory_claims": global_claims,
        "alternative_branch_local_claims": alt_claims,
        "dnf_branch_count": len(dnf_branches),
        "spec_dict": spec_dict,
    }
