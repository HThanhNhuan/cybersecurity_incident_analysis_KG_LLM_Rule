"""Task 03 Isolated Structured Claim Reconciliation Adapter (Zero LLM Calls).

Resolves exact Cxx candidate aliases in required_detection_claims against the
request-local candidate registry, selected predicates, and DNF branch semantics,
while preserving Task 01 objective screening and C0 V2 verification untouched.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition

_ALIAS_RE = re.compile(r"^C\d{2,}$")


def reconcile_structured_required_claims(
    *,
    detection_objective: str,
    required_detection_claims: List[str],
    contextual_notes: List[str],
    alias_maps: Dict[str, Any],
    gsel_bundle: Any,
    selection_conditions: List[Dict[str, Any]],
    condition: str,
    logsource_category: Optional[str] = None,
) -> Dict[str, Any]:
    """Reconcile Cxx aliases and free-text required claims against DNF branch semantics."""
    orig_req = [str(c).strip() for c in (required_detection_claims or []) if str(c).strip()]
    orig_ctx = [str(c).strip() for c in (contextual_notes or []) if str(c).strip()]
    ls_cat = str(logsource_category or getattr(gsel_bundle, "logsource_category", "") or "").lower().strip()

    sel_by_id = {str(s["selection_id"]): s for s in (selection_conditions or [])}
    cand_by_id = {h.candidate_id: h for h in (gsel_bundle.behavioral_hypotheses or [])}
    cand_alias_to_id: Dict[str, str] = alias_maps.get("candidate_alias_to_id") or {}

    dnf_branches: List[Tuple[str, ...]] = []
    if condition and sel_by_id:
        try:
            dnf_branches = _ast_to_dnf(parse_condition(condition))
        except Exception:
            dnf_branches = []

    # Empty mandatory claims must NEVER bypass verification: fall back to Task 01 screening of detection_objective
    if not orig_req:
        fallback = audit_objective_predicate_consistency(
            detection_objective=detection_objective,
            selection_conditions=selection_conditions,
            condition=condition,
            structured_claims=None,
        )
        return {
            "adapter_version": "task03_claim_reconciliation_v1",
            "status": fallback.get("status", "PENDING_REVIEW"),
            "fallback_to_detection_objective": True,
            "original_required_claims": orig_req,
            "original_contextual_notes": orig_ctx,
            "resolved_alias_claims": [],
            "rejected_alias_claims": [],
            "free_text_claims": [],
            "unresolved_required_claims": fallback.get("unresolved_required_claims") or ["EMPTY_REQUIRED_DETECTION_CLAIMS"],
            "task01_fallback_audit": fallback,
        }

    resolved_aliases: List[Dict[str, Any]] = []
    rejected_aliases: List[Dict[str, Any]] = []
    free_text_claims: List[str] = []

    for claim in orig_req:
        if not _ALIAS_RE.match(claim):
            free_text_claims.append(claim)
            continue

        cid = cand_alias_to_id.get(claim)
        if not cid or cid not in cand_by_id:
            rejected_aliases.append({"alias": claim, "reason": "UNKNOWN_CANDIDATE_ALIAS"})
            continue

        if cid not in sel_by_id:
            rejected_aliases.append({"alias": claim, "candidate_id": cid, "reason": "UNSELECTED_CANDIDATE_ALIAS"})
            continue

        cand = cand_by_id[cid]
        cand_ls = str(getattr(cand, "logsource_category", ls_cat) or ls_cat).lower().strip()
        if ls_cat and cand_ls and cand_ls != ls_cat:
            rejected_aliases.append({"alias": claim, "candidate_id": cid, "reason": "LOGSOURCE_MISMATCH"})
            continue
        cand_sig = (cand_ls, cand.field.lower().strip(), cand.operator.lower().strip(), cand.value.lower().strip())
        if not dnf_branches:
            rejected_aliases.append({"alias": claim, "candidate_id": cid, "reason": "INVALID_OR_EMPTY_DNF_BRANCHES"})
            continue

        # Must hold across ALL DNF branches (same selection_id or equivalent logsource/field/operator/value)
        in_all_branches = all(
            any(
                sid == cid or (
                    sid in sel_by_id
                    and (
                        str(sel_by_id[sid].get("logsource_category") or cand_ls).lower().strip(),
                        str(sel_by_id[sid].get("field") or "").lower().strip(),
                        str(sel_by_id[sid].get("operator") or "").lower().strip(),
                        str(sel_by_id[sid].get("value") or "").lower().strip(),
                    ) == cand_sig
                )
                for sid in branch
            )
            for branch in dnf_branches
        )
        if not in_all_branches:
            rejected_aliases.append({"alias": claim, "candidate_id": cid, "reason": "PARTIAL_DNF_BRANCH_ONLY"})
            continue

        resolved_aliases.append({
            "alias": claim,
            "candidate_id": cid,
            "typed_claim": f"{cand.field} {cand.operator} {cand.value}",
            "field": cand.field,
            "operator": cand.operator,
            "value": cand.value,
            "observation_id": cand.observed_source_ref,
            "reference_knowledge_id": cand.reference_knowledge_id,
            "support_strength": cand.support_strength,
        })

    free_text_audit: Optional[Dict[str, Any]] = None
    unresolved_free: List[str] = []
    if free_text_claims or orig_ctx:
        free_text_audit = audit_objective_predicate_consistency(
            detection_objective=detection_objective,
            selection_conditions=selection_conditions,
            condition=condition,
            structured_claims={
                "required_detection_claims": free_text_claims,
                "contextual_notes": orig_ctx,
            },
        )
        if free_text_claims:
            unresolved_free = (
                list(free_text_audit.get("unresolved_required_claims") or [])
                + list(free_text_audit.get("unsupported_required_claims") or [])
                + list(free_text_audit.get("partial_branch_claims") or [])
            )
            if free_text_audit.get("status") == "PENDING_REVIEW" and not unresolved_free:
                unresolved_free = ["FREE_TEXT_CLAIM_PENDING_REVIEW"]

    # Alias-valued claims must NOT bypass executable objective overclaim screening on detection_objective
    obj_audit = audit_objective_predicate_consistency(
        detection_objective=detection_objective,
        selection_conditions=selection_conditions,
        condition=condition,
        structured_claims=None,
    )
    unresolved_obj: List[str] = []
    if obj_audit.get("status") == "PENDING_REVIEW":
        unresolved_obj = (
            list(obj_audit.get("unresolved_required_claims") or [])
            + list(obj_audit.get("unsupported_required_claims") or [])
            + list(obj_audit.get("partial_branch_claims") or [])
        )
        if not unresolved_obj:
            unresolved_obj = ["DETECTION_OBJECTIVE_PENDING_REVIEW"]

    unresolved_all = [f"{r['alias']}:{r['reason']}" for r in rejected_aliases] + unresolved_free + unresolved_obj
    status = "PENDING_REVIEW" if unresolved_all else "CONSISTENT"

    return {
        "adapter_version": "task03_claim_reconciliation_v2",
        "status": status,
        "fallback_to_detection_objective": False,
        "original_required_claims": orig_req,
        "original_contextual_notes": orig_ctx,
        "resolved_alias_claims": resolved_aliases,
        "rejected_alias_claims": rejected_aliases,
        "free_text_claims": free_text_claims,
        "unresolved_required_claims": unresolved_all,
        "free_text_and_contextual_audit": free_text_audit,
        "detection_objective_audit": obj_audit,
    }


def verify_selected_graph_provenance(
    *,
    selected_predicates: List[Dict[str, Any]],
    compiled_selection_conditions: List[Dict[str, Any]],
    reference_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Measure graph-supported selected and compiled predicates via actual reference IDs."""
    origin_by_ref = {
        str(r.get("evidence_id") or ""): str(r.get("retrieval_origin") or "FLAT")
        for r in (reference_records or [])
    }
    selected_graph_refs = [
        {
            "candidate_id": p.get("candidate_id"),
            "reference_knowledge_id": p.get("reference_knowledge_id"),
            "retrieval_origin": origin_by_ref.get(str(p.get("reference_knowledge_id") or ""), "FLAT"),
        }
        for p in (selected_predicates or [])
        if origin_by_ref.get(str(p.get("reference_knowledge_id") or "")) == "GRAPH_DISCOVERED"
    ]
    compiled_graph_refs = [
        {
            "selection_id": sc.get("selection_id"),
            "evidence_ids": [eid for eid in (sc.get("evidence_ids") or []) if origin_by_ref.get(str(eid)) == "GRAPH_DISCOVERED"],
        }
        for sc in (compiled_selection_conditions or [])
        if any(origin_by_ref.get(str(eid)) == "GRAPH_DISCOVERED" for eid in (sc.get("evidence_ids") or []))
    ]
    return {
        "graph_supported_selected_count": len(selected_graph_refs),
        "graph_supported_selected_details": selected_graph_refs,
        "graph_supported_compiled_count": len(compiled_graph_refs),
        "graph_supported_compiled_details": compiled_graph_refs,
    }
