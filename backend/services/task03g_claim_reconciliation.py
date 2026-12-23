"""Task 03G Separately Versioned Claim Reconciliation.

Preserves frozen backend/detection_spec/task03_claim_reconciliation.py and
backend/services/task03e_recovery.py bit-for-bit untouched for historical
entrypoints, while providing Task 03G's deterministic claim reconciliation.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from backend.detection_spec.gsel_v2 import GselV2GroundingBundle
from backend.detection_spec.task01_semantic_refinement import audit_objective_predicate_consistency
from backend.detection_spec.task03_claim_reconciliation import reconcile_structured_required_claims
from backend.detection_spec.typed_predicate_grounding_c0_v2 import _ast_to_dnf
from backend.rule_execution.predicate_evaluator import parse_condition

TASK03G_CLAIM_RECON_VERSION = "task03g_claim_reconciliation_v1"
_FIELD_OP_CLAIM_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+(equals|contains|startswith|endswith|re)\s+(.+?)\s*$", re.IGNORECASE)


def reconcile_task03g_claims(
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
    """Reconcile required claims in Task 03G without modifying frozen Task 03E/Task 03 modules."""
    sel_by_id = {str(s.get("selection_id") or ""): s for s in (selection_conditions or [])}
    try:
        dnf_branches = _ast_to_dnf(parse_condition(condition or ""))
    except Exception:
        dnf_branches = []

    typed_resolved: List[Dict[str, Any]] = []
    remaining_claims: List[str] = []
    for raw_c in (required_detection_claims or []):
        c = str(raw_c or "").strip()
        if not c:
            continue
        m = _FIELD_OP_CLAIM_RE.match(c)
        if m and dnf_branches:
            cfld, cop, cval = m.group(1).lower(), m.group(2).lower(), m.group(3).strip().lower()
            in_all = all(
                any(
                    sid in sel_by_id
                    and str(sel_by_id[sid].get("field") or "").lower() == cfld
                    and str(sel_by_id[sid].get("operator") or "").lower() == cop
                    and str(sel_by_id[sid].get("value") or "").lower() == cval
                    for sid in branch
                )
                for branch in dnf_branches
            )
            if in_all:
                typed_resolved.append({"claim": c, "field": cfld, "operator": cop, "value": cval})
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
            "adapter_version": TASK03G_CLAIM_RECON_VERSION,
            "status": status,
            "typed_resolved_claims": typed_resolved,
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
    # In Task 03G, if base_res failed only due to generic DETECTION_OBJECTIVE_PENDING_REVIEW
    # (no rejected aliases, no free-text unresolved claims, and no explicit unsupported/partial tokens),
    # recompute status from explicit overclaims only.
    if base_res.get("status") == "PENDING_REVIEW":
        rejected_aliases = list(base_res.get("rejected_alias_claims") or [])
        free_audit = base_res.get("free_text_and_contextual_audit") or {}
        free_claims = list(base_res.get("free_text_claims") or [])
        unresolved_free = []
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
        base_res["adapter_version"] = TASK03G_CLAIM_RECON_VERSION
        base_res["unresolved_required_claims"] = unresolved_all
        base_res["status"] = "PENDING_REVIEW" if unresolved_all else "CONSISTENT"
    return base_res
