"""Separately versioned C0 V2 Verification (Hardened): Sound Disjunctive Multi-Observation & Objective-Aware Grounding.

Preserves C0 R1 (typed_predicate_grounding_r1.py) and production defaults untouched.
Never bypasses atomic predicate support, logsource/field compatibility, or evidence lineage checks.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from backend.detection_spec.typed_predicate_grounding import PredicateValidationStatus
from backend.detection_spec.typed_predicate_grounding_r1 import TypedPredicateGroundingServiceR1
from backend.rule_execution.execution_models import ConditionASTNode, ConditionNodeType
from backend.rule_execution.predicate_evaluator import ConditionSyntaxError, parse_condition

C0_V2_VERSION = "c0_v2_hardened"
MAX_AST_NODES = 256
MAX_DNF_CLAUSES = 64

ESSENTIAL_BEHAVIORAL_FIELDS = {
    "commandline",
    "targetobject",
    "targetfilename",
    "queryname",
    "destinationip",
    "destinationhostname",
}

KNOWN_OPTIONAL_CONTEXT_FIELDS = {
    "parentcommandline",
    "user",
    "utctime",
    "channel",
    "eventid",
}

SUPPORTED_C0_V2_OPERATORS = {"equals", "contains", "endswith", "startswith"}

PARENT_OBJECTIVE_KEYWORDS = (
    "parent",
    "parentimage",
    "parentcommandline",
    "spawn",
    "spawning",
    "spawned",
    "child process",
    "launched by",
)


def _count_ast_nodes(node: ConditionASTNode) -> int:
    return 1 + sum(_count_ast_nodes(c) for c in (node.children or []))


def _collect_ast_identifiers(node: ConditionASTNode) -> List[str]:
    if node.node_type == ConditionNodeType.IDENTIFIER:
        return [node.identifier] if node.identifier else []
    out: List[str] = []
    for c in (node.children or []):
        out.extend(_collect_ast_identifiers(c))
    return out


def _ast_to_dnf(node: ConditionASTNode, *, max_clauses: int = MAX_DNF_CLAUSES) -> List[Tuple[str, ...]]:
    """Convert ConditionASTNode (AND/OR/IDENTIFIER only) to bounded DNF list of conjunct tuples."""
    if node.node_type == ConditionNodeType.IDENTIFIER:
        if not node.identifier:
            raise ValueError("EMPTY_IDENTIFIER_NODE")
        return [(node.identifier,)]
    if node.node_type == ConditionNodeType.NOT:
        raise ValueError("UNSUPPORTED_NEGATION_IN_C0_V2")
    if node.node_type == ConditionNodeType.OR:
        clauses: List[Tuple[str, ...]] = []
        for child in node.children:
            clauses.extend(_ast_to_dnf(child, max_clauses=max_clauses))
            if len(clauses) > max_clauses:
                raise ValueError("CONDITION_COMPLEXITY_BOUND_EXCEEDED")
        return clauses
    if node.node_type == ConditionNodeType.AND:
        acc: List[Tuple[str, ...]] = [()]
        for child in node.children:
            c_dnf = _ast_to_dnf(child, max_clauses=max_clauses)
            next_acc: List[Tuple[str, ...]] = []
            for left in acc:
                for right in c_dnf:
                    merged = tuple(dict.fromkeys(left + right))
                    next_acc.append(merged)
                    if len(next_acc) > max_clauses:
                        raise ValueError("CONDITION_COMPLEXITY_BOUND_EXCEEDED")
            acc = next_acc
        return acc
    raise ValueError(f"UNSUPPORTED_AST_NODE_TYPE: {node.node_type}")


def _is_parent_essential_for_objective(
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    parent_val: Optional[str] = None,
) -> bool:
    """Return True if ParentImage is referenced by the stated ticket or detection objective."""
    haystack = " ".join(
        str(x or "")
        for x in (
            ticket.get("title"),
            ticket.get("description"),
            spec_dict.get("title"),
            spec_dict.get("detection_objective"),
        )
    ).lower()
    if any(kw in haystack for kw in PARENT_OBJECTIVE_KEYWORDS):
        return True
    if parent_val:
        base_exe = str(parent_val).replace("/", "\\").split("\\")[-1].lower().strip()
        if base_exe and base_exe not in ("cmd.exe", "explorer.exe", "svchost.exe", "services.exe") and base_exe in haystack:
            return True
    return False


def verify_spec_with_c0_v2(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    grounding_result: Dict[str, Any],
    require_incident_applicability: bool = True,
) -> Dict[str, Any]:
    """Verify a DetectionSpecification using hardened C0 V2 (preserving C0 R1 atomic/logsource checks)."""
    r1_svc = TypedPredicateGroundingServiceR1()
    r1_res = r1_svc.verify_proposed_detection_spec(
        ticket,
        grounding_result,
        spec_dict,
        require_incident_applicability=require_incident_applicability,
    )

    # Hardening 1: Missing detection objective fails closed
    if not str(spec_dict.get("detection_objective") or "").strip() and not str(ticket.get("description") or "").strip():
        return {
            "c0_version": C0_V2_VERSION,
            "atomic_support": False,
            "branch_support": False,
            "incident_applicable": False,
            "c0_accepted": False,
            "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
            "c0_violations": [{"code": "MISSING_DETECTION_OBJECTIVE", "reason": "Detection objective and ticket description are both empty."}],
            "branch_traces": [],
            "r1_decision": r1_res.get("overall_status"),
        }

    # Non-condition R1 violations (ticket mismatch, logsource mismatch, malformed quote, etc.)
    non_cond_codes = {
        v.get("code")
        for v in (r1_res.get("violations") or [])
        if v.get("code") not in ("CONDITION_SEMANTIC_MISMATCH", "UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION")
    }
    if non_cond_codes:
        return {
            "c0_version": C0_V2_VERSION,
            "atomic_support": False,
            "branch_support": False,
            "incident_applicable": False,
            "c0_accepted": False,
            "c0_status": r1_res.get("overall_status"),
            "c0_violations": list(r1_res.get("violations") or []),
            "branch_traces": [],
            "r1_decision": r1_res.get("overall_status"),
        }

    raw_selections = spec_dict.get("selection_conditions") or []
    raw_filters = spec_dict.get("filter_conditions") or []
    if raw_filters:
        return {
            "c0_version": C0_V2_VERSION,
            "atomic_support": True,
            "branch_support": False,
            "incident_applicable": False,
            "c0_accepted": False,
            "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
            "c0_violations": [{"code": "UNVERIFIED_FILTER_CONDITION_IN_C0_V2", "reason": "Filter clauses require explicit negative-evidence grounding."}],
            "branch_traces": [],
            "r1_decision": r1_res.get("overall_status"),
        }

    bundle = (grounding_result or {}).get("pre_generation_grounding_bundle") or {}
    admitted_ids = {str(r.get("evidence_id") or "") for r in (bundle.get("admitted_canonical_records") or []) if r.get("evidence_id")}
    pred_vals = bundle.get("verified_predicates") or (grounding_result or {}).get("predicate_validations") or []
    pv_by_ev: Dict[str, Dict[str, Any]] = {str(pv.get("evidence_id") or ""): pv for pv in pred_vals if pv.get("evidence_id")}

    # Hardening 2: Duplicate selection IDs, unsupported operators, ambiguous provenance, tampering check
    sel_map: Dict[str, Dict[str, Any]] = {}
    seen_sids: Set[str] = set()
    for s in raw_selections:
        sid = str(s.get("selection_id") or "").strip()
        if not sid or sid in seen_sids:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": False,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "DUPLICATE_OR_EMPTY_SELECTION_ID", "selection_id": sid, "reason": f"Duplicate or empty selection_id '{sid}'."}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }
        seen_sids.add(sid)

        fld = str(s.get("field") or "").lower().strip()
        op = str(s.get("operator") or "").lower().strip()
        val = str(s.get("value") or "").lower().strip()
        if op not in SUPPORTED_C0_V2_OPERATORS:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": False,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "UNSUPPORTED_OPERATOR", "selection_id": sid, "operator": op, "reason": f"Unsupported operator '{op}'."}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }

        eids = [str(e) for e in (s.get("evidence_ids") or []) if str(e)]
        if len(eids) != 1:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": False,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "AMBIGUOUS_EVIDENCE_PROVENANCE", "selection_id": sid, "evidence_ids": eids, "reason": f"Selection '{sid}' must cite exactly 1 admitted observation evidence ID."}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }
        eid = eids[0]
        if eid not in admitted_ids or eid not in pv_by_ev:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": False,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "NON_ADMITTED_OR_TAMPERED_EVIDENCE", "selection_id": sid, "evidence_id": eid, "reason": f"Evidence '{eid}' is not in admitted_canonical_records."}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }

        pv = pv_by_ev[eid]
        matched_ap = None
        for ap in pv.get("atomic_predicates") or []:
            if (
                str(ap.get("field") or "").lower().strip() == fld
                and str(ap.get("operator") or "").lower().strip() == op
                and str(ap.get("value") or "").lower().strip() == val
                and ap.get("status") == PredicateValidationStatus.SUPPORTED.value
            ):
                matched_ap = ap
                break
        if not matched_ap:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": False,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "UNGROUNDED_SELECTION_IN_C0_V2", "selection_id": sid, "reason": f"Selection '{sid}' lacks SUPPORTED atomic predicate match in '{eid}'."}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }
        sel_map[sid] = {"evidence_id": eid, "atomic_predicate": matched_ap, "field": fld, "operator": op, "value": val}

    cond_str = spec_dict.get("condition")
    if cond_str is None:
        if len(raw_selections) == 1:
            cond_str = str(raw_selections[0].get("selection_id"))
        else:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": True,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "MISSING_CONDITION_EXPRESSION", "reason": "Multiple selections require a condition."}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }

    try:
        ast = parse_condition(str(cond_str))
        if _count_ast_nodes(ast) > MAX_AST_NODES:
            raise ValueError("CONDITION_COMPLEXITY_BOUND_EXCEEDED")
        ast_ids = set(_collect_ast_identifiers(ast))
        unknown_ids = sorted(ast_ids - seen_sids)
        if unknown_ids:
            return {
                "c0_version": C0_V2_VERSION,
                "atomic_support": True,
                "branch_support": False,
                "incident_applicable": False,
                "c0_accepted": False,
                "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
                "c0_violations": [{"code": "UNKNOWN_CONDITION_IDENTIFIER", "unknown_identifiers": unknown_ids, "reason": f"Condition references undeclared selection_id(s): {unknown_ids}"}],
                "branch_traces": [],
                "r1_decision": r1_res.get("overall_status"),
            }
        dnf_branches = _ast_to_dnf(ast, max_clauses=MAX_DNF_CLAUSES)
    except (ConditionSyntaxError, ValueError) as exc:
        code = "CONDITION_COMPLEXITY_BOUND_EXCEEDED" if "COMPLEXITY" in str(exc) else "INVALID_OR_UNSUPPORTED_CONDITION_C0_V2"
        return {
            "c0_version": C0_V2_VERSION,
            "atomic_support": True,
            "branch_support": False,
            "incident_applicable": False,
            "c0_accepted": False,
            "c0_status": PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
            "c0_violations": [{"code": code, "reason": str(exc)}],
            "branch_traces": [],
            "r1_decision": r1_res.get("overall_status"),
        }

    branch_traces: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []

    for b_idx, branch in enumerate(dnf_branches):
        branch_eids = {sel_map[sid]["evidence_id"] for sid in branch}
        if len(branch_eids) != 1:
            violations.append({
                "code": "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED",
                "branch_index": b_idx,
                "branch_selections": list(branch),
                "evidence_ids": sorted(branch_eids),
                "reason": f"DNF branch {list(branch)} conjoins predicates from multiple observations {sorted(branch_eids)}.",
            })
            branch_traces.append({"branch_index": b_idx, "selections": list(branch), "evidence_ids": sorted(branch_eids), "supported": False, "reason": "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED"})
            continue

        # Hardening 3: Contradictory equals predicates on same field within one branch
        seen_eq_by_field: Dict[str, str] = {}
        contradiction = None
        for sid in branch:
            sinfo = sel_map[sid]
            if sinfo["operator"] == "equals":
                prev_v = seen_eq_by_field.get(sinfo["field"])
                if prev_v is not None and prev_v != sinfo["value"]:
                    contradiction = (sinfo["field"], prev_v, sinfo["value"])
                    break
                seen_eq_by_field[sinfo["field"]] = sinfo["value"]
        if contradiction:
            violations.append({
                "code": "CONTRADICTORY_BRANCH_PREDICATES",
                "branch_index": b_idx,
                "field": contradiction[0],
                "values": [contradiction[1], contradiction[2]],
                "reason": f"Branch {list(branch)} requires contradictory equals values on '{contradiction[0]}'.",
            })
            branch_traces.append({"branch_index": b_idx, "selections": list(branch), "supported": False, "reason": "CONTRADICTORY_BRANCH_PREDICATES"})
            continue

        ev_id = next(iter(branch_eids))
        pv = pv_by_ev[ev_id]
        obs_aps = [ap for ap in (pv.get("atomic_predicates") or []) if ap.get("status") == PredicateValidationStatus.SUPPORTED.value]
        obs_fields = {str(ap.get("field") or "").lower().strip(): ap for ap in obs_aps}
        branch_fields = {sel_map[sid]["field"] for sid in branch}
        omitted_fields = sorted(set(obs_fields.keys()) - branch_fields)

        missing_essential: List[str] = []
        omitted_nonessential: List[str] = []
        for ofld in omitted_fields:
            if ofld in ESSENTIAL_BEHAVIORAL_FIELDS:
                missing_essential.append(ofld)
            elif ofld == "image" and not any(bf in ("commandline", "targetobject", "targetfilename", "queryname") for bf in branch_fields):
                missing_essential.append(ofld)
            elif ofld == "parentimage":
                if _is_parent_essential_for_objective(ticket, spec_dict, obs_fields[ofld].get("value")):
                    missing_essential.append(ofld)
                else:
                    omitted_nonessential.append(ofld)
            elif ofld in KNOWN_OPTIONAL_CONTEXT_FIELDS:
                omitted_nonessential.append(ofld)
            else:
                # Fail closed on unrecognized omitted telemetry fields
                missing_essential.append(f"unrecognized:{ofld}")

        if missing_essential:
            violations.append({
                "code": "OVERBROAD_DISJUNCTION_BRANCH_OMITS_ESSENTIAL_FIELD",
                "branch_index": b_idx,
                "branch_selections": list(branch),
                "evidence_id": ev_id,
                "missing_essential_fields": missing_essential,
                "reason": f"DNF branch {list(branch)} on '{ev_id}' omits essential or unrecognized field(s): {missing_essential}.",
            })
            branch_traces.append({"branch_index": b_idx, "selections": list(branch), "evidence_id": ev_id, "supported": False, "missing_essential_fields": missing_essential})
        else:
            branch_traces.append({
                "branch_index": b_idx,
                "selections": list(branch),
                "evidence_id": ev_id,
                "supported": True,
                "omitted_nonessential_fields": omitted_nonessential,
                "justification": f"All predicates in branch {list(branch)} are grounded in '{ev_id}' with all essential fields present.",
            })

    branch_support = len(violations) == 0 and bool(branch_traces)
    return {
        "c0_version": C0_V2_VERSION,
        "atomic_support": True,
        "branch_support": branch_support,
        "incident_applicable": branch_support,
        "c0_accepted": branch_support,
        "c0_status": PredicateValidationStatus.SUPPORTED.value if branch_support else PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
        "c0_violations": violations,
        "branch_traces": branch_traces,
        "r1_decision": r1_res.get("overall_status"),
    }


def _check_operator_entailment(operator: str, expected: str, observed: str) -> bool:
    """Verify operator-specific entailment against observed field value (case-insensitive)."""
    op = str(operator or "").lower().strip()
    exp = str(expected or "").lower()
    obs = str(observed or "").lower()
    if not exp:
        return False
    if op == "equals":
        return obs == exp
    if op == "contains":
        return exp in obs
    if op == "endswith":
        return obs.endswith(exp)
    if op == "startswith":
        return obs.startswith(exp)
    return False


_CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS = {
    "process_creation": ("dns query", "dns resolution", "network socket", "tcp connection"),
    "registry_event": ("dns query", "network socket", "tcp connection"),
    "dns_query": ("registry run key", "process creation", "commandline execution"),
}


def verify_gsel_v2_spec_with_c0_v2(
    *,
    ticket: Dict[str, Any],
    spec_dict: Dict[str, Any],
    gsel_bundle: Any,
) -> Dict[str, Any]:
    """Integrated C0 V2 verification for GSEL V2 behavioral hypotheses, enforcing executable requirements."""
    if not str(spec_dict.get("detection_objective") or "").strip() or not str(ticket.get("description") or "").strip():
        return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "MISSING_DETECTION_OBJECTIVE"}], "branch_traces": []}

    ls_cat = str((spec_dict.get("log_source") or {}).get("category") or "")
    if ls_cat != gsel_bundle.logsource_category:
        return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "LOGSOURCE_INCOMPATIBILITY", "expected": gsel_bundle.logsource_category, "actual": ls_cat}], "branch_traces": []}

    if spec_dict.get("filter_conditions"):
        return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNVERIFIED_FILTER_CONDITION_IN_C0_V2"}], "branch_traces": []}

    cand_by_id = {h.candidate_id: h for h in gsel_bundle.behavioral_hypotheses}
    obs_by_id = {str(o.get("evidence_id") or ""): o for o in gsel_bundle.observed_facts}
    ref_ids = {str(r.get("evidence_id") or r.get("node_id") or "") for r in gsel_bundle.reference_guidance}

    raw_sels = spec_dict.get("selection_conditions") or []
    if not raw_sels:
        return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "NO_SELECTIONS"}], "branch_traces": []}

    sel_map: Dict[str, Any] = {}
    seen_sids: Set[str] = set()
    for s in raw_sels:
        sid = str(s.get("selection_id") or "")
        if not sid or sid in seen_sids:
            return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "DUPLICATE_OR_EMPTY_SELECTION_ID", "selection_id": sid}], "branch_traces": []}
        seen_sids.add(sid)
        cand = cand_by_id.get(sid)
        if not cand:
            return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNGROUNDED_GSEL_V2_CANDIDATE", "selection_id": sid}], "branch_traces": []}
        if str(s.get("field")) != cand.field or str(s.get("operator")) != cand.operator or str(s.get("value")) != cand.value:
            return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "CANDIDATE_TAMPERING_DETECTED", "selection_id": sid}], "branch_traces": []}
        eids = list(s.get("evidence_ids") or [])
        if cand.observed_source_ref not in eids or cand.reference_knowledge_id not in eids or cand.observed_source_ref not in obs_by_id or cand.reference_knowledge_id not in ref_ids:
            return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "PROVENANCE_MISMATCH_OR_TAMPERED", "selection_id": sid}], "branch_traces": []}
        obs_val = str((obs_by_id[cand.observed_source_ref].get("normalized_fields") or {}).get(cand.field) or "")
        if not _check_operator_entailment(cand.operator, cand.value, obs_val):
            return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "OBSERVED_ENTAILMENT_FAILED", "selection_id": sid, "operator": cand.operator, "value": cand.value}], "branch_traces": []}
        if getattr(cand, "verification_status", "ELIGIBLE") == "PENDING_REVIEW" or getattr(cand, "support_strength", "") == "UNVERIFIED_BEHAVIORAL_HYPOTHESIS":
            return {"c0_version": C0_V2_VERSION, "atomic_support": False, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "PENDING_REVIEW_CANDIDATE_CANNOT_BE_ACCEPTED", "selection_id": sid, "support_strength": getattr(cand, "support_strength", None)}], "branch_traces": []}
        sel_map[sid] = cand

    try:
        ast = parse_condition(str(spec_dict.get("condition") or ""))
        if _count_ast_nodes(ast) > MAX_AST_NODES:
            raise ValueError("CONDITION_COMPLEXITY_BOUND_EXCEEDED")
        unknown = sorted(set(_collect_ast_identifiers(ast)) - seen_sids)
        if unknown:
            return {"c0_version": C0_V2_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "UNKNOWN_CONDITION_IDENTIFIER", "unknown_identifiers": unknown}], "branch_traces": []}
        dnf_branches = _ast_to_dnf(ast, max_clauses=MAX_DNF_CLAUSES)
    except (ConditionSyntaxError, ValueError) as exc:
        return {"c0_version": C0_V2_VERSION, "atomic_support": True, "branch_support": False, "incident_applicable": False, "c0_accepted": False, "c0_violations": [{"code": "INVALID_OR_UNSUPPORTED_CONDITION_C0_V2", "reason": str(exc)}], "branch_traces": []}

    branch_traces: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []
    for b_idx, branch in enumerate(dnf_branches):
        obs_refs = {sel_map[sid].observed_source_ref for sid in branch}
        if len(obs_refs) != 1:
            violations.append({"code": "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED", "branch_index": b_idx, "observed_refs": sorted(obs_refs)})
            branch_traces.append({"branch_index": b_idx, "supported": False, "reason": "CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED"})
            continue

        branch_fields = {sel_map[sid].field.lower() for sid in branch}
        req_errors: List[str] = []
        for sid in branch:
            for req in sel_map[sid].verification_requirements:
                if req == "MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE" and not (branch_fields & {"commandline", "targetobject", "targetfilename", "queryname", "destinationip"}):
                    req_errors.append(req)
                elif req == "MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION" and "image" not in branch_fields:
                    req_errors.append(req)
        if req_errors:
            violations.append({"code": "EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED", "branch_index": b_idx, "unsatisfied_requirements": sorted(set(req_errors))})
            branch_traces.append({"branch_index": b_idx, "supported": False, "unsatisfied_requirements": sorted(set(req_errors))})
        else:
            branch_traces.append({"branch_index": b_idx, "observed_ref": next(iter(obs_refs)), "selections": list(branch), "supported": True})

    branch_support = len(violations) == 0 and bool(branch_traces)
    obj_text = str(spec_dict.get("detection_objective") or "").strip().lower()
    contra_markers = _CONTRADICTORY_LOGSOURCE_OBJECTIVE_MARKERS.get(ls_cat, ())
    contradictory_obj = any(m in obj_text for m in contra_markers)
    if contradictory_obj:
        violations.append({"code": "OBJECTIVE_LOGSOURCE_INCOMPATIBILITY", "logsource_category": ls_cat, "detection_objective": obj_text})
    obj_compatible = bool(obj_text) and not contradictory_obj and ls_cat in ("process_creation", "registry_event", "file_event", "dns_query", "network_connection")
    sel_tokens = {
        str(sel_map[sid].value).replace("\\", " ").replace("/", " ").strip().lower()
        for sid in sel_map
    }
    has_obj_overlap = any(tok and len(tok) >= 3 and tok in obj_text for tok in sel_tokens)
    objective_compatibility_status = "GROUNDED_LEXICAL_OVERLAP" if (obj_compatible and has_obj_overlap) else ("INCOMPATIBLE" if not obj_compatible else "PENDING_REVIEW")
    incident_applicable = branch_support and obj_compatible and (objective_compatibility_status == "GROUNDED_LEXICAL_OVERLAP")
    if objective_compatibility_status == "PENDING_REVIEW":
        violations.append({"code": "OBJECTIVE_COMPATIBILITY_PENDING_REVIEW", "reason": "Objective compatibility is PENDING_REVIEW and cannot be accepted by C0 V2."})
    return {
        "c0_version": C0_V2_VERSION,
        "atomic_support": True,
        "branch_support": branch_support,
        "incident_applicable": incident_applicable,
        "c0_accepted": incident_applicable,
        "c0_status": PredicateValidationStatus.SUPPORTED.value if incident_applicable else PredicateValidationStatus.INCOMPLETE_SUPPORT.value,
        "objective_compatibility_status": objective_compatibility_status,
        "human_confirmation_required": objective_compatibility_status != "GROUNDED_LEXICAL_OVERLAP",
        "c0_violations": violations,
        "branch_traces": branch_traces,
    }
